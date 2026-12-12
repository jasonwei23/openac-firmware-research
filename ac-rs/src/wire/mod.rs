//! The wire side: the UDP socket the APs talk to, the DTLS sessions, and the
//! CAPWAP state machine that answers them.
//!
//! The engine runs on its own thread so a slow or wedged AP can never make the
//! console slow, and it is supervised: a command can throw the whole engine
//! away and build a new one from the current configuration.

mod capwap;
mod crypto;
mod dtls;
mod push;

use crate::config::Config;
use crate::state::Shared;
use crypto::Identity;
use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// RFC 5415 6.1 result codes.
const RESULT_SUCCESS: u32 = 0;
const RESULT_UNRECOGNIZED_REQUEST: u32 = 19;

pub enum Command {
    Apply(Box<Config>),
    Restart,
    Stop,
}

/// What the console holds: a channel to the worker plus the version it applied.
pub struct EngineHandle {
    commands: Option<Sender<Command>>,
    applied: Mutex<Option<u64>>,
}

impl EngineHandle {
    pub fn spawn(shared: Shared, config: Config) -> EngineHandle {
        let applied = Mutex::new(Some(config.version));
        let (tx, rx) = channel();
        thread::Builder::new()
            .name("wire".to_string())
            .spawn(move || supervise(shared, config, rx))
            .expect("spawn wire thread");
        EngineHandle { commands: Some(tx), applied }
    }

    pub fn apply(&self, config: Config) -> Result<(), String> {
        let Some(commands) = &self.commands else {
            return Err("wire engine is not running".to_string());
        };
        let version = config.version;
        commands
            .send(Command::Apply(Box::new(config)))
            .map_err(|_| "wire engine is not running".to_string())?;
        if let Ok(mut applied) = self.applied.lock() {
            *applied = Some(version);
        }
        Ok(())
    }

    pub fn restart(&self) -> Result<(), String> {
        let Some(commands) = &self.commands else {
            return Err("wire engine is not running".to_string());
        };
        commands.send(Command::Restart).map_err(|_| "wire engine is not running".to_string())
    }

    pub fn applied_version(&self) -> Option<u64> {
        self.applied.lock().ok().and_then(|value| *value)
    }
}

fn supervise(shared: Shared, mut config: Config, commands: Receiver<Command>) {
    loop {
        match run_once(&shared, config.clone(), &commands) {
            Outcome::Restart => {
                shared.lock().note("warn", "wire engine restarting");
                continue;
            }
            Outcome::Apply(next) => {
                config = next;
                continue;
            }
            Outcome::Stop => return,
            Outcome::Failed => {
                {
                    let mut live = shared.lock();
                    live.engine.running = false;
                    live.engine.phase = "error".to_string();
                    live.note("error", "wire engine stopped; retrying in two seconds");
                }
                thread::sleep(Duration::from_secs(2));
                continue;
            }
        }
    }
}

enum Outcome {
    Restart,
    Apply(Config),
    Stop,
    Failed,
}

fn run_once(shared: &Shared, config: Config, commands: &Receiver<Command>) -> Outcome {
    let bind = format!("0.0.0.0:{}", config.ac.port);
    let socket = match UdpSocket::bind(&bind) {
        Ok(socket) => socket,
        Err(error) => {
            let mut live = shared.lock();
            live.engine.running = false;
            live.engine.phase = "error".to_string();
            live.engine.message = format!("cannot bind {bind}: {error}");
            live.note("error", format!("cannot bind {bind}: {error}"));
            return Outcome::Failed;
        }
    };
    let _ = socket.set_broadcast(true);
    if let Some(device) = config.ac.bind_device.clone() {
        if let Err(error) = bind_to_device(&socket, &device) {
            let mut live = shared.lock();
            live.engine.running = false;
            live.engine.phase = "error".to_string();
            live.engine.message = format!("cannot bind device {device}: {error}");
            live.note("error", format!("cannot bind device {device}: {error}"));
            return Outcome::Failed;
        }
    }
    let _ = socket.set_read_timeout(Some(Duration::from_millis(100)));

    let identity = match Identity::from_files(&config.push.key, &config.push.certificate) {
        Ok(identity) => Some(identity),
        Err(error) => {
            shared.lock().note("error", format!("DTLS identity: {error}"));
            None
        }
    };
    let templates = push::Templates::load(
        &config.push.discovery_template,
        &config.push.join_template,
        &config.push.status_template,
    );
    {
        let mut live = shared.lock();
        live.engine = crate::state::EngineState {
            running: true,
            phase: "listening".to_string(),
            message: if identity.is_some() {
                format!("templates: {}", templates.summary())
            } else {
                "no private key: DTLS cannot start".to_string()
            },
            bind: bind.clone(),
            started: crate::state::now(),
        };
        live.note("info", format!("wire engine listening on {bind}"));
    }

    let mut engine = Engine {
        shared: shared.clone(),
        config,
        identity,
        templates,
        peers: HashMap::new(),
    };
    engine.pump(&socket, commands)
}

/// `SO_BINDTODEVICE`, so the controller answers as the AC's own address on a
/// macvlan rather than from whatever address the routing table prefers.
fn bind_to_device(socket: &UdpSocket, device: &str) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let name = std::ffi::CString::new(device)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad device"))?;
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr() as *const libc::c_void,
            name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// One AP as the engine sees it.
struct Peer {
    session: Option<dtls::Session>,
    mac: String,
    /// The CAPWAP message sequence this controller sends to this AP.
    sequence: u8,
    /// System payloads still to send, one per incoming datagram, which is how
    /// the vendor paces them.
    queue: VecDeque<Vec<u8>>,
    state: &'static str,
    /// The last DTLS complaint, so a retrying AP does not fill the log.
    last_error: String,
}

impl Peer {
    fn new() -> Peer {
        Peer {
            session: None,
            mac: String::new(),
            sequence: 0,
            queue: VecDeque::new(),
            state: "discovering",
            last_error: String::new(),
        }
    }

    fn next_sequence(&mut self) -> u8 {
        self.sequence = self.sequence.wrapping_add(1);
        self.sequence
    }
}

pub struct Engine {
    shared: Shared,
    config: Config,
    identity: Option<Arc<Identity>>,
    templates: push::Templates,
    peers: HashMap<SocketAddr, Peer>,
}

impl Engine {
    fn pump(&mut self, socket: &UdpSocket, commands: &Receiver<Command>) -> Outcome {
        let mut buffer = vec![0u8; 4096];
        loop {
            while let Ok(command) = commands.try_recv() {
                match command {
                    Command::Apply(next) => {
                        self.config = *next;
                        self.requeue_all();
                    }
                    Command::Restart => return Outcome::Restart,
                    Command::Stop => return Outcome::Stop,
                }
            }
            match socket.recv_from(&mut buffer) {
                Ok((size, peer)) => self.handle(socket, &buffer[..size], peer),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut => {}
                Err(error) => {
                    self.shared.lock().note("error", format!("recv failed: {error}"));
                    return Outcome::Failed;
                }
            }
        }
    }

    /// Start the system burst again for every AP that is running.
    fn requeue_all(&mut self) {
        let addresses: Vec<SocketAddr> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.state == "run")
            .map(|(address, _)| *address)
            .collect();
        let running = addresses.len();
        let blocks = self.system_blocks();
        for address in addresses {
            if let Some(peer) = self.peers.get_mut(&address) {
                peer.queue = blocks.clone().into();
            }
        }
        let services = self.config.services.len();
        let mut live = self.shared.lock();
        live.note(
            "info",
            format!(
                "configuration v{} reached the engine; {} running AP(s) will be pushed again",
                self.config.version, running
            ),
        );
        if services > 0 {
            live.note(
                "warn",
                format!("{services} wireless service(s) configured, but service push is not implemented yet"),
            );
        }
    }

    /// The address elements the vendor puts first, then the recorded burst.
    fn system_blocks(&self) -> Vec<Vec<u8>> {
        let mut blocks = Vec::with_capacity(push::recorded_system().len() + 1);
        if let Ok(address) = push::control_ipv4(&self.config.ac.ipv4) {
            let mut block = address;
            block.extend_from_slice(&push::local_ipv6());
            blocks.push(block);
        }
        for block in push::recorded_system() {
            blocks.push(block.clone());
        }
        blocks
    }

    fn handle(&mut self, socket: &UdpSocket, datagram: &[u8], peer_address: SocketAddr) {
        match capwap::classify(datagram) {
            Ok(capwap::Payload::Clear) => self.handle_clear(socket, datagram, peer_address),
            Ok(capwap::Payload::Dtls) => self.handle_dtls(socket, datagram, peer_address),
            Err(reason) => {
                let mut live = self.shared.lock();
                live.counters.errors += 1;
                live.note("warn", format!("{peer_address}: {reason}"));
            }
        }
    }

    fn handle_clear(&mut self, socket: &UdpSocket, datagram: &[u8], peer_address: SocketAddr) {
        let message = match capwap::decode_control(datagram) {
            Ok(message) => message,
            Err(reason) => {
                let mut live = self.shared.lock();
                live.counters.errors += 1;
                live.note("warn", format!("{peer_address}: {reason}"));
                return;
            }
        };
        if message.msg_type != capwap::MSG_DISCOVERY_REQUEST {
            // RFC 5415 4.1: everything except Discovery has to be inside DTLS.
            self.shared.lock().note(
                "warn",
                format!("{peer_address}: clear-text {} ignored", message.name()),
            );
            return;
        }
        self.shared.lock().counters.discovery_requests += 1;
        let reply = match &self.templates.discovery {
            Some(template) => push::Templates::with_sequence(template, message.sequence),
            None => {
                let mut elements = push::ac_descriptor();
                elements.extend(push::ac_name(&self.config.ac.name));
                if let Ok(address) = push::control_ipv4(&self.config.ac.ipv4) {
                    elements.extend(address);
                }
                capwap::encode_control(
                    capwap::MSG_DISCOVERY_RESPONSE,
                    message.sequence,
                    &elements,
                    capwap::VENDOR_HEADER,
                    true,
                )
            }
        };
        if let Err(error) = socket.send_to(&reply, peer_address) {
            self.shared
                .lock()
                .note("error", format!("{peer_address}: discovery reply failed: {error}"));
            return;
        }
        self.touch_peer(peer_address, |_peer| {});
        self.shared
            .lock()
            .note("info", format!("{peer_address}: discovery answered"));
    }

    fn handle_dtls(&mut self, socket: &UdpSocket, datagram: &[u8], peer_address: SocketAddr) {
        let Some(identity) = self.identity.clone() else {
            self.shared.lock().counters.errors += 1;
            return;
        };
        let payload = match capwap::unwrap_dtls(datagram) {
            Ok(payload) => payload,
            Err(reason) => {
                let mut live = self.shared.lock();
                live.counters.errors += 1;
                live.note("warn", format!("{peer_address}: {reason}"));
                return;
            }
        };
        self.touch_peer(peer_address, |peer| {
            if peer.session.is_none() {
                peer.session = Some(dtls::Session::new(identity));
            }
        });
        let Some(peer) = self.peers.get_mut(&peer_address) else {
            return;
        };
        let Some(session) = peer.session.as_mut() else {
            return;
        };
        let records = session.feed_datagram(payload);
        if !records.is_empty() {
            // One flight, one datagram: the AP drops the handshake otherwise.
            let mut combined = Vec::new();
            for record in &records {
                combined.extend_from_slice(record);
            }
            let flight = capwap::wrap_dtls(&combined);
            if let Err(error) = socket.send_to(&flight, peer_address) {
                self.shared
                    .lock()
                    .note("error", format!("{peer_address}: handshake reply failed: {error}"));
                return;
            }
        }
        let established = session.established();
        let failure = session.error.clone().map(|reason| (session.state.name(), reason));
        let payloads = if established { session.take_application() } else { Vec::new() };
        if let Some((state, reason)) = failure {
            // A failed session is thrown away so the AP's next attempt starts
            // from a clean ClientHello instead of a dead transcript.
            let Some(peer) = self.peers.get_mut(&peer_address) else {
                return;
            };
            peer.session = None;
            let first_time = peer.last_error != reason;
            peer.last_error = reason.clone();
            if first_time {
                let mut live = self.shared.lock();
                live.counters.errors += 1;
                live.note("warn", format!("{peer_address}: DTLS {state}: {reason}"));
            }
        }
        for payload in payloads {
            self.handle_control(socket, peer_address, &payload);
        }
        // The vendor sends one system payload per AP datagram; so does this.
        self.send_one_pending(socket, peer_address);
    }

    fn handle_control(&mut self, socket: &UdpSocket, peer_address: SocketAddr, payload: &[u8]) {        let messages = match capwap::split_messages(payload) {
            Ok(messages) => messages,
            Err(reason) => {
                let mut live = self.shared.lock();
                live.counters.errors += 1;
                live.note("warn", format!("{peer_address}: {reason}"));
                return;
            }
        };
        for message in messages {
            let sequence = message.sequence;
            let reply = match message.msg_type {
                capwap::MSG_JOIN_REQUEST => {
                    let mac = join_request_mac(&message).unwrap_or_default();
                    self.shared.lock().counters.join_requests += 1;
                    let label = if mac.is_empty() { "an AP".to_string() } else { mac.clone() };
                    self.touch_peer(peer_address, |peer| {
                        peer.state = "joined";
                        if !mac.is_empty() {
                            peer.mac = mac.clone();
                        }
                    });
                    self.shared
                        .lock()
                        .note("info", format!("{peer_address}: {label} joined"));
                    self.join_response(sequence)
                }
                capwap::MSG_CONFIG_STATUS_REQUEST => {
                    self.touch_peer(peer_address, |peer| peer.state = "configuring");
                    self.status_response(sequence)
                }
                capwap::MSG_CHANGE_STATE_REQUEST => {
                    let blocks = self.system_blocks();
                    self.touch_peer(peer_address, |peer| {
                        peer.state = "run";
                        peer.queue = blocks.into();
                    });
                    {
                        let mac = self
                            .peers
                            .get(&peer_address)
                            .map(|peer| peer.mac.clone())
                            .unwrap_or_default();
                        let mut live = self.shared.lock();
                        live.note(
                            "info",
                            format!("{peer_address}: reached Run, pushing the system burst"),
                        );
                        if let Some(entry) = live.aps.get_mut(&mac) {
                            entry.state = "running".to_string();
                            entry.running_since = Some(crate::state::now());
                            entry.push_state = "pushing".to_string();
                        }
                    }
                    capwap::encode_control(
                        capwap::MSG_CHANGE_STATE_RESPONSE,
                        sequence,
                        &[],
                        capwap::VENDOR_HEADER,
                        true,
                    )
                }
                capwap::MSG_WTP_EVENT_REQUEST => {
                    {
                        let mut live = self.shared.lock();
                        live.counters.events += 1;
                    }
                    capwap::encode_control(
                        capwap::MSG_WTP_EVENT_RESPONSE,
                        sequence,
                        &push::result_code(RESULT_SUCCESS),
                        capwap::VENDOR_HEADER,
                        true,
                    )
                }
                capwap::MSG_ECHO_REQUEST => capwap::encode_control(
                    capwap::MSG_ECHO_RESPONSE,
                    sequence,
                    &[],
                    capwap::VENDOR_HEADER,
                    true,
                ),
                capwap::MSG_RESET_REQUEST => capwap::encode_control(
                    capwap::MSG_RESET_RESPONSE,
                    sequence,
                    &push::result_code(RESULT_SUCCESS),
                    capwap::VENDOR_HEADER,
                    true,
                ),
                capwap::MSG_IMAGE_DATA_REQUEST => capwap::encode_control(
                    capwap::MSG_IMAGE_DATA_RESPONSE,
                    sequence,
                    &push::result_code(RESULT_SUCCESS),
                    capwap::VENDOR_HEADER,
                    true,
                ),
                other if other % 2 == 1 => capwap::encode_control(
                    other.wrapping_add(1),
                    sequence,
                    &push::result_code(RESULT_UNRECOGNIZED_REQUEST),
                    capwap::VENDOR_HEADER,
                    true,
                ),
                _ => continue,
            };
            self.send_message(socket, peer_address, &reply);
        }
    }

    fn join_response(&self, sequence: u8) -> Vec<u8> {
        match &self.templates.join {
            Some(template) => {
                let patched = crate::config::parse_mac(&self.config.ac.mac)
                    .ok()
                    .and_then(|raw| push::Templates::patch_join_mac(template, raw).ok())
                    .unwrap_or_else(|| template.clone());
                push::Templates::with_sequence(&patched, sequence)
            }
            None => {
                let mut elements = push::result_code(RESULT_SUCCESS);
                elements.extend(push::ac_descriptor());
                elements.extend(push::ac_name(&self.config.ac.name));
                capwap::encode_control(
                    capwap::MSG_JOIN_RESPONSE,
                    sequence,
                    &elements,
                    capwap::VENDOR_HEADER,
                    true,
                )
            }
        }
    }

    fn status_response(&self, sequence: u8) -> Vec<u8> {
        match &self.templates.status {
            Some(template) => {
                let patched = push::Templates::patch_status_address(template, &self.config.ac.ipv4)
                    .unwrap_or_else(|_| template.clone());
                push::Templates::with_sequence(&patched, sequence)
            }
            None => capwap::encode_control(
                capwap::MSG_CONFIG_STATUS_RESPONSE,
                sequence,
                &push::idle_timeout(300),
                capwap::VENDOR_HEADER,
                true,
            ),
        }
    }

    fn send_message(&mut self, socket: &UdpSocket, peer_address: SocketAddr, message: &[u8]) {
        let Some(peer) = self.peers.get_mut(&peer_address) else {
            return;
        };
        let Some(session) = peer.session.as_mut() else {
            return;
        };
        for record in session.send_application(message) {
            let datagram = capwap::wrap_dtls(&record);
            if let Err(error) = socket.send_to(&datagram, peer_address) {
                self.shared.lock().note("error", format!("{peer_address}: send failed: {error}"));
            }
        }
    }

    fn send_one_pending(&mut self, socket: &UdpSocket, peer_address: SocketAddr) {
        let block = {
            let Some(peer) = self.peers.get_mut(&peer_address) else {
                return;
            };
            if peer.state != "run" {
                return;
            }
            peer.queue.pop_front()
        };
        let Some(block) = block else {
            return;
        };
        let sequence = match self.peers.get_mut(&peer_address) {
            Some(peer) => peer.next_sequence(),
            None => return,
        };
        let message = capwap::encode_control(
            capwap::MSG_CONFIG_UPDATE_REQUEST,
            sequence,
            &block,
            capwap::VENDOR_HEADER,
            true,
        );
        self.send_message(socket, peer_address, &message);
        let (finished, mac) = {
            let mut live = self.shared.lock();
            live.counters.configuration_updates += 1;
            match self.peers.get(&peer_address) {
                Some(peer) => (peer.queue.is_empty(), peer.mac.clone()),
                None => (true, String::new()),
            }
        };
        if finished {
            let mut live = self.shared.lock();
            if let Some(entry) = live.aps.get_mut(&mac) {
                entry.push_state = "pushed".to_string();
            }
            live.note("info", format!("{peer_address}: system burst complete"));
        }
    }

    fn touch_peer<F: FnOnce(&mut Peer)>(&mut self, address: SocketAddr, change: F) {
        let peer = self.peers.entry(address).or_insert_with(Peer::new);
        change(peer);
        let mac = peer.mac.clone();
        let state = peer.state;
        let mut live = self.shared.lock();
        if mac.is_empty() {
            live.touch();
        } else {
            let entry = live.ap(&mac);
            entry.ip = address.ip().to_string();
            entry.state = if state == "run" { "running".to_string() } else { state.to_string() };
        }
    }
}

/// The AP's own MAC out of the WTP Board Data (element 38) in a Join Request:
/// a twelve-byte header, then a type/length list whose type 4 is the MAC.
fn join_request_mac(message: &capwap::Message) -> Option<String> {
    let value = message.element(38)?;
    let needle = [0x00u8, 0x04, 0x00, 0x06];
    let at = value.windows(4).position(|window| window == needle)?;
    let mac = value.get(at + 4..at + 10)?;
    Some(
        mac.iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}
