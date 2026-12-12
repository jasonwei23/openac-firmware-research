//! The wire side: the UDP socket the APs talk to, the DTLS sessions, and the
//! CAPWAP state machine that answers them.
//!
//! The engine runs on its own thread so a slow or wedged AP can never make the
//! console slow, and it is supervised: a command can throw the whole engine
//! away and build a new one from the current configuration.

mod capwap;
mod clients;
mod crypto;
mod dtls;
mod push;
mod radio;
pub(crate) mod settings;
mod roam;
mod telemetry;
mod wlan;

/// The on-air code of a security mode, and whether the AP accepts it at all.
pub use wlan::{accepts as security_accepted, signature as service_signature};

use crate::config::Config;
use crate::state::Shared;
use crypto::Identity;
use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// RFC 5415 6.1 result codes.
const RESULT_SUCCESS: u32 = 0;
const RESULT_UNRECOGNIZED_REQUEST: u32 = 19;
/// How long a client may go unmentioned before the console drops it. The AP
/// sends a client table every few seconds, so this is generous on purpose.
const CLIENT_IDLE_SECONDS: u64 = 300;

pub enum Command {
    /// `push` is false for console-only changes, which update revision
    /// tracking without reprovisioning the APs.
    Apply { config: Box<Config>, push: bool },
    Retry { mac: String, version: u64, id: u64, reply: SyncSender<Result<(), String>> },
    /// Drop one client so it re-associates, which is how band steering and load
    /// balancing act on a station: a controller cannot move it, only let it go.
    Kick { mac: String, ap: String, band: u8 },
    Restart,
}

/// What the console holds: a channel to the worker plus the version it applied.
pub struct EngineHandle {
    commands: Option<SyncSender<Command>>,
    applied: Arc<Mutex<Option<u64>>>,
}

impl EngineHandle {
    pub fn spawn(shared: Shared, config: Config) -> EngineHandle {
        let applied = Arc::new(Mutex::new(None));
        let version = applied.clone();
        let (tx, rx) = sync_channel(8);
        thread::Builder::new()
            .name("wire".to_string())
            .spawn(move || supervise(shared, config, rx, version))
            .expect("spawn wire thread");
        EngineHandle {
            commands: Some(tx),
            applied,
        }
    }

    /// A handle with no wire thread, for the isolated console test mode. A
    /// saved revision is still marked applied so the console does not claim a
    /// pending push; no UDP socket exists and no AP is touched.
    pub fn disabled() -> EngineHandle {
        EngineHandle {
            commands: None,
            applied: Arc::new(Mutex::new(None)),
        }
    }

    /// A handle whose consumer the test controls, for exercising enqueue
    /// failures at the HTTP boundary without a real wire thread.
    #[cfg(test)]
    pub fn test_channel(capacity: usize) -> (EngineHandle, Receiver<Command>) {
        let (tx, rx) = sync_channel(capacity);
        (
            EngineHandle {
                commands: Some(tx),
                applied: Arc::new(Mutex::new(None)),
            },
            rx,
        )
    }

    pub fn apply(&self, config: Config, push: bool) -> Result<(), String> {
        let Some(commands) = &self.commands else {
            if push && !config.problems().is_empty() {
                return Err("配置未通过校验".to_string());
            }
            *self.applied.lock().unwrap() = Some(config.version);
            return Ok(());
        };
        commands
            .try_send(Command::Apply {
                config: Box::new(config),
                push,
            })
            .map_err(|_| "协议引擎忙，请稍后重试".to_string())
    }

    pub fn retry(&self, mac: String, version: u64, id: u64) -> Result<(), String> {
        let (reply, rx) = sync_channel(1);
        self.commands.as_ref().ok_or("协议引擎不可用")?
            .try_send(Command::Retry { mac, version, id, reply })
            .map_err(|_| "协议引擎忙，请稍后重试")?;
        rx.recv_timeout(Duration::from_secs(2))
            .map_err(|_| "未收到引擎回复，请刷新确认任务状态")?
    }

    pub fn restart(&self) -> Result<(), String> {
        let Some(commands) = &self.commands else {
            return Err("wire engine is not running".to_string());
        };
        commands
            .try_send(Command::Restart)
            .map_err(|_| "wire engine is not running".to_string())
    }

    /// Ask one AP to deauthenticate a client. The band is the one the client is
    /// on, which is how the AP picks the radio to send it on.
    pub fn kick(&self, mac: &str, ap: &str, band: u8) -> Result<(), String> {
        let Some(commands) = &self.commands else {
            return Err("wire engine is not running".to_string());
        };
        commands
            .try_send(Command::Kick {
                mac: mac.to_string(),
                ap: ap.to_string(),
                band,
            })
            .map_err(|_| "协议引擎忙，请稍后重试".to_string())
    }

    pub fn applied_version(&self) -> Option<u64> {
        self.applied.lock().ok().and_then(|value| *value)
    }
}

/// The vendor elements in one outbound message, labelled for the diagnostics
/// page. Every private the vendor pushes travels inside element 37; other
/// element types (1024 is the WLAN service itself) are reported by type only.
fn sent_elements(message: &[u8]) -> Vec<(String, Vec<u8>, bool)> {
    let Ok(sent) = capwap::decode_control(message) else {
        return Vec::new();
    };
    sent.elements
        .iter()
        .map(|(kind, body)| {
            let vendor = (*kind == clients::EL_VENDOR)
                .then(|| clients::parse_vendor(body))
                .flatten();
            match vendor {
                Some(vendor) => (
                    format!(
                        "下发 private {} {} · {}B",
                        vendor.private_type,
                        clients::private_name(vendor.private_type),
                        vendor.payload.len()
                    ),
                    vendor.payload.to_vec(),
                    !private_sample_safe(vendor.private_type),
                ),
                None => (format!("下发 element {kind}"), body.clone(), false),
            }
        })
        .collect()
}

/// Payload samples are metadata-only by default. Private 99 carries the WLAN
/// key in clear, private 61 can carry an AP password, and an unknown private
/// may carry anything; only layouts documented as non-secret are retained.
fn private_sample_safe(private_type: u16) -> bool {
    matches!(
        private_type,
        2 | 3 | 4 | 5 | 27 | 30 | 33 | 37 | 42 | 55 | 57 | 65 | 69 | 70 | 71 | 72 | 77 | 82
            | 85 | 87 | 89 | 90 | 97 | 98 | 102 | 133 | 141 | 155 | 156 | 157 | 192
    )
}

fn supervise(
    shared: Shared,
    mut config: Config,
    commands: Receiver<Command>,
    version: Arc<Mutex<Option<u64>>>,
) {
    loop {
        let outcome = run_once(&shared, &mut config, &commands, &version);
        *version.lock().unwrap() = None;
        {
            let mut live = shared.lock();
            let macs: Vec<_> = live.aps.keys().cloned().collect();
            for mac in macs {
                live.offline(&mac);
            }
        }
        match outcome {
            Outcome::Restart => {
                shared.lock().note("warn", "wire engine restarting");
                continue;
            }
            Outcome::Apply(next) => {
                config = next;
                continue;
            }
            Outcome::Failed => {
                {
                    let mut live = shared.lock();
                    live.engine.running = false;
                    live.engine.phase = "error".to_string();
                    live.note("error", "wire engine stopped; retrying in two seconds");
                }
                if let Ok(Command::Apply { config: next, .. }) =
                    commands.recv_timeout(Duration::from_secs(2))
                {
                    config = *next;
                }
                continue;
            }
        }
    }
}

enum Outcome {
    Restart,
    Apply(Config),
    Failed,
}

fn run_once(
    shared: &Shared,
    latest: &mut Config,
    commands: &Receiver<Command>,
    version: &Mutex<Option<u64>>,
) -> Outcome {
    let config = latest.clone();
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
    // The engine has just been built from exactly this configuration, so the
    // saved revision is applied even on the first start or after a rebind.
    *version.lock().unwrap() = Some(config.version);

    let mut engine = Engine {
        shared: shared.clone(),
        config,
        identity,
        templates,
        peers: HashMap::new(),
        balance: Default::default(),
    };
    *version.lock().unwrap() = Some(engine.config.version);
    let outcome = engine.pump(&socket, commands, version);
    engine.farewell(&socket);
    *latest = engine.config;
    outcome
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
struct Pending {
    message: Vec<u8>,
    expected: u32,
    sent: Instant,
    retries: u8,
    /// A removal for a `wlan id` the AP does not hold is answered with a
    /// non-zero result, and that is not a failure: the sweep only exists to
    /// clear what another controller left behind.
    tolerate_rejection: bool,
}

struct Peer {
    pending: Option<Pending>,
    paused: Option<(u64, Pending)>,
    removal_warnings: u32,
    failed: bool,
    last_rx: Instant,
    total: usize,
    session: Option<dtls::Session>,
    candidate: Option<(Instant, dtls::Session)>,
    mac: String,
    /// The CAPWAP message sequence this controller sends to this AP.
    sequence: u8,
    /// System payloads still to send, one per incoming datagram, which is how
    /// the vendor paces them.
    queue: VecDeque<Vec<u8>>,
    /// The per-radio blocks, one message each, between the system burst and the
    /// services.
    radios: VecDeque<Vec<u8>>,
    /// The service steps that follow the radio blocks.
    steps: VecDeque<Step>,
    state: &'static str,
    /// The last DTLS complaint, so a retrying AP does not fill the log.
    last_error: String,
    operation: String,
}

/// One message in the service push: the vendor sends a service, then its
/// bandwidth control, then its key extension, radio by radio.
#[derive(Clone, Debug)]
enum Step {
    Add { radio: u8, service: usize },
    Bandwidth { radio: u8, wlan: u8, up: u32, down: u32 },
    Extension { radio: u8, wlan: u8 },
    Remove { radio: u8, wlan: u8 },
    /// Private 87: the roaming settings of both radios, which is also what turns
    /// the 802.11k/v/r flags on in the AP's beacons.
    Roam,
    /// Private 57: the status LED.
    Led,
    /// Private 85: how often the AP reports its client table.
    Statistics,
    Checksum,
}

/// Put a removal in front of every add whose content the AP has not seen yet.
///
/// `previous` is what this AP was last confirmed to hold, `current` is what the
/// plan is about to give it. A binding that is new, or whose signature is
/// unchanged, needs nothing: only a *changed* signature is skipped by the AP.
///
/// The first push to an AP also clears every `wlan id` on every radio, because
/// an AP that came from another controller still holds the ids it was given
/// there, and an add for one of those is acknowledged without producing a BSS.
/// A removal for an id the AP does not hold is answered with result 0, so the
/// sweep costs nothing.
fn insert_rekeys(
    previous: &std::collections::BTreeMap<(u8, u8), u64>,
    current: &[(u8, u8, u64)],
    services: &[crate::config::Service],
    radios: &[crate::config::Radio],
    steps: VecDeque<Step>,
) -> VecDeque<Step> {
    let mut out = VecDeque::with_capacity(steps.len());
    let mut queued: std::collections::HashSet<(u8, u8)> = std::collections::HashSet::new();
    if previous.is_empty() {
        for radio in radios.iter().filter(|radio| radio.enabled) {
            for wlan in 0..=crate::config::MAX_WLAN_ID {
                if queued.insert((radio.id, wlan)) {
                    out.push_back(Step::Remove {
                        radio: radio.id,
                        wlan,
                    });
                }
            }
        }
    }
    for step in steps {
        if let Step::Remove {radio,wlan} = step {
            if !queued.insert((radio,wlan)) { continue; }
        }
        if let Step::Add { radio, service } = step {
            if let Some(entry) = services.get(service) {
                let key = (radio, entry.id as u8);
                let changed = current
                    .iter()
                    .find(|(r, w, _)| (*r, *w) == key)
                    .map(|(_, _, signature)| *signature)
                    .zip(previous.get(&key))
                    .is_some_and(|(fresh, old)| fresh != *old);
                if changed && queued.insert(key) {
                    out.push_back(Step::Remove {
                        radio: key.0,
                        wlan: key.1,
                    });
                }
            }
        }
        out.push_back(step);
    }
    out
}

impl Peer {
    fn new() -> Peer {
        Peer {
            pending: None,
            paused: None,
            removal_warnings: 0,
            failed: false,
            last_rx: Instant::now(),
            total: 0,
            session: None,
            candidate: None,
            mac: String::new(),
            sequence: 0,
            queue: VecDeque::new(),
            radios: VecDeque::new(),
            steps: VecDeque::new(),
            state: "discovering",
            last_error: String::new(),
            operation: String::new(),
        }
    }

    // A failed command is kept only for this peer and this push. A fresh
    // sequence on explicit resume prevents a late ACK completing a retry.
    fn pause(&mut self) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        self.paused = self.pending.take().map(|p| (NEXT.fetch_add(1, Ordering::Relaxed), p));
        self.failed = true;
    }

    fn resume(&mut self, id: u64) -> Result<Vec<u8>, String> {
        if !self.failed || self.paused.as_ref().map(|(token,_)| *token) != Some(id) {
            return Err("失败步骤已变化，请刷新后重试".into());
        }
        let (_, mut pending) = self.paused.take().unwrap();
        pending.message[12] = self.next_sequence();
        pending.retries = 0;
        pending.sent = Instant::now();
        let message = pending.message.clone();
        self.pending = Some(pending);
        self.failed = false;
        Ok(message)
    }

    fn start_push(&mut self) {
        self.paused = None;
        self.removal_warnings = 0;
        self.pending = None;
        self.failed = false;
        self.total = self.remaining();
    }

    fn remaining(&self) -> usize {
        self.queue.len() + self.radios.len() + self.steps.len() + usize::from(self.pending.is_some())
    }

    fn acknowledge(&mut self, kind: u32, seq: u8, result: Option<u32>) -> bool {
        let Some(p) = self.pending.as_ref() else {
            return false;
        };
        if kind != p.expected || seq != p.message[12] || result.is_none() {
            return false;
        }
        if result != Some(0) && !p.tolerate_rejection {
            self.pause();
        } else {
            if result != Some(0) { self.removal_warnings += 1; }
            self.pending = None;
        }
        true
    }

    fn next_sequence(&mut self) -> u8 {
        self.sequence = self.sequence.wrapping_add(1);
        self.sequence
    }
}

/// Whether adopting `next` requires wireless work relative to `previous`.
/// A caller's `push` flag is only a hint because an earlier wireless revision
/// may have failed to enqueue; comparing against the engine's last effective
/// configuration is what closes that gap.
fn wire_work_required(previous: &Config, next: &Config, requested_push: bool) -> bool {
    requested_push || !previous.local_only_change(next)
}

pub struct Engine {
    shared: Shared,
    config: Config,
    identity: Option<Arc<Identity>>,
    templates: push::Templates,
    peers: HashMap<SocketAddr, Peer>,
    balance: BalanceState,
}

/// What load balancing remembers between ticks. A client that has just been
/// asked to move is left alone for the blacklist window, which is what the
/// vendor's `blacklist_restrict_time` means.
#[derive(Default)]
struct BalanceState {
    moved: HashMap<String, Instant>,
    last: Option<Instant>,
}

impl Engine {
    /// Adopt one command after the socket-shape checks. The caller's `push` flag
    /// is only a hint: a console-only change made while an earlier wireless
    /// revision failed to enqueue still has to carry that earlier work, so the
    /// decision is made against the configuration this engine actually holds.
    fn adopt(&mut self, next: Config, requested_push: bool, version: &Mutex<Option<u64>>) -> bool {
        let changed = next.version != self.config.version;
        let push = wire_work_required(&self.config, &next, requested_push);
        self.config = next;
        *version.lock().unwrap() = Some(self.config.version);
        if push {
            self.requeue_all();
        } else if changed {
            self.shared
                .lock()
                .note("info", "配置只影响管理页面，AP 无需重新下发");
        }
        push
    }

    /// An AP that already holds a service under some `wlan id` answers an add
    /// for that id with success and keeps the old SSID and key, so edits that
    /// only change a service never reach the air. Compare the plan with what
    /// this AP was last given and drop the stale binding first.
    fn with_rekey(&self, mac: &str, plan: &crate::profiles::Plan<'_>, steps: VecDeque<Step>) -> VecDeque<Step> {
        let previous = {
            let live = self.shared.lock();
            live.aps
                .get(mac)
                .map(|ap| ap.pushed.clone())
                .unwrap_or_default()
        };
        insert_rekeys(
            &previous,
            &plan.bindings(),
            &self.config.services,
            &plan.radios,
            steps,
        )
    }

    fn pump(
        &mut self,
        socket: &UdpSocket,
        commands: &Receiver<Command>,
        version: &Mutex<Option<u64>>,
    ) -> Outcome {
        let mut buffer = vec![0u8; 65536];
        let mut tick = Instant::now();
        loop {
            while let Ok(command) = commands.try_recv() {
                match command {
                    Command::Apply { config: next, push } => {
                        if next.version < self.config.version {
                            continue;
                        }
                        if next.ac.port != self.config.ac.port
                            || next.ac.bind_device != self.config.ac.bind_device
                            || next.push != self.config.push
                        {
                            return Outcome::Apply(*next);
                        }
                        let version_changed = next.version != self.config.version;
                        let next = *next;
                        if self.adopt(next, push, version) && !version_changed {
                            self.shared.lock().note("info", "已手动重新同步当前配置");
                        }
                    }
                    Command::Retry {mac,version,id,reply} => {
                        let result = self.retry_step(socket, &mac, version, id);
                        let _ = reply.send(result);
                    }
                    Command::Kick { mac, ap, band } => self.kick(socket, &mac, &ap, band),
                    Command::Restart => return Outcome::Restart,
                }
            }
            if tick.elapsed() >= Duration::from_millis(250) {
                self.maintain(socket);
                tick = Instant::now();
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

    /// Ask the AP that serves `mac` to drop it. The client keeps its address and
    /// re-associates, which is the only way a controller can move a station.
    fn kick(&mut self, socket: &UdpSocket, mac: &str, ap: &str, band: u8) {
        let Some(raw) = crate::config::parse_mac(mac).ok() else {
            self.shared
                .lock()
                .note("warn", format!("{mac}: 不是合法的 MAC，无法踢下线"));
            return;
        };
        let address = self
            .peers
            .iter()
            .find(|(_, peer)| peer.mac == ap)
            .map(|(address, _)| *address);
        let Some(address) = address else {
            self.shared
                .lock()
                .note("warn", format!("{mac}: {ap} 不在线，无法踢下线"));
            return;
        };
        let sequence = self
            .peers
            .get_mut(&address)
            .map(|peer| peer.next_sequence())
            .unwrap_or(0);
        let message = capwap::encode_control(
            capwap::MSG_CONFIG_UPDATE_REQUEST,
            sequence,
            &roam::implicit_deauth(band, &raw),
            capwap::VENDOR_HEADER,
            true,
        );
        self.send_message(socket, address, &message);
        let mut live = self.shared.lock();
        live.counters.configuration_updates += 1;
        live.client_removed(mac);
        live.note("info", format!("{ap}: 要求 {mac} 重新关联（第 {sequence} 号）"));
    }

    /// Start the system burst again for every AP that is running.
    fn retry_step(&mut self, socket: &UdpSocket, mac: &str, version: u64, id: u64) -> Result<(), String> {
        if self.config.version != version {
            return Err("引擎版本已变化，请重新下发".into());
        }
        let (&address, peer) = self.peers.iter_mut()
            .find(|(_,p)|p.mac == mac && p.state == "run" && p.session.as_ref().is_some_and(dtls::Session::established))
            .ok_or("AP 已离线或正在重新连接")?;
        let message = peer.resume(id)?;
        self.send_message(socket, address, &message);
        self.progress(address,"pushing");
        let mut live = self.shared.lock();
        live.counters.configuration_updates += 1;
        live.note("info",format!("{mac} · 已重试 v{version} 的失败步骤"));
        Ok(())
    }

    fn requeue_all(&mut self) {
        let addresses: Vec<SocketAddr> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.state == "run")
            .map(|(address, _)| *address)
            .collect();
        let running = addresses.len();
        for address in addresses {
            let mac = self.peers[&address].mac.clone();
            let plan = self.config.plan(&mac);
            let blocks = plan.system_blocks();
            let radios = plan.radio_blocks();
            let steps = self.with_rekey(&mac, &plan, plan.service_steps());
            if let Some(peer) = self.peers.get_mut(&address) {
                peer.queue = blocks.into();
                peer.radios = radios.into();
                peer.steps = steps;
                peer.start_push();
            }
            self.progress(address, "pushing");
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
        if services > 0 && running == 0 {
            live.note(
                "info",
                format!("{services} service(s) are queued for the next AP that reaches Run"),
            );
        }
    }

}
impl crate::profiles::Plan<'_> {
    /// The service push, in the vendor's order: for each service and radio an
    /// ADD_WLAN, its bandwidth control and (for a secured service) its key
    /// extension; then the removals; then a checksum.
    fn service_steps(&self) -> VecDeque<Step> {
        let mut steps = VecDeque::new();
        let mut removals = self.config.retired.clone();
        for (index, service) in self.config.services.iter().enumerate() {
            if !service.enabled {
                continue;
            }
            for radio in &self.radios {
                let wanted =
                    (radio.band == "5g" && service.band_5g) || (radio.band != "5g" && service.band_2g);
                if !wanted || !radio.enabled {
                    continue;
                }
                if self.services.is_some_and(|ids| !ids.contains(&service.id)) {
                    removals.push((radio.id, service.id as u8));
                    continue;
                }
                steps.push_back(Step::Add {
                    radio: radio.id,
                    service: index,
                });
                steps.push_back(Step::Bandwidth {
                    radio: radio.id,
                    wlan: service.id as u8,
                    up: service.limit_up_kbps,
                    down: service.limit_down_kbps,
                });
                if service.security != crate::config::SecurityMode::Open {
                    steps.push_back(Step::Extension {
                        radio: radio.id,
                        wlan: service.id as u8,
                    });
                }
            }
            if !self.config.push.checksum.is_empty() && self.services.is_none_or(|ids| ids.contains(&service.id)) {
                steps.push_back(Step::Checksum);
            }
        }
        for (radio, wlan) in removals {
            if !self
                .config
                .services
                .iter()
                .any(|s| s.id == wlan as u32 && !s.enabled)
            {
                steps.push_back(Step::Remove { radio, wlan });
            }
        }
        for service in self.config.services.iter().filter(|service| !service.enabled) {
            for radio in &self.radios {
                steps.push_back(Step::Remove {
                    radio: radio.id,
                    wlan: service.id as u8,
                });
            }
        }
        steps.push_back(Step::Statistics);
        if self.config.manage_roam { steps.push_back(Step::Roam); }
        steps.push_back(Step::Led);
        if !self.config.push.checksum.is_empty() {
            steps.push_back(Step::Checksum);
        }
        steps
    }

    /// The capture contains a local address from the lab. Always substitute
    /// the current controller's address before sending the system burst.
    fn system_blocks(&self) -> Vec<Vec<u8>> {
        let mut blocks = Vec::with_capacity(push::recorded_system().len() + 2);
        if let Ok(address) = push::control_ipv4(&self.config.ac.ipv4) {
            let mut block = address;
            block.extend_from_slice(&push::local_ipv6());
            blocks.push(block);
        }
        let overrides = settings::Settings::new(self.config).expect("validated settings");
        for block in push::recorded_system() {
            // Custom roaming and LED commands follow WLAN setup. Do not send
            // conflicting captured values first.
            if block.starts_with(&[0,37]) && block.len()>=14 &&
                (block[10..12]==[0,57] || block[10..12]==[0,85] || (self.config.manage_roam && block[10..12]==[0,87])) {
                continue;
            }
            let mut block = block.clone();
            overrides.patch(&mut block,self.config);
            if block.starts_with(&[0, capwap::EL_LOCAL_IPV4 as u8, 0, 4]) && block.len() >= 8 {
                if let Ok(ip) = self.config.ac.ipv4.parse::<std::net::Ipv4Addr>() {
                    block[4..8].copy_from_slice(&ip.octets());
                }
            }
            blocks.push(block);
        }
        blocks
    }

    /// One Configuration Update per radio, built from the console's settings.
    fn radio_blocks(&self) -> Vec<Vec<u8>> {
        let rates = self.config.manage_rates.then_some(&self.config.rates);
        self.radios.iter().map(|r| radio::configured_block(r, rates)).collect()
    }


}
impl Engine {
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
            self.shared.lock().note(
                "error",
                format!("{peer_address}: discovery reply failed: {error}"),
            );
            return;
        }
        self.peers.entry(peer_address).or_insert_with(Peer::new);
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
        if !dtls::starts_handshake(payload)
            && self.peers.get(&peer_address).is_none_or(|p| p.session.is_none())
        {
            let mut live = self.shared.lock();
            live.counters.unmatched_dtls += 1;
            if live.counters.unmatched_dtls.is_power_of_two() {
                live.note("warn",format!("{peer_address}: 无对应 DTLS 会话，已丢弃记录，等待 AP 重新握手"));
            }
            return;
        }
        let peer = self.peers.entry(peer_address).or_insert_with(Peer::new);
        // A reboot can reuse the UDP tuple. Keep serving the old session
        // until the replacement has completed its Finished exchange.
        if peer.session.as_ref().is_some_and(dtls::Session::established)
            && dtls::starts_handshake(payload) && peer.candidate.is_none()
        {
            peer.candidate = Some((Instant::now(), dtls::Session::new(identity.clone())));
        }
        let replacing = peer.candidate.is_some() && matches!(payload.first(), Some(20 | 22));
        let session = if replacing {
            &mut peer.candidate.as_mut().unwrap().1
        } else {
            peer.session.get_or_insert_with(|| dtls::Session::new(identity))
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
                self.shared.lock().note(
                    "error",
                    format!("{peer_address}: handshake reply failed: {error}"),
                );
                return;
            }
        }
        let established = session.established();
        let failure = session.error.clone().map(|reason| (session.state.name(), reason));
        let payloads = if established {
            session.take_application()
        } else {
            Vec::new()
        };
        if replacing {
            if failure.is_some() {
                peer.candidate = None;
                return;
            }
            if !established { return; }
            let replacement = peer.candidate.take().unwrap().1;
            self.shared.lock().offline(&peer.mac);
            *peer = Peer::new();
            peer.session = Some(replacement);
        }
        if let Some((state, reason)) = failure {
            // A failed session is thrown away so the AP's next attempt starts
            // from a clean ClientHello instead of a dead transcript. Tell the
            // AP, too: otherwise it waits out its own retransmission timer and
            // the bench APs took two to four minutes to come back.
            let Some(peer) = self.peers.get_mut(&peer_address) else {
                return;
            };
            let mac = peer.mac.clone();
            if !mac.is_empty() {
                self.shared.lock().offline(&mac);
            }
            let first_time = peer.last_error != reason;
            *peer = Peer::new();
            peer.last_error = reason.clone();
            if first_time {
                let mut live = self.shared.lock();
                live.counters.errors += 1;
                live.note("warn", format!("{peer_address}: DTLS {state}: {reason}"));
            }
            let _ = socket.send_to(&dtls::unknown_session_alert(), peer_address);
        }
        if payloads.is_empty() {
            return;
        }
        self.touch_peer(peer_address, |_| {});
        for payload in payloads {
            self.handle_control(socket, peer_address, &payload);
        }
        // The vendor sends one system payload per AP datagram; so does this.
        self.send_one_pending(socket, peer_address);
    }

    fn handle_control(&mut self, socket: &UdpSocket, peer_address: SocketAddr, payload: &[u8]) {
        let messages = match capwap::split_messages(payload) {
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
            let span = message.elements.iter().map(|(_, body)| body.len() + 4).sum::<usize>()
                + message.trailing
                + 16;
            self.shared.lock().tap(
                format!("msg {} {}", message.msg_type, capwap::message_name(message.msg_type)),
                span,
                &[],
                &peer_address.to_string(),
                false,
            );
            if matches!(
                message.msg_type,
                wlan::WLAN_ACK_TYPE | capwap::MSG_CONFIG_UPDATE_RESPONSE
            ) {
                let result = message.result_code();
                let peer = self.peers.get_mut(&peer_address).unwrap();
                if peer.acknowledge(message.msg_type, sequence, result) {
                    if peer.failed {
                        self.progress(
                            peer_address,
                            &format!("设备拒绝 · 序号 {sequence} · 结果码 {}", result.unwrap()),
                        );
                    } else if peer.remaining() == 0 {
                        self.progress(peer_address, "confirmed");
                    }
                }
                continue;
            }
            let reply = match message.msg_type {
                capwap::MSG_JOIN_REQUEST => {
                    let mac = join_request_mac(&message).unwrap_or_default();
                    if !mac.is_empty() {
                        let old = &self.peers[&peer_address].mac;
                        let mut live = self.shared.lock();
                        if !old.is_empty() && old != &mac { live.offline(old); }
                        live.offline(&mac);
                        live.ap(&mac).joins += 1;
                        self.peers
                            .retain(|addr, peer| *addr == peer_address || peer.mac != mac);
                    }
                    self.shared.lock().counters.join_requests += 1;
                    let label = if mac.is_empty() {
                        "an AP".to_string()
                    } else {
                        mac.clone()
                    };
                    self.touch_peer(peer_address, |peer| {
                        peer.pending = None;
                        peer.paused = None;
                        peer.queue.clear();
                        peer.radios.clear();
                        peer.steps.clear();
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
                    // The AP's own service and radio list travels here, inside
                    // the status request, not only in a WTP event: without
                    // reading it the console showed no BSS at all.
                    let _ = self.client_events(peer_address, &message);
                    self.touch_peer(peer_address, |peer| peer.state = "configuring");
                    self.status_response(sequence)
                }
                capwap::MSG_CHANGE_STATE_REQUEST if self.peers[&peer_address].state == "run" => {
                    capwap::encode_control(
                        capwap::MSG_CHANGE_STATE_RESPONSE,
                        sequence,
                        &[],
                        capwap::VENDOR_HEADER,
                        true,
                    )
                }
                capwap::MSG_CHANGE_STATE_REQUEST => {
                    let plan = self.config.plan(&self.peers[&peer_address].mac);
                    let ap_mac = self.peers[&peer_address].mac.clone();
                    let blocks = plan.system_blocks();
                    let radios = plan.radio_blocks();
                    let steps = self.with_rekey(&ap_mac, &plan, plan.service_steps());
                    let rekey = steps
                        .iter()
                        .filter(|step| matches!(step, Step::Remove { .. }))
                        .count();
                    let radio_count = radios.len();
                    let services = steps
                        .iter()
                        .filter(|step| matches!(step, Step::Add { .. }))
                        .count();
                    self.touch_peer(peer_address, |peer| {
                        peer.state = "run";
                        peer.queue = blocks.into();
                        peer.radios = radios.into();
                        peer.steps = steps;
                        peer.start_push();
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
                            format!(
                                "{peer_address}: reached Run, pushing the system burst, {radio_count} radio block(s), {services} service add(s) and {rekey} removal(s)"
                            ),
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
                    let (replies, before_result) = self.client_events(peer_address, &message);
                    {
                        let mut live = self.shared.lock();
                        live.counters.events += 1;
                    }
                    let result = push::result_code(RESULT_SUCCESS);
                    let elements = if before_result {
                        let mut block = replies;
                        block.extend(result);
                        block
                    } else {
                        let mut block = result;
                        block.extend(replies);
                        block
                    };
                    capwap::encode_control(
                        capwap::MSG_WTP_EVENT_RESPONSE,
                        sequence,
                        &elements,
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

    /// Feed the client-related private elements of a WTP Event Request.
    ///
    /// Returns the elements to answer with, and whether they must come *before*
    /// the result code: the vendor puts them first when it answers the AP's own
    /// configuration checksum, and after it for everything else.
    fn client_events(&mut self, peer_address: SocketAddr, message: &capwap::Message) -> (Vec<u8>, bool) {
        let ap_mac = self
            .peers
            .get(&peer_address)
            .map(|peer| peer.mac.clone())
            .unwrap_or_default();
        let mut replies = Vec::new();
        let mut before_result = false;
        let mut lines: Vec<String> = Vec::new();
        let mut taps: Vec<(String, usize, Vec<u8>, bool)> = Vec::new();
        for (kind, body) in &message.elements {
            if *kind != clients::EL_VENDOR {
                continue;
            }
            let Some(vendor) = clients::parse_vendor(body) else {
                continue;
            };
            taps.push((
                format!(
                    "private {} {}",
                    vendor.private_type,
                    clients::private_name(vendor.private_type)
                ),
                vendor.payload.len(),
                vendor.payload.to_vec(),
                !private_sample_safe(vendor.private_type),
            ));
            match clients::decode(vendor.private_type, vendor.payload) {
                Some(clients::Event::Associated { mac, rssi, band, trailing }) => {
                    if let Some(reply) = clients::association_reply(vendor.payload) {
                        replies.extend(wlan::vendor_element(
                            clients::PRIVATE_STA_ASSOC_RES,
                            &reply,
                            0,
                            clients::PRIVATE_STA_ASSOC_RES,
                        ));
                    }
                    self.shared.lock().client_associated(&mac, &ap_mac, rssi, band, &trailing);
                    lines.push(format!("{mac} associated at {rssi} dBm"));
                }
                Some(clients::Event::Disassociated { mac }) => {
                    self.shared.lock().departed(&mac, &ap_mac);
                    lines.push(format!("{mac} left"));
                }
                Some(clients::Event::Address { mac, ipv4 }) => {
                    self.shared.lock().client_address(&mac, &ipv4, &ap_mac);
                }
                Some(clients::Event::Statistics(records)) => {
                    let batch: Vec<(String, u8, i32, u32, String)> = records
                        .iter()
                        .map(|record| {
                            (
                                record.mac.clone(),
                                record.band,
                                record.rssi,
                                record.rate_kbps,
                                record.record.clone(),
                            )
                        })
                        .collect();
                    self.shared.lock().client_statistics(&batch, &ap_mac);
                }
                Some(clients::Event::Services(services)) => {
                    let names: Vec<String> = services
                        .iter()
                        .map(|(radio, ssid)| format!("r{radio}:{ssid}"))
                        .collect();
                    let serving_changed = self.shared.lock().ap_services(&ap_mac, &services);
                    if let Some(peer) = self.peers.get(&peer_address) {
                        if peer.state == "run" && peer.remaining() == 0 && !peer.failed && peer.total > 0 {
                            let mut expected = Vec::new();
                            for step in self.config.plan(&ap_mac).service_steps() {
        if let Step::Add { radio, service } = step {
                                    expected.push((radio, self.config.services[service].ssid.clone()));
                                }
                            }
                            expected.sort();
                            let mut observed = services.clone();
                            observed.sort();
                            if let Some(ap) = self.shared.lock().aps.get_mut(&ap_mac) {
                                if ap.confirmed_version == Some(self.config.version) {
                                    ap.push_state = if observed == expected {
                                        "verified"
                                    } else {
                                        "mismatch"
                                    }
                                    .into();
                                }
                            }
                        }
                    }
                    if serving_changed {
                        lines.push(format!("serving {}", names.join(" ")));
                    }
                }
                Some(clients::Event::RadioInfo {
                    radio,
                    mode,
                    channel,
                    power,
                }) => {
                    let _ = mode;
                    let moved = self
                        .shared
                        .lock()
                        .ap_radio(&ap_mac, radio, channel as u16, power as i32);
                    if moved {
                        lines.push(format!("radio {radio} on channel {channel} at {power} dBm"));
                    }
                }
                None => {}
            }
            if vendor.private_type == clients::PRIVATE_CONFIG_CHECKSUM {
                // The answer the AP waits for before it applies a radio block.
                replies.extend(wlan::vendor_element(
                    clients::PRIVATE_CONFIG_CHECK_RESULT,
                    &[1],
                    0,
                    0,
                ));
                before_result = true;
            }
        }
        {
            let mut live = self.shared.lock();
            for (label, size, payload, redact) in taps {
                live.tap(label, size, &payload, &ap_mac, redact);
            }
            for line in lines {
                live.note("info", format!("{ap_mac}: {line}"));
            }
        }
        (replies, before_result)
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
                self.shared
                    .lock()
                    .note("error", format!("{peer_address}: send failed: {error}"));
            }
        }
    }

    fn send_one_pending(&mut self, socket: &UdpSocket, peer_address: SocketAddr) {
        enum Next {
            System(Vec<u8>),
            Radio(Vec<u8>),
            Step(Step),
        }
        let next = {
            let Some(peer) = self.peers.get_mut(&peer_address) else {
                return;
            };
            if peer.state != "run" || peer.failed || peer.pending.is_some() || peer.remaining() == 0 {
                return;
            }
            match peer.queue.pop_front() {
                Some(block) => Next::System(block),
                None => match peer.radios.pop_front() {
                    Some(block) => Next::Radio(block),
                    None => match peer.steps.pop_front() {
                        Some(step) => Next::Step(step),
                        None => return,
                    },
                },
            }
        };
        let sequence = self
            .peers
            .get_mut(&peer_address)
            .map(|peer| peer.next_sequence())
            .unwrap_or(0);
        let band = |id:u8| if id == 2 { "5 GHz" } else { "2.4 GHz" };
        self.peers.get_mut(&peer_address).unwrap().operation = match &next {
            Next::Radio(block) => format!("{} 射频", band(block[4])),
            Next::System(block) if block.starts_with(&[0,37]) && block.len()>=12 =>
                format!("系统参数 #{}",u16::from_be_bytes([block[10],block[11]])),
            Next::System(_) => "控制器地址".into(),
            Next::Step(Step::Add{radio,service}) => format!("{} 创建 WLAN {}",band(*radio),self.config.services[*service].id),
            Next::Step(Step::Bandwidth{radio,wlan,..}) => format!("{} 限速 WLAN {wlan}",band(*radio)),
            Next::Step(Step::Extension{radio,wlan}) => format!("{} 安全参数 WLAN {wlan}",band(*radio)),
            Next::Step(Step::Remove{radio,wlan}) => format!("{} 移除 WLAN {wlan}",band(*radio)),
            Next::Step(Step::Statistics) => "终端统计上报".into(),
            Next::Step(Step::Roam) => "漫游参数".into(),
            Next::Step(Step::Led) => "状态指示灯".into(),
            Next::Step(Step::Checksum) => "配置校验".into(),
        };
        let tolerate_rejection = matches!(&next, Next::Step(Step::Remove { .. }));
        let message = match next {
            Next::System(block) | Next::Radio(block) => capwap::encode_control(
                capwap::MSG_CONFIG_UPDATE_REQUEST,
                sequence,
                &block,
                capwap::VENDOR_HEADER,
                true,
            ),
            Next::Step(Step::Add { radio, service }) => {
                let Some(entry) = self.config.services.get(service) else {
                    return;
                };
                match wlan::add_wlan_elements(entry, radio) {
                    Ok(elements) => wlan::wlan_message(sequence, &elements),
                    Err(reason) => {
                        self.peers.get_mut(&peer_address).unwrap().failed = true;
                        self.progress(peer_address, &format!("编码失败 · {reason}"));
                        return;
                    }
                }
            }
            Next::Step(Step::Bandwidth {
                radio,
                wlan,
                up,
                down,
            }) => {
                let payload = wlan::bandwidth(radio, wlan, up, down);
                let element = wlan::vendor_element(
                    wlan::PRIVATE_BANDWIDTH,
                    &payload,
                    wlan::VENDOR_FIELD,
                    wlan::PRIVATE_BANDWIDTH,
                );
                capwap::encode_control(
                    capwap::MSG_CONFIG_UPDATE_REQUEST,
                    sequence,
                    &element,
                    capwap::VENDOR_HEADER,
                    true,
                )
            }
            Next::Step(Step::Extension { radio, wlan }) => {
                let payload = wlan::extension(radio, wlan);
                let element = wlan::vendor_element(wlan::PRIVATE_EXTENSION, &payload, 0, 0);
                capwap::encode_control(
                    capwap::MSG_CONFIG_UPDATE_REQUEST,
                    sequence,
                    &element,
                    capwap::VENDOR_HEADER,
                    true,
                )
            }
            Next::Step(Step::Remove { radio, wlan }) => {
                wlan::wlan_message(sequence, &wlan::remove_wlan(radio, wlan))
            }
            Next::Step(Step::Roam) => capwap::encode_control(
                capwap::MSG_CONFIG_UPDATE_REQUEST,
                sequence,
                &roam::roaming_control(&self.config.roam),
                capwap::VENDOR_HEADER,
                true,
            ),
            Next::Step(Step::Led) => capwap::encode_control(
                capwap::MSG_CONFIG_UPDATE_REQUEST,
                sequence,
                &roam::led_op(self.config.led.enabled),
                capwap::VENDOR_HEADER,
                true,
            ),
            Next::Step(Step::Statistics) => capwap::encode_control(
                capwap::MSG_CONFIG_UPDATE_REQUEST,
                sequence,
                &telemetry::statistics_control(&self.config.statistics),
                capwap::VENDOR_HEADER,
                true,
            ),
            Next::Step(Step::Checksum) => {
                let value = match push::decode_hex(&self.config.push.checksum) {
                    Ok(value) if value.len() == 16 => value,
                    _ => return,
                };
                let element = wlan::vendor_element(wlan::PRIVATE_CHECKSUM, &value, 0, 0);
                capwap::encode_control(
                    capwap::MSG_CONFIG_UPDATE_REQUEST,
                    sequence,
                    &element,
                    capwap::VENDOR_HEADER,
                    true,
                )
            }
        };
        let expected = u32::from_be_bytes(message[8..12].try_into().unwrap()) + 1;
        self.tap_sent(peer_address, &message);
        self.send_message(socket, peer_address, &message);
        self.peers.get_mut(&peer_address).unwrap().pending = Some(Pending {
            message,
            expected,
            sent: Instant::now(),
            retries: 0,
            tolerate_rejection,
        });
        self.shared.lock().counters.configuration_updates += 1;
        self.progress(peer_address, "pushing");
    }

    /// Record the vendor privates this controller sends, so the diagnostics page
    /// shows both directions of the conversation.
    fn tap_sent(&self, peer_address: SocketAddr, message: &[u8]) {
        let taps = sent_elements(message);
        if taps.is_empty() {
            return;
        }
        let Some(mac) = self.peers.get(&peer_address).map(|peer| peer.mac.clone()) else {
            return;
        };
        let mut live = self.shared.lock();
        for (label, payload, redact) in taps {
            live.tap(label, payload.len(), &payload, &mac, redact);
        }
    }
    /// Tell every AP this session is over, so they start a fresh handshake
    /// straight away instead of retransmitting into a session that is about to
    /// disappear with this process.
    fn farewell(&mut self, socket: &UdpSocket) {
        for (address, peer) in self.peers.iter_mut() {
            if let Some(session) = peer.session.as_mut() {
                if let Some(alert) = session.close_notify() {
                    let _ = socket.send_to(&alert, *address);
                }
            }
        }
    }

    fn progress(&self, addr: SocketAddr, state: &str) {
        let peer = &self.peers[&addr];
        let detail;
        let state = if peer.failed || state.starts_with("重试") {
            detail = format!("{state} · {}",peer.operation);
            &detail
        } else {state};
        let mut live = self.shared.lock();
        if let Some(ap) = live.aps.get_mut(&peer.mac) {
            if state=="pushing" && peer.remaining()==peer.total {
                ap.confirmed_version=None;
            }
            ap.target_version = Some(self.config.version);
            ap.push_total = peer.total;
            ap.push_done = peer
                .total
                .saturating_sub(peer.remaining() + usize::from(peer.failed));
            ap.retry_id = peer.paused.as_ref().map(|(id,_)| *id);
            ap.removal_warnings = peer.removal_warnings;
            ap.push_operation = if peer.pending.is_some() || peer.failed {
                peer.operation.clone()
            } else { String::new() };
            ap.push_state = state.to_owned();
            if state == "confirmed" {
                ap.confirmed_version = Some(self.config.version);
                // Remember the content this AP now holds, which is what the
                // next push compares against to spot a service that changed.
                let bindings = self.config.plan(&peer.mac).bindings();
                ap.pushed = bindings
                    .iter()
                    .map(|(radio, wlan, signature)| ((*radio, *wlan), *signature))
                    .collect();
                // The service list the AP sent during this join describes what it
                // held before the push, but an AP only reports one per Join, so
                // throwing it away leaves the console unable to confirm anything:
                // `verified` would never be reached and the client SSID column
                // stayed blank. Keep it, stamped at its own time, and let the
                // freshness gate decide how much it is worth.
                if ap.services_seen.is_none() {
                    ap.services_seen = Some(crate::state::now());
                }
                let mut expected: Vec<(u8, String)> = self
                    .config
                    .plan(&peer.mac)
                    .service_steps()
                    .into_iter()
                    .filter_map(|step| match step {
                        step @ Step::Add { .. } => match step {
                            Step::Add { radio, service } => self
                                .config
                                .services
                                .get(service)
                                .map(|entry| (radio, entry.ssid.clone())),
                            _ => None,
                        },
                        _ => None,
                    })
                    .collect();
                expected.sort();
                let mut observed: Vec<(u8, String)> = ap
                    .radios
                    .iter()
                    .flat_map(|radio| {
                        radio
                            .bssids
                            .iter()
                            .map(move |ssid| (radio.id, ssid.clone()))
                    })
                    .collect();
                observed.sort();
                if !observed.is_empty() {
                    ap.push_state = if observed == expected { "verified" } else { "mismatch" }.into();
                }
            }
            live.touch();
        }
        if peer.failed {
            live.note("error", format!("{addr} · {state}"));
        }
    }

    fn expire(&mut self) {
        let mut live = self.shared.lock();
        live.expire_clients(CLIENT_IDLE_SECONDS);
        self.peers.retain(|_, peer| {
            if peer.candidate.as_ref().is_some_and(|(started, _)| started.elapsed() >= Duration::from_secs(15)) {
                peer.candidate = None;
            }
            if peer.last_rx.elapsed() < Duration::from_secs(120) {
                return true;
            }
            if !peer.mac.is_empty() {
                live.offline(&peer.mac);
            }
            false
        });
    }

    /// Move one client off an access point that carries more than the threshold.
    ///
    /// A controller cannot steer a station: it can only let go of it (private
    /// 90) and hope it picks a quieter AP. So this is deliberately conservative
    /// — only when balancing is switched on, only the weakest client of the
    /// busiest AP, only below the configured RSSI, only if another AP is less
    /// loaded, and never the same client twice inside the blacklist window.
    fn balance(&mut self, socket: &UdpSocket) {
        if !self.config.balance.enabled {
            self.balance.moved.clear();
            self.balance.last = None;
            return;
        }
        if self
            .balance
            .last
            .is_some_and(|last| last.elapsed() < Duration::from_secs(10))
        {
            return;
        }
        self.balance.last = Some(Instant::now());
        let window = Duration::from_secs(u64::from(self.config.roam.blacklist_minutes.max(1)) * 60);
        self.balance.moved.retain(|_, at| at.elapsed() < window);
        let cooled: std::collections::HashSet<String> =
            self.balance.moved.keys().cloned().collect();

        let threshold = self.config.balance.user_threshold.max(1);
        let floor = i32::from(self.config.balance.rssi_threshold_dbm);
        let Some((mac, ap_mac, band, load)) = self.pick_move(threshold, floor, &cooled) else {
            return;
        };
        self.balance.moved.insert(mac.clone(), Instant::now());
        self.shared.lock().note(
            "info",
            format!(
                "负载均衡：{ap_mac} 有 {load} 台终端（门限 {threshold}），让 {mac} 重新关联到更空闲的 AP"
            ),
        );
        self.kick(socket, &mac, &ap_mac, band);
    }

    /// Which client, if any, to ask to move. Split out from `balance` so the
    /// decision is testable without a socket.
    fn pick_move(
        &self,
        threshold: u32,
        floor: i32,
        cooled: &std::collections::HashSet<String>,
    ) -> Option<(String, String, u8, u32)> {
        let live = self.shared.lock();
        let running: Vec<(&str, u32)> = live
            .aps
            .values()
            .filter(|ap| ap.state == "running")
            .map(|ap| (ap.mac.as_str(), ap.clients))
            .collect();
        let (ap_mac, load) = running
            .iter()
            .filter(|(_, count)| *count > threshold)
            .max_by_key(|(_, count)| *count)
            .map(|(mac, count)| (mac.to_string(), *count))?;
        if !running
            .iter()
            .any(|(mac, count)| *mac != ap_mac && *count < load)
        {
            return None;
        }
        let (mac, band) = live
            .clients
            .values()
            .filter(|client| {
                // Only a client with a decent signal is worth moving: a weak
                // one would re-associate to the same AP. Among those, take the
                // weakest, which is the one most likely to benefit.
                client.ap_mac == ap_mac && client.rssi >= floor && !cooled.contains(&client.mac)
            })
            .min_by_key(|client| client.rssi)
            .map(|client| (client.mac.clone(), client.band.clone()))?;
        let band = if band == "5G" { 2 } else { 1 };
        Some((mac, ap_mac, band, load))
    }

    fn maintain(&mut self, socket: &UdpSocket) {
        self.expire();
        self.balance(socket);
        let active: Vec<_> = self
            .peers
            .iter()
            .filter(|(_, p)| p.state == "run" && !p.failed)
            .map(|(addr, _)| *addr)
            .collect();
        for addr in active {
            let peer = self.peers.get_mut(&addr).unwrap();
            let Some(task) = peer.pending.as_mut() else {
                self.send_one_pending(socket, addr);
                continue;
            };
            if task.sent.elapsed() < Duration::from_secs(2) {
                continue;
            }
            if task.retries >= 3 {
                let seq = task.message[12];
                peer.pause();
                self.progress(addr, &format!("应答超时 · 序号 {seq}"));
                continue;
            }
            task.retries += 1;
            task.sent = Instant::now();
            let msg = task.message.clone();
            let retries = task.retries;
            self.send_message(socket, addr, &msg);
            self.progress(addr, &format!("重试 {retries}/3"));
        }
    }

    fn touch_peer<F: FnOnce(&mut Peer)>(&mut self, address: SocketAddr, change: F) {
        let peer = self.peers.entry(address).or_insert_with(Peer::new);
        change(peer);
        peer.last_rx = Instant::now();
        let mac = peer.mac.clone();
        let state = peer.state;
        let mut live = self.shared.lock();
        if mac.is_empty() {
            live.touch();
        } else {
            let entry = live.ap(&mac);
            entry.ip = address.ip().to_string();
            entry.state = if state == "run" {
                "running".to_string()
            } else {
                state.to_string()
            };
            if state == "joined" {
                entry.push_state.clear();
                entry.target_version = None;
                entry.confirmed_version = None;
                entry.push_total = 0;
                entry.push_done = 0;
            }
            live.touch();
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

#[cfg(test)]
mod delivery_tests {
    use super::*;

    #[test]
    fn the_recorded_system_blocks_decode_into_outbound_taps() {
        let mut named = 0;
        for block in push::recorded_system() {
            let message = capwap::encode_control(
                capwap::MSG_CONFIG_UPDATE_REQUEST,
                3,
                block,
                capwap::VENDOR_HEADER,
                true,
            );
            let taps = sent_elements(&message);
            assert!(!taps.is_empty());
            named += taps.iter().filter(|(l, _, _)| l.starts_with("下发 private")).count();
        }
        assert!(named >= 10, "only {named} named privates");
    }

    #[test]
    fn a_security_element_never_keeps_its_payload_sample() {
        let block = wlan::vendor_element(99, b"Synthetic-Fixture-Key-0001", 0, 0);
        let message =
            capwap::encode_control(capwap::MSG_CONFIG_UPDATE_REQUEST, 4, &block, capwap::VENDOR_HEADER, true);
        let taps = sent_elements(&message);
        assert_eq!(taps.len(), 1);
        assert!(taps[0].2, "private 99 must be redacted");
        let checksum = wlan::vendor_element(65, &[7; 16], 0, 0);
        let message =
            capwap::encode_control(capwap::MSG_CONFIG_UPDATE_REQUEST, 5, &checksum, capwap::VENDOR_HEADER, true);
        assert!(!sent_elements(&message)[0].2);
    }

    #[test]
    fn every_outbound_element_is_tapped_with_its_private_name() {
        let mut block = wlan::vendor_element(65, &[7; 16], 0, 0);
        block.extend_from_slice(&capwap::encode_element(38, &[0, 4, 0, 6]));
        let message =
            capwap::encode_control(capwap::MSG_CONFIG_UPDATE_REQUEST, 4, &block, capwap::VENDOR_HEADER, true);
        let taps = sent_elements(&message);
        assert_eq!(taps.len(), 2);
        assert_eq!(taps[0].0, "下发 private 65 config_checksum · 16B");
        assert_eq!(taps[0].1, vec![7; 16]);
        assert_eq!(taps[1].0, "下发 element 38");
        assert_eq!(taps[1].1, vec![0, 4, 0, 6]);
        let quiet =
            capwap::encode_control(capwap::MSG_ECHO_RESPONSE, 4, &[], capwap::VENDOR_HEADER, true);
        assert!(sent_elements(&quiet).is_empty());
    }

    #[test]
    fn resume_is_single_use_and_rejects_old_ack() {
        let mut peer = Peer::new();
        peer.sequence=7;
        peer.pending = Some(Pending{message:vec![7;16],expected:8,sent:Instant::now(),retries:3,tolerate_rejection:false});
        peer.steps.push_back(Step::Checksum);
        assert!(peer.acknowledge(8,7,Some(5)));
        let token=peer.paused.as_ref().unwrap().0;
        assert!(peer.resume(token+1).is_err());
        assert_eq!(peer.resume(token).unwrap()[12],8);
        assert!(peer.resume(token).is_err());
        assert!(!peer.acknowledge(8,7,Some(0)));
        assert_eq!(peer.remaining(),2);
        assert!(peer.acknowledge(8,8,Some(0)));
        assert_eq!(peer.remaining(),1);
    }

    #[test]
    fn only_a_matching_result_completes_the_step() {
        let mut peer = Peer::new();
        peer.pending = Some(Pending {
            message: vec![3; 16],
            expected: 8,
            sent: Instant::now(),
            retries: 0,
            tolerate_rejection: false,
        });
        assert!(!peer.acknowledge(8, 3, None));
        assert!(!peer.acknowledge(8, 2, Some(0)));
        assert!(!peer.acknowledge(wlan::WLAN_ACK_TYPE, 3, Some(0)));
        assert!(peer.acknowledge(8, 3, Some(0)));
        assert!(!peer.acknowledge(8, 3, Some(0)));
        assert_eq!(peer.remaining(), 0);
        peer.pending = Some(Pending {
            message: vec![4; 16],
            expected: wlan::WLAN_ACK_TYPE,
            sent: Instant::now(),
            retries: 0,
            tolerate_rejection: false,
        });
        assert!(peer.acknowledge(wlan::WLAN_ACK_TYPE, 4, Some(5)));
        assert!(peer.failed);
    }

    #[test]
    fn a_removal_the_ap_refuses_does_not_stop_the_push() {
        // Sweeping the ids another controller left behind is answered with a
        // non-zero result for every id the AP does not hold; the rest of the
        // configuration still has to be pushed.
        let mut peer = Peer::new();
        peer.pending = Some(Pending {
            message: vec![5; 16],
            expected: wlan::WLAN_ACK_TYPE,
            sent: Instant::now(),
            retries: 0,
            tolerate_rejection: true,
        });
        assert!(peer.acknowledge(wlan::WLAN_ACK_TYPE, 5, Some(3)));
        assert!(!peer.failed);
    }

    #[test]
    fn enqueue_is_not_application() {
        let (tx, _rx) = sync_channel(1);
        let h = EngineHandle {
            commands: Some(tx),
            applied: Default::default(),
        };
        h.apply(Config::default(), true).unwrap();
        assert_eq!(h.applied_version(), None);
        assert!(h.apply(Config::default(), true).is_err());
    }

    #[test]
    fn a_delayed_admin_change_still_carries_skipped_wireless_work() {
        let mut wireless = Config::default();
        wireless.version = 2;
        wireless.services[0].ssid = "Synthetic-Skipped-Wireless".into();
        let mut admin = wireless.clone();
        admin.version = 3;
        admin.ac.http_port = 18099;

        // The engine only ever received the default revision: the administrative
        // save must not mark the skipped wireless revision applied.
        let mut engine = Engine {
            shared: Shared::default(),
            config: Config::default(),
            identity: None,
            templates: push::Templates::default(),
            peers: HashMap::new(),
            balance: BalanceState::default(),
        };
        let version = Mutex::new(None);
        assert!(engine.adopt(admin.clone(), false, &version));
        assert_eq!(*version.lock().unwrap(), Some(3));

        // Once the wireless revision is effective, a later administrative-only
        // revision is local and must not push again.
        let mut engine = Engine {
            shared: Shared::default(),
            config: wireless.clone(),
            identity: None,
            templates: push::Templates::default(),
            peers: HashMap::new(),
            balance: BalanceState::default(),
        };
        assert!(!engine.adopt(admin, false, &version));
    }

    #[test]
    fn a_manual_resync_of_the_same_revision_requests_work() {
        let wireless = Config::default();
        assert!(wire_work_required(&wireless, &wireless, true));
        assert!(!wire_work_required(&wireless, &wireless, false));

        let mut admin = wireless.clone();
        admin.ac.http_port = 18099;
        assert!(!wire_work_required(&wireless, &admin, false));
        assert!(wire_work_required(&wireless, &admin, true));
    }

    #[test]
    fn a_paused_consumer_resumes_and_carries_the_skipped_wireless_work() {
        let (handle, rx) = EngineHandle::test_channel(1);
        let initial = Config::default();
        handle.apply(initial.clone(), false).unwrap();
        let mut wireless = initial.clone();
        wireless.version = 2;
        wireless.services[0].ssid = "Synthetic-Paused-Wireless".into();
        assert!(handle.apply(wireless.clone(), true).is_err());
        assert!(matches!(rx.recv().unwrap(), Command::Apply { .. }));

        let mut admin = wireless.clone();
        admin.version = 3;
        admin.ac.http_port = 18099;
        handle.apply(admin, false).unwrap();
        let command = rx.recv().unwrap();
        let Command::Apply { config, push } = command else {
            panic!("expected an apply command");
        };
        let mut engine = Engine {
            shared: Shared::default(),
            config: initial,
            identity: None,
            templates: push::Templates::default(),
            peers: HashMap::new(),
            balance: BalanceState::default(),
        };
        let version = Mutex::new(None);
        assert!(engine.adopt(*config, push, &version));
        assert_eq!(*version.lock().unwrap(), Some(3));
    }

    #[test]
    fn a_disabled_engine_marks_a_save_applied_without_a_socket() {
        let handle = EngineHandle::disabled();
        let mut config = Config::default();
        config.version = 9;
        handle.apply(config, false).unwrap();
        assert_eq!(handle.applied_version(), Some(9));
        assert!(handle.restart().is_err());
    }

    #[test]
    fn retired_bindings_are_removed_and_radio_steps_count() {
        let mut config = Config::default();
        config.services.clear();
        config.retired = vec![(1, 1), (2, 1)];
        let engine = Engine {
            config,
            shared: Shared::default(),
            peers: HashMap::new(),
            identity: None,
            templates: Default::default(),
            balance: Default::default(),
        };
        let mut peer = Peer::new();
        peer.steps = engine.config.plan("").service_steps();
        assert!(matches!(
            peer.steps.front(),
            Some(Step::Remove { radio: 1, wlan: 1 })
        ));
        peer.radios = engine.config.plan("").radio_blocks().into();
        peer.start_push();
        assert_eq!(peer.total, 7, "two removals, two radio blocks, statistics, LED and a checksum");
    }

    #[test]
    fn a_close_notify_is_a_plaintext_alert_before_the_handshake() {        let alert = dtls::unknown_session_alert();
        assert_eq!(alert[0], 21, "content type: alert");
        assert_eq!(&alert[1..3], &[0xFE, 0xFF], "DTLS 1.0");
        assert_eq!(&alert[3..5], &[0, 0], "epoch 0, so the AP can read it");
        assert_eq!(&alert[11..], &[0, 2, 1, 0], "warning, close_notify");    }

    #[test]
    fn a_service_whose_content_changed_is_removed_before_it_is_added() {
        let mut config = Config::default();
        config.services = vec![crate::config::Service {
            id: 1,
            ssid: "OpenAC-Guest".to_string(),
            security: crate::config::SecurityMode::Open,
            band_2g: true,
            band_5g: true,
            ..Default::default()
        }];
        let engine = Engine {
            config,
            shared: Shared::default(),
            peers: HashMap::new(),
            identity: None,
            templates: Default::default(),
            balance: Default::default(),
        };
        let plan = engine.config.plan("");
        let steps = plan.service_steps();
        assert_eq!(
            steps
                .iter()
                .position(|step| matches!(step, Step::Add { .. }))
                .expect("an add"),
            0,
            "the plan itself starts with an add; the removals are inserted"
        );

        // Nothing is known about this AP yet: the first push clears every id
        // the previous controller may have left behind, then adds.
        let fresh = insert_rekeys(
            &Default::default(),
            &plan.bindings(),
            &engine.config.services,
            &plan.radios,
            steps.clone(),
        );
        assert_eq!(fresh.iter().filter(|step| matches!(step, Step::Remove { .. })).count(), 8);
        assert!(matches!(fresh[0], Step::Remove { radio: 1, wlan: 0 }));
        let first_add = fresh
            .iter()
            .position(|step| matches!(step, Step::Add { .. }))
            .expect("an add");
        assert!(fresh
            .iter()
            .take(first_add)
            .all(|step| matches!(step, Step::Remove { .. })));

        // Same content: no removal beyond the sweep that only runs on the first
        // push of a session.
        let pushed = plan
            .bindings()
            .into_iter()
            .map(|(radio, wlan, signature)| ((radio, wlan), signature))
            .collect();
        let same = insert_rekeys(
            &pushed,
            &plan.bindings(),
            &engine.config.services,
            &plan.radios,
            steps.clone(),
        );
        assert_eq!(same.iter().filter(|step| matches!(step, Step::Remove { .. })).count(), 0);

        // The SSID changed under the same id: the old BSS has to go first.
        let mut renamed = engine.config.clone();
        renamed.services[0].ssid = "OpenAC-Inner".to_string();
        let plan = renamed.plan("");
        let rekeyed = insert_rekeys(
            &pushed,
            &plan.bindings(),
            &renamed.services,
            &plan.radios,
            plan.service_steps(),
        );
        let removed = rekeyed
            .iter()
            .filter(|step| matches!(step, Step::Remove { .. }))
            .count();
        assert_eq!(removed, 2, "one removal per radio, not per add");
        let first = rekeyed.iter().position(|step| matches!(step, Step::Remove { .. })).unwrap();
        let add = rekeyed.iter().position(|step| matches!(step, Step::Add { .. })).unwrap();
        assert!(first < add, "the removal has to precede the add");
        assert!(matches!(rekeyed[first], Step::Remove { radio: 1, wlan: 1 }));
        for (index, step) in rekeyed.iter().enumerate() {
            if let Step::Add { radio, .. } = step {
                assert!(
                    rekeyed
                        .iter()
                        .take(index)
                        .any(|step| matches!(step, Step::Remove { radio: r, wlan: 1 } if r == radio)),
                    "the removal for radio {radio} has to precede its add"
                );
            }
        }
    }

    /// Two APs, one loaded and one idle, with three clients on the loaded one.
    fn engine_with_load() -> Engine {
        let engine = Engine {
            config: Config::default(),
            shared: Shared::default(),
            peers: HashMap::new(),
            identity: None,
            templates: Default::default(),
            balance: Default::default(),
        };
        {
            let mut live = engine.shared.lock();
            for mac in ["74:39:89:ff:b8:ca", "74:39:89:ff:c1:ac"] {
                live.ap(mac).state = "running".to_string();
            }
            live.client_associated("aa:00:00:00:00:01", "74:39:89:ff:b8:ca", -60, Some(1), &[]);
            live.client_associated("aa:00:00:00:00:02", "74:39:89:ff:b8:ca", -80, Some(1), &[]);
            live.client_associated("aa:00:00:00:00:03", "74:39:89:ff:b8:ca", -55, Some(1), &[]);
            live.client_associated("bb:00:00:00:00:01", "74:39:89:ff:c1:ac", -50, Some(1), &[]);
        }
        engine
    }

    #[test]
    fn balancing_moves_the_weakest_client_of_the_busiest_access_point() {
        let engine = engine_with_load();
        let cooled = std::collections::HashSet::new();
        let choice = engine.pick_move(2, -70, &cooled).expect("a move");
        // The -80 client is below the signal floor (moving it would not help),
        // so the weakest eligible one is the -60.
        assert_eq!(choice.0, "aa:00:00:00:00:01");
        assert_eq!(choice.1, "74:39:89:ff:b8:ca");
        assert_eq!(choice.2, 1, "band code for 2.4 GHz");
        assert_eq!(choice.3, 3, "its load");
    }

    #[test]
    fn balancing_leaves_a_client_alone_inside_the_blacklist_and_below_the_floor() {
        let engine = engine_with_load();
        let mut cooled = std::collections::HashSet::new();
        cooled.insert("aa:00:00:00:00:01".to_string());
        let choice = engine.pick_move(2, -70, &cooled).expect("the next one");
        assert_eq!(choice.0, "aa:00:00:00:00:03", "-55 is the only eligible one left");
        // A stricter floor admits nobody: everything on the loaded AP is weaker.
        assert!(engine.pick_move(2, -50, &cooled).is_none());
    }

    #[test]
    fn balancing_does_nothing_when_every_access_point_is_equal() {
        let engine = engine_with_load();
        // Both APs under the threshold: no move. And when the busiest one has no
        // quieter neighbour, the move is refused too.
        assert!(engine.pick_move(10, -95, &std::collections::HashSet::new()).is_none());
        let engine = Engine {
            config: Config::default(),
            shared: Shared::default(),
            peers: HashMap::new(),
            identity: None,
            templates: Default::default(),
            balance: Default::default(),
        };
        {
            let mut live = engine.shared.lock();
            live.ap("74:39:89:ff:b8:ca").state = "running".to_string();
            for index in 1..=4 {
                live.client_associated(
                    &format!("aa:00:00:00:00:0{index}"),
                    "74:39:89:ff:b8:ca",
                    -60,
                    Some(1),
                    &[],
                );
            }
        }
        assert!(engine.pick_move(2, -70, &std::collections::HashSet::new()).is_none());
    }
}

#[test]
fn idle_peer_expires_without_events() {
    let mut engine = Engine {
        config: Config::default(),
        shared: Shared::default(),
        peers: HashMap::new(),
        identity: None,
        templates: Default::default(),
        balance: Default::default(),
    };
    let addr = "127.0.0.1:5246".parse().unwrap();
    let mut peer = Peer::new();
    peer.mac = "test".to_owned();
    peer.last_rx = Instant::now() - Duration::from_secs(121);
    engine.shared.lock().ap("test");
    engine.peers.insert(addr, peer);
    engine.expire();
    assert!(engine.peers.is_empty());
    assert_eq!(engine.shared.lock().aps["test"].state, "offline");
}

#[test]
fn scoped_wlans_and_radio_blocks_follow_group_changes() {
    let mut cfg: Config = serde_json::from_value(serde_json::json!({
        "groups":[{"name":"quiet","policy":{"services":[],"radios":[{"id":1,"channel":11}]}}],
        "devices":[{"mac":"02:00:00:00:00:01","group":"quiet"}]
    })).unwrap();
    cfg.ac.ipv4 = "192.0.2.3".into();
    let mac = "02:00:00:00:00:01";
    let plan = cfg.plan(mac);
    let steps = plan.service_steps();
    assert_eq!(steps.iter().filter(|s| matches!(s, Step::Statistics)).count(), 1);
    assert!(!plan.system_blocks().iter().any(|b| b.starts_with(&[0,37]) && b.get(10..12)==Some(&[0,85])));
    assert_eq!(steps.iter().filter(|s| matches!(s, Step::Remove { .. })).count(), 2);
    assert!(!steps.iter().any(|s| matches!(s, Step::Add { .. })));
    assert_ne!(plan.radio_blocks(), cfg.plan("").radio_blocks());
    assert_eq!(&plan.system_blocks()[1][4..8], &[192, 0, 2, 3]);
    cfg.devices[0].policy.services = Some(vec![cfg.services[0].id]);
    assert!(cfg.plan(mac).service_steps().iter().any(|s| matches!(s, Step::Add { .. })));
    cfg.devices.clear();
    assert_eq!(cfg.plan(mac).radio_blocks(),cfg.plan("").radio_blocks());
}
