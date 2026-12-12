//! What the controller knows right now: the APs that have talked to it, the
//! clients they reported, counters and a short log. The console reads this; the
//! wire engine is the only writer.

use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub const LOG_LINES: usize = 400;

#[derive(Clone, Debug, Default, Serialize)]
pub struct ApRadio {
    pub id: u8,
    pub band: String,
    pub channel: u16,
    pub width_mhz: u16,
    pub power_dbm: i32,
    pub clients: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_load: Option<u32>,
    pub bssids: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AccessPoint {
    pub mac: String,
    pub ip: String,
    pub name: String,
    pub model: String,
    /// discovering / joined / configured / running
    pub state: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub running_since: Option<u64>,
    pub radios: Vec<ApRadio>,
    pub clients: u32,
    pub push_state: String,
    pub firmware: String,
}

impl AccessPoint {
    pub fn new(mac: String) -> AccessPoint {
        let now = now();
        AccessPoint {
            mac,
            ip: String::new(),
            name: String::new(),
            model: String::new(),
            state: "discovering".to_string(),
            first_seen: now,
            last_seen: now,
            running_since: None,
            radios: Vec::new(),
            clients: 0,
            push_state: String::new(),
            firmware: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Client {
    pub mac: String,
    pub ip: String,
    pub ssid: String,
    pub ap_mac: String,
    pub band: String,
    pub rssi: i32,
    pub rx_kbps: u32,
    pub tx_kbps: u32,
    pub online_s: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Counters {
    pub discovery_requests: u64,
    pub join_requests: u64,
    pub configuration_updates: u64,
    pub events: u64,
    pub errors: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct EngineState {
    pub running: bool,
    /// `starting`, `listening`, `error`
    pub phase: String,
    pub message: String,
    pub bind: String,
    pub started: u64,
}

impl Default for EngineState {
    fn default() -> Self {
        EngineState {
            running: false,
            phase: "stopped".to_string(),
            message: String::new(),
            bind: String::new(),
            started: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct LogLine {
    pub at: u64,
    pub level: String,
    pub text: String,
}

#[derive(Default)]
pub struct Live {
    pub revision: u64,
    pub engine: EngineState,
    pub aps: BTreeMap<String, AccessPoint>,
    pub clients: BTreeMap<String, Client>,
    pub counters: Counters,
    pub log: Vec<LogLine>,
}

impl Live {
    pub fn touch(&mut self) {
        self.revision += 1;
    }

    pub fn note(&mut self, level: &str, text: impl Into<String>) {
        self.log.push(LogLine { at: now(), level: level.to_string(), text: text.into() });
        if self.log.len() > LOG_LINES {
            let drop = self.log.len() - LOG_LINES;
            self.log.drain(0..drop);
        }
        self.touch();
    }

    pub fn ap(&mut self, mac: &str) -> &mut AccessPoint {
        let entry = self
            .aps
            .entry(mac.to_string())
            .or_insert_with(|| AccessPoint::new(mac.to_string()));
        entry.last_seen = now();
        entry
    }

    pub fn forget_ap(&mut self, mac: &str) {
        self.aps.remove(mac);
        self.clients.retain(|_, client| client.ap_mac != mac);
        self.touch();
    }
}

#[derive(Clone)]
pub struct Shared {
    inner: Arc<Mutex<Live>>,
}

impl Default for Shared {
    fn default() -> Self {
        Shared { inner: Arc::new(Mutex::new(Live::default())) }
    }
}

impl Shared {
    pub fn lock(&self) -> std::sync::MutexGuard<'_, Live> {
        match self.inner.lock() {
            Ok(guard) => guard,
            // A panicking wire thread must not take the console down with it.
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub fn snapshot(&self) -> LiveSnapshot {
        let live = self.lock();
        LiveSnapshot {
            revision: live.revision,
            engine: live.engine.clone(),
            aps: live.aps.values().cloned().collect(),
            clients: live.clients.values().cloned().collect(),
            counters: live.counters.clone(),
            log: live.log.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct LiveSnapshot {
    pub revision: u64,
    pub engine: EngineState,
    pub aps: Vec<AccessPoint>,
    pub clients: Vec<Client>,
    pub counters: Counters,
    pub log: Vec<LogLine>,
}

/// Seconds since the epoch, which is what every timestamp in the API uses.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}
