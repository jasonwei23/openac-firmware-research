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
    pub joins: u64,
    pub running_since: Option<u64>,
    pub radios: Vec<ApRadio>,
    pub services_seen: Option<u64>,
    pub clients: u32,
    pub push_state: String,
    pub target_version: Option<u64>,
    pub confirmed_version: Option<u64>,
    pub retry_id: Option<u64>,
    pub push_operation: String,
    pub removal_warnings: u32,
    pub push_total: usize,
    pub push_done: usize,
    pub firmware: String,
    /// What this AP was last given, per (radio, wlan id). An AP that already
    /// holds an id does not re-key it in place, so a changed signature has to
    /// be turned into a removal before the next add. Runtime only.
    #[serde(skip)]
    pub pushed: BTreeMap<(u8, u8), u64>,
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
            joins: 0,
            running_since: None,
            radios: Vec::new(),
            services_seen: None,
            clients: 0,
            push_state: String::new(),
            target_version: None,
            confirmed_version: None,
            retry_id: None,
            push_operation: String::new(),
            removal_warnings: 0,
            push_total: 0,
            push_done: 0,
            firmware: String::new(),
            pushed: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Client {
    pub mac: String,
    pub ip: String,
    pub ssid: String,
    pub ssid_inferred: bool,
    pub ap_mac: String,
    pub band: String,
    pub rssi: i32,
    /// The rate the AP negotiated with this client, kbit/s.
    pub rate_kbps: u32,
    pub rx_kbps: u32,
    pub tx_kbps: u32,
    pub online_s: u64,
    pub roams: u64,
    /// The 38-byte client-table record this AP last sent, in hex. Only the MAC,
    /// the band and the RSSI are settled; the rest is kept so the console can
    /// show it while the traffic counters are being identified.
    pub stats: String,
    /// The bytes an association report carried after the RSSI, in hex. They are
    /// the only candidate for the SSID the client joined, so the console shows
    /// them until that is settled.
    pub report: String,
    #[serde(skip)]
    pub last_seen: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Counters {
    pub unmatched_dtls: u64,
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

/// One kind of message an AP sent, counted. The console shows this as a
/// diagnostic: it is how "does the AP ever send private 82?" gets answered
/// without a packet capture, because the traffic itself is inside DTLS.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Tap {
    pub count: u64,
    pub bytes: u64,
    pub last_len: usize,
    pub last_hex: String,
    /// True when the payload was withheld because it may carry a credential.
    pub redacted: bool,
    pub last_at: u64,
    pub from: String,
}

#[derive(Default)]
pub struct Live {
    pub history: Option<crate::history::History>,
    pub revision: u64,
    pub engine: EngineState,
    pub aps: BTreeMap<String, AccessPoint>,
    pub clients: BTreeMap<String, Client>,
    pub counters: Counters,
    pub log: Vec<LogLine>,
    /// CAPWAP messages and vendor private types seen from the APs, keyed by a
    /// readable label.
    pub wire: BTreeMap<String, Tap>,
}

impl Live {
    pub fn touch(&mut self) {
        self.revision += 1;
    }

    fn record_change(&self, mac: &str, previous: Option<&str>, source: &str) {
        let (Some(h), Some(c)) = (&self.history, self.clients.get(mac)) else {
            return;
        };
        match previous {
            None => h.station("join", c, source),
            Some(old) if old != c.ap_mac => h.station("roam", c, &format!("从 {old} 切换")),
            _ => {}
        }
    }

    fn drop_ap_clients(&mut self, mac: &str, reason: &str) {
        self.clients.retain(|_, c| {
            if c.ap_mac != mac {
                return true;
            }
            if let Some(h) = &self.history {
                h.station("leave", c, reason);
            }
            false
        });
    }

    /// Record one message an AP sent. Kept cheap: a counter, a size, and the
    /// first 64 bytes of the last payload, so the console can show the shape of
    /// a message nobody has decoded yet.
    pub fn tap(&mut self, label: String, size: usize, payload: &[u8], from: &str, redact: bool) {
        let entry = self.wire.entry(label).or_default();
        entry.count += 1;
        entry.bytes += size as u64;
        entry.last_len = size;
        entry.last_hex = if redact {
            String::new()
        } else {
            payload.iter().take(64).map(|byte| format!("{byte:02x}")).collect()
        };
        entry.redacted = redact;
        entry.last_at = now();
        entry.from = from.to_string();
    }

    /// A client associated to `ap_mac`; the SSID is not in the report.
    pub fn client_associated(
        &mut self,
        mac: &str,
        ap_mac: &str,
        rssi: i32,
        band: Option<u8>,
        report: &[u8],
    ) {
        let now = now();
        let previous = self.clients.get(mac).map(|c| c.ap_mac.clone());
        let band_name = match band {
            Some(1) => "2.4G".to_string(),
            Some(2) => "5G".to_string(),
            _ => String::new(),
        };
        let entry = self
            .clients
            .entry(mac.to_string())
            .or_insert_with(|| Client {
                mac: mac.to_string(),
                ip: String::new(),
                ssid: String::new(),
                ssid_inferred: false,
                ap_mac: ap_mac.to_string(),
                band: band_name.clone(),
                rssi,
                rate_kbps: 0,
                rx_kbps: 0,
                tx_kbps: 0,
                online_s: now,
                roams: 0,
                stats: String::new(),
                report: String::new(),
                last_seen: now,
            });
        if entry.ap_mac != ap_mac {
            entry.roams += 1;
            entry.band.clear();
            entry.rate_kbps = 0;
            entry.ip.clear();
            entry.ap_mac = ap_mac.to_string();
        }
        entry.rssi = rssi;
        if !band_name.is_empty() {
            entry.band = band_name;
        }
        entry.report = report.iter().map(|byte| format!("{byte:02x}")).collect();
        entry.last_seen = now;
        self.record_change(mac, previous.as_deref(), "关联上报");
        self.refresh_client_counts();
        self.touch();
    }

    pub fn departed(&mut self, mac: &str, ap: &str) {
        if self.clients.get(mac).is_some_and(|c| c.ap_mac == ap) {
            self.client_removed(mac);
        }
    }

    pub fn offline(&mut self, mac: &str) {
        if let Some(ap) = self.aps.get_mut(mac) {
            ap.state = "offline".into();
            ap.running_since = None;
            ap.radios.clear();
            ap.services_seen = None;
            ap.pushed.clear();
            ap.confirmed_version = None;
            ap.push_done = 0;
            ap.retry_id = None;
            ap.push_operation.clear();
            ap.removal_warnings = 0;
            ap.push_total = 0;
            ap.push_state = "offline".into();
            self.drop_ap_clients(mac, "AP 离线");
            self.refresh_client_counts();
            self.touch();
        }
    }

    pub fn client_removed(&mut self, mac: &str) {
        if let Some(c) = self.clients.remove(mac) {
            if let Some(h) = &self.history {
                h.station("leave", &c, "终端离开");
            }
            self.refresh_client_counts();
            self.touch();
        }
    }

    pub fn client_address(&mut self, mac: &str, ipv4: &str, ap: &str) {
        if let Some(entry) = self.clients.get_mut(mac).filter(|c| c.ap_mac == ap) {
            entry.ip = ipv4.to_string();
            entry.last_seen = now();
            self.touch();
        }
    }

    /// A batch of records from the AP's own client table: refreshed RSSI, even
    /// for a client that is not re-associating.
    pub fn client_statistics(&mut self, records: &[(String, u8, i32, u32, String)], ap_mac: &str) {
        let mut changed = false;
        let now = now();
        for (mac, band, rssi, rate, record) in records {
            let previous = self.clients.get(mac).map(|c| c.ap_mac.clone());
            if previous.is_none() {
                self.clients.insert(
                    mac.clone(),
                    Client {
                        mac: mac.clone(),
                        ip: String::new(),
                        ssid: String::new(),
                        ssid_inferred: false,
                        ap_mac: ap_mac.to_string(),
                        band: String::new(),
                        rssi: *rssi,
                        rate_kbps: 0,
                        rx_kbps: 0,
                        tx_kbps: 0,
                        online_s: now,
                        roams: 0,
                        stats: record.clone(),
                        report: String::new(),
                        last_seen: now,
                    },
                );
            }
            if let Some(entry) = self.clients.get_mut(mac) {
                if entry.ap_mac != ap_mac && now.saturating_sub(entry.last_seen) < 15 {
                    continue;
                }
                entry.rssi = *rssi;
                if entry.ap_mac != ap_mac {
                    entry.roams += 1;
                    entry.band.clear();
                    entry.ip.clear();
                    entry.ap_mac = ap_mac.to_string();
                }
                entry.last_seen = now;
                entry.stats = record.clone();
                entry.rate_kbps = *rate;
                if *band == 1 {
                    entry.band = "2.4G".to_string();
                } else if *band == 2 {
                    entry.band = "5G".to_string();
                }
                self.record_change(mac, previous.as_deref(), "终端表首次发现");
                changed = true;
            }
        }
        if changed {
            self.refresh_client_counts();
            self.touch();
        }
    }

    /// Drop clients no AP has mentioned for `max_idle` seconds: an AP only
    /// reports a departure once, and a dropped link can lose that report.
    pub fn expire_clients(&mut self, max_idle: u64) -> Vec<String> {
        let now = now();
        let stale: Vec<String> = self
            .clients
            .values()
            .filter(|client| now.saturating_sub(client.last_seen) > max_idle)
            .map(|client| client.mac.clone())
            .collect();
        if stale.is_empty() {
            return stale;
        }
        for mac in &stale {
            if let Some(c) = self.clients.remove(mac) {
                if let Some(h) = &self.history {
                    h.station("leave", &c, "上报超时");
                }
            }
        }
        self.refresh_client_counts();
        self.touch();
        stale
    }

    fn refresh_client_counts(&mut self) {
        let mut counts: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
        let mut per_radio: std::collections::HashMap<(String, String), u32> =
            std::collections::HashMap::new();
        for client in self.clients.values() {
            *counts.entry(client.ap_mac.clone()).or_insert(0) += 1;
            *per_radio
                .entry((client.ap_mac.clone(), client.band.clone()))
                .or_insert(0) += 1;
        }
        for ap in self.aps.values_mut() {
            ap.clients = counts.get(&ap.mac).copied().unwrap_or(0);
            for radio in ap.radios.iter_mut() {
                radio.clients = per_radio
                    .get(&(ap.mac.clone(), radio.band.clone()))
                    .copied()
                    .unwrap_or(0);
            }
        }
    }

    /// The radio report an AP sends once its radios are up.
    /// Record a radio report; true when the channel or the power moved, so the
    /// caller can stay quiet while the AP keeps repeating the same numbers.
    pub fn ap_radio(&mut self, ap_mac: &str, radio_id: u8, channel: u16, power: i32) -> bool {
        let entry = self.ap(ap_mac);
        let band = if radio_id == 2 { "5G" } else { "2.4G" };
        let mut changed = true;
        match entry.radios.iter_mut().find(|radio| radio.id == radio_id) {
            Some(radio) => {
                // A radio with no BSS reports channel 0, which is a state, not
                // a channel: keep the last real one so the card stays useful.
                changed = radio.channel != channel || radio.power_dbm != power;
                if channel != 0 {
                    radio.channel = channel;
                }
                radio.power_dbm = power;
            }
            None => entry.radios.push(ApRadio {
                id: radio_id,
                band: band.to_string(),
                channel,
                width_mhz: 0,
                power_dbm: power,
                clients: 0,
                channel_load: None,
                bssids: Vec::new(),
            }),
        }
        self.refresh_client_counts();
        self.touch();
        changed
    }

    /// What an AP says it is serving, which is the closed loop on a push.
    /// Returns true when the BSS list differs from the last report.
    pub fn ap_services(&mut self, ap_mac: &str, services: &[(u8, String)]) -> bool {
        let entry = self.ap(ap_mac);
        let mut changed = entry.services_seen.replace(now()).is_none();
        for radio in entry.radios.iter_mut() {
            let bssids: Vec<String> = services
                .iter()
                .filter(|(radio_id, _)| *radio_id == radio.id)
                .map(|(_, ssid)| ssid.clone())
                .collect();
            changed |= radio.bssids != bssids;
            radio.bssids = bssids;
        }
        for (radio_id, _) in services {
            if !entry.radios.iter().any(|radio| radio.id == *radio_id) {
                entry.radios.push(ApRadio {
                    id: *radio_id,
                    band: if *radio_id == 2 {
                        "5G".to_string()
                    } else {
                        "2.4G".to_string()
                    },
                    channel: 0,
                    width_mhz: 0,
                    power_dbm: 0,
                    clients: 0,
                    channel_load: None,
                    bssids: services
                        .iter()
                        .filter(|(id, _)| id == radio_id)
                        .map(|(_, name)| name.clone())
                        .collect(),
                });
                changed = true;
            }
        }
        self.refresh_client_counts();
        self.touch();
        changed
    }

    pub fn note(&mut self, level: &str, text: impl Into<String>) {
        let text = text.into();
        if let Some(h) = &self.history {
            h.record(level, "", "", text.clone());
        }
        self.log.push(LogLine {
            at: now(),
            level: level.to_string(),
            text,
        });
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
        self.drop_ap_clients(mac, "AP 已移除");
        self.touch();
    }

    /// Synthetic state for the isolated `--no-wire --demo` instance only. It
    /// lets the browser tests exercise every progress label without an AP.
    pub fn seed_demo(&mut self) {
        let now = now();
        self.engine = EngineState {
            running: true,
            phase: "demo".to_string(),
            message: "测试模式：未绑定 UDP，仅提供界面与接口验证".to_string(),
            bind: "127.0.0.1".to_string(),
            started: now.saturating_sub(3600),
        };
        let rows: [(&str, &str, &str, &str, &str, bool, bool, Option<u64>, usize, usize); 5] = [
            (
                "02:00:00:00:00:11",
                "192.0.2.11",
                "演示-已确认",
                "running",
                "verified",
                true,
                true,
                None,
                12,
                12,
            ),
            (
                "02:00:00:00:00:12",
                "192.0.2.12",
                "演示-上报不一致",
                "running",
                "mismatch",
                true,
                true,
                None,
                12,
                12,
            ),
            (
                "02:00:00:00:00:13",
                "192.0.2.13",
                "演示-离线待同步",
                "offline",
                "offline",
                false,
                false,
                None,
                0,
                0,
            ),
            (
                "02:00:00:00:00:14",
                "192.0.2.14",
                "演示-等待应答",
                "running",
                "pushing",
                false,
                true,
                None,
                12,
                5,
            ),
            (
                "02:00:00:00:00:15",
                "192.0.2.15",
                "演示-部分失败",
                "running",
                "paused",
                false,
                true,
                Some(7),
                12,
                4,
            ),
        ];
        for (mac, ip, name, state, push_state, confirmed, target, retry, total, done) in rows {
            let ap = AccessPoint {
                mac: mac.to_string(),
                ip: ip.to_string(),
                name: name.to_string(),
                model: "TL-7AP5100HC (演示)".to_string(),
                state: state.to_string(),
                first_seen: now.saturating_sub(7200),
                last_seen: now.saturating_sub(if state == "offline" { 600 } else { 3 }),
                joins: 1,
                running_since: (state != "offline").then(|| now.saturating_sub(3600)),
                radios: vec![
                    ApRadio {
                        id: 1,
                        band: "2.4G".to_string(),
                        channel: 6,
                        width_mhz: 20,
                        power_dbm: 19,
                        clients: 0,
                        channel_load: Some(20),
                        bssids: vec!["OpenAC-Test".to_string()],
                    },
                    ApRadio {
                        id: 2,
                        band: "5G".to_string(),
                        channel: 149,
                        width_mhz: 80,
                        power_dbm: 22,
                        clients: 0,
                        channel_load: Some(12),
                        bssids: vec!["OpenAC-Test".to_string()],
                    },
                ],
                services_seen: (state != "offline").then(|| now.saturating_sub(20)),
                clients: 0,
                push_state: push_state.to_string(),
                target_version: target.then_some(1),
                confirmed_version: confirmed.then_some(1),
                retry_id: retry,
                push_operation: (push_state == "paused").then(|| "下发 private 99 security".to_string()).unwrap_or_default(),
                removal_warnings: 0,
                push_total: total,
                push_done: done,
                firmware: "demo".to_string(),
                pushed: BTreeMap::new(),
            };
            self.aps.insert(mac.to_string(), ap);
        }
        for (mac, ap, band, rssi, rate, roams) in [
            ("02:aa:00:00:00:01", "02:00:00:00:00:11", "2.4G", -52, 72200, 0),
            ("02:aa:00:00:00:02", "02:00:00:00:00:11", "5G", -61, 400000, 0),
            ("02:aa:00:00:00:03", "02:00:00:00:00:12", "5G", -78, 78000, 2),
            ("02:aa:00:00:00:04", "02:00:00:00:00:14", "2.4G", -74, 26000, 1),
        ] {
            self.clients.insert(
                mac.to_string(),
                Client {
                    mac: mac.to_string(),
                    ip: "192.0.2.100".to_string(),
                    ssid: "OpenAC-Test".to_string(),
                    ssid_inferred: true,
                    ap_mac: ap.to_string(),
                    band: band.to_string(),
                    rssi,
                    rate_kbps: rate,
                    rx_kbps: 0,
                    tx_kbps: 0,
                    online_s: now.saturating_sub(900),
                    roams,
                    stats: String::new(),
                    report: String::new(),
                    last_seen: now.saturating_sub(5),
                },
            );
        }
        self.refresh_client_counts();
        self.tap(
            "下发 private 99 security · 26B".to_string(),
            26,
            b"Synthetic-Fixture-Key-0001",
            "ac",
            true,
        );
        self.tap(
            "下发 private 65 config_checksum · 16B".to_string(),
            16,
            &[0x11; 16],
            "ac",
            false,
        );
        self.log.clear();
        self.note("info", "测试实例：演示数据已载入，未绑定 UDP");
        self.touch();
    }
}

#[derive(Clone)]
pub struct Shared {
    inner: Arc<Mutex<Live>>,
}

impl Default for Shared {
    fn default() -> Self {
        Shared {
            inner: Arc::new(Mutex::new(Live::default())),
        }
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
        // Infer only from a fresh post-confirmation report on the same AP
        // and band. Never persist guesses across roaming or policy changes.
        let timestamp = now();
        let clients = live
            .clients
            .values()
            .cloned()
            .map(|mut client| {
                if let Some(ap) = live.aps.get(&client.ap_mac) {
                    if ap.state == "running"
                        && matches!(ap.push_state.as_str(), "verified" | "mismatch")
                        && ap
                            .services_seen
                            .is_some_and(|t| timestamp.saturating_sub(t) < 300)
                    {
                        if let Some(r) = ap
                            .radios
                            .iter()
                            .find(|r| r.band == client.band && matches!(r.id, 1 | 2))
                        {
                            if let [ssid] = r.bssids.as_slice() {
                                if !ssid.is_empty() {
                                    client.ssid = ssid.clone();
                                    client.ssid_inferred = true;
                                }
                            }
                        }
                    }
                }
                client
            })
            .collect();
        LiveSnapshot {
            revision: live.revision,
            engine: live.engine.clone(),
            aps: live.aps.values().cloned().collect(),
            clients,
            counters: live.counters.clone(),
        }
    }

    /// Recent in-memory lines for the fallback viewer or `/api/log`. Cloned
    /// only when a caller asks for them, never on every status/SSE frame.
    pub fn log_tail(&self, limit: usize) -> Vec<LogLine> {
        self.lock().log.iter().rev().take(limit).cloned().collect()
    }

    pub fn log_meta(&self) -> (usize, u64) {
        let live = self.lock();
        (live.log.len(), live.log.last().map_or(0, |line| line.at))
    }

    pub fn wire_entries(&self) -> Vec<(String, Tap)> {
        self.lock().wire.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct LiveSnapshot {
    pub revision: u64,
    pub engine: EngineState,
    pub aps: Vec<AccessPoint>,
    pub clients: Vec<Client>,
    pub counters: Counters,
}

/// Seconds since the epoch, which is what every timestamp in the API uses.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live_with_two_aps() -> Live {
        let mut live = Live::default();
        for mac in ["74:39:89:ff:b8:ca", "74:39:89:ff:c1:ac"] {
            live.aps
                .insert(mac.to_string(), AccessPoint::new(mac.to_string()));
        }
        live
    }

    #[test]
    fn clients_are_counted_per_access_point_not_in_total() {
        let mut live = live_with_two_aps();
        live.ap_radio("74:39:89:ff:c1:ac", 1, 1, 17);
        live.ap_radio("74:39:89:ff:c1:ac", 2, 149, 20);
        live.client_associated("6c:05:d3:c8:0e:a1", "74:39:89:ff:c1:ac", -70, Some(1), &[]);
        live.client_associated("6c:05:d3:c8:0e:a2", "74:39:89:ff:c1:ac", -60, Some(2), &[]);
        assert_eq!(live.aps["74:39:89:ff:c1:ac"].clients, 2);
        assert_eq!(live.aps["74:39:89:ff:b8:ca"].clients, 0);
        let radios = &live.aps["74:39:89:ff:c1:ac"].radios;
        assert_eq!(radios[0].clients, 1);
        assert_eq!(radios[1].clients, 1);
        live.client_removed("6c:05:d3:c8:0e:a1");
        assert_eq!(live.aps["74:39:89:ff:c1:ac"].clients, 1);
        assert_eq!(live.aps["74:39:89:ff:c1:ac"].radios[0].clients, 0);
    }

    #[test]
    fn a_client_an_ap_stops_mentioning_is_dropped() {
        let mut live = live_with_two_aps();
        live.client_associated("6c:05:d3:c8:0e:a1", "74:39:89:ff:c1:ac", -70, Some(1), &[]);
        assert!(live.expire_clients(300).is_empty());
        live.clients.get_mut("6c:05:d3:c8:0e:a1").unwrap().last_seen = 0;
        assert_eq!(
            live.expire_clients(300),
            vec!["6c:05:d3:c8:0e:a1".to_string()]
        );
        assert!(live.clients.is_empty());
        assert_eq!(live.aps["74:39:89:ff:c1:ac"].clients, 0);
    }

    #[test]
    fn a_redacted_tap_keeps_only_metadata() {
        let mut live = Live::default();
        live.tap("private 99 security".into(), 26, b"Synthetic-Fixture-Key-0001", "ac", true);
        let tap = &live.wire["private 99 security"];
        assert!(tap.redacted);
        assert_eq!(tap.last_len, 26);
        assert!(tap.last_hex.is_empty());
        live.tap("private 65 config_checksum".into(), 16, &[7; 16], "ac", false);
        assert!(!live.wire["private 65 config_checksum"].redacted);
        assert_eq!(live.wire["private 65 config_checksum"].last_hex.len(), 32);
    }

    #[test]
    fn a_radio_report_only_counts_as_changed_when_it_moves() {
        let mut live = live_with_two_aps();
        assert!(live.ap_radio("74:39:89:ff:b8:ca", 1, 6, 19));
        assert!(!live.ap_radio("74:39:89:ff:b8:ca", 1, 6, 19));
        assert!(live.ap_radio("74:39:89:ff:b8:ca", 1, 1, 17));
        assert!(live.ap_services("74:39:89:ff:b8:ca", &[(1, "OpenAC-Guest".to_string())]));
        assert!(!live.ap_services("74:39:89:ff:b8:ca", &[(1, "OpenAC-Guest".to_string())]));
    }

    #[test]
    fn a_radio_without_a_bss_keeps_the_channel_it_had() {
        // A radio that serves nothing reports channel 0; the card should not
        // lose the channel it was tuned to.
        let mut live = live_with_two_aps();
        live.ap_radio("74:39:89:ff:b8:ca", 2, 149, 20);
        live.ap_radio("74:39:89:ff:b8:ca", 2, 0, 20);
        assert_eq!(live.aps["74:39:89:ff:b8:ca"].radios[0].channel, 149);
    }
}

#[test]
fn stats_restore_and_late_departures_do_not_break_roaming() {
    let shared = Shared::default();
    let mut live = shared.lock();
    live.client_statistics(&[("client".into(), 1, -72, 0, String::new())], "a");
    assert_eq!(live.clients.len(), 1);
    live.client_associated("client", "b", -50, Some(2), &[]);
    live.client_address("client", "192.0.2.1", "b");
    live.client_address("client", "192.0.2.2", "a");
    live.client_statistics(&[("client".into(), 1, -80, 0, String::new())], "a");
    assert_eq!(live.clients["client"].ip, "192.0.2.1");
    assert_eq!(live.clients["client"].roams, 1);
    assert_eq!(live.clients["client"].rssi, -50);
    live.departed("client", "a");
    assert_eq!(live.clients["client"].ap_mac, "b");
    live.ap("b");
    live.offline("b");
    assert!(live.clients.is_empty());
}

#[test]
fn ssid_inference_needs_one_recent_report_on_the_same_band() {
    let shared = Shared::default();
    {
        let mut live = shared.lock();
        let ap = live.ap("a");
        ap.state = "running".into();
        ap.push_state = "verified".into();
        live.client_associated("sta", "a", -52, Some(2), &[]);
        live.ap_services("a", &[(1, "Other".into()), (2, "Office".into())]);
    }
    let client = &shared.snapshot().clients[0];
    assert_eq!(client.ssid, "Office");
    assert!(client.ssid_inferred);
    shared
        .lock()
        .ap_services("a", &[(2, "Office".into()), (2, "Guest".into())]);
    assert!(shared.snapshot().clients[0].ssid.is_empty());
    shared.lock().ap_services("a", &[(2, "Office".into())]);
    shared.lock().ap("a").services_seen = Some(now() - 301);
    assert!(shared.snapshot().clients[0].ssid.is_empty());
    shared
        .lock()
        .client_associated("sta", "b", -55, Some(2), &[]);
    assert!(shared.snapshot().clients[0].ssid.is_empty());
}
