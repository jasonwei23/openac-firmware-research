//! Everything the console edits and the wire engine needs, in one file.
//!
//! The shapes follow the vendor AC's own objects (`apmng_wserv` table, the
//! `apmng_rate` object, `free_auth_list`, the two defence modules) so that the
//! payload builders can take a field straight out of `Config` and the console
//! reads like the pages it replaces. What is deliberately absent is everything
//! this project has not decoded: there is no field here that the wire engine
//! cannot turn into bytes.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::net::Ipv4Addr;
use std::path::PathBuf;

/// What a redacted export shows where a secret would otherwise be.
pub const REDACTED: &str = "***已隐去***";

pub const DEFAULT_AC_MAC: &str = "24:5a:5f:46:d4:df";
pub const DEFAULT_ADMIN: &str = "admin";
/// The highest `wlan id` an AP brings a BSS up for. Ids 0–3 are answered and
/// broadcast; ids 5 and 6 were acknowledged by nobody and produced no BSS.
pub const MAX_WLAN_ID: u8 = 3;

fn default_ac_name() -> String {
    "TL-AC100".to_string()
}

/// The radio's channel width policy. Only `auto` is accepted today: the OEM
/// form offers 20/40 MHz on 2.4 GHz and 20/40/80/160 MHz on 5 GHz, but element
/// 1028 has always carried the captured automatic selector and no mapping from
/// the OEM choice to those bytes has been verified on the air. Keeping the
/// policy explicit lets old `width_mhz` files migrate to automatic behaviour
/// without pretending a fixed width is being sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WidthPolicy {
    #[default]
    Auto,
}

impl WidthPolicy {
    pub fn label(self) -> &'static str {
        match self {
            WidthPolicy::Auto => "自动（由 AP 决定）",
        }
    }
}

fn default_control_port() -> u16 {
    5246
}

fn default_http_port() -> u16 {
    8080
}

/// One security mode, named the way the console shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityMode {
    Open,
    Wpa,
    Wpa2,
    Wpa3,
    Enterprise,
}

impl SecurityMode {
    pub fn needs_psk(self) -> bool {
        matches!(
            self,
            SecurityMode::Wpa | SecurityMode::Wpa2 | SecurityMode::Wpa3
        )
    }

    pub fn needs_radius(self) -> bool {
        matches!(self, SecurityMode::Enterprise)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Radius {
    pub address: String,
    pub port: u16,
    pub accounting_port: u16,
    pub secret: String,
}

impl Default for Radius {
    fn default() -> Self {
        Radius {
            address: String::new(),
            port: 1812,
            accounting_port: 0,
            secret: String::new(),
        }
    }
}

/// One WLAN service: the vendor's `wlan_serv` row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Service {
    pub id: u32,
    pub ssid: String,
    pub enabled: bool,
    pub hidden: bool,
    pub band_2g: bool,
    pub band_5g: bool,
    pub security: SecurityMode,
    pub psk: String,
    pub radius: Radius,
    pub vlan: Option<u16>,
    pub client_limit: u32,
    /// kbit/s, 0 is unlimited. The vendor calls these `bw_limit_*`.
    pub limit_up_kbps: u32,
    pub limit_down_kbps: u32,
}

impl Default for Service {
    fn default() -> Self {
        Service {
            id: 0,
            ssid: String::new(),
            enabled: true,
            hidden: false,
            band_2g: true,
            band_5g: true,
            security: SecurityMode::Wpa2,
            psk: String::new(),
            radius: Radius::default(),
            vlan: None,
            client_limit: 0,
            limit_up_kbps: 0,
            limit_down_kbps: 0,
        }
    }
}

/// One radio of every AP: the AC does not configure APs one by one here, and
/// neither does this controller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Radio {
    pub id: u8,
    pub band: String,
    pub channel: u16,
    /// `auto` is the only validated policy; the legacy `width_mhz` field is
    /// ignored when an older file is loaded.
    pub width: WidthPolicy,
    pub tx_power_dbm: i8,
    pub enabled: bool,
    /// Below this the AP should tell clients to look elsewhere; 0 disables it.
    pub rssi_kick_dbm: i8,
}

impl Default for Radio {
    fn default() -> Self {
        Radio {
            id: 1,
            band: "2.4g".to_string(),
            channel: 6,
            width: WidthPolicy::Auto,
            tx_power_dbm: 20,
            enabled: true,
            rssi_kick_dbm: 0,
        }
    }
}

/// The rate windows the vendor keeps in `apmng_rate`, as the console shows them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rates {
    pub rate_11a_base: Vec<String>,
    pub rate_11a_supp: Vec<String>,
    pub rate_11a_mult: String,
    pub rate_11b_base: Vec<String>,
    pub rate_11b_supp: Vec<String>,
    pub rate_11b_mult: String,
    pub rate_11g_base: Vec<String>,
    pub rate_11g_supp: Vec<String>,
    pub rate_11g_mult: String,
    pub disable_11n: bool,
    pub disable_11ac: bool,
    pub disable_11ax: bool,
}

impl Default for Rates {
    fn default() -> Self {
        Rates {
            rate_11a_base: ["12", "24", "48"].map(str::to_string).to_vec(),
            rate_11a_supp: ["18", "36", "72", "96", "108"].map(str::to_string).to_vec(),
            rate_11a_mult: "-1".to_string(),
            rate_11b_base: ["2", "4"].map(str::to_string).to_vec(),
            rate_11b_supp: ["11", "22"].map(str::to_string).to_vec(),
            rate_11b_mult: "-1".to_string(),
            rate_11g_base: ["2", "4", "11", "22"].map(str::to_string).to_vec(),
            rate_11g_supp: ["12", "18", "24", "36", "48", "72", "96", "108"]
                .map(str::to_string)
                .to_vec(),
            rate_11g_mult: "-1".to_string(),
            disable_11n: false,
            disable_11ac: false,
            disable_11ax: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Roam {
    pub enabled: bool,
    pub band_navigation: bool,
    pub band2_trigger_dbm: i8,
    pub band5_trigger_dbm: i8,
    pub feature_11k: bool,
    pub feature_11v: bool,
    pub feature_11r: bool,
    /// Admission floors and low-rate triggers private 87 carries per band.
    pub band2_low_rssi_dbm: i8,
    pub band5_low_rssi_dbm: i8,
    pub band2_rate_trigger_mbps: u8,
    pub band5_rate_trigger_mbps: u8,
    pub band2_low_rate_mbps: u8,
    pub band5_low_rate_mbps: u8,
    /// Kick a client below the admission floor, per band.
    pub band2_low_rssi_kick: bool,
    pub band5_low_rssi_kick: bool,
    pub roam_count: u8,
    pub default_roam_count: u8,
    pub difference_db: u8,
    /// Minutes a steered client is left alone.
    pub blacklist_minutes: u8,
}

impl Default for Roam {
    fn default() -> Self {
        Roam {
            enabled: true,
            band_navigation: true,
            band2_trigger_dbm: -75,
            band5_trigger_dbm: -80,
            feature_11k: true,
            feature_11v: true,
            // The vendor's own block carries `01`, so its 11r is on.
            feature_11r: true,
            band2_low_rssi_dbm: -80,
            band5_low_rssi_dbm: -85,
            band2_rate_trigger_mbps: 20,
            band5_rate_trigger_mbps: 20,
            band2_low_rate_mbps: 10,
            band5_low_rate_mbps: 10,
            band2_low_rssi_kick: false,
            band5_low_rssi_kick: false,
            roam_count: 1,
            default_roam_count: 2,
            difference_db: 8,
            blacklist_minutes: 2,
        }
    }
}

/// The AP's status LED. Private 57 `led_op` is four bytes and the captured
/// value is all zero; turning the LED off is the one variant the vendor page
/// offers, so this sends `01` in the first byte for off and the captured `00`
/// for on. The exact meaning of the other three bytes is not established.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Led {
    pub enabled: bool,
}

impl Default for Led {
    fn default() -> Self {
        Led { enabled: true }
    }
}

/// How often an AP reports its client table (private 85 `statistics_control`).
/// Without this the AP never sends private 82, so the console has no rates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Statistics {
    pub enabled: bool,
    pub interval_seconds: u16,
}

impl Default for Statistics {
    fn default() -> Self {
        Statistics {
            enabled: true,
            interval_seconds: 120,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Balance {
    pub enabled: bool,
    pub user_threshold: u32,
    pub rssi_threshold_dbm: i8,
}

impl Default for Balance {
    fn default() -> Self {
        Balance {
            enabled: false,
            user_threshold: 20,
            rssi_threshold_dbm: -70,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpServer {
    pub name: String,
    /// `ip` or `mac`.
    pub kind: String,
    pub address: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpEntry {
    pub name: String,
    pub ip: String,
    pub mac: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Defences {
    pub dhcp_enabled: bool,
    pub arp_enabled: bool,
    pub dhcp_servers: Vec<DhcpServer>,
    pub arp_entries: Vec<ArpEntry>,
    /// Broadcast storm suppression, packets per second; 0 leaves it off.
    pub storm_rate_pps: u32, // legacy draft, never transmitted
    pub storm_kbps: u32,
    /// Client keep-alive interval in seconds, private 5 in the push.
    pub keepalive_seconds: u32,
}

/// One 免认证策略 row, in the vendor's own field names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FreeAuth {
    pub name: String,
    pub match_type: String,
    pub src_ip_set: String,
    pub dst_ip_set: String,
    pub src_mac: String,
    pub src_port: String,
    pub dst_port: String,
    pub protocol: String,
    pub enable: bool,
}

impl Default for FreeAuth {
    fn default() -> Self {
        FreeAuth {
            name: String::new(),
            match_type: "quintuple".to_string(),
            src_ip_set: String::new(),
            dst_ip_set: String::new(),
            src_mac: String::new(),
            src_port: String::new(),
            dst_port: String::new(),
            protocol: "udp".to_string(),
            enable: true,
        }
    }
}

/// The six policies the AC ships, so a fresh install pushes what the vendor
/// pushes. The ids are the vendor's own.
pub fn default_free_auth() -> Vec<FreeAuth> {
    let row = |name: &str, src: &str, dst: &str| FreeAuth {
        name: name.to_string(),
        src_port: src.to_string(),
        dst_port: dst.to_string(),
        ..FreeAuth::default()
    };
    vec![
        row("dhcp client", "68-68", "67-67"),
        row("dhcp server", "67-67", "68-68"),
        row("dns client", "", "53-53"),
        row("dns server", "53-53", ""),
        row("dhcpv6 client", "547-547", "546-546"),
        row("dhcpv6 server", "546-546", "547-547"),
    ]
}

/// How the push ends, and where the recorded templates come from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Push {
    /// The AC's own 16-byte configuration digest, sent last (private 65). The
    /// value is the AC's to choose; this is the one the capture carries.
    pub checksum: String,
    pub key: PathBuf,
    pub certificate: PathBuf,
    pub discovery_template: PathBuf,
    pub join_template: PathBuf,
    pub status_template: PathBuf,
}

impl Default for Push {
    fn default() -> Self {
        Push {
            checksum: "c06f7abd04cf792cc470d7b5f60a7285".to_string(),
            key: PathBuf::from("/etc/openac/vendor_key.pem"),
            certificate: PathBuf::from("/etc/openac/vendor_cert.pem"),
            discovery_template: PathBuf::from("/etc/openac/discovery.bin"),
            join_template: PathBuf::from("/etc/openac/join_template.json"),
            status_template: PathBuf::from("/etc/openac/status_template.json"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AcSettings {
    pub name: String,
    pub mac: String,
    pub ipv4: String,
    pub port: u16,
    pub http_port: u16,
    /// `Some` makes the UDP socket bind to this interface, which is how the
    /// controller answers as the AC's MAC on a macvlan.
    pub bind_device: Option<String>,
    pub admin_user: String,
    pub admin_password: String,
}

impl Default for AcSettings {
    fn default() -> Self {
        AcSettings {
            name: default_ac_name(),
            mac: DEFAULT_AC_MAC.to_string(),
            ipv4: "192.168.99.253".to_string(),
            port: default_control_port(),
            http_port: default_http_port(),
            bind_device: None,
            admin_user: DEFAULT_ADMIN.to_string(),
            // A deliberate placeholder, not a usable production secret.
            admin_password: "Change-Me-Admin-Passphrase".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Bumped on every accepted change; the console shows it so a stale tab
    /// cannot silently overwrite a newer configuration.
    pub version: u64,
    /// Formerly managed (radio, WLAN) bindings retained for returning APs.
    #[serde(default)]
    pub retired: Vec<(u8, u8)>,
    #[serde(default)]
    pub groups: Vec<crate::profiles::Group>,
    #[serde(default)]
    pub devices: Vec<crate::profiles::Device>,
    pub ac: AcSettings,
    pub radios: Vec<Radio>,
    pub services: Vec<Service>,
    pub rates: Rates,
    pub roam: Roam,
    pub balance: Balance,
    #[serde(default)]
    pub manage_defences: bool,
    #[serde(default)]
    pub manage_rates: bool,
    #[serde(default)]
    pub manage_roam: bool,
    #[serde(default)]
    pub manage_free_auth: bool,
    pub statistics: Statistics,
    pub led: Led,
    pub defences: Defences,
    pub free_auth: Vec<FreeAuth>,
    pub push: Push,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            version: 1,
            retired: Vec::new(),
            groups: Vec::new(),
            devices: Vec::new(),
            ac: AcSettings::default(),
            radios: vec![
                Radio::default(),
                Radio {
                    id: 2,
                    band: "5g".to_string(),
                    channel: 36,
                    width: WidthPolicy::Auto,
                    tx_power_dbm: 23,
                    enabled: true,
                    rssi_kick_dbm: 0,
                },
            ],
            services: vec![Service {
                id: 1,
                ssid: "OpenAC".to_string(),
                security: SecurityMode::Wpa2,
                // Deliberately synthetic; replace it before a real deployment.
                psk: "Change-Me-WLAN-Key-0001".to_string(),
                ..Service::default()
            }],
            rates: Rates::default(),
            roam: Roam::default(),
            balance: Balance::default(),
            manage_rates: false,
            manage_roam: false,
            manage_defences: false,
            manage_free_auth: false,
            statistics: Statistics::default(),
            led: Led::default(),
            defences: Defences::default(),
            free_auth: default_free_auth(),
            push: Push::default(),
        }
    }
}

impl Config {
    /// Everything wrong with this configuration, as sentences for the console.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Err(error) = parse_mac(&self.ac.mac) {
            out.push(error);
        }
        if self.ac.ipv4.parse::<Ipv4Addr>().is_err() {
            out.push(format!("AC 地址 {} 不是合法的 IPv4 地址", self.ac.ipv4));
        }
        if self.ac.name.is_empty() || self.ac.name.len() > 32 {
            out.push("AC 名称需要 1 到 32 个字符".to_string());
        }
        if self.ac.admin_password.len() < 5 {
            out.push("管理密码至少 5 个字符".to_string());
        }
        if self.services.len() > usize::from(MAX_WLAN_ID) + 1 {
            out.push("最多 4 个无线服务".to_string());
        }
        if !self.push.checksum.is_empty()
            && (self.push.checksum.len() != 32
                || !self.push.checksum.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            out.push("配置校验值需要 32 个十六进制字符".into());
        }
        let mut ids = Vec::new();
        for (index, service) in self.services.iter().enumerate() {
            let at = format!("无线服务 #{}", index + 1);
            if service.ssid.trim().is_empty() || service.ssid.len() > 32 {
                out.push(format!("{at} 的 SSID 需要 1 到 32 个字符"));
            }
            if !service.band_2g && !service.band_5g {
                out.push(format!("{at} 至少要在一个频段上广播"));
            }
            if service.security.needs_psk() && !(8..=63).contains(&service.psk.len()) {
                out.push(format!("{at} 的密钥需要 8 到 63 个字符"));
            }
            if service.security.needs_radius()
                && (service.radius.address.parse::<Ipv4Addr>().is_err()
                    || service.radius.secret.is_empty()
                    || service.radius.secret.len() > 255
                    || service.radius.port == 0)
            {
                out.push(format!(
                    "{at} 需要有效的认证服务器 IPv4、端口和 1–255 字节的共享密钥"
                ));
            }
            if let Some(vlan) = service.vlan {
                if vlan == 0 || vlan > 4094 {
                    out.push(format!("{at} 的 VLAN 需要 1 到 4094"));
                }
            }
            if !(0..=MAX_WLAN_ID as u32).contains(&service.id) {
                out.push(format!(
                    "{at} 的服务 ID 需要在 0 到 {MAX_WLAN_ID} 之间：AP 每个射频只保留 {} 个 BSS，更大的 ID 没有应答",
                    MAX_WLAN_ID + 1
                ));
            }
            if !crate::wire::security_accepted(service.security) {
                out.push(format!(
                    "{at} 选择了企业级加密，AP 固件不接受这个模式（实测 encryption 2/3 无应答、无 BSS）"
                ));
            }
            if ids.contains(&service.id) {
                out.push(format!("{at} 的服务 id {} 重复", service.id));
            }
            ids.push(service.id);
        }
        let mut radios = Vec::new();
        for radio in &self.radios {
            if radios.contains(&radio.id)
                || !matches!((radio.id, radio.band.as_str()), (1, "2.4g") | (2, "5g"))
            {
                out.push("射频 ID 与频段不匹配或重复".into());
            }
            radios.push(radio.id);
            if radio.enabled && radio.channel == 0 {
                out.push(format!("{} 频段没有选择信道", radio.band));
            }
            if !valid_channel(&radio.band, radio.channel) {
                out.push(format!(
                    "{} 上的信道 {} 不在可用范围内",
                    radio.band, radio.channel
                ));
            }
            if !(-95..=0).contains(&radio.rssi_kick_dbm) {
                out.push(format!("{} 弱信号阈值应为 -95 至 0 dBm", radio.band));
            }
            if !(1..=30).contains(&radio.tx_power_dbm) {
                out.push(format!("{} 的发射功率需要在 1 到 30 dBm 之间", radio.band));
            }
        }
        for row in &self.free_auth {
            if row.name.trim().is_empty() {
                out.push("免认证策略需要名称".to_string());
            }
        }
        self.validate_profiles(&mut out);
        if let Err(reason) = crate::wire::settings::validate(self) {
            out.push(reason);
        }
        out
    }

    /// Compare every setting except the stored revision.
    pub fn same_settings(&self, other: &Config) -> bool {
        let mut a = self.clone();
        let mut b = other.clone();
        a.version = 0;
        b.version = 0;
        a == b
    }

    /// True when the only differences are console-side: the administrator
    /// account, its password and the HTTP port. Those must not reprovision APs.
    pub fn local_only_change(&self, other: &Config) -> bool {
        let mut a = self.clone();
        let mut b = other.clone();
        for config in [&mut a, &mut b] {
            config.version = 0;
            config.ac.admin_user.clear();
            config.ac.admin_password.clear();
            config.ac.http_port = 0;
        }
        a == b
    }

    /// The saved configuration with every secret replaced, for diagnostics and
    /// ordinary exports. This is not a restorable backup.
    pub fn redacted_value(&self) -> Value {
        let mut value = serde_json::to_value(self).expect("config serialises");
        if let Some(services) = value.get_mut("services").and_then(Value::as_array_mut) {
            for service in services {
                if let Some(psk) = service.get_mut("psk") {
                    *psk = json!(REDACTED);
                }
                if let Some(secret) = service.pointer_mut("/radius/secret") {
                    *secret = json!(REDACTED);
                }
            }
        }
        if let Some(password) = value.pointer_mut("/ac/admin_password") {
            *password = json!(REDACTED);
        }
        value["export_kind"] = json!("redacted");
        if let Some(object) = value.as_object_mut() {
            object.remove("version");
        }
        value
    }

    fn bindings(&self) -> Vec<(u8, u8)> {
        let mut result = Vec::new();
        for service in self.services.iter().filter(|s| s.enabled) {
            for radio in &self.radios {
                if radio.enabled
                    && (if radio.band == "5g" {
                        service.band_5g
                    } else {
                        service.band_2g
                    })
                {
                    result.push((radio.id, service.id as u8));
                }
            }
        }
        result
    }

    fn reconcile(&mut self, previous: &Config) {
        let active = self.bindings();
        self.retired = previous.retired.clone();
        self.retired.extend(previous.bindings());
        self.retired.retain(|pair| !active.contains(pair));
        self.retired.sort_unstable();
        self.retired.dedup();
    }

    pub fn service(&self, id: u32) -> Option<&Service> {
        self.services.iter().find(|service| service.id == id)
    }
}

pub fn valid_channel(band: &str, channel: u16) -> bool {
    if band == "5g" {
        matches!(
            channel,
            36 | 40
                | 44
                | 48
                | 52
                | 56
                | 60
                | 64
                | 100
                | 104
                | 108
                | 112
                | 116
                | 120
                | 124
                | 128
                | 132
                | 136
                | 140
                | 144
                | 149
                | 153
                | 157
                | 161
                | 165
        )
    } else {
        (1..=13).contains(&channel)
    }
}

/// `24:5a:5f:46:d4:df` as six bytes; accepts dashes and upper case too.
pub fn parse_mac(text: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = text
        .split(|c| c == ':' || c == '-')
        .filter(|part| !part.is_empty())
        .collect();
    if parts.len() != 6 {
        return Err(format!("{text} 不是合法的 MAC 地址"));
    }
    let mut out = [0u8; 6];
    for (index, part) in parts.iter().enumerate() {
        out[index] =
            u8::from_str_radix(part, 16).map_err(|_| format!("{text} 不是合法的 MAC 地址"))?;
    }
    Ok(out)
}

pub fn format_mac(raw: &[u8; 6]) -> String {
    raw.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// The outcome of one validated save. `wire` says whether the change can
/// affect the air; a console-only change must not reprovision APs.
pub struct Commit {
    pub config: Config,
    pub changed: bool,
    pub wire: bool,
}

/// The configuration on disk, replaced atomically so a crash mid-write leaves
/// the previous file intact.
pub struct Store {
    path: PathBuf,
    config: Config,
}

impl Store {
    /// Load the file, or write the defaults there if it does not exist yet.
    pub fn open(path: PathBuf) -> Result<Store, ConfigError> {
        if !path.exists() {
            let store = Store {
                path,
                config: Config::default(),
            };
            store.write(&store.config)?;
            return Ok(store);
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|error| ConfigError(format!("读取 {} 失败: {error}", path.display())))?;
        let config: Config = serde_json::from_str(&text)
            .map_err(|error| ConfigError(format!("解析 {} 失败: {error}", path.display())))?;
        let errors = config.problems();
        if !errors.is_empty() {
            return Err(ConfigError(errors.join("，")));
        }
        Ok(Store { path, config })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    /// Validate and persist one transaction. A no-op returns the current
    /// configuration without creating a revision, which keeps a repeated save
    /// from causing another AP push.
    pub fn commit(&mut self, incoming: Config) -> Result<Commit, ConfigError> {
        if incoming.version != self.config.version {
            return Err(ConfigError("配置已更新，请重新加载后再保存".into()));
        }
        let mut next = incoming;
        next.version = self.config.version;
        next.reconcile(&self.config);
        if next.same_settings(&self.config) {
            return Ok(Commit {
                config: self.config.clone(),
                changed: false,
                wire: false,
            });
        }
        let problems = next.problems();
        if !problems.is_empty() {
            return Err(ConfigError(problems.join("；")));
        }
        let wire = !self.config.local_only_change(&next);
        next.version = self
            .config
            .version
            .checked_add(1)
            .ok_or_else(|| ConfigError("版本号溢出".into()))?;
        // Alternate slots so an interrupted save cannot overwrite the
        // previous revision belonging to the current main file.
        let mut backup = serde_json::to_value(&self.config).expect("config serialises");
        if let Some(fields) = backup.as_object_mut() {
            fields.remove("ac");
            fields.remove("push");
        }
        Self::write_file(&self.slot(self.config.version), &backup)?;
        self.write(&next)?;
        self.config = next.clone();
        Ok(Commit {
            config: next,
            changed: true,
            wire,
        })
    }

    fn slot(&self, version: u64) -> PathBuf {
        let mut path = self.path.as_os_str().to_owned();
        path.push(format!(".previous.{}", version % 2));
        path.into()
    }

    pub fn previous(&self) -> Result<Config, ConfigError> {
        let expected = self
            .config
            .version
            .checked_sub(1)
            .ok_or_else(|| ConfigError("没有上一版".into()))?;
        let bytes = std::fs::read(self.slot(expected))
            .map_err(|_| ConfigError("没有可读取的上一版配置".into()))?;
        let mut previous: Config =
            serde_json::from_slice(&bytes).map_err(|_| ConfigError("上一版配置损坏".into()))?;
        if previous.version != expected {
            return Err(ConfigError("历史版本不匹配".into()));
        }
        previous.ac = self.config.ac.clone();
        previous.push = self.config.push.clone();
        previous.reconcile(&self.config);
        let errors = previous.problems();
        if !errors.is_empty() {
            return Err(ConfigError(errors.join("；")));
        }
        Ok(previous)
    }

    fn write(&self, config: &Config) -> Result<(), ConfigError> {
        Self::write_file(&self.path, config)
    }

    fn write_file(path: &std::path::Path, config: &impl Serialize) -> Result<(), ConfigError> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        std::fs::create_dir_all(parent)
            .map_err(|e| ConfigError(format!("创建配置目录失败：{e}")))?;
        let temporary = parent.join(format!(
            ".openac-{}-{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|e| ConfigError(format!("创建临时文件失败：{e}")))?;
        let result = (|| -> std::io::Result<()> {
            serde_json::to_writer_pretty(&mut file, config)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            std::fs::rename(&temporary, path)
        })();
        if let Err(e) = result {
            let _ = std::fs::remove_file(&temporary);
            return Err(ConfigError(format!("保存配置失败：{e}")));
        }
        if let Err(e) = std::fs::File::open(parent).and_then(|dir| dir.sync_all()) {
            eprintln!("配置目录同步失败：{e}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_is_versioned_and_preserves_controller_settings() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "openac-history-{}-{}",
            std::process::id(),
            crate::state::now()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("config.json");
        let mut store = Store::open(path.clone()).unwrap();
        assert!(store.previous().is_err());
        let mut next = store.config().clone();
        let old = next.services[0].ssid.clone();
        next.services[0].ssid = "new".into();
        next.ac.admin_password = "updated".into();
        store.commit(next).unwrap();
        let mut store = Store::open(path).unwrap();
        let mut previous = store.previous().unwrap();
        assert_eq!(previous.services[0].ssid, old);
        assert_eq!(previous.ac.admin_password, "updated");
        let slot = store.slot(previous.version);
        assert_eq!(
            std::fs::metadata(&slot).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!std::fs::read_to_string(slot)
            .unwrap()
            .contains("admin_password"));
        assert!(store.commit(previous.clone()).is_err());
        previous.version = store.config().version;
        store.commit(previous).unwrap();
        assert_eq!(store.previous().unwrap().services[0].ssid, "new");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn defaults_are_valid() {
        assert_eq!(Config::default().problems(), Vec::<String>::new());
    }

    #[test]
    fn a_short_key_is_refused() {
        let mut config = Config::default();
        config.services[0].psk = "short".to_string();
        assert!(config
            .problems()
            .iter()
            .any(|problem| problem.contains("密钥")));
    }

    #[test]
    fn a_wlan_id_the_ap_never_answers_is_refused() {
        // 0–3 come up on the air; 5 and 6 were acknowledged by nobody.
        let mut config = Config::default();
        config.services[0].id = 5;
        assert!(config
            .problems()
            .iter()
            .any(|problem| problem.contains("0 到 3")));
        config.services[0].id = 3;
        assert!(config
            .problems()
            .iter()
            .all(|problem| !problem.contains("服务 ID")));
    }

    #[test]
    fn enterprise_is_refused_because_the_ap_ignores_it() {
        let mut config = Config::default();
        config.services[0].security = SecurityMode::Enterprise;
        config.services[0].radius = Radius {
            address: "192.168.99.1".to_string(),
            port: 1812,
            accounting_port: 1813,
            secret: "radius-secret".to_string(),
        };
        assert!(config
            .problems()
            .iter()
            .any(|problem| problem.contains("企业级")));
    }

    #[test]
    fn the_channel_must_belong_to_the_band() {
        let mut config = Config::default();
        config.radios[0].channel = 36;
        assert!(!config.problems().is_empty());
        config.radios[0].channel = 6;
        assert!(config.problems().is_empty());
    }

    #[test]
    fn mac_addresses_round_trip() {
        let raw = parse_mac("24:5A:5F:46:D4:DF").expect("a MAC");
        assert_eq!(format_mac(&raw), DEFAULT_AC_MAC);
        assert!(parse_mac("24:5a:5f:46:d4").is_err());
    }

    #[test]
    fn legacy_width_mhz_migrates_to_auto() {
        let mut value = serde_json::to_value(Config::default()).unwrap();
        value["radios"][0]["width_mhz"] = json!(80);
        let parsed: Config = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.radios[0].width, WidthPolicy::Auto);
        let written = serde_json::to_value(&parsed).unwrap();
        assert!(written["radios"][0].get("width_mhz").is_none());
        assert_eq!(written["radios"][0]["width"], json!("auto"));
    }
}

#[cfg(test)]
mod commit_tests {
    use super::*;

    fn temp_store(label: &str) -> (PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!(
            "openac-commit-{label}-{}-{}",
            std::process::id(),
            crate::state::now()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("config.json");
        let store = Store::open(path.clone()).unwrap();
        (dir, store)
    }

    #[test]
    fn a_repeated_save_is_a_no_op() {
        let (dir, mut store) = temp_store("noop");
        let version = store.config().version;
        let commit = store.commit(store.config().clone()).unwrap();
        assert!(!commit.changed);
        assert!(!commit.wire);
        assert_eq!(commit.config.version, version);
        let mut changed = store.config().clone();
        changed.services[0].ssid = "Synthetic-No-Op-Test".into();
        let commit = store.commit(changed.clone()).unwrap();
        assert!(commit.changed && commit.wire);
        assert_eq!(commit.config.version, version + 1);
        changed = commit.config.clone();
        let commit = store.commit(changed).unwrap();
        assert!(!commit.changed);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_old_width_file_does_not_trigger_a_push() {
        let (dir, _) = temp_store("legacy-width");
        let path = dir.join("config.json");
        let mut value = serde_json::to_value(Config::default()).unwrap();
        value["radios"][0]["width_mhz"] = json!(80);
        std::fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
        let mut store = Store::open(path).unwrap();
        assert_eq!(store.config().radios[0].width, WidthPolicy::Auto);
        let commit = store.commit(store.config().clone()).unwrap();
        assert!(!commit.changed);
        assert!(!commit.wire);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn console_only_changes_do_not_reprovision_aps() {
        let (dir, mut store) = temp_store("local");
        let mut next = store.config().clone();
        next.ac.http_port = 8099;
        next.ac.admin_user = "operator".into();
        next.ac.admin_password = "Synthetic-Admin-Passphrase".into();
        let commit = store.commit(next).unwrap();
        assert!(commit.changed);
        assert!(!commit.wire);
        let mut next = store.config().clone();
        next.ac.name = "another AC".into();
        let commit = store.commit(next).unwrap();
        assert!(commit.wire);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn redacted_export_never_carries_a_secret() {
        let mut config = Config::default();
        config.services[0].psk = "Synthetic-Fixture-Key-0001".into();
        config.ac.admin_password = "Synthetic-Admin-Passphrase".into();
        config.services[0].radius.secret = "Synthetic-Radius-Secret".into();
        let text = config.redacted_value().to_string();
        for secret in [
            "Synthetic-Fixture-Key-0001",
            "Synthetic-Admin-Passphrase",
            "Synthetic-Radius-Secret",
        ] {
            assert!(!text.contains(secret), "{secret} leaked");
        }
        assert!(text.contains(REDACTED));
        assert!(!text.contains("\"version\""));
    }
}

#[cfg(test)]
mod changes {
    use super::*;
    #[test]
    fn removed_bands_survive_reload_until_reused() {
        let initial = Config::default();
        let mut single = initial.clone();
        single.services[0].band_5g = false;
        single.reconcile(&initial);
        assert_eq!(single.retired, vec![(2, 1)]);
        let mut deleted = single.clone();
        deleted.services.clear();
        deleted.reconcile(&single);
        let stored: Config =
            serde_json::from_slice(&serde_json::to_vec(&deleted).unwrap()).unwrap();
        assert_eq!(stored.retired, vec![(1, 1), (2, 1)]);
        let mut restored = initial.clone();
        restored.reconcile(&stored);
        assert!(restored.retired.is_empty());
    }
    #[test]
    fn reject_truncated_id() {
        let mut config = Config::default();
        config.services[0].id = 257;
        assert!(!config.problems().is_empty());
    }
}
