//! Wire layouts from openac_research/{portal,system_push,radio}.py.
//! Opt in per section: older files contain draft settings never sent to APs.
use super::wlan::vendor_element;
use crate::config::{parse_mac, Config, FreeAuth, Rates};
use std::net::{IpAddr, Ipv4Addr};

pub fn rate_bytes(r: &Rates) -> Result<[u8; 55], String> {
    let mut bytes = [0; 55];
    for (offset, width, name, values) in [
        (1, 3, "11a 基本", &r.rate_11a_base),
        (9, 5, "11a 支持", &r.rate_11a_supp),
        (18, 2, "11b 基本", &r.rate_11b_base),
        (22, 2, "11b 支持", &r.rate_11b_supp),
        (27, 4, "11g 基本", &r.rate_11g_base),
        (39, 8, "11g 支持", &r.rate_11g_supp),
    ] {
        if values.len() > width || (name.ends_with("基本") && values.is_empty()) {
            return Err(format!("{name}速率最多 {width} 项，基本速率不能为空"));
        }
        for (i, value) in values.iter().enumerate() {
            let code = value
                .parse::<u8>()
                .ok()
                .filter(|v| *v > 0)
                .ok_or_else(|| format!("{name}速率代码应为 1–255"))?;
            if bytes[offset..offset + i].contains(&code) {
                return Err(format!("{name}速率重复"));
            }
            bytes[offset + i] = code;
        }
    }
    for (i, v) in [
        (17, &r.rate_11a_mult),
        (26, &r.rate_11b_mult),
        (51, &r.rate_11g_mult),
    ] {
        if !matches!(v.trim(), "" | "-1") {
            bytes[i] = v
                .trim()
                .parse::<u8>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or("组播速率应为 -1 或 1–255")?;
        }
    }
    bytes[52] = 255;
    bytes[53] = if r.disable_11n { 0 } else { 31 };
    Ok(bytes)
}

fn ipv4(s: &str) -> Result<[u8; 4], String> {
    s.parse::<Ipv4Addr>()
        .map(|ip| ip.octets())
        .map_err(|_| format!("IPv4 地址无效：{s}"))
}
fn mac(s: &str) -> Result<[u8; 6], String> {
    if s.len() != 17
        || s.split([':', '-'])
            .any(|x| x.len() != 2 || !x.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(format!("MAC 地址无效：{s}"));
    }
    parse_mac(s)
}

fn bindings(c: &Config) -> Result<[Vec<u8>; 2], String> {
    let d = &c.defences;
    let shared = u8::from(d.dhcp_enabled || d.arp_enabled);
    let mut dhcp = vec![shared, 1, 0, 0, 0, 0];
    let mut arp = dhcp.clone();
    if d.dhcp_enabled {
        if !(1..=128).contains(&d.dhcp_servers.len()) {
            return Err("启用 DHCP 防护需要 1–128 个服务器".into());
        }
        dhcp[5] = d.dhcp_servers.len() as u8;
        for item in &d.dhcp_servers {
            match item.kind.as_str() {
                "mac" => {
                    dhcp.push(1);
                    dhcp.extend(mac(&item.address)?);
                }
                "ip" => {
                    dhcp.push(0);
                    dhcp.extend(ipv4(&item.address)?);
                    dhcp.extend([0, 0]);
                }
                _ => return Err("DHCP 地址类型应为 ip 或 mac".into()),
            }
        }
    }
    if d.arp_enabled {
        if !(1..=128).contains(&d.arp_entries.len()) {
            return Err("启用 ARP 防护需要 1–128 个绑定".into());
        }
        arp[5] = d.arp_entries.len() as u8;
        for item in &d.arp_entries {
            arp.extend(ipv4(&item.ip)?);
            arp.extend(mac(&item.mac)?);
        }
    }
    Ok([dhcp, arp])
}

fn put(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn ports(buf: &mut [u8], offset: usize, text: &str) -> Result<(), String> {
    if text.is_empty() {
        return Ok(());
    }
    let (lo, hi) = text.split_once('-').unwrap_or((text, text));
    let parse = |s: &str| {
        s.parse::<u16>()
            .ok()
            .filter(|v| *v > 0)
            .ok_or_else(|| format!("端口无效：{text}"))
    };
    let (lo, hi) = (parse(lo)?, parse(hi)?);
    if lo > hi {
        return Err("端口范围起点不能大于终点".into());
    }
    put(buf, offset, lo.into());
    put(buf, offset + 4, hi.into());
    Ok(())
}

fn network(text: &str) -> Result<Option<(IpAddr, u8)>, String> {
    if text.is_empty() {
        return Ok(None);
    }
    let (ip, prefix) = text
        .split_once('/')
        .map_or((text, None), |(ip, p)| (ip, Some(p)));
    let addr = ip
        .parse::<IpAddr>()
        .map_err(|_| format!("地址无效：{text}"))?;
    let width = if addr.is_ipv4() { 32 } else { 128 };
    let bits = prefix
        .map_or(Some(width), |p| {
            p.parse::<u8>().ok().filter(|v| *v <= width)
        })
        .ok_or_else(|| format!("前缀长度无效：{text}"))?;
    Ok(Some((addr, bits)))
}

fn tables(rows: &[FreeAuth]) -> Result<[Vec<u8>; 2], String> {
    let mut rules: Vec<_> = rows.iter().enumerate().filter(|(_, r)| r.enable).collect();
    rules.sort_by_key(|(_, r)| &r.name);
    let mut tables = [vec![0; 26], vec![0; 26]];
    for (index, row) in rules {
        let src = network(&row.src_ip_set)?;
        let dst = network(&row.dst_ip_set)?;
        if src
            .zip(dst)
            .is_some_and(|(s, d)| s.0.is_ipv4() != d.0.is_ipv4())
        {
            return Err("免认证源和目的地址须属于同一地址族".into());
        }
        for (family, table) in tables.iter_mut().enumerate() {
            let v6 = family == 1;
            if src.or(dst).is_some_and(|(ip, _)| ip.is_ipv6() != v6) {
                continue;
            }
            if table[25] >= 7 {
                return Err("为避免报文分片，每个地址族最多下发 7 条免认证规则".into());
            }
            let mut rec = vec![0; if v6 { 168 } else { 156 }];
            put(&mut rec, 0, index as u32 + 1);
            let port = if v6 { 60 } else { 36 };
            match row.match_type.as_str() {
                "mac" => {
                    if src.is_some()
                        || dst.is_some()
                        || !row.src_port.is_empty()
                        || !row.dst_port.is_empty()
                    {
                        return Err("MAC 规则请清空 IP 和端口".into());
                    }
                    rec[4] = 1;
                    let at = if v6 { 32 } else { 20 };
                    rec[at..at + 6].copy_from_slice(&mac(&row.src_mac)?);
                }
                "quintuple" => {
                    if !row.src_mac.is_empty() {
                        return Err("五元组规则请清空源 MAC".into());
                    }
                    for (net, at) in [(src, 8), (dst, if v6 { 38 } else { 28 })] {
                        match net {
                            Some((IpAddr::V4(ip), bits)) => {
                                let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
                                put(&mut rec, at, u32::from(ip) & mask);
                                put(&mut rec, at + 4, mask);
                            }
                            Some((IpAddr::V6(ip), bits)) => {
                                let mask =
                                    u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
                                rec[at..at + 16]
                                    .copy_from_slice(&(u128::from(ip) & mask).to_be_bytes());
                                put(&mut rec, if at == 8 { 24 } else { 56 }, bits.into());
                            }
                            None => {}
                        }
                    }
                    ports(&mut rec, port, &row.src_port)?;
                    ports(&mut rec, port + 8, &row.dst_port)?;
                    put(
                        &mut rec,
                        port + 16,
                        match row.protocol.as_str() {
                            "tcp" => 6,
                            "udp" => 17,
                            _ => return Err("免认证协议须为 TCP 或 UDP".into()),
                        },
                    );
                }
                _ => return Err("未知免认证匹配方式".into()),
            }
            table[25] += 1;
            table.extend(rec);
        }
    }
    for (t, kind) in tables.iter_mut().zip([6, 17]) {
        let length = (t.len() - 2) as u16;
        t[..2].copy_from_slice(&length.to_be_bytes());
        t[5] = kind;
    }
    Ok(tables)
}

pub(super) struct Settings {
    bindings: Option<[Vec<u8>; 2]>,
    tables: Option<[Vec<u8>; 2]>,
}
impl Settings {
    pub(super) fn new(c: &Config) -> Result<Self, String> {
        let d = &c.defences;
        if c.manage_defences
            && (d.storm_kbps > 1024
                || !(d.keepalive_seconds == 0 || (10..=3600).contains(&d.keepalive_seconds)))
        {
            return Err("风暴抑制范围 0–1024 KB/s，保活时间为 0 或 10–3600 秒".into());
        }
        Ok(Self {
            bindings: c.manage_defences.then(|| bindings(c)).transpose()?,
            tables: c
                .manage_free_auth
                .then(|| tables(&c.free_auth))
                .transpose()?,
        })
    }

    // Keep the original vendor fields and any following elements in this datagram.
    pub(super) fn patch(&self, block: &mut Vec<u8>, c: &Config) {
        if block.len() < 14 || !block.starts_with(&[0, 37]) {
            return;
        }
        let kind = u16::from_be_bytes([block[10], block[11]]);
        if let Some(t) = &self.tables {
            if kind == 42 && block.len() > 900 && matches!(block[19], 6 | 17) {
                *block = vendor_element(42, &t[usize::from(block[19] == 17)], 0, 0);
            }
        }
        let Some([dhcp, arp]) = &self.bindings else {
            return;
        };
        let d = &c.defences;
        match kind {
            5 => put(
                block,
                14,
                if d.keepalive_seconds == 0 {
                    300
                } else {
                    d.keepalive_seconds
                },
            ),
            70 => {
                block[14] = u8::from(d.storm_kbps > 0);
                put(
                    block,
                    15,
                    if d.storm_kbps == 0 {
                        1024
                    } else {
                        d.storm_kbps
                    },
                );
            }
            71 | 72 => *block = vendor_element(kind, if kind == 71 { dhcp } else { arp }, 0, 0),
            97 | 98 => block[14] = dhcp[0],
            _ => {}
        }
    }
}
pub(crate) fn validate(c: &Config) -> Result<(), String> {
    if c.manage_roam
        && [c.roam.band2_trigger_dbm, c.roam.band5_trigger_dbm]
            .iter()
            .any(|v| !(-95..=-1).contains(v))
    {
        return Err("漫游触发值需要在 -95 至 -1 dBm 之间".into());
    }
    if c.manage_rates {
        rate_bytes(&c.rates)?;
    }
    Settings::new(c).map(|_| ())
}

#[cfg(test)]
fn vendor_block(blocks: &[Vec<u8>], kind: u16) -> &[u8] {
    blocks.iter().find(|block| block.starts_with(&[0,37])
        && block.get(10..12) == Some(kind.to_be_bytes().as_slice()))
        .expect("missing vendor block")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_match_the_recording() {
        let mut c = Config::default();
        let baseline = c.plan("").system_blocks();
        let radios = c.plan("").radio_blocks();
        c.manage_free_auth = true;
        c.manage_defences = true;
        c.manage_rates = true;
        for (i, (a, b)) in baseline.iter().zip(c.plan("").system_blocks()).enumerate() {
            assert!(a == &b, "system block {i}");
        }
        assert_eq!(radios, c.plan("").radio_blocks());
    }
    #[test]
    fn overrides_preserve_combined_elements() {
        let mut c = Config::default();
        let orig = c.plan("").system_blocks();
        c.manage_defences = true;
        c.defences.keepalive_seconds = 45;
        c.defences.storm_kbps = 512;
        c.defences.dhcp_enabled = true;
        c.defences.dhcp_servers.push(crate::config::DhcpServer {
            name: "gw".into(),
            kind: "ip".into(),
            address: "192.168.99.1".into(),
        });
        let blocks = c.plan("").system_blocks();
        assert_eq!(&vendor_block(&blocks, 5)[14..18], &45u32.to_be_bytes());
        assert_eq!(&vendor_block(&blocks, 5)[18..], &vendor_block(&orig, 5)[18..]);
        assert_eq!(&vendor_block(&blocks, 70)[14..], &[1, 0, 0, 2, 0]);
        assert_eq!(
            &vendor_block(&blocks, 71)[14..],
            &[1, 1, 0, 0, 0, 1, 0, 192, 168, 99, 1, 0, 0]
        );
        for kind in [72, 98, 97] {
            assert_eq!(vendor_block(&blocks, kind)[14], 1);
        }
    }
    #[test]
    fn addresses_ports_and_empty_tables() {
        let mut rule = FreeAuth {
            src_ip_set: "192.0.2.10/24".into(),
            dst_port: "80-90".into(),
            ..Default::default()
        };
        let [v4, v6] = tables(&[rule.clone()]).unwrap();
        assert_eq!(v6.len(), 26);
        assert_eq!(&v4[34..42], &[192, 0, 2, 0, 255, 255, 255, 0]);
        assert_eq!(&v4[70..78], &[0, 0, 0, 80, 0, 0, 0, 90]);
        rule.dst_ip_set = "2001:db8::1/64".into();
        assert!(tables(&[rule.clone()]).is_err());
        rule.src_ip_set.clear();
        let [v4, v6] = tables(&[rule.clone()]).unwrap();
        assert_eq!(v4.len(), 26);
        assert_eq!(v6[26 + 59], 64);
        rule.dst_port = "90-80".into();
        assert!(tables(&[rule]).is_err());
    }
    #[test]
    fn reject_bad_drafts_only_when_managed() {
        let mut c = Config::default();
        c.rates.rate_11b_base.push("999".into());
        c.defences.dhcp_enabled = true;
        assert!(validate(&c).is_ok());
        c.manage_rates = true;
        assert!(validate(&c).is_err());
        c.manage_rates = false;
        c.manage_defences = true;
        assert!(validate(&c).is_err());
    }
}

#[test]
fn roaming_and_rate_fields_are_scoped() {
    let mut c = Config::default();
    let before = c.plan("").system_blocks();
    c.manage_roam = true;
    c.roam.feature_11r=false;
    c.manage_rates = true;
    c.rates.rate_11a_supp.pop();
    c.rates.disable_11n = true;
    let after = super::roam::roaming_control(&c.roam);
    assert_eq!(&after[14..19], &[1, 1, 0, 1, 181]);
    assert_eq!(after[25], 176);
    assert_eq!(&after[26..], &vendor_block(&before, 87)[26..]);
    let rates = rate_bytes(&c.rates).unwrap();
    assert_eq!(rates[13], 0);
    assert_eq!(rates[53], 0);
}

#[test]
fn arp_and_mac_records_match_vendor_layout() {
    let mut c = Config::default();
    c.defences.arp_enabled = true;
    c.defences.arp_entries.push(crate::config::ArpEntry {
        name: "gw".into(),
        ip: "192.168.99.2".into(),
        mac: "24:5a:5f:46:d4:df".into(),
    });
    let [dhcp, arp] = bindings(&c).unwrap();
    assert_eq!(dhcp, [1, 1, 0, 0, 0, 0]);
    assert_eq!(
        arp,
        [1, 1, 0, 0, 0, 1, 192, 168, 99, 2, 36, 90, 95, 70, 212, 223]
    );
    let rule = FreeAuth {
        match_type: "mac".into(),
        src_mac: "02:03:04:05:06:07".into(),
        ..Default::default()
    };
    let [v4, v6] = tables(&[rule.clone()]).unwrap();
    assert_eq!(&v4[46..52], &[2, 3, 4, 5, 6, 7]);
    assert_eq!(&v6[58..64], &[2, 3, 4, 5, 6, 7]);
    assert!(tables(&vec![rule; 8]).is_err());
}

#[test]
fn free_auth_rebuilds_the_two_rule_tables_and_leaves_the_rest() {
    // Element 42 in the recording has three shapes: a TCP table, a UDP table,
    // and thirty single-client tables (26-byte header, one 44-byte record,
    // family byte 0 or 1). Only the two rule tables are ours to rewrite.
    let sizes = |c: &Config| -> Vec<usize> {
        c.plan("")
            .system_blocks()
            .iter()
            .filter(|b| b.len() > 14 && b.get(10..12) == Some(42u16.to_be_bytes().as_slice()))
            .map(|b| b.len() - 14)
            .collect()
    };
    let before = sizes(&Config::default());
    let mut c = Config::default();
    c.manage_free_auth = true;
    c.free_auth = vec![
        FreeAuth {
            name: "web".into(),
            match_type: "quintuple".into(),
            src_ip_set: "192.168.99.0/24".into(),
            dst_ip_set: "10.0.0.9".into(),
            dst_port: "80-443".into(),
            protocol: "tcp".into(),
            enable: true,
            ..Default::default()
        },
        FreeAuth {
            name: "printer".into(),
            match_type: "mac".into(),
            src_mac: "11:22:33:44:55:66".into(),
            enable: true,
            ..Default::default()
        },
    ];
    let after = sizes(&c);
    assert_eq!(before.len(), after.len());
    let changed: Vec<(usize, usize)> = before
        .iter()
        .zip(&after)
        .filter(|(a, b)| a != b)
        .map(|(a, b)| (*a, *b))
        .collect();
    assert_eq!(changed, vec![(962, 338), (1034, 194)]);
}
