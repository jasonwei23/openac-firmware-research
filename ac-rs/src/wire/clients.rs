//! What an AP reports about its clients and its radios, and the two answers it
//! expects back.
//!
//! Ported from `openac_research/clients.py` and the event handling in
//! `controller.py`. Three parsers are settled by capture: the association
//! report (private 2, MAC plus RSSI), the client table (private 82, 38-byte
//! records) and the service list (private 30). Two answers matter: every
//! association report is echoed back as private 4 with the RSSI zeroed, and the
//! AP's own configuration checksum (private 65) is answered with private 133
//! carrying a single `01`.

#![allow(dead_code)]

/// The vendor element every private payload travels in.
pub const EL_VENDOR: u16 = 37;

pub const PRIVATE_STA_ASSOC: u16 = 2;
pub const PRIVATE_STA_ASSOC_RES: u16 = 4;
pub const PRIVATE_STA_DISASSOC: u16 = 3;
pub const PRIVATE_STA_IP: u16 = 77;
pub const PRIVATE_STA_STAT: u16 = 82;
pub const PRIVATE_RADIO_INFO: u16 = 37;
pub const PRIVATE_WLAN_LIST: u16 = 30;
pub const PRIVATE_DEAUTH: u16 = 90;
pub const PRIVATE_CONFIG_CHECKSUM: u16 = 65;
pub const PRIVATE_CONFIG_CHECK_RESULT: u16 = 133;

/// A name for a private type, for the diagnostic table. Types this controller
/// does not decode are still named when the firmware symbol table gives one,
/// because "private 84 arrives 300 times" is the question that starts the next
/// piece of research.
pub fn private_name(private_type: u16) -> &'static str {
    match private_type {
        2 => "sta_asso_req_info",
        3 => "sta_disasso_info",
        4 => "sta_asso_res_info",
        5 => "client_keep_alive",
        27 => "ac_info",
        30 => "wlan_list",
        33 => "rrm_neigh_list",
        37 => "wireless_res_info",
        42 => "free_auth_list",
        55 => "ap_led",
        57 => "led_op",
        61 => "usr_password",
        65 => "config_checksum",
        69 => "bandwidth_control",
        71 => "bcast_storm_ctrl",
        72 => "arp_defend",
        77 => "sta_ip",
        82 => "sta_statistics",
        87 => "roaming_control",
        89 => "roaming_result",
        90 => "sta_deauth_implicitly",
        97 => "dhcp_defend",
        98 => "nd_filter",
        99 => "security",
        133 => "config_check_result",
        141 => "clock",
        157 => "roam_silence_mode",
        192 => "wlan_extension",
        1024 => "add_wlan",
        1027 => "del_wlan",
        _ => "未命名",
    }
}

const STATISTICS_STRIDE: usize = 38;

/// One element 37 payload: vendor field, vendor type, private type, then the
/// private payload.
pub struct Vendor<'a> {
    pub vendor_type: u16,
    pub private_type: u16,
    pub payload: &'a [u8],
}

pub fn parse_vendor(body: &[u8]) -> Option<Vendor<'_>> {
    if body.len() < 10 {
        return None;
    }
    let vendor_type = u16::from_be_bytes([body[4], body[5]]);
    let private_type = u16::from_be_bytes([body[6], body[7]]);
    let length = u16::from_be_bytes([body[8], body[9]]) as usize;
    let payload = body.get(10..10 + length)?;
    Some(Vendor { vendor_type, private_type, payload })
}

fn mac(raw: &[u8]) -> String {
    raw.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(":")
}

/// What one element told us.
#[derive(Clone, Debug)]
pub enum Event {
    Associated { mac: String, rssi: i32, band: Option<u8>, trailing: Vec<u8> },
    Disassociated { mac: String },
    Address { mac: String, ipv4: String },
    Statistics(Vec<Statistic>),
    Services(Vec<(u8, String)>),
    RadioInfo { radio: u8, mode: u8, channel: u8, power: i8 },
}

#[derive(Clone, Debug)]
pub struct Statistic {
    pub mac: String,
    pub band: u8,
    pub rssi: i32,
    /// Negotiated rate in kbit/s, from the two bytes at offset 12. The unit is
    /// 0.5 Mbit/s, the same "twice the Mbps" code the rate sets use, so 135
    /// reads 67.5 Mbit/s — a plausible 2.4 GHz MCS7 rate and the value that
    /// moved while a client was downloading.
    pub rate_kbps: u32,
    /// The whole 38-byte record, hex, for the fields that are not identified.
    pub record: String,
}

/// Decode one private payload; None when it is not one this controller uses.
pub fn decode(private_type: u16, payload: &[u8]) -> Option<Event> {
    match private_type {
        PRIVATE_STA_ASSOC => decode_association(payload),
        PRIVATE_STA_DISASSOC | PRIVATE_DEAUTH => {
            // Same two shapes as the association report.
            let (body, _) = strip_band_prefix(payload)?;
            if body.len() < 6 {
                return None;
            }
            Some(Event::Disassociated { mac: mac(&body[..6]) })
        }
        PRIVATE_STA_IP => {
            // `prefix, MAC, family, IPv4`. The prefix is two bytes in the
            // earliest capture and four in the live one (`00 00 00 01`), so the
            // fixed tail is what is read: family and address from the end, the
            // MAC immediately in front of them.
            if payload.len() < 13 {
                return None;
            }
            let end = payload.len();
            Some(Event::Address {
                mac: mac(&payload[end - 11..end - 5]),
                ipv4: format!(
                    "{}.{}.{}.{}",
                    payload[end - 4],
                    payload[end - 3],
                    payload[end - 2],
                    payload[end - 1]
                ),
            })
        }
        PRIVATE_STA_STAT => decode_statistics(payload).map(Event::Statistics),
        PRIVATE_WLAN_LIST => decode_wlan_list(payload).map(Event::Services),
        PRIVATE_RADIO_INFO => decode_radio_info(payload),
        _ => None,
    }
}

/// Both reports can arrive as `band, flag, MAC, …` — which is what the AP
/// actually sends — or as a bare `MAC, …`. `band` is 1 for 2.4 GHz and 2 for
/// 5 GHz; the flag byte varies between captures (`01`, `06`, …) and is not
/// interpreted. A station MAC never starts with `01` (multicast), so the prefix
/// is only looked for when the payload is long enough to hold it.
fn strip_band_prefix(payload: &[u8]) -> Option<(&[u8], Option<u8>)> {
    if payload.len() >= 8 && matches!(payload[0], 1 | 2) {
        return Some((&payload[2..], Some(payload[0])));
    }
    if payload.len() < 6 {
        return None;
    }
    Some((payload, None))
}

fn decode_association(payload: &[u8]) -> Option<Event> {
    // The prefixed shape also carries the RSSI, so it is only accepted when
    // the value behind it is plausible; otherwise it is a bare MAC.
    let (mut body, mut band) = strip_band_prefix(payload)?;
    if band.is_some() {
        if body.len() < 10 {
            return None;
        }
        let candidate = i32::from_be_bytes([body[6], body[7], body[8], body[9]]);
        if !(-110..=0).contains(&candidate) {
            body = payload;
            band = None;
        }
    }
    if body.len() < 10 {
        return None;
    }
    Some(Event::Associated {
        mac: mac(&body[..6]),
        rssi: i32::from_be_bytes([body[6], body[7], body[8], body[9]]),
        band,
        trailing: body[10..].to_vec(),
    })
}

/// The answer to an association report: the same payload with the RSSI zeroed.
pub fn association_reply(payload: &[u8]) -> Option<Vec<u8>> {
    let mut reply = payload.to_vec();
    let offset = match strip_band_prefix(payload) {
        Some((_, Some(_))) => 8,
        Some((_, None)) => 6,
        None => return None,
    };
    if reply.len() < offset + 4 {
        return None;
    }
    reply[offset..offset + 4].copy_from_slice(&[0, 0, 0, 0]);
    Some(reply)
}

fn decode_statistics(payload: &[u8]) -> Option<Vec<Statistic>> {
    if payload.len() < 4 {
        return None;
    }
    let count = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let body = &payload[4..];
    if count == 0 || body.len() != count * STATISTICS_STRIDE {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let record = &body[index * STATISTICS_STRIDE..(index + 1) * STATISTICS_STRIDE];
        let rate = u16::from_be_bytes([record[12], record[13]]);
        out.push(Statistic {
            mac: mac(&record[..6]),
            band: record[6],
            rssi: record[10] as i8 as i32,
            rate_kbps: u32::from(rate) * 500,
            record: record.iter().map(|byte| format!("{byte:02x}")).collect(),
        });
    }
    Some(out)
}

fn decode_wlan_list(payload: &[u8]) -> Option<Vec<(u8, String)>> {
    // `!II` then one `(id, 32-byte SSID)` record per service. Which of the two
    // counters is the count is not fixed in the captures, so take the one that
    // divides the body exactly; an empty list clears what the AP reported.
    if payload.len() < 8 {
        return None;
    }
    let body = &payload[8..];
    let at_four = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    let at_zero = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let count = if at_four.checked_mul(33) == Some(body.len()) {
        at_four
    } else if at_zero.checked_mul(33) == Some(body.len()) {
        at_zero
    } else {
        return None;
    };
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let entry = &body[index * 33..(index + 1) * 33];
        let ssid = entry[1..]
            .split(|byte| *byte == 0)
            .next()
            .unwrap_or(&[]);
        out.push((entry[0], String::from_utf8_lossy(ssid).into_owned()));
    }
    Some(out)
}

/// Private 37 `wireless_res_info`: `radio, mode, channel, 00, power`.
fn decode_radio_info(payload: &[u8]) -> Option<Event> {
    if payload.len() < 5 || payload[3] != 0 {
        return None;
    }
    Some(Event::RadioInfo {
        radio: payload[0],
        mode: payload[1],
        channel: payload[2],
        power: payload[4] as i8,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_association_report_carries_the_mac_and_the_rssi() {
        // The 18-byte shape: a two-byte (band, 1) prefix, the MAC, the RSSI.
        let payload = [0x02, 0x01, 0xe2, 0xf1, 0xe1, 0x0b, 0x52, 0x42,
                       0xff, 0xff, 0xff, 0xd6, 0, 0, 0, 2, 0x20, 0x00];
        let event = decode(PRIVATE_STA_ASSOC, &payload).expect("association");
        match event {
            Event::Associated { mac, rssi, band, .. } => {
                assert_eq!(mac, "e2:f1:e1:0b:52:42");
                assert_eq!(rssi, -42);
                assert_eq!(band, Some(2));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn the_association_answer_zeroes_only_the_rssi() {
        let payload = [0x02, 0x01, 0xe2, 0xf1, 0xe1, 0x0b, 0x52, 0x42,
                       0xff, 0xff, 0xff, 0xd6, 0, 0, 0, 2, 0x20, 0x00];
        let reply = association_reply(&payload).unwrap();
        assert_eq!(&reply[8..12], &[0, 0, 0, 0]);
        assert_eq!(&reply[12..], &payload[12..]);
        assert_eq!(&reply[..8], &payload[..8]);
    }

    #[test]
    fn the_deassociation_report_may_carry_the_same_band_prefix() {
        let payload = [0x01, 0x01, 0x6c, 0x05, 0xd3, 0xc8, 0x0e, 0xa1, 0x00, 0x00];
        let event = decode(PRIVATE_STA_DISASSOC, &payload).expect("deassociation");
        match event {
            Event::Disassociated { mac } => assert_eq!(mac, "6c:05:d3:c8:0e:a1"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_bare_deassociation_report_is_still_a_mac() {
        let payload = [0x6c, 0x05, 0xd3, 0xc8, 0x0e, 0xa1];
        let event = decode(PRIVATE_STA_DISASSOC, &payload).expect("deassociation");
        match event {
            Event::Disassociated { mac } => assert_eq!(mac, "6c:05:d3:c8:0e:a1"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn the_flag_byte_of_the_prefix_is_not_a_one() {
        // The AP sends `band, flag, MAC, RSSI, …` and the flag changes: a real
        // 2.4 GHz client came in with 06 where the bench client had 01.
        let mut payload = vec![0x01, 0x06, 0x24, 0x59, 0xe5, 0x11, 0x29, 0x0a];
        payload.extend_from_slice(&(-60i32).to_be_bytes());
        payload.extend_from_slice(&[0, 0]);
        let event = decode(PRIVATE_STA_ASSOC, &payload).expect("association");
        match event {
            Event::Associated { mac, rssi, band, .. } => {
                assert_eq!(mac, "24:59:e5:11:29:0a");
                assert_eq!(rssi, -60);
                assert_eq!(band, Some(1));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn the_address_report_is_read_from_its_fixed_tail() {
        // What a live AP sent: a four-byte prefix, the MAC, the family, the
        // address. The earliest capture had a two-byte prefix, so both lengths
        // have to work.
        let live = [0, 0, 0, 1, 0x34, 0xb7, 0xda, 0x97, 0x8e, 0x5c, 1, 0xc0, 0xa8, 0x63, 0xcc];
        match decode(PRIVATE_STA_IP, &live).expect("address") {
            Event::Address { mac, ipv4 } => {
                assert_eq!(mac, "34:b7:da:97:8e:5c");
                assert_eq!(ipv4, "192.168.99.204");
            }
            other => panic!("unexpected {other:?}"),
        }
        let older = [0, 2, 0x34, 0xb7, 0xda, 0x97, 0x8e, 0x5c, 1, 0xc0, 0xa8, 0x63, 0xcc];
        match decode(PRIVATE_STA_IP, &older).expect("address") {
            Event::Address { mac, ipv4 } => {
                assert_eq!(mac, "34:b7:da:97:8e:5c");
                assert_eq!(ipv4, "192.168.99.204");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn the_client_table_is_one_fixed_record_per_client() {
        let mut payload = 1u32.to_be_bytes().to_vec();
        let mut record = vec![0u8; 38];
        record[..6].copy_from_slice(&[0x52, 0x69, 0x22, 0x64, 0x9b, 0x40]);
        record[6] = 2;
        record[10] = 0xbb; // -69
        payload.extend_from_slice(&record);
        let event = decode(PRIVATE_STA_STAT, &payload).expect("statistics");
        match event {
            Event::Statistics(records) => {
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].mac, "52:69:22:64:9b:40");
                assert_eq!(records[0].band, 2);
                assert_eq!(records[0].rssi, -69);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn the_client_table_record_carries_the_negotiated_rate() {
        let mut payload = 1u32.to_be_bytes().to_vec();
        let mut record = vec![0u8; 38];
        record[..6].copy_from_slice(&[0x34, 0xb7, 0xda, 0x97, 0x8e, 0x5c]);
        record[6] = 1;
        record[10] = 0xd4; // -44 dBm
        record[12] = 0x00;
        record[13] = 0x87; // 135 half-Mbit/s, i.e. 67.5 Mbit/s
        payload.extend_from_slice(&record);
        match decode(PRIVATE_STA_STAT, &payload).expect("statistics") {
            Event::Statistics(records) => {
                assert_eq!(records[0].rate_kbps, 67_500);
                assert_eq!(records[0].rssi, -44);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn the_service_list_is_a_radio_and_a_padded_ssid() {
        let mut payload = 1u32.to_be_bytes().to_vec();
        payload.extend_from_slice(&1u32.to_be_bytes());
        let mut entry = vec![0u8; 33];
        entry[0] = 2;
        entry[1..5].copy_from_slice(b"Test");
        payload.extend_from_slice(&entry);
        let event = decode(PRIVATE_WLAN_LIST, &payload).expect("services");
        match event {
            Event::Services(entries) => assert_eq!(entries, vec![(2, "Test".to_string())]),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn the_first_counter_may_be_the_service_count() {
        // RoomWifi on the 5 GHz radio and IOTWifi on 2.4 GHz, as the vendor AC
        // leaves them: the capture does not pin down which counter is which.
        let mut payload = 2u32.to_be_bytes().to_vec();
        payload.extend_from_slice(&0u32.to_be_bytes());
        for (id, ssid) in [(2u8, "RoomWifi"), (1u8, "IOTWifi")] {
            let mut entry = vec![0u8; 33];
            entry[0] = id;
            entry[1..1 + ssid.len()].copy_from_slice(ssid.as_bytes());
            payload.extend_from_slice(&entry);
        }
        let event = decode(PRIVATE_WLAN_LIST, &payload).expect("services");
        match event {
            Event::Services(entries) => {
                assert_eq!(entries, vec![(2, "RoomWifi".to_string()), (1, "IOTWifi".to_string())]);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn an_empty_service_list_clears_the_bss_list() {
        let payload = [0u8; 8];
        let event = decode(PRIVATE_WLAN_LIST, &payload).expect("services");
        match event {
            Event::Services(entries) => assert!(entries.is_empty()),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn the_radio_report_names_the_channel_the_ap_is_on() {
        let event = decode(PRIVATE_RADIO_INFO, &[1, 12, 6, 0, 19]).expect("radio");
        match event {
            Event::RadioInfo { radio, mode, channel, power } => {
                assert_eq!((radio, mode, channel, power), (1, 12, 6, 19));
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
