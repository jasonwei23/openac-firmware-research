//! What an AP is sent: the recorded system sequence, the three recorded
//! templates, and the element helpers the CAPWAP messages are built from.
//!
//! The bytes come from a capture of the vendor AC (see `system_push.py` on the
//! Python side of this project). Replaying them is not laziness: the AP's own
//! parser rejects several RFC-mandatory elements and insists on the vendor's
//! length quirk, so the frames that are known to work are the ones reproduced.

#![allow(dead_code)]

use super::capwap;
use serde::Deserialize;
use std::sync::OnceLock;

const RECORDED_JSON: &str = include_str!("recorded.json");

#[derive(Deserialize)]
struct Recorded {
    system: Vec<String>,
}

/// The captured Configuration Update element blocks, in the vendor's order.
pub fn recorded_system() -> &'static [Vec<u8>] {
    static BLOCKS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    BLOCKS.get_or_init(|| {
        let parsed: Recorded = serde_json::from_str(RECORDED_JSON).expect("recorded.json");
        parsed
            .system
            .iter()
            .map(|block| decode_hex(block).expect("recorded block is hex"))
            .collect()
    })
}

pub fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = text.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
    if clean.len() % 2 != 0 {
        return Err("十六进制长度不是偶数".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.chunks(2) {
        let text = std::str::from_utf8(pair).map_err(|_| "十六进制里出现了非 ASCII".to_string())?;
        out.push(u8::from_str_radix(text, 16).map_err(|_| format!("不是十六进制: {text}"))?);
    }
    Ok(out)
}

pub fn result_code(code: u32) -> Vec<u8> {
    capwap::encode_element(capwap::EL_RESULT_CODE, &code.to_be_bytes())
}

/// AC Descriptor (element 1): the station and WTP limits the AP reads.
pub fn ac_descriptor() -> Vec<u8> {
    let mut payload = Vec::with_capacity(12);
    payload.extend_from_slice(&0u16.to_be_bytes()); // stations
    payload.extend_from_slice(&0u16.to_be_bytes()); // limit
    payload.extend_from_slice(&0u16.to_be_bytes()); // active WTPs
    payload.extend_from_slice(&0u16.to_be_bytes()); // max WTPs
    payload.extend_from_slice(&capwap::DTLS_POLICY_CLEAR.to_be_bytes());
    payload.extend_from_slice(&0u16.to_be_bytes()); // reserved
    capwap::encode_element(capwap::EL_AC_DESCRIPTOR, &payload)
}

pub fn ac_name(name: &str) -> Vec<u8> {
    capwap::encode_element(capwap::EL_AC_NAME, name.as_bytes())
}

pub fn control_ipv4(address: &str) -> Result<Vec<u8>, String> {
    let octets = ipv4_octets(address)?;
    Ok(capwap::encode_element(capwap::EL_CAPWAP_CONTROL_IPV4, &octets))
}

pub fn idle_timeout(seconds: u16) -> Vec<u8> {
    capwap::encode_element(23, &(seconds as u32).to_be_bytes())
}

/// Element 54, the AC's local IPv6 address: zero here, as in every capture.
pub fn local_ipv6() -> Vec<u8> {
    capwap::encode_element(capwap::EL_LOCAL_IPV6, &[0u8; 16])
}

fn ipv4_octets(address: &str) -> Result<[u8; 4], String> {
    let parts: Vec<&str> = address.split('.').collect();
    if parts.len() != 4 {
        return Err(format!("{address} 不是 IPv4 地址"));
    }
    let mut out = [0u8; 4];
    for (index, part) in parts.iter().enumerate() {
        out[index] = part
            .parse::<u8>()
            .map_err(|_| format!("{address} 不是 IPv4 地址"))?;
    }
    Ok(out)
}

/// The recorded responses, patched for this controller.
///
/// All three are optional: without them the controller builds the minimal
/// frames itself. The recorded Join Response matters most - it carries the two
/// IEEE 802.11 radio information elements that tell an AP which radios it may
/// run, which this project does not build yet.
#[derive(Default, Clone)]
pub struct Templates {
    pub discovery: Option<Vec<u8>>,
    pub join: Option<Vec<u8>>,
    pub status: Option<Vec<u8>>,
}

const SEQUENCE_AT: usize = 12;
/// Element 37 (vendor) with private type 27 (`ac_info`) and a six-byte payload.
const AC_INFO_PREFIX: [u8; 14] =
    [0x00, 0x25, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0x1b, 0x00, 0x06];

impl Templates {
    pub fn load(
        discovery: &std::path::Path,
        join: &std::path::Path,
        status: &std::path::Path,
    ) -> Templates {
        Templates {
            discovery: read_template(discovery),
            join: read_template(join),
            status: read_template(status),
        }
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if self.discovery.is_some() {
            parts.push("发现");
        }
        if self.join.is_some() {
            parts.push("加入");
        }
        if self.status.is_some() {
            parts.push("状态");
        }
        if parts.is_empty() {
            "无".to_string()
        } else {
            parts.join("、")
        }
    }

    /// A recorded response with only its sequence number replaced.
    pub fn with_sequence(template: &[u8], sequence: u8) -> Vec<u8> {
        let mut reply = template.to_vec();
        if reply.len() > SEQUENCE_AT {
            reply[SEQUENCE_AT] = sequence;
        }
        reply
    }

    /// Put the AC's MAC into the `ac_info` element of a recorded Join Response.
    pub fn patch_join_mac(template: &[u8], mac: [u8; 6]) -> Result<Vec<u8>, String> {
        let at = template
            .windows(AC_INFO_PREFIX.len())
            .position(|window| window == AC_INFO_PREFIX)
            .ok_or("录制的 Join Response 里没有 ac_info 元素")?;
        let mut reply = template.to_vec();
        let start = at + AC_INFO_PREFIX.len();
        if start + 6 > reply.len() {
            return Err("Join Response 的 ac_info 元素被截断".to_string());
        }
        reply[start..start + 6].copy_from_slice(&mac);
        Ok(reply)
    }

    /// Replace the AC's own IPv4 address in a recorded Configuration Status
    /// Response: element 2 is the address, element 3 the IPv6 one.
    pub fn patch_status_address(template: &[u8], address: &str) -> Result<Vec<u8>, String> {
        let octets = ipv4_octets(address)?;
        let header = 16; // CAPWAP header 8 + control header 8
        if template.len() < header {
            return Err("Configuration Status Response 太短".to_string());
        }
        let mut out = template[..header].to_vec();
        let mut at = header;
        while at + 4 <= template.len() {
            let kind = u16::from_be_bytes([template[at], template[at + 1]]);
            let length = u16::from_be_bytes([template[at + 2], template[at + 3]]) as usize;
            let end = at + 4 + length;
            if end > template.len() {
                return Err("Configuration Status Response 的元素越界".to_string());
            }
            if kind == 2 && length == 4 {
                out.extend_from_slice(&template[at..at + 4]);
                out.extend_from_slice(&octets);
            } else {
                out.extend_from_slice(&template[at..end]);
            }
            at = end;
        }
        out.extend_from_slice(&template[at..]);
        Ok(out)
    }
}

fn read_template(path: &std::path::Path) -> Option<Vec<u8>> {
    let bytes = std::fs::read(path).ok()?;
    if path.extension().and_then(|value| value.to_str()) == Some("json") {
        let text = String::from_utf8(bytes).ok()?;
        let value: serde_json::Value = serde_json::from_str(&text).ok()?;
        for key in ["join_response", "status_response", "discovery_response"] {
            if let Some(hex) = value.get(key).and_then(|value| value.as_str()) {
                return decode_hex(hex).ok();
            }
        }
        return None;
    }
    if bytes.is_empty() {
        None
    } else {
        Some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_recorded_blocks_are_hex_and_start_with_an_element() {
        let blocks = recorded_system();
        assert!(blocks.len() > 20);
        for block in blocks {
            assert!(!block.is_empty());
            let kind = u16::from_be_bytes([block[0], block[1]]);
            assert!(kind < 2000, "元素类型 {kind} 看起来不对");
        }
    }

    #[test]
    fn hex_decoding_rejects_odd_input() {
        assert_eq!(decode_hex("00 25 ab").unwrap(), vec![0x00, 0x25, 0xab]);
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
    }

    #[test]
    fn the_join_mac_is_written_where_the_capture_has_it() {
        let mut frame = vec![0u8; 40];
        frame[..14].copy_from_slice(&AC_INFO_PREFIX);
        let patched = Templates::patch_join_mac(&frame, [1, 2, 3, 4, 5, 6]).unwrap();
        assert_eq!(&patched[14..20], &[1, 2, 3, 4, 5, 6]);
    }
}
