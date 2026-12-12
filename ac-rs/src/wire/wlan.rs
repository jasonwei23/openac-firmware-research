//! The WLAN service payloads: element 1024, private 99, and the follow-ups
//! (private 69 bandwidth control, private 192 extension) that a service needs
//! before an AP will bring its BSS up.
//!
//! Ported from `openac_research/wlan.py` and `controller.vendor_wlan_elements`,
//! both proven on the air against the TL-7AP5100HC.

#![allow(dead_code)]

use crate::config::{SecurityMode, Service};
use super::capwap;

/// The message type the vendor uses for a service: CAPWAP 0x0033DD01. A WLAN
/// is *not* sent as a Configuration Update Request, and the AP ignores one that
/// arrives that way.
pub const WLAN_MESSAGE: u8 = 0x01;
pub const WLAN_MESSAGE_TYPE: u32 = 0x0033_DD01;
/// The AP answers a service on the next type up, carrying the same id.
pub const WLAN_ACK_TYPE: u32 = 0x0033_DD02;

pub const EL_ADD_WLAN: u16 = 1024;
pub const EL_REMOVE_WLAN: u16 = 1027;
pub const PRIVATE_SECURITY: u16 = 99;
pub const PRIVATE_BANDWIDTH: u16 = 69;
pub const PRIVATE_EXTENSION: u16 = 192;
pub const PRIVATE_CHECKSUM: u16 = 65;

/// The vendor field these payloads carry; private 192 and the checksum use 0.
pub const VENDOR_FIELD: u32 = 0x1234_5678;
const CAPABILITY: u16 = 0x8000;
const VLAN_CANDIDATE: u16 = 0;
const SECURITY_U16: u16 = 100;
const SECURITY_U8_6: u8 = 3;
const SECURITY_U8_7: u8 = 0;
const AUTH_TYPE: u8 = 3;
const ENC_AES: u8 = 2;
const KEY_UPDATE: u32 = 86400;

/// The AC's `encryption` enum, which is what the AP checks first.
///
/// Only `0`, `1` and `4` are accepted by the AP firmware: probing `2`, `3` and
/// `5` produced no `0x0033DD02` and no BSS, so a mode that lands on one of
/// those cannot be pushed at all.
pub fn encryption_of(mode: SecurityMode) -> u8 {
    match mode {
        SecurityMode::Open => 0,
        SecurityMode::Wpa | SecurityMode::Wpa2 => 1,
        SecurityMode::Wpa3 => 4,
        SecurityMode::Enterprise => 2,
    }
}

/// Whether the AP firmware accepts this mode at all; `encryption_of` on a mode
/// the AP ignores is a message that is acknowledged by nobody.
pub fn accepts(mode: SecurityMode) -> bool {
    matches!(mode, SecurityMode::Open | SecurityMode::Wpa | SecurityMode::Wpa2 | SecurityMode::Wpa3)
}

/// FNV-1a over everything that changes the bytes a service puts on the air.
///
/// An AP that already holds a service under some `wlan id` acknowledges an add
/// for the same id and keeps the old SSID and key, so the engine compares this
/// signature with the one it last pushed and removes the binding first when
/// they differ.
pub fn signature(service: &Service) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    fn absorb(mut hash: u64, bytes: &[u8]) -> u64 {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(PRIME);
        }
        hash
    }
    let mut hash = OFFSET;
    hash = absorb(hash, service.ssid.as_bytes());
    hash = absorb(hash, &[encryption_of(service.security), u8::from(service.hidden)]);
    hash = absorb(hash, service.psk.as_bytes());
    hash = absorb(hash, &service.radius.address.as_bytes());
    hash = absorb(hash, &service.radius.port.to_be_bytes());
    hash = absorb(hash, &service.radius.accounting_port.to_be_bytes());
    hash = absorb(hash, service.radius.secret.as_bytes());
    hash = absorb(hash, &service.vlan.unwrap_or(0).to_be_bytes());
    hash = absorb(hash, &[u8::from(service.vlan.is_some())]);
    hash = absorb(hash, &service.limit_up_kbps.to_be_bytes());
    hash = absorb(hash, &service.limit_down_kbps.to_be_bytes());
    absorb(hash, &service.client_limit.to_be_bytes())
}

/// One element 37 with the vendor's framing: field, type, private type, length.
pub fn vendor_element(private_type: u16, payload: &[u8], vendor_field: u32, vendor_type: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(payload.len() + 10);
    body.extend_from_slice(&vendor_field.to_be_bytes());
    body.extend_from_slice(&vendor_type.to_be_bytes());
    body.extend_from_slice(&private_type.to_be_bytes());
    body.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    body.extend_from_slice(payload);
    capwap::encode_element(capwap::EL_VENDOR_PAYLOAD, &body)
}

fn hidden_flag(hidden: bool) -> u8 {
    if hidden {
        0
    } else {
        1
    }
}

/// Element 1024: the service itself.
pub fn add_wlan(radio_id: u8, wlan_id: u8, ssid: &str, hidden: bool) -> Vec<u8> {
    let ssid = ssid.as_bytes();
    let ssid = &ssid[..ssid.len().min(32)];
    let mut payload = Vec::with_capacity(19 + ssid.len());
    payload.push(radio_id);
    payload.push(wlan_id);
    payload.extend_from_slice(&CAPABILITY.to_be_bytes());
    payload.extend_from_slice(&[0, 0]); // key index and status
    payload.extend_from_slice(&[0, 0]); // inline key length
    payload.extend_from_slice(&[0; 6]); // group TSC
    payload.extend_from_slice(&[0, 0, 0, 1, hidden_flag(hidden)]);
    payload.extend_from_slice(ssid);
    capwap::encode_element(EL_ADD_WLAN, &payload)
}

/// Private 99: the service's security parameters, and its key.
pub fn security(service: &Service, radio_id: u8, wlan_id: u8) -> Result<Vec<u8>, String> {
    let encryption = encryption_of(service.security);
    let mut payload = Vec::with_capacity(48);
    payload.push(radio_id);
    payload.push(wlan_id);
    let vlan = service.vlan.unwrap_or(VLAN_CANDIDATE);
    payload.extend_from_slice(&vlan.to_be_bytes());
    payload.extend_from_slice(&SECURITY_U16.to_be_bytes());
    payload.push(SECURITY_U8_6);
    payload.push(SECURITY_U8_7);
    payload.push(encryption);
    let secret: Vec<u8> = match service.security {
        SecurityMode::Open => Vec::new(),
        SecurityMode::Enterprise => service.radius.secret.as_bytes().to_vec(),
        _ => service.psk.as_bytes().to_vec(),
    };
    if encryption == 0 {
        return Ok(payload);
    }
    payload.push(AUTH_TYPE);
    payload.push(ENC_AES);
    payload.extend_from_slice(&KEY_UPDATE.to_be_bytes());
    if encryption == 2 {
        // Three server slots: the vendor repeats its only server three times.
        let octets = ipv4(&service.radius.address)?;
        for _ in 0..3 {
            payload.push(1);
            payload.extend_from_slice(&octets);
        }
        let port = service.radius.port;
        let acct = service.radius.accounting_port;
        payload.extend_from_slice(&port.to_be_bytes());
        payload.extend_from_slice(&acct.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        if secret.is_empty() {
            return Err("企业级服务需要共享密钥".to_string());
        }
    } else if secret.is_empty() {
        return Err("加密服务需要密钥".to_string());
    }
    payload.extend_from_slice(&(secret.len() as u16).to_be_bytes());
    payload.extend_from_slice(&secret);
    Ok(payload)
}

/// The pair of elements one radio needs for one service.
pub fn add_wlan_elements(service: &Service, radio_id: u8) -> Result<Vec<u8>, String> {
    let wlan_id = service.id as u8;
    let mut block = add_wlan(radio_id, wlan_id, &service.ssid, service.hidden);
    let body = security(service, radio_id, wlan_id)?;
    block.extend(vendor_element(PRIVATE_SECURITY, &body, VENDOR_FIELD, PRIVATE_SECURITY));
    Ok(block)
}

/// Element 1027: remove one service from one radio.
pub fn remove_wlan(radio_id: u8, wlan_id: u8) -> Vec<u8> {
    capwap::encode_element(EL_REMOVE_WLAN, &[radio_id, wlan_id])
}

/// Private 69: the per-service bandwidth control the AP needs before it brings
/// the BSS up. `enabled` is 1 for unlimited, 2 when a limit is set.
pub fn bandwidth(radio_id: u8, wlan_id: u8, uplink_kbps: u32, downlink_kbps: u32) -> Vec<u8> {
    let enabled: u8 = if uplink_kbps != 0 || downlink_kbps != 0 { 2 } else { 1 };
    let mut payload = Vec::with_capacity(11);
    payload.push(enabled);
    payload.extend_from_slice(&uplink_kbps.to_be_bytes());
    payload.extend_from_slice(&downlink_kbps.to_be_bytes());
    payload.push(radio_id);
    payload.push(wlan_id);
    payload
}

/// Private 192: sent once per radio after a secured service.
pub fn extension(radio_id: u8, wlan_id: u8) -> Vec<u8> {
    vec![radio_id, 0x00, 0x00, 0x00, 0x08, wlan_id, 0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00]
}

fn ipv4(text: &str) -> Result<[u8; 4], String> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return Err(format!("{text} 不是 IPv4 地址"));
    }
    let mut out = [0u8; 4];
    for (index, part) in parts.iter().enumerate() {
        out[index] = part.parse::<u8>().map_err(|_| format!("{text} 不是 IPv4 地址"))?;
    }
    Ok(out)
}

/// The whole vendor WLAN message, which is neither a Configuration Update nor
/// a standard type: header type 0x0033DD01, one service's elements.
pub fn wlan_message(sequence: u8, elements: &[u8]) -> Vec<u8> {
    let declared = elements.len() as u16 + capwap::VENDOR_LENGTH_SKEW;
    let mut out = Vec::with_capacity(16 + elements.len());
    out.push(0x00);
    out.push(0x10);
    out.push(0x43);
    out.push(0x00);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&WLAN_MESSAGE_TYPE.to_be_bytes());
    out.push(sequence);
    out.extend_from_slice(&declared.to_be_bytes());
    out.push(0);
    out.extend_from_slice(elements);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Radius, Service};

    fn service() -> Service {
        Service {
            id: 2,
            ssid: "IOTWifi".to_string(),
            security: SecurityMode::Wpa2,
            psk: "962978926".to_string(),
            ..Service::default()
        }
    }

    #[test]
    fn a_secured_service_matches_the_reference_builder() {
        // Byte for byte what openac_research's proven builder produces for the
        // same service, so the two implementations cannot drift apart.
        let mut secured = service();
        secured.id = 0;
        secured.ssid = "OpenAC-Test".to_string();
        secured.psk = "Synthetic-Fixture-Key-0001".to_string();
        let expected = "0400001e010080000000000000000000000000000001014f70656e41432d54657374\
002500351234567800630063002b010000000064030001030200015180001a\
53796e7468657469632d466978747572652d4b65792d30303031";
        let actual: String = add_wlan_elements(&secured, 1)
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn the_captured_service_layout_is_reproduced() {
        // The vendor's own IOTWifi add, from the capture's description:
        //   1024: 01 01 8000 0000 0000 0000000000 00 0000 01 01 "IOTWifi"
        let element = add_wlan(1, 1, "IOTWifi", false);
        assert_eq!(&element[..2], &[0x04, 0x00]);
        let payload = &element[4..];
        assert_eq!(&payload[..10], &[0x01, 0x01, 0x80, 0x00, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&payload[14..19], &[0, 0, 0, 1, 1]);
        assert_eq!(&payload[19..], b"IOTWifi");
    }

    #[test]
    fn a_hidden_service_flips_the_last_flag() {
        let element = add_wlan(1, 3, "x", true);
        assert_eq!(element[4 + 18], 0);
        assert_eq!(element[4 + 19..], *b"x");
    }

    #[test]
    fn a_secured_service_carries_the_key_and_the_mode() {
        let body = security(&service(), 1, 1).unwrap();
        assert_eq!(&body[..2], &[1, 1]);
        assert_eq!(body[8], 1); // WPA/WPA2
        assert_eq!(body[9], AUTH_TYPE);
        assert_eq!(body[10], ENC_AES);
        let tail = &body[body.len() - 11..];
        assert_eq!(&tail[..2], &[0, 9]);
        assert_eq!(&tail[2..], b"962978926");
    }

    #[test]
    fn an_enterprise_service_lists_three_servers() {
        let mut enterprise = service();
        enterprise.security = SecurityMode::Enterprise;
        enterprise.radius = Radius {
            address: "192.168.99.9".to_string(),
            port: 1812,
            accounting_port: 1813,
            secret: "radpass".to_string(),
        };
        let body = security(&enterprise, 1, 4).unwrap();
        assert_eq!(body[8], 2);
        let at = 15; // after radio, wlan, vlan, u16, u8, u8, mode, auth, enc, key update
        for slot in 0..3 {
            assert_eq!(body[at + slot * 5], 1);
            assert_eq!(&body[at + slot * 5 + 1..at + slot * 5 + 5], &[192, 168, 99, 9]);
        }
        let ports = at + 15;
        assert_eq!(&body[ports..ports + 2], &1812u16.to_be_bytes());
        assert_eq!(&body[ports + 2..ports + 4], &1813u16.to_be_bytes());
        assert_eq!(&body[ports + 6..ports + 8], &7u16.to_be_bytes());
        assert_eq!(&body[ports + 8..], b"radpass");
    }

    #[test]
    fn the_wlan_message_uses_the_vendor_type() {
        let message = wlan_message(5, &[0xaa, 0xbb]);
        assert_eq!(&message[..4], &[0x00, 0x10, 0x43, 0x00]);
        assert_eq!(&message[8..12], &0x0033_DD01u32.to_be_bytes());
        assert_eq!(message[12], 5);
        assert_eq!(&message[13..15], &[0, 5]);
    }
}
