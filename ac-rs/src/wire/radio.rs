//! The per-radio configuration block: the seven to nine elements the vendor
//! sends for one radio, in its own order.
//!
//! Ported from `openac_research/radio.py`. Every offset here was pinned by a
//! differential on the real AC, so the block is built and not patched: element
//! 31 runs the radio, 1028 sets the channel, 1041 the power, 1046 the beacon
//! timing, private 8 the RSSI thresholds, private 10 the rate sets and private
//! 142 the band marker.
//!
//! The rate windows inside private 10 are reproduced from the capture. Building
//! them from the console's rate page is the next step; the offsets are in
//! `radio.py` for when it is wanted.

#![allow(dead_code)]

use super::capwap;
use super::wlan::vendor_element;
use crate::config::Radio;

const ELEMENT_RADIO_ADMIN_STATE: u16 = 31;
const ELEMENT_DSS_CONTROL: u16 = 1028;
const ELEMENT_MAC_OPERATION: u16 = 1030;
const ELEMENT_TX_POWER: u16 = 1041;
const ELEMENT_WTP_RADIO_CONFIGURATION: u16 = 1046;
const PRIVATE_CUSTOM_RADIO_PARAM: u16 = 8;
const PRIVATE_RATE: u16 = 10;
const PRIVATE_11AC_RATE: u16 = 43;
const PRIVATE_11AX_RATE: u16 = 160;
const PRIVATE_FRAME_RATE_CONTROL: u16 = 142;

/// `rf_entry.mode`: 12 on 2.4 GHz, 13 on 5 GHz.
const MODE_2G: u8 = 12;
const MODE_5G: u8 = 13;
/// Last byte of private 142.
const BAND_MARKER_2G: u8 = 0x0b;
const BAND_MARKER_5G: u8 = 0x0c;
const RATE_11AC_CONSTANT: u8 = 0x0b;
const RATE_11AX_CONSTANT: u8 = 0x17;
const RATE_SET_CONSTANT: u8 = 0x0c;

const CUSTOM_PREFIX: [u8; 15] = [0x02, 0x01, 0x01, 0x00, 0x00, 0x01, 0x01, 0x00,
                                 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x01];
const CUSTOM_SUFFIX: [u8; 6] = [0x0f, 0x00, 0x00, 0x00, 0x00, 0x00];

const RATE_SET_HEX: &str = "18300000000000122448606c00000000020400000b1600000002\
040b1600000000000000000c1218243048606c0000000000ff1f00";

/// The bandwidth selector element 1028 carries.
///
/// Every capture of both bands has `2` here, the vendor form's "自动" choice,
/// and writing anything else does nothing: with `0` here and the console set to
/// 20 MHz, a 5 GHz radio kept broadcasting an 80 MHz beacon (VHT operation
/// `channel width: 1`, centre segments 42 and 50), and the same after a fresh
/// Join. So the AP picks the width itself and this stays at the captured value;
/// the console says so instead of offering a choice that is not sent.
const BANDWIDTH_AUTO: u8 = 2;

/// What the console shows for a radio's width: whatever the AP chose. Kept as a
/// function so the reason lives in one place.
pub fn width_note(width_mhz: u16) -> &'static str {
    let _ = width_mhz;
    "由 AP 自动决定（未下发）"
}

fn rate_set_payload(radio_id: u8) -> Vec<u8> {
    let body = super::push::decode_hex(RATE_SET_HEX).expect("rate set");
    let mut payload = Vec::with_capacity(body.len() + 2);
    payload.push(radio_id);
    payload.push(RATE_SET_CONSTANT);
    payload.extend_from_slice(&body);
    payload
}

/// One radio's whole block, in the vendor's element order.
#[cfg(test)]
fn radio_block(radio: &Radio) -> Vec<u8> {
    configured_block(radio, None)
}

pub fn configured_block(radio: &Radio, rates: Option<&crate::config::Rates>) -> Vec<u8> {
    let radio_id = radio.id;
    let band_5g = radio.band == "5g";
    let mode = if band_5g { MODE_5G } else { MODE_2G };
    let power = radio.tx_power_dbm.clamp(1, 30) as u8;
    let kick = radio.rssi_kick_dbm.clamp(-128, 0) as i8 as u8;

    let mut block = Vec::with_capacity(300);
    // 31: radio on or off.
    block.extend(capwap::encode_element(
        ELEMENT_RADIO_ADMIN_STATE,
        &[radio_id, u8::from(radio.enabled)],
    ));
    // 1028: channel and the captured bandwidth selector, four reserved bytes.
    block.extend(capwap::encode_element(
        ELEMENT_DSS_CONTROL,
        &[radio_id, 0, radio.channel as u8, BANDWIDTH_AUTO, 0, 0, 0, 0],
    ));
    // 1030: MAC thresholds, exactly as captured.
    let mut mac = Vec::with_capacity(16);
    mac.extend_from_slice(&[radio_id, 0]);
    mac.extend_from_slice(&2346u16.to_be_bytes()); // RTS threshold
    mac.extend_from_slice(&[0, 0]); // short and long retry
    mac.extend_from_slice(&2346u16.to_be_bytes()); // fragmentation threshold
    mac.extend_from_slice(&0u16.to_be_bytes()); // TX MSDU lifetime
    mac.extend_from_slice(&0u16.to_be_bytes()); // RX MSDU lifetime
    mac.extend_from_slice(&[0; 4]);
    block.extend(capwap::encode_element(ELEMENT_MAC_OPERATION, &mac));
    // 1041: transmit power in dBm.
    block.extend(capwap::encode_element(ELEMENT_TX_POWER, &[radio_id, 0, 0, power]));
    // 1046: DTIM, beacon interval and regulatory country.
    let mut wtp = Vec::with_capacity(16);
    wtp.extend_from_slice(&[radio_id, 1, 8, 1]);
    wtp.extend_from_slice(&[0; 6]);
    wtp.extend_from_slice(&100u16.to_be_bytes());
    wtp.extend_from_slice(b"CN ");
    wtp.push(0);
    block.extend(capwap::encode_element(ELEMENT_WTP_RADIO_CONFIGURATION, &wtp));
    // Private 8: the RSSI admission floor and the weak-signal kick.
    let mut custom = Vec::with_capacity(2 + CUSTOM_PREFIX.len() + 3 + CUSTOM_SUFFIX.len());
    custom.extend_from_slice(&[radio_id, mode]);
    custom.extend_from_slice(&CUSTOM_PREFIX);
    custom.extend_from_slice(&[kick, 1, kick]);
    custom.extend_from_slice(&CUSTOM_SUFFIX);
    block.extend(vendor_element(PRIVATE_CUSTOM_RADIO_PARAM, &custom, 0, 0));
    // Private 10: the rate sets.
    let rate_payload = match rates {
        Some(r) => {
            let mut payload = super::settings::rate_bytes(r).expect("validated rate settings");
            payload[0] = radio_id;
            payload.to_vec()
        }
        None => rate_set_payload(radio_id),
    };
    block.extend(vendor_element(PRIVATE_RATE, &rate_payload, 0, 0));
    if band_5g {
        block.extend(vendor_element(
            PRIVATE_11AC_RATE,
            &[radio_id, 0, if rates.is_some_and(|r| r.disable_11ac) {0} else {RATE_11AC_CONSTANT}, 0],
            0,
            0,
        ));
    }
    block.extend(vendor_element(
        PRIVATE_11AX_RATE,
        &[radio_id, 0, if rates.is_some_and(|r| r.disable_11ax) {0} else {RATE_11AX_CONSTANT}, 0],
        0,
        0,
    ));
    let marker = if band_5g { BAND_MARKER_5G } else { BAND_MARKER_2G };
    block.extend(vendor_element(
        PRIVATE_FRAME_RATE_CONTROL,
        &[radio_id, 0, 1, 0, 0, 0, 0, marker],
        0,
        0,
    ));
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    fn radio(band: &str, channel: u16, power: i8) -> Radio {
        Radio {
            id: if band == "5g" { 2 } else { 1 },
            band: band.to_string(),
            channel,
            width_mhz: 20,
            tx_power_dbm: power,
            enabled: true,
            rssi_kick_dbm: -80,
        }
    }

    #[test]
    fn the_block_starts_with_the_vendor_head() {
        let block = radio_block(&radio("2.4g", 6, 19));
        let elements = capwap::decode_elements(&block).unwrap();
        let kinds: Vec<u16> = elements.iter().map(|(kind, _)| *kind).collect();
        assert_eq!(&kinds[..5], &[31, 1028, 1030, 1041, 1046]);
        assert_eq!(elements[1].1[2], 6, "channel");
        assert_eq!(elements[3].1[3], 19, "power");
    }

    #[test]
    fn the_bandwidth_selector_stays_at_the_captured_value() {
        // Writing 20/40/80 into element 1028 changed nothing on the air, so the
        // console's width is not sent and the captured 2 stays.
        for width in [0u16, 20, 40, 80, 160] {
            let mut settings = radio("5g", 40, 20);
            settings.width_mhz = width;
            let block = radio_block(&settings);
            let elements = capwap::decode_elements(&block).unwrap();
            assert_eq!(elements[1].1[3], 2, "{width} MHz");
        }
    }

    #[test]
    fn the_five_ghz_block_carries_the_eleven_ac_rate() {
        let block = radio_block(&radio("5g", 36, 23));
        let elements = capwap::decode_elements(&block).unwrap();
        let privates: Vec<u16> = elements
            .iter()
            .filter(|(kind, _)| *kind == capwap::EL_VENDOR_PAYLOAD)
            .map(|(_, body)| u16::from_be_bytes([body[6], body[7]]))
            .collect();
        assert_eq!(privates, vec![8, 10, 43, 160, 142]);
        let two_g = radio_block(&radio("2.4g", 6, 19));
        let two_g_elements = capwap::decode_elements(&two_g).unwrap();
        let two_g_privates: Vec<u16> = two_g_elements
            .iter()
            .filter(|(kind, _)| *kind == capwap::EL_VENDOR_PAYLOAD)
            .map(|(_, body)| u16::from_be_bytes([body[6], body[7]]))
            .collect();
        assert_eq!(two_g_privates, vec![8, 10, 160, 142]);
    }

    #[test]
    fn the_band_marker_follows_the_band() {
        for (band, marker) in [("2.4g", 0x0bu8), ("5g", 0x0cu8)] {
            let block = radio_block(&radio(band, 6, 19));
            let elements = capwap::decode_elements(&block).unwrap();
            let last = elements.last().unwrap();
            assert_eq!(*last.1.last().unwrap(), marker);
        }
    }
}
