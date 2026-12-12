//! The roaming control block the AC pushes to every AP.
//!
//! Private type 87, `CWVendorInfo_roaming_control` in the AP's symbol table, is
//! 36 bytes carrying the roaming settings of both radios. Ported from
//! `openac_research/roam.py`, whose offsets were matched against the AC's own
//! `apmng_roam` object and confirmed in four captures on both APs:
//!
//! ```text
//! 01 01 01 | 01 bf 00 b0 14 00 0a | 01 bf 00 ab 14 00 0a | 01 08 02 02 | 00 * 15
//! 11k 11v 11r  2.4 GHz block        5 GHz block          counts        unused
//! ```
//!
//! Each band block is `marker, trigger dBm, kick, admission floor dBm, rate
//! trigger Mbps, 0, low-rate floor Mbps`. The flags at the front are what the
//! AP turns into its 802.11k/v/r capabilities, so they are observable in a
//! beacon: turning `11k` off drops `RadioMeasure` from the capability field.

use super::wlan::{vendor_element, VENDOR_FIELD};
use crate::config::Roam;

pub const PRIVATE_ROAMING_CONTROL: u16 = 87;

/// Private 90, `sta_deauth_implicitly_res_info`: drop this client, it is served
/// elsewhere now. This is the action a band-steering or load-balancing decision
/// turns into.
pub const PRIVATE_IMPLICIT_DEAUTH: u16 = 90;
/// Private 57, `led_op`: the status LED of the AP.
pub const PRIVATE_LED: u16 = 57;

const BLOCK_MARKER: u8 = 0x01;
const PADDING: usize = 15;

fn band_block(trigger: i8, kick: bool, low_rssi: i8, rate_trigger: u8, low_rate: u8) -> [u8; 7] {
    [
        BLOCK_MARKER,
        trigger as u8,
        u8::from(kick),
        low_rssi as u8,
        rate_trigger,
        0,
        low_rate,
    ]
}

/// The 36-byte payload private 87 carries.
pub fn roaming_payload(roam: &Roam) -> Vec<u8> {
    let mut payload = Vec::with_capacity(36);
    payload.push(u8::from(roam.enabled && roam.feature_11k));
    payload.push(u8::from(roam.enabled && roam.feature_11v));
    payload.push(u8::from(roam.enabled && roam.feature_11r));
    payload.extend_from_slice(&band_block(
        roam.band2_trigger_dbm,
        roam.band2_low_rssi_kick,
        roam.band2_low_rssi_dbm,
        roam.band2_rate_trigger_mbps,
        roam.band2_low_rate_mbps,
    ));
    payload.extend_from_slice(&band_block(
        roam.band5_trigger_dbm,
        roam.band5_low_rssi_kick,
        roam.band5_low_rssi_dbm,
        roam.band5_rate_trigger_mbps,
        roam.band5_low_rate_mbps,
    ));
    payload.extend_from_slice(&[
        roam.roam_count,
        roam.difference_db,
        roam.blacklist_minutes,
        roam.default_roam_count,
    ]);
    payload.extend(std::iter::repeat(0u8).take(PADDING));
    payload
}

/// One element 37 / private 87 for a Configuration Update Request.
pub fn roaming_control(roam: &Roam) -> Vec<u8> {
    vendor_element(
        PRIVATE_ROAMING_CONTROL,
        &roaming_payload(roam),
        VENDOR_FIELD,
        PRIVATE_ROAMING_CONTROL,
    )
}

/// One element 37 / private 57, `led_op`: the AP's status LED.
///
/// The captured value is four zero bytes. The vendor page only offers "on" and
/// "off", and the first byte is the only one that differs between them, so that
/// is what this writes; the other three stay zero as captured.
pub fn led_op(enabled: bool) -> Vec<u8> {
    let payload = [u8::from(!enabled), 0, 0, 0];
    vendor_element(PRIVATE_LED, &payload, VENDOR_FIELD, PRIVATE_LED)
}

/// One element 37 / private 90 asking an AP to drop a client: `band, flags, MAC`.
///
/// The band byte is the one the client is on (1 = 2.4 GHz, 2 = 5 GHz), which is
/// how the AP picks the radio to deauthenticate it on.
pub fn implicit_deauth(band: u8, mac: &[u8; 6]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(8);
    payload.push(band);
    payload.push(0x06);
    payload.extend_from_slice(mac);
    vendor_element(PRIVATE_IMPLICIT_DEAUTH, &payload, VENDOR_FIELD, PRIVATE_IMPLICIT_DEAUTH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_captured_block_is_reproduced_byte_for_byte() {
        // The 36 bytes the vendor AC sent on both bench APs.
        let captured = [
            0x01, 0x01, 0x01, 0x01, 0xbf, 0x00, 0xb0, 0x14, 0x00, 0x0a, 0x01, 0xbf, 0x00, 0xab,
            0x14, 0x00, 0x0a, 0x01, 0x08, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut roam = Roam::default();
        roam.band2_trigger_dbm = -65;
        roam.band5_trigger_dbm = -65;
        roam.band2_low_rssi_dbm = -80;
        roam.band5_low_rssi_dbm = -85;
        assert_eq!(roaming_payload(&roam), captured);    }

    #[test]
    fn the_feature_switches_and_floors_move_the_matching_bytes() {
        let mut roam = Roam::default();
        roam.feature_11k = false;
        roam.band2_low_rssi_kick = true;
        roam.band5_low_rate_mbps = 6;
        let payload = roaming_payload(&roam);
        assert_eq!(&payload[..2], &[0, 1]);
        assert_eq!(payload[5], 1, "2.4 GHz kick");
        assert_eq!(payload[16], 6, "5 GHz low-rate floor");
    }

    #[test]
    fn the_led_message_carries_the_switch_in_the_first_byte() {        let on = led_op(true);
        let off = led_op(false);
        assert_eq!(&on[4 + 10..4 + 14], &[0, 0, 0, 0], "the captured value for on");
        assert_eq!(&off[4 + 10..4 + 14], &[1, 0, 0, 0], "off");
    }

    #[test]
    fn an_implicit_deauth_names_the_client_and_its_band() {
        let element = implicit_deauth(2, &[0x52, 0x69, 0x22, 0x64, 0x9b, 0x40]);
        // element 37, vendor field 0x12345678, private 90, length 8.
        assert_eq!(u16::from_be_bytes([element[0], element[1]]), 37);
        assert_eq!(u16::from_be_bytes([element[4 + 6], element[4 + 7]]), 90);
        assert_eq!(&element[4 + 10..4 + 18], &[2, 6, 0x52, 0x69, 0x22, 0x64, 0x9b, 0x40]);
    }
}
