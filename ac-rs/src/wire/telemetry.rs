//! The one message that makes an AP report its client table.
//!
//! Private 85 `statistics_control` is in the captured system burst as
//! `01 00 01 00 78 00 78 00 78`: a switch, then three two-byte intervals, all
//! 120 seconds in the capture. Without it the AP never sends private 82, so the
//! console has no rates and no traffic — which is exactly what the bench showed
//! before this message was built from the console settings instead of replayed
//! from the capture.
//!
//! What each of the three intervals counts is not established: the capture has
//! the same value in all three, so they are written together.

use super::wlan::{vendor_element, VENDOR_FIELD};
use crate::config::Statistics;

pub const PRIVATE_STATISTICS_CONTROL: u16 = 85;

/// One element 37 / private 85.
pub fn statistics_control(stats: &Statistics) -> Vec<u8> {
    let interval = stats.interval_seconds.max(1);
    let mut payload = Vec::with_capacity(9);
    payload.push(u8::from(stats.enabled));
    payload.extend_from_slice(&1u16.to_be_bytes());
    for _ in 0..3 {
        payload.extend_from_slice(&interval.to_be_bytes());
    }
    vendor_element(
        PRIVATE_STATISTICS_CONTROL,
        &payload,
        VENDOR_FIELD,
        PRIVATE_STATISTICS_CONTROL,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_captured_message_is_reproduced_byte_for_byte() {
        // `01 00 01 00 78 00 78 00 78` from the vendor's own push.
        let element = statistics_control(&Statistics::default());
        assert_eq!(
            &element[4 + 10..],
            &[0x01, 0x00, 0x01, 0x00, 0x78, 0x00, 0x78, 0x00, 0x78]
        );
    }

    #[test]
    fn switching_reports_off_only_clears_the_first_byte() {
        let mut stats = Statistics::default();
        stats.enabled = false;
        let element = statistics_control(&stats);
        assert_eq!(element[4 + 10], 0);
        assert_eq!(&element[4 + 11..], &[0x00, 0x01, 0x00, 0x78, 0x00, 0x78, 0x00, 0x78]);
    }
}
