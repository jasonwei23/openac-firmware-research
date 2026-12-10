"""Roaming control, pinned to the block the vendor AC sent to both APs."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from openac_research import roam
from openac_research.vendor_codec import decode_element

# Captured AC->AP on both APs in four separate sessions, alongside the AC's own
# settings read live: 11k/v/r on, high-performance trigger -65, floors -80/-85,
# rate thresholds 20/10, roaming_dif 8, blacklist 2 minutes.
RECORDED_PAYLOAD = ('010101' '01bf00b014000a' '01bf00ab14000a' '01080202'
                    + '00' * 15)

LIVE_SETTINGS = {
    '11k_switch': 'on', '11v_switch': 'on', '11r_switch': 'on',
    'rssi_trigger_threshold_high_performance': '-65',
    '2g_rssi_trigger_threshold': '-75', '5g_rssi_trigger_threshold': '-80',
    '2g_low_rssi_threshold': '-80', '5g_low_rssi_threshold': '-85',
    '2g_rate_trigger_threshold': '20', '5g_rate_trigger_threshold': '20',
    '2g_low_rate_threshold': '10', '5g_low_rate_threshold': '10',
    'roaming_dif': '8', 'blacklist_restrict_time': '2',
}


class FramingTests(unittest.TestCase):
    def test_the_block_matches_the_capture_byte_for_byte(self):
        element = roam.roaming_control()
        decoded = decode_element(element)
        self.assertEqual(decoded.private_type, 87)
        self.assertEqual((decoded.vendor_field, decoded.vendor_type), (0, 0))
        self.assertEqual(decoded.payload.hex(), RECORDED_PAYLOAD)

    def test_the_live_ac_settings_reproduce_the_same_block(self):
        element = roam.roaming_control(**roam.from_settings(LIVE_SETTINGS))
        self.assertEqual(decode_element(element).payload.hex(), RECORDED_PAYLOAD)

    def test_the_high_performance_trigger_wins_over_the_per_band_ones(self):
        settings = dict(LIVE_SETTINGS, wireless_network_mode='1')
        payload = decode_element(
            roam.roaming_control(**roam.from_settings(settings))).payload
        self.assertEqual((payload[4], payload[11]), (0xbf, 0xbf))
        settings['wireless_network_mode'] = '0'
        payload = decode_element(
            roam.roaming_control(**roam.from_settings(settings))).payload
        self.assertEqual((payload[4], payload[11]), (0xb5, 0xb0))

    def test_each_field_moves_its_own_byte(self):
        payload = decode_element(roam.roaming_control(
            eleven_k=False, eleven_r=False, band2_trigger=-70,
            band5_low_rssi=-90, band2_low_rate=6,
            roaming_difference=4, blacklist_time=5)).payload
        self.assertEqual(list(payload[:3]), [0, 1, 0])
        self.assertEqual(payload[4], 0xba)
        self.assertEqual(payload[13], 0xa6)
        self.assertEqual(payload[9], 6)
        self.assertEqual((payload[18], payload[19]), (4, 5))

    def test_bad_values_are_rejected(self):
        with self.assertRaises(ValueError):
            roam.roaming_control(band2_trigger=200)
        with self.assertRaises(ValueError):
            roam.roaming_control(band5_low_rate=300)
        with self.assertRaises(ValueError):
            roam.roaming_control(roaming_difference=-1)


if __name__ == '__main__':
    unittest.main()
