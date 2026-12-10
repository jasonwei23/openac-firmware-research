"""Per-radio configuration, pinned to the two payloads the vendor AC sent."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from openac_research import radio

# Captured from the vendor AC while it adopted a factory-default TL-7AP5100HC.
# Radio 1: channel 6, Lv8 (19 dBm), both RSSI thresholds -80.
# Radio 2: channel 52, Lv10 (27 dBm), both RSSI thresholds -85.
CAPTURED = {
    1: {
        'el31': '0101',
        'el1028': '0100060200000000',
        'el1030': '0100092a0000092a0000000000000000',
        'el1041': '01000013',
        'el1046': '010108010000000000000064434e2000',
        'p8': '0201010000010100000000000a0001b001b00f0000000000',
    },
    2: {
        'el31': '0201',
        'el1028': '0200340200000000',
        'el1030': '0200092a0000092a0000000000000000',
        'el1041': '0200001b',
        'el1046': '020108010000000000000064434e2000',
        'p8': '0201010000010100000000000a0001ab01ab0f0000000000',
    },
}

# What the AC's own rf_entry reports for the same two radios.
AC_SETTINGS = {1: dict(channel=6, dbm=19, rssi=-80, band=1),
               2: dict(channel=52, dbm=27, rssi=-85, band=2)}


def by_number(elements):
    found = {}
    for element in elements:
        kind = int.from_bytes(element[:2], 'big')
        length = int.from_bytes(element[2:4], 'big')
        found[kind] = element[4:4 + length]
    return found


class CaptureVectorTests(unittest.TestCase):
    def test_both_radios_reproduce_the_captured_bytes(self):
        for radio_id, settings in AC_SETTINGS.items():
            with self.subTest(radio=radio_id):
                built = by_number(radio.radio_config(
                    radio_id, settings['channel'], settings['dbm'],
                    band=settings['band'], rssi_restrict=settings['rssi'],
                    rssi_kick=settings['rssi']))
                expected = CAPTURED[radio_id]
                self.assertEqual(built[31].hex(), expected['el31'])
                self.assertEqual(built[1028].hex(), expected['el1028'])
                self.assertEqual(built[1030].hex(), expected['el1030'])
                self.assertEqual(built[1041].hex(), expected['el1041'])
                self.assertEqual(built[1046].hex(), expected['el1046'])
                self.assertEqual(built[8].hex(), expected['p8'])

    def test_channel_change_only_moves_the_channel_field(self):
        base = by_number(radio.radio_config(1, 6, 19))[1028]
        moved = by_number(radio.radio_config(1, 11, 19))[1028]
        self.assertEqual(base[:2] + base[4:], moved[:2] + moved[4:])
        self.assertEqual(moved[2], 0x0b)

    def test_rssi_thresholds_are_signed_bytes(self):
        payload = by_number(radio.radio_config(1, 6, 19, rssi_restrict=-70,
                                               rssi_kick=-75))[8]
        self.assertEqual(payload[15], 0xba)   # -70
        self.assertEqual(payload[17], 0xb5)   # -75

    def test_bad_arguments_are_rejected(self):
        with self.assertRaises(ValueError):
            radio.radio_config(1, 6, 19, band=3)
        with self.assertRaises(ValueError):
            radio.dss_control(1, -1)
        with self.assertRaises(ValueError):
            radio.tx_power(1, 300)
        with self.assertRaises(ValueError):
            radio.wtp_radio_configuration(1, country='CN')
        with self.assertRaises(ValueError):
            radio.custom_radio_param(rssi_kick=-200)
        with self.assertRaises(ValueError):
            radio.radio_admin_state(256)

    def test_radio_can_be_disabled(self):
        payload = by_number(radio.radio_config(2, 52, 27, band=2, enabled=False))[31]
        self.assertEqual(payload.hex(), '0200')


class CliSpecTests(unittest.TestCase):
    def test_spec_becomes_radio_keywords(self):
        from openac_research.ac import parse_radio_spec
        self.assertEqual(parse_radio_spec('2:52:27'),
                         dict(radio_id=2, channel=52, tx_power_dbm=27, band=2))
        self.assertEqual(parse_radio_spec('1:6:19:-78:-82'),
                         dict(radio_id=1, channel=6, tx_power_dbm=19, band=1,
                              rssi_restrict=-78, rssi_kick=-82))

    def test_bad_specs_are_rejected(self):
        from openac_research.ac import parse_radio_spec
        for spec in ('1:6', '3:6:19', 'x:6:19', '1:6:19:-80:-80:-80', '1:6:x'):
            with self.assertRaises(ValueError):
                parse_radio_spec(spec)


if __name__ == '__main__':
    unittest.main()
