"""Synthetic vectors; these are not captured AP traffic or firmware execution."""
import unittest
from offline_wlan import decode_add_wlan, decode_security, decode_wlan_list, decode_radio


class WireVectors(unittest.TestCase):
    def test_add_wlan_key_is_consumed_before_ssid(self):
        raw = bytes.fromhex('01 02 0000 0000 0003 616263 000000000000 00 00 00 00 01 54657374')
        got = decode_add_wlan(raw)
        self.assertEqual((got['radio_id'], got['wlan_id'], got['suppress_ssid']), (1, 2, 1))
        self.assertEqual(got['ssid_hex'], b'Test'.hex())
        self.assertEqual(got['discarded_key_length'], 3)
        self.assertNotIn('616263', str(got))

    def test_ssid_byte_limit(self):
        header = bytes.fromhex('01 01 0000 0000 0000 000000000000 00 00 00 00 00')
        self.assertEqual(len(bytes.fromhex(decode_add_wlan(header + b'a' * 32)['ssid_hex'])), 32)
        with self.assertRaises(ValueError):
            decode_add_wlan(header + b'a' * 33)

    def test_private_security_personal(self):
        raw = bytes.fromhex('01 02 0064 0000 01 00 01 02 02 00000e10 0008 3132333435363738')
        for kind in (9, 99):
            got = decode_security(kind, raw)
            self.assertEqual(got['key_update_interval'], 3600)
            self.assertEqual(got['redacted_secret_length'], 8)
            self.assertEqual(got['vlan_candidate'], 100)
            self.assertNotIn('3132333435363738', str(got))

    def test_wpa3_same_wire_shape(self):
        raw = bytes.fromhex('01 01 0000 0000 00 00 04 01 02 00000e10 0001 78')
        self.assertEqual(decode_security(99, raw)['security_mode'], 4)

    def test_old_enterprise(self):
        raw = bytes.fromhex('01 01 0000 0000 00 00 02 01 02 00000e10 c0000201 0714 0003 616263')
        got = decode_security(9, raw)
        self.assertEqual(got['radius_ipv4_hex'], 'c0000201')
        self.assertEqual(got['radius_port'], 1812)

    def test_new_enterprise_mixed_addresses(self):
        raw = bytes.fromhex('01 01 0000 0000 00 00 02 01 02 00000e10'
                            '01 c0000201 02 20010db8000000000000000000000001'
                            '01 c0000202 0714 0715 0000 0003 616263')
        got = decode_security(99, raw)
        self.assertEqual([x['family'] for x in got['addresses']], [1, 2, 1])
        self.assertEqual(got['ports_or_options'], [1812, 1813, 0])
        for n in range(len(raw)):
            with self.assertRaises(ValueError):
                decode_security(99, raw[:n])

    def test_list_has_radio_and_fixed_ssid(self):
        raw = bytes.fromhex('00000001 00000001 02') + b'Test'.ljust(32, b'\0')
        self.assertEqual(decode_wlan_list(raw)['entries'][0]['radio_id'], 2)
        with self.assertRaises(ValueError):
            decode_wlan_list(raw + b'\0')

    def test_radio_capability_lengths(self):
        base = bytes.fromhex('01 00 02 03 0004 06 07 08 09 0a 0b 0c 000e 10')
        self.assertEqual(len(base), 16)
        self.assertEqual(decode_radio(base)['ac_bandwidth'], 2)
        ext = bytes.fromhex('11 12 13 14')
        self.assertEqual(decode_radio(base + ext, 2)['extension'], [17, 18, 19, 20])
        self.assertEqual(decode_radio(base + ext + b'abcdef', 2, 64)['extension6_hex'], b'abcdef'.hex())
        self.assertEqual(decode_radio(base + b'abcdef', 0, 64)['extension6_hex'], b'abcdef'.hex())
        with self.assertRaises(ValueError):
            decode_radio(base + ext)

    def test_strict_lengths(self):
        raw = bytes.fromhex('01 01 0000 0000 00 00 01 01 02 00000000 0001 78')
        for n in range(len(raw)):
            with self.assertRaises(ValueError):
                decode_security(99, raw[:n])
        with self.assertRaises(ValueError):
            decode_security(99, raw + b'\0')


if __name__ == '__main__':
    unittest.main()
