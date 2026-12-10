"""Client events, pinned to payloads decrypted from a real AP."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from openac_research import clients


class DecodeTests(unittest.TestCase):
    def test_association_carries_mac_and_rssi(self):
        # p2 seen in a decrypted WTP Event Request; the AC listed the same
        # client with a negative rssi, which is what -68 here is.
        record = clients.decode_association(bytes.fromhex(
            '70c93291ccd1ffffffbc000000020000'))
        self.assertEqual(record['mac'], '70:c9:32:91:cc:d1')
        self.assertEqual(record['rssi'], -68)
        self.assertEqual(record['event'], clients.ASSOCIATED)

    def test_rssi_is_signed(self):
        record = clients.decode_association(bytes.fromhex(
            '70c93291ccd1ffffffbb000000020000'))
        self.assertEqual(record['rssi'], -69)

    def test_disassociation_carries_the_mac(self):
        record = clients.decode_disassociation(bytes.fromhex('f0f5bd89c5780000'))
        self.assertEqual(record['mac'], 'f0:f5:bd:89:c5:78')
        self.assertEqual(record['event'], clients.DISASSOCIATED)

    def test_station_ip_decodes_the_address(self):
        record = clients.decode_station_ip(bytes.fromhex('0001ccb5d131e8a601c0a863d7'))
        self.assertEqual(record['mac'], 'cc:b5:d1:31:e8:a6')
        self.assertEqual(record['ipv4'], '192.168.99.215')
        self.assertEqual(record['family'], 1)

    def test_association_with_a_band_prefix(self):
        # Captured by AP .225 after its reboot: two bytes of (band, 1) before
        # the MAC, and -42 dBm as the RSSI.
        record = clients.decode_association(bytes.fromhex(
            '0201e2f1e10b5242ffffffd6000000022000'))
        self.assertEqual(record['mac'], 'e2:f1:e1:0b:52:42')
        self.assertEqual(record['rssi'], -42)
        self.assertEqual(record['band'], 2)

    def test_a_mac_that_looks_like_a_band_is_not_eaten(self):
        # 02:01:... would parse as a band prefix, but the RSSI that follows is
        # not a signal, so the whole payload stays the MAC.
        record = clients.decode_association(bytes.fromhex(
            '0201000000aa' + 'ffffffbc' + '000000020000'))
        self.assertEqual(record['mac'], '02:01:00:00:00:aa')
        self.assertEqual(record['rssi'], -68)
        self.assertNotIn('band', record)

    def test_roaming_result_names_both_aps_and_the_client(self):
        # Captured while a phone walked from .225 to .186.
        record = clients.decode_roaming_result(bytes.fromhex(
            '00020000000100000002743989ffb8ca743989ffc1ace2f1e10b5242'
            '0300000000000000000000000000000001010201743989ffc1ad34'))
        self.assertEqual(record['event'], clients.ROAMED)
        self.assertEqual(record['band'], 2)
        self.assertEqual(record['from_ap'], '74:39:89:ff:b8:ca')
        self.assertEqual(record['to_ap'], '74:39:89:ff:c1:ac')
        self.assertEqual(record['mac'], 'e2:f1:e1:0b:52:42')
        self.assertEqual(record['target_radio'], '74:39:89:ff:c1:ad')

    def test_implicit_deauth_names_the_client_and_its_band(self):
        record = clients.decode_implicit_deauth(bytes.fromhex('0206e2f1e10b5242'))
        self.assertEqual(record['mac'], 'e2:f1:e1:0b:52:42')
        self.assertEqual(record['band'], 2)
        self.assertEqual(record['event'], clients.DISASSOCIATED)

    def test_association_response_is_the_report_with_rssi_zeroed(self):
        # Captured pair: the AP's report and the AC's reply, same sequence.
        report = bytes.fromhex('0201e2f1e10b5242ffffffd6000000022000')
        self.assertEqual(clients.association_response(report).hex(),
                         '0201e2f1e10b524200000000000000022000')
        plain = bytes.fromhex('70c93291ccd1ffffffbc000000020000')
        self.assertEqual(clients.association_response(plain).hex(),
                         '70c93291ccd100000000000000020000')

    def test_association_response_keeps_everything_but_the_rssi(self):
        report = bytes.fromhex('0101761cf7b4cdc6ffffffe4000000022000')
        reply = clients.association_response(report)
        self.assertEqual(len(reply), len(report))
        self.assertEqual(reply[:8], report[:8])
        self.assertEqual(reply[12:], report[12:])

    def test_short_payloads_are_rejected(self):
        for decoder, payload in ((clients.decode_association, b'\x00' * 9),
                                 (clients.decode_disassociation, b'\x00' * 5),
                                 (clients.decode_station_ip, b'\x00' * 12),
                                 (clients.decode_roaming_result, b'\x00' * 20),
                                 (clients.decode_implicit_deauth, b'\x00' * 6)):
            with self.assertRaises(ValueError):
                decoder(payload)


class TableTests(unittest.TestCase):
    def setUp(self):
        self.table = clients.ClientTable()

    def test_join_then_address_then_leave(self):
        self.table.apply(2, bytes.fromhex('70c93291ccd1ffffffbc000000020000'), ap='225')
        self.assertEqual(len(self.table), 1)
        self.table.apply(77, bytes.fromhex('0001' + '70c93291ccd1' + '01c0a863d7'))
        record = self.table.snapshot()[0]
        self.assertEqual(record['ipv4'], '192.168.99.215')
        self.assertEqual(record['rssi'], -68)
        self.assertEqual(record['ap'], '225')
        self.table.apply(3, bytes.fromhex('70c93291ccd1'))
        self.assertEqual(len(self.table), 0)

    def test_address_for_an_unknown_client_is_ignored(self):
        self.assertIsNone(self.table.apply(77, bytes.fromhex('0001' + '00' * 6 + '01c0a863d7')))

    def test_a_roam_moves_the_record_and_a_deauth_clears_it(self):
        self.table.apply(2, bytes.fromhex('0201e2f1e10b5242ffffffd6000000022000'),
                         ap='192.168.99.225')
        self.table.apply(89, bytes.fromhex(
            '00020000000100000002743989ffb8ca743989ffc1ace2f1e10b5242'
            '0300000000000000000000000000000001010201743989ffc1ad34'))
        record = self.table.snapshot()[0]
        self.assertEqual(record['ap'], '74:39:89:ff:c1:ac')
        self.assertEqual(record['roamed_from'], '74:39:89:ff:b8:ca')
        self.assertEqual(record['rssi'], -42)
        self.table.apply(90, bytes.fromhex('0206e2f1e10b5242'))
        self.assertEqual(len(self.table), 0)

    def test_unrelated_private_types_return_none(self):
        self.assertIsNone(self.table.apply(65, b'\x00' * 16))


if __name__ == '__main__':
    unittest.main()
