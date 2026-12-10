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

    def test_short_payloads_are_rejected(self):
        for decoder, payload in ((clients.decode_association, b'\x00' * 9),
                                 (clients.decode_disassociation, b'\x00' * 5),
                                 (clients.decode_station_ip, b'\x00' * 12)):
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

    def test_unrelated_private_types_return_none(self):
        self.assertIsNone(self.table.apply(65, b'\x00' * 16))


if __name__ == '__main__':
    unittest.main()
