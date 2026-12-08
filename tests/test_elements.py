import json
import pathlib
import subprocess
import sys
import unittest

from openac_research import capwap, elements, private_elements
from openac_research.controller import wlan_list_element
from openac_research.vendor_codec import decode_element

ROOT = pathlib.Path(__file__).resolve().parents[1]


class RegistryTests(unittest.TestCase):
    def test_names_and_bounds_come_from_the_recorded_table(self):
        self.assertEqual(elements.describe(4), 'ac name (element 4)')
        self.assertEqual(elements.describe(30, private=True), 'private wlan list (private 30)')
        self.assertEqual(elements.describe(1024), 'ieee 802.11 add wlan (element 1024)')
        # The two namespaces share numbers and must not be confused.
        self.assertEqual(elements.lookup(30).minimum, 4)
        self.assertEqual(elements.lookup(30, private=True).maximum, 1592)

    def test_unregistered_types_are_reported_by_number(self):
        self.assertIsNone(elements.lookup(4095))
        self.assertIsNone(elements.check_length(4095, 7))
        self.assertEqual(elements.describe(4095), 'element 4095')
        self.assertEqual(elements.describe(4095, private=True), 'private 4095')

    def test_length_bounds_are_enforced(self):
        elements.check_length(30, 8 + 33 * 48, private=True)
        for kind, length, private in [(30, 8 + 33 * 49, True), (30, 7, True),
                                      (1024, 19, False), (141, 0, True), (182, 2, True)]:
            with self.subTest(kind=kind, length=length), self.assertRaises(ValueError):
                elements.check_length(kind, length, private)

    def test_registry_matches_the_recorded_artifact(self):
        table = json.loads((ROOT / 'ac300-analysis/element_map.json').read_text(encoding='utf-8'))
        for row in table['elements']:
            private = row['namespace'] == 'private'
            spec = elements.lookup(row['element_type'], private)
            with self.subTest(kind=row['element_type'], private=private):
                self.assertEqual((spec.name, spec.minimum, spec.maximum),
                                 (row['name'], row['min_length'], row['max_length']))
        self.assertEqual(len(elements.STANDARD), table['counts']['standard'])
        self.assertEqual(len(elements.PRIVATE), table['counts']['private'])

    def test_element_names_reach_the_decoded_message(self):
        block = capwap.encode_element(4, b'ac') + capwap.encode_element(1024, bytes(20))
        message = capwap.decode_control(capwap.encode_control(1, 7, block))
        self.assertEqual(message['element_names'],
                         ['ac name (element 4)', 'ieee 802.11 add wlan (element 1024)'])


class PrivateCodecTests(unittest.TestCase):
    # Every vector below was written by hand from the layout read out of the
    # AC300 assembler, not taken from an encoder round trip.
    VECTORS = [
        (182, '01', dict(switch=1)),
        (141, '0000002a 0000000a', dict(time_stamp=42, time_threshold=10)),
        (114, '0078 02', dict(query_interval=120, max_response_time=2)),
        (112, '01 00 02 01 0000 02 0001',
         dict(snooping_enable=1, drop_unknown=0, radio_count=2,
              radios=[dict(radio_id=1, flags_u16=0), dict(radio_id=2, flags_u16=1)])),
        (113, '00000002 010201 020300',
         dict(entry_count=2, entries=[dict(radio_id=1, wlan_id=2, snooping_enable=1),
                                      dict(radio_id=2, wlan_id=3, snooping_enable=0)])),
        (115, '00000001 010100',
         dict(entry_count=1, entries=[dict(radio_id=1, wlan_id=1, query_enable=0)])),
        (93, '00 01 0001 001122334455 05 06',
         dict(header_u8_0=0, header_u8_1=1, neighbor_count=1,
              neighbors=[dict(bssid_hex='001122334455', field6=5, field7=6)])),
        (192, '01 00000003 aabbcc',
         dict(radio_id=1, payload_length=3, payload_hex='aabbcc')),
        (92, '001122334455 0a bb 0001 0002 0003 0004 05 06 07 03 010203',
         dict(address_hex='001122334455', max_neighbor_count=10, header_u8_7=187,
              header_u16_8=1, header_u16_10=2, header_u16_12=3, header_u16_14=4,
              header_u8_16=5, header_u8_17=6, header_u8_18=7, channel_count=3,
              channels_hex='010203')),
    ]

    def test_decoders_match_hand_written_vectors(self):
        for kind, text, expected in self.VECTORS:
            raw = bytes.fromhex(text)
            with self.subTest(kind=kind):
                self.assertEqual(private_elements.decode(kind, raw), expected)
                decoder, encoder = private_elements.CODECS[kind]
                self.assertEqual(encoder(expected), raw)

    def test_every_truncated_prefix_is_rejected(self):
        for kind, text, _ in self.VECTORS:
            raw = bytes.fromhex(text)
            for length in range(len(raw)):
                with self.subTest(kind=kind, length=length), self.assertRaises(ValueError):
                    private_elements.decode(kind, raw[:length])

    def test_counts_must_match_the_entry_list(self):
        for kind in (112, 113, 115, 93):
            _, encoder = private_elements.CODECS[kind]
            fields = dict(private_elements.decode(kind, bytes.fromhex(
                dict((k, t) for k, t, _ in self.VECTORS)[kind])))
            key = 'radios' if kind == 112 else 'neighbors' if kind == 93 else 'entries'
            fields[key] = []
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                encoder(fields)

    def test_unknown_private_type_has_no_codec(self):
        with self.assertRaises(ValueError):
            private_elements.decode(4095, b'x')


class ControllerBoundsTests(unittest.TestCase):
    def test_wlan_list_element_capacity_comes_from_the_registry(self):
        entry = dict(radio_id=1, ssid_hex='00' * 32)
        element = decode_element(wlan_list_element([dict(entry) for _ in range(48)]))
        self.assertEqual(element.private_type, 30)
        self.assertEqual(len(element.payload), 8 + 33 * 48)
        with self.assertRaises(ValueError):
            wlan_list_element([dict(entry) for _ in range(49)])

    def test_registry_is_printable_from_the_command_line(self):
        result = subprocess.run([sys.executable, '-m', 'openac_research', '--list-elements'],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        table = json.loads(result.stdout)
        self.assertEqual(len(table['standard']), len(elements.STANDARD))
        self.assertEqual(len(table['private']), len(elements.PRIVATE))
        names = {row['name'] for row in table['private']}
        self.assertIn('private wlan list', names)


class CommandLineCodecTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, '-m', 'openac_research', *args],
                              cwd=ROOT, capture_output=True, text=True)

    def test_new_private_types_decode_through_the_cli(self):
        result = self.run_cli('--element', '37', '--private-type', '141',
                              '--hex', '0000002a0000000a')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), dict(time_stamp=42, time_threshold=10))

    def test_out_of_range_payload_reports_no_input(self):
        result = self.run_cli('--element', '37', '--private-type', '141', '--hex', '00')
        self.assertEqual(result.returncode, 2)
        self.assertNotIn('00', result.stdout)


if __name__ == '__main__':
    unittest.main()
