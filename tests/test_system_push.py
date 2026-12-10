"""The system configuration block, pinned to a captured adoption."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from openac_research import capwap, system_push
from openac_research.vendor_codec import decode_element


def decoded(elements):
    return [decode_element(element) for element in elements]


class CaptureTests(unittest.TestCase):
    def test_the_whole_set_is_the_capture(self):
        elements = decoded(system_push.system_elements())
        self.assertEqual(len(elements), len(system_push.PUSH))
        for entry, element in zip(system_push.PUSH, elements):
            vendor_type, private, _length, _name, payload = entry
            self.assertEqual(element.private_type, private)
            self.assertEqual(element.vendor_type, vendor_type)
            self.assertEqual(element.payload.hex(), payload)

    def test_the_order_is_the_vendors(self):
        privates = [element.private_type for element in decoded(system_push.system_elements())]
        # 易展 first, then the keepalive/system group, then the defences, then
        # the portal synchronisation the vendor interleaves, then roaming.
        self.assertLess(privates.index(70), privates.index(71))
        self.assertLess(privates.index(71), privates.index(157))

    def test_repeated_types_keep_their_own_payload(self):
        elements = decoded(system_push.system_elements())
        counts = {}
        for element in elements:
            if element.private_type == 42:
                counts[element.payload] = counts.get(element.payload, 0) + 1
        self.assertGreaterEqual(len(counts), 3)


class BuilderTests(unittest.TestCase):
    def test_ac_info_is_the_mac(self):
        payload = system_push.ac_info('24:5a:5f:46:d4:df')
        self.assertEqual(payload.hex(), '245a5f46d4df')

    def test_storm_control_is_one_byte_then_the_rate(self):
        # apmng_bcast_storm_ctrl on this AC: enable off, storm_rate 1024.
        self.assertEqual(system_push.storm_control(False, 1024).hex(), '0000000400')
        self.assertEqual(system_push.storm_control(True, 2048).hex(), '0100000800')

    def test_silence_mode_is_three_bytes(self):
        self.assertEqual(system_push.set_roam_silence_mode(True, 60).hex(), '01003c')

    def test_password_is_zero_padded_to_128(self):
        # Sent in a WTP Event Response rather than in this push.
        payload = system_push.usr_password('admin')
        self.assertEqual(len(payload), 128)
        self.assertEqual(payload[:6], b'admin\x00')

    def test_telnet_carries_the_port(self):
        self.assertEqual(system_push.telnet_config(23).hex(), '000017')

    def test_keepalive_is_interval_then_retries(self):
        self.assertEqual(system_push.client_keep_alive(300, 6).hex(),
                         '0000012c00000006')

    def test_overrides_reach_the_bytes(self):
        elements = decoded(system_push.system_elements(
            storm_enabled=True, storm_rate=2048, silence_seconds=120,
            telnet_port=2323))
        by_private = {}
        for element in elements:
            by_private.setdefault(element.private_type, element.payload)
        self.assertEqual(by_private[70].hex(), '0100000800')
        self.assertEqual(by_private[157].hex(), '010078')
        self.assertEqual(by_private[159].hex(), '000913')

    def test_bad_values_are_rejected(self):
        with self.assertRaises(ValueError):
            system_push.ac_info('24:5a:5f')
        with self.assertRaises(ValueError):
            system_push.storm_control(False, -1)
        with self.assertRaises(ValueError):
            system_push.set_roam_silence_mode(True, 300)


class ElementTests(unittest.TestCase):
    def test_every_element_is_a_zero_field_vendor_element(self):
        for element in system_push.system_elements():
            self.assertEqual(bytes(element)[:2], b'\x00\x25')
            self.assertEqual(decode_element(element).vendor_field, 0)

    def test_the_names_cover_the_set(self):
        names = system_push.names()
        self.assertEqual(names[70], 'storm_control')
        self.assertEqual(names[118], 'mesh_control')
        self.assertEqual(names[5], 'client_keep_alive')

    def test_ac_info_lives_in_the_join_response(self):
        # Recorded frame: element 37, vendor field and type zero, private 27,
        # length 6, then the AC's MAC.
        frame = bytes.fromhex('0010430000000000000000' + '0400'
                              '00250010' + '000000000000' + '001b0006' + '245a5f46d4df')
        patched = system_push.patch_join_response(frame, '00:11:22:33:44:55')
        self.assertEqual(patched[-6:], bytes.fromhex('001122334455'))
        self.assertEqual(patched[:-6], frame[:-6])

    def test_a_join_response_without_ac_info_is_refused(self):
        with self.assertRaises(ValueError):
            system_push.patch_join_response(bytes.fromhex('0010430000000000000000'), '00:11:22:33:44:55')


if __name__ == '__main__':
    unittest.main()
