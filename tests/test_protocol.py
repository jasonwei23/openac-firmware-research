import json
import pathlib
import random
import struct
import subprocess
import sys
import tempfile
import unittest

from openac_research.__main__ import decode
from openac_research.vendor_codec import (VendorElement, decode_element, encode_element,
    decode_elements, encode_elements, encode_protocol_version, decode_protocol_version)
from openac_research.wlan import (decode_add_wlan, decode_security, decode_wlan_list, decode_radio,
    encode_add_wlan, encode_security, encode_wlan_list, encode_radio, security_names)

ROOT = pathlib.Path(__file__).resolve().parents[1]


class FramingTests(unittest.TestCase):
    def test_version_encoder_matches_explicit_vector(self):
        raw = bytes.fromhex('0025 000e 12345678 0000 0000 0004 0001 0002')
        self.assertEqual(encode_protocol_version(1, 2), raw)
        self.assertEqual(decode_protocol_version(decode_element(raw)), (1, 2))

    def test_unsigned_header_fields_and_version_values(self):
        for bad in (-1, 65536, True, 1.5, '1'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                encode_protocol_version(bad, 1)
        for fields in [(-1, 0, 0), (1 << 32, 0, 0), (0, -1, 0),
                       (0, 65536, 0), (0, 0, 65536), (True, 0, 0)]:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                encode_element(VendorElement(*fields, b'x'))

    def test_element_stream_and_incomplete_last_element(self):
        first = encode_protocol_version(1, 2)
        other = encode_element(VendorElement(123, 4, 500, b'opaque'))
        elements = decode_elements(first + other)
        self.assertEqual(len(elements), 2)
        self.assertEqual(encode_elements(elements), first + other)
        self.assertEqual(decode_elements(b''), [])
        for count in range(1, len(other)):
            with self.subTest(count=count), self.assertRaises(ValueError):
                decode_elements(first + other[:count])

    def test_deterministic_unknown_payload_roundtrips(self):
        rng = random.Random(5100)
        for length in (1, 2, 32, 255, 256, 1024, 65525):
            element = VendorElement(rng.randrange(1 << 32), rng.randrange(65536),
                                    rng.randrange(65536), bytes(rng.randrange(256) for _ in range(length)))
            self.assertEqual(decode_element(encode_element(element)), element)


class WLANCodecTests(unittest.TestCase):
    def test_add_wlan_encoder_and_explicit_key_requirement(self):
        raw = bytes.fromhex('01 02 0000 0000 0003 616263 000000000000 00 00 00 00 01 54657374')
        fields = decode_add_wlan(raw)
        self.assertEqual(encode_add_wlan(fields, b'abc'), raw)
        with self.assertRaises(ValueError):
            encode_add_wlan(fields)
        fields['ssid_hex'] = (b'x' * 33).hex()
        with self.assertRaises(ValueError):
            encode_add_wlan(fields, b'abc')

    def test_all_security_shapes_match_independent_vectors(self):
        vectors = [
            (9, '01 01 0000 0000 00 00 00', b''),
            (99, '01 01 0000 0000 00 00 00', b''),
            (9, '01 02 0064 0000 01 00 01 02 02 00000e10 0003 616263', b'abc'),
            (99, '01 02 0064 0000 01 00 01 02 02 00000e10 0000', b''),
            (9, '01 01 0000 0000 00 00 04 01 02 00000e10 0001 78', b'x'),
            (99, '01 01 0000 0000 00 00 04 01 02 00000e10 0001 78', b'x'),
            (9, '01 01 0000 0000 00 00 02 01 02 00000e10 c0000201 0714 0003 616263', b'abc'),
            (99, '01 01 0000 0000 00 00 02 01 02 00000e10'
                 '01 c0000201 02 20010db8000000000000000000000001'
                 '01 c0000202 0714 0715 0000 0003 616263', b'abc')]
        for kind, hex_data, secret in vectors:
            raw = bytes.fromhex(hex_data)
            with self.subTest(kind=kind, mode=raw[8]):
                fields = decode_security(kind, raw)
                self.assertEqual(encode_security(kind, fields, secret), raw)
                for count in range(len(raw)):
                    with self.assertRaises(ValueError):
                        decode_security(kind, raw[:count])
                with self.assertRaises(ValueError):
                    decode_security(kind, raw + b'\0')
                if secret:
                    with self.assertRaises(ValueError):
                        encode_security(kind, fields)

    def test_security_rejects_unestablished_modes_and_invalid_types(self):
        for mode in (3, 5, 255):
            raw = bytes.fromhex('01 01 0000 0000 00 00') + bytes([mode])
            with self.assertRaises(ValueError):
                decode_security(99, raw)
            fields = dict(radio_id=1, wlan_id=1, vlan_candidate=0,
                          header_u16_4=0, header_u8_6=0, header_u8_7=0, security_mode=mode)
            with self.assertRaises(ValueError):
                encode_security(99, fields)
        for kind in (8, 30, 100):
            with self.assertRaises(ValueError):
                decode_security(kind, bytes(9))
            with self.assertRaises(ValueError):
                encode_security(kind, {})
        with self.assertRaises(ValueError):
            encode_security(99, decode_security(99, bytes(9)), b'x')

    def test_wlan_list_zero_and_multiple_entries(self):
        for count in (0, 1, 3):
            raw = struct.pack('!II', 1, count) + b''.join(bytes([i]) + bytes([65 + i]) * 32 for i in range(count))
            fields = decode_wlan_list(raw)
            self.assertEqual(len(fields['entries']), count)
            self.assertEqual(encode_wlan_list(fields), raw)
            for length in range(len(raw)):
                with self.assertRaises(ValueError):
                    decode_wlan_list(raw[:length])
        with self.assertRaises(ValueError):
            decode_wlan_list(bytes.fromhex('00000001 ffffffff'))
        with self.assertRaises(ValueError):
            encode_wlan_list({'header_u32': 1, 'entries': [{'radio_id': 1, 'ssid_hex': 'ff'}]})

    def test_radio_all_four_shapes_and_truncations(self):
        base = bytes.fromhex('01 00 02 03 0004 06 07 08 09 0a 0b 0c 000e 10')
        for word0, word2, suffix in [(0, 0, b''), (2, 0, b'abcd'),
                                     (0, 64, b'abcdef'), (2, 64, b'abcdabcdef')]:
            raw = base + suffix
            fields = decode_radio(raw, word0, word2)
            self.assertEqual(encode_radio(fields, word0, word2), raw)
            for length in range(len(raw)):
                with self.assertRaises(ValueError):
                    decode_radio(raw[:length], word0, word2)
            with self.assertRaises(ValueError):
                decode_radio(raw + b'x', word0, word2)
            if suffix:
                with self.assertRaises(ValueError):
                    encode_radio(fields)

    def test_security_names_cover_known_values_and_leave_others_unnamed(self):
        # Values as recorded from the TL-AC100 WLAN service editor.
        self.assertEqual(security_names(1, 3, 2),
                         dict(security_mode='WPA-PSK/WPA2-PSK',
                              auth_type='auto', encryption_algorithm='AES'))
        self.assertEqual(security_names(4, 3, 2)['security_mode'], 'WPA2-PSK/WPA3-SAE')
        self.assertEqual(security_names(2, 2, 1),
                         dict(security_mode='WPA/WPA2',
                              auth_type='WPA2', encryption_algorithm='TKIP'))
        self.assertEqual(security_names(0)['security_mode'], 'off')
        # Numbers outside the recorded set stay unnamed instead of guessed.
        self.assertIsNone(security_names(3)['security_mode'])
        self.assertIsNone(security_names(5)['security_mode'])
        self.assertIsNone(security_names(1, 0, 0)['auth_type'])
        self.assertEqual(security_names(1, 1, 0)['encryption_algorithm'], 'auto')
        self.assertIsNone(security_names(1, 1, 3)['encryption_algorithm'])

    def test_out_of_range_and_invalid_hex_fields(self):
        fields = decode_radio(bytes(16))
        for value in (-1, 256, True, '1'):
            fields['radio_id'] = value
            with self.assertRaises(ValueError):
                encode_radio(fields)
        fields = decode_add_wlan(bytes(19))
        for value in ('no hex', 'ff', None):
            fields['group_tsc'] = value
            with self.assertRaises(ValueError):
                encode_add_wlan(fields)


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, '-m', 'openac_research', *args],
                              cwd=ROOT, capture_output=True, text=True)

    def test_framed_version_and_file_input(self):
        raw = encode_protocol_version(1, 2)
        result = self.run_cli('--element', '37', '--hex', raw.hex())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['decoded']['version_values'], [1, 2])
        with tempfile.TemporaryDirectory() as temporary:
            path = pathlib.Path(temporary) / 'element.bin'
            path.write_bytes(raw)
            result = self.run_cli('--element', '37', '--input', str(path))
            self.assertEqual(json.loads(result.stdout)['decoded']['version_values'], [1, 2])

    def test_security_output_is_redacted_even_when_framed(self):
        secret = b'SyntheticSecret123'
        payload = bytes.fromhex('01 01 0000 0000 00 00 01 01 02 00000000')
        payload += struct.pack('!H', len(secret)) + secret
        raw = encode_element(VendorElement(0x12345678, 0, 99, payload))
        result = self.run_cli('--element', '37', '--hex', raw.hex())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['decoded']['redacted_secret_length'], len(secret))
        self.assertNotIn(secret.decode(), result.stdout + result.stderr)
        self.assertNotIn(secret.hex(), result.stdout + result.stderr)

    def test_unknown_vendor_and_private_payloads_are_opaque(self):
        # 192 is a known type now; 4095 is outside the observed table entirely.
        for vendor, vendor_type, kind in [(0x12345678, 0, 4095), (123, 0, 99), (0x12345678, 1, 99)]:
            raw = encode_element(VendorElement(vendor, vendor_type, kind, b'SECRET'))
            result = self.run_cli('--element', '37', '--hex', raw.hex())
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('534543524554', result.stdout)
            self.assertNotIn('SECRET', result.stdout)
            self.assertIn('opaque_payload_length', result.stdout)

    def test_explicit_payload_dispatch_and_radio_capabilities(self):
        self.assertEqual(decode(bytes(19), 1024)['ssid_hex'], '')
        self.assertEqual(decode(bytes(8), 37, 30)['entries'], [])
        self.assertEqual(decode(bytes(9), 37, 9)['security_mode'], 0)
        result = self.run_cli('--element', '37', '--private-type', '8', '--hex', bytes(26).hex(),
                              '--capability-word0', '0x2', '--capability-word2', '64')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('extension6_hex', json.loads(result.stdout))

    def test_bad_inputs_fail_without_tracebacks_or_input_echo(self):
        for args in [('--element', '37', '--hex', 'SecretNotHex'),
                     ('--element', '37', '--hex', '0000'),
                     ('--element', '1024', '--private-type', '9', '--hex', '00'),
                     ('--element', '37', '--private-type', '65536', '--hex', '00'),
                     ('--element', '37', '--capability-word0', '-1', '--hex', '00'),
                     ('--element', '37', '--input', 'missing-file')]:
            result = self.run_cli(*args)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn('Traceback', result.stderr)
            self.assertNotIn('SecretNotHex', result.stderr)
