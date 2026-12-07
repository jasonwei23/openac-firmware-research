"""Synthetic byte vectors derived from static wire layout, not AP captures."""
import struct
import unittest
from vendor_codec import (VendorElement, decode_element, decode_protocol_version,
                          encode_element)


class CodecTests(unittest.TestCase):
    def test_explicit_protocol_version_vector(self):
        raw = bytes.fromhex('0025 000e 12345678 0000 0000 0004 0001 0001')
        parsed = decode_element(raw)
        self.assertEqual(parsed, VendorElement(0x12345678, 0, 0, b'\x00\x01\x00\x01'))
        self.assertEqual(decode_protocol_version(parsed), (1, 1))
        self.assertEqual(encode_element(parsed), raw)

    def test_truncation_at_every_offset(self):
        raw = bytes.fromhex('0025 000e 12345678 0000 0000 0004 0001 0001')
        for length in range(len(raw)):
            with self.subTest(length=length), self.assertRaises(ValueError):
                decode_element(raw[:length])

    def test_length_mismatch_and_trailing_data(self):
        raw = bytearray.fromhex('0025 000e 12345678 0000 0000 0004 0001 0001')
        for index in (3, 13):
            altered = raw.copy()
            altered[index] += 1
            with self.assertRaises(ValueError):
                decode_element(altered)
        with self.assertRaises(ValueError):
            decode_element(raw + b'\0')

    def test_unknown_private_types_remain_opaque(self):
        element = VendorElement(0x12345678, 0, 65535, b'opaque')
        self.assertEqual(decode_element(encode_element(element)), element)

    def test_encode_limits(self):
        for typ, data in [(-1, b'a'), (65536, b'a'), (0, b''), (0, b'a' * 65526)]:
            with self.subTest(typ=typ, length=len(data)), self.assertRaises(ValueError):
                encode_element(VendorElement(0x12345678, 0, typ, data))
        maximum = VendorElement(0x12345678, 0, 1, bytes(65525))
        self.assertEqual(decode_element(encode_element(maximum)), maximum)

    def test_wrong_element_and_version_payload(self):
        raw = bytes.fromhex('0024 000e 12345678 0000 0000 0004 0001 0001')
        with self.assertRaises(ValueError):
            decode_element(raw)
        for element in [VendorElement(0, 0, 1, bytes(4)),
                        VendorElement(0, 0, 0, bytes(3))]:
            with self.assertRaises(ValueError):
                decode_protocol_version(element)


if __name__ == '__main__':
    unittest.main()
