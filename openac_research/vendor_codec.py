"""Offline TP-LINK vendor element framing observed in AP dms.

This module does not implement a CAPWAP controller, DTLS or a network listener.
No complete CAPWAP packet is accepted here: inputs are one message element.
"""
from dataclasses import dataclass
import struct

ELEMENT_TYPE = 37
OBSERVED_VENDOR_FIELD = 0x12345678
_OUTER = struct.Struct('!HH')
_INNER = struct.Struct('!IHHH')


def _uint(value, maximum):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError('Header integer outside wire range')
    return value


@dataclass(frozen=True)
class VendorElement:
    vendor_field: int
    vendor_type: int
    private_type: int
    payload: bytes


def encode_element(element):
    payload = bytes(element.payload)
    if not payload:
        raise ValueError('The observed assembler rejects empty private payloads')
    if len(payload) > 65535 - _INNER.size:
        raise ValueError('Vendor element exceeds the outer 16-bit length')
    for value, maximum in [(element.vendor_field, 0xffffffff),
                           (element.vendor_type, 0xffff),
                           (element.private_type, 0xffff)]:
        _uint(value, maximum)
    body = _INNER.pack(element.vendor_field, element.vendor_type,
                       element.private_type, len(payload)) + payload
    return _OUTER.pack(ELEMENT_TYPE, len(body)) + body


def decode_element(raw):
    raw = bytes(raw)
    if len(raw) < _OUTER.size + _INNER.size:
        raise ValueError('Truncated vendor element header')
    element_type, outer_length = _OUTER.unpack_from(raw)
    if element_type != ELEMENT_TYPE:
        raise ValueError('Not message element 37')
    if outer_length != len(raw) - _OUTER.size:
        raise ValueError('Outer length mismatch; pass exactly one element')
    vendor, vendor_type, private_type, length = _INNER.unpack_from(raw, _OUTER.size)
    payload = raw[_OUTER.size + _INNER.size:]
    if length != len(payload):
        raise ValueError('Private payload length mismatch')
    return VendorElement(vendor, vendor_type, private_type, payload)


def decode_protocol_version(element):
    if element.private_type != 0 or len(element.payload) != 4:
        raise ValueError('Expected private type 0 containing two uint16 values')
    return struct.unpack('!HH', element.payload)


def encode_protocol_version(first, second, vendor_field=OBSERVED_VENDOR_FIELD, vendor_type=0):
    """Encode the observed pair of uint16 values without assigning semantics."""
    payload = struct.pack('!HH', _uint(first, 0xffff), _uint(second, 0xffff))
    return encode_element(VendorElement(vendor_field, vendor_type, 0, payload))


def decode_elements(raw):
    """Decode a concatenation of element-37 values, never a CAPWAP packet."""
    raw = bytes(raw)
    elements, at = [], 0
    while at < len(raw):
        if len(raw) - at < _OUTER.size:
            raise ValueError('Truncated element stream header')
        length = _OUTER.unpack_from(raw, at)[1]
        end = at + _OUTER.size + length
        if end > len(raw):
            raise ValueError('Truncated element stream body')
        elements.append(decode_element(raw[at:end]))
        at = end
    return elements


def encode_elements(elements):
    return b''.join(encode_element(element) for element in elements)
