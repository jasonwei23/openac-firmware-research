"""CAPWAP framing for RFC 5415 sections 4.1-4.3 and 4.5.1.

This module frames and parses bytes only. It does not open sockets, does not
implement DTLS and never assigns meaning to vendor payloads; those live in
controller.py and vendor_codec.py respectively.

Two transport preambles exist and must not be confused:

  * payload type 0: a clear text CAPWAP header follows the UDP header. On the
    control channel RFC 5415 4.1 allows only Discovery Request/Response here.
  * payload type 1: the four-byte CAPWAP DTLS header follows, then a DTLS
    record. The observed AP `01 00 00 00` datagram prefix is exactly this
    header (preamble 0x01 plus 24 reserved zero bits), not a vendor field.
"""
import struct

from . import elements as element_types

VERSION = 0
TYPE_CLEAR = 0
TYPE_DTLS = 1

CONTROL_PORT = 5246

# RFC 5415 6.1: requests are odd, responses are the following even value.
MSG_DISCOVERY_REQUEST = 1
MSG_DISCOVERY_RESPONSE = 2
MSG_JOIN_REQUEST = 3
MSG_JOIN_RESPONSE = 4
MSG_CONFIG_STATUS_REQUEST = 5
MSG_CONFIG_STATUS_RESPONSE = 6
MSG_CONFIG_UPDATE_REQUEST = 7
MSG_CONFIG_UPDATE_RESPONSE = 8
MSG_WTP_EVENT_REQUEST = 9
MSG_WTP_EVENT_RESPONSE = 10
MSG_CHANGE_STATE_REQUEST = 11
MSG_CHANGE_STATE_RESPONSE = 12
MSG_ECHO_REQUEST = 13
MSG_ECHO_RESPONSE = 14
MSG_IMAGE_DATA_REQUEST = 15
MSG_IMAGE_DATA_RESPONSE = 16
MSG_RESET_REQUEST = 17
MSG_RESET_RESPONSE = 18

MESSAGE_NAMES = {
    MSG_DISCOVERY_REQUEST: 'Discovery Request',
    MSG_DISCOVERY_RESPONSE: 'Discovery Response',
    MSG_JOIN_REQUEST: 'Join Request',
    MSG_JOIN_RESPONSE: 'Join Response',
    MSG_CONFIG_STATUS_REQUEST: 'Configuration Status Request',
    MSG_CONFIG_STATUS_RESPONSE: 'Configuration Status Response',
    MSG_CONFIG_UPDATE_REQUEST: 'Configuration Update Request',
    MSG_CONFIG_UPDATE_RESPONSE: 'Configuration Update Response',
    MSG_WTP_EVENT_REQUEST: 'WTP Event Request',
    MSG_WTP_EVENT_RESPONSE: 'WTP Event Response',
    MSG_CHANGE_STATE_REQUEST: 'Change State Event Request',
    MSG_CHANGE_STATE_RESPONSE: 'Change State Event Response',
    MSG_ECHO_REQUEST: 'Echo Request',
    MSG_ECHO_RESPONSE: 'Echo Response',
    MSG_IMAGE_DATA_REQUEST: 'Image Data Request',
    MSG_IMAGE_DATA_RESPONSE: 'Image Data Response',
    MSG_RESET_REQUEST: 'Reset Request',
    MSG_RESET_RESPONSE: 'Reset Response',
}

# RFC 5415 4.6.x element types named in the output of this repository.
# RFC 5415 4.6.x element types, cross-checked against the AP5100 dms dispatch:
# it parses types 1, 4, 5, 10, 11, 33 and 37 in a Discovery Response.
EL_AC_DESCRIPTOR = 1
EL_AC_NAME = 4
EL_AC_NAME_WITH_PRIORITY = 5
EL_CAPWAP_CONTROL_IPV4 = 10
EL_CAPWAP_CONTROL_IPV6 = 11
EL_LOCAL_IPV4 = 30
EL_DISCOVERY_TYPE = 20
EL_RESULT_CODE = 33
EL_VENDOR_PAYLOAD = 37
EL_LOCAL_IPV6 = 54

# AC Descriptor DTLS Policy bits (RFC 5415 4.6.1): D secures the data
# channel, C allows a clear text data channel.
DTLS_POLICY_DTLS = 0x20
DTLS_POLICY_CLEAR = 0x40

_FIXED_HEADER = struct.Struct('!BBBBHH')
_CONTROL_HEADER = struct.Struct('!IBHB')
_ELEMENT_HEADER = struct.Struct('!HH')
DTLS_HEADER = b'\x01\x00\x00\x00'

# The vendor control header stores the element length as `element_bytes + 3`
# where RFC 5415 4.2 asks for the element bytes alone. Both sides use it: the
# AC reaches a declared length of 3 for the empty Change State Response, and a
# captured TL-7AP5100HC Discovery Request declares 488 for 485 element bytes.
# A receiver that trusts the field reads three bytes past the datagram, so the
# difference is accepted only when it is exactly this constant.
VENDOR_LENGTH_SKEW = 3


def _uint(value, bits, name):
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError('%s outside the %d-bit wire range' % (name, bits))
    return value


def message_name(msg_type):
    return MESSAGE_NAMES.get(msg_type, 'unknown(%d)' % msg_type)


def element_name(element_type):
    """Vendor name of a message element type, for logs.

    The table comes from the AC300 firmware; see elements.py. An unregistered
    type is still reported by number so nothing is silently dropped.
    """
    return element_types.describe(element_type)


def encode_preamble(payload_type=TYPE_CLEAR, version=VERSION):
    return bytes([(_uint(version, 4, 'version') << 4) | _uint(payload_type, 4, 'payload type')])


def classify(datagram):
    """Return 'clear', 'dtls' or raise for an empty/unknown datagram."""
    datagram = bytes(datagram)
    if not datagram:
        raise ValueError('Empty datagram')
    version, payload_type = datagram[0] >> 4, datagram[0] & 0x0f
    if version != VERSION:
        raise ValueError('Unsupported CAPWAP version %d' % version)
    if payload_type == TYPE_CLEAR:
        return 'clear'
    if payload_type == TYPE_DTLS:
        return 'dtls'
    raise ValueError('Unsupported CAPWAP payload type %d' % payload_type)


def encode_header(rid=0, wbid=0, t=0, f=0, l=0, w=0, m=0, k=0, flags=0,
                  fragment_id=0, fragment_offset=0, hlen=2):
    """Encode the fixed CAPWAP header; hlen is in 4-byte words (2 is minimal).

    Optional Radio MAC and Wireless Specific headers are not produced here;
    a caller that sets `m` or `w` must append those fields and raise hlen.
    """
    _uint(hlen, 5, 'hlen')
    if hlen < 2:
        raise ValueError('hlen must be at least 2 words')
    _uint(rid, 5, 'rid')
    _uint(wbid, 5, 'wbid')
    for name, bit in [('t', t), ('f', f), ('l', l), ('w', w), ('m', m), ('k', k)]:
        _uint(bit, 1, name)
    _uint(flags, 3, 'flags')
    _uint(fragment_id, 16, 'fragment id')
    _uint(fragment_offset, 13, 'fragment offset')
    if (m or w) and hlen == 2:
        # The optional headers live after the fixed 8 bytes, so HLEN must grow.
        raise ValueError('Radio MAC or wireless headers require hlen above 2')
    return _FIXED_HEADER.pack(
        encode_preamble()[0],
        (hlen << 3) | (rid >> 2),
        ((rid & 0x03) << 6) | (wbid << 1) | t,
        (f << 7) | (l << 6) | (w << 5) | (m << 4) | (k << 3) | flags,
        fragment_id,
        fragment_offset << 3)


def decode_header(datagram):
    datagram = bytes(datagram)
    if len(datagram) < _FIXED_HEADER.size:
        raise ValueError('Truncated CAPWAP header')
    preamble, first, second, third, fragment_id, tail = _FIXED_HEADER.unpack_from(datagram)
    version, payload_type = preamble >> 4, preamble & 0x0f
    if version != VERSION:
        raise ValueError('Unsupported CAPWAP version %d' % version)
    hlen = first >> 3
    if hlen < 2:
        raise ValueError('CAPWAP header length %d is below the 8-byte minimum' % hlen)
    if hlen * 4 > len(datagram):
        raise ValueError('CAPWAP header length exceeds the datagram')
    return dict(version=version, payload_type=payload_type, hlen=hlen,
                header_bytes=hlen * 4,
                rid=((first & 0x07) << 2) | (second >> 6),
                wbid=(second >> 1) & 0x1f, t=second & 1,
                f=(third >> 7) & 1, l=(third >> 6) & 1, w=(third >> 5) & 1,
                m=(third >> 4) & 1, k=(third >> 3) & 1, flags=third & 0x07,
                fragment_id=fragment_id, fragment_offset=tail >> 3)


def wrap_dtls(record):
    """Prepend the four-byte CAPWAP DTLS header to a DTLS record.

    The header is version 0, payload type 1 and 24 reserved zero bits, so the
    result starts with the observed AP `01 00 00 00` prefix.
    """
    return DTLS_HEADER + bytes(record)


def unwrap_dtls(datagram):
    """Return the DTLS record without the CAPWAP DTLS header."""
    datagram = bytes(datagram)
    if len(datagram) < len(DTLS_HEADER):
        raise ValueError('Truncated CAPWAP DTLS header')
    if datagram[0] != DTLS_HEADER[0]:
        raise ValueError('Not a CAPWAP DTLS datagram')
    return datagram[len(DTLS_HEADER):]


def as_control(payload):
    """Clear the datagram payload type the AP leaves set inside the DTLS channel.

    The AP encrypts the CAPWAP header it built for the datagram along with the
    control message, so the plaintext starts with `01 10 43 00` instead of the
    `00 10 43 00` an AC writes: version 0 with payload type DTLS on the wire
    that is already decrypted. Clearing the payload type restores the message
    shape decode_control expects; anything else is returned unchanged.
    """
    payload = bytes(payload)
    if payload and payload[0] & 0x0f == TYPE_DTLS:
        return bytes([payload[0] & 0xf0]) + payload[1:]
    return payload


def encode_element(element_type, value):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError('Message element value must be bytes-like')
    value = bytes(value)
    if len(value) > 0xffff:
        raise ValueError('Message element value exceeds the 16-bit length')
    return (_ELEMENT_HEADER.pack(_uint(element_type, 16, 'element type'), len(value))
            + value)


def decode_elements(block):
    block = bytes(block)
    elements, at = [], 0
    while at < len(block):
        if len(block) - at < _ELEMENT_HEADER.size:
            raise ValueError('Truncated message element header')
        element_type, length = _ELEMENT_HEADER.unpack_from(block, at)
        at += _ELEMENT_HEADER.size
        if length > len(block) - at:
            raise ValueError('Message element %d overruns the block' % element_type)
        elements.append((element_type, block[at:at + length]))
        at += length
    return elements


def encode_control(msg_type, sequence, elements=b'', flags=0, vendor_length=False,
                   **header_fields):
    """Encode one CAPWAP control message: header, control header, elements.

    `vendor_length` declares the element length as `len(elements) + 3`, the
    convention both vendor sides use; the RFC value is the default so offline
    vectors keep their exact shape.
    """
    elements = bytes(elements)
    if len(elements) > 0xffff:
        raise ValueError('Message element block exceeds the 16-bit length')
    declared = len(elements) + (VENDOR_LENGTH_SKEW if vendor_length else 0)
    return (encode_header(**header_fields)
            + _CONTROL_HEADER.pack(_uint(msg_type, 32, 'message type'),
                                   _uint(sequence, 8, 'sequence number'),
                                   declared, _uint(flags, 8, 'flags'))
            + elements)


def decode_control(datagram, strict=True):
    """Parse one clear text CAPWAP control message.

    `strict` rejects bytes after the declared element block. Pass False when
    inspecting captures from an unknown implementation; the count of extra
    bytes is then reported instead of raising.
    """
    datagram = bytes(datagram)
    header = decode_header(datagram)
    if header['payload_type'] != TYPE_CLEAR:
        raise ValueError('CAPWAP DTLS datagrams are not clear text control messages')
    start = header['header_bytes']
    if len(datagram) - start < _CONTROL_HEADER.size:
        raise ValueError('Truncated CAPWAP control header')
    msg_type, sequence, element_length, flags = _CONTROL_HEADER.unpack_from(datagram, start)
    body = datagram[start + _CONTROL_HEADER.size:]
    if element_length == len(body) + VENDOR_LENGTH_SKEW:
        # Vendor framing: the field carries the element bytes plus three.
        scope = len(body)
    elif element_length <= len(body):
        scope = element_length
    else:
        raise ValueError('Truncated message element block')
    extra = len(body) - scope
    if extra and strict:
        raise ValueError('%d unexpected bytes after the message element block' % extra)
    parsed = decode_elements(body[:scope])
    return dict(header=header, msg_type=msg_type, message=message_name(msg_type),
                sequence=sequence, flags=flags, elements=parsed,
                element_names=[element_name(kind) for kind, _ in parsed],
                trailing_bytes=extra,
                size=start + _CONTROL_HEADER.size + scope)


def split_control_messages(payload):
    """Split a payload carrying one or more clear text control messages.

    A DTLS record may carry several CAPWAP messages back to back, and a peer
    that batches Join, Configure and Change State would otherwise be seen as
    one malformed message. Returns (parsed, raw bytes) pairs.
    """
    payload = bytes(payload)
    messages, offset = [], 0
    while offset < len(payload):
        message = decode_control(payload[offset:], strict=False)
        size = message['size']
        if size <= 0 or size > len(payload) - offset:
            raise ValueError('Control message length exceeds the payload')
        messages.append((message, payload[offset:offset + size]))
        offset += size
    return messages
