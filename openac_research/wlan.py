"""Offline codecs derived from the AP5100 dms parsers.

Inputs are element payloads, not packets. This does not send configuration,
perform DTLS, or emulate vendor firmware. Unknown fields retain neutral names.
Lengths are checked more strictly than in the vendor parser.
"""
import struct

# Security option values of the TL-AC100 v5.0 web UI (software 1.0.7 Build
# 260208). They were read from the WLAN service editor on a live controller and
# are the only recorded meaning for the `security_mode` numbers the AP decodes
# in private 9/99.
SECURITY_OPEN = 0
SECURITY_WPA_PSK = 1
SECURITY_WPA_ENTERPRISE = 2
SECURITY_WPA3_SAE = 4

# `auth_type`, as offered for the personal (1) and enterprise (2) rows above.
AUTH_WPA = 1
AUTH_WPA2 = 2
AUTH_AUTO = 3

# `encryption_algorithm`, as offered for every secured row.
ENC_AUTO = 0
ENC_TKIP = 1
ENC_AES = 2

SECURITY_MODE_NAMES = {
    SECURITY_OPEN: 'off',
    SECURITY_WPA_PSK: 'WPA-PSK/WPA2-PSK',
    SECURITY_WPA_ENTERPRISE: 'WPA/WPA2',
    SECURITY_WPA3_SAE: 'WPA2-PSK/WPA3-SAE',
}
AUTH_TYPE_NAMES = {AUTH_WPA: 'WPA', AUTH_WPA2: 'WPA2', AUTH_AUTO: 'auto'}
ENCRYPTION_ALGORITHM_NAMES = {ENC_AUTO: 'auto', ENC_TKIP: 'TKIP', ENC_AES: 'AES'}


def security_names(mode, auth_type=None, encryption_algorithm=None):
    """Name the AC100 values of one security block.

    An unrecorded number is returned as None instead of a guess. These names
    come from the controller's own configuration model; whether the controller
    copies the same numbers into private 9/99 unchanged is still untested.
    """
    return dict(security_mode=SECURITY_MODE_NAMES.get(mode),
                auth_type=AUTH_TYPE_NAMES.get(auth_type),
                encryption_algorithm=ENCRYPTION_ALGORITHM_NAMES.get(encryption_algorithm))


def _number(value, bits):
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError('Integer outside wire range')
    return value


def _pack(code, *values):
    sizes = {'B': 8, 'H': 16, 'I': 32}
    return struct.pack('!' + code, *(_number(v, sizes[c]) for c, v in zip(code, values)))


def _hex(value, length=None):
    try:
        raw = bytes.fromhex(value)
    except (ValueError, TypeError):
        raise ValueError('Invalid hexadecimal field') from None
    if length is not None and len(raw) != length:
        raise ValueError('Hexadecimal field length mismatch')
    return raw


def _secret(data, fields, length_key):
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError('Secret must be bytes-like')
    raw = bytes(data)
    _number(len(raw), 16)
    if fields.get(length_key, len(raw)) != len(raw):
        raise ValueError('Explicit secret bytes required to match recorded length')
    return raw


class Reader:
    def __init__(self, data):
        self.data = bytes(data)
        self.at = 0

    def take(self, size):
        if size < 0 or self.at + size > len(self.data):
            raise ValueError('Truncated payload')
        raw = self.data[self.at:self.at + size]
        self.at += size
        return raw

    def number(self, code):
        return struct.unpack('!' + code, self.take(struct.calcsize('!' + code)))[0]

    def end(self):
        if self.at != len(self.data):
            raise ValueError('Unexpected trailing bytes')


def decode_add_wlan(data):
    """Element 1024: AP retains radio/WLAN ID, suppress flag and SSID.

    The key bytes are consumed but discarded by CWParseAddWlanValue. Their
    contents are deliberately excluded from this decoder's output.
    """
    r = Reader(data)
    result = dict(radio_id=r.number('B'), wlan_id=r.number('B'))
    result['capability'] = r.number('H')
    result['key_index_and_status'] = r.take(2).hex()
    result['discarded_key_length'] = r.number('H')
    r.take(result['discarded_key_length'])
    result['group_tsc'] = r.take(6).hex()
    for name in ['qos', 'auth_type', 'mac_mode', 'tunnel_mode', 'suppress_ssid']:
        result[name] = r.number('B')
    ssid = r.take(len(r.data) - r.at)
    if len(ssid) > 32:
        raise ValueError('SSID exceeds the observed 32-byte limit')
    result['ssid_hex'] = ssid.hex()
    return result


def decode_security(private_type, data):
    """Private 9/99; secret values are redacted. See report for confidence."""
    if private_type not in (9, 99):
        raise ValueError('Expected private type 9 or 99')
    r = Reader(data)
    result = dict(radio_id=r.number('B'), wlan_id=r.number('B'),
                  vlan_candidate=r.number('H'), header_u16_4=r.number('H'),
                  header_u8_6=r.number('B'), header_u8_7=r.number('B'),
                  security_mode=r.number('B'))
    mode = result['security_mode']
    if mode in (1, 2, 4):
        result['auth_type'] = r.number('B')
        result['encryption_algorithm'] = r.number('B')
        result['key_update_interval'] = r.number('I')
        if mode == 2:
            if private_type == 9:
                result['radius_ipv4_hex'] = r.take(4).hex()
                result['radius_port'] = r.number('H')
            else:
                addresses = []
                for _ in range(3):
                    family = r.number('B')
                    # This is the vendor discriminator, not POSIX AF_INET.
                    addresses.append(dict(family=family,
                                          address_hex=r.take(16 if family == 2 else 4).hex()))
                result['addresses'] = addresses
                result['ports_or_options'] = [r.number('H') for _ in range(3)]
        length = r.number('H')
        r.take(length)
        result['redacted_secret_length'] = length
    elif mode != 0:
        raise ValueError('Security mode semantics not implemented')
    r.end()
    return result


def decode_wlan_list(data):
    """Private 30. AP receive handler deletes each (radio, SSID) entry."""
    r = Reader(data)
    operation = r.number('I')
    count = r.number('I')
    if len(r.data) - r.at != count * 33:
        raise ValueError('WLAN list count/length mismatch')
    entries = [dict(radio_id=r.number('B'), ssid_hex=r.take(32).hex())
               for _ in range(count)]
    return dict(header_u32=operation, entries=entries)


def decode_radio(data, capability_word0=0, capability_word2=0):
    """Private 8. Independent capability bits select 16/20/22/26 bytes."""
    r = Reader(data)
    result = dict(radio_id=r.number('B'), ac_mode=r.number('B'),
                  ac_bandwidth=r.number('B'), field3=r.number('B'),
                  field4=r.number('H'))
    for i in range(6, 13):
        result['field' + str(i)] = r.number('B')
    result['field14'] = r.number('H')
    result['field16'] = r.number('B')
    if capability_word0 & 2:
        result['extension'] = [r.number('B') for _ in range(4)]
    if capability_word2 & 64:
        result['extension6_hex'] = r.take(6).hex()
    r.end()
    return result


def encode_add_wlan(fields, key=b''):
    """Build a synthetic element-1024 payload; keys must be supplied explicitly."""
    key = _secret(key, fields, 'discarded_key_length')
    ssid = _hex(fields['ssid_hex'])
    if len(ssid) > 32:
        raise ValueError('SSID exceeds the observed 32-byte limit')
    return (_pack('BBH', fields['radio_id'], fields['wlan_id'], fields['capability'])
            + _hex(fields['key_index_and_status'], 2) + _pack('H', len(key)) + key
            + _hex(fields['group_tsc'], 6)
            + _pack('BBBBB', *(fields[name] for name in
                    ('qos', 'auth_type', 'mac_mode', 'tunnel_mode', 'suppress_ssid')))
            + ssid)


def encode_security(private_type, fields, secret=b''):
    """Build a synthetic private 9/99 payload, without naming unknown enums.

    Decoded output is redacted: a nonempty secret must be provided again.
    Type-9 mode 4 shares the wire shape; WPA3 semantics remain unverified.
    """
    if private_type not in (9, 99):
        raise ValueError('Expected private type 9 or 99')
    secret = _secret(secret, fields, 'redacted_secret_length')
    raw = _pack('BBHHBBB', *(fields[name] for name in
                ('radio_id', 'wlan_id', 'vlan_candidate', 'header_u16_4',
                 'header_u8_6', 'header_u8_7', 'security_mode')))
    mode = fields['security_mode']
    if mode == 0:
        if secret:
            raise ValueError('Mode 0 has no secret field')
        return raw
    if mode not in (1, 2, 4):
        raise ValueError('Security mode semantics not implemented')
    raw += _pack('BBI', fields['auth_type'], fields['encryption_algorithm'],
                 fields['key_update_interval'])
    if mode == 2:
        if private_type == 9:
            raw += _hex(fields['radius_ipv4_hex'], 4) + _pack('H', fields['radius_port'])
        else:
            addresses, ports = fields['addresses'], fields['ports_or_options']
            if len(addresses) != 3 or len(ports) != 3:
                raise ValueError('Type 99 requires three addresses and three uint16 values')
            for address in addresses:
                family = address['family']
                raw += _pack('B', family) + _hex(address['address_hex'], 16 if family == 2 else 4)
            raw += _pack('HHH', *ports)
    return raw + _pack('H', len(secret)) + secret


def encode_wlan_list(fields):
    """Build private-30 synthetic bytes; AP receive semantics are deletion."""
    entries = fields['entries']
    raw = _pack('II', fields['header_u32'], len(entries))
    return raw + b''.join(_pack('B', entry['radio_id']) + _hex(entry['ssid_hex'], 32)
                          for entry in entries)


BANDWIDTH_CONTROL = 69
WLAN_LIST = 30
CONFIG_EXTENSION = 192


def encode_bandwidth_control(radio_id, wlan_id, *, enabled=1, uplink=0, downlink=0):
    """Private 69 for one (radio, wlan) service, in the vendor's short form.

    The AC sends this immediately after the service's ADD_WLAN, one message per
    radio, and a service whose ADD_WLAN is not followed by it is acknowledged
    but never gets a BSS. The two 32-bit values are the per-client uplink and
    downlink limits in kbps, zero meaning unlimited; the long form the element
    table allows (781 bytes) carries the per-client overrides this does not.
    """
    return _pack('BIIBB', enabled, uplink, downlink, radio_id, wlan_id)


def decode_bandwidth_control(data):
    """Read the 11-byte private 69 the vendor sends after an ADD_WLAN."""
    r = Reader(data)
    result = dict(enabled=r.number('B'), uplink=r.number('I'), downlink=r.number('I'),
                  radio_id=r.number('B'), wlan_id=r.number('B'))
    result['extra_hex'] = r.data[r.at:].hex()
    return result


def encode_config_extension(radio_id, wlan_id):
    """Private 192 for one secured (radio, wlan) service.

    Recorded only for services with a key: the AC sends it once per radio after
    the ADD_WLAN pair, so it is the push that follows a WPA/WPA2 or WPA3
    service. The tail is constant in every capture, so it is reproduced rather
    than explained.
    """
    return _pack('B', radio_id) + b'\x00\x00\x00\x08' + _pack('B', wlan_id) \
        + b'\x00\x00\x00\x03\x02\x01\x00'


def encode_wlan_removal(radio_id, wlan_id):
    """Element 1027: the AC deletes one service from one radio with this."""
    return _pack('BB', radio_id, wlan_id)


def encode_radio(fields, capability_word0=0, capability_word2=0):
    """Build private-8 synthetic bytes using the two independent capability bits."""
    names = ['radio_id', 'ac_mode', 'ac_bandwidth', 'field3', 'field4']
    names += ['field' + str(i) for i in range(6, 13)] + ['field14', 'field16']
    raw = _pack('BBBBHBBBBBBBHB', *(fields[name] for name in names))
    if capability_word0 & 2:
        if len(fields['extension']) != 4:
            raise ValueError('Radio extension requires four bytes')
        raw += _pack('BBBB', *fields['extension'])
    elif 'extension' in fields:
        raise ValueError('Radio extension requires capability word0 bit 1')
    if capability_word2 & 64:
        raw += _hex(fields['extension6_hex'], 6)
    elif 'extension6_hex' in fields:
        raise ValueError('Radio extension requires capability word2 bit 6')
    return raw
