"""Read-only decoders derived from the AP5100 dms parsers.

Inputs are element payloads, not packets. This does not send configuration,
perform DTLS, or emulate vendor firmware. Unknown fields retain neutral names.
Lengths are checked more strictly than in the vendor parser.
"""
import struct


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
