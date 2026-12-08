"""Offline codecs for TP-Link private elements read out of the AC300 firmware.

Every layout here was derived from the `_assemble` function of the matching
`cw_priv_*` element in TL-AC300 V5.0 1.0.3 `uac`, which appends one field per
`cw_protocol_restore*` call. The vendor `_dump` function supplied the field
names where it printed one; the remaining bytes keep neutral names rather
than a guess.

Inputs are private payloads, never whole packets. Nothing here sends
configuration or talks to a device.
"""
from . import elements
from .wlan import Reader, _hex, _pack


def _check(private_type, data):
    elements.check_length(private_type, len(data), private=True)
    return Reader(data)


def decode_mlo_switch(data):
    """Private 182: the one-byte Wi-Fi 7 multi-link switch."""
    r = _check(182, data)
    result = dict(switch=r.number('B'))
    r.end()
    return result


def encode_mlo_switch(fields):
    return _pack('B', fields['switch'])


def decode_time_sync(data):
    """Private 141: two uint32 values the vendor dump calls stamp/threshold."""
    r = _check(141, data)
    result = dict(time_stamp=r.number('I'), time_threshold=r.number('I'))
    r.end()
    return result


def encode_time_sync(fields):
    return _pack('II', fields['time_stamp'], fields['time_threshold'])


def decode_ndp_para(data):
    """Private 92: NDP parameters plus a channel list.

    The vendor dump names only `max neighbor count` and `channel count`; the
    four uint16 and three uint8 fields between them are printed without a
    label, so they keep neutral names here. The leading six bytes are copied
    with no per-byte access, which is the shape of a MAC address.
    """
    r = _check(92, data)
    result = dict(address_hex=r.take(6).hex(), max_neighbor_count=r.number('B'),
                  header_u8_7=r.number('B'))
    for offset in (8, 10, 12, 14):
        result['header_u16_%d' % offset] = r.number('H')
    for offset in (16, 17, 18):
        result['header_u8_%d' % offset] = r.number('B')
    result['channel_count'] = r.number('B')
    result['channels_hex'] = r.take(result['channel_count']).hex()
    r.end()
    return result


def encode_ndp_para(fields):
    raw = (_hex(fields['address_hex'], 6)
           + _pack('BB', fields['max_neighbor_count'], fields['header_u8_7'])
           + b''.join(_pack('H', fields['header_u16_%d' % offset])
                      for offset in (8, 10, 12, 14))
           + b''.join(_pack('B', fields['header_u8_%d' % offset])
                      for offset in (16, 17, 18)))
    channels = _hex(fields['channels_hex'])
    return raw + _pack('B', len(channels)) + channels


def decode_igmp_snooping_config(data):
    """Private 112: two switches plus a per-radio uint16 the dump omits.

    The entry stride in the vendor object is four bytes, but the assembler
    writes only a uint8 and a uint16 per entry, so the wire stride is three.
    """
    r = _check(112, data)
    result = dict(snooping_enable=r.number('B'), drop_unknown=r.number('B'))
    result['radio_count'] = r.number('B')
    result['radios'] = [dict(radio_id=r.number('B'), flags_u16=r.number('H'))
                        for _ in range(result['radio_count'])]
    r.end()
    return result


def encode_igmp_snooping_config(fields):
    radios = fields['radios']
    if len(radios) != fields['radio_count'] or len(radios) > 255:
        raise ValueError('radio_count must match the entry list')
    return (_pack('BBB', fields['snooping_enable'], fields['drop_unknown'], len(radios))
            + b''.join(_pack('BH', radio['radio_id'], radio['flags_u16'])
                       for radio in radios))


def _decode_by_ssid(private_type, data, flag_name):
    """Private 113/115: uint32 count then (radio, wlan, flag) triples."""
    r = _check(private_type, data)
    result = dict(entry_count=r.number('I'))
    entries = []
    for _ in range(result['entry_count']):
        entry = dict(radio_id=r.number('B'), wlan_id=r.number('B'))
        entry[flag_name] = r.number('B')
        entries.append(entry)
    result['entries'] = entries
    r.end()
    return result


def _encode_by_ssid(private_type, fields, flag_name):
    entries = fields['entries']
    if len(entries) != fields['entry_count']:
        raise ValueError('entry_count must match the entry list')
    raw = _pack('I', len(entries))
    return raw + b''.join(_pack('BBB', entry['radio_id'], entry['wlan_id'], entry[flag_name])
                          for entry in entries)


def decode_igmp_snooping_config_by_ssid(data):
    """Private 113: the per-SSID IGMP snooping switch."""
    return _decode_by_ssid(113, data, 'snooping_enable')


def encode_igmp_snooping_config_by_ssid(fields):
    return _encode_by_ssid(113, fields, 'snooping_enable')


def decode_igmp_query_config(data):
    """Private 114: query interval and maximum response time."""
    r = _check(114, data)
    result = dict(query_interval=r.number('H'), max_response_time=r.number('B'))
    r.end()
    return result


def encode_igmp_query_config(fields):
    return _pack('HB', fields['query_interval'], fields['max_response_time'])


def decode_igmp_query_config_by_ssid(data):
    """Private 115: the per-SSID IGMP query switch."""
    return _decode_by_ssid(115, data, 'query_enable')


def encode_igmp_query_config_by_ssid(fields):
    return _encode_by_ssid(115, fields, 'query_enable')


def decode_rrm_neighs_list(data):
    """Private 93: 802.11k neighbour list, eight bytes per neighbour.

    Each entry is a six-byte BSSID followed by two single-byte fields. The
    dump prints no names for the header pair, so they stay neutral; the
    uint16 that precedes the entries is the neighbour count.
    """
    r = _check(93, data)
    result = dict(header_u8_0=r.number('B'), header_u8_1=r.number('B'),
                  neighbor_count=r.number('H'))
    remaining = len(r.data) - r.at
    if remaining != result['neighbor_count'] * 8:
        raise ValueError('Neighbour count does not match the payload length')
    result['neighbors'] = [dict(bssid_hex=r.take(6).hex(), field6=r.number('B'),
                                field7=r.number('B'))
                           for _ in range(result['neighbor_count'])]
    return result


def encode_rrm_neighs_list(fields):
    neighbors = fields['neighbors']
    if len(neighbors) != fields['neighbor_count']:
        raise ValueError('neighbor_count must match the entry list')
    raw = _pack('BBH', fields['header_u8_0'], fields['header_u8_1'], len(neighbors))
    return raw + b''.join(_hex(n['bssid_hex'], 6) + _pack('BB', n['field6'], n['field7'])
                          for n in neighbors)


def decode_config_extension(data):
    """Private 192: a radio id, a uint32 payload length and opaque bytes.

    The nested per-WLAN list is parsed by a separate vendor routine that has
    not been derived yet, so the payload stays opaque here instead of being
    reported as understood. The span is 5..65255, which settles the open
    question about whether this element was fixed length.
    """
    r = _check(192, data)
    result = dict(radio_id=r.number('B'), payload_length=r.number('I'))
    if result['payload_length'] != len(r.data) - r.at:
        raise ValueError('Declared payload length does not match the element')
    result['payload_hex'] = r.take(result['payload_length']).hex()
    return result


def encode_config_extension(fields):
    payload = _hex(fields['payload_hex'])
    if fields.get('payload_length', len(payload)) != len(payload):
        raise ValueError('Declared payload length does not match the payload')
    return _pack('BI', fields['radio_id'], len(payload)) + payload


#: Private type number to (decoder, encoder) for the codecs above.
CODECS = {
    92: (decode_ndp_para, encode_ndp_para),
    93: (decode_rrm_neighs_list, encode_rrm_neighs_list),
    112: (decode_igmp_snooping_config, encode_igmp_snooping_config),
    113: (decode_igmp_snooping_config_by_ssid, encode_igmp_snooping_config_by_ssid),
    114: (decode_igmp_query_config, encode_igmp_query_config),
    115: (decode_igmp_query_config_by_ssid, encode_igmp_query_config_by_ssid),
    141: (decode_time_sync, encode_time_sync),
    182: (decode_mlo_switch, encode_mlo_switch),
    192: (decode_config_extension, encode_config_extension),
}


def decode(private_type, data):
    """Decode one private payload using the codec registered for its type."""
    try:
        decoder = CODECS[private_type][0]
    except KeyError:
        raise ValueError('No codec for private type %d' % private_type) from None
    return decoder(data)
