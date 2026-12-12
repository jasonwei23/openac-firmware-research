"""Everything else an adopting AC pushes, besides the radio block and the WLANs.

A capture of one adoption carries twenty-seven distinct vendor payloads. Each is
named by the AP's own symbol table (`ap5100-analysis/ap_protocol_map.csv`), and
most of them have nothing more: no AC setting has been matched to their bytes
yet, so they are reproduced exactly as the vendor sent them. The ones that can
be tied to a live setting are built from the setting instead, with the capture's
value as the default:

| private | symbol | built from |
| --- | --- | --- |
| 5 | `client_keep_alive` | interval and retry count (300 s, 6 in every capture) |
| 70 | `storm_control` | `apmng_bcast_storm_ctrl`: `enable`, `storm_rate` |
| 71 | `dhcp_defend` | the DHCP servers bound to this AP |
| 72 | `arp_defend` | the ARP/ND entries bound to this AP |
| 97 | `dhcpv6_filter` | the MAC-addressed servers bound to this AP |
| 157 | `set_roam_silence_mode` | `high_performance_silence_time` (60 s) |
| 159 | `telnet_config` | the Telnet port |

The four defence payloads are per-AP, which is why `phases()` takes them through
`overrides` and the controller re-runs it once per AP with that AP's MAC.

Two more have a known meaning but travel outside this push: private 27
`ac_info` is the AC's MAC in the Join Response, and private 61 `usr_password` is
the AP management user name, zero padded to 128 bytes, in a WTP Event Response.
Both have builders here, and `patch_join_response()` puts the MAC into a
recorded Join Response without disturbing any other byte.

The order below is the order the vendor sent them in, which is what a
stand-in AC has to follow.

Everything here is configuration; the replies an AP sends on top of it are
decoded elsewhere (`clients.py`, `roam.py`).
"""
import struct

from . import capwap, portal, radio

# (vendor_type, private, length, name, payload as captured)
PUSH = (
    (0, 118, 8, 'mesh_control', '0001000b00020000'),
    (0, 118, 7, 'mesh_control', '00010017000101'),
    (0, 118, 8, 'mesh_control', '0001001500020000'),
    (0, 118, 8, 'mesh_control', '0001000e00020101'),
    (0, 118, 7, 'mesh_control', '00010018000103'),
    (0, 5, 8, 'client_keep_alive', '0000012c00000006'),
    (0, 60, 24, 'offline_self_mngr', '000000010000012c00000000000000000000000000000000'),
    (0, 111, 4, 'led_mode_control', '00000001'),
    (0, 164, 4, 'mng_mode_button_status', '00000000'),
    (0, 159, 3, 'telnet_config', '000017'),
    (0, 58, 4, 'tps_info', '0114040a'),
    (70, 70, 5, 'storm_control', '0000000400'),
    (38, 38, 8, 'sw_info', '0000000100000000'),
    (0, 72, 6, 'arp_defend', '000100000000'),
    (0, 98, 6, 'nd_filter', '000100000000'),
    (0, 85, 9, 'statistics_control', '010001007800780078'),
    # The AC sends this record three times, once per portal endpoint id.
    (0, 71, 6, 'dhcp_defend', '000100000000'),
    (0, 97, 6, 'dhcpv6_filter', '000100000000'),
    (0, 102, 24, 'working_channel_list', '000000000000000000000000000000000000000000000000'),
    (0, 102, 24, 'working_channel_list', '000000400010000000000000000000000000000000000000'),
    (157, 157, 3, 'set_roam_silence_mode', '01003c'),
    (0, 87, 36, 'roaming_control', '01010101bf00b014000a01bf00ab14000a01080202000000000000000000000000000000'),
    (131, 131, 90, 'tdcp_config', '0000002000000051007b226d6574686f64223a22646f222c2273797374656d223a7b227365745f74696d65223a7b2264617465223a22323032365c2f31325c2f3130222c2274696d65223a2231373936393039333834227d7d7d'),
    (0, 89, 55, 'roaming_result', '00020000000100000002743989ffb8ca743989ffc1ace2f1e10b52420300000000000000000000000000000001010201743989ffc1ad34'),
    (0, 90, 8, 'sta_deauth_implicitly_res_info', '0206e2f1e10b5242'),
    (0, 57, 4, 'led_op', '00000000'),)

# Private 42 `portal_syn_info` is deliberately not in the push. Taking the
# recorded sequence that does bring a BSS up and dropping every 42 from it still
# brings the BSS up, while the generated push that carried its own 42 records did
# not - so the portal sync is not what gates a service, and ours was in the way.
# portal.py decodes and builds it for anyone who needs it; --portal-sync sends a
# per-client record when a run wants to experiment with it.
# Three of the captured payloads are not configuration and must not be replayed:
# 87 is built by `roam.py` from the AC's own settings, and 89 and 90 are the
# per-client actions the vendor sent while a phone was roaming -- they carry
# that client's MAC and would be stale here.
PUSH = tuple(entry for entry in PUSH if entry[1] not in (87, 89, 90))

# Payloads a builder replaces, keyed by the private type. Private 27 and 61 are
# deliberately absent: ac_info travels in the Join Response (see
# `patch_join_response`) and usr_password in a WTP Event Response.
_PARAMETERISED = {5, 70, 71, 72, 97, 98, 157, 159}

# Anything longer than this is one of the two free-auth tables rather than the
# 26-, 27- or 70-byte portal records.
_LARGE_TABLE = 300


def _captured(private):
    for _vendor_type, entry, _length, _name, payload in PUSH:
        if entry == private:
            return bytes.fromhex(payload)
    raise KeyError(private)


def ac_info(mac):
    """Private 27: the AC's MAC address, which is the whole six-byte payload."""
    raw = bytes(int(part, 16) for part in str(mac).replace('-', ':').split(':'))
    if len(raw) != 6:
        raise ValueError('ac_info needs a six-byte MAC address')
    return raw


def storm_control(enabled, rate):
    """Private 70: one enable byte, then the storm rate as a 32-bit value.

    Confirmed by a differential: `apmng_bcast_storm_ctrl` reads `off` / 1024 on
    this AC and the adoption carries `00 00000400`; switching it to `on` / 512
    and re-adopting makes the same payload `01 00000200`. The page offers 1 to
    1024 KBps and refuses anything else with -40209.
    """
    if not 0 <= rate <= 0xffffffff:
        raise ValueError('storm rate outside 0..2**32-1')
    return bytes([1 if enabled else 0]) + struct.pack('!I', rate)


def set_roam_silence_mode(enabled, seconds):
    """Private 157: `01 00 3c`, where 0x3c is the high-performance silence time."""
    if not 0 <= seconds <= 0xff:
        raise ValueError('silence time outside 0..255')
    return bytes([1 if enabled else 0, 0, seconds])


def telnet_config(port):
    """Private 159: one reserved byte then the Telnet port, `00 00 17` for 23."""
    if not 0 <= port <= 0xffff:
        raise ValueError('port outside 0..65535')
    return bytes([0]) + struct.pack('!H', port)


def client_keep_alive(interval, retries):
    """Private 5: how often the AC wants a keepalive, and how many retries."""
    return struct.pack('!II', interval, retries)


def _ipv4_bytes(value):
    """Four decimal octets, or four raw bytes, as the four bytes themselves."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        octets = bytes(value)
        if len(octets) != 4:
            raise ValueError('An IPv4 address is four bytes')
        return octets
    parts = str(value or '').split('.')
    if len(parts) != 4:
        raise ValueError('Not an IPv4 address: %r' % (value,))
    try:
        octets = bytes(int(part, 10) for part in parts)
    except ValueError:
        raise ValueError('Not an IPv4 address: %r' % (value,)) from None
    if any(octet > 255 for octet in octets):
        raise ValueError('Octet outside a byte in %r' % (value,))
    return octets


def _hw_address(value):
    """Six bytes of MAC, from `74-39-89-FF-B8-CA` or `74:39:89:ff:b8:ca`."""
    text = str(value or '').strip()
    parts = text.replace('-', ':').replace('.', ':').split(':')
    if len(parts) != 6:
        raise ValueError('Not a MAC address: %r' % (value,))
    try:
        return bytes(int(part, 16) for part in parts)
    except ValueError:
        raise ValueError('Not a MAC address: %r' % (value,)) from None


def _defence_header(count, enabled):
    """The six bytes every one of the four defence payloads starts with.

    Captured on an AP with bindings as `01 01 00 00 00 <count>` and on an AP
    without any as `00 01 00 00 00 00`, so the first byte is a per-AP flag that
    the AC sets when the AP has something bound, and the fifth is the record
    count.
    """
    return bytes([1 if enabled else 0, 1, 0, 0, 0, count])


def dhcp_defend(servers=(), enabled=None):
    """Private 71: the DHCP servers bound to one AP, seven bytes each.

    A record is the address type - `00` for an IPv4 address, `01` for a MAC -
    and six bytes the address sits left-aligned in, which is why an IPv4 record
    ends in two zeros. Proved by binding one server of each type: the payload
    became `01 01 00 00 00 02 00 c0a86301 0000 01 743989ffb8ca`.
    """
    servers = list(servers)
    flag = bool(servers) if enabled is None else enabled
    body = bytearray(_defence_header(len(servers), flag))
    for kind, address in servers:
        if str(kind).lower() in ('mac', 'hw', 'link'):
            body += b'\x01' + _hw_address(address)
        else:
            body += b'\x00' + _ipv4_bytes(address) + bytes(2)
    return bytes(body)


def arp_defend(entries=(), enabled=None):
    """Private 72: the ARP/ND entries bound to one AP, ten bytes each.

    An entry is an IPv4 address followed by the MAC that may use it, with no
    type byte: `01 01 00 00 00 02 c0a86302 245a5f46d4df c0a86303 743989ffb8ca`
    is this AC with two entries bound.
    """
    entries = list(entries)
    flag = bool(entries) if enabled is None else enabled
    body = bytearray(_defence_header(len(entries), flag))
    for address, mac in entries:
        body += _ipv4_bytes(address) + _hw_address(mac)
    return bytes(body)


def dhcpv6_filter(servers=(), enabled=None):
    """Private 97: the MAC-addressed DHCP servers bound to one AP, 17 bytes each.

    Only servers whose `addr_type` is `mac` appear here - an AP with one IPv4
    server bound still gets a count of zero - and a record is `01`, the MAC, and
    ten zero bytes. Two servers bound make the payload 40 bytes, which is what
    fixes the record size.
    """
    servers = list(servers)
    flag = bool(servers) if enabled is None else enabled
    body = bytearray(_defence_header(len(servers), flag))
    for address in servers:
        body += b'\x01' + _hw_address(address) + bytes(10)
    return bytes(body)


def nd_filter(entries=(), enabled=None):
    """Private 98: the ND entries bound to one AP, in the same 17-byte records.

    Nothing has put an entry in it on this bench - every capture carries the
    count-zero header, though the per-AP flag beside it does follow the DHCP
    bindings - so an entry here is assumed to follow private 97 rather than
    reproduced from a measurement.
    """
    entries = list(entries)
    flag = bool(entries) if enabled is None else enabled
    body = bytearray(_defence_header(len(entries), flag))
    for address in entries:
        body += b'\x01' + _hw_address(address) + bytes(10)
    return bytes(body)


_DEFENCE_TYPES = (71, 72, 97, 98)


def defence_enabled(overrides):
    """The per-AP flag the four defence payloads share.

    It is set on an AP that has any binding at all and clear on one that has
    none, even in the payloads that carry no records - the AP with a DHCP server
    bound reads `01 01 00 00 00 00` in private 98 while the other reads
    `00 01 00 00 00 00`.
    """
    given = overrides.get('defence_enabled')
    if given is not None:
        return bool(given)
    return any(overrides.get(key) for key in ('dhcp_servers', 'arp_entries',
                                              'dhcpv6_servers', 'nd_entries'))


def payload_for(private, overrides):
    """The payload for one entry, built from a setting when there is one."""
    if private == 70:
        return storm_control(overrides.get('storm_enabled', False),
                             overrides.get('storm_rate', 1024))
    if private == 157:
        return set_roam_silence_mode(True, overrides.get('silence_seconds', 60))
    if private == 159:
        return telnet_config(overrides.get('telnet_port', 23))
    if private == 5:
        return client_keep_alive(overrides.get('keepalive_seconds', 300),
                                 overrides.get('keepalive_retries', 6))
    if private in _DEFENCE_TYPES:
        flag = defence_enabled(overrides)
        if private == 71:
            return dhcp_defend(overrides.get('dhcp_servers', ()), flag)
        if private == 72:
            return arp_defend(overrides.get('arp_entries', ()), flag)
        if private == 97:
            return dhcpv6_filter(overrides.get('dhcpv6_servers', ()), flag)
        return nd_filter(overrides.get('nd_entries', ()), flag)
    return _captured(private)


_AC_INFO_HEADER = b'\x00\x25\x00\x10' + bytes(6) + b'\x00\x1b\x00\x06'


def patch_join_response(frame, mac):
    """Rewrite the `ac_info` element inside a recorded Join Response.

    The recorded template is replayed byte for byte, which is the whole point of
    it, so this rewrites the six-byte payload in place instead of decoding and
    re-encoding the message: the capture's own header bytes stay as they were.
    """
    raw = bytearray(frame)
    target = ac_info(mac)
    at = bytes(raw).find(_AC_INFO_HEADER)
    if at == -1:
        raise ValueError('no ac_info element in this Join Response')
    if bytes(raw).find(_AC_INFO_HEADER, at + 1) != -1:
        raise ValueError('more than one ac_info element in this Join Response')
    start = at + len(_AC_INFO_HEADER)
    raw[start:start + 6] = target
    return bytes(raw)


def names():
    """`{private: symbol}` for every entry, for reporting."""
    return {private: name for _vendor_type, private, _length, name, _payload in PUSH}

# The recorded vendor adoption does not send all of this in one burst. It sends
# the AC's own address and the small system payloads first, then the per-radio
# blocks, then the two defences, and only after the services the rest --
# including the portal and session synchronisation. Pushing the later payloads
# before a service makes the AP acknowledge the service and never bring its BSS
# up.
PRE_RADIO = (118, 5, 60, 111, 164, 159, 58, 70, 38)
# Everything else the vendor sends before a service: in the recorded adoption
# the portal sync, the channel lists and the session blocks all precede the
# per-service messages, so they belong to this burst and not to a later one.
PRE_WLAN_AFTER_RADIO = (72, 98, 85, 71, 97, 42, 102, 157, 131, 57)


def address_elements(ipv4):
    """The AC's own local IPv4 and IPv6, the pair the vendor sends first.

    A real adoption opens with one Configuration Update carrying element 30 with
    the AC's address and element 54 with sixteen zero bytes, before any vendor
    payload. A run that omits it is one message short of the capture.
    """
    if isinstance(ipv4, (bytes, bytearray, memoryview)):
        octets = bytes(ipv4)
        if len(octets) != 4:
            raise ValueError('An IPv4 address is four bytes')
    else:
        parts = str(ipv4 or '').split('.')
        if len(parts) != 4:
            raise ValueError('Not an IPv4 address: %r' % (ipv4,))
        try:
            octets = bytes(int(part, 10) for part in parts)
        except ValueError:
            raise ValueError('Not an IPv4 address: %r' % (ipv4,)) from None
        if any(octet > 255 for octet in octets):
            raise ValueError('Octet outside a byte in %r' % (ipv4,))
    return [capwap.encode_element(capwap.EL_LOCAL_IPV4, octets),
            capwap.encode_element(capwap.EL_LOCAL_IPV6, bytes(16))]


def phases(**overrides):
    """The set split into the three bursts the vendor uses.

    With `recorded=True` the captured sequence is returned whole, in the first
    burst, because that is the order the capture shows: everything, then the
    services.

    Returns `(before_radio, before_wlan, after_wlan)`, each a list of ready
    elements. Private types that appear more than once keep their own payloads;
    only the first entry of a parameterised type is rebuilt from a setting.
    """
    if overrides.get("recorded"):
        return recorded_sequence(overrides.get("drop") or (),
                                 overrides.get("free_auth")), [], []
    built = set()
    buckets = ([], [], [])
    for vendor_type, private, _length, _name, payload in PUSH:
        if private in _PARAMETERISED and private not in built:
            built.add(private)
            body = payload_for(private, overrides)
        else:
            body = bytes.fromhex(payload)
        element = radio.vendor_element(private, body, vendor_type=vendor_type)
        if private in PRE_RADIO:
            buckets[0].append(element)
        elif private in PRE_WLAN_AFTER_RADIO:
            buckets[1].append(element)
        else:
            buckets[2].append(element)
    checksum = overrides.get("checksum")
    if checksum:
        # The vendor closes the whole burst with its own configuration
        # checksum, sixteen bytes, as the last thing before the periodic
        # reports start; that is the only message a capture shows after all the
        # configuration and before the AP's own next event.
        buckets[2].append(config_checksum(checksum))
    return buckets


def config_checksum(value):
    """Private 65: the AC's own 16-byte configuration digest.

    The AP reports the digest of the configuration it holds right after it
    reaches Run, the AC answers `cfg_check_rslt` (private 133, one byte 0x01)
    and then pushes; a capture closes the push with this element. Whatever the
    AP does with the value, it is the AC's to choose - the vendor's differs
    with every configuration it saves.
    """
    raw = bytes(value)
    if len(raw) != 16:
        raise ValueError('A configuration checksum is sixteen bytes')
    return radio.vendor_element(65, raw)

# The Configuration Status Response a real AC sends, captured whole and
# confirmed identical across four sessions: element 16, 40, the AC's own
# control address, private 118, private 61, element 12 (maximum message
# length) and private 38. Only the six-character tag at offset 54 changes
# between AC boots. Note there is no idle-timeout element here, which is
# the only thing this project used to answer with.
STATUS_RESPONSE = (
    '00100003010078002800010100020004c0a801fd002500ab000000000000007600a10003001b00080000003f00000019'
    '000f00080006614765426376000a00833537303933663466343661393238353262353332343463663232303039373000'
    '003f32646363323839376365343131326337623332373666313030623034373135316131343836373239326561373439'
    '333031343665303432616130303336307400206638623538373134663936343266663066623332653064333539346665'
    '3530310025008a000000000000003d008061646d696e0000000000000000000000000000000000000000000000000000'
    '000000000000000000000000000000000000000000000000000000000000000000787878787878000000000000000000'
    '000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '00000c0002141e00250012000000000000002600080000006f0000002e'
)


def status_response(control_ipv4=None, template=None):
    """The recorded Configuration Status Response, with our own address.

    Element 2 carries the AC's control IPv4 address, so it has to be ours;
    the rest of the block is replayed as captured. `template` is a hex
    string when a caller has its own capture to use instead.
    """
    data = bytes.fromhex(template or STATUS_RESPONSE)
    if control_ipv4 is None:
        return data
    if isinstance(control_ipv4, (bytes, bytearray, memoryview)):
        address = bytes(control_ipv4)
    else:
        try:
            address = bytes(int(part) for part in str(control_ipv4).split('.'))
        except ValueError:
            raise ValueError('control_ipv4 must be four decimal octets') from None
    if len(address) != 4:
        raise ValueError('control_ipv4 must be four octets')
    out, at = bytearray(), 0
    while at + 4 <= len(data):
        kind = int.from_bytes(data[at:at + 2], 'big')
        length = int.from_bytes(data[at + 2:at + 4], 'big')
        payload = data[at + 4:at + 4 + length]
        if kind == 2 and len(payload) == 4:
            payload = address
        out += kind.to_bytes(2, 'big') + len(payload).to_bytes(2, 'big') + payload
        at += 4 + length
    if at != len(data):
        raise ValueError('recorded status response does not divide into elements')
    return bytes(out)

# The complete Configuration Update sequence a real AC sends after an AP
# reaches Run, captured from a session where the AC had just rebooted and
# then re-created its own two services. It is replayed verbatim: it carries
# elements this project does not model yet (element 30 and 54, five copies
# of private 118, a maximum-message-length element, the private 65 digest)
# and the services are only added at the very end, after all of it.
# Private 89 and 90 are left out: they name a client that has since gone.
RECORDED_SEQUENCE = (
    '001e0004c0a863fd0036001000000000000000000000000000000000',  # id=1
    '00250012000000000000007600080001000b00020000',  # id=2
    '00250012000000000000007600080001001500020000',  # id=3
    '00250012000000000000007600080001000e00020101',  # id=4
    '002500110000000000000076000700010017000101',  # id=5
    '002500110000000000000076000700010018000103',  # id=6
    '00250012000000000000000500080000012c0000000600250022000000000000003c0018000000010000012c00000000000000000000000000000000000c0002141e0017000400000e100025000e000000000000006f0004000000010025000e00000000000000a4000400000000',  # id=7
    '0025000d000000000000009f0003000017',  # id=8
    '0025000e000000000000003a00040114040a',  # id=9
    '0025000f123456780046004600050000000400',  # id=10
    '00250012123456780026002600080000000100000000',  # id=11
    '0025001000000000000000480006000100000000',  # id=12
    '0025001000000000000000620006000100000000',  # id=13
    '0025001300000000000000550009010001007800780078',  # id=14
    '00250024000000000000002a001a00180000000900001f9000000000000000000000000000000000',  # id=15
    '00250024000000000000002a001a00180000001300001f9000000000000000000000000000000000',  # id=16
    '0025001000000000000000470006000100000000',  # id=17
    '0025001000000000000000610006000100000000',  # id=18
    '00250024000000000000002a001a00180000000800001f9000000000000000000000000000000000',  # id=19
    '0025002200000000000000660018000000000000000000000000000000000000000000000000',  # id=20
    '00250025000000000000002a001b001900000018000000000000000000000000000000000000000000',  # id=21
    '0025000d12345678009d009d000301003c',  # id=22
    '0025002e0000000000000057002401010101bf00b014000a01bf00ab14000a01080202000000000000000000000000000000',  # id=23
    '002500641234567800830083005a0000000100000051007b226d6574686f64223a22646f222c2273797374656d223a7b227365745f74696d65223a7b2264617465223a22323032365c2f31325c2f3130222c2274696d65223a2231373936393134393536227d7d7d',  # id=24
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001f0f5bd89c578000000000fff00000000000000000000000000000000000000000000000000000000',  # id=25
    '00250050000000000000002a004600440000000000000000000000010000000000000000000000000000000134b7da978e5c000000000fff00000000000000000000000000000000000000000000000000000000',  # id=26
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001d83bda117664000000000fff00000000000000000000000000000000000000000000000000000000',  # id=27
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001761cf7b4cdc6000000000fff00000000000000000000000000000000000000000000000000000000',  # id=28
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001d4f0ea745e60000000000fff00000000000000000000000000000000000000000000000000000000',  # id=29
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001601803191d57000000000fff00000000000000000000000000000000000000000000000000000000',  # id=30
    '00250050000000000000002a004600440000000000000000000000010000000000000000000000000000000150881169dc2c000000000fff00000000000000000000000000000000000000000000000000000000',  # id=31
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001ccb5d131e8a6000000000fff00000000000000000000000000000000000000000000000000000000',  # id=32
    '00250050000000000000002a004600440000000000000000000000010000000000000000000000000000000134fa1c7d4fd4000000000fff00000000000000000000000000000000000000000000000000000000',  # id=33
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001c493bba5f83e000000000fff00000000000000000000000000000000000000000000000000000000',  # id=34
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001ccb5d124671e000000000fff00000000000000000000000000000000000000000000000000000000',  # id=35
    '00250050000000000000002a00460044000000000000000000000001000000000000000000000000000000017cc294f42f80000000000fff00000000000000000000000000000000000000000000000000000000',  # id=36
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001b80bdacd082a000000000fff00000000000000000000000000000000000000000000000000000000',  # id=37
    '00250050000000000000002a00460044000000000000000000000001000000000000000000000000000000012459e511290a000000000fff00000000000000000000000000000000000000000000000000000000',  # id=38
    '00250050000000000000002a004600440000000000000000000000010000000000000000000000000000000154ef449c8b0f000000000fff00000000000000000000000000000000000000000000000000000000',  # id=39
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001c20e8a4380b5000000000fff00000000000000000000000000000000000000000000000000000000',  # id=40
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001526922649b40000000000fff00000000000000000000000000000000000000000000000000000000',  # id=41
    '00250050000000000000002a004600440000000000000000000000010000000000000000000000000000000170c93291ccd1000000000fff00000000000000000000000000000000000000000000000000000000',  # id=42
    '002503cc000000000000002a03c203c0000000060000000000000000000000000000000000000006000000010000000000000000000000000000000000000000000000000000000000000000000000440000004400000043000000430000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000000000430000004300000044000000440000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000050000000000000000000000000000000000000000000000000000000000000000000002230000022300000222000002220000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000060000000000000000000000000000000000000000000000000000000000000000000002220000022200000223000002230000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000000000000000000000000000035000000350000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000000000000350000003500000000000000000000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000',  # id=43
    '00250414000000000000002a040a0408000000110000000000000000000000000000000000000006000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000440000004400000043000000430000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000430000004300000044000000440000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000050000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002230000022300000222000002220000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000060000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002220000022200000223000002230000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000035000000350000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000350000003500000000000000000000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000',  # id=44
    '00250050000000000000002a0046004400000001000000000000000100000000000000000000000000000001d83bda117664000000000fff00000000000000000000000000000000000000000000000000000000',  # id=45
    '00250050000000000000002a0046004400000001000000000000000100000000000000000000000000000001f0f5bd89c578000000000fff00000000000000000000000000000000000000000000000000000000',  # id=46
    '00250050000000000000002a004600440000000100000000000000010000000000000000000000000000000134b7da978e5c000000000fff00000000000000000000000000000000000000000000000000000000',  # id=47
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001d83bda117664000000000fff00000000000000000000000000000000000000000000000000000000',  # id=48
    '00250050000000000000002a004600440000000000000000000000010000000000000000000000000000000134b7da978e5c000000000fff00000000000000000000000000000000000000000000000000000000',  # id=49
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001d4438ac5a504000000000fff00000000000000000000000000000000000000000000000000000000',  # id=50
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001e86bea96ab08000000000fff00000000000000000000000000000000000000000000000000000000',  # id=51
    '00250050000000000000002a0046004400000000000000000000000100000000000000000000000000000001f0f5bd89c578000000000fff00000000000000000000000000000000000000000000000000000000',  # id=52
    '00250050000000000000002a0046004400000001000000000000000100000000000000000000000000000001d4438ac5a504000000000fff00000000000000000000000000000000000000000000000000000000',  # id=53
    '0025000e0000000000000039000400000000',  # id=54
    '0025002200000000000000660018000000400010000000000000000000000000000000000000',  # id=55
    '002500151234567800450045000b0100000000000000000102',  # id=57
    '002500151234567800450045000b0100000000000000000202',  # id=59
    '0025001a00000000000000410010a4f4ae2861bc437a82a007f46a14dcc0',  # id=60
    '002500151234567800450045000b0100000000000000000103',  # id=62
    '0025001700000000000000c0000d01000000080300000003020100',  # id=63
    '002500151234567800450045000b0100000000000000000203',  # id=65
    '0025001700000000000000c0000d02000000080300000003020100',  # id=66
    '0025001a0000000000000041001040bad77e490c5cb8b381451c75101894',  # id=67
    '00250050000000000000002a004600440000000100000000000000010000000000000000000000000000000170c93291ccd1000000000fff00000000000000000000000000000000000000000000000000000000',  # id=70
    '0025001a00000000000000410010b5a6d512abf9d326f555a2251bec3e54',  # id=75
)


def recorded_sequence(drop=(), free_auth=None):
    """The captured Configuration Update element blocks, in order.

    `drop` removes blocks by private type, which is how a replay is turned into
    a test: take the sequence that works and leave one payload class out.

    `free_auth` replaces the two large private-42 tables with ones built from a
    `free_auth_list` (see `portal.encode_tables`). Left out, the captured bytes
    are replayed, and for the six built-in policies those are exactly what the
    builder produces.
    """
    dropped = {int(value) for value in drop or ()}
    replacements = iter(free_auth_tables(free_auth)) if free_auth is not None else None
    kept = []
    for block in RECORDED_SEQUENCE:
        raw = bytes.fromhex(block)
        if int.from_bytes(raw[0:2], "big") == 37:
            private = int.from_bytes(raw[10:12], "big")
            if dropped and private in dropped:
                continue
            if replacements is not None and private == 42 and len(raw) > _LARGE_TABLE:
                kept.append(next(replacements))
                continue
        kept.append(raw)
    return kept


def free_auth_tables(policies):
    """The two private-42 free-auth tables, as element blocks, in AC order."""
    v4, v6 = portal.encode_tables(policies)
    return [radio.vendor_element(portal.PORTAL_SYNC, v4),
            radio.vendor_element(portal.PORTAL_SYNC, v6)]

