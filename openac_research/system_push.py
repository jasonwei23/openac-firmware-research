"""Everything else an adopting AC pushes, besides the radio block and the WLANs.

A capture of one adoption carries twenty-seven distinct vendor payloads. Each is
named by the AP's own symbol table (`ap5100-analysis/ap_protocol_map.csv`), and
that is all most of them have: no AC setting has been matched to their bytes
yet, so they are reproduced exactly as the vendor sent them. Five could be tied
to a live setting, and those are built from the setting instead, with the
capture's value as the default:

| private | symbol | built from |
| --- | --- | --- |
| 70 | `storm_control` | `apmng_bcast_storm_ctrl`: `enable`, `storm_rate` |
| 157 | `set_roam_silence_mode` | `high_performance_silence_time` (60 s) |
| 159 | `telnet_config` | the Telnet port |
| 5 | `client_keep_alive` | interval and retry count (300 s, 6 in every capture) |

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

from . import radio

# (vendor_type, private, length, name, payload as captured)
PUSH = (
    (0, 118, 8, 'mesh_control', '0001000b00020000'),
    (0, 118, 7, 'mesh_control', '00010017000101'),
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
    (0, 42, 26, 'portal_syn_info', '00180000000900001f9000000000000000000000000000000000'),
    (0, 71, 6, 'dhcp_defend', '000100000000'),
    (0, 97, 6, 'dhcpv6_filter', '000100000000'),
    (0, 42, 27, 'portal_syn_info', '001900000018000000000000000000000000000000000000000000'),
    (0, 102, 24, 'working_channel_list', '000000400010000000000000000000000000000000000000'),
    (157, 157, 3, 'set_roam_silence_mode', '01003c'),
    (0, 87, 36, 'roaming_control', '01010101bf00b014000a01bf00ab14000a01080202000000000000000000000000000000'),
    (131, 131, 90, 'tdcp_config', '0000002000000051007b226d6574686f64223a22646f222c2273797374656d223a7b227365745f74696d65223a7b2264617465223a22323032365c2f31325c2f3130222c2274696d65223a2231373936393039333834227d7d7d'),
    (0, 42, 70, 'portal_syn_info', '00440000000000000000000000010000000000000000000000000000000154ef4494c02a000000000fff00000000000000000000000000000000000000000000000000000000'),
    (0, 42, 962, 'portal_syn_info', '03c0000000060000000000000000000000000000000000000006000000010000000000000000000000000000000000000000000000000000000000000000000000440000004400000043000000430000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000000000430000004300000044000000440000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000050000000000000000000000000000000000000000000000000000000000000000000002230000022300000222000002220000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000060000000000000000000000000000000000000000000000000000000000000000000002220000022200000223000002230000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000000000000000000000000000035000000350000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000000000000350000003500000000000000000000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'),
    (0, 42, 1034, 'portal_syn_info', '0408000000110000000000000000000000000000000000000006000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000440000004400000043000000430000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000430000004300000044000000440000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000050000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002230000022300000222000002220000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000060000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002220000022200000223000002230000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000035000000350000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000350000003500000000000000000000001100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'),
    (0, 89, 55, 'roaming_result', '00020000000100000002743989ffb8ca743989ffc1ace2f1e10b52420300000000000000000000000000000001010201743989ffc1ad34'),
    (0, 90, 8, 'sta_deauth_implicitly_res_info', '0206e2f1e10b5242'),
    (0, 57, 4, 'led_op', '00000000'),)

# Three of the captured payloads are not configuration and must not be replayed:
# 87 is built by `roam.py` from the AC's own settings, and 89 and 90 are the
# per-client actions the vendor sent while a phone was roaming -- they carry
# that client's MAC and would be stale here.
PUSH = tuple(entry for entry in PUSH if entry[1] not in (87, 89, 90))

# Payloads a builder replaces, keyed by the private type. Private 27 and 61 are
# deliberately absent: ac_info travels in the Join Response (see
# `patch_join_response`) and usr_password in a WTP Event Response.
_PARAMETERISED = {5, 70, 157, 159}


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

    `apmng_bcast_storm_ctrl` reads back `enable: off` and `storm_rate: 1024` on
    this AC, and the capture carries `00` then `00000400`.
    """
    if rate < 0 or rate > 0xffffffff:
        raise ValueError('storm rate outside 0..2**32-1')
    return bytes([1 if enabled else 0]) + struct.pack('!I', rate)


def set_roam_silence_mode(enabled, seconds):
    """Private 157: `01 00 3c`, where 0x3c is the high-performance silence time."""
    if not 0 <= seconds <= 0xff:
        raise ValueError('silence time outside 0..255')
    return bytes([1 if enabled else 0, 0, seconds])


def usr_password(name):
    """Private 61: the AP management user name, zero padded to 128 bytes."""
    raw = str(name).encode('ascii', 'replace')[:128]
    return raw + bytes(128 - len(raw))


def telnet_config(port):
    """Private 159: one reserved byte then the Telnet port, `00 00 17` for 23."""
    if not 0 <= port <= 0xffff:
        raise ValueError('port outside 0..65535')
    return bytes([0]) + struct.pack('!H', port)


def client_keep_alive(interval, retries):
    """Private 5: how often the AC wants a keepalive, and how many retries."""
    return struct.pack('!II', interval, retries)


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
    return _captured(private)


def system_elements(**overrides):
    """The whole set, in the vendor's order, as ready-to-send elements.

    A private type can appear more than once (118 five times, 42 six times with
    different contents), so each entry carries its own payload; only the first
    entry of a parameterised type is rebuilt from the setting.
    """
    elements = []
    built = set()
    for vendor_type, private, _length, _name, payload in PUSH:
        if private in _PARAMETERISED and private not in built:
            built.add(private)
            body = payload_for(private, overrides)
        else:
            body = bytes.fromhex(payload)
        elements.append(radio.vendor_element(private, body, vendor_type=vendor_type))
    return elements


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
# ?? and the small system payloads first, then the per-radio blocks, then the
# two defences, and only after the services the rest -- including the portal and
# session synchronisation. Pushing the later payloads before a service makes the
# AP acknowledge the service and never bring its BSS up.
PRE_RADIO = (118, 5, 60, 111, 164, 159, 58, 70, 38)
PRE_WLAN_AFTER_RADIO = (72, 98)


def phases(**overrides):
    """The set split into the three bursts the vendor uses.

    Returns `(before_radio, before_wlan, after_wlan)`, each a list of ready
    elements. Private types that appear more than once keep their own payloads;
    only the first entry of a parameterised type is rebuilt from a setting.
    """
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
    return buckets
