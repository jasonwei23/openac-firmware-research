"""Per-radio configuration messages, rebuilt from a capture of the vendor AC.

Every offset here was read off the wire and cross-checked against the AC's own
`apmng_rf` / `rf_entry` table, which is why the two radios of the capture can be
reproduced byte for byte:

| Radio | `channel` | `power` | `rssi_restrict_val` | `rssi_kick_val` |
| --- | --- | --- | --- | --- |
| 1 (2.4 GHz) | 6 | Lv8 (19 dBm) | -80 | -80 |
| 2 (5 GHz) | 52 | Lv10 (27 dBm) | -85 | -85 |

The message is five standard elements followed by four or five vendor elements:

  * element 31   radio administrative state: radio id, state
  * element 1028 direct sequence control: radio id, reserved, current channel,
                 bandwidth selector
  * element 1030 MAC operation: radio id, reserved, RTS threshold, retries,
                 fragmentation threshold, MSDU lifetimes
  * element 1041 TX power: radio id, reserved, current TX power in dBm
  * element 1046 WTP radio configuration: radio id, preamble, BSS count,
                 DTIM period, BSSID, beacon interval, country code
  * element 37 wrapping vendor elements, all of them with a **zero** vendor
    field and a **zero** vendor type -- unlike the WLAN elements, which use the
    `0x12345678` family:

    | private | payload | meaning |
    | --- | --- | --- |
    | 8 | `radio, mode` + 24 bytes | RSSI admission floor and kick threshold |
    | 10 | `radio, 0x0c` + 53 bytes | rate set |
    | 43 | `radio, 0, 0x0b, 0` | 11ac rate set, sent on 5 GHz only |
    | 160 | `radio, 0, 0x17, 0` | 11ax rate set |
    | 142 | `radio, 0, 1, 0, 0, 0, 0, band` | band marker `0x0b` / `0x0c` |

The two-byte prefix inside each vendor payload is the part that a naive reading
of a capture misses, and an AP acknowledges a message without it: `result=0`
comes back and nothing changes. Only a message shaped like the one above
actually retunes a radio. Everything whose meaning is not established is kept as
a named constant so the result stays identical to what the AP accepts.

One dependency matters: an AP acknowledges an ADD_WLAN either way, but it only
brings the BSS up once the per-radio block has been sent. This module is what
supplies it.
"""
import struct

from . import capwap
from .vendor_codec import VendorElement, encode_element as encode_vendor

ELEMENT_RADIO_ADMIN_STATE = 31
ELEMENT_DSS_CONTROL = 1028
ELEMENT_MAC_OPERATION = 1030
ELEMENT_TX_POWER = 1041
ELEMENT_WTP_RADIO_CONFIGURATION = 1046

PRIVATE_CUSTOM_RADIO_PARAM = 8
PRIVATE_RATE = 10
PRIVATE_11AC_RATE = 43
PRIVATE_11AX_RATE = 160
PRIVATE_FRAME_RATE_CONTROL = 142

# `rf_entry.mode` for the two captured radios: 12 on 2.4 GHz, 13 on 5 GHz.
MODE_BY_BAND = {1: 12, 2: 13}
# Last byte of private 142, by band.
BAND_MARKER = {1: 0x0b, 2: 0x0c}
# Middle byte of private 43, which the 5 GHz capture carries as 0x0b.
RATE_11AC_CONSTANT = 0x0b
# Second byte of private 10, 0x0c for both radios in both captures.
RATE_SET_CONSTANT = 0x0c
RATE_11AX_CONSTANT = 0x17

# Captured from the vendor AC. Byte 15 of the 24-byte body is the RSSI admission
# floor, byte 17 the weak-signal kick threshold (both signed), byte 16 is 1.
_CUSTOM_RADIO_PARAM_PREFIX = bytes.fromhex('0201010000010100000000000a0001')
_CUSTOM_RADIO_PARAM_SUFFIX = bytes.fromhex('0f0000000000')
RATE_SET = bytes.fromhex('18300000000000122448606c00000000020400000b1600000002'
                         '040b1600000000000000000c1218243048606c0000000000ff1f00')


def _uint(value, maximum, name):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError('%s outside 0..%d' % (name, maximum))
    return value


def _signed_byte(value, name):
    if type(value) is not int or not -128 <= value <= 127:
        raise ValueError('%s must be a signed byte' % name)
    return value & 0xff


def vendor_element(private_type, payload, vendor_type=0):
    """One element 37 with the zero vendor field these messages use.

    `vendor_type` is zero for the radio and roaming blocks; a handful of the
    system payloads carry the private type there instead, which the capture
    shows and this parameter keeps.
    """
    return encode_vendor(VendorElement(vendor_field=0, vendor_type=vendor_type,
                                       private_type=private_type,
                                       payload=bytes(payload)))


def radio_admin_state(radio_id, enabled=True):
    """Element 31: whether the radio runs at all."""
    _uint(radio_id, 0xff, 'radio id')
    return capwap.encode_element(ELEMENT_RADIO_ADMIN_STATE,
                                 bytes([radio_id, 1 if enabled else 0]))


def dss_control(radio_id, channel, bandwidth=2):
    """Element 1028: the current channel, which is what a band change sets.

    The channel is one byte at offset 2 and the following byte is the bandwidth
    selector the AC's radio form exposes; both captured payloads carry 2 there,
    which is the form's "自动" (automatic) choice.
    """
    _uint(radio_id, 0xff, 'radio id')
    _uint(channel, 0xff, 'channel')
    _uint(bandwidth, 0xff, 'bandwidth')
    return capwap.encode_element(ELEMENT_DSS_CONTROL,
                                 bytes([radio_id, 0, channel, bandwidth]) + bytes(4))


def mac_operation(radio_id, rts_threshold=2346, short_retry=0, long_retry=0,
                  fragmentation_threshold=2346, tx_msdu_lifetime=0,
                  rx_msdu_lifetime=0):
    """Element 1030: the MAC thresholds the AC's radio form exposes."""
    for name, value, maximum in (('radio id', radio_id, 0xff),
                                 ('rts threshold', rts_threshold, 0xffff),
                                 ('short retry', short_retry, 0xff),
                                 ('long retry', long_retry, 0xff),
                                 ('fragmentation threshold', fragmentation_threshold, 0xffff),
                                 ('tx msdu lifetime', tx_msdu_lifetime, 0xffff),
                                 ('rx msdu lifetime', rx_msdu_lifetime, 0xffff)):
        _uint(value, maximum, name)
    # The captured payload is 16 bytes, four of them reserved after the
    # lifetimes; they are kept so the element matches byte for byte.
    return capwap.encode_element(ELEMENT_MAC_OPERATION, struct.pack(
        '!BBHBBHHH', radio_id, 0, rts_threshold, short_retry, long_retry,
        fragmentation_threshold, tx_msdu_lifetime, rx_msdu_lifetime) + bytes(4))


def tx_power(radio_id, dbm):
    """Element 1041: current transmit power in dBm.

    The AC's radio form shows levels; Lv8 on the 2.4 GHz radio is 19 dBm and
    Lv10 on the 5 GHz radio 27 dBm, which is what the captured bytes hold.
    """
    _uint(radio_id, 0xff, 'radio id')
    _uint(dbm, 0xff, 'tx power')
    return capwap.encode_element(ELEMENT_TX_POWER, bytes([radio_id, 0, 0, dbm]))


def wtp_radio_configuration(radio_id, dtim_period=1, beacon_interval=100,
                            country='CN ', preamble=1, bss_count=8):
    """Element 1046: DTIM period, beacon interval and regulatory country."""
    _uint(radio_id, 0xff, 'radio id')
    _uint(dtim_period, 0xff, 'DTIM period')
    _uint(beacon_interval, 0xffff, 'beacon interval')
    country = country.encode('ascii') if isinstance(country, str) else bytes(country)
    if len(country) != 3:
        raise ValueError('country must be three ASCII bytes, for example "CN "')
    return capwap.encode_element(ELEMENT_WTP_RADIO_CONFIGURATION,
                                 bytes([radio_id, preamble, bss_count, dtim_period])
                                 + bytes(6) + struct.pack('!H', beacon_interval)
                                 + country + b'\x00')


def custom_radio_param(radio_id, mode, rssi_restrict=-80, rssi_kick=-80):
    """Private 8: the RSSI admission floor and the weak-signal kick threshold.

    Two offsets are established: byte 15 of the body behind the AC's
    "禁止信号强度低于 X dBm 的客户端接入" and byte 17 behind "踢除信号强度低于
    X dBm 的客户端". Both are signed, and the capture's `0xb0`/`0xab` are -80 and
    -85 exactly as `rf_entry` reports them.
    """
    floor = _signed_byte(rssi_restrict, 'rssi restrict')
    kick = _signed_byte(rssi_kick, 'rssi kick')
    body = (_CUSTOM_RADIO_PARAM_PREFIX + bytes([floor, 1, kick])
            + _CUSTOM_RADIO_PARAM_SUFFIX)
    return vendor_element(PRIVATE_CUSTOM_RADIO_PARAM,
                          bytes([radio_id, mode]) + body)


def rate_set(radio_id):
    """Private 10: the supported and basic rates of the radio."""
    _uint(radio_id, 0xff, 'radio id')
    return vendor_element(PRIVATE_RATE,
                          bytes([radio_id, RATE_SET_CONSTANT]) + RATE_SET)


def rate_11ax(radio_id):
    """Private 160, `CWVendorInfo_11ax_rate`: one four-byte 11ax rate field."""
    _uint(radio_id, 0xff, 'radio id')
    return vendor_element(PRIVATE_11AX_RATE,
                          bytes([radio_id, 0, RATE_11AX_CONSTANT, 0]))


def rate_11ac(radio_id):
    """Private 43, `CWVendorInfo_11ac_rate`: only the 5 GHz radio carries it."""
    _uint(radio_id, 0xff, 'radio id')
    return vendor_element(PRIVATE_11AC_RATE,
                          bytes([radio_id, 0, RATE_11AC_CONSTANT, 0]))


def frame_rate_control(radio_id, band=1):
    """Private 142: ends in the band marker, `0x0b` for 2.4 GHz and `0x0c`."""
    _uint(radio_id, 0xff, 'radio id')
    if band not in BAND_MARKER:
        raise ValueError('band must be 1 or 2')
    return vendor_element(PRIVATE_FRAME_RATE_CONTROL,
                          bytes([radio_id, 0, 1, 0, 0, 0, 0, BAND_MARKER[band]]))


_RADIO_BLOCK_HEAD = [ELEMENT_RADIO_ADMIN_STATE, ELEMENT_DSS_CONTROL,
                     ELEMENT_MAC_OPERATION, ELEMENT_TX_POWER,
                     ELEMENT_WTP_RADIO_CONFIGURATION]


def override_config_template(frames, overrides):
    """Re-encode the per-radio blocks inside a recorded configuration push.

    A recorded vendor sequence replays as it stands, but the radio settings
    inside it are then whatever the vendor AC had. This swaps only those frames
    for blocks built here, keeping the recording's sequence numbers, so a
    stand-in AC can replay the vendor's conversation and still choose the
    channel, power and thresholds. `overrides` maps radio id to keywords for
    `radio_config`; frames that are not per-radio blocks pass through unchanged.

    A recorded sequence matters: an AP accepts a lone per-radio block with
    result=0 and does not retune, while the same bytes placed where the vendor
    sends them do take effect.
    """
    patched = []
    for frame in frames:
        raw = bytes(frame)
        try:
            message = capwap.decode_control(capwap.as_control(raw), strict=False)
        except ValueError:
            patched.append(raw)
            continue
        kinds = [kind for kind, _value in message['elements']]
        if kinds[:5] != _RADIO_BLOCK_HEAD:
            patched.append(raw)
            continue
        radio_id = message['elements'][0][1][0]
        keywords = overrides.get(radio_id)
        if keywords is None:
            patched.append(raw)
            continue
        body = b''.join(bytes(element) for element in radio_config(**keywords))
        patched.append(capwap.encode_control(capwap.MSG_CONFIG_UPDATE_REQUEST,
                                             message['sequence'], body,
                                             vendor_length=True))
    return patched


def radio_config(radio_id, channel, tx_power_dbm, *, band=1, mode=None,
                 bandwidth=2, rssi_restrict=-80, rssi_kick=-80, dtim_period=1,
                 beacon_interval=100, country='CN ', rts_threshold=2346,
                 fragmentation_threshold=2346, enabled=True):
    """The whole per-radio message body, in the order the vendor AC sends it.

    `band` selects the rate block and the elements that only exist on one band:
    1 for 2.4 GHz, 2 for the 5 GHz radio. `mode` is `rf_entry.mode`, which the
    capture shows as 12 and 13 and which the vendor repeats inside private 8.
    """
    if band not in BAND_MARKER:
        raise ValueError('band must be 1 or 2')
    mode = MODE_BY_BAND[band] if mode is None else _uint(mode, 0xff, 'mode')
    elements = [radio_admin_state(radio_id, enabled),
                dss_control(radio_id, channel, bandwidth=bandwidth),
                mac_operation(radio_id, rts_threshold=rts_threshold,
                              fragmentation_threshold=fragmentation_threshold),
                tx_power(radio_id, tx_power_dbm),
                wtp_radio_configuration(radio_id, dtim_period=dtim_period,
                                        beacon_interval=beacon_interval,
                                        country=country),
                custom_radio_param(radio_id, mode, rssi_restrict=rssi_restrict,
                                   rssi_kick=rssi_kick),
                rate_set(radio_id)]
    if band == 2:
        elements.append(rate_11ac(radio_id))
    elements.append(rate_11ax(radio_id))
    elements.append(frame_rate_control(radio_id, band))
    return elements
