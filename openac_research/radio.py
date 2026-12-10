"""Per-radio configuration messages, rebuilt from a capture of the vendor AC.

Every offset here was read off the wire and cross-checked against the AC's own
`apmng_rf` / `rf_entry` table, which is why the two radios of the capture can be
reproduced byte for byte:

| Radio | `channel` | `power` | `rssi_restrict_val` | `rssi_kick_val` |
| --- | --- | --- | --- | --- |
| 1 (2.4 GHz) | 6 | Lv8 | -80 | -80 |
| 2 (5 GHz) | 52 | Lv10 | -85 | -85 |

and the captured payloads carry `06`, `0x13`, `0xb0`, `0xb0` and `0x34`, `0x1b`,
`0xab`, `0xab`. The element layouts follow RFC 5416:

  * element 31   radio administrative state: radio id, state
  * element 1028 direct sequence control: radio id, reserved, current channel
  * element 1030 MAC operation: radio id, reserved, RTS threshold, retries,
                 fragmentation threshold, MSDU lifetimes
  * element 1041 TX power: radio id, reserved, current TX power in dBm
  * element 1046 WTP radio configuration: radio id, preamble, BSS count,
                 DTIM period, BSSID, beacon interval, country code

One dependency matters: an AP acknowledges an ADD_WLAN either way, but it only
brings the BSS up once the per-radio block has been sent. This module is what
supplies it.
"""
import struct

from . import capwap

ELEMENT_RADIO_ADMIN_STATE = 31
ELEMENT_DSS_CONTROL = 1028
ELEMENT_MAC_OPERATION = 1030
ELEMENT_TX_POWER = 1041
ELEMENT_WTP_RADIO_CONFIGURATION = 1046
PRIVATE_CUSTOM_RADIO_PARAM = 8
PRIVATE_FRAME_RATE_CONTROL = 142
PRIVATE_RATE = 10

# Captured from the vendor AC for a 2.4 GHz and a 5 GHz radio. The parts whose
# meaning is not established are kept as constants so the result stays identical
# to what the AP already accepts. Byte 15 is the RSSI admission floor and byte
# 17 the weak-signal kick threshold; byte 16 is 1 in both captures.
_CUSTOM_RADIO_PARAM_PREFIX = bytes.fromhex('0201010000010100000000000a0001')
_CUSTOM_RADIO_PARAM_SUFFIX = bytes.fromhex('0f0000000000')
RATE_SET_24 = bytes.fromhex('18300000000000122448606c00000000020400000b1600000002'
                            '040b1600000000000000000c1218243048606c0000000000ff1f00')
FRAME_RATE_CONTROL_BAND = {1: 0x0b, 2: 0x0c}


def _uint(value, maximum, name):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError('%s outside 0..%d' % (name, maximum))
    return value


def _signed_byte(value, name):
    if type(value) is not int or not -128 <= value <= 127:
        raise ValueError('%s must be a signed byte' % name)
    return value & 0xff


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
    Lv10 on the 5 GHz radio is 27 dBm, which is what the captured bytes hold.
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


def custom_radio_param(rssi_restrict=-80, rssi_kick=-80):
    """Private 8: the RSSI admission floor and the weak-signal kick threshold.

    Two offsets are established: byte 15 is the value behind the AC's
    "禁止信号强度低于 X dBm 的客户端接入" and byte 17 the one behind
    "踢除信号强度低于 X dBm 的客户端". Both are signed, and the capture's
    `0xb0`/`0xab` are -80 and -85 exactly as `rf_entry` reports them.
    """
    floor = _signed_byte(rssi_restrict, 'rssi restrict')
    kick = _signed_byte(rssi_kick, 'rssi kick')
    payload = (_CUSTOM_RADIO_PARAM_PREFIX + bytes([floor, 1, kick])
               + _CUSTOM_RADIO_PARAM_SUFFIX)
    return capwap.encode_element(PRIVATE_CUSTOM_RADIO_PARAM, payload)


def radio_config(radio_id, channel, tx_power_dbm, *, band=1, rssi_restrict=-80,
                 rssi_kick=-80, dtim_period=1, beacon_interval=100, country='CN ',
                 rts_threshold=2346, fragmentation_threshold=2346, enabled=True):
    """The whole per-radio message body, in the order the vendor AC sends it.

    `band` selects the two captured rate blocks: 1 for the 2.4 GHz radio, 2 for
    the 5 GHz one.
    """
    if band not in FRAME_RATE_CONTROL_BAND:
        raise ValueError('band must be 1 or 2')
    elements = [radio_admin_state(radio_id, enabled),
                dss_control(radio_id, channel),
                mac_operation(radio_id, rts_threshold=rts_threshold,
                              fragmentation_threshold=fragmentation_threshold),
                tx_power(radio_id, tx_power_dbm),
                wtp_radio_configuration(radio_id, dtim_period=dtim_period,
                                        beacon_interval=beacon_interval, country=country),
                capwap.encode_element(PRIVATE_RATE, RATE_SET_24),
                custom_radio_param(rssi_restrict=rssi_restrict, rssi_kick=rssi_kick),
                capwap.encode_element(PRIVATE_FRAME_RATE_CONTROL,
                                      bytes.fromhex('0100000000')
                                      + bytes([FRAME_RATE_CONTROL_BAND[band]]))]
    return elements
