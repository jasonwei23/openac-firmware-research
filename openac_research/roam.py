"""The roaming control block the AC pushes to every AP.

Private type 87, `CWVendorInfo_roaming_control` in the AP's own symbol table,
arrives in a Configuration Update Request addressed to one AP but carrying the
settings of both of its radios. The same 36 bytes appear in four separate
captures of the vendor AC, on both APs:

    01 01 01 | 01 bf 00 b0 14 00 0a | 01 bf 00 ab 14 00 0a | 01 08 02 02 | 00 * 15

Read against the AC's own `apmng_roam` object, which was read live, every value
in it has a home:

| offset | bytes | meaning | AC field |
| --- | --- | --- | --- |
| 0 | `01` | 802.11k | `11k_switch` |
| 1 | `01` | 802.11v | `11v_switch` |
| 2 | `01` | 802.11r | `11r_switch` |
| 3 | `01` | block present | constant 1 in every capture |
| 4 | `bf` | roaming trigger, dBm, signed | `rssi_trigger_threshold_high_performance` (-65) |
| 5 | `00` | weak-signal kick on 2.4 GHz | `2g_low_rssi_kick` |
| 6 | `b0` | admission floor, dBm, signed | `2g_low_rssi_threshold` (-80) |
| 7 | `14` | rate trigger, Mbps | `2g_rate_trigger_threshold` (20) |
| 8 | `00` | | constant |
| 9 | `0a` | low-rate floor, Mbps | `2g_low_rate_threshold` (10) |
| 10 | `01` | block present | constant |
| 11 | `bf` | roaming trigger, dBm, signed | same trigger, 5 GHz |
| 12 | `00` | weak-signal kick on 5 GHz | `5g_low_rssi_kick` |
| 13 | `ab` | admission floor, dBm, signed | `5g_low_rssi_threshold` (-85) |
| 14 | `14` | rate trigger, Mbps | `5g_rate_trigger_threshold` (20) |
| 15 | `00` | | constant |
| 16 | `0a` | low-rate floor, Mbps | `5g_low_rate_threshold` (10) |
| 17 | `01` | attempts allowed in high-performance mode | `high_performance_roam_cnt` (1) |
| 18 | `08` | hysteresis in dB | `roaming_dif` (8) |
| 19 | `02` | minutes a steered client is left alone | `blacklist_restrict_time` (2) |
| 20 | `02` | attempts allowed otherwise | `default_roam_cnt` (2) |
| 21-35 | `00` | | unused |

Two readings are worth stating because they are not guesses. The trigger byte
is `-65`, which is `rssi_trigger_threshold_high_performance`, not the per-band
`2g_rssi_trigger_threshold` of -75: this AC reports `wireless_network_mode` 1,
"高性能", and in that mode the high-performance trigger is the one that counts,
which is exactly the value the page shows as 触发漫游RSSI阈值. And the kick
switches (`2g_low_rssi_kick`, `5g_low_rssi_kick`) are off here, so the capture
cannot show what turning them on changes — that byte is not yet identified.

This block is configuration. The action the AC takes on a client that crosses a
threshold is private 89 `CWVendorInfo_roaming_result`, which carries a client MAC
and a target, and which only appears when a client is actually steered.
"""
from . import radio

PRIVATE_ROAMING_CONTROL = 87

_BLOCK_MARKER = 0x01

_PADDING = 15


def _signed_byte(value, name):
    if type(value) is not int or not -128 <= value <= 127:
        raise ValueError('%s must be a signed byte' % name)
    return value & 0xff


def _byte(value, name):
    if type(value) is not int or not 0 <= value <= 255:
        raise ValueError('%s outside 0..255' % name)
    return value


def _band_block(trigger, low_rssi, rate_trigger, low_rate, kick):
    return bytes([_BLOCK_MARKER,
                  _signed_byte(trigger, 'trigger'),
                  1 if kick else 0,
                  _signed_byte(low_rssi, 'low rssi'),
                  _byte(rate_trigger, 'rate trigger'),
                  0,
                  _byte(low_rate, 'low rate')])


def roaming_control(*, band2_trigger=-65, band5_trigger=-65, band2_low_rssi=-80,
                    band5_low_rssi=-85, band2_rate_trigger=20,
                    band5_rate_trigger=20, band2_low_rate=10, band5_low_rate=10,
                    band2_kick=False, band5_kick=False,
                    eleven_k=True, eleven_v=True, eleven_r=True,
                    roam_count=1, default_roam_count=2,
                    roaming_difference=8, blacklist_time=2):
    """One element 37 / private 87 carrying the roaming settings of both radios.

    The trigger is per band, even though the AC sends the same value for both in
    "高性能" mode; outside that mode the per-band thresholds
    `2g_rssi_trigger_threshold` and `5g_rssi_trigger_threshold` are what apply.
    """
    payload = bytes([1 if eleven_k else 0,
                     1 if eleven_v else 0,
                     1 if eleven_r else 0])
    payload += _band_block(band2_trigger, band2_low_rssi, band2_rate_trigger,
                           band2_low_rate, band2_kick)
    payload += _band_block(band5_trigger, band5_low_rssi, band5_rate_trigger,
                           band5_low_rate, band5_kick)
    payload += bytes([_byte(roam_count, 'roam count'),
                      _byte(roaming_difference, 'roaming difference'),
                      _byte(blacklist_time, 'blacklist time'),
                      _byte(default_roam_count, 'default roam count')])
    payload += bytes(_PADDING)
    return radio.vendor_element(PRIVATE_ROAMING_CONTROL, payload)


def from_settings(settings, *, mode=None):
    """Keywords for `roaming_control()` from an `apmng_roam` / `roam` object.

    In "高性能" mode (`wireless_network_mode` 1) the AC uses
    `rssi_trigger_threshold_high_performance` for both bands, which is the value
    its page shows as 触发漫游RSSI阈值; otherwise each band keeps its own.
    """
    if mode is None:
        mode = settings.get('cur_wireless_network_mode',
                            settings.get('real_wireless_network_mode', '1'))
    high_performance = str(mode) == '1'
    if high_performance:
        band2_trigger = band5_trigger = int(
            settings.get('rssi_trigger_threshold_high_performance', -65))
    else:
        band2_trigger = int(settings.get('2g_rssi_trigger_threshold', -75))
        band5_trigger = int(settings.get('5g_rssi_trigger_threshold', -80))
    return dict(
        band2_trigger=band2_trigger,
        band5_trigger=band5_trigger,
        band2_low_rssi=int(settings.get('2g_low_rssi_threshold', -80)),
        band5_low_rssi=int(settings.get('5g_low_rssi_threshold', -85)),
        band2_rate_trigger=int(settings.get('2g_rate_trigger_threshold', 20)),
        band5_rate_trigger=int(settings.get('5g_rate_trigger_threshold', 20)),
        band2_low_rate=int(settings.get('2g_low_rate_threshold', 10)),
        band5_low_rate=int(settings.get('5g_low_rate_threshold', 10)),
        eleven_k=settings.get('11k_switch') == 'on',
        eleven_v=settings.get('11v_switch') == 'on',
        eleven_r=settings.get('11r_switch') == 'on',
        band2_kick=settings.get('2g_low_rssi_kick') == 'on',
        band5_kick=settings.get('5g_low_rssi_kick') == 'on',
        roam_count=int(settings.get('high_performance_roam_cnt', 1)),
        default_roam_count=int(settings.get('default_roam_cnt', 2)),
        roaming_difference=int(settings.get('roaming_dif', 8)),
        blacklist_time=int(settings.get('blacklist_restrict_time', 2)))
