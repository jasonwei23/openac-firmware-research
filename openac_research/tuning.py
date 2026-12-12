"""Radio tuning, driven by the AC's own RRM settings.

The radio tuning page reads one global object, `apmng_rrm` named `settings`. Its
fields, as the AC returns them:

    chnl_enable     on/off, whether the AC picks channels
    chnl_2g_set     candidate channels for a 2.4 GHz radio, e.g. 1, 6, 11
    chnl_5g1_set    candidates for the low 5 GHz radio
    chnl_5g2_set    candidates for the high 5 GHz radio
    bw_2g, bw_5g    20M, 40M or 80M
    pwr_enable      on/off, whether the AC tunes transmit power
    pwr_min_pwr     lowest transmit power, dBm
    pwr_max_pwr     highest transmit power, dBm
    pwr_threshold   the signal level the AC tunes towards, dBm
    autorrm_enable  on/off, plus autorrm_date and autorrm_time for the schedule

This module turns those settings into the per-radio values the CAPWAP radio
block carries - channel, bandwidth and transmit power - so the same policy the
vendor applies can be reproduced instead of typed in by hand.

The policy is deliberately simple and stated rather than guessed: a radio takes
the first channel in its candidate list that is not already used by another
radio on the same band, and falls back to the list's first entry when every
candidate is taken. That is enough to be reproducible and to be checked against
a real AP. The measurement the vendor actually uses is decoded below, in
`decode_scan_request()` and `decode_scan_result()`, and it is better than a
candidate list: after a tune the AC reports a per-channel value and takes the
lowest, which `quietest_channel()` reproduces for one AP.

`apmng_status` also grows a real `channel_load` percentage per radio once a tune
has run - it used to read `--` on this bench, which is why the notes said the
vendor's weighting could not be modelled.
"""

BAND_2G = 1
BAND_5G = 2

BANDWIDTHS = {
    '20M': 20,
    '40M': 40,
    '80M': 80,
    '160M': 160,
}

DEFAULT_CHANNELS = {
    BAND_2G: (1, 6, 11),
    BAND_5G: (36, 44, 149, 157),
}

# The two payloads a tune is made of, from the AP's symbol table.
CHANNEL_SCAN_REQUEST = 155
CHANNEL_SCAN_RESULT = 156
# First byte of every scan request seen: 100. Its meaning is unknown.
SCAN_REQUEST_FLAG = 100
SCAN_RECORD = 9


def decode_scan_request(payload):
    """Private 155 `channel_scan_start`: which channels an AP has to measure.

    Captured whole on 2026-12-12, after 立即调优:

        64 02 00 06 "1 6 11" 01 0d "36-48 149-161"

    which reads as a leading byte (100), a list count (2), and then per list a
    band byte, a length byte and an ASCII channel list - `1 6 11` for 2.4 GHz
    and `36-48 149-161` for 5 GHz. The AC sends **ranges**, not the candidate
    list it holds: `chnl_5g1_set` was 36,44,149,157 and the request says
    `36-48 149-161`.
    """
    raw = bytes(payload)
    if len(raw) < 2:
        raise ValueError('A scan request carries a flag and a list count')
    flag, count = raw[0], raw[1]
    at, lists = 2, []
    for _ in range(count):
        if at + 2 > len(raw):
            raise ValueError('Truncated channel list header')
        band, length = raw[at], raw[at + 1]
        text = raw[at + 2:at + 2 + length].decode('ascii', 'replace')
        at += 2 + length
        lists.append((band, text))
    if at != len(raw):
        raise ValueError('%d bytes after the last channel list' % (len(raw) - at))
    return dict(flag=flag, lists=lists)


def encode_scan_request(lists, flag=SCAN_REQUEST_FLAG):
    """Build private 155; `lists` is `[(band, "1 6 11"), ...]`."""
    body = bytearray([flag, len(lists)])
    for band, text in lists:
        raw = str(text).encode('ascii')
        if len(raw) > 0xff:
            raise ValueError('Channel list longer than 255 bytes')
        body += bytes([band, len(raw)]) + raw
    return bytes(body)


def decode_scan_result(payload):
    """Private 156 `channel_scan_result`: the measurement each channel got.

    A count byte and then nine bytes per channel, `channel, value` and seven
    zero bytes. The two results captured on 2026-12-12, one per AP:

        06 | 01 03 | 0b 03 | 2c 02 | 95 02 | 9d 02 | 24 03
        09 | 01 03 | 06 01 | 0b 09 | 24 06 | 28 01 | 2c 02 | 99 01 | 9d 01 | 30 01

    so the count matches the records and the channels are ones the request asked
    for - 1, 11, 36, 44, 149 and 157 in the first, and 1, 6, 11, 36, 40, 44, 48,
    153 and 157 in the second, which are the same ranges measured at different
    lengths.

    What `value` measures is not settled: it ranges 1 to 9 here and is smallest
    on the channels the AC then chose. A count of neighbouring BSSes fits - a
    passive scan from the same bench counts three BSSes on channel 1, which the
    first AP also reported as 3, and channel 11 is the busiest around here where
    the second AP reports 9. An airtime or interference score would fit the
    numbers just as well, so the field stays named `value`.
    """
    raw = bytes(payload)
    if not raw:
        raise ValueError('An empty scan result')
    count = raw[0]
    if len(raw) != 1 + SCAN_RECORD * count:
        raise ValueError('%d bytes do not divide into %d %d-byte records'
                         % (len(raw) - 1, count, SCAN_RECORD))
    records = []
    for index in range(count):
        record = raw[1 + SCAN_RECORD * index:1 + SCAN_RECORD * (index + 1)]
        records.append(dict(channel=record[0], value=record[1],
                            trailing=record[2:].hex()))
    return records


def quietest_channel(records):
    """One AP's quietest channel: lowest value, then lowest number.

    One observation, and all the evidence there is. 立即调优 on 2026-12-12 gave
    the two APs above, and both came back on 2.4 GHz channel **6** and 5 GHz
    channel **40**: channel 6 is the only one reported as 1 on that band, and on
    5 GHz 40, 48, 153 and 157 all read 1, of which 40 is the lowest.

    Note what this does not say. The two APs measured different channel sets and
    the radio that never measured 40 still ended up on it, so the AC decides
    over every AP's report rather than one; how it combines them - lowest,
    highest or summed - cannot be told from a single tune. Both APs also took
    the same 5 GHz channel, so there is no separation rule between APs either.
    """
    if not records:
        raise ValueError('A scan result with no records')
    best = min(records, key=lambda record: (record['value'], record['channel']))
    return best['channel']



def bandwidth_mhz(text, band):
    """Read `bw_2g` / `bw_5g` into a width in MHz, defaulting per band.

    This is reported for the record only. It must not be fed to the radio
    block's bandwidth selector: that field is a code whose captured value is 2,
    the form's "automatic", in every capture of both bands, so a width in MHz
    there would be a different value entirely.
    """
    value = BANDWIDTHS.get(str(text).upper())
    if value is None:
        return 20 if band == BAND_2G else 40
    return value


def candidates(settings, band, high=False):
    """The candidate channel list for one band, as integers."""
    if band == BAND_2G:
        keys = ('chnl_2g_set',)
    elif high:
        keys = ('chnl_5g2_set', 'chnl_5g1_set')
    else:
        keys = ('chnl_5g1_set', 'chnl_5g2_set')
    for key in keys:
        values = settings.get(key)
        if isinstance(values, (list, tuple)):
            channels = []
            for value in values:
                try:
                    channels.append(int(str(value), 0))
                except ValueError:
                    continue
            if channels:
                return tuple(channels)
    return DEFAULT_CHANNELS[band]


def power_dbm(settings, band, default):
    """Transmit power: the ceiling when tuning is on, `default` when it is off.

    The page holds a floor and a ceiling, not a value, so there is nothing to
    read when tuning is off - and the 19 and 27 dBm the two lab APs run at are
    the model's own defaults, not a function of those two numbers. Inventing a
    formula for the off case would only look like knowledge.
    """
    if str(settings.get('pwr_enable', 'off')).lower() != 'on':
        return default
    try:
        ceiling = int(str(settings.get('pwr_max_pwr', '')), 0)
    except ValueError:
        return default
    return ceiling


def plan(settings, radio_id, band, used_channels=(), high=False, default_power=20):
    """One radio's configuration, as the radio block expects it.

    `used_channels` holds the channels already given to other radios on the same
    band, so two radios on one band do not both take the first candidate. `high`
    selects the second 5 GHz candidate list, which belongs to a third radio, not
    to radio 2: on this hardware radio 1 is 2.4 GHz and radio 2 is 5 GHz.
    """
    allowed = candidates(settings, band, high=high)
    channel = None
    if str(settings.get('chnl_enable', 'on')).lower() == 'on':
        for value in allowed:
            if value not in used_channels:
                channel = value
                break
    if channel is None:
        channel = allowed[0]
    width = bandwidth_mhz(settings.get('bw_2g' if band == BAND_2G else 'bw_5g'), band)
    return dict(radio_id=radio_id, band=band, channel=channel,
                bandwidth_mhz=width,
                tx_power_dbm=power_dbm(settings, band, default_power))
