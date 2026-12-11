"""Radio tuning, driven by the AC's own RRM settings.

The 射频调优 page reads one global object, `apmng_rrm` named `settings`. Its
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
a real AP; the vendor's own weighting of channel load is not modelled, because
the AP reports a channel-load string per radio (`channel_load` in
`apmng_status`) that has never been seen as anything but `--` on this hardware.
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
