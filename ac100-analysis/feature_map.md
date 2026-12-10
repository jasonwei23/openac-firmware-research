# The AC's features, and how far this project reproduces them

The AC100's own configuration is the spec. Everything below was read off
`192.168.99.253` through its JSON API, cross-checked against a decrypted
AC→AP session, and then written back as bytes by this project. Nothing in the
"air" column is a guess: a byte layout is only listed once a capture confirmed
it.

Status words

* **reproduced** — our encoder emits the same bytes the vend AC emitted, and a
  test pins them to the capture.
* **decoded** — we parse what the device sends, but do not yet generate it.
* **wired** — the code path exists and the format is known, but the value is
  still a constant rather than a knob.
* **missing** — no byte-level evidence yet; the feature is named by the
  firmware's Lua controller but the air format is uncaptured.

## Wireless service (SSID, security, VLAN, broadcast)

| | |
| --- | --- |
| AC config | `apmng_wserv` / `wlan_serv`, keys `wlan_serv_<serv_id>`, `serv_id` allocated by the AC |
| Air | Configuration Update: message element 1024 (WLAN) + vendor element 37 / private 99 (26-byte security record) |
| Status | **reproduced** |

The three things a push needs, each found the hard way:

1. vendor message payload type `0x0033DD01`, which the AP answers with
   `0x0033DD02`;
2. CAPWAP header `rid=1, wbid=1, t=1` (the third header byte is `0x43`, not the
   `0x00` a plain borrow produces);
3. a legal `encryption` value. That byte is the AC's security-mode enum
   (`0` open, `1` WPA/WPA2-PSK, `4` WPA2/WPA3-SAE) written **twice** inside
   private 99, and an invented value is silently ignored by the AP — which is
   what made an earlier build look like a refused WLAN.

A WLAN alone is not enough: the AP acknowledges it and never brings the BSS up
until the per-radio block has arrived (`Radio configuration` below). With both
in place a real AP broadcast the vendor's two SSIDs plus our own
`OpenAC-Lab` (WPA2) at the same time - but only on top of the vendor's recorded
configuration sequence. Pushed from this project's own sequence, an ADD_WLAN is
acknowledged with the same sequence id and result code 0 and still creates no
BSS; [hardware_interop.md](hardware_interop.md) records the evidence, and
private 42 `portal_syn_info` is the first candidate for what is missing.

## Radio configuration (state, channel, bandwidth, power)

| | |
| --- | --- |
| AC config | `apmng_rf` / `rf_entry`, one row per AP radio (`rf_id` 1/2 here, 17/18 on the second AP) |
| Air | Configuration Update: elements 31, 1028, 1030, 1041, 1046, then four or five vendor elements wrapped in element 37 with a **zero** vendor field and a **zero** vendor type: private 8 `custom_radio_param`, 10 `rate`, 43 `11ac_rate` (5 GHz only), 160 `11ax_rate`, 142 `frame_rate_control` |
| Status | **reproduced**, and verified on a live radio |

Captured values and what our encoder produces, byte for byte:

| radio | AC values | element 1028 | 1041 | private 8 body | 142 |
| --- | --- | --- | --- | --- | --- |
| 1 (2.4 GHz) | ch 6, power level 8 (19 dBm), mode 12, rssi -80/-80 | `01 00 06 02 00…` | `01 00 00 13` | bytes 15/17 = `b0`/`b0` | `0b` |
| 2 (5 GHz) | ch 52, power level 10 (27 dBm), mode 13, rssi -85/-85 | `02 00 34 02 00…` | `02 00 00 1b` | `ab`/`ab` | `0c` |

Two details cost a whole round of hardware testing and are the reason this is
written down:

1. The vendor elements do **not** use the `0x12345678` family that the WLAN
   elements use. Their vendor field and vendor type are both zero.
2. Every vendor payload repeats a two-byte `(radio, mode)` prefix before the
   body that the AC's `rf_entry` describes. Without it the AP answers
   `result=0` and changes nothing, which looks exactly like success.

`power` in the AC's config is a **level**, not dBm: the level/dBm mapping is per
radio and bounded by `min_tx_pwr`/`max_tx_pwr`. `rssi_restrict_val` and
`rssi_kick_val` are the two signed thresholds at offsets 15 and 17 of the
24-byte body.

Verified on hardware (TL-7AP5100HC, vendor AC offline, our controller standing
in): with the vendor's recorded configuration sequence replayed and only the
per-radio blocks replaced by this project's encoder, the AP at
`192.168.99.225` reported

```
private 37:  01 0c 06 00 13   ->   01 0c 0b 00 0f     2.4 GHz: channel 6 -> 11
             02 0d 34 00 1b   ->   02 0d 95 00 11     5 GHz:  channel 52 -> 149, 27 -> 17 dBm
```

(`radio, mode, channel, reserved, dBm`) and a Wi-Fi scan of the air showed its
5 GHz BSSID move to channel 149, then back once the vendor AC returned. The
other AP, which was carrying fifteen clients, kept its old channel and power.

So the report is live, not a configuration echo, and two limits are now
established: a per-radio block sent on its own — without the recorded sequence
before it — is acknowledged with `result=0` and never applied, and a radio
carrying clients kept its channel through the same run. The 2.4 GHz radio
applied 15 dBm for a requested 14, which is a power-level step on that band; the
5 GHz radio applied exactly what was asked.

## Weak-signal kick and admission control

| | |
| --- | --- |
| AC config | `rf_entry`: `rssi_kick` + `rssi_kick_val`, `rssi_restrict` + `rssi_restrict_val`, `reject_enable` + `reject_limit` + `reject_diff` |
| Air | private 8, offsets 15 and 17 (signed bytes) |
| Status | **reproduced** for the thresholds |

The thresholds are the same two bytes the radio block already carries, so
configuring them is done. What is *not* captured is the message the AC sends
when it actually kicks a client: that is `private 87` (`roaming_control`), only
named in the AP's element table, never seen on the wire. See `missing` below.

## Client list, signal strength and rate

| | |
| --- | --- |
| AC config | `apmng_client` / `client_list`: `mac`, `ip`, `ssid`, `ap_name`, `entry_id`, `vlan_id`, and `rf_entry` per band with `freq_name`, `rssi`, `nego_rate` |
| Air | WTP Event Request carrying vendor private 2 (`sta_asso_req_info`, MAC + signed RSSI), 3 (`sta_disasso_info`), 77 (`sta_ip`), 90 (`sta_deauth_implicitly_res_info`) |
| Status | **decoded** both ways |

An AP never answers "who is associated": it pushes events, one element at a
time, and the AC's client table (with the RSSI column and the per-band rate) is
rebuilt from exactly those. `openac_research/clients.py` does that for our
controller, and `tools/ac_wlan.py clients` reads the vendor AC's table for
comparison. The recorded shapes:

```
private 2   70 c9 32 91 cc d1 | ff ff ff bc | 00 00 00 02 | 00 00
            MAC               | RSSI -68    | ?           | ?
private 77  00 01 | cc b5 d1 31 e8 a6 | 01 | c0 a8 63 d7
            seq   | MAC             | af | 192.168.99.215
```

## AP status, channel load, per-radio client count

| | |
| --- | --- |
| AC config | `apmng_status` / `ap_list`: `mac`, `ip`, `link_status`, `online_time`, `model_name`, `led_status`, and `rf_entry` per band with `channel`, `rf_client_num`, `channel_load` |
| Air | Join/Configuration Status elements, plus the same client events |
| Status | **decoded** |

Read from the live AC: both APs are online at channel 6 and 52 with 6 and 15
clients on 2.4 GHz. The AC writes `channel_load` doubly escaped (`23%25`), which
the parser undoes.

## Rate set, WMM, DTIM, beacon, short GI, 11ax/11be switches

| | |
| --- | --- |
| AC config | `rf_entry`: `mode` (12 on 2.4 GHz, 13 on 5 GHz here), `manage_frame_rate`, `bcn_intvl`, `dtim_prd`, `short_gi`, `wmm`, `supp_11ax`, `supp_11be`, `twt`, `downlink_ofdma`, … |
| Air | private 10 (53-byte rate/frame-rate set), element 1046 (`dtim`, `beacon_interval`, country), private 142 |
| Status | **wired** |

The rate block is reproduced as the two captured constants that correspond to
`mode` 12 and 13. The remaining switches live in the same blocks but have not
been mapped to individual bits, so changing them is not exposed yet.

## Everything the firmware names but no capture covers

`usr/lib/lua/luci/torchlight/` on the AC holds one controller per feature. The
ones below have a config table we can read, and no captured air bytes, so they
are honestly **missing**:

| Feature | Module | What is known | Why it is missing |
| --- | --- | --- | --- |
| 智能漫游 / 802.11k/v/r | `apmng_roam` | **reproduced**: the AC pushes private 87 (`CWVendorInfo_roaming_control`, 36 bytes) with the 11k/v/r switches, both bands' roaming trigger, both weak-signal kick switches, both admission floors, both rate thresholds, `roaming_dif`, `blacklist_restrict_time` and the two attempt counts. Every byte is confirmed by a differential capture. See `openac_research/roam.py` | **decoded**: when a client actually moves, the AC sends private 89 `roaming_result` (band, the AP that lost it, the AP that gained it, the client MAC, the target radio) followed by private 90 `sta_deauth_implicitly_res_info` naming the same client. Captured end to end when a phone walked between the two APs |
| 射频调优 (RRM/DCS) | `apmng_rrm`, `rf_entry.rf_chnl_dcs` | `rrm_status` is readable; `rf_check_circle` 8, `rf_chnl_occup_threshold`, `rf_chnl_tolerance` | AP→AC `private 102 working_channel_list` seen, AC→AP decision never seen |
| 负载均衡 | `apmng_balance`, page `ac_balance` | **decoded**: `{"name": "settings"}` returns `usr_threshold` 20, `rssi_threshold` -75, `dif_threshold` 4, `max_fail_num` 3, `mode` session, `enable` off; readable with `tools/ac_wlan.py balance` | the air effect is not captured, and the feature is off on this AC |
| 频谱导航 (band steering) | `apmng_band_navigation` | page string table exists, `{"name": "band_navigation"}` empty | format unknown |
| 无线网络模式 | `apmng_roam`, page `apmng_roaming_wireless_mode` | **decoded**: configured mode 0 (智能) while the effective mode is 1 (高性能), with `high_performance_roam_cnt` 1, `default_roam_cnt` 2, `high_performance_silence_time` 60, `default_silence_time` 1800, `acs_timeout` 5 | this is what selects the -65 roaming trigger in private 87 |
| AP 管理、分组、授权 | `apmng_set` | group/whitelist config | vendor-specific |
| 固件升级 | `apmng_upgrade` | — | standard CAPWAP image data, unimplemented |
| 易展 / mesh | `apmng_mesh` | — | vendor-specific |
| WIPS / 深度检测 | `apmng_sensor` | — | vendor-specific |
| ARP ???DHCP ????????? | `apmng_arpdefend`, `apmng_dhcp_defense`, `apmng_bcast_storm_ctrl` | **reproduced**: private 70 `storm_control` (enable + rate, built from `apmng_bcast_storm_ctrl`), 71 `dhcp_defend`, 72 `arp_defend`, 97 `dhcpv6_filter`, 98 `nd_filter`, all sent and acknowledged on hardware |
| 定时重启、LED、日志 | `apmng_set`, `apmng_status` | `led_status`, `online_time` | standard or vendor-only |

## Method: the vendor AC is the oracle

Every row above was produced the same way, and any row still marked *missing*
needs the same treatment:

1. read the setting through the AC's JSON API (`openac_research/ac_api.py`);
2. change it on the AC, or wait for a client to act;
3. capture the AC↔AP session and decrypt it with the firmware's private key
   (`tools/decode_capwap_session.py`);
4. diff the two messages, name the bytes, and encode them here;
5. pin the result in a test so the layout cannot silently drift.

Steps 1–2 are safe on a live AC as long as the configuration is read back
afterwards; steps 3–4 need the AC isolated, which is why the lab attaches it to
a single PVE bridge port that can be brought down.

## Reproducing it

```sh
# what the AC thinks it is doing
python tools/ac_wlan.py list          # wireless services
python tools/ac_wlan.py aps           # APs, channels, per-radio client counts
python tools/ac_wlan.py clients       # clients with RSSI and rate

# replay the vendor's recorded configuration sequence with our own radio
# settings woven in at the position the vendor uses
python -m openac_research.ac --bind-device brac0 \
    --discovery-template template.bin --join-template join_template.json \
    --private-key vendor_key.pem --certificate vendor_cert.pem \
    --config-template config_template.json \
    --radio 1:11:14:-70:-75 --radio 2:149:17

# or push the per-radio block on its own, which an AP will acknowledge
# without applying it
python -m openac_research.ac --bind-device brac0 \
    --radio 1:6:19:-80:-80 --radio 2:52:27:-85:-85 \
    --ssid OpenAC-Lab --psk secret123 --encryption 1
```

The controller answers Discovery, Join, Configuration Status and Change State,
then pushes configuration: a recorded sequence as recorded (with our radio
values substituted when `--radio` is given), or the per-radio block followed by
the WLAN when it has no template. It prints the client count and the weakest
RSSI in its event log as the AP reports them.
