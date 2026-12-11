# What a full AC has to send

The vendor AC's join-time conversation, decrypted with
`tools/decode_capwap_session.py`, is 56 Configuration Update Requests for a
TL-7AP5100HC. This page maps each one to the private type the AP's own map
names (`ap5100-analysis/ap_protocol_map.csv`) and to what this repository can
already synthesise.

Nothing here is inferred from field names alone: a payload is listed as known
only when the AP's parser or a hardware run confirms it.

## The push, message by message

`p` is the private type inside element 37, `el` a standard CAPWAP element.

| Id | Payload | Private type | AP symbol | Meaning | Status here |
| --- | --- | --- | --- | --- | --- |
| 1 | `el30/4` `el54/16` | — | — | local IPv4 address, IPv6 address | not sent |
| 2 | `p118/8` `000b00020000` | mesh control | `mesh_control` | mesh role | not sent |
| 3 | `p118/8` `001500020000` | mesh control | `mesh_control` | mesh link parameter | not sent |
| 4 | `p118/8` `000e00020101` | mesh control | `mesh_control` | mesh parameter | not sent |
| 5 | `p118/7` `0017000101` | mesh control | `mesh_control` | mesh parameter | not sent |
| 6 | `p118/7` `0018000103` | mesh control | `mesh_control` | mesh parameter | not sent |
| 7 | `p5` `p60` `el12/2` `el23/4` `p111` `p164` | keep-alive, offline manager, timers, LED, button | — | system timers and LED mode | not sent |
| 8 | `p159/3` `17` | telnet config | `telnet_config` | telnet state | not sent |
| 9 | `p58/4` `040a` | — | — | unassigned | not sent |
| 10 | `p70/5` `000400` | — | — | unassigned | not sent |
| 11 | `p38/8` `000100000000` | software info | `sw_info` | firmware slot | not sent |
| 12 | `p72/6` | ARP defend | `arp_defend` | ARP inspection | not sent |
| 13 | `p98/6` | ND filter | `nd_filter` | IPv6 neighbour defence | not sent |
| 14 | `p85/9` `01007800780078` | statistics control | `statistics_control` | reporting intervals | not sent |
| 15-18, 21 | `p42/26`, `p42/27` | portal sync | `portal_syn_info` | per-entry blocks | **unknown layout** |
| 19 | `p97/6` | DHCPv6 filter | `dhcpv6_filter` | IPv6 filter | not sent |
| 20, 51 | `p102/24` | working channel list | `working_channel_list` | channel plan per radio | not sent |
| 22 | `p157/3` `3c` | roam silence | `set_roam_silence_mode` | 802.11k silence | not sent |
| 23 | `p87/36` | — | — | two BSSIDs with channels | not sent |
| 24 | `p131/90` | TDCP passthrough | `tdcp_config` | JSON `{"method":"do","system":{"set_time"...}}` | not sent |
| 25-38, 40, 43-49, 53, 54 | `p42/70` | portal sync | `portal_syn_info` | 30 near-identical 70-byte blocks, some with a BSSID | **unknown layout** |
| 39 | `p90/8` | — | — | 6-byte MAC | not sent |
| 41 | `p42/962` | portal sync | `portal_syn_info` | aggregate block | **unknown layout** |
| 42 | `p42/1034` | portal sync | `portal_syn_info` | aggregate block | **unknown layout** |
| 50 | `p57/4` | — | — | unassigned | not sent |
| 52 | `p89/55` | — | — | AC and AP MACs plus a hash | not sent |

Two conclusions matter for the roadmap:

1. **The vendor never sends a WLAN definition during a join.** There is no
   element 1024 and no private 9/99 in this push. The AP keeps the WLANs it
   already has in flash and the AC only pushes system state on top.
2. **Therefore a WLAN is created exactly once**, when the operator adds it on
   the AC, and that exchange is not in this capture. Reproducing it means
   synthesising element 1024 plus 9/99 from the AP's parser, which is what
   `--ssid` does.

## How a WLAN actually reaches the air

A factory-default AP adopted by the vendor AC gave the missing recipe. The
vendors sends it as **its own message type**, not as a Configuration Update
Request, and the AP answers with the paired type:

| Direction | Message | Notes |
| --- | --- | --- |
| AC → AP | `0x0033DD01` | WLAN add |
| AP → AC | `0x0033DD02` | WLAN add response, element 37 private 31 with the new BSSID |

The CAPWAP header of that message is not the minimal one: RID 1, WBID 1 and the
T bit are set, so its third byte reads `0x43` where a plain message has `0x00`.
Without those bits the AP stays silent — it never even answers, which is why an
earlier attempt with the right element but the wrong header looked like a
refusal.

Two elements follow, and `vendor_wlan_elements()` reproduces both byte for byte:

```
element 1024   01 01 8000 0000 0000 0000000000 00 0000 01 01 "IOTWifi"
               radio, wlan, capability 0x8000, ..., flags 00 00 00 01 01, SSID
element 37     12 34 56 78 00 63 00 63 001a
               01 01 0000 0064 0300 01 03 02 00015180 0009 "962978926"
               radio, mode 1, unassigned, 100, 0300, mode 1, auth 3, cipher 2,
               key update 86400, secret length, secret
```

`element 1024` is a top-level element, not wrapped in element 37, and the
private 99 block repeats its type in both header words. The security mode
appears **twice** in private 99, once after the radio and once after the fixed
`0000 0064 0300` run; both captured bodies agree on it.

The byte the earlier draft of this page called a "security index" is the AC's
**`encryption` field**, and reading the AC's own configuration is what settles
it: `IOTWifi` has `encryption 1` and its body carries `01`, `RoomWifi` has
`encryption 4` and its body carries `04`. Every other field of the two bodies is
identical, so no slot identifier is being encoded there at all.

That corrects two earlier readings:

- **`wlan id` is a per-radio BSS index, not a fixed slot.** Adding `wlan id 2`
  with a valid `encryption` value is answered normally and produces a second
  BSS on the same radio (`Probe4` beside `IOTWifi`, seen in a scan).
- **the values the AP ignores are invalid `encryption` values.** Probing `2`, `3`
  and `5` produced no `0x0033DD02` and no BSS. `0`, `1` and `4` are the modes
  the AC's own security selector offers, and `0` (open) is what the AC used when
  a third service was created through its page.

Whether `2` and `3` are valid modes with a different body shape is not
established; only `0`, `1` and `4` were exercised.

One dependency has to be respected, and it is easy to miss because the AP
acknowledges the message either way: **an ADD_WLAN alone does not produce a
BSS.** Sending only our own `0x0033DD01` to an AP that has just joined gets the
paired `0x0033DD02` back and nothing appears on the air. Send the per-radio
configuration first — element 31 with standard 1028/1030/1041/1046 and private
8, 10 and 142 — and the same message brings the SSID up. That is what separates
the two runs below.

### Verified on hardware

Replaying the vendor's whole 38-message sequence with exactly one message
changed — the radio-1 WLAN renamed to `OpenAC-Lab` — put that SSID on the air
from both APs, with `IOTWifi` gone and `RoomWifi` untouched. The AP answered
`0x0033DD02` for it and reported a fresh BSSID in the private 31 block. That is
the first time a WLAN this repository built was broadcast by a real AP.

The decisive run keeps the vendor's radio configuration and appends one WLAN
add built entirely by this repository's encoder — element 1024 plus private 99,
second index on radio 1, `encryption 1`, PSK `Lab-Passphrase-2026`. Both SSIDs
the AP already held stayed up and `OpenAC-Lab` came up beside them, so a scan
showed three networks. The same message without the radio configuration was
acknowledged and produced nothing, which is the dependency described above.

## The per-WLAN and per-radio messages, as the AC sends them

A factory-default AP adopted by the vendor AC gave the complete join-time
configuration. Beyond the join and the 38-message push, every WLAN costs two
messages and every radio one:

| What | Message | Contents |
| --- | --- | --- |
| WLAN add | `0x0033DD01` | element 1024 (radio, wlan, capability `0x8000`, flags `00 00 00 01 01`, SSID) + element 37 private 99 (security) |
| WLAN extension | type 7 | element 37 **private 192**, 13 bytes: `radio_id`, `00 00 00 08`, then `01 00 00 00 03 02 01 00` |
| Radio config | type 7 | element 31, standard 1028 / 1030 / 1041 / 1046, plus private 8 `custom_radio_param` (26 B), 10 `rate` (55 B), 43 `11ac_rate` or 160 `11ax_rate`, 142 `frame_rate_control` (8 B) |

Private 192 is the "config extension" the repository had listed as opaque: the
measured payload is `radio_id + uint32 length + 8 bytes`, and the eight bytes
are identical for both radios, so it carries radio-level options rather than a
per-WLAN identifier.

The byte at offset 8 of private 99 is the security mode, and the table above is
really a validity test of that enum rather than of a slot. Measured on the same
APs, with every other field identical:

| Byte at offset 8 | AP answers `0x0033DD02` | BSS appears |
| --- | --- | --- |
| 1 (WPA/WPA2-PSK) | yes | yes |
| 4 (WPA2/WPA3-SAE) | yes | yes (second BSS on the same radio) |
| 2, 3, 5 | no | no |

So a second SSID needs nothing from the AP beyond a valid mode and an unused
`wlan id`; no per-service slot has to be announced first.

## Writing the AC's configuration

The AC's own page posts the shape recorded below, and the same body accepted by
this repository's client creates a service (`error_code 0`, the AC answers with
the instance name it allocated):

```json
{"method":"add","apmng_wserv":{"table":"wlan_serv","para":{
  "serv_id":"","enable":"on","ssid":"WireProbe","ssid_code_type":"1","desc":"",
  "isolate":"0","ssidbrd":"1","encryption":"0","bw_ctrl_enable":"0",
  "bw_ctrl_mode":"1","up_limit":"128","down_limit":"128","auto_bind":"on",
  "default_bind_freq":"771","default_bind_vlan":"0","mlo_switch":"0",
  "bind_vlan_type":"single_vlan"}}}
```

Three details decide whether it is accepted:

- `serv_id` is an **empty string**; the AC allocates the identifier and returns
  it as `{"apmng_wserv":{"name":["wlan_serv_4"]}}`.
- only the fields the form has are sent. Copying the read view instead fails:
  it returns `central_forward_switch: "nil"`, which the page's validator
  refuses (`-40301`, `EINVIP`), and `radius_ip` goes through `check_ip_all`.
- `default_bind_freq` is a radio bitmask; `771` is what the page sends for all.

A PSK network is the same body plus `encryption`, `auth`, `cipher`, `key`,
`key_update_intv`, `priv_key` and `ppsk_group`, which is what
`openac_research/ac_api.py` builds. Deleting takes
`{"method":"delete","apmng_wserv":{"table":"wlan_serv","filter":[{"serv_id":"3"}]}}`.

`openac_research/ac_api.py` implements all of it, `tools/ac_wlan.py` wraps it
(`list`, `add`, `delete`, `aps`), and both were exercised against the device:
creating `WireProbe`, `HttpProbe` and `WpaProbe` returned `serv_id` 3, 4 and 5,
the WPA2 one came back with `encryption 1` and its key, and deleting those three
left the AC with its original two services.


## Where the AC keeps the truth

The AC's web UI is a Lua/SQLite application, and reading it is enough to
reproduce its behaviour:

| Item | Value |
| --- | --- |
| WLAN services | `apmng_wserv` / table `wlan_serv` (keys `wlan_serv_0`, `wlan_serv_1`, ...) |
| AP list | `apmng_status` / table `ap_list`, which needs `filter: [{}]` — without it the AC answers `-40209` |
| Service table schema | `usr/lib/lua/luci/torchlight/uac/wservice_sqlApi.lua`: `serv_id INTEGER`, `ssid_id VARCHAR(65)`, plus ssid, key, encryption, auth, cipher, vlan and rate fields |
| Service writes | `usr/lib/lua/luci/controller/admin/apmng_wserv.lua` calls `jcsUI2uac('wservice', ...)`, so the identifiers are allocated by the `uac` daemon, not by the page |

The write path runs through `jcsUI2uac('wservice', ...)`, so the `uac` daemon
allocates `serv_id`; the page never chooses one.

## What the write path proved

Creating services through the API settled the questions the capture could not:

- a third and fourth SSID are fine. `WireProbe`, `HttpProbe` and `WpaProbe`
  were created with `serv_id` 3, 4 and 5 and each was pushed to the APs;
- the AP's refusal of our earlier probes was never about slot count. Those
  probes carried `encryption` values the mode enum does not define, and the AP
  drops a security element it cannot parse before answering;
- the identifier inside private 99 is the mode, so nothing has to be
  "announced" to the AP before an extra SSID can be added.

One further measurement stands: an AP does **not** restart its DTLS session when
the AC disappears. Taking the AC's link down for 35 s made it retransmit, not
re-handshake, so a capture of a fresh join needs a real AP reboot rather than a
link blip.

## What the AP reports, and what an AC must answer

| AP message | Contents an AC needs | State here |
| --- | --- | --- |
| Join Request, 712 bytes | elements 50, 28, 38, 39, 30, 45, 35, 41, 1048 ×2, 44, 37 ×10 | parsed, answered |
| Configuration Status Request, 183 bytes | name 4, 5 ×2, counters 31, 36, 48, **37/private 30 WLAN list** | parsed, answered |
| Change State Event Request | result code 33 | parsed, answered |
| Configuration Update Response | result code 33 | checked: `0` on every update |
| WTP Event Request | radio and client events, private payload | answered; private 2/3/77/90 decoded as client events |
| Echo Request | keepalive | answered |

The WLAN list the AP reports (element 37, private 30) has the shape
`!II + count * (!B + 32s)`: two counters, then one byte of radio or WLAN id and
a fixed 32-byte SSID. In the AC→AP direction the same private type **deletes**
each listed entry (`CWManageDelWlan` per entry, recorded at `0xdf3f0`), which is
why replaying it back changes nothing on the air.

## What is left for "the whole AC"

The per-feature status lives in [capability_gaps.md](capability_gaps.md); this is
the dependency order.

1. **Radio configuration — answered.** The per-radio block (elements 31, 1028,
   1030, 1041, 1046 and private 10, 8, 142) is reproduced byte for byte from two
   captures, and it is what makes the later ADD_WLAN actually broadcast. Channel,
   power and both RSSI thresholds are exposed as `--radio radio:channel:power`.
2. **BSS activation — answered.** Element 1024 plus the private 99 security
   record plus a legal `encryption` enum puts a new SSID on the air; the AP
   replies `0x0033DD02` to each add. Private 42/87 turned out not to be needed.
3. **Client state — decoded.** Private 2 (`sta_asso_req_info`, MAC + signed
   RSSI), 3, 77 (`sta_ip`) and 90 populate a client table, which is where the
   AC's client list with its RSSI column comes from.
4. **Roaming - answered, and the rest of the steering family.** Private 87
   `roaming_control` is reproduced byte for byte from four captures. Private 89
   `roaming_result` and 90 are decoded from a real roam. Load balancing and band
   steering configure decisions the AC makes about a client rather than bytes it
   sends to an AP, so nothing about them is on the wire; RRM is answered
   statically, from the AC's own channel candidate lists.
5. **Firmware upload and reset** (image data, reset request) are standard CAPWAP
   and unimplemented.
