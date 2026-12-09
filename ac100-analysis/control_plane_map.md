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
               radio, security index, ..., vlan 100, ..., index, auth 3,
               mode 2, key update 86400, secret length, secret
```

`element 1024` is a top-level element, not wrapped in element 37, and the
private 99 block repeats its type in both header words.

The WLAN id has to be a slot the AP knows. In the vendor capture both SSIDs use
**wlan id 1**, one per radio (radio 1 → `IOTWifi`, radio 2 → `RoomWifi`), and
the AP's own report uses the first byte as the radio. Pushing `wlan id 2` on
either radio is **not answered at all**: the AP sends no `0x0033DD02`, so it
never enters the handler. A second BSS per radio therefore needs a different
input — most likely the radio element (1048, or private 8) advertising more BSS
slots, which this replay does not change.

### Verified on hardware

Replaying the vendor's whole 38-message sequence with exactly one message
changed — the radio-1 WLAN renamed to `OpenAC-Lab` — put that SSID on the air
from both APs, with `IOTWifi` gone and `RoomWifi` untouched. The AP answered
`0x0033DD02` for it and reported a fresh BSSID in the private 31 block. That is
the first time a WLAN this repository built was broadcast by a real AP.

The reverse test pins the limit down: the same replay with two extra messages
adding `wlan id 2` on both radios produced no `0x0033DD02` at all, so the AP
refused them before its handler ran. Only slot 1 per radio is reachable this
way today.

## The per-WLAN and per-radio messages, as the AC sends them

A factory-default AP adopted by the vendor AC gave the complete join-time
configuration. Beyond the join and the 38-message push, every WLAN costs two
messages and every radio one:

| What | Message | Contents |
| --- | --- | --- |
| WLAN add | `0x0033DD01` | element 1024 (radio, wlan, capability `0x8000`, flags `00 00 00 01 01`, SSID) + element 37 private 99 (security) |
| WLAN extension | type 7 | element 37 **private 192**, 13 bytes: `radio_id`, `00 00 00 08`, then `01 00 00 00 03 02 01 00` |
| Radio config | type 7 | element 31, standard 1028 / 1030 / 1041 / 1046, plus private 8 (26 B), private 10 (55 B), private 43 or 160, private 142 (8 B) |

Private 192 is the "config extension" the repository had listed as opaque: the
measured payload is `radio_id + uint32 length + 8 bytes`, and the eight bytes
are identical for both radios, so it carries radio-level options rather than a
per-WLAN identifier.

The security index in private 99 (`01` for the first WLAN, `04` for the second)
is **not** free-form: it has to name a service the AP already holds. Measured on
the same APs, with every other field identical:

| Security index | AP answers `0x0033DD02` | BSS appears |
| --- | --- | --- |
| 1 | yes | yes |
| 4 | yes | yes (second BSS on the same radio) |
| 2, 3, 5 | no | no |

The two accepted values are the two WLAN services the vendor AC created on these
APs, so the index is an AP-side service slot rather than the AC's `serv_id`
(which is 0 and 1). Two attempts to introduce a new slot failed:

| Attempt | Result |
| --- | --- |
| binding with index 2, 3 or 5 alone | no `0x0033DD02`, no BSS |
| binding followed by private 192 for that radio | same |
| replaying the vendor's 381-byte Configuration Status Response first (`--status-template`) | same |

So a new service slot is not created by anything in the join-time transcript;
the AC allocates it, and driving the AC's web UI to create a third service put
that SSID on the air, so the AP has no two-slot limit. Reusing an existing slot
(1 or 4) with a new `wlan id` and a new SSID does create an additional BSS —
`Probe4` next to `IOTWifi`, both confirmed in a scan — which is the recipe this
controller uses until the AC's own slot allocation is reproduced.

## Where the AC keeps the truth

The AC's web UI is a Lua/SQLite application, and reading it is enough to
reproduce its behaviour:

| Item | Value |
| --- | --- |
| WLAN services | `apmng_wserv` / table `wlan_serv` (keys `wlan_serv_0`, `wlan_serv_1`, ...) |
| AP list | `apmng_status` / table `ap_list`, which needs `filter: [{}]` — without it the AC answers `-40209` |
| Service table schema | `usr/lib/lua/luci/torchlight/uac/wservice_sqlApi.lua`: `serv_id INTEGER`, `ssid_id VARCHAR(65)`, plus ssid, key, encryption, auth, cipher, vlan and rate fields |
| Service writes | `usr/lib/lua/luci/controller/admin/apmng_wserv.lua` calls `jcsUI2uac('wservice', ...)`, so the identifiers are allocated by the `uac` daemon, not by the page |

Writing a service over the same API is not yet reproduced. Three findings in
order:

| Attempt | Answer |
| --- | --- |
| add with the fields the read view returns | `-40301`, which `error.lua` maps to `EINVIP` |
| add with every field the page validates filled in correctly | `-40209` (`EINVARG`) |
| add with the row wrapped in a list, in `name`, or with `sectype` | `-40209` (`EINVARG`) |

`EINVIP` came from copying the read view literally: it returns
`central_forward_switch: "nil"`, which the page's own filter rejects (it only
accepts `off` and `on`), and `radius_ip` is validated with `check_ip_all`
(`apmng_wserv.lua`, `register_sectype_filter`). With those corrected the request
reaches a shape check that still refuses it, so the exact envelope is unknown.

## The AC can create a third service; we can too, with one limit

Driving the AC's own web UI (not the JSON API) did create a third service,
`AC-Probe`, and it appeared in a scan while bound to all four radio instances of
both APs. That settles two things:

- the AP supports more than two WLAN slots, so nothing about the hardware caps
  a third SSID;
- the slot number in private 99 is allocated by the AC, not fixed by the AP,
  which is why an index of our own choosing is ignored.

For this controller the working recipe is to **reuse a slot the AP already
holds**: adding `wlan id 2` with the security index of an existing service and a
new SSID produced a second BSS on the same radio (`Probe4` beside `IOTWifi`,
confirmed in a scan). A brand-new AP therefore needs one slot to exist before
more SSIDs can be added.

One further measurement: an AP does **not** restart its DTLS session when the AC
disappears. Taking the AC's link down for 35 s made it retransmit, not
re-handshake, so a capture of a fresh join needs a real AP reboot rather than a
link blip.

## What the AP reports, and what an AC must answer

| AP message | Contents an AC needs | State here |
| --- | --- | --- |
| Join Request, 712 bytes | elements 50, 28, 38, 39, 30, 45, 35, 41, 1048 ×2, 44, 37 ×10 | parsed, answered |
| Configuration Status Request, 183 bytes | name 4, 5 ×2, counters 31, 36, 48, **37/private 30 WLAN list** | parsed, answered |
| Change State Event Request | result code 33 | parsed, answered |
| Configuration Update Response | result code 33 | checked: `0` on every update |
| WTP Event Request | radio and client events, private payload | answered, contents not decoded |
| Echo Request | keepalive | answered |

The WLAN list the AP reports (element 37, private 30) has the shape
`!II + count * (!B + 32s)`: two counters, then one byte of radio or WLAN id and
a fixed 32-byte SSID. In the AC→AP direction the same private type **deletes**
each listed entry (`CWManageDelWlan` per entry, recorded at `0xdf3f0`), which is
why replaying it back changes nothing on the air.

## What is left for "the whole AC"

In dependency order, each with the evidence it needs:

1. **BSS activation.** Element 1024 adds a WLAN to the AP's cache with
   `result=0`, but no new BSS is broadcast. The missing input is one of the
   private 42 or private 87 blocks, both of which carry a BSSID, or the radio
   entry (private 8 / element 1048) that binds a radio id to a BSS table.
   Decoding `CWVendorInfo_portal_syn_info` in `/bin/dms` is the next static
   step; a capture of the vendor AC adding one WLAN is the empirical one.
2. **Radio configuration.** Element 1048 in the Join Response and private 102
   carry channel and power. Neither is synthesised yet, so channel selection is
   the AP's own.
3. **Client state.** WTP Event Requests and the vendor's client-info element 37
   subtypes (`sta_auth_req_info`, private 1) feed the AC's client table; nothing
   is decoded here yet.
4. **Mesh, portal, TDCP and the rest** of the system push above, which only
   matter once the WLAN and radio paths are settled.
5. **Firmware upload and reset** (image data, reset request) are standard CAPWAP
   and unimplemented.

Until item 1 is answered, a WLAN the AP does not already know can be added to
its cache but not brought on air; a WLAN that already exists can be deleted with
private 30 and re-created only in cache.
