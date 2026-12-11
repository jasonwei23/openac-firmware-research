# TL-AC300 V5.0 — element registry and private codecs

Subject: `TL-AC300 V5.0_1.0.3_Build_260811_Rel.67178n.bin`, SHA-256
`3c8ab146a78785912be96afc66df641ed3116f04f7ad2f3637d23e2bd8494ae1`,
22,938,112 bytes. Static analysis only; no vendor program was run.

## Why this image matters

The AC300 is a second AC reference next to the AC100 V5, and the first vendor
image in this project whose CAPWAP element registry is recoverable. It also
ships a plain-text symbol list (`/usr/sbin/uac_symbol_fun`, 7955 text symbols)
for a binary that has no section header table, so every `cw_*` handler can be
named and every layout can be traced to an assembler.

Two questions that were open in the main report are answered here:

| Question | Answer |
| --- | --- |
| Which element numbers does the AP/AC contract use? | TP-Link's own numbering, not RFC 5415. 73 standard types and 148 private types, see `element_map.json` |
| Is private type 192 fixed length? | No: `private config extension`, 5..65255 bytes, `radio_id + uint32 length + payload` |

## Container

Two 512-byte vendor headers (`00 00 01 00 55 aa … aa 55`) delimit sections.

| Offset | Content |
| --- | --- |
| `0x000000` | vendor header 1 |
| `0x000200` | LZMA stream, 469,480 bytes of MIPS big-endian first-stage code |
| `0x040000` | vendor header 2, carries the literal `AC300v5` at `0x0402c8` |
| `0x040200` | opaque blob, no printable strings |
| `0x060200` | U-Boot header, `Linux-5.10.70`, MIPS, LZMA, 3,251,890 bytes |
| `0x5c0200` | SquashFS 4.0 / XZ, 12,203,366 bytes used, 1816 inodes |
| `0x1175766` | `0xFF` padding to EOF |

`openac_research.squashfs.SquashFS` extracts the root filesystem as-is; only
the SHA allow-list in that module rejects the image, which is why
`extract_firmware.py` does not open it. Calling the class directly works.

## The registry

`uac` keeps a table of `0x30`-byte records in `.data` between `0x8dc490` and
`0x8e05c0`:

```
+0x00 uint16 element type       +0x04 uint32 name string
+0x08 uint16 min length         +0x0a uint16 max length
+0x0c parse   +0x10 assemble    +0x14 create
+0x18 free    +0x1c dump        +0x20 length
```

Records were kept only when `parse`, `assemble` and `create` all resolved to a
`cw_*` symbol: that is what separates the table from the unrelated
`0x30`-byte data that follows it. Result: **221 records**, 73 standard and 148
private, complete with names and length bounds. `element_map.csv` is the same
data in flat form.

The private entries reproduce the types previously derived from the AP side in
`../ap5100-analysis/deep/` — 8 (advanced radio parameter), 9 and 99 (wireless
service parameter), 30 (WLAN list) and 192 (config extension) — so the two
independent sources corroborate each other.

Notable deviations from RFC 5415: Control IPv4/IPv6 are 10/11, Local IPv4/IPv6
are 30/54, ECN is 53, and types 9, 19, 42, 43 and 46 are not used as standard
types at all. This matches the AP-side dispatcher evidence already recorded in
the main README, so it is the real contract rather than an AC300 quirk.

## Length bounds settle two open questions

* Private 30, `private wlan list`: `8 + 33 * n`, maximum 1592 bytes, i.e. at
  most 48 entries. This matches the existing `wlan.encode_wlan_list` byte for
  byte. The AP-side handler removes each listed WLAN, so it is a removal list,
  not a configuration push.
* Element 1024, `ieee 802.11 add wlan`: 20..2048 bytes, which is what
  `wlan.encode_add_wlan` already produces.

A vendor parser silently drops an element whose length falls outside the
recorded range, so `openac_research/elements.py` exposes `check_length()` and
the controller now validates every element it builds.

## Codecs added from this image

Each layout was read from the matching `cw_priv_*_assemble`, one field per
`cw_protocol_restore*` call. The vendor `_dump` function supplied the field
name wherever it printed one; unnamed bytes keep neutral names instead of a
guess.

| Type | Name | Layout | Names from vendor dump |
| ---: | --- | --- | --- |
| 92 | private ndp para | 6-byte address, u8, u8, 4×u16, 3×u8, u8 channel count, channel bytes | max neighbour count, channel count |
| 93 | private rrm neighs list | u8, u8, u16 count, then count × (6-byte BSSID, u8, u8) | none |
| 112 | private igmp snooping config | u8 enable, u8 drop unknown, u8 radio count, then count × (u8 radio id, u16) | first three |
| 113 | private igmp snooping config by ssid | u32 count, then count × (u8 radio, u8 wlan, u8 enable) | all |
| 114 | private igmp query config | u16 interval, u8 max response time | both |
| 115 | private igmp query config by ssid | u32 count, then count × (u8 radio, u8 wlan, u8 enable) | all |
| 141 | private time sync | u32 time stamp, u32 time threshold | both |
| 182 | private ap_mlo_switch | u8 switch | yes |
| 192 | private config extension | u8 radio id, u32 length, payload | yes |

`cw_protocol_restore8/16/32` write one field and advance exactly by its size,
so the wire is tightly packed even where the vendor object pads to a larger
stride. Type 112 is the case in point: a four-byte in-memory entry is three
bytes on the wire.

Type 148 `private wsrv enable para support(new)` is a five-way variant
dispatch and type 201 `private radio config extension` is a large nested
structure; both are registered by name and bounds only, without a codec,
because their branches are not derived yet.

## Reproducing

```bash
python3 -m openac_research --list-elements
python3 -m openac_research --element 37 --private-type 141 --hex '0000002a0000000a'
```

`openac_research/elements.py` is generated from `element_map.json`: every entry
keeps its name, its length bounds and the private type it belongs to, so the
registry in the code and the registry in the CSV can be diffed directly.
