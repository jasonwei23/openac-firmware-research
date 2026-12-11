# OpenAC Firmware Research

Research notes and tooling for driving existing TP-LINK access points from an
open-source controller. Current subjects: **TL-AC100 V5** and **TL-AC300 V5**
(hardware ACs) and **TL-7AP5100HC-PoE/DC EasyMesh V1** (AP).

The repository holds firmware structure analysis, the CAPWAP vendor element
map, DTLS/WLAN configuration analysis, offline codecs, a runnable AC control
plane, and an isolated QEMU laboratory.

**Status:** a real pair of APs is now driven end to end from this repository.
With the AC's own layer-2 address in place (the AP ignores a HelloVerifyRequest
from any other MAC), the stand-in AC completes the DTLS 1.0 handshake, answers
Join, Configuration Status and Change State, pushes configuration and gets
`result=0` back on every update, and the APs' radios come up: both SSIDs of the
vendor configuration are broadcast under this controller while the real AC is
off the wire. The remaining gap is that a brand-new SSID is accepted but not yet
broadcast, because the private radio elements the vendor sends before it are not
reproduced. Evidence, the A/B that isolated the MAC check, and the decrypted
vendor conversation are in
[the hardware session](ac100-analysis/hardware_interop.md).

## Reading order

0. [Vendor control-plane emulation, blocking points and its dedicated CI](emulation/README.md)
1. [Latest DTLS, WLAN and emulation analysis](ap5100-analysis/deep/DTLS_WLAN_Static_Analysis.txt)
2. [AP/AC protocol comparison](ap5100-analysis/AP_AC_Analysis.txt)
3. [AC100 initial analysis](ac100-analysis/analysis.txt)
4. [AC100 hardware session: real Discovery, real DTLS, where it stops](ac100-analysis/hardware_interop.md)
5. [What a full AC has to send: the vendor push mapped element by element](ac100-analysis/control_plane_map.md)
6. [Every AC page against this project's coverage, and what is still missing](ac100-analysis/capability_gaps.md)
7. [AC300 element registry and private codecs](ac300-analysis/analysis.md) —
   [221 element types](ac300-analysis/element_map.csv) / [JSON](ac300-analysis/element_map.json)
8. [94 AP private descriptor objects](ap5100-analysis/ap_protocol_map.csv) / [JSON](ap5100-analysis/ap_protocol_map.json)
9. [Protocol layouts and open fields](ap5100-analysis/deep/protocol_shapes.json)
10. [Static constants and dependency checks](ap5100-analysis/deep/static_evidence.json)

Earlier reports keep the evidence boundary of their stage; prefer
`ap5100-analysis/deep/` for current conclusions. The third-party AC100 V6
document visible in a screenshot was never obtained, so its unverified claims
are neither included nor referenced here.

## Checked against the vendor firmware

The AP firmware (`1da564e6...`) and `/bin/dms` (`a4bbe077...`) match the
manifest hashes. These statements were read out of those binaries rather than
inferred:

| Item | Evidence |
| --- | --- |
| `01 00 00 00` datagram prefix | the literal at `0x3e65e8` is stored ahead of the DTLS record by `CWSendCallback`, and `0x403290` is compared against it on receive. This is the CAPWAP DTLS header of RFC 5415 4.2, not a vendor field |
| Transport header layout | `CWParseTransportHeader` reads version from bits 31..28, HLEN from 23..19, F/L/K from bits 7/6/3, and the fragment offset from the low 13 bits of the second word |
| Control header | `CWParseControlHeader` reads u32 type, u8 sequence, u16 element length, u8 flags: eight bytes |
| Discovery Response elements | the AP dispatcher branches on element types 1, 4, 5, 10, 11, 33 and 37 only, so AC Name is type 4 (type 5 is AC Name with Priority) |
| DTLS default version | `libcyassl` `CyaDTLSv1_client_method` returns `0xfffe` from `0x9aa0`, i.e. the DTLS 1.0 bytes `FE FF` |
| Private descriptor objects | 94 objects, 92 registered by the inspected initialiser. This does not mean 94 usable features |
| Join Response content | the AP parser reads Result Code (33), AC Descriptor (1) and AC Name (4), skips Session ID (35), and requires message type 4 |
| Control header length | the vendor AC stores the element length as `length + 3` and the AP subtracts 3 again; an RFC-shaped length parses identically. Captured on hardware: a TL-7AP5100HC Discovery Request declares 488 for 485 element bytes, so the WTP uses the same convention |
| Change State Response | requires message type 12 and a declared element length of exactly 3 with nothing behind it, which pins the vendor convention `element_bytes + 3` |
| Configure Response content | `CWParseConfigureResponseMessage` accepts only element types 2, 3, 12, 16, 23, 32, 37 and 40 and raises on anything else, so Result Code (33) is rejected even though RFC 5415 requires it. Binding types 1024..2047 are claimed earlier by `CWBindingCheckType` |

The AC300 firmware (`3c8ab146...`) was not run either. Unlike the AP image it
keeps a symbol list, so its CAPWAP element registry could be read directly:

| Item | Evidence |
| --- | --- |
| Element registry | `/usr/sbin/uac` `.data` holds 0x30-byte records (`uint16 type`, name pointer, `uint16 min`, `uint16 max`, then parse/assemble/create/free/dump/length) covering 73 standard and 148 private types with length bounds. Nothing about this registry is inferred from RFC 5415 |
| Element numbering | Control IPv4/IPv6 are 10/11, Local IPv4/IPv6 are 30/54 and ECN is 53; 9, 19, 42, 43 and 46 are unused, and the IEEE binding range starts at 1024. This agrees with the AP dispatcher evidence above |
| Private 30 | `private wlan list` is bounded to `8 + 33 * n`, maximum 1592, so at most 48 entries — the same shape `wlan.encode_wlan_list` already produced |
| Private 192 | `private config extension` spans 5..65255 bytes as `radio_id + uint32 length + payload`, so it is not fixed length |
| Element 1024 | `ieee 802.11 add wlan`, 20..2048 bytes |
| DTLS peer | the AC links `libgnutls.so.28`, which is the library the interop test uses |

## Offline tools

Everything uses the Python standard library only and runs on Python 3.9+. The
shared implementation lives in `openac_research/`; the original script paths
and imports still work. Run the commands from the repository root.

| Area | Supported |
| --- | --- |
| Element 37 | single and concatenated element codecs, length checks, two-uint16 protocol version |
| Element registry | every recorded standard and private type with its name and length range, addressable from the CLI |
| WLAN | offline codecs for element 1024 and private types 9/99, 30 and 8 |
| Private | offline codecs for types 92, 93, 112, 113, 114, 115, 141, 182 and 192 |
| Security | recorded layouts for modes 0/1/2/4; decoding redacts the secret, encoding requires it explicitly |
| Radio | 16/20/22/26-byte layouts selected by two independent capability bits, unknown enum names preserved |
| Firmware | SHA-256 allow-list, XZ SquashFS, base and extended files and directories, fragments and sparse blocks; special files are recorded only |
| ELF | ARM little-endian / MIPS big-endian ELF32 metadata, direct dependency checks, AP private descriptor analysis |
| Control plane | CAPWAP header, control header and message element codecs; AC state machine; Discovery answers and configuration builders |
| AC web API | login, WLAN service create/read/delete, the AP list, the client list and the roaming settings, in `openac_research/ac_api.py`, driven by `tools/ac_wlan.py` |
| Radio config | per-radio push (state, channel, power, RSSI thresholds, 11ac/11ax rate elements) in `openac_research/radio.py`, pinned to two captures |
| Roaming | the 36-byte control block (11k/v/r, per-band trigger, kick switches, floors, rate thresholds, hysteresis) in `openac_research/roam.py`, pinned to four captures |
| System push | the 24 configuration payloads a real adoption carries besides radios and WLANs, in the vendor's order, in `openac_research/system_push.py` |
| Clients | association, deassociation and address events decoded into a live client table in `openac_research/clients.py` |

Decode one complete element 37 to JSON:

```bash
python3 -m openac_research --element 37 --hex '0025 000e 12345678 0000 0000 0004 0001 0001'
```

`--input /path/element.bin` reads one binary element instead. To decode a bare
private payload, name the type explicitly, for example
`--element 37 --private-type 8 --hex HEX` together with the real capability
flags `--capability-word0 2 --capability-word2 64`. Element 1024 uses
`--element 1024 --hex HEX`. The input is an element or a payload, never a whole
CAPWAP packet. Unknown vendors and private types are reported by length only,
so keys inside unrecognised bytes never reach a log.

`--list-elements` prints the whole registry with its bounds:

```bash
python3 -m openac_research --list-elements
```

Types outside the registry stay opaque; the ones with a derived layout decode
directly, for example `--element 37 --private-type 141 --hex '0000002a0000000a'`.
The nested payload of type 192 is still opaque because the vendor routine that
parses it has not been derived, and types 148 and 201 are registered by name and
bounds only.

The Python API builds synthetic test vectors:

```python
from openac_research.vendor_codec import encode_protocol_version, decode_elements
from openac_research.wlan import decode_security, encode_security

raw = encode_protocol_version(1, 1)
elements = decode_elements(raw + raw)

# Hand-built type 99 payload. Decoding keeps no secret, so re-encoding needs it.
payload = bytes.fromhex('01 01 0000 0000 00 00 01 01 02 00000e10 0003 616263')
fields = decode_security(99, payload)
assert encode_security(99, fields, secret=b'abc') == payload
```

`encode_add_wlan`, `encode_wlan_list` and `encode_radio` take the field
dictionaries produced by the matching decoders, as do the private codecs in
`openac_research/private_elements.py`. An added WLAN takes its key
through `key=` and a security block through `secret=`; both default to empty,
and a length that disagrees with the recorded fields is rejected. The encoders
only produce bytes offline; they never send configuration.

### Security enumerations

`openac_research/wlan.py` now carries the numbers the **TL-AC100 v5.0** web UI
(software 1.0.7 Build 260208) offers in its WLAN service editor, read from a
live controller rather than inferred:

| Field | Values |
| --- | --- |
| security option | `0` off, `1` WPA-PSK/WPA2-PSK, `2` WPA/WPA2 (802.1X), `4` WPA2-PSK/WPA3-SAE |
| authType | `1` WPA, `2` WPA2, `3` auto |
| encAlg | `0` auto, `1` TKIP, `2` AES |

The security option numbering matches the `security_mode` byte the AP decodes
out of private 9/99. The same controller holds a working entry
(`IOTWifi`: option 1, authType 3, encAlg 2), which is why `--auth-type 3` and
`--enc-alg 2` are now the defaults for a pushed PSK network.
`wlan.security_names()` maps a block to these names and leaves any other number
unnamed. This is controller-side evidence: it does not yet show that the
controller forwards these numbers into the CAPWAP elements unchanged.

## Control plane runtime

`openac_research/capwap.py`, `controller.py`, `ac_service.py` and `ac.py` turn
the codecs into a running AC:

```bash
python3 -m openac_research.ac --bind 0.0.0.0 --ac-name OpenAC --control-ipv4 192.0.2.1
```

Every datagram produces one JSON line (peer, message name, sequence, state,
reply size) with no payloads, keys or vendor configuration. `--once` stops after
the first reply and `--seconds` bounds the run.

The split follows RFC 5415 4.1:

- **Discovery is clear text.** The AC answers a Discovery Request on UDP 5246
  with AC Descriptor and AC Name (elements 1 and 4) plus an optional CAPWAP
  Control IPv4 Address (element 10), echoing the request sequence number.
  `--discovery-template FILE` replaces that answer with a recorded vendor
  Discovery Response, patching only the sequence number: a real TL-7AP5100HC
  ignores the RFC-shaped answer and only starts DTLS after the vendor bytes.
- **Everything else belongs inside DTLS.** A clear text receiver has to drop
  every non-Discovery message, so Join and Configuration are ignored on the
  plain channel. `--allow-plaintext-control` exists for loopback and simulator
  work only.
- **DTLS datagrams** are recognised by the `01 00 00 00` CAPWAP DTLS header,
  decrypted, and their CAPWAP messages handled as trusted. They are never
  parsed as clear text.
- **One handshake flight leaves in one datagram.** `OPENAC_DTLS_TRACE=1` prints
  the offered cipher suites, the flight sizes and any alert bytes to stderr.
- **The AP only listens to the AC's MAC.** A HelloVerifyRequest that is
  byte-identical to the vendor's but sent from another Ethernet address is
  ignored and the AP closes the handshake after 30 s. `--bind-device` pins the
  socket to an interface that carries the AC's own address and MAC (a `macvlan`
  in the lab), which is what makes a real AP complete the handshake.
- **The AP keeps its CAPWAP header inside DTLS** with payload type DTLS, the AC
  writes it with payload type clear, so decrypted payloads pass through
  `capwap.as_control()` before they are split.

Passing `--ssid` and `--psk` makes the AC push one WLAN as soon as a peer
reaches the Run state; `--vlan`, `--wlan-id`, `--radio-id`, `--auth-type` and
`--enc-alg` tune it. `--encryption` is the security mode private 99 carries,
using the AC's own enum: `0` open, `1` WPA/WPA2-PSK, `4` WPA2/WPA3-SAE. Any
other value makes the AP drop the security element **before answering at all**,
so an invalid mode is indistinguishable from a refusal — that was the last
misreading this repository had to correct, and it is why the field briefly
looked like a service slot number. The mode is derived from the AC's own
configuration (`IOTWifi` carries 1 and `encryption 1`, `RoomWifi` carries 4 and
`encryption 4`) and confirmed on the air.

`--config-template FILE` instead replays a recorded vendor push: the file is
what `tools/decode_capwap_session.py --templates` writes, and one recorded
Configuration Update Request goes out per AP response, so the AP paces the
conversation. That is the path that brings a real AP's radios up today.

`--radio radio:channel:power[:rssi_restrict:rssi_kick]` (repeatable) sets the
per-radio block: radio administrative state, channel, TX power in dBm, the two
RSSI thresholds and the rate elements the AP's own symbol table calls `CWVendorInfo_rate`,
`_11ac_rate`, `_11ax_rate` and `_frame_rate_control`.

```bash
python -m openac_research.ac --bind-device brac0 \
    --radio 1:6:19:-80:-80 --radio 2:52:27:-85:-85 \
    --ssid OpenAC-Lab --psk secret123 --encryption 1
```

That block is reproduced byte for byte from two captures by
`openac_research/radio.py`, and two things about its framing were only settled
on hardware: the vendor elements use a **zero** vendor field and vendor type
(unlike the `0x12345678` WLAN family), and each vendor payload repeats a
two-byte `(radio, mode)` prefix. Without either, an AP answers `result=0` and
changes nothing.

A per-radio block on its own is acknowledged but not applied. Given
`--config-template`, `--radio` instead rewrites the recorded blocks **in place**,
keeping the vendor's sequence, which is the form that actually retunes a radio:

```bash
python -m openac_research.ac --bind-device brac0 \
    --discovery-template template.bin --join-template join_template.json \
    --private-key vendor_key.pem --certificate vendor_cert.pem \
    --config-template config_template.json --radio 2:149:17
```

With that arrangement the AP at `192.168.99.225` applied our settings — its own
radio report moved to channel 11 and to channel 149 at 17 dBm, confirmed by a
Wi-Fi scan of the air — while the AP carrying fifteen clients kept its channel.
A per-radio block without the recorded sequence before it is acknowledged and
never applied. The block is also not optional decoration for the WLAN path: an
AP acknowledges an ADD_WLAN but brings the BSS up only once the per-radio
configuration has arrived.

The AP's own client events (private 2, 3, 77, 90 in WTP Event Requests) are
decoded by `openac_research/clients.py` and folded into a live table, so the
event log reports a client count and the weakest RSSI as clients join and leave.
Per-feature status against the vendor AC is in
[ac100-analysis/feature_map.md](ac100-analysis/feature_map.md).

`--system-push` sends the system configuration a real adoption starts with ?
twenty-four vendor payloads named by the AP's symbol table, from mesh control to
the storm/DHCP/ARP defences, LED, Telnet, statistics and the portal
synchronisation ? one Configuration Update each, in the vendor's order, before
the radio block. Five of them are built from settings rather than replayed:
`storm_control` from `apmng_bcast_storm_ctrl`, `set_roam_silence_mode` from
`high_performance_silence_time`, and the keepalive, Telnet and management
password. `--ac-mac` rewrites the `ac_info` element inside a recorded Join
Response so the AP sees this AC's address. Both APs answered 30 of 30 of these
updates with result code 0 on hardware.

`--roam` pushes the roaming control block (element 37 / private 87) after the
per-radio configuration: the 11k/v/r switches, both bands' roaming trigger, both
admission floors, both rate thresholds, the hysteresis and the blacklist time.
The 36 bytes are reproduced from four captures and match the AC's own
`apmng_roam` settings field by field, in `openac_research/roam.py`. Changing a
roaming value on the vendor AC pushes nothing — steering is an AC-side decision,
and the AP only sees it when a client is actually moved (private 89).

The vendor AC's own JSON API is covered for the wireless set, which is how a
capture is produced for any feature on demand: services, radio candidates,
multicast, roaming, band steering, load balancing, RADIUS servers, MAC
authorisation, portal parameters, and `save_cfg`, without which a change lives
only in the running configuration and dies at the next reboot. `ac_api.py` is
the module and `tools/ac_wlan.py` the command line, for example
`ac_wlan.py add Guest --ent secret --radius 192.168.99.250` or
`ac_wlan.py band --set enable=on`.

`--report SECONDS` prints what each AP reports serving. It is the only closed
loop the protocol offers on a push, and in the sessions so far the APs have not
volunteered the report at all, which is itself worth knowing: an acknowledgement
means the bytes arrived, not that a BSS came up or went away.

A DTLS record may carry several CAPWAP messages back to back, so decrypted
payloads are split with `capwap.split_control_messages()` before they reach
the state machine.

`Controller.configuration_update()` and `wlan_elements()` build the
configuration payload from the recorded element-37 nesting
(`12345678 | vendor_type | private_type | length`), reusing the element 1024 and
9/99 encoders. Each element is checked against the length range in
`openac_research/elements.py` before it is framed, because the vendor parsers
drop an out-of-range element silently. `wlan_list_element()` builds a private-30
removal list and enforces the recorded 48-entry ceiling. Tests use independent
hex vectors rather than round trips. The static evidence still covers one WLAN
per request, so several entries require `allow_batch=True`: the AC300 registry
proves the capacity but not that the AP accepts a batched push.

## DTLS 1.0 channel

`openac_research/aes.py`, `crypto.py` and `dtls.py` implement DTLS 1.0 with the
standard library only: AES, the TLS 1.0 PRF, PKCS#1 v1.5 RSA and a minimal
DER/X.509 certificate are in-tree because nothing may be imported.

Verified against **GnuTLS 3.8.10** running `gnutls-cli` on an OpenWrt 25.12.2
aarch64 router, with DTLS 1.0 forced. GnuTLS is the library the vendor AC
links, so it is the closest available peer:

- the handshake completes as `(DTLS1.0)-(X.509)-(RSA)-(AES-256-CBC)-(SHA1)`,
  the suite a real AC100 selects out of the AP's offer; AES-128 stays available
  and is chosen when the peer does not offer AES-256,
- application data round-trips in both directions,
- a real CAPWAP Join Request sent as application data is answered with
  `0010000000000000 00000004 01 0008 00 0021 0004 00000000`, logged by the
  service as `answered: 1`.

The last defect was the record MAC. Its input is
`epoch||sequence(8) || type(1) || version(2) || length(2) || plaintext`
(RFC 4347 4.1.2.1). With the type placed first, decryption still succeeds and
only the MAC fails, which looks exactly like a key problem. `dtls.mac_header()`
owns that order and a fixed-IV vector pins it.

Known limits: no certificate validation (matching the AP's verify mode 0), no
cookie exchange, no fragmentation, RSA key exchange only.

## Wire vectors instead of a test suite

The suites that used to live under `tests/` are gone. What they pinned is still
recorded, as data rather than as asserts: `ac100-analysis/element_map.json` maps
every element and private type to the capture it came from, `radio.py`,
`roam.py`, `clients.py` and `system_push.py` carry the captured payloads beside
the code that rebuilds them, and `hardware_interop.md` keeps the on-air results.
Rebuilding a payload and diffing it against the recorded one is a one-liner:

```bash
python3 -c "from openac_research import roam; print(roam.from_settings().hex())"
```

CI now only compiles the sources on Ubuntu and Windows across Python 3.9, 3.12
and 3.14, and runs the MIPS alignment regressions. Nothing there proves that a
tool matches a capture or that a radio link works; the captures and the AP do.

## Checking the original firmware

Supply your own image matching the manifest SHA-256; the repository distributes
no vendor firmware.

```bash
python3 ap5100-analysis/extract_firmware.py --help
python3 ap5100-analysis/analyze_ap_elf.py --help
python3 ap5100-analysis/deep/static_audit.py --help
```

Extraction creates regular files and directories only; symlinks and device
nodes are recorded, not created, so the output is not a bootable root
filesystem. The output directory must not exist. A corrupt image can leave
partial output when extraction stops, so inspect it and retry in a new
directory.

Vendor firmware never takes part in ordinary offline CI. The
[Firmware pair laboratory](emulation/README.md) instead reads images from an
unpublished draft release, starts the vendor programs on an internal network,
and keeps captures and reports private. It passes only after bidirectional
Discovery is observed; missing input, a crash or one-way traffic is never
treated as interoperability.

## Next steps

The full backlog, page by page against the AC's own menu, is
[ac100-analysis/capability_gaps.md](ac100-analysis/capability_gaps.md): of the
twenty-nine vendor payload types a real adoption carries, twenty-four are
reproduced and three are read; what is missing is meaning, not transport.

- Provision a brand-new AP from this controller alone. A WLAN is accepted and
  cached (`--wlan` with a valid `--encryption`), several services can be pushed
  one message each, and channel, power and both RSSI thresholds are pushed by
  `--radio`; but a service only reaches the air on top of the vendor's recorded
  configuration sequence, so finding what that sequence carries and this one
  does not is the open problem (see
  [the ADD_WLAN note](ac100-analysis/hardware_interop.md)). A factory-fresh AP
  also still has to be adopted once. With
  `tools/ac_wlan.py` the vendor AC can be driven to produce any configuration on
  demand, which is how the remaining private elements can be captured rather
  than guessed.
- Capture the roaming action. Weak-signal kick is only half reproduced: the
  thresholds travel in private 8 and are already encoded, but the message the AC
  sends when it actually evicts a client is private 87 `roaming_control`, which
  has never been seen on the wire. Load balancing and band steering are in the
  same position — the AC decides and the AP is never told, so a replacement
  has to make the decision. Radio tuning is past that point: `--rrm` reads the
  AC's own candidate lists from `apmng_rrm` and moves both radios to the first
  candidate, verified as channel 6 to 1 and 52 to 36 on real APs.
- Find what makes an AP apply a live radio change on a radio that has clients.
  Our own bytes retune an idle 5 GHz radio from channel 52 to 149, but the radios
  carrying clients kept their channel through the same run, and the AP's own
  radio report (`private 37`, `radio, mode, channel, 0, dBm`) stayed at the old
  values. Something the vendor AC does on a live change — a channel switch
  announcement, or a separate trigger — is still uncaptured.
- Map the per-radio switches (`mode`, `manage_frame_rate`, `short_gi`,
  `supp_11ax`, `twt`, OFDMA) onto the bits of private 10 and 142 instead of
  replaying the two captured constants.
- Derive `cw_priv_config_extension_parse` and the `wsrv_enable_para` variant
  dispatch (type 148) so private 192's inner list stops being opaque.
- Connect it to the Windows backend and the web interface. The lab recipe the
  hardware session settled on — the AC's MAC on a `macvlan`, `--bind-device`,
  the replayed Discovery Response and the recorded configuration push — is what
  the backend has to provide per managed AP.

## Scope and licence

The MIT licence covers the original research documents, scripts and offline
protocol implementations in this repository. Vendor firmware, programs,
drivers, certificates and private keys are not part of it and keep their own
terms. This is independent interoperability research, not affiliated with
TP-LINK.
