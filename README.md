# OpenAC

An open-source controller for TP-LINK access points that speak CAPWAP with the
vendor's private elements, DTLS 1.0 and the vendor's own identity check.

The APs are **TL-7AP5100HC-PoE/DC EasyMesh** and the AC they normally run under
is a **TL-AC100 v5.0**. The AC300 and AC100 firmware images are analysed here
for their element registries; nothing from them is redistributed.

**Status: a real AP is driven end to end by this repository.** With the AC's own
layer-2 address in place, the stand-in completes the DTLS 1.0 handshake, answers
Join, Configuration Status and Change State, replays the vendor's configuration
sequence and gets `result=0` back on every update. On top of that sequence the
AP broadcasts services this project defines - open, WPA2-PSK, WPA2/WPA3-SAE with
a hidden SSID, and WPA2-Enterprise against a RADIUS server added through the
vendor AC's API - and accepts per-service rate limits, hidden-SSID flags, radio
tuning and service removals. Two things still gate a fully independent
deployment: an AP's service list has never been seen arriving unprompted, so a
push is verified with an air scan rather than from the protocol.

Evidence, byte layouts and the on-air results are in
[ac100-analysis/hardware_interop.md](ac100-analysis/hardware_interop.md). The
page-by-page gap against the AC's own menu is
[ac100-analysis/capability_gaps.md](ac100-analysis/capability_gaps.md).

## Layout

| Path | What is there |
| --- | --- |
| `ac-rs/` | the controller as one Rust binary with its own console: DTLS 1.0 server, CAPWAP state machine, the vendor's push, a JSON API and a browser UI (see `ac-rs/README.md`) |
| `openac_research/` | the implementation: CAPWAP, DTLS 1.0, the AC state machine, element codecs, client table, radio and roaming blocks, the vendor AC's JSON API |
| `tools/ac_wlan.py` | the vendor AC's own API from the command line: services, radios, roaming, band steering, load balancing, RADIUS, MAC users, portal parameters, `save_cfg` |
| `tools/decode_capwap_session.py` | decrypt a captured AC/AP session with the AC firmware key, print it, or write the AC's messages as JSON |
| `ac100-analysis/` | what the AC is and does: the hardware session, the vendor push mapped element by element, the capability gap, the element registry |
| `ap5100-analysis/` | what the AP is: its private descriptor objects, the protocol shapes this project builds from, a static audit tool |
| `ac300-analysis/` | the AC300 element registry and the private codecs derived from it |

Everything runs on the Python standard library alone, Python 3.9 or newer. There
is no dependency file because there are no dependencies.

## Driving a real AP

The lab recipe the hardware session settled on, on a Linux host on the same
layer-2 segment as the AP:

1. take the AC off the wire - bring its switch port down, or unplug it - and
   leave it down for 60-90 s so the AP gives up on its session and rediscovers;
2. put the AC's MAC and IPv4 address on a `macvlan` of the LAN bridge;
3. start the controller, bound to that interface, with the recorded Discovery
   Response and the vendor identity:

```bash
ip link add brac0 link vmbr0 type macvlan mode bridge
ip link set brac0 address 24:5a:5f:46:d4:df
ip link set brac0 up
ip addr add 192.168.99.253/24 dev brac0

python3 -m openac_research.ac --bind-device brac0 --control-ipv4 192.168.99.253 \
    --ac-name TL-AC100 --ac-mac 24:5a:5f:46:d4:df \
    --discovery-template template.bin --join-template join_template.json \
    --private-key vendor_key.pem --certificate vendor_cert.pem \
    --system-push --vendor-status \
    --post-checksum c06f7abd04cf792cc470d7b5f60a7285 \
    --radio 1:6:19:-80:-80 --radio 2:52:27:-85:-85 \
    --wlan-id 5 --wlan OpenAC-Lab:secret123:1 --wlan OpenAC-Guest::0 \
    --report 20 --seconds 600
```

That is the whole of it: the configuration the AP receives is built from this
project's own payloads, not replayed from a capture. A scan on the same segment
finds both services on both bands within twenty seconds.

`--post-checksum` is not optional in practice. An AP that already holds
configuration applies a service push without it, which is why it once looked
optional; an AP that holds **none** - radios off, no service - waits for the AC's
own configuration checksum (private 65) at the end of the burst before it applies
anything, and the controller also answers the AP's checksum report with private
133 `cfg_check_rslt`. On a clean AP the two together are what makes the radio
hear the pushed channel at all; the sixteen bytes are the AC's to choose.

`template.bin`, `join_template.json` and the PEM pair are not in this repository:
they come from a capture of your own AC, which is also where `vendor_key.pem`
comes from (`/etc/privkey.pem` on the AC). Without them the AP stops discovering
and never starts DTLS - see "The AP only talks to the AC's MAC address" in the
hardware notes for why.

Every datagram produces one JSON line on stdout: peer, message name, sequence,
state, reply size. Payloads, keys and passwords are never printed. `--report N`
prints what each AP says it is serving, if it says anything.

To hand the AP back, delete the `macvlan`, bring the AC's port up, and wait: an
AP that was pointed at the stand-in re-adopts by itself, unless it was left
holding a session the vendor AC does not know - in that case bounce the AP's
uplink for 30-50 s.

## Driving a real AC

The vendor AC is the reference implementation and the source of every vector
here, so it is worth being able to script it. `tools/ac_wlan.py` logs in with
the same JSON API the web UI uses:

```bash
export AC_PASSWORD=...
python3 tools/ac_wlan.py list
python3 tools/ac_wlan.py aps
python3 tools/ac_wlan.py clients
python3 tools/ac_wlan.py add Lab --wpa2 secret123
python3 tools/ac_wlan.py add Corp --ent radpass --radius 192.168.99.9:1812:0
python3 tools/ac_wlan.py roam --set 11k_switch=off
python3 tools/ac_wlan.py rrm --set chnl_2g_set=1,6,11
python3 tools/ac_wlan.py band --set enable=on
python3 tools/ac_wlan.py balance --set usr_threshold=25
python3 tools/ac_wlan.py rates
python3 tools/ac_wlan.py rates --set rate_11a.11a_supp='["36","72"]'
python3 tools/ac_wlan.py defences
python3 tools/ac_wlan.py defences --add dhcp:OpenAC-DHCP=192.168.99.1
python3 tools/ac_wlan.py defences --add arp:OpenAC-GW=192.168.99.2/24-5A-5F-46-D4-DF
python3 tools/ac_wlan.py defences --bind dhcp:0:0
python3 tools/ac_wlan.py auth
python3 tools/ac_wlan.py auth --set auth_mode=vlan
python3 tools/ac_wlan.py free
python3 tools/ac_wlan.py save
```

`rates`, `defences` and `free` print exactly the JSON the stand-in AC takes
through `--rates FILE`, `--defences FILE` and `--free-auth FILE`, so a table read
from the vendor AC can be handed to the replacement unchanged. `defences` is per
AP: each row is what that AP is told about the four DHCP/ARP defence payloads.
`free` is the 免认证策略 list, and it is enough to build the two private-42 tables
the AP is sent: for the six policies the AC ships, what `--free-auth` builds is
byte-identical to the captured payloads. `auth` prints the MAC authentication
mode and the seven tables behind the 认证管理 pages - jump pages, portal rules,
free-access policies, MAC lists, server groups, live sessions and the client
cache - which are readable even though the AP side of a portal is not generated
yet.

`save` matters: the AC keeps changes in its running configuration only, and a
reboot discards anything that was not saved. The same module,
`openac_research/ac_api.py`, is what to reach for from Python.

## What is reproduced

| Capability | On the air |
| --- | --- |
| Open, WPA2-PSK, WPA2/WPA3-SAE, WPA2-Enterprise services | each broadcast by a real AP, BSSID derived from the AP's own MAC, service id in the fourth octet |
| Hidden SSID, per-service rate limits | one flag byte in element 1024, private 69 in kbps |
| Removing a service | element 1027 inside the vendor's WLAN message; verified on radio 1 |
| The adoption sequence | the vendor's 24-payload order, replayed; every message acknowledged with result 0 |
| Radio state, channel, power, RSSI thresholds | retunes a radio that has no clients, and the vendor's own RRM candidate lists move both bands (6 to 1, 52 to 36) |
| Rate sets | every 11a/11b/11g/11n/11ac/11ax window and the three multicast rates in the rate elements are mapped and built from the AC's own rate object |
| Roaming block | 36 bytes, every value confirmed by a differential capture |
| DHCP and ARP/ND defences | the servers and entries bound to each AP, built as private 71/72/97 byte for byte and confirmed in a live session; private 98 only ever carries the flag |
| Free-access policies | the two private-42 tables are the AC's `free_auth_list`, one table per address family, and are built record by record (`--free-auth`); byte-identical to the captured payloads for the policies this AC ships |
| Client table | associations, departures, addresses, roams and the AP's whole client table with band and RSSI |

What is decoded but not generated, what is only readable through the AC's API,
and what is missing entirely is the table in
[capability_gaps.md](ac100-analysis/capability_gaps.md). The short version: the
portal's AP side, mesh, radio measurement, the security suite beyond the four
defaults, AP firmware upgrade, and the twenty-odd pages where the AC is a router.

## Element codecs

Decode one complete element 37 to JSON:

```bash
python3 -m openac_research --element 37 --hex '0025 000e 12345678 0000 0000 0004 0001 0001'
```

`--input /path/element.bin` reads one binary element instead. To decode a bare
private payload, name the type explicitly, for example
`--element 37 --private-type 8 --hex HEX` together with the real capability
flags `--capability-word0 2 --capability-word2 64`. Element 1024 uses
`--element 1024 --hex HEX`. The input is an element or a payload, never a whole
CAPWAP packet. Unknown vendors and private types are reported by length only, so
keys inside unrecognised bytes never reach a log.

```bash
python3 -m openac_research --list-elements
```

prints the whole registry with its bounds. Types outside the registry stay
opaque; the ones with a derived layout decode directly, for example
`--element 37 --private-type 141 --hex '0000002a0000000a'`. The nested payload of
type 192 is still opaque because the vendor routine that parses it has not been
derived, and types 148 and 201 are registered by name and bounds only.

The encoders take the field dictionaries their decoders produce:

```python
from openac_research.wlan import decode_security, encode_security

payload = bytes.fromhex('01 01 0000 0000 00 00 01 01 02 00000e10 0003 616263')
fields = decode_security(99, payload)
assert encode_security(99, fields, secret=b'abc') == payload
```

`encode_add_wlan`, `encode_wlan_list` and `encode_radio` work the same way, as
do the private codecs in `openac_research/private_elements.py`. An added WLAN
takes its key through `key=` and a security block through `secret=`; both default
to empty, and a length that disagrees with the recorded fields is rejected. The
encoders only produce bytes offline; they never send configuration.

### Security enumerations

`openac_research/wlan.py` carries the numbers the **TL-AC100 v5.0** web UI
(software 1.0.7 Build 260208) offers in its WLAN service editor, read from a live
controller:

| Field | Values |
| --- | --- |
| security option | `0` off, `1` WPA-PSK/WPA2-PSK, `2` WPA/WPA2 (802.1X), `4` WPA2-PSK/WPA3-SAE |
| authType | `1` WPA, `2` WPA2, `3` auto |
| encAlg | `0` auto, `1` TKIP, `2` AES |

The option numbering matches the `security_mode` byte the AP decodes out of
private 9/99, which is why `--auth-type 3` and `--enc-alg 2` are the defaults for
a pushed PSK network. An invalid mode is dropped by the AP before it answers at
all, so a bad value looks like a refusal rather than an error.

## Control plane runtime

`capwap.py`, `controller.py`, `ac_service.py` and `ac.py` turn the codecs into a
running AC:

```bash
python3 -m openac_research.ac --bind 0.0.0.0 --ac-name OpenAC --control-ipv4 192.0.2.1
```

The split follows RFC 5415 4.1:

- **Discovery is clear text.** The AC answers a Discovery Request on UDP 5246
  with AC Descriptor and AC Name (elements 1 and 4) plus an optional CAPWAP
  Control IPv4 Address (element 10), echoing the request sequence number.
  `--discovery-template FILE` replaces that answer with a recorded vendor
  response, patching only the sequence number: a real TL-7AP5100HC ignores the
  RFC-shaped answer and only starts DTLS after the vendor bytes.
- **Everything else belongs inside DTLS.** A clear text receiver drops every
  non-Discovery message. `--allow-plaintext-control` exists for loopback work
  only.
- **DTLS datagrams** are recognised by the `01 00 00 00` CAPWAP DTLS header,
  decrypted, and their CAPWAP messages handled as trusted.
- **One handshake flight leaves in one datagram.** `OPENAC_DTLS_TRACE=1` prints
  the offered cipher suites, the flight sizes and any alert bytes to stderr.
- **The AP only listens to the AC's MAC**, which is why the socket is pinned to
  an interface carrying that MAC (`--bind-device`) rather than merely bound to
  its address.
- **The AP keeps its CAPWAP header inside DTLS** with payload type DTLS while
  the AC writes payload type clear, so decrypted payloads pass through
  `capwap.as_control()` before they are split.

`--exact-sequence` replays a captured adoption instead of the generated
payloads. Both work now: the generated sequence brings a service up on both bands
of both APs - on an AP with an empty configuration as well, once `--post-checksum`
is given - and it was private 42 `portal_syn_info`, the portal sync, that kept
it down until it was taken out. `--drop-private TYPES` leaves payload
classes out of a replay, which is how that was found. `--system-push`
sends the system configuration in the vendor's order; `--vendor-status` answers
Configuration Status with the recorded vendor block; `--radio
radio:channel:power[:rssi_restrict:rssi_kick]` (repeatable) builds the per-radio
block, and with `--exact-sequence` those values are patched into the captured
blocks in place. Both are reproduced byte for byte by `radio.py`, from two
captures, and two framing details were only settled on hardware: the vendor
elements use a **zero** vendor field and vendor type (unlike the `0x12345678`
WLAN family), and each vendor payload repeats a two-byte `(radio, mode)` prefix.

Services are pushed after the sequence, one `0x33DD01` per service per radio,
followed by private 69 and, when keyed, 192:

```bash
python -m openac_research.ac --bind-device brac0 --exact-sequence \
    --wlan-id 5 --wlan OpenAC-Lab:secret123:1 --wlan OpenAC-Guest::0 \
    --hidden-ssid --bw-limit 5000:2000
```

`--radius IP[:PORT[:ACCT]]` supplies the server for `encryption 2`;
`--wlan-remove radio:wlan` deletes one service from one radio; `--post-checksum
HEX` sends private 65, which an AP with an already-populated configuration does
not insist on and an AP with an empty one does.

`Controller.configuration_update()` takes a *sequence* of elements and rejects a
bare `bytes`, because iterating bytes as octets turns one element into hundreds
of empty ones - which an AP answers with `result=0` and ignores, the most
expensive trap in this repository.

## DTLS 1.0 channel

`aes.py`, `crypto.py` and `dtls.py` implement DTLS 1.0 with the standard library
only: AES, the TLS 1.0 PRF, PKCS#1 v1.5 RSA and a minimal DER/X.509 certificate
are in-tree because nothing may be imported.

Verified against **GnuTLS 3.8.10** running `gnutls-cli` on an OpenWrt 25.12.2
aarch64 router with DTLS 1.0 forced. GnuTLS is the library the vendor AC links,
so it is the closest available peer:

- the handshake completes as `(DTLS1.0)-(X.509)-(RSA)-(AES-256-CBC)-(SHA1)`,
  the suite a real AC100 selects out of the AP's offer; AES-128 stays available
  and is chosen when the peer does not offer AES-256;
- application data round-trips in both directions;
- a real CAPWAP Join Request sent as application data is answered with
  `0010000000000000 00000004 01 0008 00 0021 0004 00000000`.

The record MAC's input is
`epoch||sequence(8) || type(1) || version(2) || length(2) || plaintext`
(RFC 4347 4.1.2.1). With the type placed first, decryption still succeeds and
only the MAC fails, which looks exactly like a key problem; `dtls.mac_header()`
owns that order.

Known limits: no certificate validation (matching the AP's verify mode 0), no
fragmentation, RSA key exchange only.

## Evidence instead of tests

There is no test suite. A protocol claim here is backed by a capture that
decrypts, or by a run on hardware, and both are recorded as data rather than as
asserts: `ac100-analysis/` holds the element registry with the capture each
entry came from, `radio.py`, `roam.py`, `clients.py` and `system_push.py` carry
the captured payloads beside the code that rebuilds them, and
[hardware_interop.md](ac100-analysis/hardware_interop.md) holds the on-air
results. Rebuilding a payload and diffing it against its vector is a one-liner:

```bash
python3 -c "from openac_research import roam; print(roam.roaming_control().hex())"
```

CI compiles every source on Ubuntu and Windows across Python 3.9, 3.12 and 3.14
and checks that both command lines load. Nothing there proves that a tool matches
a capture or that a radio link works; the captures and the AP do.

## Checking the original firmware

Supply your own image matching the manifest SHA-256; the repository distributes
no vendor firmware.

```bash
python3 ap5100-analysis/extract_firmware.py --help
python3 ap5100-analysis/analyze_ap_elf.py --help
python3 ap5100-analysis/deep/static_audit.py --help
```

Extraction creates regular files and directories only; symlinks and device nodes
are recorded, not created, so the output is not a bootable root filesystem. The
output directory must not exist. A corrupt image can leave partial output when
extraction stops, so inspect it and retry in a new directory.

After changing a tracked file under `ap5100-analysis/deep/`, run
`python3 tools/update_manifest.py`; the manifest pins the tool hashes, not the
firmware ones.

## Statements read out of the vendor binaries

The AP firmware (`1da564e6...`) and `/bin/dms` (`a4bbe077...`) match the manifest
hashes. These were read out of those binaries rather than inferred:

| Item | Evidence |
| --- | --- |
| `01 00 00 00` datagram prefix | the literal at `0x3e65e8` is stored ahead of the DTLS record by `CWSendCallback`, and `0x403290` is compared against it on receive. This is the CAPWAP DTLS header of RFC 5415 4.2, not a vendor field |
| Transport header layout | `CWParseTransportHeader` reads version from bits 31..28, HLEN from 23..19, F/L/K from bits 7/6/3, and the fragment offset from the low 13 bits of the second word |
| Control header | `CWParseControlHeader` reads u32 type, u8 sequence, u16 element length, u8 flags: eight bytes |
| Discovery Response elements | the AP dispatcher branches on element types 1, 4, 5, 10, 11, 33 and 37 only, so AC Name is type 4 (type 5 is AC Name with Priority) |
| DTLS default version | `libcyassl` `CyaDTLSv1_client_method` returns `0xfffe` from `0x9aa0`, i.e. the DTLS 1.0 bytes `FE FF` |
| Private descriptor objects | 94 objects, 92 registered by the inspected initialiser. This does not mean 94 usable features |
| Join Response content | the AP parser reads Result Code (33), AC Descriptor (1) and AC Name (4), skips Session ID (35), and requires message type 4 |
| Control header length | the vendor AC stores the element length as `length + 3` and the AP subtracts 3 again; an RFC-shaped length parses identically. Captured on hardware: a TL-7AP5100HC Discovery Request declares 488 for 485 element bytes |
| Change State Response | requires message type 12 and a declared element length of exactly 3 with nothing behind it, which pins the vendor convention `element_bytes + 3` |
| Configure Response content | `CWParseConfigureResponseMessage` accepts only element types 2, 3, 12, 16, 23, 32, 37 and 40 and raises on anything else, so Result Code (33) is rejected even though RFC 5415 requires it. Binding types 1024..2047 are claimed earlier by `CWBindingCheckType` |

The AC300 firmware (`3c8ab146...`) was not run either. Unlike the AP image it
keeps a symbol list, so its CAPWAP element registry could be read directly:

| Item | Evidence |
| --- | --- |
| Element registry | `/usr/sbin/uac` `.data` holds 0x30-byte records (`uint16 type`, name pointer, `uint16 min`, `uint16 max`, then parse/assemble/create/free/dump/length) covering 73 standard and 148 private types with length bounds |
| Element numbering | Control IPv4/IPv6 are 10/11, Local IPv4/IPv6 are 30/54 and ECN is 53; 9, 19, 42, 43 and 46 are unused, and the IEEE binding range starts at 1024 |
| Private 30 | `private wlan list` is bounded to `8 + 33 * n`, maximum 1592, so at most 48 entries |
| Private 192 | `private config extension` spans 5..65255 bytes as `radio_id + uint32 length + payload`, so it is not fixed length |
| Element 1024 | `ieee 802.11 add wlan`, 20..2048 bytes |
| DTLS peer | the AC links `libgnutls.so.28`, which is the library the interop check uses |

## Next steps

Ordered by what blocks something, from
[capability_gaps.md](ac100-analysis/capability_gaps.md):

- **The portal's AP side.** Private 42 `portal_syn_info` is the largest payload
  in an adoption and is now decoded in three of its five shapes - the endpoint
  records carry the portal's HTTP port, one record is a flag, and one is a
  per-client state. What is left is its two large tables, 962 and 1034 bytes,
  which a differential against the portal switches did not move.
- **Make an AP report what it serves.** Private 30 is the closed loop for a
  push; the vendor AC receives it and a stand-in does not. Until that is
  solved, a push is confirmed with a wifi scan.
- **Which part of the portal sync the AP rejects.** The generated sequence
  works once private 42 is out of it, but the reason is not isolated: it could be
  the per-client records, the flag, the two tables or their order. A run with the
  portal sync put back, minus one of those, would say which. The individual payloads are byte-identical, so the difference is
  the order and content of the 65 updates.
- **A live radio change on a radio that has clients.** Our own bytes retune an
  idle 5 GHz radio from 52 to 149, but a radio carrying clients keeps its
  channel through the same run, and the AP's own report stays at the old values.
- **The rest of private 82.** Its 27 unexplained bytes carry nothing the AC's own
  client table exposes - it has no traffic columns - so there is no ground truth
  to check a reading against yet.
- **The per-radio switches** (`mode`, `manage_frame_rate`, `short_gi`,
  `supp_11ax`, `twt`, OFDMA) belong on bits of private 10 and 142 instead of the
  two captured constants this project replays.
