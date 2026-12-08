# OpenAC Firmware Research

Research notes and tooling for driving existing TP-LINK access points from an
open-source controller. Current subjects: **TL-AC100 V5** (hardware AC) and
**TL-7AP5100HC-PoE/DC EasyMesh V1** (AP).

The repository holds firmware structure analysis, the CAPWAP vendor element
map, DTLS/WLAN configuration analysis, offline codecs, a runnable AC control
plane, and an isolated QEMU laboratory.

**Status:** the AC answers the whole control-plane conversation over DTLS 1.0
and pushes a WLAN once the AP reports Run. Whether the AP applies that WLAN is
the one thing still unverified; it needs real hardware.

## Reading order

0. [Vendor control-plane emulation, blocking points and its dedicated CI](emulation/README.md)
1. [Latest DTLS, WLAN and emulation analysis](ap5100-analysis/deep/DTLS_WLAN_Static_Analysis.txt)
2. [AP/AC protocol comparison](ap5100-analysis/AP_AC_Analysis.txt)
3. [AC100 initial analysis](ac100-analysis/analysis.txt)
4. [94 AP private descriptor objects](ap5100-analysis/ap_protocol_map.csv) / [JSON](ap5100-analysis/ap_protocol_map.json)
5. [Protocol layouts and open fields](ap5100-analysis/deep/protocol_shapes.json)
6. [Static constants and dependency checks](ap5100-analysis/deep/static_evidence.json)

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
| Control header length | the vendor AC stores the element length as `length + 3` and the AP subtracts 3 again; an RFC-shaped length parses identically |
| Change State Response | requires message type 12 and a declared element length of exactly 3 with nothing behind it, which pins the vendor convention `element_bytes + 3` |
| Configure Response content | `CWParseConfigureResponseMessage` accepts only element types 2, 3, 12, 16, 23, 32, 37 and 40 and raises on anything else, so Result Code (33) is rejected even though RFC 5415 requires it. Binding types 1024..2047 are claimed earlier by `CWBindingCheckType` |

## Offline tools

Everything uses the Python standard library only and runs on Python 3.9+. The
shared implementation lives in `openac_research/`; the original script paths
and imports still work. Run the commands from the repository root.

| Area | Supported |
| --- | --- |
| Element 37 | single and concatenated element codecs, length checks, two-uint16 protocol version |
| WLAN | offline codecs for element 1024 and private types 9/99, 30 and 8 |
| Security | recorded layouts for modes 0/1/2/4; decoding redacts the secret, encoding requires it explicitly |
| Radio | 16/20/22/26-byte layouts selected by two independent capability bits, unknown enum names preserved |
| Firmware | SHA-256 allow-list, XZ SquashFS, base and extended files and directories, fragments and sparse blocks; special files are recorded only |
| ELF | ARM little-endian / MIPS big-endian ELF32 metadata, direct dependency checks, AP private descriptor analysis |
| Control plane | CAPWAP header, control header and message element codecs; AC state machine; Discovery answers and configuration builders |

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
so keys inside unrecognised bytes never reach a log. The span semantics of type
192 are still unverified, so no encoder is offered.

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
dictionaries produced by the matching decoders. An added WLAN takes its key
through `key=` and a security block through `secret=`; both default to empty,
and a length that disagrees with the recorded fields is rejected. The encoders
only produce bytes offline; they never send configuration.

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
- **Everything else belongs inside DTLS.** A clear text receiver has to drop
  every non-Discovery message, so Join and Configuration are ignored on the
  plain channel. `--allow-plaintext-control` exists for loopback and simulator
  work only.
- **DTLS datagrams** are recognised by the `01 00 00 00` CAPWAP DTLS header,
  decrypted, and their CAPWAP messages handled as trusted. They are never
  parsed as clear text.

Passing `--ssid` and `--psk` makes the AC push one WLAN as soon as a peer
reaches the Run state; `--vlan`, `--wlan-id`, `--radio-id`, `--auth-type` and
`--enc-alg` tune it. The authType and encAlg meanings are unverified, so they
are explicit options rather than treated as known enum names.

A DTLS record may carry several CAPWAP messages back to back, so decrypted
payloads are split with `capwap.split_control_messages()` before they reach
the state machine.

`Controller.configuration_update()` and `wlan_elements()` build the
configuration payload from the recorded element-37 nesting
(`12345678 | vendor_type | private_type | length`), reusing the element 1024 and
9/99 encoders. Tests use independent hex vectors rather than round trips. The
static evidence covers one WLAN per request; several require `allow_batch=True`.

## Dashboard

`--web-port` serves a read-only page next to the control plane:

```bash
python3 -m openac_research.ac --web-port 8080 --demo
```

It shows device identity, per-radio counters, utilization/noise/retry history,
recent events and associated stations, refreshing from `/api/state` every two
seconds. There is no framework and no CDN: the page is one stdlib handler with
inline CSS, JS and SVG charts.

Data has two sources. When a real AP is connected, the state comes from the
control plane and the event log records Discovery, Join, Run and the WLAN push.
`--demo` fills the same structures with synthetic samples so the page can be
inspected without hardware; the page then carries a `demo data, no AP` badge so
a simulated reading is never mistaken for a vendor measurement.

The dashboard only reads. It cannot change radio settings, and it shows nothing
the AC has not actually received.

## DTLS 1.0 channel

`openac_research/aes.py`, `crypto.py` and `dtls.py` implement DTLS 1.0 with the
standard library only: AES, the TLS 1.0 PRF, PKCS#1 v1.5 RSA and a minimal
DER/X.509 certificate are in-tree because nothing may be imported.

Verified against **GnuTLS 3.8.10** running `gnutls-cli` on an OpenWrt 25.12.2
aarch64 router, with DTLS 1.0 forced. GnuTLS is the library the vendor AC
links, so it is the closest available peer:

- the handshake completes as `(DTLS1.0)-(X.509)-(RSA)-(AES-128-CBC)-(SHA1)`,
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

## Tests and CI

Python 3.9+ and no third-party packages:

```bash
python3 -W error run_tests.py
```

The entry point runs every suite and fails if a directory discovers no tests.
GitHub Actions runs the same command on Ubuntu and Windows across Python 3.9,
3.12 and 3.14, plus a job that builds QEMU and runs synthetic MIPS alignment
regressions. No firmware and no third-party package is needed.

Synthetic ELF, SquashFS and protocol vectors cover truncation, bad lengths,
path traversal, directory loops, fragment and sparse files, both byte orders,
capability extensions and secret redaction.

`tests/test_interop_dtls.py` goes further: it starts the AC as a real process
and drives the whole conversation with `gnutls-cli` over DTLS 1.0, asserting
the four responses and the WLAN push. It skips when that binary is missing, so
the suite still passes locally.

CI runs it in its own job, inside an Alpine container. Ubuntu ships GnuTLS
built without DTLS 1.0: `-VERS-ALL:+VERS-DTLS1.0` parses but leaves an empty
protocol set, so `gnutls-cli` exits with "No or insufficient priorities were
set" before sending a ClientHello. Alpine's build keeps DTLS 1.0, as does the
OpenWrt build on the router this stack was developed against, so that job is
where the interop actually executes.

Passing tests mean the tools match the recorded layouts and their boundaries.
They do not prove the vendor firmware or a radio link works. Test counts inside
the early reports, `test-results.txt` and `protocol_shapes.json` are snapshots;
`run_tests.py` and CI are authoritative.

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

- Connect a real AP and confirm it applies the pushed WLAN. The vendor `/bin/dms`
  cannot run in public CI: it needs the firmware, which is never committed and
  whose draft-release assets are still missing, so CI stops at an independent
  DTLS peer rather than a simulated AP.
- Verify the authType/encAlg enumerations and WLAN extension type 192.
- Collect vendor-side captures, DTLS parameters and before/after configuration.
- Once the control plane is complete, connect it to the Windows backend and the
  web interface.

## Scope and licence

The MIT licence covers the original research documents, scripts and offline
protocol implementations in this repository. Vendor firmware, programs,
drivers, certificates and private keys are not part of it and keep their own
terms. This is independent interoperability research, not affiliated with
TP-LINK.
