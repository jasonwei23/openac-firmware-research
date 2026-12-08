# TL-AC100 and TL-7AP5100HC on real hardware (2026-12-08)

This is the first hardware session for this repository. It was run on the
researcher's own controller and access points, and it answers three questions
that the static reports left open: what a real AP sends in Discovery, what the
vendor AC answers, and how far an independent AC gets with that AP.

Everything here is observation on a live device. It does not replace the static
evidence, and where the two disagree the disagreement is stated instead of being
smoothed over.

## Devices

| Device | Identity |
| --- | --- |
| AC | TL-AC100 v5.0, software 1.0.7 Build 260208 Rel.50128n |
| AP 0 | TL-7AP5100HC-PoE/DC EasyMesh V1.0, software 1.0.18, MAC `74:39:89:FF:xx:xx` |
| AP 1 | same model and software, MAC `74:39:89:FF:xx:xx` (the AP used below) |
| Management | `http://192.168.99.253/`, `admin` |

Both APs are wired to the same LAN as the management host, are managed by the AC
and report `status 2` (Run) in `apmng_set/ap_list`.

## Control of the AC without a browser

The web UI is a JavaScript client over one JSON endpoint. Reproduced with plain
HTTP:

1. `POST /` with `{"method":"do","user_management":{"get_encrypt_info":null}}`
   returns `encrypt_type` `["3"]`, the RSA public key, and a `nonce`.
2. `POST /` with
   `{"method":"do","login":{"username":"admin","password":<md5>, "encrypt_type":"3"}}`
   returns `stok` and `role`, where `<md5>` is `md5(password + ":" + nonce)`
   in lowercase hex (`su.js`, `loginAuthPwd`).
3. Every later call is `POST /stok=<stok>/ds` with a `{"method":...}` body:
   `get` with a `name`, or with `table` plus an optional `para`
   (`{"start":0,"end":100}`), `set`/`modify`/`add` with a `filter` and `para`,
   and `do` for actions (`apmng_status.ap_reboot`).

Nothing in this document needs write access except the two reversible settings
named where they appear.

Observed WLAN services (`apmng_wserv/wlan_serv`):

| SSID | encryption | auth | cipher | key update |
| --- | --- | --- | --- | --- |
| `IOTWifi` | 1 | 3 | 2 | 86400 |
| `RoomWifi` | 4 | 3 | 2 | 86400 |

## Security enumerations, from the AC's own editor

The WLAN service editor defines the numbers, read from the live page:

| Field | Values |
| --- | --- |
| security option (`encryption`) | 0 off, 1 WPA-PSK/WPA2-PSK, 2 WPA/WPA2, 4 WPA2-PSK/WPA3-SAE |
| `auth` | 1 WPA, 2 WPA2, 3 auto |
| `cipher` | 0 auto, 1 TKIP, 2 AES |

The working personal entry uses option 1 with `auth` 3 and `cipher` 2, which is
why `openac_research.ac` now defaults to `--auth-type 3 --enc-alg 2`. Whether
the controller copies these numbers into private 9/99 unchanged is still not
observed; only the controller-side meaning is established.

## What the AP sends

A TL-7AP5100HC that loses its AC broadcasts a 501-byte Discovery Request:

```
0010430000000000                      CAPWAP header, T=1, hlen=2
00000001 02 01e8 00                   control header: type 1, seq 2, length 0x01e8, flags 0
```

The declared element length is **488 for 485 element bytes**. That is the same
`element_bytes + 3` convention the vendor AC uses on its side, now confirmed on
the WTP side as well. A receiver that trusts the field reads three bytes past
the datagram; `capwap.decode_control` therefore accepts the skew only when it is
exactly `VENDOR_LENGTH_SKEW`, and the captured datagram (with the WTP MAC
replaced) is a test vector in `tests/test_capwap.py`.

Elements, in order:

| Type | Name | Length | Content |
| --- | --- | --- | --- |
| 20 | discovery type | 1 | `02`, DHCP-discovered AC |
| 38 | WTP board data | 42 | vendor `12345678`, board/serial strings, MAC |
| 39 | WTP descriptor | 52 | max radios, current radios, slot details, 802.11n/ac counters |
| 41 | frame tunnel mode | 1 | `0e` |
| 1048 | 802.11 WTP radio information | 5 | `01 00000000`, `02 00000000` |
| 44 | WTP MAC type | 1 | `00` |
| 37 | vendor specific | 14, 34, 263, 23 | vendor `12345678`, private types 4, 0x1a, 0x51, 0x76 |

The private 0x51 payload carries the model string `TL-7AP5100HC-PoE/DC` and the
EasyMesh suffix, which is how the AC identifies an unsupported model.

The AP retries Discovery with a new source port and gives up quickly: over one
window, requests at 0 s and every few seconds while unanswered, then silence for
minutes. When the AC answers, it stops.

## What the vendor AC answers

Clear text Discovery Response, 169 bytes, captured while the real AC's reply was
redirected to the capture host:

```
0010430000000000                      CAPWAP header
00000002 1c 009c 00                   type 2, seq 0x1c, length 0x009c (= 153 + 3), flags 0
```

| Type | Length | Content |
| --- | --- | --- |
| 37 | 22 | vendor `00000000`, private type 0x90, `000c 0200 0001 0101 0004 0000003f` |
| 4 | 8 | AC Name `TL-AC100` |
| 1 | 69 | AC Descriptor, 12 fixed bytes then two vendor sub-elements |
| 1048 | 5, 5 | `010000002f`, `020000003f` |
| 10 | 6 | `c0a801fd 0002`, i.e. 192.168.1.253 plus a two-byte trailer |
| 5 | 10 | priority `0x0054`, then `TL-AC100` and a NUL |

Two things here differ from RFC 5415 and matter for anyone replaying it:

- the AC Descriptor is 69 bytes, not the 12-byte fixed part; the extra vendor
  sub-elements carry the firmware string `1.1.7 Build 260208 Rel.50128` and the
  hardware string `TL-AC100 v5.0`;
- the CAPWAP Control IPv4 Address is 6 bytes and advertises **192.168.1.253**,
  not the address the response came from. The AP still connects back to the
  source address.

A response built to the RFC (AC Descriptor + AC Name + Control IPv4) is accepted
by the AP in the sense that it stops discovering, but the AP never starts DTLS.
With the vendor response replayed, it does. `openac_research.ac
--discovery-template FILE` exists for exactly this: answer Discovery with a
recorded vendor response, patching only the sequence number.

## Where an independent AC stops

With the replayed vendor Discovery Response and the vendor's own AC name, the AP
opens DTLS 1.0 to the controller:

```
ClientHello: feff, no cookie, no extensions, null compression,
             suites 0039 0033 0035 002f 0005 0004 000a
```

The controller selects `TLS_RSA_WITH_AES_128_CBC_SHA` (0x002f, offered) and sends
ServerHello, Certificate and ServerHelloDone with a self-signed 2048-bit
certificate whose CN is the AC name. The AP answers with a 19-byte datagram:

```
01000000 15 feff 0100 ...             alert, level 1, description 0 (close_notify)
```

`close_notify` is a warning-level, graceful shutdown, not `bad_certificate (42)`
or `unknown_ca (48)`. It was identical in both layouts:

| Flight layout | Result |
| --- | --- |
| three datagrams, one record each (matching `CWSendCallback`, which puts one record behind `01 00 00 00`) | `01 00` |
| one datagram holding all three records | `01 00` |

Afterwards the AP starts Discovery again from a new port, so it treats the
attempt as failed and not as a fatal protocol error. Repeated three times, same
outcome, both layouts, with the AC name set to `TL-AC100`.

What this rules out and what it leaves:

- **ruled out**: the Discovery Response content (the vendor bytes are replayed
  verbatim), the offered cipher suite (0x002f is in the AP's list), the DTLS
  version (both sides speak `fe ff`), the CAPWAP DTLS preamble, and the flight
  layout.
- **not established**: why the AP closes. The most economical explanation is
  that it reads the certificate and rejects the AC identity, and that its
  wrapper shuts the session down instead of raising a fatal TLS alert. A
  policy check outside TLS would look the same from here.

The next static step is therefore specific: extract the DTLS identity from the
AC rootfs (`TL-AC100 V5.0_1.0.7_Build_260208_Rel.50128n.bin`, SHA-256
`7a05d713…6020793`) and check how `/bin/dms` loads and verifies its trust store.
Presenting the vendor certificate with its key would settle the question in one
run; a pinned public key would mean an independent AC cannot adopt this AP
without the vendor's private key, which would be a result worth stating plainly.

## How the capture was taken

On a Linux host on the same L2 as the AC and the AP, for one AP only:

1. add the AC's address as a `/32` on a dummy interface, with
   `arp_ignore=1` so the host never answers ARP for it;
2. send unsolicited ARP replies so the AP resolves the AC address to the host
   MAC and the AC resolves that AP's address to the host MAC, refreshing them
   once a second;
3. drop the AC's replies by simply not forwarding them, and answer the AP from
   the controller with `SNAT` so the reply carries the AC's address;
4. revert everything after the window: corrective ARP for both peers, rule and
   address removed. The AP returns to the AC by itself, as observed twice.

The second AP stayed under the vendor AC the whole time and its clients were not
affected. Captures are not published: they contain the WLAN PSK material and the
devices' MAC addresses.
