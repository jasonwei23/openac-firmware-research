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

### The certificate is not the discriminator

The AC rootfs carries the controller's DTLS identity:

| File | Content |
| --- | --- |
| `/etc/privkey.pem` | PKCS#1 RSA 2048 private key |
| `/etc/cacert.pem` | matching self-signed certificate, subject `O=Default Company Ltd, L=Default City, C=XX`, valid 2015-01-22 to 2018-01-21, `sha1WithRSAEncryption`, serial `0xb14115939bac5222` |

The two moduli match, so this is a stock, **expired**, default-subject identity,
consistent with the AP's `CyaSSL_CTX_set_verify(ctx, 0, NULL)` (verify mode 0):
nothing checks it, and nothing needs to.

The controller can now present that identity verbatim
(`--private-key`/`--certificate`, PEM, PKCS#1 only). With the vendor certificate
and key in the flight, the AP answers `01 00` again, identically. So the AP's
decision is **not** based on the certificate, its subject, its validity or its
signature algorithm.

### What the AP's own binary says it uses`/bin/dms` keeps a symbol list, and the CyaSSL entry points it references are:

```
CyaSSLv23_client_method   CyaSSLv23_server_method   CyaSSL_connect    CyaSSL_accept
CyaSSL_CTX_new            CyaSSL_CTX_set_verify     CyaSSL_CTX_load_verify_buffer
CyaSSL_CTX_use_certificate_buffer   CyaSSL_CTX_use_PrivateKey_buffer
CyaSSL_set_fd   CyaSSL_set_using_nonblock   CyaSSL_dtls_set_peer
CyaSSL_read     CyaSSL_write    CyaSSL_recv    CyaSSL_send    CyaSSL_shutdown
CyaSSL_check_domain_name   CyaSSL_get_error   CyaSSL_pending
```

with log strings `before CyaSSL_set_using_nonblock!`, `ssl connect error,
err: %d`, `ssl connect timeout`, `ssl read time out!`, `sslConnect ok,
count=%d!`, `read server cert error!!` and `not DTLS packet`. A non-blocking
DTLS client with a bounded handshake window is consistent with a
`close_notify` on timeout, but the AP's own log would be needed to tell a
timeout from a parse failure; it was not collected.

What this rules out and what it leaves:

- **ruled out**: the Discovery Response content (the vendor bytes are replayed
  verbatim), the offered cipher suite (0x002f is in the AP's list), the DTLS
  version (both sides speak `fe ff`), the CAPWAP DTLS preamble, the flight
  layout, and the AC's certificate or key.
- **not established**: whether the AP gives up on a timeout or fails to parse
  the flight. Both would look like this from the wire.

### The cookie exchange, and what the AP does with it

Running GnuTLS as the server with the vendor certificate shows the exchange the
AP sees in production, message by message:

| Direction | Message | `message_seq` |
| --- | --- | --- |
| AP → AC | ClientHello, empty cookie | 0 |
| AC → AP | **HelloVerifyRequest** | 0 |
| AP → AC | ClientHello, 16-byte cookie | 1 |
| AC → AP | ServerHello | 1 |
| AC → AP | Certificate | 2 |
| AC → AP | ServerHelloDone | 3 |

Each side numbers its own messages from zero, so the ServerHello is 1 only
because the HelloVerifyRequest took 0. `dtls.DtlsServer` now runs the same
exchange, and the GnuTLS interop test still passes with it.

Against a real AP it changes nothing in the end: the AP answers the
HelloVerifyRequest with `01 00` and never sends the second ClientHello, so its
CyaSSL client does not take part in the cookie exchange at all. That is why the
first version, which answered the first ClientHello with a ServerHello straight
away, got further along the same path.

One further observation, from the retry side: with the vendor AC switched off an
AP keeps sending Discovery every 10 to 15 s, and every one of them can be
answered, but it opens DTLS only once per AC identity. Ten answered Discoveries
over four minutes produced no second handshake attempt. `/bin/dms` carries an
`/capwap/capwap/ac_info` flash path and messages such as `store RE ... join
request` and `RE <mac> allowed join`, so the WTP remembers what it tried;
iterating on flight variants therefore needs a fresh AP boot per variant.

The next step is therefore to record the vendor AC's own handshake flight and
diff it against ours. Two attempts to do that from a host on the same L2 failed
for a mechanical reason: an AP resolves the AC's address in the first
milliseconds after boot, so the handshake is finished before an ARP redirect can
take effect, and both directions of a bidirectional relay missed it. A mirror
port on the switch that carries the AC would record it directly; so would a
`dms` console log, which prints `sslConnect ok` or one of the errors above.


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
