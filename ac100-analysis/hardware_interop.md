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

The AP does take part in the cookie exchange: recorded from a link that carries
both directions, it answers the HelloVerifyRequest with a second ClientHello
carrying the 16-byte cookie, exactly as the table above. The earlier "the AP
never sends the second ClientHello" reading came from a controller that was not
seen as the AC at all; see
[the MAC address is the discriminator](#the-mac-address-is-the-discriminator).

One observation from the retry side still holds: with the vendor AC gone, an AP
keeps sending Discovery every 5 to 15 s and every one of them can be answered,
but it opens DTLS rarely. `/bin/dms` carries an `/capwap/capwap/ac_info` flash
path and messages such as `store RE ... join request` and `RE <mac> allowed
join`, so the WTP remembers what it tried.


## The MAC address is the discriminator

The handshake stopped at the HelloVerifyRequest for a reason that is not in the
DTLS bytes at all. Comparing what the controller sent with what the vendor AC
sends, byte for byte, leaves only random values apart:

```
vendor HVR: 01000000 16feff 0000 000000000000 001f | 03 000013 0000 000000 000013 feff 10 <cookie>
ours:       01000000 16feff 0000 000000000000 001f | 03 000013 0000 000000 000013 feff 10 <cookie>
```

Same record header, same epoch and sequence, same handshake type, same 16-byte
cookie length, same datagram size (48 bytes). `strace` and an `iptables -t
mangle` log showed the datagram leaving the host as `SRC=192.168.99.253
SPT=5246` to the AP's port. The AP answered nothing and, exactly 30.0 s later,
sent the warning `close_notify` — a timeout, not a rejection.

The one thing that differed was the Ethernet source address. A/B run, same
controller build, same replayed Discovery Response, one AP per variant:

| AP | Source MAC of the HelloVerifyRequest | Result |
| --- | --- | --- |
| `74:39:89:ff:b8:ca` | the host's MAC | silence, `close_notify` after 30.0 s |
| `74:39:89:ff:c1:ac` | the AC's MAC `24:5a:5f:46:d4:df` | second ClientHello with the cookie |

So the AP's CyaSSL client only accepts a HelloVerifyRequest that arrives from
the MAC address it has for the AC. With the AC's identity in place, the whole
handshake completes:

```
AP   ClientHello, no cookie
AC   HelloVerifyRequest
AP   ClientHello, 16-byte cookie
AC   ServerHello, Certificate, ServerHelloDone      (one datagram, 1014 bytes)
AP   ClientKeyExchange, ChangeCipherSpec, Finished   (287 bytes)
AC   ChangeCipherSpec, Finished                      (95 bytes)
```

For a stand-in AC this means it has to answer as the AC at layer 2, not just at
layer 3. In this lab a `macvlan` in bridge mode on the LAN bridge carries the
AC's MAC and address, and the controller binds its socket to that interface
(`--bind-device`), which is what makes `SO_BINDTODEVICE` pick that MAC as the
source of every reply.

## The vendor's whole conversation, decrypted

The RSA key exchange means the AC firmware's own key opens the sessions it
negotiated. `tools/decode_capwap_session.py` takes a capture plus
`/etc/privkey.pem`, unwraps the ClientKeyExchange, derives the TLS 1.0 keys and
prints the CAPWAP conversation; `--templates` writes the AC's messages as JSON.

Two framing details make the decrypted stream readable:

- inside DTLS the vendor keeps the 8-byte CAPWAP header. The AC writes it with
  payload type clear (`00 10 43 00 ...`), the AP writes the same header with
  payload type DTLS (`01 10 43 00 ...`). `capwap.as_control()` clears that
  nibble before parsing, which is what makes the AP's Join Request readable;
- the per-message element length is the element bytes plus three, in both
  directions, exactly like the Discovery messages.

What the decrypted session shows for one join:

| Direction | Message | Elements |
| --- | --- | --- |
| AP → AC | Join Request, 712 bytes | 50, 28, 38, 39, 30, 45, 35, 41, 1048 ×2, 44, element 37 ×10 |
| AC → AP | Join Response, 268 bytes | 33 result, 4 name, 1 descriptor, 53, 30, 10, 1048 ×2, 50, 37 ×3, 5 |
| AP → AC | Configuration Status Request, 183 bytes | 4, 5 ×2, 31 ×2, 36, 48, 37 |
| AC → AP | Configuration Status Response, 381 bytes | 16, 40, 2, 37 ×2, 12, 37 |
| AP → AC | Change State Event Request | 33 |
| AC → AP | Change State Event Response | none (declared length 3) |
| AC → AP | 54 Configuration Update Requests | private types 5, 38, 42, 60, 71, 72, 85, 97, 98, 102, 111, 118, 131, 157, 159, 164 |

The SSIDs are **not** in that push. They arrive in the AP's Configuration Status
Request as element 37, private type 30, with two fixed 32-byte fields:

```
00 25 00 54 | 12345678 0000 001e | 00000001 00000002 | 01 "IOTWifi"+25 zero bytes | 02 "RoomWifi"+24 zero bytes
```

so the AP reports the WLAN list it already holds, and the AC's updates address
WLAN and radio identifiers. A brand-new SSID therefore has to be introduced with
the AC's private WLAN element, which is what `--ssid` builds from the AP's
parsers.

## Driving a real AP from this controller

With the AC's MAC, the replayed Discovery Response, the vendor identity and the
vendor's own configuration push (`--config-template`, recorded per AP with the
tool above), both APs walk the whole state machine and answer every step:

| Step | AP sends | Controller answers | AP's verdict |
| --- | --- | --- | --- |
| 1 | Join Request, 769 bytes of DTLS | Join Response: result code, descriptor, name | joins |
| 2 | Configuration Status Request | Configuration Status Response | accepted |
| 3 | Change State Event Request | Change State Event Response | reaches Run |
| 4 | Configuration Update Response | next recorded update, one per response | `result=0` |

The controller's own WLAN push (`--ssid`) is accepted the same way
(`result=0`), but an SSID that the AP did not already know does not appear in a
scan yet: the private radio elements the vendor sends before it are what bring a
BSS up, and reproducing those from the decrypted push is the remaining work.

Sending the AP's own private-30 list back at it, with WLAN 1 renamed to
`OpenAC-Lab`, is accepted with `result=0` and changes nothing on the air. So the
AP treats private 30 in the AC→AP direction as a no-op report shape, and the BSS
name has to arrive through whatever element builds the BSS in the first place.
Capturing that would need a WLAN write on the AC itself: the write API asks for
a different password envelope than the read path, and the AC's counter dropped
to `max_time: 5` after two failed logins, so the experiment was dropped rather
than risk locking the administrator account out of the device.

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

## Taking the AC's place on its own port (2026-12-10)

The relay above keeps the vendor AC in the loop. The stronger experiment takes
its identity outright: the AC's own link is brought down at the switch port it
is plugged into, a `macvlan` on the bridge carries the AC's MAC and IPv4
address, and this project's controller answers the APs. Two things about this
are worth writing down because both cost time:

- **The orphan window matters.** The AC's port is left down for 60-90 s before
  the controller starts. Without it the AP keeps retransmitting inside its old
  DTLS session, which the new listener cannot decrypt, and nothing progresses.
  During the window the AP sees a black hole, gives up and rediscovers.
- **An AP can be left wedged when the experiment ends.** If the vendor AC comes
  back while the AP still believes it has a session, the AC cannot answer
  (unknown session) and the AP will not re-handshake, so the AP sits there
  beaconing the stand-in's configuration with `link_status 2` and
  `online_time 0` on the AC. Bouncing the port the AC is attached to for ~30 s
  clears it: the AP gives up, rediscovers and re-adopts. Both APs recovered this
  way, returning to channel 6 and 52 with their clients reconnecting, without a
  reboot.

The port bounce is done on the Proxmox host that the AC is plugged into
(`ip link set <port> down; sleep 35; ip link set <port> up`); the AC keeps its
own configuration while it is off the wire.

## ????, and how its configuration really reads

| | |
| --- | --- |
| AC config | `apmng_roam`, **`{"name": "roam"}`**, one global object -- not a table |
| Air | Configuration Update carrying element 37 / private 87 `CWVendorInfo_roaming_control`, 36 bytes |
| Status | **reproduced** for the configuration; the action is private 89/90 |

The AC's page (`/stok=<stok>/userrpm/apmng_roaming.htm`, under **AP?? ?
????**) reads with `{"method":"get","apmng_roam":{"name":"roam"}}` and writes
with

```json
{"method":"set","apmng_roam":{"roam":{
  "11k_switch":"on","11v_switch":"on","11r_switch":"on",
  "rssi_trigger_threshold_high_performance":"-65",
  "2g_roaming_threshold_type":["rssi"],"2g_rssi_trigger_threshold":"-75","2g_low_rssi_kick":"off",
  "5g_roaming_threshold_type":["rssi"],"5g_rssi_trigger_threshold":"-80","5g_low_rssi_kick":"off"}}}
```

Those ten fields are the whole writable surface. The object also returns
`roaming_dif`, `blacklist_restrict_time`, `stats_interval` and the rate
thresholds, which the page never writes.

Probing was what made this look impossible: a table name the AC does not know
comes back as `{"<name>": [], "count": {"<name>": 0}}`, indistinguishable from
an empty table, and roaming is not a table at all.

The block that reaches the APs is the same 36 bytes on every AP in four separate
captures, and each value in it matches the live settings:

```
01 01 01 | 01 bf 00 b0 14 00 0a | 01 bf 00 ab 14 00 0a | 01 08 02 02 | 00 * 15
k  v  r |  . -65 . -80 20 . 10 |  . -65 . -85 20 . 10 |  .  8  2  . |
```

That is 11k/v/r on, the high-performance roaming trigger of -65 dBm for both
bands, the 2.4 GHz admission floor of -80 dBm and the 5 GHz one of -85 dBm, rate
triggers of 20 Mbps against low-rate floors of 10 Mbps, a hysteresis of 8 dB and
a two-minute blacklist.

Every byte was then confirmed by a second capture. The AC was set to 11k off,
11r off, a -66 dBm trigger and **both kick switches on**, one AP was rebooted so
that a decryptable handshake landed in the capture, and the block that AP
received was

```
00 01 00 01 be 01 b0 14 00 0a | 01 be 01 ab 14 00 0a | 01 08 02 02 | 00 * 15
```

exactly six bytes away from the first: offsets 0 and 2 fall to zero (11k, 11r),
offsets 4 and 11 become `be` (-66 dBm), and offsets 5 and 12 rise to one. Those
two sit where a byte is otherwise constant, so they are the 2.4 GHz and 5 GHz
weak-signal kick switches. A reboot is the only way to make an AP re-handshake:
a hundred-second link black hole changed nothing in a capture, because the AP
keeps its DTLS session across it.

The runtime values an AP holds come from its last adoption, and a roaming change
on the AC pushes nothing, so after an experiment the AP has to be rebooted once
more after the settings are restored, or it keeps the experimental ones.

Changing a roaming value does **not** push anything: a capture taken while the
trigger was moved from -65 to -66 shows only the ten-second heartbeats and the
usual event responses. Roaming is an AC-side decision -- the AP is only told
something when a client is actually steered, which arrives as private 89
`CWVendorInfo_roaming_result` (client MAC, target) and private 90
`sta_deauth_implicitly_res_info`.

`tools/ac_wlan.py roam` reads the settings and `--set field=value` writes one;
`--roam` on the controller pushes the block.

## Load balancing and band steering

`apmng_balance` is a global object read as `{"name": "settings"}` and it is on
this AC, disabled but configured: `usr_threshold` 20 clients per radio,
`rssi_threshold` -75 dBm, `dif_threshold` 4, `max_fail_num` 3, `mode` `session`.
The 无线网络模式 page reads `{"name": "wireless_network_mode"}` from the same
`apmng_roam` namespace, and its `cur_wireless_network_mode` (1, 高性能) is what
selects the -65 dBm roaming trigger in the private 87 block, not the per-band
`2g_rssi_trigger_threshold`.

What is **not** known is what either feature sends to an AP. `enable` is off, so
capturing the load-balancing action means turning it on and pushing a client
across `usr_threshold` — and `apmng_band_navigation` answers empty, so its
request shape has only been read from the page's string table.

`tools/ac_wlan.py balance` prints the load-balancing settings and the effective
network mode.

## What a real roam looks like on the wire

A phone was walked back and forth between the two APs while a capture that
already contained an AP's handshake was running. The AC's side of the
conversation, in order, is short and completely decodable:

| message | private | payload |
| --- | --- | --- |
| AP -> AC, WTP Event | 2 `sta_asso_req_info` | `02 01 e2f1e10b5242 ffffffd6 00000002 2000` (band 2, RSSI -42) |
| AC -> AP, WTP Event Response | 4 `sta_auth_info` | `02 01 e2f1e10b5242 0000?02 2000` (accepted) |
| AC -> AP, Configuration Update | 89 `roaming_result` | `0002 00000001 00000002 <AP that lost it> <AP that gained it> <client MAC> 03 ? 01 010201 <target 5 GHz radio> 34` |
| AC -> AP, Configuration Update | 90 `sta_deauth_implicitly_res_info` | `02 06 e2f1e10b5242` |

The phone moved on its own, at a good signal, so nothing was *steered*: private
89 is the AC's record of the move, sent to the AP the client left, and private 90
is the instruction to drop the stale session. Both are now decoded by
`openac_research/clients.py`, which also folds them into its client table ? a
roam moves the record to the new AP and remembers where it came from, and the
implicit deauthentication removes it.

Also confirmed by the same capture: private 2 has two shapes. Earlier captures
start with the client MAC; this AP, after its reboot, prefixed a two-byte
`(band, 1)` header. The decoder only strips it when what follows is a plausible
RSSI, so a client MAC whose first bytes look like a band is left alone.

## What an ADD_WLAN is acknowledged with, and what it does not do (2026-12-10)

Two services were pushed from this project's own encoder - one WPA2-PSK, one
open on VLAN 20 - to two real APs, after the system configuration, the
per-radio blocks and the roaming block. Each ADD_WLAN (vendor message type
`0x33DD01`) was answered by `0x33DD02` carrying **the same sequence id** and
result code 0:

    AC->AP 3398913  seq 28   std 1024/29  99/26      (WPA2-PSK service)
    AP->AC 3398914  seq 28   private 31/108  std 33/4 (result 0)
    AC->AP 3398913  seq 29   std 1024/31             (open service)
    AP->AC 3398914  seq 29   private 31/6    std 33/4 (result 0)

So the AP parses and accepts them. It nevertheless keeps reporting its own two
services: private 30 `wlan_list`, AP to AC, still reads `IOTWifi` and `RoomWifi`,
and a scan of the air shows no new BSSID. An ADD_WLAN is acknowledged and cached;
it does not bring a BSS up.

The earlier success - an AP broadcasting a service this project created - came
from replaying the vendor's recorded Configuration Updates, whose contents are
replayed rather than understood. With our own sequence, which contains the same
24 system payloads, the same per-radio bytes and the same roaming block, it does
not happen. The gate is therefore neither the ADD_WLAN's own bytes (they match
the vendor's structure, including the `0x12345678 / 99 / 99` wrapper) nor the
radio block. Something the vendor's sequence carries that we replay without
understanding is required, and private 42 `portal_syn_info` - the largest payload
in an adoption, 1034 bytes, with no plaintext SSID anywhere in it - is the first
candidate.

Until that is identified, treat "our encoder can broadcast a new SSID" as true
only on top of the recorded vendor sequence.

## What a live service add actually carries

The vendor AC was watched while a service was created through its own web API,
so the capture shows exactly what makes a new SSID appear. A port bounce was not
enough to get a decryptable session: the AP resumed the DTLS session it already
had, and a capture without the handshake is unreadable. Restarting the AC - via
`{"method":"do","system":{"reboot":null}}`, which answers `wait_time 65` - forces
both APs to re-handshake, and the whole adoption is then legible.

Adding one open service (`Probe-Open`, serv 2) and one WPA2 service
(`Probe-WPA`, serv 3) produced, per AP, exactly this - and the SSIDs were on the
air within seconds:

    AC->AP 0x33DD01  element 1024 (radio, wlan, SSID) + private 99 (service parameters)
    AC->AP 0x0000007 private 69  `01 00000000 00000000 <radio> <wlan>`
    AC->AP 0x0000007 private 192 `<radio> 000000 08 <wlan> 000000 03020100`  (keyed only)

in that order, once per radio, radio 1 first. Removing a service is
`0x33DD01` with element 1027 `<radio> <wlan>` instead, once per radio. Neither
private type is in the 24-payload adoption set, so a controller that only sends
ADD_WLAN repeats the earlier failure: the AP answers result 0 and no BSS appears.

Replaying that sequence ourselves is byte-exact: element 1024 and private 99 now
match the vendor capture for both an open and a keyed service, private 69 and 192
are generated per service, and the AP answers every ADD_WLAN with 0x33DD02 and
result 0 (the ack carries private 37 plus the result code, and the controller
records it as `wlan_ack`).

It still does not bring the BSS up. The remaining difference is visible when the
two adoptions are put side by side: the vendor's Configuration Status Response
echoes a dozen elements (`16, 40, 2, private 118, private 61, 12, private 38`)
where ours carries only the result code, and the vendor then sends private 42
`portal_syn_info` far more often than we do. The next step is to rebuild that
response from the AP's own Configuration Status Request rather than answering it
with a bare result code.

The ADD_WLAN ack is the one signal worth trusting: it says the AP parsed the
service, not that it is broadcasting it.

## The service list works, once the configuration sequence is right

The blocker was never the ADD_WLAN. It was the sequence in front of it. Two bugs
sat in the same place:

1. `configuration_update()` joins a *sequence* of elements. The per-service
   follow-ups passed a bare `bytes`, which Python iterates as octets, and
   `bytes(octet)` is that many zero bytes. Every private 69 and private 192
   therefore went out as a single 423-byte configuration update full of empty
   type-0 elements. The AP answered result 0 to those, which is why the failure
   looked like a refusal rather than a corruption.
2. Even fixed, the generated adoption sequence is not the vendor's. Replaying the
   captured one - 65 Configuration Updates, element 30 and 54 first, five copies
   of private 118, element 12 and 23 inside the fifth payload, private 42
   repeated twenty-odd times, private 87, private 131, private 102 twice - and
   then adding a service works.

The proof, on the real hardware, in one run:

    --system-push --exact-sequence --wlan-id 5 \
    --wlan OpenAC-Lab:secret123:1 --wlan OpenAC-Guest::0

    SSID OpenAC-Lab    WPA2-Personal CCMP  BSSID 76:39:89:ff:c1:ad  5 GHz ch 52
    SSID OpenAC-Guest  Open               BSSID 76:39:89:00:c1:ad  5 GHz ch 52

Both BSSIDs are derived from AP 74:39:89:ff:c1:ac, and neither SSID was ever
configured on the vendor AC, so the AP is broadcasting services this project
created.

What the capture shows about where the services are added: the 0x33DD01 for the
vendor's own two services comes at sequence 56 and 58, that is, after all 65
Configuration Updates, not before them. The generated sequence put the services
in the middle; the recorded one puts them last, and only the recorded one works.

## Two bisect results

Dropping the first Configuration Update - element 30 and element 54, where
element 30 is the IEEE 802.11 WLAN list - changes nothing: the services still
appear. So the WLAN list is not what gates a service add.

Removing a service with element 1027 inside a 0x33DD01 does not work, even on
top of the sequence that makes adding work. The AP answers result 0 and
`IOTWifi` stays on 74:39:89:ff:b8:ca and 74:39:89:ff:c1:ac. Adding is
incremental; deleting is not, and the next thing to try is the authoritative
element-30 list rather than a per-service delete.

## All three encryption modes reach the air

One run, three services, each with a different `encryption` value, on top of the
recorded configuration sequence:

    --wlan-id 5 --wlan OpenAC-WPA3:secret12345:4 \
                 --wlan OpenAC-Lab:secret123:1 \
                 --wlan OpenAC-Guest::0

    OpenAC-WPA3   WPA3-Personal  CCMP  76:39:89:02:b8:cb  5 GHz ch 52
    OpenAC-Lab    WPA2-Personal  CCMP  76:39:89:03:b8:cb  5 GHz ch 52
    OpenAC-Guest  Open           none  76:39:89:04:b8:cb  5 GHz ch 52

The fourth octet of each BSSID carries the service id, so the AP is deriving one
BSS per service id and the mapping is unambiguous. Encryption 0, 1 and 4 therefore
mean open, WPA2-PSK and WPA2/WPA3-SAE, confirmed by what the client sees rather
than by what the AC's page says.

## Hidden SSID, bandwidth control, and where VLAN is not

Three variants were created on the vendor AC through its own JSON API and the
resulting ADD_WLAN and follow-ups compared with a plain service:

* **Hidden.** `ssidbrd=0` changes exactly one byte - the last of the five flag
  bytes of element 1024, 1 -> 0. Everything else is identical. Ours now matches
  the capture byte for byte, and on the air the service appears with an empty
  SSID and BSSID `76:39:89:02:c1:ad`, which is our BSS.
* **Bandwidth control.** `bw_ctrl_enable=1, up_limit=5000, down_limit=2000`
  changes private 69 only: `02 00001388 000007d0 <radio> <wlan>`. So the first
  byte is 1 when the control is off and 2 when it is on, and the two 32-bit
  values are the uplink and downlink limits in kbps. Ours matches for both the
  off form (`01 00000000 00000000 01 01`) and the limited form.
* **VLAN 20.** `default_bind_vlan=20` changes *nothing* in the service messages:
  element 1024 and private 99 are byte-identical to a service on VLAN 0. The
  per-service VLAN therefore travels somewhere else - private 42 or the VLAN
  pool - and is not something ADD_WLAN carries. Writing it into element 1024 or
  private 99, as a guess, would be wrong.

Also captured: private 65, which the element table calls `ap config checksum`,
changes on every service change. Four distinct values were seen for four
configuration states. It is not the MD5 of the element stream, the payloads, or
any prefix of either that was tried; the values are on record in
`features.pcap` if a later attempt wants them.

## Radio tuning from the AC's own RRM settings

The ???? page reads one global object, `apmng_rrm` named `settings`:

    chnl_enable on    chnl_2g_set [1, 6, 11]
    bw_2g 20M         chnl_5g1_set [36, 44, 149, 157]
    bw_5g 40M         chnl_5g2_set [149, 157]
    pwr_enable off    pwr_min_pwr 10   pwr_max_pwr 50   pwr_threshold -65
    autorrm_enable off   autorrm_date eve   autorrm_time 00:00:00

`tuning.py` turns that object into the per-radio block, and the result was
checked on the air: with `--rrm` fed the object above, both APs moved from
channel 6 to channel 1 on 2.4 GHz and from channel 52 to channel 36 on 5 GHz,
which are exactly the first entries of their candidate lists. So the vendor's
own tuning configuration can drive this AC.

Two facts worth keeping:

* `bw_2g` and `bw_5g` do not appear as a code in the radio block. Element 1028's
  bandwidth selector is 2 - the form's "automatic" - in every capture of both
  bands. A width in MHz must not be written there.
* The vendor's own AP sits on channel 52, which is in neither 5 GHz candidate
  list, so its tuning was not what placed it there.

## Multicast settings exist, and are never pushed to these APs

The multicast pages live under AP?? and their configuration is
`apmng_wserv` named `igmp_settings`:

    igmp_snooping_enable on     igmp_drop_unknown 0
    igmp_2g_rate 1              igmp_5g_rate 6
    igmp_query_interval 60      igmp_max_resp_time 10

It is writable - 2.4 GHz 11 Mbps, 5 GHz 12 Mbps, an interval of 120 and a
response time of 20 are all accepted, while 24 Mbps, 180 and 30 are refused with
-40209 - but changing it sends **no CAPWAP message at all**, and a reboot with
the changed values sends none either. The page itself explains why: it displays
"???????????AP??" (APs that do not support multicast optimisation
were detected). These TL-7AP5100HC units are not multicast-capable, so there is
nothing for the AC to configure.

Neither set of changes survives a reboot: the AC keeps them in its running
configuration until the page's ???? (save configuration) is used, which is a
separate call this project has not recorded yet.

## The AP's own service list carries what we created

Private 30, AP to AC, is the service list the AP really holds. After the run
that created three services it reads, one 33-byte entry per radio and service:

    radio 1  IOTWifi, OpenAC-WPA3, OpenAC-Lab, OpenAC-Guest
    radio 2  RoomWifi, OpenAC-WPA3, OpenAC-Lab, OpenAC-Guest

Eight entries, header `00000001 00000008`. So the AP is not merely acknowledging
the ADD_WLANs - it holds the services, and the earlier reading that it "kept
reporting its own two services" was taken before the follow-up messages were
being encoded correctly.

## Saving the configuration

The ???? button sends `{"method":"do","system":{"save_cfg":null}}` and then
polls `{"method":"get","system":{"name":"save_cfg_status"}}` until `progress`
reaches 100. Without it every change lives only in the running configuration and
a reboot discards it, which invalidated two earlier capture experiments: the
settings were reverted before the AC ever pushed them.

`ac_api.save_config()` reproduces it, and the proof is a round trip: set the
multicast rates to 11 and 12 Mbps, save, reboot, and they are still 11 and 12.

## Terminal identification produces nothing here

The client table carries `brand` and `operating_system` per client, and all
twenty-two clients on this AC show `---` for both. Nothing is identified, so
there is no vendor behaviour to reproduce and no evidence about which field
would carry it. A plausible reason - not a checked one - is that the AC runs in
bridge mode and never sees DHCP, which is the usual source of a fingerprint.

What the AP does report about clients, all now readable because the AP-to-AC
direction decrypts:

    private 2    association: MAC, RSSI (ffffffd1 is -47), band
    private 3    deassociation: MAC
    private 31   station list, 6 to 102 bytes, bare MACs
    private 73   101 bytes, per-client record naming a radio interface
    private 77   client address: MAC plus IPv4 or IPv6
    private 81   253 bytes, AP model and firmware
    private 82   194 bytes, per-client statistics

## The client table, from the AP's own batch

Private 82 carries the AP's whole client table in one element: a four-byte count
then a fixed 38-byte record per client. Over nineteen records the stride is
exactly 38.0, and each record starts with the client MAC, carries the band at
offset 6 (1 for 2.4 GHz, 2 for 5 GHz) and the RSSI as a signed byte at offset
10. Those three fields match the vendor AC's own client table - -69 for
52:69:22:64:9b:40 and -44 for 34:b7:da:97:8e:5c - so they are settled; the rest
of the record is kept as bytes because nothing is confirmed about it.

Replaying one capture's AP-to-AC messages through the controller now tracks
twenty-four clients with their AP, band and RSSI, which is the first time the
client list could be checked against a recording rather than against a live AP.

Two header details were needed for that. The AP's inner CAPWAP header says DTLS
in its type bit even after decryption, so a trusted message has to be restored
with `as_control` before it can be parsed; and the direction of an encrypted
record is now decided by which key authenticates it.

## Deleting a service does work - on the recorded sequence

The earlier note that element 1027 has no effect was measured on the *generated*
configuration sequence, which does not take effect for adds either. On top of the
recorded sequence the delete works: `--wlan-remove 1:1` removes `IOTWifi` from the
air, its two BSSIDs disappear from a scan and `RoomWifi` stays.

Three runs, same script, same acks:

    --wlan-remove 1:1 --post-checksum <16 bytes>   IOTWifi gone
    --wlan-remove 1:1                              IOTWifi gone
    --wlan-remove 2:2                              RoomWifi still on the air

So the trailing private 65 the vendor sends after a batch of removals is not what
commits the change - with it and without it the result is the same - and the
differentiator is the radio: a removal on radio 1 takes effect, a removal on
radio 2 does not. All three runs got `result 0` with no element echo, so the ack
does not distinguish them either. `--post-checksum` is kept because its bytes are
an exact match for the vendor's message, but it is not required.

Operational note: after our AC deletes a service, the vendor AC does not put it
back. Its own config checksum still matches what it last pushed, so it pushes
nothing, and rebooting it changes nothing either. Recreating the service on the
vendor AC - delete and add again - is what restores it.

## 802.1X: the mode is known, the add is not accepted yet

The wireless service page's own HTML settles the encoding: fields for the shared
key carry the class `sec_wpa_psk`, fields for the RADIUS server carry `sec_wpa`,
and the page's own script compares `encryption` against `"2"` when it warns that a
service is using WPA/WPA2-Enterprise. So enterprise is `encryption = 2` with
`radius_ip`, `radius_port`, `radius_acct_port` and `radius_pwd`, in place of a key.

Creating such a service is refused, twice:

    bare payload, encryption 2            -55302
    a known-good service dict, retargeted
    to encryption 2 with the RADIUS fields -55859

Two different codes means the request got further the second time, so the shape is
close and something else is missing. The likely prerequisite is a configured
authentication server - the ????? page - and that object has not been found
yet: `apmng_radius`, `apmng_authsrv`, `portal`, `apmng_portal` and `apmng_auth`
all answer with empty lists, which is what this AC returns for a name it does not
have. Finding it needs the page recorded in a browser, the way `apmng_rrm` and
`apmng_wserv.igmp_settings` were.

## Page paths, for the pages whose objects are still unknown

The menu builds its links after the page's own script runs, so a plain fetch of
`/` returns none of them. Reading the anchors from a logged-in browser does give
the real paths, and these are the authentication ones:

    userrpm/sessmngr.htm             ????
    userrpm/nonsense.htm             ???????
    userrpm/multi_portal.htm         ????
    userrpm/cloud_portal.htm         ???
    userrpm/remote_portal.htm        ?? Portal
    userrpm/cmcc_portal.htm          CMCC Portal
    userrpm/free_strategy.htm        ?????
    userrpm/portal_para.htm          ????
    userrpm/8021xauth.htm            802.1X ??
    userrpm/mac_auth.htm             MAC ??
    userrpm/auth_server_group.htm    ?????
    userrpm/radius.htm               Radius ???
    userrpm/ucl_auth.htm             ???

Each of those pages is a thin shell: the request it makes lives in the global
framework script, not in the page's own HTML, so grepping the page - the trick
that found `apmng_rrm.settings` and `apmng_wserv.igmp_settings` - does not work
for them. They have to be recorded live, with the page open and its requests
captured, which is how the IGMP object was found.

The browser session on this AC expires within minutes, so a recording session has
to log in and reach the page in one go.

## The authentication server page, opened

The ????? page reads `authentication` table `radius_list`, and it is fully
usable through the API: a server can be created, read back and deleted, which is
what `ac_api.radius_servers()`, `add_radius_server()` and
`delete_radius_servers()` do. One field is worth pointing out because filling the
form by hand misses it: `server_addr` is a textarea, not an input.

The fields are `server_name`, `server_addr`, `auth_port` (1812), `account_port`
(0), `share_key`, `retry_count` (3), `retry_interval` (3), `nas_identifier`,
`nas_ip` and `radius_auth_type` (PAP); the read adds `reference` and `entry_id`.

## 802.1X: the security selector, and where the add stops

The wireless service page's selector has four options, read from its own script:

    0  the security is off
    1  WPA-PSK / WPA2-PSK
    2  WPA / WPA2        (enterprise; the page warns about 802.1X when it changes)
    4  WPA2-PSK / WPA3-SAE

Each field carries the class of the mode it belongs to, which says exactly what
the page sends: `auth`, `cipher` and `key_update_intv` are `sec_wpa_psk`, the
four `radius_*` fields are `sec_wpa`, and `key` is `sec_psk`. So an enterprise
service is `encryption = 2` with `radius_ip`, `radius_port`, `radius_acct_port`
and `radius_pwd`, and nothing else.

Creating one is still refused, and the error depends on the field set:

    the page's own payload, encryption 2                 -55302
    the same with `key` present (even empty)             -55859
    the same with `key` absent                           -40209
    thirty-two combinations of the optional fields       all refused

A RADIUS server exists on the AC while these were tried, so the server is not
the missing piece. Building the payload from the *read* view instead of the
page's field set is a known trap - that view carries `central_forward_switch` as
the string `nil`, which the validator rejects - and it was avoided here. What is
left is to record the page's own add request, with the selector set to 2, and
compare it field by field.

**Resolved in the next section**: the missing field was `key_update_intv`, and
`wlan_service_payload()` now builds the enterprise payload so that
`ac_wlan.py add NAME --ent SHARED_KEY --radius IP[:PORT[:ACCT]]` works against
the real AC - created, read back with `encryption 2` and the server fields
present, then deleted.

## 802.1X works: an enterprise service reaches the air

The refusal was one field. Private 99's enterprise mode is `encryption = 2` with
the four RADIUS fields, and the AC also insists on `key_update_intv` - which
belongs to the shared-key modes and looks like it should be omitted. With it the
add is accepted; without it the codes are -55302 or -55859 depending on whether
`key` is present. Thirty-two combinations failed before that field was found, so
the note is worth having: **key_update_intv is always sent, whatever the mode**.

The captured body for radio 1, service 2, server 192.168.99.9:1812, key
`radpass`:

    01 02 0000 0064 03 00 02 03 02 00015180
    01 c0a86309  01 c0a86309  01 c0a86309
    0714 0000 0000
    0007 "radpass"

that is radio, service, VLAN, the fixed 0064 03 00 run, mode, auth, cipher, the
key update interval, then three copies of `family + address` (the capture repeats
the one server three times), three 16-bit ports - 1812, 0 and 0 - and the shared
key with its length. This project's encoder reproduces all 55 bytes exactly,
including the element header.

On the air, with `--radius 192.168.99.9:1812:0 --wlan Probe-Ent:radpass:2`:

    Probe-Ent    WPA2-Enterprise  CCMP  76:39:89:02:c1:ad
    OpenAC-Lab   WPA2-Personal    CCMP  76:39:89:03:b8:cb

So the four security modes the AC offers - open, WPA-PSK/WPA2-PSK, WPA/WPA2
enterprise and WPA2-PSK/WPA3-SAE - are all reproduced and all checked by what a
client sees.

## The two authentication lists, and the portal's global object

Both were found the same way - a request the page itself makes, read from the
browser with the page open.

**MAC authentication** is `authentication` table `userlist` filtered by
`user_type = mac_user`. One trap: the address has to be *sent* in `mac`. A row
created with the address only in `username` reads back empty, while the stored
row shows it in `username` and `password` and leaves `mac` blank, which makes the
wrong field look right.

**Portal** settings are `authentication` name `portal_para` for the read, but the
object it holds is named `portal` and that is the key a write needs. Writing with
`portal_para` is refused with -55852; writing `portal` with just the writable
fields is accepted. The fields are the two portal ports (8080 and 10443), the
HTTPS and SSO switches with the SSO type, the idle and escape timers, the CMCC
ports and the redirect field list.

`ac_api.auth_users()`, `add_mac_user()`, `delete_auth_users()`,
`portal_settings()` and `set_portal_settings()` drive both.

## Band steering is a decision the AC makes, like roaming

The ???? page reads `apmng_band_navigation` name `settings`:

    enable on    5g_threshold 20    dif_threshold 4    max_fail_num 10

The load-balancing page uses the same vocabulary in its own object - `usr_threshold`,
`rssi_threshold`, `dif_threshold`, `max_fail_num`, `mode` - so the two pages look
alike but hold separate objects. Both describe decisions the AC makes about a
client, not bytes it sends to an AP: nothing about either appears in any capture,
the same way the roaming settings never do. A replacement therefore has to make
the decision itself, and the only visible effect would be a client moving between
bands.

`ac_api.band_navigation_settings()` and `set_band_navigation_settings()` read and
write it, round-tripped.

## An acknowledgement says the bytes arrived, not that a BSS changed

Every vendor WLAN message is answered on type `0x33DD02` with the sequence of the
request and a result word. Removing a service is sent as type `0x33DD01` carrying
element 1027 (`02 02` for radio 2, service 2), and both APs answer it with
`result 0`, sixty-nine times over a ten-minute run, exactly as they answer the
`01 01` removal that visibly took a BSS off the air. So the AP accepted the
removal on radio 2; whether the BSS stopped beaconing is a separate question, and
the earlier note that "removing from radio 2 does nothing" rested on an air scan
plus a lab log that counted pushes rather than SSIDs.

The closed loop belongs in the protocol: an AP reports what it is serving in
private 30, one (radio, SSID) pair per entry, and the controller now keeps that
list per AP and prints it with `--report`. In the last three runs at the bench
the APs did not send private 30 at all, so the list stayed empty - the report
itself became the finding. Whatever makes an AP volunteer that list is still
unknown, and until it is known the only honest check on a push is an air scan.

## Load balancing writes the same way band steering does

`apmng_balance` name `settings` takes the six fields the page writes (`enable`,
`mode`, `usr_threshold`, `rssi_threshold`, `dif_threshold`, `max_fail_num`) and
ignores nothing else, so `set_balance_settings()` sends exactly those and leaves
the read-only extras alone. Round-tripped at the bench: `usr_threshold` 20 -> 21,
read back as 21, then set back to 20. Nothing was saved, so a reboot would have
undone it anyway - the point of the exercise was the shape of the `set`, not the
value.

The same caution applies as to roaming: a `mode` of `session` means the AC
decides which clients may associate, and no capture has ever shown this
configuration travelling to an AP. A replacement has to make the decision; the
page is the whole interface to it.
