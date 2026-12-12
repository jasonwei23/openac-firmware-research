# TL-AC100 and TL-7AP5100HC on real hardware

Everything here was observed on the researcher's own controller and access
points, mostly on 2026-12-08 to 2026-12-10. It records what a real AP sends, what
the vendor AC answers, and what an independent AC has to do to take its place.
Where a first reading of a capture turned out to be wrong, the correction is kept
only when it is itself a fact about the protocol - a trap worth knowing, not a
story worth telling.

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

Two shapes are worth knowing before probing anything. A global object is read
with `{"name": ...}` and written under the object's own name - the read for the
portal is `authentication name portal_para` but the write key is `portal`, and
writing `portal_para` is refused with -55852. A name the AC does not have comes
back as an empty list, which is indistinguishable from an empty table; that is
why several objects here looked absent until the page's own request was
recorded.

Observed WLAN services:

| SSID | encryption | auth | cipher | key update |
| --- | --- | --- | --- | --- |
| `IOTWifi` | 1 | 3 | 2 | 86400 |
| `RoomWifi` | 4 | 3 | 2 | 86400 |

## Security enumerations, from the AC's own editor

| Field | Values |
| --- | --- |
| security option (`encryption`) | 0 off, 1 WPA-PSK/WPA2-PSK, 2 WPA/WPA2, 4 WPA2-PSK/WPA3-SAE |
| `auth` | 1 WPA, 2 WPA2, 3 auto |
| `cipher` | 0 auto, 1 TKIP, 2 AES |

The working personal entry uses option 1 with `auth` 3 and `cipher` 2, which is
why `openac_research.ac` defaults to `--auth-type 3 --enc-alg 2`. The controller
copies these numbers into private 9/99 unchanged; the air-side proof is in "Four
security modes reach the air" below.

## What the AP sends

A TL-7AP5100HC that loses its AC broadcasts a 501-byte Discovery Request:

```
0010430000000000                      CAPWAP header, T=1, hlen=2
00000001 02 01e8 00                   control header: type 1, seq 2, length 0x01e8, flags 0
```

The declared element length is **488 for 485 element bytes**, the same
`element_bytes + 3` convention the vendor AC uses on its side. A receiver that
trusts the field reads three bytes past the datagram, so `capwap.decode_control`
accepts the skew only when it is exactly `VENDOR_LENGTH_SKEW`.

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

The AP retries Discovery with a new source port and gives up quickly: requests
at 0 s and every few seconds while unanswered, then silence for minutes. When
the AC answers, it stops.

## What the vendor AC answers

Clear text Discovery Response, 169 bytes:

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

Two things differ from RFC 5415 and matter for anyone replaying it:

- the AC Descriptor is 69 bytes, not the 12-byte fixed part; the extra vendor
  sub-elements carry the firmware string `1.1.7 Build 260208 Rel.50128` and the
  hardware string `TL-AC100 v5.0`;
- the CAPWAP Control IPv4 Address is 6 bytes and advertises **192.168.1.253**,
  not the address the response came from. The AP still connects back to the
  source address.

A response built to the RFC is accepted in the sense that the AP stops
discovering, but it never starts DTLS. With the vendor response replayed it does.
`openac_research.ac --discovery-template FILE` answers Discovery with a recorded
vendor response, patching only the sequence number.

## The AP only talks to the AC's MAC address

With the replayed Discovery Response and the vendor's own AC name, the AP opens
DTLS 1.0 with `ClientHello: feff, no cookie, no extensions`, suites
`0039 0033 0035 002f 0005 0004 000a`. A server that answers with ServerHello,
Certificate and ServerHelloDone - self-signed, or with the vendor identity
replayed verbatim - gets a 19-byte `01 00` (warning `close_notify`) and the AP
rediscovers from a new port. The vendor identity is a stock, expired,
default-subject RSA pair (`/etc/privkey.pem`, `/etc/cacert.pem`, valid 2015-01-22
to 2018-01-21), consistent with the AP's `CyaSSL_CTX_set_verify(ctx, 0, NULL)`:
nothing checks it. Replaying it changes nothing, so the certificate, its subject,
its validity and its signature algorithm are all ruled out.

The discriminator is layer 2. Same controller build, same replayed Discovery
Response, one AP per variant:

| Source MAC of the HelloVerifyRequest | Result |
| --- | --- |
| the host's MAC | silence, `close_notify` after 30.0 s |
| the AC's MAC `24:5a:5f:46:d4:df` | second ClientHello with the cookie |

The two datagrams were identical apart from the cookie: same record header,
epoch, sequence, handshake type, 16-byte cookie length and size. So the AP's
CyaSSL client only answers a HelloVerifyRequest that arrives from the MAC it has
for the AC. With that in place the whole handshake completes:

```
AP   ClientHello, no cookie
AC   HelloVerifyRequest
AP   ClientHello, 16-byte cookie
AC   ServerHello, Certificate, ServerHelloDone      (one datagram, 1014 bytes)
AP   ClientKeyExchange, ChangeCipherSpec, Finished   (287 bytes)
AC   ChangeCipherSpec, Finished                      (95 bytes)
```

Each side numbers its own handshake messages from zero, so ServerHello is
`message_seq` 1 only because the HelloVerifyRequest took 0. A stand-in AC
therefore has to answer as the AC at layer 2, not just at layer 3: a `macvlan` in
bridge mode carries the AC's MAC and address, and the controller binds its socket
to that interface (`--bind-device`), which makes `SO_BINDTODEVICE` pick that MAC
as the source of every reply.

## The vendor's whole conversation, decrypted

The RSA key exchange means the AC firmware's own key opens the sessions it
negotiated. `tools/decode_capwap_session.py` takes a capture plus
`/etc/privkey.pem`, unwraps the ClientKeyExchange, derives the TLS 1.0 keys and
prints the CAPWAP conversation; `--templates` writes the AC's messages as JSON.

Two framing details make the decrypted stream readable:

- inside DTLS the vendor keeps the 8-byte CAPWAP header. The AC writes it with
  payload type clear (`00 10 43 00 ...`), the AP writes the same header with
  payload type DTLS (`01 10 43 00 ...`). `capwap.as_control()` clears that
  nibble before parsing, and a trusted message has to be restored the same way
  before it can be read;
- the per-message element length is the element bytes plus three, in both
  directions, exactly like the Discovery messages.

The direction of an encrypted record is decided by which key authenticates it,
not by the socket it arrived on.

What one adoption contains:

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
WLAN and radio identifiers. A brand-new SSID is introduced with the AC's private
WLAN element, described under "What a service add carries".

## Driving a real AP from this controller

| Step | AP sends | Controller answers | AP's verdict |
| --- | --- | --- | --- |
| 1 | Join Request, 769 bytes of DTLS | Join Response: result code, descriptor, name | joins |
| 2 | Configuration Status Request | Configuration Status Response | accepted |
| 3 | Change State Event Request | Change State Event Response | reaches Run |
| 4 | Configuration Update Response | next recorded update, one per response | `result=0` |

### Taking the AC's place

The AC's own link is brought down at its switch port, a `macvlan` on the bridge
carries the AC's MAC and IPv4 address, and the controller answers the APs. Two
things cost time and are worth writing down:

- **The orphan window matters.** The AC's port is left down for 60-90 s before
  the controller starts. Without it the AP keeps retransmitting inside its old
  DTLS session, which the new listener cannot decrypt, and nothing progresses.
  During the window the AP sees a black hole, gives up and rediscovers.
- **An AP can be left wedged when the experiment ends.** If the vendor AC comes
  back while the AP still believes it has a session, the AC cannot answer
  (unknown session) and the AP will not re-handshake, so the AP sits there
  beaconing the stand-in's configuration with `link_status 2` and `online_time 0`
  on the AC. Bouncing the AP's uplink for 30-50 s clears it: the AP gives up,
  rediscovers and re-adopts, without a reboot.

The port bounce is done on the Proxmox host the AC is plugged into
(`ip link set <port> down; sleep 35; ip link set <port> up`); the AC keeps its
own configuration while it is off the wire.

An earlier, weaker experiment kept the vendor AC in the loop by answering the AP
from the controller with `SNAT` and suppressing the AC's replies. It shows the
same protocol from a different angle; the takeover above is what the project
uses, and the relay is not needed to reproduce anything here.

## What a service add carries

A capture of the vendor AC adding one open service (`Probe-Open`, serv 2) and one
WPA2 service (`Probe-WPA`, serv 3) shows, per AP, exactly this - and the SSIDs
were on the air within seconds:

```
AC->AP 0x33DD01  element 1024 (radio, wlan, SSID) + private 99 (service parameters)
AC->AP 0x0000007 private 69  `01 00000000 00000000 <radio> <wlan>`
AC->AP 0x0000007 private 192 `<radio> 000000 08 <wlan> 000000 03020100`  (keyed only)
```

in that order, once per radio, radio 1 first. Removing a service is `0x33DD01`
with element 1027 `<radio> <wlan>` instead, once per radio. Neither private type
is in the 24-payload adoption set, so a controller that only sends ADD_WLAN
repeats the failure: the AP answers result 0 and no BSS appears.

Element 1024 and private 99 match the vendor capture byte for byte for an open
and a keyed service; private 69 and 192 are generated per service.
`--hidden-ssid` changes exactly one byte, the last of the five flag bytes of
element 1024 (1 broadcasts, 0 hides). `bw_ctrl_enable=1, up_limit=5000,
down_limit=2000` changes private 69 only, to `02 00001388 000007d0 <radio>
<wlan>`: the first byte is 1 when the limit is off and 2 when it is on, and the
two 32-bit values are uplink and downlink in kbps. A per-service VLAN
(`default_bind_vlan=20`) changes *nothing* in these messages - element 1024 and
private 99 stay byte-identical to a service on VLAN 0 - so the VLAN travels
somewhere else, and writing it into either element would be a guess.

### The sequence in front of the add is what gates it

The add itself was never the problem. Two separate facts:

1. `configuration_update()` takes a *sequence* of elements. Passing a bare
   `bytes` makes Python iterate it as octets, and `bytes(octet)` is that many
   zero bytes, so every private 69 and 192 went out as one 423-byte update full
   of empty type-0 elements - which the AP answered with result 0. The function
   now rejects bare bytes.
2. The generated adoption sequence does not work; the recorded one does.
   Replaying 65 captured Configuration Updates - elements 30 and 54 first, five
   copies of private 118, elements 12 and 23 inside the fifth payload, private 42
   repeated twenty-odd times, private 87, private 131, private 102 twice - and
   then adding a service brings BSSes up. `--exact-sequence` is that replay, and
   it is a precondition rather than a convenience.

Where the services are added is part of it: the vendor's own `0x33DD01` for its
two services comes at sequence 56 and 58, that is after all 65 Configuration
Updates. The generated sequence put the services in the middle.

Dropping the first update (elements 30 and 54) changes nothing *on top of the
recorded sequence*, so it is not what gates a service there.

Comparing the generated set with the recorded one, payload by payload, leaves
four differences and three of them are now closed. The recorded adoption opens
with one Configuration Update carrying element 30 (the AC's own IPv4) and
element 54 (sixteen zero bytes); the vendor sends five mesh-control payloads
where the generated set had two, two channel lists where it had one, and it puts
the whole portal sync, the statistics block and the session blocks *before* the
per-service messages, while the generated set sent them afterwards. Those three
are fixed: `system_push.address_elements()` reproduces that first update byte for
byte, the push carries five 118s and two 102s, and every payload except the
first burst now lands in the burst before the services.

The fourth difference was the portal sync's per-client records: the recorded
adoption carries one for every client in the AC's table, 34 against our 7.
`--portal-sync` now sends one per client the AP itself reported, built from
`portal.encode_client()` which reproduces the captured 70-byte record byte for
byte, and it sends them *before* the services rather than after. A capture of
that run shows the result: 3 endpoint records, 1 flag, **25 client records for 24
MACs**, the 962 table and the 1034 table - the same shape and the same counts the
vendor sends.

It was still not enough: both APs took all 31 system updates, all 12 service
messages and all 48 portal records, acknowledged everything, and nothing appeared
on the air.

### The portal sync was in the way, not missing

The way out was to stop adding and start removing. `--drop-private 42` takes the
sequence that works and leaves one payload class out, and dropping every private
42 from it still brings a service up: the lab script scans from an interface on
the same segment every twenty seconds and saw the SSID four times.

So private 42 gates nothing, and the generated push - which carried its own 42
records, one per client plus the fixed shapes - was the thing keeping the BSS
down. With 42 out of the generated push, **a run that never replays a capture
brings the SSID up**: `--system-push --vendor-status --radio ... --wlan
OpenAC-Gen:secret123:1`, no `--exact-sequence`, and the scan finds `OpenAC-Gen`
on both bands of both APs within twenty seconds.

That closes the largest gap this project had. A stand-in AC can now configure an
AP from its own bytes, and `--exact-sequence` is no longer a precondition for
anything. Run again with the portal sync gone from the code rather than from the
command line, the same command brought `OpenAC-Gen` up on four BSSes - both bands
of both APs - and the scan found it from twenty seconds in and for the rest of
the run. Exactly which part of the portal sync the AP objected to - the
per-client records, the flag, the two tables, or the order they arrived in - is
not separated; the honest statement is that this project's 42 payloads break the
bring-up and the vendor's, in a capture, do not.

### What this means for the code

`PUSH` no longer carries private 42, `portal.py` keeps the decoders and builders
as data, and nothing in the running path sends it. `--drop-private` stays as a
laboratory tool: it is how the sequence that works was turned into a test.

### Private 65

The element table calls private 65 `ap config checksum`, and it changes with
every service change: four distinct values for four configuration states. It is
not the MD5 of the element stream, of the payloads, or of any prefix of either
that was tried.

A service **change** on an AP that already holds configuration takes effect with
or without it, which is what made it look optional for a day. An AP with an
empty configuration is a different story: nothing is applied until the AC sends
its own checksum at the end of the burst. See "A clean AP applies nothing until
the AC sends its own checksum".

`--post-checksum` is kept, and with `--system-push` it closes that burst the way
the vendor does.

## Removing a service

On top of the recorded sequence, removing a service works. `--wlan-remove 1:1`
takes `IOTWifi` off the air: its two BSSIDs disappear from a scan and `RoomWifi`
stays. The message is `0x33DD01` carrying element 1027, once per radio.

Every vendor WLAN message is answered on type `0x33DD02` with the sequence of the
request and a result word, and that is the limit of what an acknowledgement
proves. A removal on radio 2 (`02 02`) is acknowledged with `result 0`
sixty-nine times over a ten-minute run, exactly as the `01 01` removal that
visibly worked, so the AP accepted it; whether that BSS stopped beaconing has not
been re-checked on the air. "Removing from radio 2 does nothing" is not
established.

Operational note: after our AC deletes a service, the vendor AC does not put it
back. Its own config checksum still matches what it last pushed, so it pushes
nothing, and rebooting it changes nothing either. Recreating the service on the
vendor AC is what restores it.

## What the AP reports about the services it holds

Private 30, AP to AC, is the service list the AP really holds: header
`00000001 <count>`, then 33 bytes per radio and service (radio byte, 32-byte
SSID). After the run that created three services it read

```
radio 1  IOTWifi, OpenAC-WPA3, OpenAC-Lab, OpenAC-Guest
radio 2  RoomWifi, OpenAC-WPA3, OpenAC-Lab, OpenAC-Guest
```

so the AP was not merely acknowledging the ADD_WLANs, it held the services.

That report is the only closed loop the protocol offers on a push, and it is not
periodic: in three later sessions the APs never sent private 30 unprompted, so
`--report` printed an empty list each time. What makes an AP volunteer it is
unknown, and until it is known the honest check on a push is an air scan.

## Four security modes reach the air

One run, three services with different `encryption` values, on top of the
recorded sequence:

```
--wlan-id 5 --wlan OpenAC-WPA3:secret12345:4 \
             --wlan OpenAC-Lab:secret123:1 \
             --wlan OpenAC-Guest::0
```

```
OpenAC-WPA3   WPA3-Personal   CCMP  76:39:89:02:b8:cb  5 GHz ch 52
OpenAC-Lab    WPA2-Personal   CCMP  76:39:89:03:b8:cb  5 GHz ch 52
OpenAC-Guest  Open            none  76:39:89:04:b8:cb  5 GHz ch 52
```

The fourth octet of each BSSID carries the service id, so the AP derives one BSS
per service id. Encryption 0, 1 and 4 therefore mean open, WPA2-PSK and
WPA2/WPA3-SAE, confirmed by what a client sees rather than by what the page says.

### 802.1X

The security selector's fields carry the class of the mode they belong to, which
says what the page sends: `auth`, `cipher` and `key_update_intv` are
`sec_wpa_psk`, the four `radius_*` fields are `sec_wpa`, and `key` is `sec_psk`.
So an enterprise service is `encryption = 2` with `radius_ip`, `radius_port`,
`radius_acct_port` and `radius_pwd`.

The AC also insists on `key_update_intv`, which belongs to the shared-key modes
and looks like it should be omitted; without it the add fails with -55302 (key
absent) or -55859 (key present, even empty). **It is always sent, whatever the
mode.** With it the add is accepted, and the captured body for radio 1, service
2, server `192.168.99.9:1812`, key `radpass` is

```
01 02 0000 0064 03 00 02 03 02 00015180
01 c0a86309  01 c0a86309  01 c0a86309
0714 0000 0000
0007 "radpass"
```

that is radio, service, VLAN, the fixed `0064 03 00` run, mode, auth, cipher, the
key update interval, then three copies of `family + address` (the capture repeats
the one server three times), three 16-bit ports - 1812, 0 and 0 - and the shared
key with its length. This project's encoder reproduces that body exactly, byte
for byte. On the air, with
`--radius 192.168.99.9:1812:0 --wlan Probe-Ent:radpass:2`:

```
Probe-Ent    WPA2-Enterprise  CCMP  76:39:89:02:c1:ad
OpenAC-Lab   WPA2-Personal    CCMP  76:39:89:03:b8:cb
```

The RADIUS page reads `authentication` table `radius_list` and is fully usable
through the API: `ac_api.radius_servers()`, `add_radius_server()` and
`delete_radius_servers()`. One field is worth pointing out because filling the
form by hand misses it: `server_addr` is a textarea, not an input. The fields are
`server_name`, `server_addr`, `auth_port` (1812), `account_port` (0),
`share_key`, `retry_count` (3), `retry_interval` (3), `nas_identifier`, `nas_ip`
and `radius_auth_type` (PAP); the read adds `reference` and `entry_id`.

## The two authentication lists, and the portal's global object

Both were found the same way - a request the page itself makes, read from the
browser with the page open.

**MAC authentication** is `authentication` table `userlist` filtered by
`user_type = mac_user`. One trap: the address has to be *sent* in `mac`. A row
created with the address only in `username` reads back empty, while the stored
row shows it in `username` and `password` and leaves `mac` blank, which makes the
wrong field look right.

**Portal** settings are `authentication` name `portal_para` for the read and
`portal` for the write. The fields are the two portal ports (8080 and 10443), the
HTTPS and SSO switches with the SSO type, the idle and escape timers, the CMCC
ports and the redirect field list.

`ac_api.auth_users()`, `add_mac_user()`, `delete_auth_users()`,
`portal_settings()` and `set_portal_settings()` drive both.

## The authentication pages, and what each one asks for

The ten pages under 认证管理 each turned out to be one object, so they were
recorded by clicking through the menu with the request hook installed:

| page | request |
| --- | --- |
| 跳转页面 | `template.htm` | `authentication` table `jump_page_list` |
| 组合认证 | `multi_portal.htm` | `authentication` table `portal_auth_list`, filtered twelve ways (`web_enable`, `onekey_enable`, `wechat_enable`, `wechatv2_enable`, `sms_enable`, `qrcode_enable`, each `on` and `off`) |
| 云认证 | `cloud_portal.htm` | the same table, filter `{cloud_portal_enable}` |
| 远程Portal | `remote_portal.htm` | the same table, filter `{remote_enable}` |
| CMCC Portal | `cmcc_portal.htm` | the same table, filter `{cmcc_enable}` |
| 免认证策略 | `free_strategy.htm` | `authentication` name `portal` + table `free_auth_list` |
| 认证参数 | `portal_para.htm` | `profile` name `portal_config`, `authentication` name `portal_para`, `authentication` name `portal`, `system` name `service_port` |
| 802.1X认证 | `8021xauth.htm` | `profile` tables `wservice_mngr` and `radio_mngr` |
| MAC认证 | `mac_auth.htm` | `authentication` name `macauth` + table `mac_auth_list` |
| 用户管理 | `usermngr.htm` | `userlist` filtered `{user_type: mac_user}` and `{user_type: formal}`/`{free}` |
| 认证服务器 | `auth_server_group.htm` | `authentication` table `["radius_list","ldap_list"]` and `server_group_list` |
| MAC黑白名单 | `macauth_group.htm` | the same `macauth` + `mac_auth_list` as MAC认证 |

Two things this settled:

- **`portal_auth_list` and `mac_auth_list` are not readable without a filter** -
  the AC answers -40209 - while every other table here reads bare. The 组合认证
  filter is twelve alternatives, not six: each flag is asked for `on` and `off`
  separately and the AC returns the union.
- **MAC认证 and MAC黑白名单 are two views of one table.** `macauth` holds only
  `auth_mode` (`ssid` or `vlan`), and the black or white list type lives on the
  row, so a replacement has one list with a type column rather than two.

`macauth` is the one write here that could be verified without inventing a body:
setting `auth_mode` to `vlan` reads back `vlan` and setting it to `ssid` reads
back `ssid`, so `ac_api.set_mac_auth_mode()` does exactly that and `ac_wlan.py
auth --set auth_mode=…` drives it. Adding a 跳转页面 needs a template upload and
adding a 免认证策略 asks for a five-tuple the form validates first, so neither
write body was recorded, and neither is implemented.

`ac_wlan.py auth` prints the mode and the seven tables in one go.

One practical note that cost a session: **the AC keeps one login session at a
time.** Opening the web UI while a script is logged in (or the other way round)
logs the first one out with 401, so the browser recording and the API work have
to be kept apart.

## Private 42, the portal sync, one shape at a time

`portal_syn_info` is the largest payload in an adoption, so it was attacked with a
differential rather than a reading: change one thing on the AC, force a fresh
adoption, and see which bytes move. That is the only way it gives anything up.

Two prerequisites, both learned the hard way:

- **The config must be saved before the reboot.** The AC keeps changes in its
  running configuration, so rebooting to get a decryptable handshake discards an
  unsaved experiment. Set, `save_cfg`, then reboot.
- **The capture must contain a handshake.** Traffic on this segment is visible
  from the Proxmox host with nothing more exotic than
  `tcpdump -i <port> 'udp port 5246'`, but a capture of an existing session has no
  ClientKeyExchange in it and cannot be decrypted. Rebooting the AC is what puts
  one there.

The type arrives in four shapes, each with a two-byte length in front:

| bytes | what it is | evidence |
| --- | --- | --- |
| 26 | one portal endpoint: a record id and the portal's HTTP port | `portal_port` 8080 -> 8081 moved the two bytes at offset 8 of all three records from `1f90` to `1f91` |
| 27 | one flag in the last byte | turning HTTPS, SSO and escape on moved that byte from 0 to 1 |
| 70 | one client: a state byte and the client's MAC | 24 records, one per client in the AC's own table, MAC at offset 30 |
| 962+ | a free-auth table: a 26-byte header, then one record per policy | three captures, each after adding a policy whose every field was unique: the policy id, address, mask, MAC, ports and protocol each moved one slot |
| 1034+ | the same policies in the IPv6 width | the same captures |

The 26-byte record is, all big-endian:

```
00 18 | 00 00 | 00 09 | 00 00 | 1f 90 | 00 * 14
len     -       id      -       port
```

and the AC sends three of them, with record ids 9, 0x13 and 8, in that order.
`portal.endpoint_payloads(8080)` reproduces the captured bytes exactly, which is
how the layout is pinned rather than guessed.

The 70-byte record is a per-client portal state:

```
00 44 | 00 00 00 | ss | 00 * 7 | 01 | 00 * 15 | 01 | <client MAC> | 00 * 4 | 0f ff | 00 * 28
len     -         state
```

After the reboot the same client appears three times, `state` going 0, then 1,
then 0 again, so it is a transient state and not an identity. 4095 at offset 40
is constant across every client seen.

The two large payloads are the ones that did not move. HTTPS, SSO, escape and the
idle timer changed nothing in them, so they carry something else - the section
below is the three captures that settled what.

`openac_research/portal.py` decodes all four shapes and builds every one of them;
the same payloads can be read from the command line with
`python3 -m openac_research --element 37 --private-type 42 --hex HEX`.

## The two private-42 tables are the free-auth policy list

The earlier reading of the two large payloads saw "the same six records with the
same four numbers, only the stride differs". Those six numbers are the port
ranges of the six 免认证策略 policies this AC ships - `dhcp client`, `dhcp server`,
`dns client`, `dns server`, `dhcpv6 client`, `dhcpv6 server` - and the payload is
the whole `free_auth_list`, in the width of one address family per table. Three
captures, each with `save_cfg` and a reboot, settled every slot:

1. a five-tuple policy whose every field was unique - `10.11.12.13/24` to
   `172.17.18.19/28`, ports `1234-1235` to `8080-8081`, UDP, named
   `openacprobe`. The table grew from 962 to 1118 bytes, exactly one 156-byte
   record, and the AC's API reported the new policy as `id 10256` - the first
   word of the new record, `00 00 28 10`.
2. an IPv6 one (`2001:db8:1::5/64` to `2001:db8:2::9/96`, ports `4321-4322` to
   `8765-8766`, TCP) and a MAC one (`24-5A-5F-46-D4-DF`). Both tables then held
   eight records: the six built-ins and the MAC rule, plus the IPv6 rule in the
   168-byte table only and the IPv4 rule in the 156-byte table only. A policy
   with no address of its own - the six built-ins, and a MAC rule - travels in
   both tables.
3. a **disabled** policy. Both tables came out byte-identical to capture 2: a
   disabled policy has no record at all.

What the records hold, all big-endian, one four-byte slot per field:

| offset (156-byte record) | offset (168-byte record) | field |
| --- | --- | --- |
| +0 | +0 | the policy id the AC's API reports |
| +4, one byte | +4, one byte | match type: 0 five-tuple, 1 MAC |
| +8 | +8, 16 bytes | source address, already masked |
| +12 | +24 | source mask (`255.255.255.0`) or IPv6 prefix length (`64`) |
| +16 | - | a four-byte slot no capture has moved |
| +20, 6 bytes | +32, 6 bytes | source MAC, for a MAC rule |
| +28 | +38, 16 bytes | destination address, already masked |
| +32 | +56 | destination mask or prefix length |
| +36 / +40 | +60 / +64 | source port range, low then high |
| +44 / +48 | +68 / +72 | destination port range |
| +52 | +76 | IP protocol number (`11` hex = 17 UDP, `06` TCP); zero for a MAC rule |

The header is 26 bytes: a two-byte length (`total - 2`), four bytes whose last
one is the table kind (6 for the 156-byte records, 17 for the 168-byte ones),
nineteen zeros, and the record count in the last byte. Records then follow in
**name order** - `dhcp client`, `dhcp server`, `dhcpv6 client`, `dhcpv6 server`,
`dns client`, `dns server` - not in id order, which is why the port ranges appear
in that order in the table.

`portal.encode_tables()` reproduces all of this, and the proof is a round trip in
both directions: the six policies this AC ships rebuild the captured 962- and
1034-byte payloads byte for byte, and the nine-policy capture rebuilds its
1274- and 1370-byte ones byte for byte except for eight bytes the vendor leaks.

Those eight bytes are worth knowing about, because they are a bug and not a
field. In a table that contains a MAC rule, the AC writes `00 10 43 c0` followed
by four more bytes at absolute offset 1266 of **both** payloads - the last eight
bytes of the 1274-byte table, and inside the MAC record of the 1370-byte one -
which decode as the start of a CAPWAP control header. The two APs receive
identical values, so it is deterministic leftover memory in the AC's own buffer,
not configuration. `encode_tables()` writes zeros there, and the tables this
project actually sends - the six shipped policies, which carry no MAC rule -
contain no such bytes at all: they are exactly what the vendor sends.

Two write bodies came out of this as well, both now in `ac_api`:

    add     {"method":"add","authentication":{"table":"free_auth_list",
             "para":{"name":..., "match_type":"quintuple"|"mac", "src_ip_set":"10.11.12.13/24",
                     "dst_ip_set":..., "src_mac":..., "src_port":"1234-1235",
                     "dst_port":"8080-8081", "protocol":"udp", "note":"...",
                     "enable":"on"|"off"}}}
    delete  {"method":"delete","authentication":{"table":"free_auth_list",
             "filter":[{"name":"<policy name>"}]}}

A delete filtered on `id` - as a dict or as a list - answers `error_code 0` and
removes nothing; only the name works. New rows are given ids in steps of 256
(10256, 10512, 10768, 11280), which is what made the id slot easy to spot.

`ac_wlan.py free` prints the list (readable lines on stderr, JSON on stdout) and
`--free-auth FILE` takes that JSON to build the two tables instead of replaying
the captured ones. For the six built-in policies the two are identical.

## Rates: read, written, and now on the wire

The rate page is `apmng_rate`, six entries read in one call: `rate_11a`, `rate_11b`,
`rate_11g`, `rate_11n`, `rate_11ac` and `rate_11ax`. Each carries a mandatory set
(`*_base`), a supported set (`*_supp`) and a multicast rate (`*_mult`):

    rate_11a   11a_base ["12","24","48"]      11a_supp ["18","36","72","96","108"]   11a_mult -1
    rate_11b   11b_base ["2","4"]             11b_supp ["11","22"]                   11b_mult -1
    rate_11g   11g_base ["2","4","11","22"]   11g_supp [eight values]                11g_mult -1
    rate_11n   11n_base -1                    11n_supp "31"
    rate_11ac  11ac_base -1                   11ac_supp "11"
    rate_11ax  11ax_base -1                   11ax_supp "23"

Those numbers are **wire codes, not Mbps**: the page shows 6, 9, 12 ... 54 Mbps
and stores 12, 18, 24 ... 108, which is twice the Mbps. `11n`, `11ac` and `11ax`
are bitmasks, which is why they read back as a number.

The differential: `11a_supp` dropped from five codes to four, `11n_supp` from 31
to 15, `save_cfg`, reboot. Private 10 became

    radio 0c 18 30 00 00 00 00 00 12 24 48 60 6c ... ff 1f 00     before
    radio 0c 18 30 00 00 00 00 00 24 48 60 6c 00 ... ff 0f 00     after

so inside the 55-byte payload the 11a basic codes sit at offset 1, the supported
codes in a five-byte window at offset 9, and the 11n bitmask at offset 53. Codes
beyond a list are zero, which is why the removed `12` left a zero at the end of
its window rather than shrinking the payload.

A third differential did the multicast rate, which the page stores as -1 when it
is left on auto: `11a_mult` to 36, `11b_mult` to 22 and `11g_mult` to 96 moved
exactly three bytes, 17, 26 and 51, and nothing else. So the payload is each
band's basic set, supported set, then its multicast rate, and -1 on the page is
a zero here:

| window | offsets | codes |
| --- | --- | --- |
| 11a basic | 1..3 | 3 |
| 11a supported | 9..13 | 5 |
| 11a multicast | 17 | 1 |
| 11b basic | 18..19 | 2 |
| 11b supported | 22..23 | 2 |
| 11b multicast | 26 | 1 |
| 11g basic | 27..30 | 4 |
| 11g supported | 39..46 | 8 |
| 11g multicast | 51 | 1 |
| 11n mask | 53 | 1 byte |

`radio.rate_set()` reproduces all four captures - the original, the 11a/11n run,
the 11b/11g run and the multicast run - byte for byte on both radios, and a rate
table read back from the AC after its multicast rates were restored to -1 builds
the original payload again.

Private 43 and 160 are simpler still: `radio, 0, <11ac_supp>, 0` and `radio, 0,
<11ax_supp>, 0`, with this AC reading 0x0b and 0x17.

`--rates FILE` takes the JSON `ac_wlan.py rates` prints - the six nested entries
as the AC answers them - and uses it for every radio; without it the captured
constants are replayed as before. `radio.rate_table()` flattens the nesting, so
the flat field names the builders work with can be passed instead.

## Steering, tuning, and what is only a decision

Three of these pages configure decisions the AC makes about a client rather than
bytes it sends to an AP. None of them appears in any capture, the same way the
roaming settings never do, so a replacement has to make the decision itself.

| Page | Object | What it is |
| --- | --- | --- |
| 智能漫游 | `apmng_roam` name `roam` | the roaming block, private 87 - reproduced |
| 频谱导航 | `apmng_band_navigation` name `settings` | `enable`, `5g_threshold`, `dif_threshold`, `max_fail_num`; read and written |
| 负载均衡 | `apmng_balance` name `settings` | `usr_threshold` 20, `rssi_threshold` -75, `dif_threshold` 4, `max_fail_num` 3, `mode` `session`; the six writable fields are round-tripped |
| 无线网络模式 | `apmng_roam` name `wireless_network_mode` | `cur_wireless_network_mode` 1 (高性能) selects the -65 dBm trigger in the roaming block instead of the per-band thresholds |

### The roaming block

The AC reads `{"method":"get","apmng_roam":{"name":"roam"}}` and writes

```json
{"method":"set","apmng_roam":{"roam":{
  "11k_switch":"on","11v_switch":"on","11r_switch":"on",
  "rssi_trigger_threshold_high_performance":"-65",
  "2g_roaming_threshold_type":["rssi"],"2g_rssi_trigger_threshold":"-75","2g_low_rssi_kick":"off",
  "5g_roaming_threshold_type":["rssi"],"5g_rssi_trigger_threshold":"-80","5g_low_rssi_kick":"off"}}}
```

Those ten fields are the whole writable surface; the object also returns
`roaming_dif`, `blacklist_restrict_time`, `stats_interval` and the rate
thresholds, which the page never writes.

The block that reaches the APs is the same 36 bytes on every AP in four separate
captures, and each value matches the live settings:

```
01 01 01 | 01 bf 00 b0 14 00 0a | 01 bf 00 ab 14 00 0a | 01 08 02 02 | 00 * 15
k  v  r |  . -65 . -80 20 . 10 |  . -65 . -85 20 . 10 |  .  8  2  . |
```

That is 11k/v/r on, the high-performance roaming trigger of -65 dBm for both
bands, the 2.4 GHz admission floor of -80 dBm and the 5 GHz one of -85 dBm, rate
triggers of 20 Mbps against low-rate floors of 10 Mbps, a hysteresis of 8 dB and
a two-minute blacklist.

Every byte was confirmed by a second capture: with 11k off, 11r off, a -66 dBm
trigger and both kick switches on, the block became

```
00 01 00 01 be 01 b0 14 00 0a | 01 be 01 ab 14 00 0a | 01 08 02 02 | 00 * 15
```

exactly six bytes away: offsets 0 and 2 fall to zero (11k, 11r), offsets 4 and 11
become `be` (-66 dBm), and offsets 5 and 12 rise to one - the two weak-signal kick
switches.

A reboot is the only way to make an AP re-handshake: a hundred-second link black
hole changes nothing in a capture, because the AP keeps its DTLS session across
it. The runtime values an AP holds come from its last adoption, and a roaming
change on the AC pushes nothing, so after an experiment the AP has to be rebooted
once more after the settings are restored, or it keeps the experimental ones.

`tools/ac_wlan.py roam` reads the settings and `--set field=value` writes one;
`--roam` on the controller pushes the block.

### Radio tuning from the AC's own RRM settings

The 射频调优 page reads one global object, `apmng_rrm` named `settings`:

```
chnl_enable on    chnl_2g_set [1, 6, 11]
bw_2g 20M         chnl_5g1_set [36, 44, 149, 157]
bw_5g 40M         chnl_5g2_set [149, 157]
pwr_enable off    pwr_min_pwr 10   pwr_max_pwr 50   pwr_threshold -65
autorrm_enable off   autorrm_date eve   autorrm_time 00:00:00
```

`tuning.py` turns that object into the per-radio block, and the result was
checked on the air: with `--rrm` fed the object above, both APs moved from channel
6 to 1 on 2.4 GHz and from 52 to 36 on 5 GHz, exactly the first entries of their
candidate lists. Two facts worth keeping:

- `bw_2g` and `bw_5g` do not appear as a code in the radio block. Element 1028's
  bandwidth selector is 2 - the form's "automatic" - in every capture of both
  bands, so a width in MHz must not be written there.
- The vendor's own AP sits on channel 52, which is in neither 5 GHz candidate
  list, so its tuning is not what placed it there.

### Multicast

`apmng_wserv` name `igmp_settings` holds `igmp_snooping_enable`,
`igmp_drop_unknown`, `igmp_2g_rate`, `igmp_5g_rate`, `igmp_query_interval` and
`igmp_max_resp_time`. It is writable - 11 Mbps, 12 Mbps, an interval of 120 and a
response time of 20 are accepted, while 24 Mbps, 180 and 30 are refused with
-40209 - but changing it sends **no CAPWAP message at all**, and a reboot with
the changed values sends none either. The page explains why: it reports that the
APs do not support multicast optimisation. These TL-7AP5100HC units are not
multicast-capable, so there is nothing for the AC to configure.

### Saving the configuration

The 保存配置 button sends `{"method":"do","system":{"save_cfg":null}}` and then
polls `{"method":"get","system":{"name":"save_cfg_status"}}` until `progress`
reaches 100. Without it every change lives only in the running configuration and
a reboot discards it. `ac_api.save_config()` reproduces it, and the proof is a
round trip: set the multicast rates to 11 and 12 Mbps, save, reboot, and they are
still 11 and 12.

## Reading a page's own request out of the browser

The config pages behind these menus are thin shells, so the request they make cannot be
grepped out of their HTML. What works is to hook `XMLHttpRequest` before the page
loads, drive the menu, and read back what the page posted:

```js
page.addInitScript(() => {
  window.__reqs = [];
  const open = XMLHttpRequest.prototype.open, send = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (m, u) { this.__url = u; return open.apply(this, arguments); };
  XMLHttpRequest.prototype.send = function (b) {
    window.__reqs.push({ url: String(this.__url), body: typeof b === 'string' ? b : null });
    return send.apply(this, arguments);
  };
});
```

The menu has to be clicked rather than navigated to: the page runs inside the
framework's frame, and loading it directly only produces `$ is not defined`. Two
menu entries that read the same in different places are common, so clicking is
done by finding the visible element whose text matches exactly.

The paths these pages use, once the anchors are readable:

    userrpm/apmng_bcast_storm_ctrl.htm   broadcast storm control
    userrpm/apmng_dhcp_defend.htm        DHCP defence toggle
    userrpm/apmng_dhcp_server_list.htm   DHCP server list
    userrpm/apmng_arpdefend_ap.htm       ARP/ND defence (AP)
    userrpm/apmng_arpdefend_arp.htm      ARP/ND defence (ARP table)

## Broadcast storm suppression, and what -40209 really means

`apmng_bcast_storm_ctrl` name `settings` is a global object:

    enable off    storm_rate 1024    type pre_define

The page's own write, recorded from the browser:

```json
{"method":"set","apmng_bcast_storm_ctrl":{"settings":{
  "enable":"on","storm_rate":"512","type":"pre_define"}}}
```

That is the same shape that had been refused with -40209 earlier, and the reason
is worth writing down: **-40209 for this object is a value outside the allowed
range, not an unknown name.** The page's rate control offers 1 to 1024 KBps, so
`storm_rate: "2048"` is rejected while `"512"` is accepted. An array body is
answered with `error_code 0` and does nothing at all, which is the shape that
looks like success.

Private 70 follows it exactly, and a differential proved it: the adoption carries
`00 00000400` with the feature off at 1024, and `01 00000200` with it on at 512.
One enable byte, then the rate big-endian. `system_push.storm_control()` builds
it.

## The DHCP and ARP defences are per-AP bindings, and now on the wire

The pages that look like the storm-control page are not: they hold a per-AP list
of bound servers rather than a global switch. The DHCP defence object reads

```json
{"method":"get","apmng_dhcp_defense":{"table":"ap_list",
  "filter":[{"group_id":["-1"]}],"para":{"start":0,"end":9}}}
```

and what it returns is one row per AP - name, model, MAC, how many servers are
bound - so private 71 `dhcp_defend` is a consequence of the bindings rather than
something to configure directly.

Nothing here could be guessed from the page, so both writes were recorded from
it in the browser. Adding a server and binding it to an AP:

```json
{"method":"add","apmng_dhcp_defense":{"table":"dhcp_filter",
  "para":{"name":"OpenAC-DHCP","addr_type":"ip","ip":"192.168.99.1"}}}
{"method":"set","apmng_dhcp_defense":{"table":"dhcp_filter",
  "filter":[{"svr_id":"0","ap_id":["0"]}],"para":{"bind_status":"bind"}}}
```

and the ARP/ND side, whose entries live in `usr_bind` under `apmng_arpdefend`:

```json
{"method":"add","apmng_arpdefend":{"table":"usr_bind",
  "para":{"description":"OpenAC-GW","ip":"192.168.99.2","mac":"24-5A-5F-46-D4-DF"}}}
{"method":"set","apmng_arpdefend":{"table":"usr_bind",
  "filter":[{"arp_id":"0","ap_id":["0"]}],"para":{"bind_status":"bind"}}}
```

One read behaves in a way worth knowing: `bind_status` in the **unfiltered**
`dhcp_filter` list reads `unbind` even for a server that is bound. It is only
meaningful under an `ap_id` filter, which is the only way to ask "what does this
AP get". `ap_list`'s `bind_server_num` is right in both cases.

### What the four payloads look like

Three captures, each after `save_cfg` and a reboot, with different bindings,
settled all four. Two APs are on this bench, so every capture carries both a
bound AP's payload and an unbound one's, which is what makes the leading flag
readable:

    no bindings    71 00 01 00 00 00 00
    one IPv4       71 01 01 00 00 00 01 00 c0a86301 0000
    IPv4 + MAC     71 01 01 00 00 00 02 00 c0a86301 0000 01 743989ffb8ca
    three          71 01 01 00 00 00 03 00 c0a86301 0000 01 743989ffb8ca 01 245a5f46d4df

So private 71 is a six-byte header - a per-AP flag, `01 00 00 00`, and a count -
then seven bytes per server: a type byte (`00` IPv4, `01` MAC) and six bytes the
address sits left-aligned in, which is why an IPv4 record ends in two zeros.
Servers appear in `svr_id` order.

Private 72 has no type byte, because an ARP/ND entry is always an address and a
MAC, ten bytes each:

    72 01 01 00 00 00 02 c0a86302 245a5f46d4df c0a86303 743989ffb8ca

Private 97 `dhcpv6_filter` carries only the **MAC-addressed** servers: an AP with
one IPv4 server bound still reads `01 01 00 00 00 00` there. One MAC server makes
the payload 23 bytes and two make 40, which fixes the record at seventeen bytes -
`01`, the MAC, ten zeros.

Private 98 `nd_filter` has stayed empty in every run - nothing on this bench has
put an ND entry in it - but its flag byte still follows the DHCP bindings, so the
flag is one per-AP value shared by all four types rather than four separate ones.
That is what `system_push.defence_enabled()` reports, and it is the only part of
98 that is not an assumption.

`system_push.dhcp_defend()`, `arp_defend()`, `dhcpv6_filter()` and `nd_filter()`
rebuild all eight payloads of the last capture byte for byte from the AC's own
bindings, and the controller re-runs the push once per AP with that AP's MAC -
read out of element 38 in its Join Request - so each AP gets its own records.
`ac_wlan.py defences` prints the table and the `--defences` file `ac.py` takes;
`--defences` without `--system-push` is an error rather than a silent no-op.

### What the live run showed, and what it did not

One live run put the per-AP half on the wire: the AC's own two APs joined, the
one with a server and an entry bound received

    71 01 01 00 00 00 01 00 c0a86301 0000
    72 01 01 00 00 00 01 c0a86302 245a5f46d4df
    97 01 01 00 00 00 00

and the one with nothing bound received `00 01 00 00 00 00` four times, so the
per-AP selection and the payloads are confirmed against a live session and not
just against a captured one.

That run did **not** put a service on the air, and chasing that turned out to be
worth more than the defence payloads did - see the section after this one.

## A clean AP applies nothing until the AC sends its own checksum

Every run up to the evening of 2026-12-12 that brought a BSS up did it on APs
that were **already** carrying the vendor's configuration: services up, radios
beaconing on the vendor's channels. Give the APs an empty configuration - delete
both services on the vendor AC, save, reboot - and a stand-in AC could push
anything it liked and nothing would appear. The AP acknowledged every message
with result 0, the log said `wlan_pushed: true`, and the air stayed empty.

The AP says why, if you read its own reports. Private 37 `wireless_res_info` is
`radio, mode, channel, 00, power`:

    AP holding no configuration      p37 01 0c 00 00 13     p45 01 00 00
    AP after the vendor's push       p37 01 0c 06 00 13     p45 01 00 01 01 00 04
                                     p37 02 0d 34 00 1b     p45 02 00 01 01 00 00

The channel byte stays zero for a stand-in AC and becomes 6 and 0x34 = 52 for
the vendor, and private 45 `wireless_res_info_ex` grows from three bytes to six
at the same moment. So the radio configuration was never applied - the AC's
element 31, 1028, 1030, 1041, 1046 and private 8/10/160/142 bytes were
**identical** to the vendor's, which rules the bytes out and leaves the
conversation around them.

Two messages the vendor sends that this project did not:

| what | where | bytes |
| --- | --- | --- |
| private 133 `cfg_check_rslt` | WTP Event Response to the AP's private 65 report | `01` |
| private 65, the AC's own checksum | the last Configuration Update of the burst | sixteen bytes |

The AP reports the checksum of the configuration it holds in a WTP Event
immediately after it reaches Run, and the vendor answers `cfg_check_rslt` = 1
before it pushes anything. One detail worth copying: in that one response the
vendor puts the private element **before** the result code, while its
association replies put the result code first, so the two are built by different
code in the firmware. Both are reproduced now.

A differential over three runs on the same clean AP:

    private 133 only         air: nothing, p37 channel stays 00
    private 133 + p65        air: four BSS (2 AP x 2 bands), p37 01 0c 06

so the checksum is the one that gates it, and 133 alone is not enough. `--post-checksum`
now closes the system burst with private 65, where the vendor sends it, instead
of following each service; the sixteen bytes are the AC's own digest, and the
value is its to choose - the AP only stores what the AC tells it.

The lesson generalises: an AP that already holds configuration applies a service
push immediately, which is why a bring-up that "worked" could be missing half of
what a real adoption does. Testing against an AP with an empty configuration is
the only way to see the difference.

## Radio resource measurement: what one tune puts on the wire

The 射频调优 page is hidden until the AC is in its 智能 mode - in 高性能 mode only
调优参数设置 and 立即调优 remain - but the tune works either way. `autorrm_enable`
is `off`, which is why none of the 104 captures on the lab box carried a
measurement: with automatic tuning off the AC never asks an AP to scan.

Pressing 立即调优 with a capture running shows the whole measurement in two
messages, one per AP:

    AC -> AP  private 155 channel_scan_start
              64 | 02 | 00 06 "1 6 11" | 01 0d "36-48 149-161"
              flag 100, two lists, then [band][length][ASCII channels] each
    AP -> AC  private 156 channel_scan_result
              06 | 01 03 | 0b 03 | 2c 02 | 95 02 | 9d 02 | 24 03
              09 | 01 03 | 06 01 | 0b 09 | 24 06 | 28 01 | 2c 02 | 99 01 | 9d 01 | 30 01
              a count, then nine bytes per channel: channel, value, seven zeros

So the request carries **ranges**, not the candidate list the AC holds:
`chnl_5g1_set` was 36,44,149,157 and the request says `36-48 149-161`. The two
APs measured different lengths of the same ranges - one reported six channels,
the other nine - and the second one is what the decision reads:

    2.4 GHz   ch  1 -> 3      ch  6 -> 1      ch 11 -> 9
    5 GHz     ch 36 -> 6      ch 40 -> 1      ch 44 -> 2
              ch 48 -> 1      ch153 -> 1      ch157 -> 1

Both APs came back on **channel 6** and **channel 40**: the smallest value on
each band, and of the four channels that read 1 on 5 GHz, the lowest. One
observation is one observation, and three things about it are explicitly not
settled:

- what `value` measures. It is 1..9 here and smallest where the AC went. A count
  of neighbouring BSSes fits - a passive scan from the same bench counts three
  BSSes on channel 1, which one AP also reported as 3, and channel 11 is the
  busiest around here where the other reports 9. An airtime or interference score
  would fit equally well, so the field is named `value` and nothing more.
- how the AC combines per-AP reports. One AP never measured channel 40 and still
  moved there, so the decision is over all of them, but lowest, highest or summed
  cannot be told apart from a single tune.
- whether it separates APs. Both took 40, so there is no evidence of a rule
  keeping two APs off one channel.

`tuning.decode_scan_request()`, `encode_scan_request()` and
`decode_scan_result()` read and build both payloads, and `quietest_channel()`
implements the one-AP rule. `ac_wlan.py rrm --tune` presses the button and
prints where every radio ended up.

A side effect worth knowing: `apmng_status` reports a real `channel_load`
percentage per radio after a tune - `22%` and `10%` here - where it had only ever
read `--` before. That is the number the AC's own client page shows, and it
exists only once a measurement has run.

## Clients, from the AP's own reports

Everything the AP says about clients is readable because the AP-to-AC direction
decrypts:

| private | content |
| --- | --- |
| 2 | association: MAC, RSSI (`ffffffd1` is -47), band |
| 3 | deassociation: MAC |
| 31 | station list, 6 to 102 bytes, bare MACs |
| 73 | 101 bytes, per-client record naming a radio interface |
| 77 | client address: MAC plus IPv4 or IPv6 |
| 81 | 253 bytes, AP model and firmware |
| 82 | the whole client table, 38-byte records |
| 89 | `roaming_result`: the AP that lost the client, the one that gained it, MAC, target radio |
| 90 | `sta_deauth_implicitly_res_info`: drop the stale session |

Private 2 has two shapes: earlier captures start with the client MAC, one AP
after a reboot prefixed a two-byte `(band, 1)` header. The decoder only strips it
when what follows is a plausible RSSI, so a client MAC whose first bytes look
like a band is left alone.

Private 82 carries the AP's whole client table in one element: a four-byte count
then a fixed 38-byte record per client. Over nineteen records the stride is
exactly 38.0, and each record starts with the client MAC, carries the band at
offset 6 (1 for 2.4 GHz, 2 for 5 GHz) and the RSSI as a signed byte at offset 10.
Those three fields match the vendor AC's own client table - -69 for
`52:69:22:64:9b:40` and -44 for `34:b7:da:97:8e:5c` - so they are settled; the
other 27 bytes are kept as bytes because nothing is confirmed about them.

A real roam, from one capture of a phone walked between the APs:

| message | private | payload |
| --- | --- | --- |
| AP → AC, WTP Event | 2 | `02 01 e2f1e10b5242 ffffffd6 00000002 2000` (band 2, RSSI -42) |
| AC → AP, WTP Event Response | 4 | `02 01 e2f1e10b5242 0000?02 2000` (accepted) |
| AC → AP, Configuration Update | 89 | `0002 00000001 00000002 <AP that lost it> <AP that gained it> <client MAC> 03 ? 01 010201 <target 5 GHz radio> 34` |
| AC → AP, Configuration Update | 90 | `02 06 e2f1e10b5242` |

The phone moved on its own at a good signal, so nothing was *steered*: private 89
is the AC's record of the move, sent to the AP the client left, and private 90 is
the instruction to drop the stale session. `openac_research/clients.py` decodes
all of these and folds them into its client table - a roam moves the record to
the new AP and remembers where it came from, and the implicit deauthentication
removes it.

Replaying one capture's AP-to-AC messages through the controller tracks
twenty-four clients with their AP, band and RSSI, which is how the client list was
first checked against a recording rather than a live AP.

### Terminal identification produces nothing here

The client table carries `brand` and `operating_system` per client, and all
twenty-two clients on this AC show `---` for both. Nothing is identified, so
there is no vendor behaviour to reproduce and no evidence about which field would
carry it. A plausible reason - not a checked one - is that the AC runs in bridge
mode and never sees DHCP, which is the usual source of a fingerprint.

## Page paths worth having

The menu builds its links after the page's own script runs, so a plain fetch of
`/` returns none of them. Reading the anchors from a logged-in browser does give
the real paths. These are the authentication and portal ones, in menu order:

    userrpm/sessmngr.htm             sessions and the main authentication mode
    userrpm/nonsense.htm             the free-access policy
    userrpm/template.htm             the five jump-page templates
    userrpm/multi_portal.htm         the multi-method portal
    userrpm/cloud_portal.htm         the cloud portal
    userrpm/remote_portal.htm        the remote/external portal
    userrpm/cmcc_portal.htm          the CMCC portal
    userrpm/free_strategy.htm        free authentication
    userrpm/portal_para.htm          the portal parameters read as portal_para
    userrpm/8021xauth.htm            802.1X authentication
    userrpm/mac_auth.htm             MAC authentication
    userrpm/macauth_group.htm        the same table, viewed as black/white lists
    userrpm/auth_server_group.htm    authentication server groups
    userrpm/radius.htm               the RADIUS server list
    userrpm/ldap_server.htm          the LDAP server list
    userrpm/ucl_auth.htm             the cloud authentication platform
    userrpm/apmng_rrm.htm            radio tuning, and 立即调优

Each of those pages is a thin shell: the request it makes lives in the global
framework script, not in the page's own HTML, so grepping the page - the trick
that found `apmng_rrm.settings` and `apmng_wserv.igmp_settings` - does not work
for them. They have to be recorded live, with the page open and its requests
captured. The browser session on this AC expires within minutes, so a recording
session has to log in and reach the page in one go; and **the AC allows one
session, so a script logging in while the browser is open, or the reverse, logs
the other one out with 401.**

A note on clicking the menu: the sections are `<a class="sec">` elements that
toggle a sibling list, and two entries with the same text can exist in different
sections. Clicking the *first* element whose `textContent` matches exactly works
once the parent section is expanded; the page links only exist in the DOM after
that, so a click by anchor text before expanding silently does nothing.
