# OpenAC — a Rust CAPWAP controller with its own console

This is the replacement access controller: one Rust binary that speaks CAPWAP
and DTLS 1.0 to the TL-7AP5100HC units, keeps its configuration in one JSON
file, and serves a console at `http://<host>:<http_port>/`.

It exists because the vendor AC's own pages are the only way to configure the
APs otherwise, and because the wire protocol is fully specified by this
repository's research: every payload the AP accepts is either built from a
setting or reproduced from a capture, and nothing here is guessed.

## What works today

| Area | State |
| --- | --- |
| Discovery, DTLS 1.0 (RSA key exchange, AES-256-CBC-SHA), Join, Configuration Status, Change State, Echo, Reset | **working against both bench APs** |
| The system configuration push | the captured vendor burst, 65 elements, paced one per AP datagram as the vendor does |
| Session recovery | a failed DTLS session is dropped so the AP's next ClientHello starts clean |
| Engine supervision | the wire engine runs on its own thread and is rebuilt on demand; the console never blocks on it |
| Console: configuration, validation, atomic persistence | working |
| Console: live APs, live log, counters, SSE push | working |
| Console: WLAN services | editable and stored, **not pushed to the APs yet** |
| Console: radio, rates, roaming, defences, free-auth | editable and stored, **not pushed yet** |

The APs keep broadcasting the services they already hold, so a takeover does not
drop the SSIDs; what is missing is the code that turns the console's service and
radio settings into the vendor's `ADD_WLAN` and radio blocks.

## Build

Debian 13 / Proxmox, no toolchain needed beyond the distribution's:

```bash
apt-get install -y --no-install-recommends rustc cargo pkg-config libssl-dev
cargo build --release          # target/release/openac
cargo test --release           # 20 unit tests: framing, PRF, records, templates
```

`openssl` (the system library) is used for RSA and AES only; the DTLS state
machine, the TLS 1.0 PRF and the CAPWAP codec are in this crate.

## Run

```bash
openac --config /etc/openac/config.json [--listen 0.0.0.0:8088]
```

`/etc/openac/config.json` is created with sensible defaults on first start. It
also points at the five files copied off the vendor AC:

| file | what it is |
| --- | --- |
| `vendor_key.pem` | the RSA key from the AC firmware (`/etc/privkey.pem` on the AC); DTLS cannot start without it |
| `vendor_cert.pem` | the certificate that goes with it |
| `discovery.bin` | one captured Discovery Response |
| `join_template.json` | one captured Join Response (carries the radio information elements) |
| `status_template.json` | one captured Configuration Status Response |

With `ac.bind_device` set the UDP socket is bound to that interface
(`SO_BINDTODEVICE`), which is how the controller answers as the AC's own MAC on
a macvlan.

The console needs a password: it is `ac.admin_user` / `ac.admin_password` in the
configuration file, and the API uses HTTP Basic. The shell itself is served
without credentials so the page can show its own login card; change the default
password before putting this anywhere but a lab.

## Taking over from the vendor AC

`deploy/takeover.sh` does what the research notes describe, and
`deploy/restore.sh` puts the vendor AC back:

```bash
bash deploy/takeover.sh        # cut enp3s0, wait out the APs' session, stand in on brac0
bash deploy/restore.sh         # stop OpenAC, drop brac0, give the vendor AC its port back
```

The APs need 60-180 seconds after the cut before they re-discover, and the same
again after OpenAC restarts — they hold their DTLS session until it times out.

## Layout

```
src/main.rs        argument parsing, wiring, the process
src/config.rs      the whole configuration, validation, atomic persistence
src/http.rs        HTTP/1.1 server, keep-alive, Basic auth, server-sent events
src/api.rs         the JSON API
src/state.rs       what the console sees: APs, clients, counters, log
src/assets/        the console (HTML, CSS, JS, favicon) compiled into the binary
src/wire/mod.rs    UDP socket, per-AP state machine, push pacing
src/wire/dtls.rs   DTLS 1.0 server: records, cookie exchange, handshake, ciphers
src/wire/crypto.rs TLS 1.0 PRF, HMAC, AES-CBC, RSA unwrap, identity loading
src/wire/capwap.rs CAPWAP headers, control messages, message elements
src/wire/push.rs   the recorded system burst and the three recorded templates
```

## API

Every call needs `Authorization: Basic base64(user:password)`.

| method | path | purpose |
| --- | --- | --- |
| GET | `/api/status` | everything the console's overview shows |
| GET | `/api/config` | the stored configuration |
| PUT | `/api/config` | replace it (validated, version bumped, written atomically) |
| POST | `/api/apply` | hand the stored configuration to the wire engine |
| POST | `/api/engine/restart` | rebuild the engine (drops every DTLS session) |
| GET | `/api/aps`, `/api/clients`, `/api/log` | the live tables on their own |
| GET | `/api/events?auth=…` | server-sent events, one JSON frame per change |

## Next

1. Build `ADD_WLAN` from the console's services (`wlan.py` in the Python side of
   this repository has the byte layout, proven on the air).
2. Build the radio block from `config.radios` (`radio.py` has every offset).
3. Parse the AP's private reports into the client table (private 2, 30, 37).
4. The defence payloads (71/72/97/98) and the two free-auth tables (42), both
   already decoded in this repository.
5. Roaming (87), band navigation and rate sets.
