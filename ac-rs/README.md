# OpenAC — a Rust CAPWAP controller with its own console

This is the replacement access controller: one Rust binary that speaks CAPWAP
and DTLS 1.0 to the TL-7AP5100HC units, keeps its configuration in one JSON
file, and serves a console at `http://<host>:<http_port>/`.

It exists because the vendor AC's own pages are the only way to configure the
APs otherwise, and because the wire protocol is fully specified by this
repository's research: every payload the AP accepts is either built from a
setting or reproduced from a capture, and nothing here is guessed.

## v0.2 配置下发与监控

本次更新基于 58e18e0。保留现有配置路径和启动参数。新字段 retired 保存从原配置中移除的射频和 WLAN ID 组合，旧配置缺省为空。历史删除记录在重新下发时重放，重新使用同一组合后停止重放。设备对重复删除的反应仍需现场确认。

保存时，版本落后返回 HTTP 409。下发请求成功返回 queued。每个 AP 独立等待对应的应答类型和序号，要求明确的成功结果码。单步等待两秒，最多重发三次，拒绝或超时停止本轮任务。在概览中排查后点击下发，重新同步全部在线 AP。协议引擎重启沿用已接收的配置，整机进程启动时读取最近保存的配置。

设备已确认表示所有步骤都收到成功应答。SSID 上报一致表示随后收到的服务列表与目标射频和 SSID 对应关系一致。密钥、空口广播和 VLAN 连通性仍需现场检查。120 秒没有控制通信的 AP 进入离线状态。终端统计表可以恢复未收到关联事件的记录，300 秒未更新的记录会清除。

浏览器通过 Authorization 请求头订阅 SSE。拓扑位置表示信号区间。示例截图来自回环模拟 AP。下表的实机记录来自 58e18e0，v0.2 的严格应答策略尚待实机验证。

## What works today

| Area | State |
| --- | --- |
| Discovery, DTLS 1.0 (RSA key exchange, AES-256-CBC-SHA), Join, Configuration Status, Change State, Echo, Reset | **working against both bench APs** |
| The system configuration push | the captured vendor burst, 65 elements, paced one outstanding request per AP, paced by matching responses |
| **WLAN services from the console** | built as element 1024 plus private 99, followed by the private-69 bandwidth control, the private-192 key extension and the per-service checksum, radio by radio; **a 2.4/5 GHz service set from the console replaced the vendor's on the air** |
| **Radios from the console** | each radio is built from the settings (channel, width, power, rate set) and pushed after the system burst and before the services, because the captured vendor burst carries no per-radio frames; **both APs moved from ch6/ch40 to the configured ch1/ch149 on the air** |
| **Client table from the AP reports** | association (private 2), departure (private 3/90), address (77), client table (82) and the radio/service lists (37/30): **a real client showed up with its MAC, band, RSSI and AP**, and a client no AP mentions for five minutes is dropped |
| Session recovery | a failed DTLS session is dropped so the AP's next ClientHello starts clean |
| Engine supervision | the wire engine runs on its own thread and is rebuilt on demand; the console never blocks on it |
| Console: configuration, validation, atomic persistence | working |
| Console: live APs, live log, counters, SSE push | working |
| Console: radio, rates, roaming, defences, free-auth | editable and stored; radio settings are pushed, the rest are not built yet |

Two things learned on the air while doing this. A service whose `wlan_id` the AP
already holds from a previous controller can be acknowledged with result 0 and
still not re-key: adding the same service under a fresh id brought it up, so a
takeover should remove the ids it does not want rather than overwrite them. And
the order matters exactly as the notes say: element 1024 alone is acknowledged
and leaves no BSS; the bandwidth control must follow, and a secured service also
needs its key extension.

## Build

Debian 13 / Proxmox, no toolchain needed beyond the distribution's:

```bash
apt-get install -y --no-install-recommends rustc cargo pkg-config libssl-dev
cargo build --release          # target/release/openac
cargo test --release           # 46 unit tests: framing, PRF, records, templates, radio and client decoders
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
src/wire/radio.rs  the per-radio configuration block built from `config.radios`
src/wire/wlan.rs   the per-service block (element 1024, private 99/69/192)
src/wire/clients.rs what the AP reports about clients, radios and services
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
| GET | `/api/events` | server-sent events, one JSON frame per change |

## Next

1. The defence payloads (71/72/97/98) and the two free-auth tables (42), both
   already decoded in this repository.
2. Roaming (87), band navigation and rate sets; the bandwidth selector is
   pushed as `auto` and the rate windows are replayed from the capture.
3. Verify removal of retired WLAN bindings across AP reboots on hardware.
4. The per-client SSID. The AP reports a client's MAC, band and RSSI but not
   which BSS it joined, so the console shows a dash until someone works out the
   field (private 2's six trailing bytes are the only candidate).
