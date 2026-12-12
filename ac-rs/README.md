# OpenAC — a Rust CAPWAP controller with its own console

This is the replacement access controller: one Rust binary that speaks CAPWAP
and DTLS 1.0 to the TL-7AP5100HC units, keeps its configuration in one JSON
file, and serves a console at `http://<host>:<http_port>/`.

It exists because the vendor AC's own pages are the only way to configure the
APs otherwise, and because the wire protocol is fully specified by this
repository's research: every payload the AP accepts is either built from a
setting or reproduced from a capture, and nothing here is guessed.

## v0.4 分组与策略

旧配置可以直接读取。升级前备份配置文件，回退到旧版本时恢复备份，旧版本保存时会丢失分组字段。

1. 在“无线服务”和“射频”配置全局默认值。
2. 在“分组与策略”新建分组。分别指定两个频段的信道和功率，留为“继承”的字段沿用上一级。
3. 点击“接入点”表格第一列为 AP 分配分组、别名和单台参数。也可提前按 MAC 添加策略。
4. 核对目标值，保存后点击“下发”。在线 AP 重新同步，离线 AP 下次进入 Run 时自动同步。检查“接入点”中的真实射频上报和配置进度。

配置示例使用已有的无线服务 ID 1。下例中前台 AP 使用信道 11、功率 16 dBm，其他未指定的射频字段沿用全局配置。

```json
{
  "groups": [{"name":"东区","policy":{"services":[1],"radios":[{"id":1,"channel":11,"tx_power_dbm":14}]}}],
  "devices": [{"mac":"02:00:00:00:00:01","name":"前台","group":"东区","policy":{"radios":[{"id":1,"tx_power_dbm":16}]}}]
}
```

每台 AP 最多加入一个分组。MAC 使用小写冒号格式。射频 ID 1 和 2 分别对应 2.4 GHz 和 5 GHz。服务列表省略或为 null 时继承，指定时替换上一级列表。全局停用的服务或频段保持停用。**空列表会移除该范围全部受管无线服务**。重新下发会再次移除排除的绑定。先用一台测试 AP 检查重复删除的返回码，再扩大部署范围。

## v0.3 AP 重连和终端状态

AP 从相同 UDP 地址重新发起 DTLS 时，控制器保留旧连接，至新握手成功再替换。候选握手最多保留 15 秒。同一 MAC 在新地址加入时，清除上次会话的终端、射频和确认状态。AP 或控制器重启后需要 AP 主动重新握手和加入。终端从后续关联和统计上报恢复。旧 AP 的迟到离开及 IP 上报不会改写新归属，15 秒内忽略旧 AP 的冲突统计。

接入点显示当前进程内的加入次数。客户端可筛选弱信号和发生过漫游的终端。漫游次数随当前终端记录清除，重启后不保留。分组和单台策略保存在配置文件中。v0.3 和 v0.4 使用模拟 AP 回环验证，仍需实机检查重连时机、无线广播和实际射频功率。

## v0.2 配置下发与监控

本次更新基于 58e18e0。保留现有配置路径和启动参数。新字段 retired 保存从原配置中移除的射频和 WLAN ID 组合，旧配置缺省为空。历史删除记录在重新下发时重放，重新使用同一组合后停止重放。设备对重复删除的反应仍需现场确认。

保存时，版本落后返回 HTTP 409。下发请求成功返回 queued。每个 AP 独立等待对应的应答类型和序号，要求明确的成功结果码。单步等待两秒，最多重发三次，拒绝或超时停止本轮任务。在概览中排查后点击下发，重新同步全部在线 AP。协议引擎重启沿用已接收的配置，整机进程启动时读取最近保存的配置。

设备已确认表示所有步骤都收到成功应答。SSID 上报一致表示随后收到的服务列表与目标射频和 SSID 对应关系一致。密钥、空口广播和 VLAN 连通性仍需现场检查。120 秒没有控制通信的 AP 进入离线状态。终端统计表可以恢复未收到关联事件的记录，300 秒未更新的记录会清除。

浏览器通过 Authorization 请求头订阅 SSE。拓扑位置表示信号区间。示例截图来自回环模拟 AP。下表的实机记录来自 58e18e0，v0.2 的严格应答策略尚待实机验证。

## What works today

| Area | State |
| --- | --- |
| Discovery, DTLS 1.0 (RSA key exchange, AES-256-CBC-SHA), Join, Configuration Status, Change State, Echo, Reset | **working against both bench APs** |
| **Roaming control (v0.5)** | private 87 built from `config.roam` and pushed with every update; **the 802.11k/v/r flags were proved on the air**: turning them off changed the beacon capability from `0x1c11` (with `RadioMeasure`) to `0x0c11`, and back |
| **Kicking a station (v0.5)** | private 90 in a Configuration Update: `POST /api/clients/<mac>/kick` deauthenticates one client, and the AP did drop it (`iw link` went `Not connected`) |
| The system configuration push | the captured vendor burst, 65 elements, paced one outstanding request per AP, paced by matching responses |
| **WLAN services from the console** | built as element 1024 plus private 99, followed by the private-69 bandwidth control, the private-192 key extension and the per-service checksum, radio by radio; **a 2.4/5 GHz service set from the console replaced the vendor's on the air** |
| **Radios from the console** | each radio is built from the settings (channel, width, power, rate set) and pushed after the system burst and before the services, because the captured vendor burst carries no per-radio frames; **both APs moved from ch6/ch40 to the configured ch1/ch149 on the air** |
| **Client table from the AP reports** | association (private 2), departure (private 3/90), address (77), client table (82) and the radio/service lists (37/30): **a real client showed up with its MAC, band, RSSI and AP**, and a client no AP mentions for five minutes is dropped |
| **Client rates (v0.5)** | private 82 only arrives once the AP is told how often to report: private 85 `statistics_control` was in the captured burst all along, and building it from the console makes the table arrive every interval. The record's bytes at offset 12 are the negotiated rate in 0.5 Mbit/s steps, so the console shows `67.5 Mbps` where the vendor shows `nego_rate` |
| **Load balancing (v0.5)** | opt-in, off by default: the weakest client on an access point above the threshold is asked to re-associate (private 90), never twice inside the blacklist window, and only when another AP is quieter |
| **Diagnostics page** | every CAPWAP message and vendor private type the APs send, with counts, sizes and the first 64 bytes of the last one. This is how "does private 82 ever arrive?" gets answered without a packet capture, because the traffic is inside DTLS |
| Session recovery | a failed DTLS session is dropped so the AP's next ClientHello starts clean |
| Engine supervision | the wire engine runs on its own thread and is rebuilt on demand; the console never blocks on it |
| Console: configuration, validation, atomic persistence | working |
| Console: live APs, live log, counters, SSE push | working |
| Console: radio, rates, roaming, defences, free-auth | editable and stored; radio, roaming and LED are pushed, the rest are not built yet |
| Console polish (this round) | the switch was drawn as a circle because a grid rule stretched its track, so it is a self-contained component now; the client-trend chart (a line of the client count over two minutes) is gone; the header says whether the APs have the configuration instead of showing a bare version number |

Four things learned on the air while doing this. A service whose `wlan id` the AP
already holds is acknowledged with result 0 and **not** re-keyed, so the engine
compares the content it last pushed with the plan and removes a binding before
re-adding it when the SSID, key or VLAN changed. The first push of a session also
sweeps `wlan id` 0–3 on every radio, because an AP that came from another
controller still holds the ids it was given there — an add for one of those is
acknowledged and never appears, which is what kept the bench 5G radio dark for
half an hour. That sweep is answered with a non-zero result for every id the AP
does not hold, so a refused removal is tolerated and the push continues. The
order matters exactly as the notes say: element 1024 alone is acknowledged and
leaves no BSS; the bandwidth control must follow, and a secured service also
needs its key extension. Only `encryption` 0, 1 and 4 are accepted, so the modes
the AP ignores are refused at validation instead of failing silently. Finally the
AP's own service list arrives inside the Configuration Status Request, not only
in a WTP event, which is why the console used to show no BSS at all.

## Build

Debian 13 / Proxmox, no toolchain needed beyond the distribution's:

```bash
apt-get install -y --no-install-recommends rustc cargo pkg-config libssl-dev
cargo build --release          # target/release/openac
cargo test --release           # 69 unit tests: framing, PRF, records, templates, radio and client decoders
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
bash deploy/takeover.sh        # build, install, cut enp3s0, wait out the APs' session, stand in on brac0
bash deploy/restore.sh         # stop OpenAC, drop brac0, give the vendor AC its port back
```

`deploy/build.sh` is what takeover calls first, and it is worth calling on its
own after every change: it builds, stops the unit, `install`s the new binary to
`/usr/local/bin/openac` and starts the unit again. Building without installing
leaves the previous binary in place, so a restart silently keeps running the old
code.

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
src/wire/roam.rs   private 87 roaming control, private 90 kick, private 57 LED
src/wire/telemetry.rs private 85 statistics control (makes private 82 arrive)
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
| POST | `/api/clients/<mac>/kick` | deauthenticate one client so it re-associates |
| GET | `/api/events` | server-sent events, one JSON frame per change |

## Next

1. The defence payloads (71/72/97/98) and the two free-auth tables (42), both
   already decoded in this repository.
2. Roaming (87), band navigation and rate sets; the bandwidth selector is
   pushed as `auto` and the rate windows are replayed from the capture.
3. The per-client SSID. The AP reports a client's MAC, band and RSSI but not
   which BSS it joined, so the console shows a dash until someone works out the
   field (private 2's six trailing bytes are the only candidate).
4. What an AP does with a removal for an id it does not hold: the console sends
   the whole managed set on every push, so a stale id from another controller is
   only cleaned when the configuration once contained it.
5. **No traffic counters exist in the protocol.** Private 82 carries band, RSSI
   and a negotiated rate; a controlled 1.6 MB download changed nothing in the
   record, and the vendor AC's own client table only has `nego_rate` as well. So
   up/down throughput cannot be shown, and the console shows the negotiated rate
   instead of pretending.
6. The rate unit (0.5 Mbit/s per step) is inferred from the value moving between
   121 and 54 during a download and from the "twice the Mbps" convention the
   rate sets use; it has not been compared against the vendor AC's own number.
7. The LED message (private 57) is pushed as `01 00 00 00` for off and the
   captured `00 00 00 00` for on; whether the AP honours the first byte has not
   been confirmed against a real LED.
8. The SSID a client joined is not in any report. The console derives it from the
   plan when the radio carries exactly one service, and shows a dash when two
   services share a radio, which is what band steering would need.
