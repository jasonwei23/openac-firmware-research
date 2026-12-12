# OpenAC — a Rust CAPWAP controller with its own console

This is the replacement access controller: one Rust binary that speaks CAPWAP
and DTLS 1.0 to the TL-7AP5100HC units, keeps its configuration in one JSON
file, and serves a console at `http://<host>:<http_port>/`.

It exists because the vendor AC's own pages are the only way to configure the
APs otherwise, and because the wire protocol is fully specified by this
repository's research: every payload the AP accepts is either built from a
setting or reproduced from a capture, and nothing here is guessed.

## v0.12 信道频宽、队列恢复与 OEM 核对

本版对原厂 AC 做了只读隔离核对（TL-AC100 硬件 5.0 / 软件 1.0.7 Build 260208 Rel.50128n）：2.4G 的“频段带宽”提供自动/20/40MHz，5G 提供自动/20/40/80/160MHz。CAPWAP 元素 1028 仍只有已验证的自动选择器，固定档位与空口宽度的映射未验证，因此 OpenAC 只提供自动频宽，不写入固定 MHz。证据见 [`docs/channel-width-evidence.md`](docs/channel-width-evidence.md)，拓扑见 [`docs/oem-topology.md`](docs/oem-topology.md)，队列测试见 [`docs/queue-transport-tests.md`](docs/queue-transport-tests.md)，实施报告见 [`docs/release-report-0.12.0.md`](docs/release-report-0.12.0.md)。

- 新增 `width: "auto"` 射频策略；旧的 `width_mhz: 20/80` 自动迁移为自动，加载或保存旧文件不会触发重新下发。
- 射频设置显示“信道频宽”，分组/单台策略可显式覆盖；射频状态分别显示目标频宽和 AP 上报频宽，未解析到时显示“未上报”。
- 修复队列顺序缺陷：管理项保存若发生在无线项入队失败之后，仍会按引擎最后生效配置补上无线工作，不再把未应用的无线修订标成已应用。
- 同一版本的手动“重新同步”现在会真正触发队列，不再被 `version_changed` 守卫吞掉。
- 增加满队列、消费者断开、管理项跨过失败无线项、重复/旧 ACK 等确定性测试。
- 清理 7 条既有编译警告；安装匹配的 rustfmt 1.8.0 用于检查，但既有全仓库格式漂移未批量重排。

```sh
openac --config /var/tmp/openac-test/config.json --listen 127.0.0.1:18088 --no-wire --demo
```

## v0.11 设置工作流与事件日志

本版把日常配置收敛为「草稿 → 保存并应用 → 等待 AP 应答」一条路径，并按原厂 AC 的菜单重组界面。完整字段覆盖和证据分级见 [`docs/settings-coverage.md`](docs/settings-coverage.md)，操作步骤和回退见 [`docs/operator-guide.md`](docs/operator-guide.md)，本轮实施与验证结果见 [`docs/release-report-0.11.0.md`](docs/release-report-0.11.0.md)。

- 首页不再重复显示日志面板；完整事件查询统一在「系统工具 → 系统日志」。内存日志和 `/api/log` 保留为 SQLite 不可用时的临时回退。
- 普通界面不显示配置修订号、AP 目标版本或重试编号。程序版本和构建 SHA 在「系统工具 → 系统信息」。
- 只读页面不再显示保存/下发动作。可编辑页面只有草稿变化时才出现「取消修改 / 保存并应用」。
- `POST /api/config/apply` 在一次事务中校验并保存，然后只排队已保存版本；相同内容重复保存不产生新修订，也不重新下发 AP。
- 仅管理员账号、密码和管理页面端口变化时只更新本地配置；AP 不会被重新配置。
- 保存成功但队列拒绝时返回「已保存，应用失败」，可单独「重试应用」。
- 诊断样本默认只保留元数据；private 99（WLAN 密钥）、private 61（AP 口令）和未知私有类型不保留载荷。
- 旧配置可直接读取。新增 `--no-wire` 和 `--demo` 仅用于隔离测试，不会绑定 UDP 或接触 AP。

升级前请备份 `/etc/openac`。`config.json` 中的 `version` 和 `retired` 仍由控制器维护，不要手工删除。上一版恢复仍只保留最近一次，并保留当前控制器身份、管理员账号、证书和下发策略。

## v0.10 AP 批量配置

本版已合并主线的统计上报、协商速率估算、负载均衡和报文诊断。系统工具可设置统计间隔并查看报文诊断。负载均衡默认关闭，启用后可触发终端重新关联。升级前请检查原配置中的 balance.enabled。客户端 SSID 仅在 AP 确认后近期上报该频段唯一服务时推断。

1. 在「AP 管理 → 分组与策略」创建分组，或为尚未上线的 AP 添加 MAC。
2. 打开「批量配置」，通过别名、IP、MAC 和分组筛选。全选只选中当前结果，筛掉的设备会取消选择。单次最多 256 台。
3. 选择目标组、别名前缀、无线服务或清除单台射频覆盖。别名按 MAC 升序从 01 编号，留空保留原名。改组默认保留单台覆盖。需要跟随组策略时，请分别选择信道和功率、无线服务的继承选项。
4. 「预览变更」显示修改前后的目标信道、功率、SSID 和来源。预览按控制器配置计算，实际结果以设备上报为准。若目标没有任何受管 SSID，须额外确认才能写入草稿。
5. 点击「写入草稿」后仍可还原。顶部「保存」写入全部草稿，「下发」沿用全网同步流程，离线 AP 在下次加入时同步。批量选择限定本次编辑的范围，下发仍会同步其他已保存的改动。

## v0.9 事件与终端历史

打开「系统状态 → 历史记录」，按时间、类型和关键词查询。每页 50 条，查询会刷新到第一页。终端表首次发现和关联上报分别标注来源，跨 AP 切换显示原 AP，离线原因包括超时和 AP 下线。记录以控制器观察到的变化为准，重启后首次观察也会记录接入。流量计数器仍待验证。

SQLite 随程序编译，数据库位于配置文件旁（默认 /etc/openac/config.json.history.sqlite3）。保护该目录及 WAL 文件，历史包含 MAC、信号强度和系统日志。近 30 天可查，启动时及每写入 256 条清理一次，最多约 10 万条。升级前的内存日志不会补录。「清屏」仅隐藏实时日志。

后台队列最多 2048 项，数据库不可用时控制器继续工作，间隔 5 秒后在新请求到达时重试。恢复后历史页显示本次进程未写入条数。强制结束进程可能丢失尚未提交的记录。

## v0.7 单台 AP 断点重试与配置恢复

- 在「AP 管理 → AP 列表」查看失败步骤。AP 拒绝指令或自动重传耗尽后，点击「重试此步骤」只重发该台 AP 的失败指令。收到成功应答后继续队列。重试仅对原会话和原下发版本有效，控制器重启或 AP 重连后需要重新同步。
- 在「系统工具 → 查看上一版」比较配置，载入草稿并核对后再保存、下发。恢复时保留当前控制器地址、管理员凭据、证书和下发策略。升级后首次保存才会生成上一版。请保护配置目录，轮换备份（默认 config.json.previous.0 和 config.json.previous.1）含明文无线密钥。
- 状态接口和实时推送同时提供已保存版本 stored_version、引擎接收版本 applied_version 和待下发标记 pending_apply。确认每台 AP 的执行结果仍需查看 AP 列表。

## v0.6 双频核对及接管

合并上游 fc6dcdab 的实机研究与本地 v0.5。升级前请备份配置并安排维护窗口。首次下发会在每个已启用频段清理 WLAN ID 0–3，再建立目标服务，可能导致终端断开和旧 SSID 消失。没有已确认绑定的 AP 再次下发也会执行清理。修改 SSID、密钥等参数时，先移除变更的旧绑定。为兼容不存在的槽位，删除的非零结果码不会中止队列，因此仍需检查 AP 上报。

- 当前目标固件使用 4 个全局服务 ID（0–3）。旧配置含超范围 ID、超过 4 条服务或企业级加密时，须先调整配置和分组引用，否则校验无法通过。不要在未评估安全要求时更改认证方式。
- “射频管理 → 双频对照”分别显示目标和真实上报。下发确认后清除上次服务列表，等待新的私有 30 上报。缺失、多出、隐藏、信道不同及过期各自提示。没有新的上报时不能据此认定服务未开启。现场用支持相应信道的终端核实广播和关联。
- 客户端页面支持按频段筛选。仅当所属 AP 在下发后有上报且上报距今不足 300 秒，且该频段只有一个非空 SSID 时才标记推断。多服务、未上报和过期时留空。此结果不能用于自动踢除或引导。
- 漫游参数由 manage_roam 开关控制。全局射频的接入信号阈值独立于漫游参数。系统工具中的 LED 指令需现场确认。
- 回环测试覆盖双频缺失、删除空槽位、重连和重启。未对实际部署环境执行升级。

## v0.5 自定义下发与故障定位

v0.5 可直接加载 v0.4 配置，v0.6 的限制见上文。升级前备份配置，留意以前只保存过的草稿。以下四项默认关闭，关闭时重放项目原有的原厂模板。打开对应页面的“下发自定义”开关，校对后保存并下发。配置作用于所有 AP，离线 AP 在下次加入时同步。关闭开关再下发可以恢复该项模板值。

| 位置 | 配置字段 | 下发范围 |
|---|---|---|
| 射频管理 → 速率设置 | manage_rates | 11a/b/g 基本、支持和组播速率代码，11n/ac/ax 掩码。组播 -1 表示自动。清零掩码对终端协商的影响待实机验证 |
| AP 管理 → 智能漫游与负载均衡 | manage_roam | 802.11k/v/r 标志和两个频段的触发阈值。关闭 k/v/r 总开关会将这三个标志清零 |
| 安全管理 | manage_defences | DHCP 白名单、IPv4 ARP 绑定、风暴抑制和保活。白名单与绑定启用时各需 1–128 条。请先核实合法 DHCP 服务器和网关，防止客户端断网 |
| 认证管理 | manage_free_auth | 替换两张免认证表。支持 IP 前缀、TCP/UDP 端口范围、源 MAC。禁用的规则跳过，未指定地址族的规则同时进入两张表。为控制报文长度，每张表最多 7 条。请保留所需 DHCP/DNS 例外 |

风暴抑制使用 defences.storm_kbps，1–1024 KB/s，0 关闭。旧版 storm_rate_pps 仅保留旧值，需按新单位重新填写。保活为 10–3600 秒，0 使用原厂 300 秒。弱信号阈值移至全局射频，每个频段单独设置，独立于防护开关。

“射频管理 → 双频对照”可核对目标和上报。下发被拒或超时时，AP 进度和事件中显示具体操作、频段或系统私有类型。控制器不会跳过失败步骤继续下发。无匹配会话的 DTLS 记录被丢弃并计入 counters.unmatched_dtls，需等待 AP 发起新握手。回环测试可核对报文和 ACK，实际无线广播、漫游和防护效果仍需实机测试。

## v0.4 分组与策略

旧配置可以直接读取。升级前备份配置文件，回退到旧版本时恢复备份，旧版本保存时会丢失分组字段。

1. 在“无线服务”和“射频管理 → 全局射频”配置全局默认值。
2. 在“AP 管理 → 分组与策略”新建分组。分别指定两个频段的信道和功率，留为“继承”的字段沿用上一级。
3. 点击“AP 管理 → AP 列表”表格第一列为 AP 分配分组、别名和单台参数。也可提前按 MAC 添加策略。
4. 核对目标值，保存后点击“下发”。在线 AP 重新同步，离线 AP 下次进入 Run 时自动同步。在“射频管理 → 双频对照”检查两个频段的目标值、AP 上报和配置进度。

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
| **Roaming control (v0.5)** | private 87 built from `config.roam` and pushed when custom roaming is enabled; **the 802.11k/v/r flags were proved on the air**: turning them off changed the beacon capability from `0x1c11` (with `RadioMeasure`) to `0x0c11`, and back |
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
| Console: radio, rates, roaming, defences, free-auth | radio blocks plus opt-in rate, roaming, defence and free-auth updates (see v0.5) |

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
apt-get install -y --no-install-recommends rustc cargo pkg-config libssl-dev build-essential
cargo build --release          # target/release/openac
cargo test --release           # 85 unit tests: framing, PRF, records, templates, radio and client decoders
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
| GET | `/api/config/previous` | preview the previous wireless settings with current controller policy |
| PUT | `/api/config` | replace it (validated, version bumped, written atomically) |
| POST | `/api/apply` | hand the stored configuration to the wire engine, optionally checking `{"version":7}` |
| POST | `/api/aps/preview` | preview a versioned draft with `config`, `macs`, optional `group`, `prefix`, `inherit_radios` and `services` (keep, inherit or {"set":[1]}). Returns changed rows and the proposed devices array. No writes. |
| POST | `/api/aps/retry` | retry one paused step using `mac`, `version` and the single-use `retry_id` |
| POST | `/api/engine/restart` | rebuild the engine (drops every DTLS session) |
| POST | `/api/history/query` | filter by `hours`, `kind`, `search`, and exclusive `before` ID. Returns rows, more and dropped |
| GET | `/api/aps`, `/api/clients`, `/api/log` | the live tables on their own |
| POST | `/api/clients/<mac>/kick` | deauthenticate one client so it re-associates |
| GET | `/api/events` | server-sent events, one JSON frame per change |

## Next

1. Verify custom settings on hardware, including roaming, DHCP and portal behaviour.
2. Band navigation, active client steering, hardware validation of load balancing and fixed channel widths.
3. Verify removal of retired WLAN bindings across AP reboots on hardware.
4. Only infer SSID from a fresh, unambiguous AP report after confirmation.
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
8. `manage_rates` is not proven to do anything. With the switch on and the 11g
   basic set changed to 12/24/48, a push the AP acknowledged left the beacon's
   supported rates untouched (`1.0* 2.0* 5.5* 11.0* 6.0 9.0 12.0 18.0` plus
   `24 36 48 54`), and a fresh Join changed nothing either. Either private 10
   means something other than the advertised rate set, or this AP expects a
   different encoding. The switch stays off until that is settled.
9. `manage_defences` and `manage_free_auth` reach the AP: with keepalive 90 s,
   512 KB/s storm suppression, one DHCP server and one ARP binding, both APs
   confirmed the push (80 steps, no rejection) and the diagnostics page showed
   private 5 `0000005a`, private 70 `01 00000200`, private 71/72 carrying the
   configured addresses. Free auth is only partial: element 42 arrives in three
   shapes and only the two rule tables are rebuilt (962 → 338 bytes for IPv4,
   1034 → 194 for IPv6). The thirty single-client tables in the burst (26-byte
   header plus one 44-byte record, family byte 0 or 1) are still whatever the
   vendor AC last sent, so their contents should not be trusted as "empty".
