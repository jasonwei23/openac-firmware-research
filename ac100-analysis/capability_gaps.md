# What the AC does, and what this project still does not

The list on the left is the AC's own navigation tree, read from
`/web-static/localResult.js` (`menu.advance_menu`). The status on the right is
taken from this repository: a capability is only marked **reproduced** when this
project emits the same bytes the vendor AC emits and that has been checked on
hardware.

Legend

| mark | meaning |
| --- | --- |
| **reproduced** | we generate the same bytes, and a real AP acted on them |
| **bytes only** | our bytes match the capture and the AP accepts them, but the effect is not there yet |
| **decoded** | we parse it, we do not send it |
| **writable** | read and written through the AC's own JSON API; the decision or the wire format is not reproduced |
| **readable** | reachable through the AC's own JSON API, read only |
| **missing** | nothing |
| **no data** | the page exists and the AC has nothing to show - recorded so it is not chased again |

Twelve top-level menus, eighty-eight configurable pages. About forty-five of
them are wireless; the rest are the AC as a box (interfaces, routes, logging).

## 1. The inventory

| Menu | Root menu name | Pages | Wireless |
| --- | --- | --- | --- |
| 系统状态 | `sys-status` | 运行状态, 客户端状态, AP状态, 认证状态, 无感知认证用户 | yes |
| 网络设置 | `network-setting` | 接口设置, 流量统计, 静态路由 ×3, DHCP ×4, 客户端列表 ×2, SLAAC, 静态地址 ×2, VLAN 设置, 端口设置, 端口统计/监控/限速/参数/状态, DNS 代理 | no |
| AP管理 | `ap-manage` | AP管理, AP升级, 负载均衡, 智能漫游, 无线网络模式, 组播侦听/查询/组播IP | yes |
| 无线终端管理 | `wireless_terminal_mngr` | 无线终端管理, 终端识别 | yes |
| 射频管理 | `ac_rdmngr` | 射频管理, 射频调优, 速率设置, 频谱导航 | yes |
| 无线服务 | `apmng_wserv` | 无线服务, VLAN池 | yes |
| 无线安全 | `apmng_netmt` | 安全检测, 检测测试, 深度检测, 无线安全防护 | yes |
| 易展设备 | `apmng_mesh` | 易展设备列表, 易展升级, 拓扑, 易展无线终端 | yes |
| 认证管理 | `portal` | 认证模板, 多Portal, 云Portal, 远程Portal, CMCC, 免认证策略, Portal 参数, 802.1X, MAC 认证, 用户管理, 认证服务器, RADIUS, LDAP, 黑白名单 ×2 | yes |
| 安全管理 | `ac-security` | 广播风暴抑制, DHCP 防护 ×2, ARP 防护 ×2 | yes |
| 云管理 | `cloud_mngr` | 全局配置, UCL 认证 | partly |
| 系统工具 | `sys-tools` | 账号 ×3, 恢复出厂, 备份恢复, 重启, 升级, 系统管理, 诊断 ×2, Telnet, AP 抓包, 时间设置, 日志 ×4 | no |

## 2. What is reproduced

| Capability | Air format | Evidence |
| --- | --- | --- |
| WLAN service: SSID, security, VLAN, broadcast | element 1024 + vendor 37 / private 99, then private 69 per radio, private 192 when keyed | **a real AP broadcast four security modes** - open, WPA2-PSK, WPA2-Enterprise and WPA3-SAE - each on its own service, verified by what a client sees |
| Removing a service | element 1027 inside the same 0x33DD01 message | **works on radio 1** - `IOTWifi` leaves the air on top of the recorded sequence. On radio 2 both APs answer the removal with result 0, exactly as they answer the radio 1 one, so the bytes are accepted; what the air does afterwards has not been re-checked |
| Four security modes on one AC | private 9 (PSK), 99 mode 2 (enterprise) and 99 mode 4 (SAE) | a real AP brought up `Probe-Ent` as WPA2-Enterprise/CCMP with a RADIUS server this project added, next to PSK and SAE services |
| Hidden SSID | the last byte of the five-byte flag block in element 1024 | 1 broadcasts, 0 hides; verified by what a client sees |
| Per-service rate limit | private 69 before the service, `uplink`/`downlink` in kbps | bound to a service and read back from the AP's own state |
| Adoption sequence in the vendor's three bursts | the 24 recorded payloads split before the radios, between radios and services, and after the services | two APs complete every message with result 0 |
| Radio configuration: state, channel, bandwidth, power | elements 31, 1028, 1030, 1041, 1046 and 37 / private 8, 10, 43, 160, 142 | a real AP moved 6→11 and 52→149 dBm 27→17 |
| Roaming configuration: 11k/v/r, per-band trigger, kick switches, floors, rate thresholds, hysteresis, blacklist | 37 / private 87 (36 bytes) | two captures, every byte confirmed by a differential test |
| Radio tuning from the AC's own RRM settings | the per-radio block (31, 1028, 1030, 1041, 1046 and private 8) built from `apmng_rrm.settings` | **both APs moved 6 to 1 and 52 to 36**, the first entry of each candidate list |
| Adopting an AP end to end | Discovery, Join, Configuration Status, Change State, Echo, Event, Reset, DTLS 1.0 with the vendor identity | two real APs join, reach Run and serve traffic |

One dependency is part of the format: the per-radio block only takes effect when
it is sent where the vendor sends it, inside the recorded configuration
sequence. On its own an AP answers `result=0` and changes nothing.

## 3. What is decoded

| Capability | Air format |
| --- | --- |
| Client appearance, departure and address | private 2 `sta_asso_req_info` (MAC + RSSI, two shapes), 3, 77 |
| A client actually roaming | private 89 `roaming_result` (band, AP that lost it, AP that gained it, client MAC, target radio) and 90 `sta_deauth_implicitly_res_info` |
| The AP's radio state and statistics | private 37 `wireless_res_info`, 45 `_ex` |
| The AP's verdict on an ADD_WLAN | 0x33DD02 with the same id: private 37 plus result code, recorded as `wlan_ack` |
| The AP's own service list, AP to AC | private 30, 33 bytes per radio and service |
| A client's association, departure and address | private 2, 3, 77, 89, 90 |
| The AP's whole client table with band and RSSI | private 82, 38-byte records, decoded and fed into this project's client list |
| WLAN list, config version, clock | private 30, 32, 65, 141 |

## 4. What the AC's own API exposes, and what is writable

| Capability | Call |
| --- | --- |
| Load balancing | `apmng_balance {"name":"settings"}` — 20 clients per radio, -75 dBm, difference 4, session mode, currently `enable: off`; the six writable fields are round-tripped |
| Wireless network mode | `apmng_roam {"name":"wireless_network_mode"}` — set to 智能, running 高性能 |
| APs, radios, per-radio client counts, channel load | `apmng_status ap_list` |
| Clients with brand, OS, VLAN, per-band RSSI and rate | `apmng_client client_list` |
| All 56 radio fields (`mode`, `short_gi`, `supp_11ax`, `twt`, `ofdma`, ...) | `apmng_rf rf_entry` |
| All WLAN service fields | `apmng_wserv wlan_serv` |
| Multicast | `apmng_wserv igmp_settings` — writable, and the AC sends nothing for it because these APs do not claim the feature |
| Band steering | `apmng_band_navigation {"name":"settings"}` — `enable`, `5g_threshold`, `dif_threshold`, `max_fail_num`, written and read back |
| Radio candidates and limits | `apmng_rrm {"name":"settings"}` — channel candidate lists, bandwidth, power bounds; drives the tuning policy |
| RADIUS servers | `authentication` table `radius_list`, `server_addr` is a textarea of addresses |
| MAC authorisation | `authentication` table `userlist` with `user_type = mac_user`; the MAC belongs in `mac`, not `username` |
| Portal parameters | read `portal_para`, write `portal` |

## 5. What an adoption really contains

The point of this section is the size of the gap. A capture of the vendor AC
adopting one AP carries these vendor payload types (names from the AP's own
symbol table, `ap5100-analysis/ap_protocol_map.csv`):

| private | symbol | bytes | what this project does with it | belongs to |
| --- | --- | --- | --- | --- |
| 87 | `roaming_control` | 36 | **reproduced** | 智能漫游 |
| 89 | `roaming_result` | 55 | decoded | 漫游结果 |
| 90 | `sta_deauth_implicitly_res_info` | 8 | decoded | 隐式去认证 |
| 42 | `portal_syn_info` | 26 / 27 / 70 / 962 / **1034** | endpoint, flag and per-client shapes decoded and replayed; the two tables are copied | 服务与 Portal 同步（最大的一块） |
| 4 | `sta_asso_res_info` | 18 | decoded | 关联应答 |
| 5 | `client_keep_alive` | 8 | **reproduced**, from a setting | 客户端保活 |
| 27 | `ac_info` | 6 | **reproduced**, from a setting | AC 信息 |
| 29 | `tunnel_mode` | 4 | replayed, layout unknown | 隧道模式 |
| 38 | `sw_info` | 8 | replayed, layout unknown | 软件信息 |
| 56 / 57 / 111 | `led_status` / `led_op` / `led_mode_control` | 4 / 4 / 4 | replayed, layout unknown | LED |
| 58 | `tps_info` | 4 | replayed, layout unknown | 供电信息 |
| 60 | `offline_self_mngr` | 24 | replayed, layout unknown | 离线自治 |
| 61 | `usr_password` | 128 | decoded, not sent | AP 管理口令 |
| 70 | `storm_control` | 5 | **reproduced**, from a setting | 广播风暴抑制 |
| 71 | `dhcp_defend` | 6 | replayed, layout unknown | DHCP 防护 |
| 72 | `arp_defend` | 6 | replayed, layout unknown | ARP 防护 |
| 73 | `pmk_request` | 101 | replayed, layout unknown | 802.11r PMK 缓存 |
| 85 | `statistics_control` | 9 | replayed, layout unknown | 统计开关 |
| 97 / 98 | `dhcpv6_filter` / `nd_filter` | 6 / 6 | replayed, layout unknown | IPv6 防护 |
| 102 | `working_channel_list` | 24 | replayed, layout unknown | 射频调优候选信道 |
| 118 | `mesh_control` | 7 / 8 / 161 | replayed, layout unknown | 易展 |
| 131 | `tdcp_config` | 90 | replayed, layout unknown | 云/维管通道 |
| 133 | `cfg_check_rslt` | 1 | replayed, layout unknown | 配置校验结果 |
| 143 | `sub_capability_control` | 32 | replayed, layout unknown | 能力子项 |
| 157 | `set_roam_silence_mode` | 3 | **reproduced**, from a setting | 漫游静默 |
| 159 | `telnet_config` | 3 | **reproduced**, from a setting | Telnet |
| 164 | `mng_mode_button_status` | 4 | replayed, layout unknown | 管理模式按钮 |

The system push carries twenty-four of them. Four are generated from a live
setting rather than copied - 5 `client_keep_alive`, 70 `storm_control` from
`apmng_bcast_storm_ctrl`, 157 `set_roam_silence_mode` from
`high_performance_silence_time`, and 159 `telnet_config` - and private 27
`ac_info` is written into the recorded Join Response by
`patch_join_response()` when `--ac-mac` is given. Private 87 is rebuilt from the AC's own roaming
configuration by `roam.py`, and private 4 is sent as the association response by
`clients.py`. Everything else is captured bytes, because no AC field has been
matched to them; private 42 is the largest of those, at 1034 bytes. Private 89
and 90 are per-client actions that carry a client MAC and must not be replayed,
and 29, 56, 61, 73, 133 and 143 are not sent by this project at all.

Verified on hardware: with `--system-push`, both APs answered **30 of 30**
Configuration Updates with result code 0, and their client events kept arriving
throughout - seven clients with live RSSI in the controller's table while it
stood in for the AC.

That closes the *transport* of these features, not their meaning. The
configuration behind the payloads we replay is not mapped field by field yet, so
a setting changed on a real AC would not reach the AP through us.

## 5a. Out of scope

These are deliberately not being implemented, by decision rather than by gap:
cloud management (global configuration and UCL authentication), the detection
test and deep detection pages, backup and restore, factory reset, scheduled
reboot, the four logging pages, diagnosis, AP packet capture, and accounts. What
remains in scope is the wireless feature set plus the AC's routing side.

## 6. The gaps, in the order they matter

1. **Portal, beyond its parameters.** The global object is writable, and private
   42 is now split open as far as a differential could take it: the three
   26-byte endpoint records carry the portal's HTTP port, the 27-byte one carries
   a single flag, and the 70-byte one carries a per-client state byte and MAC.
   What is left is the two large tables - 962 and 1034 bytes, six fixed records
   each, unmoved by the HTTPS, SSO, escape and idle-timer switches - and the five
   templates, the free-access policy and the built-in, local, remote and CMCC
   variants behind them.
2. **易展 / Mesh.** Air: 117, 118, 150, 170-179. Four pages. Our APs run as
   ordinary standalone APs only.
3. **Radio resource measurement.** Private 92 `rrm_ndp_params`, 93
   `rrm_neigh_list`, 102 `working_channel_list`, 6 `channel_operation`, 34
   `channel`, 155 `channel_scan_start` are all unread. What is reproduced is the
   static half: the AC's candidate lists decide the channel, band and power, with
   no measurement behind the choice.
4. **Rates.** The rate elements (10, 43, 160, 142) are reproduced only as the
   two constants that correspond to `mode` 12 and 13; per-client and per-service
   rate limiting exists, but the rate sets a client is offered cannot be
   trimmed yet.
5. **Security defence (70, 71, 72, 97, 98, 100).** The captured bytes are
   replayed, so an AP ends up with this AC's defaults, but no field has been
   matched to a setting. Someone changing 广播风暴抑制 or DHCP 防护 on a real AC
   would see nothing arrive through us, and the gap stays invisible until they
   do.
6. **无线安全 / WIPS / 深度检测.** Four pages, no protocol evidence at all, not
   even a named private type.
7. **AP management.** Grouping, authorisation, whitelist (`apmng_set`);
   **AP upgrade** (CAPWAP image data, standard and unimplemented); **AP capture**
   (remote capture); LED (56/57/111/164); Telnet (159).
8. **VLAN pool and VLAN binding.** The WLAN `vlan` field is writable, but the
   pool semantics are unknown; the 962- and 1034-byte private 42 payloads are
   the most likely carrier.
9. **Client detail.** Private 82 is parsed for band and RSSI; 27 of its 38 bytes
   are still unexplained, including whatever carries rates and traffic. The
   brand and OS columns come from the AC and their AP source is unknown; on this
   bench all 22 clients report `---` for both, so there is nothing to copy.
10. **The AC as a box.** Interfaces, routes, DHCP, VLANs, ports, DNS (20 pages);
    backup, factory reset, scheduled reboot, logging, audit, reports, diagnosis
    (17 pages). These are device features, not CAPWAP: a replacement needs an
    equivalent implementation rather than a protocol copy.

## 7. Where to dig next

1. **Private 42 `portal_syn_info`.** One instance is 1034 bytes. It is the
   largest payload in an adoption and the most likely carrier of the portal
   bindings, the VLAN pool and the authentication template the AP has to run —
   decoding it opens several pages at once, and it is the only thing standing
   between this project and a portal that a client can actually be redirected
   by.
2. **Ask an AP for its service list.** Private 30 is how an AP says what it is
   serving, and it is the only closed loop the protocol offers on a push. The
   vendor AC gets that report; a stand-in did not, in any of the last three
   captures. Find what makes an AP volunteer it, and every push becomes
   verifiable from the log instead of from a wifi scan.
3. **The generated configuration sequence.** Only the recorded one makes pushes
   take effect. The difference is in the order and content of the twenty-four
   blocks, not in the individual payloads, which are byte-identical. Until this
   is understood the stand-in has to replay a capture of a real adoption.
4. **The last 27 bytes of private 82.** Rates and traffic are in there
   somewhere. The AC's own client table has the columns to compare against, but
   only while clients are associated, which is why this keeps getting deferred.

## 8. In one sentence

An AP can be adopted, broadcast services this project defines in four security
modes, be tuned, observed, steered and authenticated, and it receives the same
configuration payloads a vendor AC sends it, in the same order; it cannot yet
run a portal, be meshed, measure its own spectrum, be protected beyond the four
defaults, upgraded or managed remotely. Every private payload a real adoption
carries is replayed in the vendor's order; seven of them are generated from
settings rather than copied, and the portal's block is copied without being
understood.

## 9. Where the work stands

The control plane is finished: an AP is discovered, joins, reaches Run, and is
configured by this project instead of the vendor AC, and its clients and their
roaming are tracked from the AP's own reports.

The service list works on top of the recorded configuration sequence. On one
real AP, at the same time, this stands up an open network, a WPA2-PSK network, a
WPA2/WPA3-SAE network with a hidden SSID, and a WPA2-Enterprise network whose
RADIUS server was added through the vendor AC's own API; each BSSID is derived
from the AP's base MAC, none of the SSIDs was ever configured on the vendor AC,
and per-service rate limits are bound alongside. Removing a service works on
radio 1, and both APs acknowledge removals on either radio with result 0.

The AC's own API is covered for the wireless set: services, radio candidates,
multicast, roaming, band steering, load balancing, RADIUS servers, MAC
authorisation, portal parameters, and `save_cfg` so that any of it survives a
reboot.

Three things are open and each of them is a piece of protocol rather than a
feature: the *generated* configuration sequence still does not make pushes take
effect, only the recorded one does; nothing has made an AP report its service
list back to us, so a push can only be confirmed with a wifi scan; and the
portal's AP side, private 42, is undecoded.

What is left after that is the part of the AC that is a box rather than an
access point: mesh, spectrum analysis, the security suite beyond the four
defences already reproduced, AP firmware upgrade, and the twenty-odd pages where
the AC is simply a router or a Linux host.
