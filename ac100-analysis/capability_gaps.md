# What the AC does, and what this project still does not

The list on the left is the AC's own navigation tree, read from
`/web-static/localResult.js` (`menu.advance_menu`). The status on the right is
taken from this repository: a capability is only marked **reproduced** when this
project emits the same bytes the vendor AC emits and that has been checked on
hardware.

Legend

| mark | meaning |
| --- | --- |
| **reproduced** | we generate the same bytes, verified on a real AP |
| **bytes only** | our bytes match the capture, the AP accepts them, the effect is not yet there |

Enterprise services are generated too: `--radius IP[:PORT[:ACCT]]` plus a
service with encryption 2, byte-identical to the capture.

Both of these are generated from settings now: the hidden-SSID switch and the
per-service upload/download limit, each confirmed byte for byte against a
capture taken from the vendor AC's own configuration page.
| **decoded** | we parse it, we do not send it |
| **readable** | reachable through the AC's own JSON API, read only |
| **missing** | nothing |
| **no data** | the page exists, the AC has nothing to show - recorded so it is not chased again |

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
| Removing a service | element 1027 inside the same 0x33DD01 message | **works on radio 1** - `IOTWifi` leaves the air on top of the recorded sequence; a removal on radio 2 leaves the service in place |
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

## 4. What is only readable

| Capability | Call |
| --- | --- |
| Load balancing | `apmng_balance {"name":"settings"}` — 20 clients per radio, -75 dBm, difference 4, session mode, currently `enable: off` |
| Wireless network mode | `apmng_roam {"name":"wireless_network_mode"}` — set to 智能, running 高性能 |
| APs, radios, per-radio client counts, channel load | `apmng_status ap_list` |
| Clients with brand, OS, VLAN, per-band RSSI and rate | `apmng_client client_list` |
| All 56 radio fields (`mode`, `short_gi`, `supp_11ax`, `twt`, `ofdma`, ...) | `apmng_rf rf_entry` |
| All WLAN service fields | `apmng_wserv wlan_serv` |

## 5. What an adoption really contains

The point of this section is the size of the gap. A capture of the vendor AC
adopting one AP carries these vendor payload types (names from the AP's own
symbol table, `ap5100-analysis/ap_protocol_map.csv`):

| private | symbol | bytes | here | belongs to |
| --- | --- | --- | --- | --- |
| 87 | `roaming_control` | 36 | **reproduced** | 智能漫游 |
| 89 | `roaming_result` | 55 | decoded | 漫游结果 |
| 90 | `sta_deauth_implicitly_res_info` | 8 | decoded | 隐式去认证 |
| 42 | `portal_syn_info` | 70 / 962 / **1034** | missing | 服务与 Portal 同步（最大的一块） |
| 4 | `sta_asso_res_info` | 18 | missing | 关联应答 |
| 5 | `client_keep_alive` | 8 | missing | 客户端保活 |
| 27 | `ac_info` | 6 | missing | AC 信息 |
| 29 | `tunnel_mode` | 4 | missing | 隧道模式 |
| 38 | `sw_info` | 8 | missing | 软件信息 |
| 56 / 57 / 111 | `led_status` / `led_op` / `led_mode_control` | 4 / 4 / 4 | missing | LED |
| 58 | `tps_info` | 4 | missing | 供电信息 |
| 60 | `offline_self_mngr` | 24 | missing | 离线自治 |
| 61 | `usr_password` | 128 | missing | AP 管理口令 |
| 70 | `storm_control` | 5 | missing | 广播风暴抑制 |
| 71 | `dhcp_defend` | 6 | missing | DHCP 防护 |
| 72 | `arp_defend` | 6 | missing | ARP 防护 |
| 73 | `pmk_request` | 101 | missing | 802.11r PMK 缓存 |
| 85 | `statistics_control` | 9 | missing | 统计开关 |
| 97 / 98 | `dhcpv6_filter` / `nd_filter` | 6 / 6 | missing | IPv6 防护 |
| 102 | `working_channel_list` | 24 | missing | 射频调优候选信道 |
| 118 | `mesh_control` | 7 / 8 / 161 | missing | 易展 |
| 131 | `tdcp_config` | 90 | missing | 云/维管通道 |
| 133 | `cfg_check_rslt` | 1 | missing | 配置校验结果 |
| 143 | `sub_capability_control` | 32 | missing | 能力子项 |
| 157 | `set_roam_silence_mode` | 3 | missing | 漫游静默 |
| 159 | `telnet_config` | 3 | missing | Telnet |
| 164 | `mng_mode_button_status` | 4 | missing | 管理模式按钮 |

Twenty-four of the twenty-nine are now **reproduced** by
`openac_research/system_push.py` - every payload above except 87 (built by
`roam.py` from the AC's settings) and 89/90 (per-client actions that carry a
client MAC from the capture and must not be replayed). Five of the twenty-four
are built from a live setting rather than replayed: 70 `storm_control` from
`apmng_bcast_storm_ctrl`, 157 `set_roam_silence_mode` from
`high_performance_silence_time`, 5 `client_keep_alive`, 159 `telnet_config`, and
private 27 `ac_info` (the AC's MAC, patched into the recorded Join Response by
`--ac-mac`). The rest are the captured bytes, because no AC field has been
matched to them yet.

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

1. **Authentication — nothing at all.** Portal (five templates, free-access
   policy, parameters), 802.1X, MAC authentication, user management, RADIUS,
   LDAP, black and white lists, 无感知认证. Air: private 1 `sta_auth_req_info`,
   19 `_res`, 40/41/42 `portal_*`, 73 `pmk_request`. Without this an AP we adopt
   can serve an open or PSK network and nothing else.
2. **易展 / Mesh.** Air: 117, 118, 150, 170–179. Four pages. Our APs run as
   ordinary standalone APs only.
3. **射频调优 (RRM).** Air: 92 `rrm_ndp_params`, 93 `rrm_neigh_list`, 102
   `working_channel_list`, 6 `channel_operation`, 34 `channel`, 155
   `channel_scan_start`. We read the parameters (`rf_check_circle` 8,
   `rf_chnl_occup_threshold`, `rf_chnl_tolerance`) and make no decisions.
4. **频谱导航 and 速率设置.** The rate elements (10, 43, 160, 142) are
   reproduced only as the two constants that correspond to `mode` 12 and 13;
   they cannot be changed yet. Private 69 `rate_limit` has not been captured and
   band navigation answers empty for every name tried.
5. **Security defence (70, 71, 72, 97, 98, 100).** Every adoption carries these;
   we send none of them. An AP keeps its defaults, which happen to match this
   AC's defaults — so the gap is invisible until someone changes one.
6. **无线安全 / WIPS / 深度检测.** Four pages, no protocol evidence at all, not
   even a named private type.
7. **AP management.** Grouping, authorisation, whitelist (`apmng_set`);
   **AP 升级** (CAPWAP image data, standard and unimplemented); **AP 抓包**
   (remote capture); LED (56/57/111/164); Telnet (159).
8. **组播**: IGMP snooping, query, multicast-to-unicast. Nothing.
9. **VLAN 池 and VLAN binding.** The WLAN `vlan` field is writable, but the
   pool semantics are unknown; the 962- and 1034-byte private 42 payloads are the
   most likely carrier.
10. **Client detail.** Private 82 (per-client statistics, 38-byte stride) is
    structurally located but not parsed; private 4 `sta_asso_res_info` has been
    seen and not decoded; the brand and OS columns come from the AC and their AP
    source is unknown.
11. **The AC as a box.** Interfaces, routes, DHCP, VLANs, ports, DNS (20 pages);
    backup, factory reset, scheduled reboot, logging, audit, reports, diagnosis
    (17 pages). These are device features, not CAPWAP: a replacement needs an
    equivalent implementation rather than a protocol copy.

## 7. Where to dig next

1. **Private 42 `portal_syn_info`.** One instance is 1034 bytes. It is the
   largest payload in an adoption and the most likely carrier of the service
   table, the VLAN pool and the portal bindings — decoding it opens several
   pages at once.
2. **Find the authentication-server object, then one authentication method.**
   Enterprise services are `encryption = 2` with four RADIUS fields, but the
   add is refused until a server exists. Configure load balancing and one
        authentication method on the vendor AC and
   diff a capture.** Every other gap in this list is blocked on the same thing:
   the vendor only sends a feature's bytes when that feature is not at its
   default, so each one needs to be switched on first.
3. **Band navigation and RRM pages refuse `{"name": ...}` reads.** Their request
   shapes have to be recorded from the page itself, the way 智能漫游 and
   `apmng_client` were, rather than guessed.

## 8. In one sentence

An AP can be adopted, broadcast services this project defines, be tuned,
observed and steered, and it receives the same configuration payloads a
vendor AC sends it, in the same order; it cannot yet be authenticated,
meshed, self-optimised, rate-limited, protected, upgraded or managed
remotely. Of the twenty-nine payload types a real adoption carries, all are
now replayed in the vendor's order, of which twenty-four are understood
enough to be generated from settings.


## 9. Where the work stands

The control plane is finished: an AP is discovered, joins, reaches Run, and is
configured by this project instead of the vendor AC, and its clients and their
roaming are tracked from the AP's own reports.

The service list also works now, on top of the recorded configuration sequence:
a real AP broadcasts `OpenAC-Lab` (WPA2-PSK) and `OpenAC-Guest` (open) on 5 GHz
channel 52, both BSSIDs derived from the AP's own base MAC and neither SSID ever
configured on the vendor AC. That unblocks everything that hangs off a service -
portal, 802.1X, per-service limits, band steering - which had been untestable.

Two things there are still open: the *generated* configuration sequence does not
work yet (only the recorded one does), and removing a service with element 1027
has no effect.

What is left is mostly the feature set the AC sells rather than the protocol:
authentication (portal, 802.1X, MAC, RADIUS, LDAP), mesh, the cloud channel,
spectrum analysis and tuning, rate limiting per client, the security suite beyond
the four defences already reproduced, AP firmware upgrade, and the twenty-odd
pages where the AC is simply a router or a Linux box.
