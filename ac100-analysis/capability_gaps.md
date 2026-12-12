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
| Rate sets: 11a, 11b, 11g basic/supported/multicast and the 11n mask | private 10, one window per rate set; 11ac and 11ax in 43 and 160 | three differentials map every window and the whole table read from the AC reproduces **four captures** byte for byte on both radios |
| DHCP and ARP/ND defences | private 71 (7-byte records, typed address), 72 (10-byte address+MAC), 97 (17-byte MAC-only), 98 | three captures over different bindings; a live session shows each AP receiving its own records and an unbound AP the zero header |
| A push reaching an AP that holds **no** configuration | private 133 `cfg_check_rslt` (`01`) in the event response, and private 65 (16-byte AC checksum) closing the burst | an AP with an empty configuration applied nothing until both were sent; with them its radio moved to the pushed channel and four BSS came up |
| Adopting an AP end to end | Discovery, Join, Configuration Status, Change State, Echo, Event, Reset, DTLS 1.0 with the vendor identity | two real APs join, reach Run and serve traffic |

One dependency is part of the format: the per-radio block only takes effect when
it is sent where the vendor sends it, inside the recorded configuration
sequence. On its own an AP answers `result=0` and changes nothing.

## 3. What is decoded

| Capability | Air format |
| --- | --- |
| Client appearance, departure and address | private 2 `sta_asso_req_info` (MAC + RSSI, two shapes), 3, 77 |
| A client actually roaming | private 89 `roaming_result` (band, AP that lost it, AP that gained it, client MAC, target radio) and 90 `sta_deauth_implicitly_res_info` |
| The AP's radio state and statistics | private 37 `wireless_res_info` (radio, mode, channel, power) and 45 `_ex` - which grows from three bytes to six once a radio is configured and running |
| The AP's verdict on an ADD_WLAN | 0x33DD02 with the same id: private 37 plus result code, recorded as `wlan_ack` |
| A channel measurement | private 155 `channel_scan_start` (flag, then per-band ASCII channel ranges) and 156 `channel_scan_result` (count, then nine bytes per channel: channel, value, seven zeros) |
| The AP's config checksum report | private 65, 16 bytes, in a WTP Event right after Run; the AC answers private 133 `cfg_check_rslt` = `01` |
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
| A radio tune | `do apmng_rrm manual_rrm`, with `apmng_rrm rrm_status` polled while it runs; about five minutes, and it moves every AP's channel |
| Rate sets per PHY | `apmng_rate` with the six `rate_11*` entries; the numbers are wire codes, twice the Mbps |
| DHCP servers and ARP/ND entries, and their per-AP bindings | `apmng_dhcp_defense` tables `dhcp_filter` and `ap_list`, `apmng_arpdefend` tables `usr_bind` and `ap_list`; `bind_status` is only meaningful under an `ap_id` filter |
| RADIUS servers | `authentication` table `radius_list`, `server_addr` is a textarea of addresses |
| MAC authorisation | `authentication` table `userlist` with `user_type = mac_user`; the MAC belongs in `mac`, not `username` |
| Portal parameters | read `portal_para`, write `portal` |
| Portal rules, jump pages, free-access policy | `authentication` tables `portal_auth_list`, `jump_page_list`, `free_auth_list` — readable; `portal_auth_list` refuses a filterless read |
| MAC authentication and its lists | `authentication` name `macauth` (the mode, writable) plus table `mac_auth_list`, which is also what 黑白名单 reads |
| Sessions and the client cache | `authentication` tables `auth_session_list` and `nonsense_list` |
| Authentication server groups | `authentication` table `server_group_list` |
| AP groups | `apmng_set` tables `group_list` and `model_list` |

## 5. What an adoption really contains

The point of this section is the size of the gap. A capture of the vendor AC
adopting one AP carries these vendor payload types (names from the AP's own
symbol table, `ap5100-analysis/ap_protocol_map.csv`):

| private | symbol | bytes | what this project does with it | belongs to |
| --- | --- | --- | --- | --- |
| 87 | `roaming_control` | 36 | **reproduced** | 智能漫游 |
| 89 | `roaming_result` | 55 | decoded | 漫游结果 |
| 90 | `sta_deauth_implicitly_res_info` | 8 | decoded | 隐式去认证 |
| 42 | `portal_syn_info` | 26 / 27 / 70 / 962 / **1034** | all four shapes decoded; the two tables **reproduced**, from the AC's `free_auth_list` | 免认证策略同步 |
| 4 | `sta_asso_res_info` | 18 | decoded | 关联应答 |
| 5 | `client_keep_alive` | 8 | **reproduced**, from a setting | 客户端保活 |
| 27 | `ac_info` | 6 | **reproduced**, from a setting | AC 信息 |
| 29 | `tunnel_mode` | 4 | replayed, layout unknown | 隧道模式 |
| 38 | `sw_info` | 8 | replayed, layout unknown | 软件信息 |
| 56 / 57 / 111 | `led_status` / `led_op` / `led_mode_control` | 4 / 4 / 4 | replayed, layout unknown | LED |
| 58 | `tps_info` | 4 | replayed, layout unknown | 供电信息 |
| 60 | `offline_self_mngr` | 24 | replayed, layout unknown | 离线自治 |
| 61 | `usr_password` | 128 | decoded, not sent | AP 管理口令 |
| 65 | `config_checksum` | 16 | **reproduced**, from `--post-checksum` | AP 配置校验和 |
| 70 | `storm_control` | 5 | **reproduced**, from a setting | 广播风暴抑制 |
| 71 | `dhcp_defend` | 6 + 7 per server | **reproduced**, from the AP's bindings | DHCP 防护 |
| 72 | `arp_defend` | 6 + 10 per entry | **reproduced**, from the AP's bindings | ARP 防护 |
| 73 | `pmk_request` | 101 | replayed, layout unknown | 802.11r PMK 缓存 |
| 85 | `statistics_control` | 9 | replayed, layout unknown | 统计开关 |
| 97 | `dhcpv6_filter` | 6 + 17 per MAC server | **reproduced**, from the AP's bindings | IPv6 防护 |
| 98 | `nd_filter` | 6 | the flag is reproduced, the record is not | IPv6 ND 防护 |
| 102 | `working_channel_list` | 24 | replayed, layout unknown | 射频调优候选信道 |
| 118 | `mesh_control` | 7 / 8 / 161 | replayed, layout unknown | 易展 |
| 131 | `tdcp_config` | 90 | replayed, layout unknown | 云/维管通道 |
| 133 | `cfg_check_rslt` | 1 | **reproduced** in the event response to private 65 | 配置校验结果 |
| 143 | `sub_capability_control` | 32 | replayed, layout unknown | 能力子项 |
| 155 | `channel_scan_start` | 25 | decoded and built | 射频调优测量 |
| 156 | `channel_scan_result` | 1 + 9 per channel | decoded | 射频调优测量 |
| 157 | `set_roam_silence_mode` | 3 | **reproduced**, from a setting | 漫游静默 |
| 159 | `telnet_config` | 3 | **reproduced**, from a setting | Telnet |
| 164 | `mng_mode_button_status` | 4 | replayed, layout unknown | 管理模式按钮 |

The system push carries twenty-three payloads across eighteen of those types,
and none of them is private 42. Six are generated from a live setting rather
than copied - 5 `client_keep_alive`, 70 `storm_control` from
`apmng_bcast_storm_ctrl`, 71/72/97 from the AP's own bindings, 157
`set_roam_silence_mode` from `high_performance_silence_time`, and 159
`telnet_config`. Private 27 `ac_info` is written into the recorded Join Response
by `patch_join_response()` when `--ac-mac` is given, private 65 closes the burst
when `--post-checksum` is given, and private 133 answers the AP's checksum report
on every session. Private 87 is rebuilt from the AC's own roaming configuration
by `roam.py`, and private 4 is sent as the association response by `clients.py`.
Everything else is captured bytes, because no AC field has been matched to them.

Private 42 is excluded from that push on evidence, not for want of a decoder:
dropping every 42 from the recorded sequence still brings a service up, while a
generated push that carried its own 42 records did not. `portal.py` decodes all
four shapes and rebuilds every one of them, and `--free-auth` builds the two
large tables from the AC's own policy list; nothing in the default running path
sends the type, and the recorded sequence - which `--system-push` replays and
which does bring a service up - still carries the captured 42 blocks unless
`--free-auth` is given. For the six policies this AC ships, the built tables are
byte-identical to the captured ones, so replacing them changes nothing.
Private 89 and 90 are per-client actions that carry a client MAC and must not be
replayed, and 29, 56, 61, 73 and 143 are not sent by this project at all.

Verified on hardware: with `--system-push`, both APs answered **30 of 30**
Configuration Updates with result code 0, and their client events kept arriving
throughout - seven clients with live RSSI in the controller's table while it
stood in for the AC. On an AP with no configuration at all the same push only
lands once private 133 and 65 are in it, which is what makes a bring-up from
scratch work.

That closes the *transport* of these features, not their meaning. The
configuration behind the payloads we replay is not mapped field by field yet, so
a setting changed on a real AC would not reach the AP through us - except for the
eight types that are now built from a setting.

## 5a. Out of scope

These are deliberately not being implemented, by decision rather than by gap:
cloud management (global configuration and UCL authentication), the detection
test and deep detection pages, backup and restore, factory reset, scheduled
reboot, the four logging pages, diagnosis, AP packet capture, and accounts. What
remains in scope is the wireless feature set plus the AC's routing side.

## 6. The gaps, in the order they matter

1. **Portal, beyond its parameters.** The global object is writable, and private
   42 is now split open: the three 26-byte endpoint records carry the portal's
   HTTP port, the 27-byte one carries a single flag, the 70-byte one carries a
   per-client state byte and MAC, and the two large tables are the AC's
   `free_auth_list` - one table per address family, one fixed-width record per
   enabled policy (see "The two private-42 tables are the free-auth policy list"
   in the hardware notes). What is left is the five portal templates, the
   built-in, local, remote and CMCC variants, and the jump pages - none of which
   has been tied to a payload yet.

   The AC side is now readable even though the AP side is not. Clicking the ten
   pages under 认证管理 turned up one object per page (see "The authentication
   pages, and what each one asks for" in the hardware notes):

   | page | object | read |
   | --- | --- | --- |
   | 跳转页面 | `authentication` table `jump_page_list` | yes |
   | 组合认证 | `authentication` table `portal_auth_list`, twelve-way filter | yes |
   | 云认证 / 远程Portal / CMCC Portal | the same table, one `*_enable` filter each | yes |
   | 免认证策略 | `authentication` table `free_auth_list` | yes, add and delete too |
   | 认证状态 | `authentication` table `auth_session_list` | yes |
   | 无感知认证用户 | `authentication` table `nonsense_list` | yes |
   | MAC认证 / MAC黑白名单 | `authentication` name `macauth` (mode) + table `mac_auth_list` | yes, mode writable |
   | 认证服务器 | `authentication` table `server_group_list` | yes |

   The write body for adding a jump page is not recorded - it needs a template
   upload - so that one is not implemented. The free-access policy writes are:
   `{"method":"add","authentication":{"table":"free_auth_list","para":{...}}}`
   with the page's own field names, and a delete that filters on the policy
   **name** (a filter on the id answers success and removes nothing). Both are
   in `ac_api` as `add_free_auth_policy()` and `delete_free_auth_policies()`, and
   the MAC authentication mode round-trips as well.
2. **易展 / Mesh.** Air: 117, 118, 150, 170-179. Four pages. Our APs run as
   ordinary standalone APs only.
3. **Radio resource measurement.** The measurement itself is decoded: 立即调优
   makes the AC send private 155 `channel_scan_start` (a flag and per-band ASCII
   channel ranges) and each AP answer with private 156 `channel_scan_result` (a
   count and nine bytes per channel: channel, value, seven zeros). Both APs then
   moved to the channel with the smallest value - 6 on 2.4 GHz, 40 on 5 GHz.
   What is not settled is what `value` measures, how the AC combines the APs'
   reports, and whether it separates them; and private 92 `rrm_ndp_params`, 93
   `rrm_neigh_list` and 34 `station channel` still have never appeared, because
   this tune only exercises the channel scan. Our side of it is
   `tuning.decode_scan_request()`, `decode_scan_result()` and
   `quietest_channel()`; the AC still makes the decision and pushes the radio
   block.
4. **Rates.** Settled. `apmng_rate` is read and written, and three differentials
   mapped private 10 completely: 11a basic at offset 1, 11a supported at 9, 11a
   multicast at 17, 11b basic at 18, 11b supported at 22, 11b multicast at 26,
   11g basic at 27, 11g supported at 39, 11g multicast at 51 and the 11n mask at
   53, with the 11ac and 11ax masks in 43 and 160. `--rates` builds the block
   from the rate table the AC returns and reproduces all four captures.
5. **Security defence (70, 71, 72, 97, 98, 100).** Settled for 71, 72 and 97.
   Private 70 is one enable byte and a 32-bit rate, proved by a differential
   against `apmng_bcast_storm_ctrl`; 71, 72 and 97 are the DHCP servers and
   ARP/ND entries bound to one AP, decoded from three captures over different
   bindings and rebuilt byte for byte by `system_push`. 98 `nd_filter` has never
   carried an entry here (no IPv6 addressing on this bench), so only its flag
   byte is measured and its record is assumed to follow 97. 100 is untouched.
6. **无线安全 / WIPS / 深度检测.** Four pages, no protocol evidence at all, not
   even a named private type.
7. **AP management.** Grouping, authorisation, whitelist (`apmng_set`, whose
   `group_list` and `model_list` tables the 防御 pages read);
   **AP upgrade** (CAPWAP image data, standard and unimplemented); **AP capture**
   (remote capture); LED (56/57/111/164); Telnet (159).
8. **VLAN pool and VLAN binding.** The WLAN `vlan` field is writable, but the
   pool semantics are unknown. The private-42 tables carry one unused four-byte
   slot before the MAC in each record (`+16` in the IPv4 shape), which is the
   obvious candidate for a VLAN or a bind type, and `bind_vlan_type` is the one
   `free_auth_list` field no capture has moved yet.
9. **Client detail.** Private 82 is parsed for band and RSSI; 27 of its 38 bytes
   are still unexplained, including whatever carries rates and traffic. The
   brand and OS columns come from the AC and their AP source is unknown; on this
   bench all 22 clients report `---` for both, so there is nothing to copy.
10. **The AC as a box.** Interfaces, routes, DHCP, VLANs, ports, DNS (20 pages);
    backup, factory reset, scheduled reboot, logging, audit, reports, diagnosis
    (17 pages). These are device features, not CAPWAP: a replacement needs an
    equivalent implementation rather than a protocol copy.

## 7. Where to dig next

1. **The portal templates.** The two large private-42 tables are settled, which
   removes the biggest payload in an adoption: what is left of the type is the
   five 认证模板, the built-in, local, remote and CMCC Portal variants and the
   jump pages. Those are what a client is actually redirected *to*, and the AC
   holds them in `portal_auth_list` and `jump_page_list`, so the differential is
   available: change one template field, save, reboot, diff the private 42
   payloads the same way the free-auth tables were cracked.
2. **Ask an AP for its service list.** Private 30 is how an AP says what it is
   serving, and it is the only closed loop the protocol offers on a push. A
   vendor capture carries it once per AP, 74 bytes, and the controller already
   parses it into `ap_wlans()`; a stand-in AC has never received one. Find what
   makes an AP volunteer it and every push becomes verifiable from the log
   instead of from a wifi scan.
3. **Which part of the portal sync breaks a bring-up.** The generated sequence
   works now that private 42 is out of it, so the sync is not required and this
   project's version of it was actively harmful. Isolating which shape does it -
   the per-client records, the flag, the two tables or their order - would say
   what the AP really does with the type.
