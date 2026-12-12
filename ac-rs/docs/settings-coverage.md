# OpenAC 设置覆盖矩阵

本表对应 OpenAC 0.11 控制台（`ac-rs/src/assets/index.html` 与 `app.js`）中可见的设置项。状态按证据分级：

- **可编辑**：控制台可以修改并写入配置。
- **已持久化**：`POST /api/config/apply` 校验并原子写入 JSON。
- **已排队**：协议引擎接受该版本并开始逐 AP 下发。
- **AP 已应答**：AP 返回对应的 CAPWAP/私有元素成功结果码。
- **AP 已上报**：AP 随后的服务、射频或客户端表与目标值一致。
- **独立验证**：在 AP 之外（终端、抓包、交换机或人工检查）确认行为。

任何一级都不能由前一级自动推出。特别是“AP 已应答”不等于“配置已经生效”。

| 位置 | 中文标签 | Rust 字段 | 单位/取值 | 校验 | 默认 | 继承/作用域 | 生效条件与重启影响 | 实现证据 | 验收测试 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 系统工具 → 系统信息 | 程序版本 | `CARGO_PKG_VERSION` | 语义版本 | 编译期 | 0.11.0 | 只读 | 无 | 状态接口 `build.release` | 浏览器：系统信息 |
| 系统工具 → 系统信息 | 构建 | `OPENAC_BUILD_SHA` | 短 SHA | 编译期 | unknown | 只读 | 无 | `build.rs` 与 `--version` | `openac --version` |
| 系统工具 → 管理账号 | 管理员账号 | `ac.admin_user` | 1–64 字符 | 非空 | `admin` | 全局 | 下一次 HTTP 请求立即生效 | HTTP Basic 校验读取存储配置 | `http::tests::api_requires_a_header_and_never_a_url_credential` |
| 系统工具 → 管理账号 | 新密码 | `ac.admin_password` | 5–255 字符；留空不修改 | 长度 | 合成占位值 | 全局 | 下一次 HTTP 请求立即生效；不触发 AP 下发 | 同上；本地写入 0600 | 同上；保存后重新登录 |
| 系统工具 → 控制器设置 | 控制器名称 | `ac.name` | 1–32 字节 | 非空/长度 | `TL-AC100` | 全局 | 下一次 Join/配置下发；触发 AP 重新同步 | CAPWAP AC Name 元素 | 单元：`Config::problems`；PVE：保存并应用 |
| 系统工具 → 控制器设置 | AC MAC | `ac.mac` | 6 字节 MAC | `parse_mac` | `24:5a:5f:46:d4:df` | 全局 | 下一次 Join/托管地址；触发 AP 重新同步 | Join Response 的 `ac_info` 补丁 | 单元：`patch_join_mac` |
| 系统工具 → 控制器设置 | 控制器地址 | `ac.ipv4` | IPv4 | 可解析 | `192.168.99.253` | 全局 | 下一次 Join/配置下发；触发 AP 重新同步 | CAPWAP Control IPv4、状态响应补丁 | 单元：`patch_status_address` |
| 系统工具 → 控制器设置 | CAPWAP 端口 | `ac.port` | 1024–65535 | 范围 | 5246 | 全局 | 修改会重建协议引擎（UDP 重新绑定） | `Engine::run` 绑定 | PVE：引擎重启后端口检查 |
| 系统工具 → 控制器设置 → 高级 | 管理页面端口 | `ac.http_port` | 1–65535 | 范围 | 8080 | 全局 | 仅影响管理页面；需要重启整个服务，不触发 AP 下发 | `main.rs` 默认监听 | PVE：`--listen` 覆盖说明 |
| 系统工具 → 控制器设置 → 高级 | 绑定网卡 | `ac.bind_device` | 网卡名或空 | 绑定失败在引擎状态报告 | 空 | 全局 | 修改会重建协议引擎 | `UdpSocket` 绑定 | PVE：引擎消息 |
| 系统工具 → 统计上报 | 上报统计 | `statistics.enabled` | 布尔 | 无 | 开启 | 全局 | 触发 AP 重新同步；私有 85 | private 85 构建 | 单元：`telemetry` |
| 系统工具 → 统计上报 | 上报间隔 | `statistics.interval_seconds` | 秒，5–3600 | 范围 | 120 | 全局 | 同上 | private 85 | 单元：`telemetry` |
| 维护 → 指示灯 | 面板指示灯 | `led.enabled` | 布尔 | 无 | 开启 | 全局 | 触发 AP 重新同步；私有 57；实验 | private 57 构建 | 单元：`led`；实机未验证 |
| 维护 → 协议与诊断 | AP 配置校验和 | `push.checksum` | 32 位十六进制或空 | 长度/十六进制 | 抓包值 | 全局 | 触发 AP 重新同步；私有 65 | 下发队列最后一步 | 单元：Checksum 步骤 |
| 维护 → 协议与诊断 | 私钥/证书/模板路径 | `push.key` 等 | 路径 | 读取失败在引擎状态报告 | `/etc/openac/...` | 全局 | 触发协议引擎重建 | `Identity::from_files`、`Templates::load` | PVE：引擎状态 |
| 无线服务 → 服务列表 | SSID | `services[].ssid` | 1–32 字节 | 非空/长度 | `OpenAC` | 服务全局；由分组/单台服务列表选择 | 元素 1024；修改会先删旧绑定再添加 | `wlan::add_wlan` | 单元：`the_captured_service_layout_is_reproduced` |
| 无线服务 → 服务列表 | 加密方式 | `services[].security` | 开放/WPA/WPA2/WPA3 | 企业级被拒绝 | WPA2 | 服务全局 | private 99；修改触发重新下发 | `wlan::security`/`encryption_of` | 单元：`a_secured_service_carries_the_key_and_the_mode` |
| 无线服务 → 服务列表 | 密钥 | `services[].psk` | 8–63 字符 | 长度 | 合成占位值 | 服务全局 | private 99；诊断中隐去 | `wlan::security` | 单元：`a_security_element_never_keeps_its_payload_sample` |
| 无线服务 → 服务列表 | 工作频段 | `band_2g`/`band_5g` | 布尔 | 至少一个 | 双频 | 服务全局 | 决定元素 1024 发送到哪些射频 | `Plan::service_steps` | 单元：`scoped_wlans_and_radio_blocks_follow_group_changes` |
| 无线服务 → 服务列表 | 启用服务 | `services[].enabled` | 布尔 | 无 | 开启 | 服务全局 | 停用后不再添加，旧绑定进入 retired | `Plan::bindings` | 单元：同上 |
| 无线服务 → 高级 | 隐藏 SSID | `services[].hidden` | 布尔 | 无 | 否 | 服务全局 | 元素 1024 标志位 | `wlan::add_wlan` | 单元：`a_hidden_service_flips_the_last_flag` |
| 无线服务 → 高级 | VLAN | `services[].vlan` | 1–4094 或空 | 范围 | 空 | 服务全局 | private 99；上游 VLAN 供应未验证 | `wlan::security` | 单元：字节布局；实机未独立验证 |
| 无线服务 → 高级 | 上/下行限速 | `limit_up_kbps`/`limit_down_kbps` | kbit/s，0 不限 | 非负 | 0 | 服务全局 | private 69 | `wlan::bandwidth` | 单元：步骤构建；实机未验证 |
| 无线服务 → 高级 | 客户端上限 | `services[].client_limit` | 0–500 | 非负 | 0 | 服务全局 | **当前固件没有下发字段；正常设置中隐藏，仅保留旧值** | 仅参与 `service_signature` | 文档/兼容性测试 |
| 无线服务 → 服务列表 | 部署范围 | 派生 | AP/分组计数 | 无 | — | 单台 > 分组 > 全局 | 只读预览，使用与 `Config::plan` 相同的层级 | `planFor` 与 `Config::plan` | 浏览器：服务范围预览 |
| AP 管理 → AP 列表 | 分组 | `devices[].group` | 分组名或空 | 引用存在 | 空 | 单台 | 改变后触发 AP 重新同步 | `Config::plan` | 单元：`layered_and_isolated` |
| AP 管理 → 分组与策略 | 分组名称 | `groups[].name` | 1–64 字节 | 非空/唯一 | — | — | 仅组织作用 | `validate_profiles` | 单元：`reject_bad_profiles` |
| AP 管理 → 分组与策略 | 信道 | `policy.radios[].channel` | 频段内合法信道或空 | `valid_channel` | 空=继承 | 单台 > 分组 > 全局 | 元素 1028；触发 AP 重新同步 | `radio::configured_block` | 单元：`defaults_match_the_recording` |
| AP 管理 → 分组与策略 | 信道频宽 | `policy.radios[].width` | 仅 `auto` 或空 | 枚举 | 空=继承 | 单台 > 分组 > 全局 | 当前始终自动；不写入固定 MHz | `Config::plan`、`width_note` | 单元：继承；浏览器：来源显示 |
| AP 管理 → 分组与策略 | 功率 | `policy.radios[].tx_power_dbm` | 1–30 dBm 或空 | 范围 | 空=继承 | 单台 > 分组 > 全局 | 元素 1041；触发 AP 重新同步 | `radio::configured_block` | 单元：同上；实机信道/功率已验证 |
| AP 管理 → 分组与策略 | 无线服务 | `policy.services` | 服务 ID 列表或 null | 引用存在/唯一 | null=继承 | 单台 > 分组 > 全局 | 显式空列表会移除该范围全部受管 SSID | `Plan::bindings` | 单元：`reject_bad_profiles`；浏览器：批量和范围 |
| AP 管理 → 批量配置 | 分组/别名/继承/服务 | 派生 `devices` | 1–256 台 | `Batch::preview` | — | 单台 | 只写草稿；保存并应用后下发 | `batch.rs` | 单元：批量测试；浏览器：预览 |
| 射频管理 → 射频设置 | 信道 | `radios[].channel` | 2.4G 1–13；5G 36–165 | `valid_channel` | 6/36 | 全局 | 元素 1028；触发 AP 重新同步 | `radio::configured_block` | 实机 ch6/ch40→ch1/ch149 |
| 射频管理 → 射频设置 | 发射功率 | `radios[].tx_power_dbm` | 1–30 dBm | 范围 | 20/23 | 全局 | 元素 1041 | `radio::configured_block` | 实机功率已变更 |
| 射频管理 → 射频设置 | 射频启用 | `radios[].enabled` | 布尔 | 无 | 开启 | 全局 | 元素 31；关闭后不发送服务 | `Plan::bindings` | 单元 |
| 射频管理 → 射频设置 | 接入信号阈值 | `radios[].rssi_kick_dbm` | −95–0 dBm，0 关闭 | 范围 | 0 | 全局 | private 8；独立于漫游和均衡 | `radio::configured_block` | 单元：字节布局 |
| 射频管理 → 射频设置 | 信道频宽 | `radios[].width` | 仅 `auto` | 枚举 | `auto` | 全局 | **固定档位不发送**；元素 1028 保持自动选择器 2 | `width_note`、`radio::configured_block` | OEM 只读检查：2.4G 自动/20/40，5G 自动/20/40/80/160；空口固定档位映射未验证 |
| 射频管理 → 高级速率设置 | 11a/b/g 基本/支持/组播 | `rates.*` | 速率代码 1–255；组播 -1 | `rate_bytes` | 抓包模板 | 全局 | 仅 `manage_rates=true` 时下发 | `settings::rate_bytes` | 单元：`roaming_and_rate_fields_are_scoped` |
| 射频管理 → 高级速率设置 | 清零 11n/ac/ax | `rates.disable_11n/ac/ax` | 布尔 | 无 | 否 | 全局 | 同上；实验功能 | `settings.rs`、`radio.rs` | 单元；实机未观察到预期协商变化 |
| 射频管理 → 高级速率设置 | 自定义速率下发 | `manage_rates` | 默认/自定义 | 关闭时忽略草稿 | 默认 | 全局 | 打开后触发 AP 重新同步 | `Settings::new` | 单元：`reject_bad_drafts_only_when_managed` |
| AP 管理 → 智能漫游 | 启用 k/v/r | `roam.enabled` | 布尔 | 无 | 开启 | 全局 | private 87；需要 `manage_roam` | `roam::roaming_control` | 单元；实机 beacon 已验证 |
| AP 管理 → 智能漫游 | 802.11k/v/r | `roam.feature_11k/11v/11r` | 布尔 | 无 | 开启 | 全局 | 同上 | `roam::roaming_control` | 实机 beacon 能力位已验证 |
| AP 管理 → 智能漫游 | 2.4G/5G 触发 | `band*_trigger_dbm` | −95–−1 dBm | 范围 | −75/−80 | 全局 | private 87 | `roam::roaming_control` | 单元 |
| AP 管理 → 智能漫游 | 弱信号剔除/门槛 | `band*_low_rssi_kick/dbm` | 布尔；−95–0 dBm | 范围 | 关/−80、−85 | 全局 | private 87 | `roam::roaming_control` | 单元 |
| AP 管理 → 智能漫游 | 速率触发/低速率 | `band*_rate_trigger_mbps`/`low_rate_mbps` | Mbit/s | 无 | 20/10 | 全局 | private 87 | `roam::roaming_control` | 单元 |
| AP 管理 → 智能漫游 | 漫游计数/差异/黑名单 | `roam_count` 等 | 整数 | 无 | 1/2/8/2 | 全局 | private 87；黑名单也用于控制器侧均衡 | `roam::roaming_control`、`Engine::balance` | 单元 |
| AP 管理 → 智能漫游 | 频段引导 | `roam.band_navigation` | 只读说明 | — | 开启 | 全局 | **未实现，不下发**；正常设置中不提供 | 仅存储 | 文档 |
| AP 管理 → 智能漫游 | 自定义漫游下发 | `manage_roam` | 默认/自定义 | 关闭时忽略草稿 | 默认 | 全局 | 打开后触发 AP 重新同步 | `Settings::new` | 单元 |
| AP 管理 → 负载均衡 | 启用/门限/下限 | `balance.*` | 布尔；1–200；−95–0 | 范围 | 关/20/−70 | 全局 | 控制器主动踢终端；可能短暂断线 | `Engine::balance` | 单元：`balancing_leaves_a_client_alone...` |
| 安全防护 | 自定义防护下发 | `manage_defences` | 默认/自定义 | 关闭时忽略草稿 | 默认 | 全局 | 触发 AP 重新同步 | `Settings::new` | 单元：`reject_bad_drafts_only_when_managed` |
| 安全防护 | DHCP 白名单 | `defences.dhcp_enabled/servers` | 1–128 条 | 地址类型/范围 | 关闭 | 全局 | private 71/97/98 | `settings::bindings` | 单元：`arp_and_mac_records_match_vendor_layout` |
| 安全防护 | ARP 绑定 | `defences.arp_enabled/entries` | 1–128 条 | IP/MAC | 关闭 | 全局 | private 72 | 同上 | 单元 |
| 安全防护 | 广播风暴抑制 | `defences.storm_kbps` | 0–1024 KB/s | 范围 | 0 | 全局 | private 70 | `Settings::patch` | 单元：`overrides_preserve_combined_elements` |
| 安全防护 | 客户端保活 | `defences.keepalive_seconds` | 0 或 10–3600 秒 | 范围 | 0→300 | 全局 | private 5 | `Settings::patch` | 单元 |
| 安全防护 | 旧风暴字段 | `defences.storm_rate_pps` | 旧值 | — | 0 | — | **从不发送**；正常设置中隐藏 | 仅兼容旧配置 | 文档 |
| 认证管理 | 自定义免认证表 | `manage_free_auth` | 默认/自定义 | 关闭时忽略草稿 | 默认 | 全局 | 触发 AP 重新同步 | `Settings::new` | 单元 |
| 认证管理 | 名称/匹配方式/地址/端口/协议/启用 | `free_auth[]` | 每地址族≤7 条 | `tables` | 原厂 6 条 | 全局 | private 42 的两张规则表；其它逐客户端记录仍保留 | `settings::tables` | 单元：`free_auth_rebuilds_the_two_rule_tables_and_leaves_the_rest` |
| 内部 | 配置修订 | `version` | 递增整数 | 冲突检查 | 1 | — | 不显示在普通界面；用于拒绝过期写入 | `Store::commit` | 单元：`a_repeated_save_is_a_no_op` |
| 内部 | 退役绑定 | `retired` | (射频, WLAN) 对 | — | 空 | — | 重新下发时重放删除 | `Config::reconcile` | 单元：`retired_bindings_are_removed...` |

## 明确不实现或在正常设置中隐藏的项目

| 项目 | 原因 | 处理 |
| --- | --- | --- |
| 频段引导 | 只存储，没有对应的私有元素或控制器动作 | 界面只显示不可用说明 |
| 射频固定信道频宽 | OEM 有 2.4G 自动/20/40、5G 自动/20/40/80/160，但 CAPWAP 元素 1028 恒为自动选择器，固定档位与空口宽度映射未验证 | 只提供自动；固定档位不提供、不写入 |
| 服务客户端上限 | 当前固件没有可用的下发字段 | 从服务编辑器中移除，保留旧配置值 |
| 企业级/RADIUS | AP 固件对 encryption 2/3 无应答、无 BSS | 界面不提供；后端校验拒绝 |
| 速率自定义 | 实机应答后终端协商速率未观察到预期变化 | 标记实验，`manage_rates` 默认关闭 |
| 强制频段引导/频谱导航 | 未解码出可执行路径 | 不提供 |
| 完整 Portal/802.1X/MAC 认证 | 仅实现免认证规则；Portal 需要额外服务 | 不提供，免认证页明确说明 |
| VLAN 上游供应/DHCP 隔离 | 仅下发 SSID VLAN 字段，不能保证交换机配置 | 界面提示范围，不作承诺 |

## 状态与实际证据

| 能力 | 可编辑 | 已持久化 | 已排队 | AP 已应答 | AP 已上报 | 独立验证 |
| --- | --- | --- | --- | --- | --- | --- |
| 无线服务 SSID/密钥/频段 | 是 | 是 | 是 | 是 | 是（私有 30） | 是（2.4/5G 服务替换原厂） |
| 射频信道/功率/启用 | 是 | 是 | 是 | 是 | 是 | 是（信道与功率实机变更） |
| 射频信道频宽 | 仅自动 | 是（`auto`） | 随射频同步 | 不适用（未下发固定值） | 否（无宽度上报解析） | 否（固定档位未验证） |
| 802.11k/v/r | 是 | 是 | 是 | 是 | 否（beacon 需抓包） | 是（beacon 能力位） |
| 漫游阈值/剔除 | 是 | 是 | 是 | 是 | 部分 | 否 |
| 负载均衡 | 是 | 是 | 控制器动作 | 踢下线成功 | 客户端重新关联 | 是（单客户端） |
| DHCP/ARP/风暴/保活 | 是 | 是 | 是 | 是 | 否 | 否 |
| 免认证表 | 是 | 是 | 是 | 是 | 否 | 部分（规则表字节） |
| 速率自定义 | 是 | 是 | 是 | 是 | 否 | 否（实验） |
| 指示灯 | 是 | 是 | 是 | 是 | 否 | 否 |
| VLAN/限速 | 是 | 是 | 是 | 是 | 否 | 否 |
| 服务客户端上限 | 否 | 保留旧值 | 否 | 否 | 否 | 否 |
| 频段引导 | 否 | 仅旧值 | 否 | 否 | 否 | 否 |

## 配置事务与显示规则

- 普通界面只显示一个“保存并应用”动作；配置修订、AP 目标版本、重试 ID 和引擎已接收版本均在内部使用。
- 只读页面（运行状态、客户端状态、AP 状态、射频状态、系统日志、报文诊断、备份与恢复）不显示编辑动作。
- 同一事务内保存所有改动；超过一个设置区块时先显示范围确认。
- 无实际变化的保存不创建新修订、不触发 AP 下发。
- 仅管理员账号/密码/管理页面端口变化时，只更新本地配置，不重新下发 AP。
- 保存成功但引擎队列拒绝时，保留已保存值并显示“已保存，应用失败”，可单独重试应用。
- 队列接受只显示“已提交，等待 AP 应答”；`push_state` 为 `verified` 且近期上报一致才显示“上报一致”；仅有成功结果码时显示“AP 已应答”；`mismatch` 始终显示“上报不一致”。
