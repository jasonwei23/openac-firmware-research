# OpenAC 0.12 实施与验证报告（简体中文）

日期：2026-12-12
目标仓库：`jasonwei23/openac-firmware-research`
本轮基线：GitHub `main` `4bf85ae`；交接文档基线 `79b8a09`
候选版本：`openac 0.12.0 (0.12-dev)`
候选二进制 SHA-256：`b13a1ff5873018f2b3650ab6e1b8ff92c0f7535e7c5eaf325703b6e841ff674d`
生产现状：仍为 `openac 0.11.0 (d2bf13b)`，本轮**未部署** 0.12

## 1. 结论摘要

本轮完成了原厂 AC 的隔离只读核对、信道频宽的诚实建模、队列顺序缺陷修复、警告清理和确定性测试。最重要的结论是：

- 原厂 AC 可以通过独立 PVE 网口在隔离 netns 中访问；已确认型号、固件、菜单和频宽选项。
- 原厂 2.4G 提供自动/20/40MHz，5G 提供自动/20/40/80/160MHz；但 CAPWAP 元素 1028 仍只有已验证的自动选择器，固定档位与空口宽度的映射**没有证据**。
- 因此 OpenAC 0.12 只提供自动频宽，固定档位不显示、不写入；没有部署推测映射。
- 修复了队列顺序缺陷：无线修订入队失败后，后续仅管理项保存不会再谎报无线已应用；同版本手动重新同步也会真正进入队列。
- 编译器警告从 8 条降到 0 条；107 项测试全部通过。
- 生产环境保持 0.11，未冒风险部署；原因是最高优先级的固定频宽实测与四项物理终端证据仍未完成。

## 2. OEM 参考环境核对

完整脱敏拓扑见 [`oem-topology.md`](oem-topology.md)，频宽证据见 [`channel-width-evidence.md`](channel-width-evidence.md)。

### 2.1 实际路径

- PVE `homelab`：`enp1s0 → vmbr0`，地址 `192.168.99.9/24`。
- OpenAC：`brac0` macvlan，地址 `192.168.99.253/24`，管理 8088，CAPWAP 5246。
- 原厂 AC 链路：`enp3s0`。实际运行态是 `master vmbr0` 且管理 DOWN；`/etc/network/interfaces` 仍声明 `vmbr1`，但 `vmbr1` 没有活端口。这一不一致已记录，未修改 PVE 配置。
- 宿主机 `ip route get 192.168.99.253` 返回 `local ... dev lo`，因此从宿主机访问该地址不能证明访问的是原厂设备。

### 2.2 隔离检查

经用户批准，临时执行：

1. `enp3s0` 从 `vmbr0` 解除并移入 netns `oemtest`；
2. netns 内配置 `192.168.99.250/24`，只加 `192.168.99.0/24` 直连路由，无默认网关；
3. 只读登录原厂 UI，读取菜单、射频设置和 API `get`；
4. 测试后删除 netns/veth/socat，恢复 `enp3s0` 为 `master vmbr0` 且 DOWN，确认 `brac0` 与生产 8088 仍正常。

没有运行 `takeover.sh`/`restore.sh`，没有删除 `brac0`，没有桥接两条链路，没有保存原厂配置。

### 2.3 原厂身份

| 项目 | 结果 |
| --- | --- |
| 型号 | TL-AC100 |
| 硬件 | 5.0 |
| 软件 | 1.0.7 Build 260208 Rel.50128n |
| 无线服务 | RoomWifi（5G，WPA2/WPA3-SAE）、IOTWifi（2.4G，WPA2-PSK） |
| 射频模式 | 2.4G `802.11b/g/n/ax/be`；5G `802.11a/n/ac/ax/be` |
| 菜单路径 | 射频管理 → 射频设置 → 射频列表 → 编辑 |

## 3. 信道频宽证据与实现

### 3.1 原厂选项

| 频段 | 可选值 | 当前值 | 依赖/提示 |
| --- | --- | --- | --- |
| 2.4 GHz | 自动、20MHz、40MHz | 自动 | 仅 11n/ac/ax 时显示 |
| 5 GHz | 自动、20MHz、40MHz、80MHz、160MHz | 自动 | 160M 触发约一分钟 DFS 雷达探测 |

射频调优对象另有 `bw_2g=20M`、`bw_5g=40M`，与每射频“频段带宽”不是同一个对象。

### 3.2 CAPWAP 证据

- 元素 1028 的带宽选择器在现有两频段抓包中始终为 `2`（自动）。
- 历史实验写入 20/40/80 后，5 GHz beacon 仍保持原宽度（VHT operation `channel width: 1`，centre segments 42/50），重 Join 后无变化。
- 没有已证实的 OEM 选项到 CAPWAP 选择器的映射，不能把 MHz 直接写进 1028。

### 3.3 OpenAC 0.12 决策

- 配置新增 `width: "auto"`；旧的 `width_mhz: 20/80` 被忽略并迁移为自动。
- 全局、分组、单台都支持 width 继承/覆盖；当前唯一合法值是 `auto`。
- 射频设置显示“信道频宽”，只提供“自动（由 AP 决定）”；固定档位禁用。
- 射频状态分别显示目标频宽（含来源）和上报频宽；无宽度上报时显示“未上报”。
- 服务端只接受自动策略；未知值在反序列化时拒绝。

状态：自动模式 **PASS**；固定档位空口映射 **BLOCKED**（缺备用 AP、实验许可和独立接收端）。

## 4. 队列、顺序与恢复

### 4.1 修复

- `Engine::adopt` 不再只信调用方的 `push` 标志，而是把新配置与**引擎最后生效配置**比较：若引擎尚未包含此前失败的无线修订，后续管理项保存会补上无线工作。
- 同版本手动重新同步不再被 `version_changed` 守卫吞掉。
- 队列满或消费者断开时，磁盘保存保持、`applied=false`、`pending_apply=true`；不会把无线修订标成已应用。
- 后续管理项保存的响应会带 `pending_wire=true`，界面显示“引擎将补发未完成的无线修改”，不再谎称“无需重新下发”。
- 旧序号 ACK、重复 ACK、错误类型 ACK 继续被拒绝；恢复令牌单次有效。

### 4.2 测试

| 用例 | 结果 |
| --- | --- |
| 队列满：无线保存落盘但未应用，状态 pending | PASS |
| 排空后管理项保存，相对引擎仍判定需要无线工作 | PASS |
| 消费者断开：保存待应用，旧配置重试 409，不重复应用 | PASS |
| 暂停消费者恢复：采用管理项命令并补上无线工作 | PASS |
| 同版本手动重新同步触发工作 | PASS |
| 重复/旧 ACK 不推进 | PASS |

完整记录见 [`queue-transport-tests.md`](queue-transport-tests.md)。

真实 UDP 队列饱和、HTTP 响应丢失、AP ACK 超时/重连/进程重启组合仍 **BLOCKED**，需要独立 wire-enabled 实验室；没有在生产注入故障。

## 5. 物理终端证据缺口

| 项目 | 状态 | 缺少的前置条件 |
| --- | --- | --- |
| 认证 | BLOCKED | 授权专用 Wi-Fi 测试终端、现有 SSID 凭据、允许重新关联的窗口 |
| VLAN | BLOCKED | 从 SSID 到 AP 上行、交换机、网关的 tagged 路径和交换机配置权限 |
| 限速 | BLOCKED | 本地有线 iperf3 端点、隔离 lab 服务、预先约定的误差范围 |
| 漫游 | BLOCKED | 两台同 SSID/安全/VLAN 的授权 AP、专用终端、连续本地流量 |

现有客户端计数和推断 SSID 只能证明“有终端关联”，不能替代上述测试。没有把模拟结果写成物理证据。

## 6. 工具链、警告与格式

| 项目 | 结果 |
| --- | --- |
| rustc | 1.85.1（PVE 实际） |
| cargo | 1.85.1 |
| rustfmt | 未预装；安装 Debian 匹配版 1.8.0（1.85.1+dfsg1） |
| Clippy | 未预装；安装匹配版 clippy 0.1.85 |
| 基线二进制警告 | 8 条（`/root/ac-rs` v0.11 源码实测） |
| 当前二进制警告 | **0 条** |
| 当前测试警告 | **0 条** |
| `cargo fmt --all -- --check` | **FAIL**：既有全仓库格式漂移，16 个文件、约 1,116 行增删；未批量重排以避免无关 churn |
| `cargo clippy --locked --release --offline` | 0 error，11 条 warning（主要为既有 `format!` 收集、复杂元组类型、单模式 match 等） |
| `node --check src/assets/app.js` | PASS |
| `git diff --check` | PASS |

警告清理内容：删除未使用的 `default_true`、`SecurityMode::vendor_code/label`、`next_service_id`、`forget_ap`、`Command::Stop`、`CONTROL_PORT`，移除未读取的 `Message.flags` 字段；未使用全局 allow，未改变协议收发语义。

## 7. 测试结果汇总

| 测试 | 环境 | 结果 |
| --- | --- | --- |
| Rust 单元/集成测试 | PVE，`--locked --release --offline` | **107 passed, 0 failed** |
| 0.12 候选构建 | PVE，`--locked --release --offline` | PASS，0 警告 |
| 旧生产配置加载 | PVE 隔离实例（配置副本） | PASS：版本 56，两条 SSID 保留，`width` 迁移为 `auto`，`problems=[]`，`pending=false` |
| 旧配置无变化保存 | PVE 隔离实例 | PASS：`changed=false`、`push=false`、版本仍 56 |
| 浏览器：宽度字段 | 0.12 `--no-wire --demo` | PASS：2.4/5G 均显示“自动（由 AP 决定）”，无固定档位 |
| 浏览器：射频状态 | 同上 | PASS：目标“自动（全局）”与上报“未上报”分列 |
| 浏览器：分组/单台策略 | 同上 | PASS：显示“继承（自动）/自动（AP 决定）” |
| 浏览器：旧标签冲突 | 同上 | PASS：409 横幅，草稿保留，操作栏仍在 |
| 浏览器：批量标签 | 同上 | PASS：“信道、频宽和功率” |
| 生产环境健康 | 192.168.99.9:8088 | PASS：`active`，25 客户端，2/2 AP `verified`，`errors=0`，配置哈希未变 |
| OEM 只读核对 | 隔离 netns | PASS（读操作）；固定档位实验 BLOCKED |
| 物理认证/VLAN/限速/漫游 | 生产/实验室 | BLOCKED（缺前置条件） |

## 8. 部署决定

本轮**没有部署 0.12 到生产**。原因：

1. 最高优先级的固定信道频宽映射尚未通过空口实验验证；按交接要求不得部署推测映射。
2. 四项物理终端证据全部缺少前置条件，不能完成发布级验收。
3. 队列修复已有确定性测试，但真实 UDP/HTTP 故障注入仍未执行。

生产仍为 `openac 0.11.0 (d2bf13b)`，配置哈希 `cb4ba1b487d8b60a2f8b2f349f4a362ff8b0ebe98b002d959f6eab122856931d`，两条 SSID 和 25 个客户端保持正常。0.12 候选已构建、测试并可通过隔离实例验证，待上述阻塞解除后再部署。

## 9. 部署步骤（待批准后）

```sh
# 备份二进制、服务、配置和 SQLite
install -d -m 700 /root/openac-rollback
cp -a /usr/local/bin/openac /root/openac-rollback/openac.$(date +%s)
cp -a /etc/openac /root/openac-rollback/etc-openac.$(date +%s)
systemctl cat openac > /root/openac-rollback/openac.unit

# 使用 0.12 候选
systemctl stop openac
install -m 755 /var/tmp/openac-final2/target/release/openac /usr/local/bin/openac
systemctl start openac
systemctl is-active openac
curl -fsS -u <user>:<password> http://127.0.0.1:8088/api/status >/dev/null
```

部署后必须确认两条 SSID、2/2 AP `verified`、客户端回升，并观察至少 15 分钟；不要在生产保存/应用配置。

## 10. 回滚

```sh
systemctl stop openac
install -m 755 /root/openac-rollback/openac.<timestamp> /usr/local/bin/openac
rm -rf /etc/openac
cp -a /root/openac-rollback/etc-openac.<timestamp> /etc/openac
systemctl start openac
```

二进制与配置一起回退；历史 SQLite 先单独保留，避免覆盖较新的客户端历史。回退后同样等待 AP 重新握手并核对两条 SSID。

## 11. 剩余限制

1. 固定 20/40/80/160MHz 的 CAPWAP 映射、固定/最大/混合语义、DFS/共存回退未验证。
2. AP 上报宽度未解析，页面只能显示“未上报”。
3. 四项物理终端测试 BLOCKED。
4. 真实队列饱和、响应丢失、AP ACK 超时/重连/重启组合 BLOCKED。
5. `cargo fmt --all --check` 因既有格式漂移失败，未批量重排。
6. Clippy 仍有 11 条既有风格警告，未全部修改。
7. 原厂 AC 的登录会话和临时响应已在测试后删除；报告只保留脱敏数据。
