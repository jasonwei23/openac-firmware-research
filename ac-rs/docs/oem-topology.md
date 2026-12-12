# OEM 参考环境拓扑与隔离记录（脱敏）

日期：2026-12-12
PVE：`homelab`（192.168.99.9，PVE 9.1.5）

## 1. 实际拓扑

```text
                    PVE homelab
+---------------------------------------------------------------+
|                                                               |
|  enp1s0 (UP, 2500Mb/s) ---- vmbr0 192.168.99.9/24 -----------+--> 生产 LAN
|                                 |                             |
|                                 +-- brac0 (macvlan)           |
|                                     MAC 24:5a:5f:46:d4:df     |
|                                     192.168.99.253/24         |
|                                     OpenAC :8088 / UDP 5246   |
|                                                               |
|  enp3s0 (admin DOWN; live master=vmbr0)                       |
|      |  live carrier: no (ethtool)                            |
|      |  /etc/network/interfaces still says vmbr1              |
|      +-- 原厂 TL-AC100 链路（独立网口）                        |
|                                                               |
|  vmbr1 (DOWN, no live port)                                   |
+---------------------------------------------------------------+
```

- 生产管理路径是 `enp1s0 → vmbr0`；`brac0` 是 `vmbr0` 上的 macvlan。
- `enp3s0` 在实际运行态被挂在 `vmbr0` 下（与 `/etc/network/interfaces` 中 `vmbr1` 的声明不一致），且处于管理 DOWN。直接把 `enp3s0` 置 UP 会把原厂链路接到生产桥，因此没有这样做。
- `vmbr1` 当前没有任何活端口。
- 原厂 AC 与 OpenAC 都使用 `192.168.99.253`，但在不同物理链路上；PVE 本机 `ip route get 192.168.99.253` 解析为 `local ... dev lo`，因此从宿主机访问该地址并不能证明访问的是原厂设备。

## 2. 隔离检查步骤

1. 只读记录 `enp3s0` 的 master、状态、地址和 `brac0` 状态。
2. 临时创建 netns `oemtest`，将 `enp3s0` 从 `vmbr0` 解除并移入 netns；netns 内配置 `192.168.99.250/24`，只加 `192.168.99.0/24` 直连路由，不加默认网关。
3. netns 内 `enp3s0` UP，确认 carrier=1、1000Mb/s；`ip route get 192.168.99.253` 指向 netns 的 `enp3s0`。
4. netns 内 curl `http://192.168.99.253/`，确认返回 TL-AC100 登录页和 OEM 页面身份。
5. 仅做登录、页面读取和 API `get`；未点击保存，未接管 AP。
6. 测试结束后删除 socat/veth/netns，把 `enp3s0` 恢复为 `master vmbr0` 且 DOWN；确认 `brac0` 仍在、`192.168.99.9:8088` 返回 200、生产配置哈希不变。

## 3. 原厂身份

| 项目 | 值 |
| --- | --- |
| 型号 | TL-AC100 |
| 硬件版本 | 5.0 |
| 软件版本 | 1.0.7 Build 260208 Rel.50128n |
| 页面语言 | 简体中文 |
| 无线服务 | RoomWifi（5G，WPA2/WPA3-SAE）、IOTWifi（2.4G，WPA2-PSK） |
| 射频设置路径 | 射频管理 → 射频设置 → 射频列表 → 编辑 |

原厂 AP 条目仍显示 TL-7AP5100HC-PoE/DC易展版-0000/0001，但本轮没有让原厂 AC 接管生产 AP，也没有修改原厂配置。

## 4. 安全边界

- 没有运行 `takeover.sh`、`restore.sh`，没有删除或重建 `brac0`。
- 没有修改 `/etc/network/interfaces`、`vmbr0` 或生产交换机。
- 没有把 OEM 链路桥接到生产 LAN；netns 与 veth 只用于本机隔离访问，测试后删除。
- OEM 登录会话、cookie、临时响应中的 token 已在测试后删除；仓库和报告只保留脱敏后的设置/菜单证据。
