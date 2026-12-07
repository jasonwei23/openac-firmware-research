# OpenAC Firmware Research

面向现有 TP-LINK AP 的开源软件控制器研究资料，当前分析对象为 **TL-AC100 V5** 与 **TL-7AP5100HC-PoE/DC 易展版 V1**。

当前仓库保存固件结构分析、CAPWAP 私有元素映射、DTLS/WLAN 配置静态分析，以及可复核的 Python 工具。**尚未验证原厂 AC/AP 模拟互发、真实 DTLS 握手或 SSID 下发生效。**

## 阅读顺序

1. [最新 DTLS、WLAN 与模拟运行分析](ap5100-analysis/deep/DTLS_WLAN_Static_Analysis.txt)
2. [AP/AC 协议对照分析](ap5100-analysis/AP_AC_Analysis.txt)
3. [AC100 初步分析](ac100-analysis/analysis.txt)
4. [94 个 AP 私有描述对象](ap5100-analysis/ap_protocol_map.csv) / [JSON](ap5100-analysis/ap_protocol_map.json)
5. [协议布局与未决字段](ap5100-analysis/deep/protocol_shapes.json)
6. [静态常量及依赖检查结果](ap5100-analysis/deep/static_evidence.json)

早期报告保留各阶段证据边界；新增结论优先参考 `ap5100-analysis/deep/`。
截图中的 AC100 V6 第三方分析文档尚未取得正文，本仓库不包含或引用其未核验结论。

## 当前发现

| 项目 | 静态结果 | 验证边界 |
| --- | --- | --- |
| 私有消息描述对象 | 94 个，其中 92 个由检查的初始化函数注册 | 不等于 94 项实机功能 |
| DTLS | CyaSSL 客户端方法默认值指向 DTLS 1.0；报文前缀 `01 00 00 00` | 未观察实际协商版本与密码套件 |
| SSID 新增 | 元素 1024 配合私有安全类型 9/99，已定位应用路径 | 未进行真实设备测试 |
| 私有类型 30 | AP 接收方向逐项删除 `(Radio ID, SSID)` | 不能当作新增 SSID 模板 |
| 安全选项 | PSK、企业认证、WPA3-SAE 分支 | 部分枚举和扩展字段仍未命名 |
| 射频类型 8 | 基本长度和独立能力扩展；AC/AP 枚举转换表 | MHz / PHY 标签尚未完整对应 |
| 模拟运行 | 已检查解释器及直接依赖候选，制定 Linux 用户态实验步骤 | 未启动厂商程序 |

## 运行离线测试

需要 Python 3.9+，不需要第三方 Python 包：

```bash
python3 -m unittest discover -s ap5100-analysis -p 'test_vendor_codec.py' -v
python3 -m unittest discover -s ap5100-analysis/deep -v
```

共 15 个测试，使用人工构造的协议向量。通过仅说明独立解码器符合所记录布局和边界，不代表原厂固件或无线互通测试通过。

## 复核原始固件

自行准备与 manifest 中 SHA-256 匹配的固件；仓库不分发厂商镜像。

```bash
python3 ap5100-analysis/extract_firmware.py --help
python3 ap5100-analysis/analyze_ap_elf.py --help
python3 ap5100-analysis/deep/static_audit.py --help
```

解包只创建普通文件和目录，符号链接及设备等以记录形式保存。提取目录不能直接视为可启动的完整根目录。

## 后续工作

- 核对安全选项 authType/encAlg 枚举和 WLAN 扩展类型 192。
- 在隔离 Linux 环境重宿主原厂 `uac`、`dms`，记录依赖替身与补丁。
- 获得原厂双方 PCAP、DTLS 参数、配置前后差异。
- 在有证据的基础上完善 Windows 后端与 Web 控制界面。

## 内容范围与许可

MIT 许可适用于本仓库的原创研究文档、脚本和离线协议实现。厂商固件、程序、驱动、证书与私钥不在本仓库中，其权利不受该许可改变。本项目是独立兼容性研究，与 TP-LINK 无隶属关系。
