# OpenAC Firmware Research

面向现有 TP-LINK AP 的开源软件控制器研究资料，当前分析对象为 **TL-AC100 V5** 与 **TL-7AP5100HC-PoE/DC 易展版 V1**。

当前仓库保存固件结构分析、CAPWAP 私有元素映射、DTLS/WLAN 配置分析、离线工具、可运行的 AC Discovery 控制面与隔离 QEMU 实验。**明文 Discovery 应答已实现并可运行；Join/Configure/DTLS 与 WLAN 生效需逐轮实验验证。**

## 阅读顺序

0. [AC/AP 原厂控制面模拟、运行阻塞与专用 CI](emulation/README.md)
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
| DTLS | CyaSSL 客户端方法默认值指向 DTLS 1.0；`01 00 00 00` 前缀即 RFC 5415 4.2 的 CAPWAP DTLS 头 | 未观察实际协商版本与密码套件 |
| SSID 新增 | 元素 1024 配合私有安全类型 9/99，已定位应用路径 | 未进行真实设备测试 |
| 私有类型 30 | AP 接收方向逐项删除 `(Radio ID, SSID)` | 不能当作新增 SSID 模板 |
| 安全选项 | PSK、企业认证、WPA3-SAE 分支 | 部分枚举和扩展字段仍未命名 |
| 射频类型 8 | 基本长度和独立能力扩展；AC/AP 枚举转换表 | MHz / PHY 标签尚未完整对应 |
| 模拟运行 | 提供 Docker + QEMU 双端启动、独立网络自检与抓包流程 | 具体结果保留在每轮私有实验报告中 |

## 离线工具

所有工具仅使用 Python 标准库，支持 Python 3.9+。共享实现位于
`openac_research/`，原有脚本路径和导入方式继续可用。请从仓库根目录运行以下命令。

| 功能 | 支持范围 |
| --- | --- |
| 元素 37 | 单元素/连续元素编解码、长度校验、协议版本双 uint16 编码 |
| WLAN | 元素 1024、私有类型 9/99、30、8 的离线编解码 |
| 安全配置 | 模式 0/1/2/4 的已记录布局；解码结果隐去密钥，编码须显式提供密钥 |
| 射频 | 两个独立能力位选择的 16/20/22/26 字节布局，保留未知枚举名称 |
| 固件提取 | SHA-256 白名单、XZ SquashFS、基本/扩展文件与目录、碎片和稀疏块；特殊文件仅记录 |
| ELF 分析 | ARM 小端 / MIPS 大端 ELF32 元数据、直接依赖检查、AP 私有描述对象静态分析 |
| 控制面 | CAPWAP 头、控制头、消息元素编解码；AC 状态机；UDP 5246 Discovery 应答与配置下发构造 |

离线解码一个完整元素 37，输出 JSON：

```bash
python3 -m openac_research --element 37 --hex '0025 000e 12345678 0000 0000 0004 0001 0001'
```

也可用 `--input /path/element.bin` 读取一个二进制元素。只解码私有负载时，
显式指定类型，例如 `--element 37 --private-type 8 --hex HEX`
并按实际能力传入 `--capability-word0 2 --capability-word2 64`。
元素 1024 直接使用 `--element 1024 --hex HEX`。
这里的输入是元素或负载，不是完整 CAPWAP 包。CLI 对未知厂商、私有类型仅输出长度，
避免把未识别字节中的密钥输出到日志。类型 192 的 span 语义仍待核验，不提供编码器。

Python API 可以构造人工测试向量，例如：

```python
from openac_research.vendor_codec import encode_protocol_version, decode_elements
from openac_research.wlan import decode_security, encode_security

raw = encode_protocol_version(1, 1)
elements = decode_elements(raw + raw)

# payload 是人工构造的类型 99 负载。解码后不保留 secret，重编码需重新提供。
payload = bytes.fromhex('01 01 0000 0000 00 00 01 01 02 00000e10 0003 616263')
fields = decode_security(99, payload)
assert encode_security(99, fields, secret=b'abc') == payload
```

`encode_add_wlan`、`encode_wlan_list`、`encode_radio` 同样接收对应解码器输出的字段字典。
新增 WLAN 的 key 使用独立的 `key=` 参数，安全配置使用 `secret=`；默认均为空，
与已记录长度不符会拒绝编码。编码器仅产生离线字节，不发送配置。

## 控制面运行时

`openac_research/capwap.py`、`controller.py`、`ac_service.py` 与 `ac.py` 把上述编码器
接成可运行的 AC。它不再只是编解码库：

```bash
python3 -m openac_research.ac --bind 0.0.0.0 --ac-name OpenAC --control-ipv4 192.0.2.1
```

每收到一个数据报就输出一行 JSON（对端、报文名、序号、状态、回复字节数），
不含负载、密钥或原厂配置。`--once` 处理第一个应答后退出，`--seconds` 限时运行。

范围必须按 RFC 5415 4.1 理解：

- **Discovery 已实现。** Discovery Request/Response 是 UDP 5246 上的明文报文，
  AC 会回 AC Descriptor 与 AC Name（元素 1、4），以及可选的 CAPWAP Control IPv4 Address（元素 10），序号按请求回显。
  元素编号取自 RFC 5415 §4.6.x，并与 AP5100 `dms` 的 Discovery Response 分派（只解析
  1、4、5、10、11、33、37）逐项核对。
- **其余控制报文必须走 DTLS。** 明文接收方必须丢弃非 Discovery 报文，因此默认不响应
  Join / Configuration。`--allow-plaintext-control` 只用于回环与模拟器实验。
- **DTLS 未实现。** 仓库不绑定第三方 TLS 库；带 `01 00 00 00`（CAPWAP DTLS 头）的
  数据报会被识别并记为该事件，不会应答，也不会误当成明文 CAPWAP 解析。
- 因此“AP 收到合法 Discovery Response”是可验证的里程碑，而 Join、Configure、
  WLAN 生效仍要以真实握手与抓包为准。

`Controller.configuration_update()` / `wlan_elements()` 按元素 37 的已记录嵌套结构
（`12345678 | vendor_type | private_type | length`）构造下发布局，元素 1024 与 9/99
分别来自 `wlan.py` 的编码器；测试使用独立十六进制向量，不以往返自证。
静态证据只覆盖一次请求一个 WLAN，多个 WLAN 需显式传 `allow_batch=True`。

## 运行离线测试与 CI

需要 Python 3.9+，不需要第三方 Python 包：

```bash
python3 -W error run_tests.py
```

统一入口运行原有 15 个测试和 `tests/` 中新增的协议、控制面、CLI、固件提取、ELF 与资料一致性测试，
任何测试目录未发现用例都会失败。GitHub Actions 在 push、PR 和手动触发时运行
Ubuntu / Windows × Python 3.9 / 3.12 / 3.14 六种组合，无需固件或第三方 Python 包。
人工构造的 ELF / SquashFS / 协议向量覆盖截断、错误长度、路径穿越、目录循环、
碎片/稀疏文件、两种字节序、能力扩展和密钥脱敏。

测试通过说明工具符合记录的布局及边界，不代表原厂固件或无线互通通过。
现有静态分析报告、`test-results.txt` 与 `protocol_shapes.json` 内的测试计数是早期研究快照；
当前测试结果以 `run_tests.py` 和 GitHub Actions 为准。

## 复核原始固件

自行准备与 manifest 中 SHA-256 匹配的固件；仓库不分发厂商镜像。

```bash
python3 ap5100-analysis/extract_firmware.py --help
python3 ap5100-analysis/analyze_ap_elf.py --help
python3 ap5100-analysis/deep/static_audit.py --help
```

解包只创建普通文件和目录，符号链接及设备等以记录形式保存。提取目录不能直接视为可启动的完整根目录。
普通离线 CI 使用人工镜像，不能代替 manifest 对应原始固件的复核。
提取输出目录必须不存在；损坏镜像若在提取中途失败，可能留下部分输出，检查后删除并换用新目录重试。

原始固件不参与普通离线 CI。另有需授权固件输入的 [Firmware pair laboratory](emulation/README.md)，
从未发布草稿 Release 读取镜像，在内部网络启动原厂程序、保存私有抓包和私有实验摘要。
该实验默认必须观察到双向 Discovery 才通过，缺输入、程序崩溃或没有互发均不能视为兼容验证通过。

## DTLS 1.0 通道

`openac_research/aes.py`、`crypto.py`、`dtls.py` 是纯标准库的 DTLS 1.0 实现，
已接入 `ac_service`：同一个 UDP 端口上，明文只应答 Discovery，带 `01 00 00 00`
前缀的数据报进入 DTLS，解密后的 CAPWAP 报文按可信通道处理。

**与 GnuTLS 3.8.10 实测互通**（OpenWrt 25.12.2 / aarch64 路由器上运行 `gnutls-cli`，
强制 DTLS 1.0）：

- 握手完成，算法为 `(DTLS1.0)-(X.509)-(RSA)-(AES-128-CBC)-(SHA1)`；
- 应用数据双向收发正常；
- 把真实 CAPWAP Join Request 作为应用数据发入，AC 回出 Join Response
  （`0010000000000000 00000004 01 0008 00 0021 0004 00000000`），服务端记录 `answered: 1`。

记录层 MAC 曾是最后一个 bug：MAC 输入顺序是 `epoch‖seq(8) ‖ type(1) ‖ version(2) ‖
length(2) ‖ 明文`（RFC 4347 4.1.2.1）。把 type 放在最前面时解密仍然成功、只有 MAC
失败，看起来像密钥问题。`dtls.mac_header()` 现在固定该顺序，测试里有显式向量。

已知边界：不校验证书（与 AP 的 verify mode 0 一致）、无 cookie 交换、不支持分片、
仅 RSA 密钥交换。

## 后续工作

- 用真实 AP 验证 `python3 -m openac_research.ac`：AP 应接受 Discovery Response 并开始 DTLS。
- 取得一次真实 ClientHello 后补 DTLS 服务端（需要 TLS 后端或自实现握手），再接 Join。
- 核对安全选项 authType/encAlg 枚举和 WLAN 扩展类型 192。
- 在隔离 Linux 环境重宿主原厂 `uac`、`dms`，记录依赖替身与补丁。
- 获得原厂双方 PCAP、DTLS 参数、配置前后差异。
- Join/Configure 打通后，把控制面接到 Windows 后端与 Web 控制界面。

## 内容范围与许可

MIT 许可适用于本仓库的原创研究文档、脚本和离线协议实现。厂商固件、程序、驱动、证书与私钥不在本仓库中，其权利不受该许可改变。本项目是独立兼容性研究，与 TP-LINK 无隶属关系。
