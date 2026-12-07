# AC/AP 原厂控制面实验

这套实验运行原厂 `/usr/sbin/uac`（MIPS 大端）与 `/bin/dms`（ARM 小端），
在两个 Docker 容器和内部网络中抓包。它是用户态重宿主实验，不模拟 RTL8198D、EN7523
整机或无线驱动，也不把进程启动当成协议互通。

## 已实际观察

可复核的元数据摘要见 [local-observation.json](local-observation.json)，明确标注为本地执行结果。

使用用户提供的、与 manifest 相符的两份镜像，已重新提取出 AC 1791 / AP 1293 项。
AP 的 94 个描述对象重新解析后与仓库 JSON 完全一致，AC/AP 的直接依赖候选全部找到。
在本地 Docker + Debian Bookworm 的 QEMU 7.2 中：

- 原厂 AC `uac` 可以进入用户代码，但收到 `SIGBUS`，观察到未对齐地址。
- 原厂 AP `dms` 父进程退出后仍有后台进程，不能仅以父进程退出码判断启动成功或失败。
- AP 对 `/dev/slp_gpio_chrdev`、`/dev/slp_flash_chrdev` 的访问失败；这些是观察到的缺失依赖，尚未证明就是无发包的唯一原因。
- 目前没有原厂双方 Discovery、DTLS 握手、Join 或 WLAN 生效证据。

90 秒双容器观察中，两端均未捕获到 UDP 5246/5247。另一个 GDB 实验定位到
AC ELF 虚拟地址 `0x005763a4` 的 `sw t8,16(s0)` 触发未对齐写入（`SIGBUS`）；
仅设置固件包含的 `MCHK_OVERFLOW_PROTECT_TYPE=HEAD` 仍会收到 `SIGBUS`，不能据此认为已解决。
可选的容器内 `debug_ac.py` 用 GDB stub 记录首个崩溃，调试端口不映射到宿主。

原始启动、补运行目录、标准设备映射和更换 MIPS CPU 类型的探索，不能自动推广成硬件兼容结论。
实验默认不修改原厂二进制，也不提供“所有 ioctl 成功”的替身。

## 本地运行

需要 Linux、可用的 Docker Unix socket、Python 3.9+。镜像构建需要下载 Debian 软件包；
原厂程序运行在 Docker `--internal` 网络中，不公开端口，不挂载宿主 Docker socket，
容器和原厂子进程都不接收 GitHub token 或宿主环境变量。

```bash
python3 emulation/run_lab.py \
  --ac-firmware /private/ac.bin --ap-firmware /private/ap.bin \
  --output /private/experiment-001 --seconds 20 --require discovery
```

输出目录必须不存在，且必须位于 Git checkout 之外。固件仅接受仓库 manifest 的两个 SHA-256。
默认 Docker socket 是 `/var/run/docker.sock`，可用 `--docker-socket` 指定其他本地 socket。
默认内部子网为 `172.30.251.0/24`，若冲突可用 `--subnet` 指定其他私有 `/24`。

| 参数 | 成功条件 |
| --- | --- |
| `--require probe` | 完成启动、观察和抓包，不要求协议成功；仅适合收集阻塞点 |
| `--require discovery` | 观察到 AP 发 Discovery Request、AC 向 AP 发 Discovery Response |
| `--require dtls-hello` | 观察到 AP ClientHello 与 AC ServerHello；仍不证明完整握手 |

退出码 0 表示满足所选条件，1 表示实验完成但条件未达到，2 表示基础设施/输入错误。
报文方向按实验 IP 判断，CAPWAP 头部不等于状态机已接受该请求。
明文 CAPWAP、DTLS 记录与 Hello 元数据分别记录，绝不从一个 Hello 推断 DTLS 已完成。

每轮实验的环境改动会写进报告：恢复原始符号链接、去掉 setuid/setgid、准备 `/tmp` 运行目录、
映射标准字符设备（console 使用 `/dev/null`）、复制容器内核的少量 `/proc` 快照、
把 `eth0` 接入 `br-lan`。这些 `/proc` 数据属于实验宿主，不是厂商 SoC 信息。
不执行厂商整套 init 脚本，不创建专用 GPIO/Flash 设备，不预设板级 ioctl 返回值。
每端最多保存 32 MiB QEMU 日志，之后继续排空管道并计数丢弃字节，避免因日志上限终止原厂程序。
启动前会在 UDP 11546 上进行独立的原生 Python 网络自检，验证两个容器可双向通信。
它明确标为人工自检，不使用 CAPWAP 端口，不计入原厂互发统计。
`missing_paths` 仅表示失败的打开尝试，包含动态加载器正常的路径搜索，不应直接当成缺失依赖结论。

## 输出与 CI

- `public/summary.json`：进程状态、失败路径、流量计数、报文类型与负载哈希；不包含报文负载、固件或原始日志。
- `private/raw/`：原始 QEMU 日志、PCAP 和监督器日志，可能有厂商配置或密钥，不应公开。
- `private/extracted/`、`private/runtime/`：厂商文件与临时运行根目录，不提交、不上传为公开 artifact。

`Firmware pair laboratory` workflow 从 **未发布草稿 Release** `firmware-lab-fixtures` 读取
`ac.bin` 和 `ap.bin`，验证草稿状态和固件哈希后运行实验。该 workflow 没有 PR 触发器，
避免在不受信任的 PR 中读取草稿。当前实验分支的模拟相关 push 会触发；合并后可从 Actions 手动运行。
读取草稿需要 `contents: write`；该权限仅在 runner 上用于草稿读取和写入原始证据，不传进容器。

公开 Actions artifact 只保存 `public/summary.json`，保留 7 天。
原始日志/PCAP 压缩后放回同一个未发布草稿 Release（每轮独立文件名），上传前再次检查草稿状态。
**始终保持此 Release 为草稿；发布会公开其中的固件和原始证据。**

当前 Cloud GitHub 连接能创建草稿，但向 `uploads.github.com` 上传附件返回 `401 Bad credentials`。
因此自动上传两份固件未完成，需要在草稿页面添加 `ac.bin`、`ap.bin`。
附件缺失时实验 CI 会明确失败，不会作为互通成功通过。普通离线 CI 不依赖这些附件。

## 推进完整分析所需的下一步

优先定位 AC 未对齐访问的指令和实际 MIPS 内核行为；然后核对 AP GPIO/Flash ioctl 数据结构、
工厂区与 model 初始化、配置 IPC、内核 CAPWAP 接口以及后台循环依赖。
任何替身、CPU 变更或二进制补丁都需要单独记录并重新比较未修改版本。
只有实际获得原厂双方报文后，才能继续分析 DTLS 协商、Join/Configure/Run、
WLAN 配置前后差异；最终无线射频与客户端连接仍需实机验证。
