# AC/AP 原厂控制面实验

这套实验运行原厂 `/usr/sbin/uac`（MIPS 大端）与 `/bin/dms`（ARM 小端），
在两个 Docker 容器和内部网络中抓包。它是用户态重宿主实验，不模拟 RTL8198D、EN7523
整机或无线驱动，也不把进程启动当成协议互通。

## 验证范围

实验结论由每轮私有报告记录，不预设已实现原厂互通。
进程存活、父进程后台化、单向 UDP、双向 Discovery、DTLS Hello 和完整握手是不同的证据层级。
缺失设备和失败的系统调用需要逐项核验，不能仅据日志中的一条失败尝试判定根因。
可选的容器内 `debug_ac.py` 用 GDB stub 记录首个崩溃，调试端口不映射到宿主。
原始日志、抓包、固件哈希、具体运行结果和地址定位保留在本地私有输出或未发布草稿中。

## 本地运行

需要 Linux、可用的 Docker Unix socket、Python 3.9+。镜像构建需要下载 Debian 软件包；
原厂程序运行在 Docker `--internal` 网络中，不公开端口，不挂载宿主 Docker socket，
容器和原厂子进程都不接收 GitHub token 或宿主环境变量。

```bash
python3 emulation/run_lab.py \
  --ac-firmware /private/ac.bin --ap-firmware /private/ap.bin \
  --output /private/experiment-001 --seconds 20 --require discovery
```

### MIPS 对齐处理

AC 默认使用 `--mips-alignment linux`。镜像从 Debian 签名源索引所指定的 QEMU 源码构建
静态 MIPS 用户态模拟器，通过 `QEMU_MIPS_UNALIGNED=1` 开启普通内存访问的未对齐支持。
该选项对应实验环境所需的 Linux 风格对齐处理；不改变 MIPS ISA、原子指令的对齐要求或
内存映射/访问权限检查。microMIPS 和 nanoMIPS 不启用这项扩展。
该变量只配置宿主模拟器，启动时从固件进程环境中移除。

用 `--mips-alignment strict` 可恢复严格对齐，便于复现和对照。
本地对照实验可加 `--skip-build` 复用已测试的镜像，镜像 ID 会记入私有报告；CI 始终重新构建。
两种模式都使用原始固件文件；没有修改厂商程序字节，也不依赖 GDB 跳过指令。
构建时运行独立的人工 MIPS ELF，检查读写值、字节序、邻接内存、跨页和延迟槽，
并确认非法/只读地址与未对齐原子访问仍报错。普通 CI 中的 `MIPS alignment regressions`
任务无需任何厂商固件。QEMU 源版本固定在 Dockerfile 的 `QEMU_SOURCE_VERSION`；
升级需重新核验补丁上下文并通过这些回归测试。构建出的 QEMU 遵循上游 GPL-2.0-or-later 许可。

输出目录必须不存在，且必须位于 Git checkout 之外。固件仅接受仓库 manifest 的两个 SHA-256。
默认 Docker socket 是 `/var/run/docker.sock`，可用 `--docker-socket` 指定其他本地 socket。
默认内部子网为 `172.30.251.0/24`，若冲突可用 `--subnet` 指定其他私有 `/24`。

| 参数 | 成功条件 |
| --- | --- |
| `--require probe` | 完成启动、观察和抓包，不要求协议成功；仅适合收集阻塞点 |
| `--require ac-no-sigbus` | AC 正常退出或仍有模拟器进程，未观察到 SIGBUS/其他崩溃，且 AC 日志未截断；不代表初始化完成 |
| `--require discovery` | 观察到 AP 发 Discovery Request、AC 向 AP 发 Discovery Response |
| `--require dtls-hello` | 观察到 AP ClientHello 与 AC ServerHello；仍不证明完整握手 |

实验 workflow 还会独立检查 AC 的 SIGBUS 回归，保留原有双向 Discovery 门槛。

退出码 0 表示满足所选条件，1 表示实验完成但条件未达到，2 表示基础设施/输入错误。
报文方向按实验 IP 判断，CAPWAP 头部不等于状态机已接受该请求。
明文 CAPWAP、DTLS 记录与 Hello 元数据分别记录，绝不从一个 Hello 推断 DTLS 已完成。

每轮实验的环境改动会写进报告：恢复原始符号链接、去掉 setuid/setgid、准备 `/tmp` 运行目录、
映射标准字符设备、通过 FIFO 单独收集 console、复制容器内核的少量 `/proc` 快照、
把 `eth0` 接入 `br-lan`。这些 `/proc` 数据属于实验宿主，不是厂商 SoC 信息。
不执行厂商整套 init 脚本，不创建专用 GPIO/Flash 设备，不预设板级 ioctl 返回值。
每端的普通输出和 console 各最多保存 32 MiB 日志，之后继续排空管道并计数丢弃字节，避免因日志上限终止原厂程序。
console 重定向后的 QEMU strace 也会被收集；临时 FIFO 在清理容器时移除，不放入证据压缩包。
启动前会在 UDP 11546 上进行独立的原生 Python 网络自检，验证两个容器可双向通信。
TCP 11547 用于独立的 `guest-stream` 程序互测。AP 固件的 BusyBox nc 发送 32 个随机字节，
AC 监督器接受连接并把套接字交给 AC 固件的 BusyBox tee。tee 将收到的原文写入临时文件并回送；
AP 端逐字节检查回包，CI 再比较两端独立记录的长度和 SHA-256。
每轮测试使用新随机值。Discovery 仍单独检查 uac 和 dms 的 CAPWAP 抓包。
`missing_paths` 仅表示失败的打开尝试，包含动态加载器正常的路径搜索，不应直接当成缺失依赖结论。

## 输出与 CI

- `private/summary.json`：进程状态、失败路径、流量计数、报文类型与负载哈希；不包含报文负载、固件或原始日志。
- `private/raw/`：原始 QEMU 日志、PCAP 和监督器日志，可能有厂商配置或密钥，不应公开。
- `private/extracted/`、`private/runtime/`：厂商文件与临时运行根目录，不提交、不上传为公开 artifact。

`Firmware pair laboratory` workflow 从 **未发布草稿 Release** `firmware-lab-fixtures` 读取
`ac.bin` 和 `ap.bin`，验证草稿状态和固件哈希后运行实验。该 workflow 没有 PR 触发器，
避免在不受信任的 PR 中读取草稿。当前实验分支的模拟相关 push 会触发；合并后可从 Actions 手动运行。
读取草稿需要 `contents: write`；该权限仅在 runner 上用于草稿读取和写入原始证据，不传进容器。

Actions 不上传公开实验 artifact，也不在公开日志打印实验报告。
摘要与原始日志/PCAP 压缩后放回同一个未发布草稿 Release（每轮独立文件名），上传前再次检查草稿状态。
原厂提取文件和运行根目录不包含在证据压缩包里。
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
