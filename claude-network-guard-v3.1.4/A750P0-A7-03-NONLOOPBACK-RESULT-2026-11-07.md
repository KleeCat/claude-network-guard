# A7-03 非回环隔离实测 — 2026-11-07

**A7-03 隔离验证通过。** 第 216 号在封闭双机拓扑执行 36 案，独立复核了 30 个精确 ACK 和六个 WFP 丢弃。第 217 号完成清理。

## 与回环结果的关系

[回环 TCP 095 和 UDP 104](A750P0-IPV4-MAPPED-LOOPBACK-CAUSAL-RESULT-2026-11-06.md)已区分了套接字地址族和 WFP 分类。映射 TCP `[::ffff:127.0.0.1]:7898` 在 `AF_INET6` 套接字上建立，但 WFP 在 IPv4 ALE 层按 `127.0.0.1/TCP/7898` 判定。原 IPv4 条件分别拒绝其他地址、其他端口和非 TCP，三个条件均未命中。补入精确拒绝后，原生 IPv4 与映射 TCP 均命中 IPv4 Filter `67507`。映射 UDP `7898` 则命中 IPv4 非 TCP Filter `67501`。

## 环境与构建

沿用[预先固定的 36 案](A750P0-A7-03-NONLOOPBACK-RUN-PLAN-2026-11-06.md)，本次使用独立的 Windows 11 Pro 发送端与 Ubuntu 24.04 接收端。Hyper-V 读回专用 `Private` 交换机仅有两个来宾端口，宿主管理端口和物理上联均为零。两端各有独立关机检查点。发送端启动内存为 1,792 MiB，接收端为 768 MiB，双机启动门槛保留 1,536 MiB 宿主余量。Windows 通过 PowerShell Direct 管理，Ubuntu 通过虚拟串口返回捕获和校时回执。

离线 MSVC 和 Windows SDK 安装成功后，六个关键文件与原始安装包逐字节匹配。对照原始 Windows 映像确认物理 `Root` 的 12 张证书一致。安装过程向测试机物理 `AuthRoot` 缓存加入三张 DigiCert 根证书。在零网卡来宾内按 DER 哈希移除这三条后，重启读回 `AuthRoot` 恢复为原始两条。WSL 路径传输、默认 PowerShell 脚本策略和 MSVC `C4702` 的原始失败分别保留。构建经哈希核对的 Windows 本地暂存传入，使用进程级策略执行，并在 `70c97d4` 修正共享探针头文件的分支写法后通过。

两个 Writer 使用 MSVC 14.44.35207 和 Windows SDK 10.0.26100.0 构建，四个 MinGW 探针分别绑定 Target 和 NonTarget 的实际 AppID。独立静态复核核对二进制、导入、CFG、角色绑定与 1 MiB 栈保留。两个对象的保守已建模栈上界均为 622,752 字节，包含一次标准流 tied flush 的上界；保留额外 128 KiB 未建模余量。编译阶段只构建和检查二进制。

第 209 号在写入 WFP 实验对象和发包前中止。Windows 网卡已清空 DNS，但仍读到系统默认的三个 `fec0:0:0:ffff::` IPv6 DNS 地址。仅在临时发送端启用本机 ADMX 定义的 `DisableIPv6DefaultDnsServers` 后，重启读回 DNS 为零。Ubuntu 初次启动卡在根盘挂载前。离线检查发现原镜像 GRUB 只加载 microcode，Hyper-V 存储驱动以模块提供。保留原始启动失败证据，用同一镜像内的 `hv_vmbus`、`scsi_transport_fc`、`hv_storvsc` 构建最小 initramfs，并将它加入启动盘副本。副本通过文件系统检查及转换后的逐块比对。重新接入后，Ubuntu 串口确认 Hyper-V 根盘、NoCloud 和抓包服务均已就绪。 [Microsoft 默认 IPv6 DNS 地址说明](https://download.microsoft.com/download/9/4/6/946958ef-7b86-4ddc-bfdb-c7ed2af4ce51/tcpip_fund.pdf)

正式运行中，两端各一块网卡，只有直连前缀 `192.0.2.0/30` 和 `2001:db8:a7:3::/64`，无默认路由、DNS 和转发。Ubuntu 在采集开始和结束时分别保存了地址、路由和 DNS 配置。Windows 发送端按计划核对绑定和连接的原始 `sockaddr`。映射探针用 `AF_INET6`，`IPV6_V6ONLY=0`，原生 IPv6 对照的该选项为 `1`。

## 36 案结果

| 协议 | Baseline | Active NonTarget | Active Target | Recovered |
|---|---:|---:|---:|---:|
| TCP | 6 ACK | 3 ACK | 3 WFP 丢弃 | 6 ACK |
| UDP | 6 ACK | 3 ACK | 3 WFP 丢弃 | 6 ACK |

| Active Target 目的 | TCP 实际 WFP 命中 | UDP 实际 WFP 命中 |
|---|---|---|
| `192.0.2.2:7898` | IPv4 地址规则，Filter `67859`，ALE 层 `48` | IPv4 地址规则，Filter `67863`，ALE 层 `48` |
| `[::ffff:192.0.2.2]:7898` | IPv4 地址规则，Filter `67859`，ALE 层 `48` | IPv4 地址规则，Filter `67863`，ALE 层 `48` |
| `[2001:db8:a7:3::2]:7898` | IPv6 全拒绝，Filter `67862`，ALE 层 `50` | IPv6 全拒绝，Filter `67866`，ALE 层 `50` |

TCP 三案的连接结果为 `SO_ERROR=10013`。UDP 三案的 `connect` 成功，`send` 返回 50，随后接收等待超时且 `SO_ERROR=0`。发送端分别在对应 `connect` 或 `send` 的调用时窗内读取到唯一匹配的 `CLASSIFY_DROP`，匹配项包括 AppID、协议、元组、WFP 层和 Filter ID。独立接收端采集了 271 帧，采集丢包计数为零。交叉校时后，三个 TCP 拒绝时窗均无对应 SYN，三个 UDP 拒绝时窗均无对应数据报。30 个正对照的请求和回复都与独立接收记录、精确 nonce、元组及抓包相符。

## 证据与清理

原件保存在 `C:\CDKTemp\CNG-A703-Nonloopback-20261106\sealed-run-evidence-216`。下面是交叉复核使用的主要文件和 SHA-256。

| 文件 | SHA-256 |
|---|---|
| `Tcp-runtime.stdout.txt` | `88c40515f49b5d39685accb1fbb00ef9f6f1c6e0ea28971249b5325c5099c8b4` |
| `Udp-runtime.stdout.txt` | `c04f57339e379af6145397b7eee589020824987b197fdb4b95544cd9d4950a9f` |
| `peer-evidence.vhdx` | `1ed6ba552e50e3f0e188c59d6da3d657e8b636415861d094b6e010e70d78a043` |
| `peer-extracted/ethernet.pcap` | `9391d0ab395a02745041f78c6f0530419ceaaa5a4a2765e87fa5e35ce5aa037b` |
| `peer-extracted/final.json` | `65f61b5d22a6af21a584df4fe2b836f7175afdad2cec18076f490e76709f4ee6` |
| `join-replay.json` | `cd981402bdbd743faec280a4adae3bc32b3ac701179f5475293f1dc34960aaec` |

TCP 和 UDP 各自关闭动态会话后，都读回六个实验对象缺席。接收端已完成抓包落盘，两台来宾均正常关机，独立证据盘随后导出并核对哈希。第 217 号按身份删除两台临时来宾、专用交换机、临时虚拟磁盘和来宾凭据，核对两台原实验机的关机状态、网卡、磁盘和检查点。清理回执为证据目录上一级的 `topology-cleanup.json`，管理员执行器随后退出。

验收范围为 A7-03 的零网卡回环与双机非回环测试。实际结论按测试 AppID 与固定元组归因。真实 Claude 进程身份和生产出口仍需独立验收，生产状态为 `NO_GO`，PR 保持草稿。
