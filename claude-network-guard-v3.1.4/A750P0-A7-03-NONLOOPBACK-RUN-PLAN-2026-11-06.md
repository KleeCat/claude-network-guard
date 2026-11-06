# A7-03 非回环隔离验证准备 — 2026-11-06

**状态 `BLOCKED_NO_ENV`，尚未执行。** 第 095 和第 104 号已经完成[零网卡回环实测](A750P0-IPV4-MAPPED-LOOPBACK-CAUSAL-RESULT-2026-11-06.md)。本页固定非回环场景的待建拓扑、用例和验收条件。现有登录的授权回执限定到 VM `4fd64c9b-5e10-401a-a834-d3996200e315` 的零网卡诊断。普通 Windows 会话只读调用 `Get-VMSwitch` 被 Hyper-V 权限拒绝，因此无法从该会话核实任何可复用的私有交换机或连接对象。

## 待建拓扑和预检

使用两个独立的一次性 Guest，发送端 `CNG-A703-Sender` 运行 Windows WFP 和两角色探针，接收端 `CNG-A703-Peer` 运行独立 echo 与抓包。仅将两端各一块虚拟网卡接入专用 `CNG-A703-Private`，类型为 Hyper-V `Private`。预检要按实际交换机 ID 枚举全部连接端口，核对只有这两块已固定身份的网卡，宿主机管理网卡和物理上联数均为零。两台现有实验 VM 保持原状态。任何快照或虚拟磁盘复用方案均需先核实来源和依赖，分别为新 Guest 固定可独立恢复的干净检查点和本地控制台。[Hyper-V 交换机类型](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/plan/plan-hyper-v-networking-in-windows-server)

| 地址族 | 发送端静态地址 | 接收端静态地址 |
|---|---|---|
| IPv4 | `192.0.2.1/30` | `192.0.2.2/30` |
| IPv6 | `2001:db8:a7:3::1/64` | `2001:db8:a7:3::2/64` |

两端固定网卡、地址和直连路由，核对无 IPv4/IPv6 默认路由、DNS、NAT、转发、桥接或其他可用网卡。隔离验证使用交换机、网卡和路由读回。管理和证据导出通过独立控制台或 PowerShell Direct，所有测试目的固定为接收端静态地址。启动探针前固定 VM、网卡、交换机和检查点 ID、客体 OS、两角色探针与接收器哈希、WFP Writer 哈希及允许的动态对象键。读回缺失或不一致即中止。

## 36 案与证据

固定远端端口 `7898`，运行 3 条路径 × TCP/UDP × Target/NonTarget × Baseline/Active/Recovered，共 36 案。每案用新客户端进程、新套接字和唯一 nonce。Baseline 和 Recovered 两角色均应成功，Active 期 NonTarget 应成功。每个 ACK 要与独立接收端的精确请求、回包和抓包元组对应。下表是待测假设。

| 路径 | 发送 socket | Active Target 的归因检查 |
|---|---|---|
| 原生 IPv4 对照 `192.0.2.2:7898` | `AF_INET` | TCP 预期由 IPv4 地址规则拒绝。UDP 同时满足 IPv4 地址和协议拒绝条件，记录实际命中的 ID |
| 映射 `[::ffff:192.0.2.2]:7898` | `AF_INET6`，实读 `IPV6_V6ONLY=0` | IPv4 地址规则和 IPv6 全拒绝都可能产生拒绝结果。用实际事件头 IP 版本、层及 Filter ID 区分，UDP 另记录是否命中协议条件 |
| 原生 IPv6 `[2001:db8:a7:3::2]:7898` | `AF_INET6`，实读 `IPV6_V6ONLY=1` | TCP 和 UDP 预期命中 IPv6 全拒绝，记录实际事件归因 |

发送端必须分别保存原始源和目的 `sockaddr`，覆盖 `bind`、`connect`、`getsockname` 及适用的 `getpeername`，并记录关键调用时窗。现有回环探针的源和目的共用回环地址，接收端由同一 Guest 的 Writer 启动。复用 nonce、ACK 和 WFP 事件读取逻辑时，需要改成两端独立地址和独立接收证据。

Active 期读回动态 WFP 对象的层、动作、条件和 AppID。丢弃须同时有发送端 `CLASSIFY_DROP` 与接收端同案时窗的完整抓包。发送端用归一化元组、方向、协议、AppID、时间和 Filter ID 对应事件。接收端对 TCP 检查是否到达匹配源端口的 SYN，对 UDP 检查是否到达对应数据报。接收端需保留接收记录和抓包本身的覆盖范围、丢包计数以及时间校准证据。只有相邻的 NonTarget 与恢复正对照通过且采集完整，才能使用同窗的无包结果。可在独立接收端使用 Pktmon 并保存 ETL、PCAPNG 和捕获状态。[Windows Packet Monitor](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon)

## 恢复和运行条件

关闭发送端动态 WFP 会话，独立读回全部实验对象缺席，完成恢复态测试。停止接收和采集并按哈希封存证据，再按固定 ID 断开本次两块实验网卡并正常关闭两端。若需恢复，使用实验网络之外的控制台恢复各自干净检查点。对新建的专用交换机先确认没有端口，再仅按它的实际 ID 清理并独立核对两台现有实验 VM 的状态。任何清理或抓包不完整都保留失败结果。

当前缺少具备独立恢复条件的发包端、接收端和已核验的私有交换机。下一步需要针对上述两台一次性 Guest、一个 `Private` 交换机及其独立管理通道获得明确的宿主机拓扑范围，再完成环境实物预检。零网卡诊断的登录回执与此次拓扑变更分别核对。
