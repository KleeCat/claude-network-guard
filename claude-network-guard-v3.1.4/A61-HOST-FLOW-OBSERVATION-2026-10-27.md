# CNG v3.1.4 — A.6.1 HOST 被动 TCP/UDP 快照验收记录

**证据时间：** 2026-10-27T09:32:22.3470921Z（18:32 JST）  
**状态：** 只读脚本成功执行；数据可作为 A.7 隔离测试设计输入。**不能宣称有真实 Claude 防直连保护。**  
**来源：** 操作者在 HOST 普通 PowerShell 中贴出的匿名化输出。本报告**不包含**用户姓名、PID、路径、目标 IP、域名、Clash 订阅或密钥。

## 1. 执行与完整性证据

- 程序：[`CNG-HOST-READONLY-FLOW-SNAPSHOT-A61.ps1`](CNG-HOST-READONLY-FLOW-SNAPSHOT-A61.ps1)。
- 运行前校验 SHA-256：`FF05A32FA55A41F88BAFD5CB18CBD86ACC58F82ABF431F70BA607EAFCC0B93E6`；用户输出 `A61_SCRIPT_HASH_PASSED`。
- 输出结尾：`A61_HOST_READONLY_FLOW_SNAPSHOT_COMPLETE`；`A61_EXIT_CODE: 0`。
- 脚本是**一次** Windows 进程与 TCP socket / UDP endpoint 的被动抽样。没有主动连接目标端点、修改系统策略、运行 WFP writer、启动或停止 Claude/WSL/Clash。
- GitHub Windows 静态审查及虚构对象 16 项纯函数测试曾通过：[run 40481168246](https://github.com/KleeCat/claude-network-guard/actions/runs/40481168246)。这是脚本检查，**不是**真实端到端防护验证。

## 2. 实际进程类别快照

| 仅用于观察的进程类别 | 此刻数量 | 证据限定 |
| --- | ---: | --- |
| `CLAUDE_DESKTOP_PATH_CANDIDATE` | **11** | WindowsApps 形态的 EXE 路径候选，不是经 WFP AppID 认证的保护清单 |
| `CLAUDE_CODE_PATH_CANDIDATE` | **2** | 独立 `claude-code` 路径候选 |
| `CLAUDE_OTHER_OR_PATH_UNKNOWN` | 0 | 不能保证其他时间没有新路径 |
| `COWORK_SERVICE_NAME_CANDIDATE` | **1** | Cowork 服务进程存在，未归因任何当前 TCP 连接 |
| `CLAUDE_HELPER_PARENT_CANDIDATE` | 0 | 只代表此刻未识别；短时 helper 很容易漏报 |
| `WSL_WINDOWS_WRAPPER_NOT_LINUX_ATTRIBUTION` | **13** | Windows 侧 `wsl/wslhost` 包装进程，**不是** 13 个 Linux socket |
| `MIHOMO_PROXY_NAME_CANDIDATE` | **1** | 只按进程名分类，不证明内核流量最终出口 |

Windows WSL 包装进程的父进程关系：`WSL_WINDOWS_LAUNCH_PARENT_CLAUDE_SNAPSHOT=1`；`WSL_WINDOWS_LAUNCH_PARENT_CHATGPT_SNAPSHOT=1`。**不能由这两项得出 Linux 内某个 TCP/UDP 流属于 Claude 或 ChatGPT**；进程关系也可能随时变化。

## 3. 85 个候选 TCP socket 的匿名聚合

**总数 `TCP_TARGET_SOCKET_SNAPSHOT_COUNT=85`**，严格为此刻匹配的 Windows TCP 连接对象。下面所有条目均只描述 socket 的远端地址/端口类别，**不是 Mihomo 出口分类事件**。

| Windows 拥有者候选类别 | 目标地址分桶 | 目标端口/状态 | 数量 |
| --- | --- | --- | ---: |
| Claude Code | IPv4 `198.18.0.0/15`（`V4_BENCHMARK_FAKEIP_CANDIDATE`） | TCP 443 / Established | **3** |
| Claude Desktop | IPv6 `V6_OTHER_OR_GLOBAL` | TCP 443 / Established | **2** |
| Mihomo | IPv4 loopback | Other / Established | 5 |
| Mihomo | IPv4 Other-or-Global | 443 / Established | 12 |
| Mihomo | IPv4 Other-or-Global | Other / Closing-or-Other | 2 |
| Mihomo | IPv4 Other-or-Global | Other / Established | 59 |
| Mihomo | IPv6 Other-or-Global | 443 / Established | 1 |
| Mihomo | IPv6 Other-or-Global | Other / Established | 1 |
| **合计** | | | **85** |

汇总：**Mihomo = 80**、**Claude Code = 3**、**Claude Desktop = 2**、其他观察对象 = 0。**不能把 Mihomo 的 80 个 TCP socket 认定成 80 个 Claude 请求**；它是多应用共享代理。

`V6_OTHER_OR_GLOBAL` 是脚本的宽泛剩余类别：在排除回环、多播、ULA、链路本地等类型后，归到“其它或全球可路由候选”一桶；**此名称不证明目标是公网，也不证明连接已直接越过 TUN 或 Mihomo 出站**。

`198.18.0.0/15` 属于基准测试地址段，常被代理产品用于 Fake-IP；但从这 3 个候选 socket **无法认定它们一定经过 TUN、属于哪个域名、已经代理转发或已经泄漏**。

## 4. UDP 本地 endpoint 观察

- `UDP_TARGET_LOCAL_ENDPOINT_COUNT=2`，仅对应 `MIHOMO_PROXY_NAME_CANDIDATE`。
- 其他目标类别无本次识别的 UDP 本地 endpoint。**不能推断 Claude 绝对没有发过 UDP/DNS 或 Linux 侧没有 UDP**。
- `Get-NetUDPEndpoint` 只枚举本地 UDP endpoint，本结果未提供 UDP 对端、DNS 请求或实际代理转发证明。

## 5. 安全含义（按优先级排序）

**P0-A：Claude Desktop IPv6 的实际路径未知。** 2 个 IPv6 非回环类别的 TCP 443 socket **不等于 2 次 IPv6 直连泄漏**。需要在完整隔离的测试环境逐层验证 Windows socket → TUN/策略 → Mihomo 实际出口；不在 HOST 断网、切节点或临时加 WFP Block 来“验证”。

**P0-B：Claude Code Fake-IP 的意义未知。** 3 个 `198.18/15` TCP socket 值得做 Fake-IP 地址生命周期及代理链模拟，但仅凭该地址分类不能断言其正常或异常。

**P0-C：Cowork / WSL / helpers 的连接无法充分归因。** Cowork 进程存在但在此瞬间无对应 TCP socket；Windows WSL wrapper 与 Linux 内出站不能等同；父 PID 提供的是启动线索不是完整网络身份。

**P0-D：本地入口 != 上游非 DIRECT。** 先前 Clash 连接截图表明可见 Claude API/网站连接选中了代理节点，但 GitHub/日志域名会经通用组，且存在其他 `DIRECT` 规则。保留现有用户配置，不把当前截图外推为全量禁止直连证明。

## 6. 下一门：A.7 严格隔离测试设计

参考 [`A7-ISOLATED-VALIDATION-PLAN-2026-10-27.md`](A7-ISOLATED-VALIDATION-PLAN-2026-10-27.md)。

当前只授权文档设计，**没有**授权启动测试、运行 WFP EXE、打开实验 VM、改 Claude/Clash/WSL/防火墙。原 `CNG-WFP-Lab` 应保持关机、无虚拟交换机、保留 `Before-WFP-Lab` 检查点。

**涉及任何修改或关闭真实 Claude Desktop/Code/Cowork 时，先提示操作者正常退出 Claude，等待其明确确认。**

## 7. 证据文献

- Microsoft [Get-NetTCPConnection](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection) 与 [Get-NetUDPEndpoint](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netudpendpoint)：Windows TCP socket 与 UDP 本地 endpoint 查询。
- Microsoft [WFP ALE Reauthorization](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)：仅从已有 socket 不能证明新增过滤器可及时切断连接。
- Microsoft [WSL Networking](https://learn.microsoft.com/en-us/windows/wsl/networking)：mirrored 网络与 IPv6 等行为须单独验证。
