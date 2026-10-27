# CNG v3.1.4 — A.6 Windows/WSL/代理实际流量覆盖范围证据矩阵

**版本：** 2026-10-27 A.6.0，证据最小化与后续只读采样方案。  
**状态：** DESIGN ONLY，生产 HOST WFP **NO-GO**。  
**数据依据：** 用户提供的 A.1/A.2/A.3.1 HOST PowerShell 终端输出和 Clash Verge 代理组、连接页、规则列表截图；没有额外读取 HOST、WSL、Clash 配置。此前 A.4 / A.5 的 20/20、33/33 为纯离线模拟，**并非真实流量验证**。

## 0. 用户控制与不变的安全边界

- 只读收集不需要关闭 Claude；**任何真实 Claude Desktop/Code/Cowork 的进程/服务启停、文件/配置/安装修改之前，必须先提醒用户正常退出 Claude，并等待明确确认**。
- 不动当前 HOST WFP/Windows Firewall/Hyper-V firewall、TUN、Mihomo、WSL、远程控制、ChatGPT、Codex；不运行网络探针或强迫代理失败。
- `CNG-WFP-Lab` 实验 VM 保持关机/与虚拟交换机断开，保留 `Before-WFP-Lab` 检查点，不在 HOST 执行实验 WFP writer。
- 保留用户选择的 Clash `DIRECT` 规则和 `MATCH` → `喵` 路由；已有截图足够，不重复要求。
- A.6 旨在限定**有证据的覆盖对象**，不能把“观察到连接”解释为“已拦截/已放行/无泄漏”。


**后续验收更新（2026-10-27）：** A.6.1 已由操作者在 HOST 自主运行并通过（A61_EXIT_CODE=0），但该快照不能证明任何真实防直连策略。A.7 隔离实验仍全部未执行，当前文档中的部分小节保留为执行前采集规范。

## 1. 按主体划分的当前证据

| 主体及身份 | 真实观察到的证据 | 能确认到哪一步 | 仍然不能确认 |
| --- | --- | --- | --- |
| Claude Desktop MSIX | `Claude.exe` 位于 `WindowsApps/Claude_3.6556.2.0...`，`Authenticode=Valid`，Anthropic 签名；用户 Clash 连接面板看到 `claude.exe` 访问 `api.anthropic.com`、`claude.ai` 等 | Windows 程序存在；有 Claude 进程名连接在 Mihomo 中被记录，观察到的 API 连接经专用代理组 | 连接页 `claude.exe` 可能未区分 Desktop 与 Code 的完整路径；不能将每条记录准确分配给两种 EXE；没有真实 WFP 策略保护证明 |
| Claude Code（Desktop 内置） | 独立 `claude-code/2.1.308/.../claude.exe`，Anthropic 签名有效；之前看见它启动 `bash.exe` | Code 进程和至少一个 Windows helper 启动关系 | Code 自身确切的 TCP/UDP 出口、Git/Bash/Node 独立发起连接的归因；更新后身份 |
| Cowork 服务 | `CoworkVMService`，`cowork-svc.exe`，SYSTEM，Anthropic 签名有效 | 服务存在及其静态 EXE 文件身份 | 服务本身及其子进程实际联网、回环 IPC、WSL/虚拟网络边界 |
| Windows CLI/Helper | `bash.exe`、`wsl.exe` 的父进程快照出现 Claude；A.2 时 bash 进程已退出 | 有候选启动关系（时间变化明显） | 不能仅凭父 PID 把 helper 的每条 TCP/UDP 连接归为 Claude；父 PID 可能退出/复用 |
| WSL Linux | `.wslconfig` 声明 `mirrored`、`autoProxy=false`、`dnsTunneling=true`；Windows `wsl.exe` 可同时由 Claude 和 ChatGPT 启动 | WSL 属于共享边界，确有混合调用 | Linux 内哪一程序通信、WSL 实际转发路径/源身份、Windows AppID 是否可见 |
| WSL Hyper-V FW | ActiveStore `Enabled=False`，`DefaultOutboundAction=Allow`，10 条记录（7 Allow/3 Block） | 不能将该层当作当前默认拒绝出站 | 不能推出全部 Windows 网络过滤关闭，也不能把 10 条规则视为 CNG 已生效 |
| Mihomo 本地入口 | `127.0.0.1:7898` 监听进程名 `verge-mihomo.exe` | 指定时刻 TCP 监听存在 | 监听进程签名可信性、当前上游出口、`DIRECT` 回退与失败行为 |
| Mihomo 规则链 | `RULE-SET,claude` 和 `DOMAIN-KEYWORD,claude` → `ChatGPT/Claude`；GitHub / 日志记录 → `喵`；`喵` 含 `DIRECT` 候选但当时选中代理 | 截图中**可见**的 Claude 连接走代理，未观察到 DIRECT | 早于 Claude 规则的显式 DIRECT 规则可能命中其他地址；不能保证未知/未捕捉的连接 |

参考：[A.3.3 Clash 观察](A33-CLASH-ROUTING-READONLY-OBSERVATIONS-2026-10-27.md)、[A.3.1 WSL 观察](A31-HOST-NETWORK-OBSERVATION-2026-10-27.md)、[A.5 生产控制设计](A5-PRODUCTION-CONTROL-PLANE-BLUEPRINT-2026-10-27.md)。

## 2. A.6.1 HOST 被动单次快照：最小必要信息

目标是将“**Windows TCP 连接的拥有者**是什么类型的进程、连接目标是回环/私网/其他地址类别、对本地 7898 的使用是否可见”形成**单次统计**，而非收集敏感目标。

**允许的最小集合：**

1. 仅查询 `Win32_Process` 的进程名、PID、父 PID 与 EXE 路径**用于本地分类**；脚本**不打印 PID、完整路径或命令行**，只打印分类及进程计数。Claude 的 MSIX 与 Code 依据真实路径形态分开观察；无法访问路径 → `CLAUDE_EXE_PATH_UNKNOWN`。
2. 从 `Get-NetTCPConnection` 的 `OwningProcess` 归类**当前时刻** TCP 连接（忽略不在目标集合的连接）。只打印安全分组：`CLAUDE_DESKTOP` / `CLAUDE_CODE` / `COWORK_SERVICE` / `CLAUDE_HELPER_PARENT_CANDIDATE` / `MIHOMO_PROXY` / `WSL_WINDOWS_WRAPPER`；对端地址仅分类为 IPv4/IPv6 回环、局域网、共享、`198.18/15` Fake-IP **候选**或其他；端口仅按 7898、443、53、80、OTHER 分桶；TCP 状态归类为 ESTABLISHED/CONNECTING/CLOSING。
3. 从 `Get-NetUDPEndpoint` 只输出本地 UDP 端点**数量**，**不得将 UDP socket 视为具体远端目的地或 UDP 流量归因**。
4. 对 Windows `wsl.exe`/ `wslhost.exe` 只能识别“Windows 侧管理/包装进程”数量；**不可据此将 Linux 出站连接归因给 Claude、ChatGPT 或 WSL 具体 distro**。
5. 无法读取进程、TCP 或 UDP 时打印 `UNKNOWN`/异常**类型**，而不是声称零连接或没有泄漏。
6. **不显示**域名、完整远端 IP、用户路径、个人信息、原始端口列表、订阅、控制器 URL/secret，不发送网络请求，不保存磁盘日志。

**这仍然只是一个瞬时 TCP/UDP 元数据观察：** 不能发现已关闭的短连接、内核/WFP 分类事件、用户态代理转发的真实上游选择、经过 TUN 的完整流量路径、从 WSL Linux 发起的所有 TCP/UDP 会话、DNS 查询内容，也**不能**当成 “Claude 没有直连” 的证明。

官方接口参考：[Get-NetTCPConnection](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection)、[Get-NetUDPEndpoint](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netudpendpoint)、[WFP ALE 应用身份](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-)。

## 3. 协议和地址覆盖矩阵

| 类型 | 当前证据 | A.6 最多补什么 | 仍需隔离实验确认 |
| --- | --- | --- | --- |
| TCP 127.0.0.1:7898 | Proxy 监听存在；FIX5 Probe 成功 | 真实 Windows Claude 进程的 TCP 拥有者中是否出现此类别 | 并不保证上游选中非 DIRECT |
| TCP 127.0.0.1 其它端口 | FIX5 仅 LabProbe 阻断 7899 | 是否观测到真实 Claude 的本地其它端口连接 | 可能有合法 Cowork/IPC；不得直接全拦 |
| TCP 其它 IPv4 / IPv6 | 部分 Mihomo GUI 连接规则命中 | 瞬时 Windows socket 所属进程及地址/端口类别 | TUN/Fake-IP/WSL 出站语义、实际外部出口及例外 |
| UDP/DNS | FIX5 LabProbe UDP ACK 超时 | Windows UDP 本地端点数量 | 不能从端点数量推断目的地/DNS 实际上行 |
| 198.18.0.0/15 | A.6.1 中 Claude Code 3 个 TCP/443 socket 落在 198.18/15 候选桶；不证明必然经过 TUN/Fake-IP | 显示为 `V4_BENCHMARK_FAKEIP_CANDIDATE`，不武断判定直连 | Fake-IP 解释和上游出口 |
| WSL Linux / Cowork helper | 有服务及启动关系 | Windows 侧包装/服务进程快照 | 必须独立 Linux 出口归因与可恢复隔离设计 |

## 4. A.6.1 验收门槛

- [x] 安全的 `HOST_ONLY` 只读脚本准备好；无 WFP、Firewall、Clash、WSL 或 Hyper-V 修改操作；
- [x] GitHub Windows PowerShell 5.1 **仅静态**语法、命令白名单、只读数据边界、只读保留变量冲突检查通过；
- [x] 用户在 HOST **自行决定**是否运行，先校验 SHA-256；正常 Claude 无需关闭，实验 VM 无需开机；
- [x] 用户若贴回统计输出，报告需标注“单次快照、完整 IP 未显示、短连接可能漏报、未证明防直连”；
- [x] 实际**未观察到**某类连接必须写作 `NOT_OBSERVED`，而非 `BLOCKED` / `SAFE`；
- [x] 再进行 A.7 的**离线隔离验证计划设计**，绝不可直接将 A.6 观察用于 HOST 改防火墙规则。

## 4.1 A.6.1 已交付的被动统计脚本及审查状态

- 已提交 [`CNG-HOST-READONLY-FLOW-SNAPSHOT-A61.ps1`](CNG-HOST-READONLY-FLOW-SNAPSHOT-A61.ps1)，源文件 SHA-256 **`FF05A32FA55A41F88BAFD5CB18CBD86ACC58F82ABF431F70BA607EAFCC0B93E6`**。
- [GitHub Actions Windows 静态/纯函数测试 run 40481168246](https://github.com/KleeCat/claude-network-guard/actions/runs/40481168246) **SUCCESS**。检查 Windows PowerShell 5.1 解析、只读命令白名单、保留变量、文件重定向、原始 IP/路径输出 guard；另对 16 项**虚构 IP/进程关系输入**运行仅抽取的纯分类函数，全部 PASS。
- **从未在 GitHub CI 执行整份观察脚本**，；后续操作者在 HOST 自主运行了经过哈希校验的 A.6.1，退出码为 0。上一轮初始静态审查 workflow [run 40480869445](https://github.com/KleeCat/claude-network-guard/actions/runs/40480869445) 同样通过；纯函数 fixture 曾因测试用的 Windows 路径写成双反斜杠而失败，已纠正 fixture，之后的 run 40481168246 通过。HOST 采集已经完成，但**不能把 fixture 或 socket 快照等同于真实网络出口的完整归因**。
- GitHub workflow 已恢复为仅手动 `workflow_dispatch`，没有自动执行入口。
- A.6.1 脚本默认不要求管理员，不触发网络探测或写盘；只打印匿名分组汇总。操作者已验证 SHA-256，并在 HOST 普通 PowerShell 运行一次（UTC 2026-10-27T09:32:22Z），成功结束。
- **任何 A.6.1 结果都只代表瞬时 Windows socket 元数据**；没有 TCP 连接/没有 UDP endpoint 记录可能只是短连接已关闭、未授权枚举或 Linux 侧不可见，不能推断安全。

## 5. 当前决定

A.5 33/33 纯离线测试完成；**A.6.1 HOST 被动快照已完成**（进程类别、85 个 TCP socket、2 个 UDP 本地 endpoint），匿名结果见 [A.6.1 实测记录](A61-HOST-FLOW-OBSERVATION-2026-10-27.md)。**A.7 仅隔离测试设计文档已完成**，见 [A.7 计划](A7-ISOLATED-VALIDATION-PLAN-2026-10-27.md)；任何 A.7 实验均未启动。严格维持 **PRODUCTION NO-GO**，不修改 Claude、Clash/TUN、ChatGPT、Codex 或共享 WSL。若未来操作 Claude 本体，必须先提醒正常关闭并等待确认。
