# Claude Network Guard v3.1.4 — A.3 网络边界与安全优先威胁模型

**日期**：2026-10-27（JST）  
**状态**：设计与证据整理（DESIGN ONLY / PRODUCTION NO-GO）  
**版本**：A.3-1  
**本轮操作边界**：仅 GitHub 文档变更；没有执行 WFP writer，没有修改 HOST 防火墙、WSL、Clash/Mihomo、Claude、网络路由或 Hyper-V。

## 0. 不可突破的现场安全规则

1. **永远不在现用 HOST 执行 FIX1–FIX5 实验 WFP writer 或任何未经独立验收的生产写入程序。** 原离线 `CNG-WFP-Lab` 应保持与所有虚拟交换机断开，可以正常关机并保留 `Before-WFP-Lab` 检查点。
2. **涉及真实 Claude Desktop、Claude Code、Cowork 的修改、关闭、重启、配置、安装、更新、服务或程序文件之前，必须明确提醒操作者先正常退出 Claude，并等待其确认。** 只读审计无需关闭，不得擅自终止进程。
3. 操作者表示：为了更严格地避免 Claude 绕过代理，**可以评估已明确预告且由其同意的附带影响**（例如 ChatGPT 的共享 WSL 路径）。这**不是**对大范围屏蔽、全局防火墙、自动关闭网络或未经明确同意修改共享服务的授权。
4. 默认先精确限定受保护进程；如需扩大范围，必须清楚列出受影响应用、用户可预期的中断、紧急恢复方法和独立验证证据。**没有经过隔离验收与恢复演练，不得扩大范围**。
5. 不触碰宿主机现有 Clash/Mihomo TUN、ChatGPT、Codex、远程控制的网络配置；不得以安全为由在 HOST 做真实断网/代理退出试验。

## 1. 已有证据（事实与未证实项分开）

### 实验事实（仅针对隔离虚拟机）

2026-10-27 的 FIX5 Baseline、RuleActive、Recovered 三阶段分别 **5/5** 符合预期；过滤器元数据 **4/4** 匹配；动态会话关闭；末次输出中实验对象名称匹配 **0**，Recovered 退出码 **0**。所有探针只访问 `127.0.0.1` / `::1`，仅对固定 `CNG-LabProbe.exe` 生效。**未针对真实 Claude、实际外网或 Mihomo 的出站链路提供保护证据**。

来源：[FIX5 实验记录](wfp_lab/FIX5-LAB-VALIDATION-2026-10-27.md)。

### HOST A.1 / A.2 用户提供的只读日志

- Claude Desktop：MSIX `Claude 3.6556.2.0`，包家族 `Claude_pzs8sxrjxfjjc`，报告 `SignatureKind=Developer`；其主程序 `Claude.exe` 的 **Authenticode Status=Valid、Signer=Anthropic, PBC**。注意包报告字段和 EXE 签名报告是不同概念；不能由此推导 WFP 绑定或代理行为。
- Claude Code（Desktop 内置）：`claude-code/2.1.308/.../claude.exe`，**Signer=Anthropic, PBC、Authenticode Status=Valid**；和 MSIX 主程序是不同 EXE 路径。因为文件超过盘点脚本的 250 MiB 门槛，未计算 SHA-256，不代表哈希失败。
- Cowork：`CoworkVMService` 服务运行，账户类别 **SYSTEM**，目标文件为 MSIX `resources/cowork-svc.exe`，**Signer=Anthropic, PBC、Authenticode Status=Valid**。此事实不证明它的真实联网路径已被识别。
- WSL：A.2 快照中多个 `wsl.exe`、`wslhost.exe`，**既看到 Claude 作为某个 WSL 启动进程的父进程，也看到 ChatGPT 作为另一进程的父进程**；没有检查 Linux 进程、WSL 网络模式或 DNS/TUN/路由。
- 代理：先前 A.1 观察到 `verge-mihomo.exe` 在 `127.0.0.1:7898` 监听。**这仅是当时的监听事实**，不是持续健康、真实上游节点或 `DIRECT` 不存在的证明。A.2 未取得服务中部分 EXE 文件的完整读权限；不为补齐证据而提权或改服务。
- Codex 签名为 OpenAI；Clash Verge UI EXE `NotSigned`，**不等同于恶意**。它们不自动是 CNG 的保护对象。
- A.2 修复版回执：`CNG_HOST_IDENTITY_AUDIT_COMPLETE`，`A2_EXIT_CODE: 0`。快照没有 PID、用户名或敏感配置留存在本文件。

来源：[A.1 盘点审阅](HOST-INVENTORY-REVIEW-2026-10-27.md)、用户提供的 A.2 审计输出、[生产就绪性路线图](NEXT_PHASE_PRODUCTION_READINESS_2026-10-27.md)。

## 2. 四个相互独立的安全边界

### 边界 B1 — Windows Claude EXE → 本地代理入口

**设计目标**：对明确注册的 Windows Claude Desktop、内置 Claude Code 以及经审查的 Cowork 可执行文件，严格限制其新连接的未经授权目标；允许的候选目标是本机 `127.0.0.1:7898/TCP`，**这是设计候选，并非现有宿主机规则**。

- `FWPM_CONDITION_ALE_APP_ID` 基于 WFP 应用文件身份，不能因为发布者相同、EXE 文件名相同或有父子关系，就认为一条过滤器涵盖所有进程。
- 需要分别处理 MSIX 版本目录、Claude Code 自动更新目录、Cowork 服务路径、新出现的辅助 EXE。
- 不匹配我们 Block 条件 != 被 WFP 明确放行，也 != 连接最终被代理转发；已有其它规则/仲裁/流量变化可能改变结果。
- 如果代理本地端口被其他进程占用、代理入口变更、进程路径更新或签名不符，状态标记为 `PROXY_UNVERIFIED` 或 `IDENTITY_STALE`，不得声称完全保护。
- FIX5 只覆盖实验中的回环五例：**非回环 IPv4 规则的正向命中、IPv4-mapped IPv6、已有 ALE 流的重新授权都未覆盖**。

### 边界 B2 — 本地代理入口 → Mihomo 上游

**设计目标**：端到端保证 Claude 请求没有从代理进程经 `DIRECT` 或其它非预期路径直连。

- `LISTEN 127.0.0.1:7898` 仅说明端口监听。
- 在 Mihomo 中，`mode: direct`、路由规则的 `DIRECT`、某些代理组选择 `DIRECT` 或兼容回退机制都可能造成上游直连；是否发生须基于**当前可信配置与实际命中证据**判断。
- 要区别 `proxy listener healthy`、`correct proxy identity`、`route selected`、`outbound not DIRECT`、`external egress validated` 五层证据；单一 HTTP CONNECT 成功仍不构成整体证明。
- 若核心关闭、节点不可用、配置回落、策略组改变或控制器接口无法认证，应标记 `PROXY_UNVERIFIED` / `DEGRADED`。**未来在经严格验收的执行策略中可以选择阻止仅受保护应用的通信，但不能立即修改 HOST 共享 Mihomo/TUN 网络。**
- **禁止把 Mihomo 自身加入“只能连自己 7898”式规则**，否则会产生代理出口死锁。出口控制必须单独建模，不能将同一回环规则直接套给核心进程。

### 边界 B3 — Claude → Git Bash / Node / WSL / Linux

- 由 `claude.exe` 启动的 `bash.exe`、`node.exe`、`wsl.exe` **不自动继承 Claude 的 ALE AppID 过滤器**。
- WSL2 可能使用 NAT 或 mirrored 等网络模式；模式将影响到 Windows 本地代理的地址路径、IPv6/DNS 处理和与防火墙的交互。
- Microsoft 文档指出现代 Windows/WSL 提供**按 VM creator 的 Hyper-V firewall** 来管理包括 WSL 在内的容器流量；这和按 Windows `Claude.exe` 身份分类不是同一层的策略。
- 同一宿主机存在 Claude 与 ChatGPT 各自触发 `wsl.exe` 的证据。**不能凭父 PID 证明 Linux 内的每条连接来源于 Claude，也不能对单个 WSL VM 粗暴宣称“只拦 Claude、不影响 ChatGPT”。**
- 要在设计中权衡：① 暂不覆盖 WSL → 明确 `OUT_OF_SCOPE`；② WSL 整体限制 → 可能影响 ChatGPT/其他 Linux 工具，需具体告知、授权、独立恢复测试；③ 在 Linux 内分离进程/namespace/实例与出口控制 → 先验证隔离和可管理性。**目前不选定任何生产写入方案。**
- 若 WSL DNS tunneling / autoProxy 使用，应验证它们只是配置/路由便利设施，不能因此宣称任意 Linux 客户端都不得直连。

### 边界 B4 — 现有连接 / 生命周期 / 危险扩展

- WFP `ALE_AUTH_CONNECT` 对新连接授权与对既有 ALE 流的行为要分开验证。官方文档解释了政策变更后的 reauthorization，但**不能直接推断一定及时切断所有已建立连接**。
- 非持久化 `FWPM_SESSION_FLAG_DYNAMIC` 在管理进程消失时会话结束，不符合“系统重启/程序崩溃之后仍始终保留保护”的永久 Kill Switch 需求。
- 生产方案需要独立设计系统启动顺序、持久化/启动期规则语义、服务失败、低权限组件、故障复原、更新、睡眠/唤醒、第三方 WFP 策略竞争及紧急退出。
- **保护相关程序失败时的 fail-closed 与整台 HOST 保持可救援是两个不同目标**：可以考虑只对**已认证的受保护主体**施加严格失败策略；不能在无法区分流量时凭“安全优先”直接全局阻断宿主机。

## 3. 威胁、允许影响与验证矩阵

| 场景 | 风险 | 目标反应（设计中） | 验证门槛 |
| --- | --- | --- | --- |
| Windows Claude 试图新建非代理 TCP 连接 | 直接绕过代理 | 受保护 EXE 阻断 | 每种应用单独读回实际规则、产生可归因的授权事件及客户端对照 |
| Claude 尝试 UDP/DNS/IPv6/IPv4-mapped IPv6 | 其它出口绕行 | 对已明确保护 EXE 严格限制未授权协议/地址族 | 特殊地址族与协议独立覆盖，绝不将仅有 5 个回环案例视为完成 |
| Claude 启动 bash/node/wsl 后辅助程序联网 | 子进程不受父进程条件保护 | 逐身份审查或改用受隔离的执行环境；未覆盖标记 `OUT_OF_SCOPE` | 各辅助程序的实际执行身份和网络归因 |
| WSL Linux 发起出站连接 | Windows AppID 范围外或识别失败 | 先核查 WSL 模式与隔离能力，禁止盲用 host 宽泛过滤 | 独立环境端到端实验；记录 ChatGPT/共享服务受影响范围 |
| WSL 防火墙范围扩大到所有 Linux 流量 | 可能中断 ChatGPT、Linux 开发工作 | 允许评估、事先告知与明确同意，预置恢复与救援 | 残留为零、ChatGPT 影响清单、恢复测试与回滚 |
| Mihomo 配置命中 DIRECT / 代理组回退 | 代理监听存在但上游直连 | `PROXY_UNVERIFIED`；经审查策略可停止受保护应用流量 | 路由决策和出站实测/事件证据均吻合 |
| Mihomo 进程退出/替换、7898 被抢占 | 错误代理身份、流量回退 | `DEGRADED`，拒绝虚报“全链路保护” | 本地入口进程身份与异常事件独立验证 |
| Claude Code / MSIX 更新 | AppID 路径变化，新 EXE 未受保护 | `IDENTITY_STALE` 或 `OUT_OF_SCOPE` | 更新后比对真实身份并验证重新注册 |
| 现存长连接/休眠/系统启动 | 新策略不覆盖旧会话或保护窗口 | `PROTECTION_UNVERIFIED`，禁止承诺始终阻断 | 独立隔离实验中的长连接、重授权、启动与故障测试 |
| 把规则错误应用到 Mihomo、ChatGPT、Codex、远控 | 影响 HOST 自救与通信 | 默认不触碰；若共享 WSL 必须明确附带影响及恢复 | 操作者批准 + 可撤销演练 + 独立救援通道 |

## 4. 证据门槛与状态模型（只为设计，不代表实际启用）

1. `OBSERVED` — 仅看到进程、监听、配置，不代表受到保护。
2. `IDENTITY_VERIFIED` — 验证 EXE 路径/签名/版本；**仍不代表流量被约束**。
3. `POLICY_UNVERIFIED` — 规则可能存在但未验证身份匹配、仲裁及实际事件。
4. `POLICY_SCOPED_AND_TESTED` — 对**列明的单个 EXE 与流量集合**具备可归因证据；不等于其它子进程已覆盖。
5. `PROXY_UNVERIFIED` — 上游/当前路由不能证明不是 DIRECT；不得显示整体安全。
6. `EGRESS_VERIFIED_IN_ISOLATED_TEST` — 在完全隔离测试条件下观察了代理路由和出口；仍不代表宿主机常态安全。
7. `OUT_OF_SCOPE` — 未注册程序、未知 Linux 流量、其它未审查组件，不得称被保护。
8. `DEGRADED` / `RECOVERY_REQUIRED` — 某个健康/策略检查异常或需人工恢复，应显示真实状态。
9. `PRODUCTION_GO` — 仅在所有风险、上线条件、安全审计、故障恢复和明确用户授权都满足后才能作出判断。**当前 NO-GO**。

## 5. 下一步 A.3.1（仅读取现状；不修改，也不启动 Claude / WSL）

目标是将“WSL 网络模式、Hyper-V 防火墙当前只读状态、7898 监听是否仍存在、代理路由是否可能 DIRECT”从未知项变成有依据的现状观察。

- 可以**只读**检查是否存在 `%USERPROFILE%\.wslconfig`，仅提取 `networkingMode`、`dnsTunneling`、`autoProxy`、`firewall` 等白名单键的值；不展示配置其它行，尤其不展示用户私有路径/令牌。不存在/无法读取均为 `UNKNOWN`，不能推断实际运行模式。
- 可以使用 PowerShell `Get-NetFirewallHyperVVMSetting -PolicyStore ActiveStore -Name '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}'` **只读**查询当前 WSL Hyper-V 防火墙；命令不可用或拒绝访问时记为 `UNKNOWN`，不请求提权，也不运行 Set/New/Disable 命令。
- 只观察 `Get-NetTCPConnection -State Listen` 的本地 7898 监听进程名；不连入代理控制器、不发起外部网络请求。
- 可由操作者选择在 Clash Verge UI 只读查看当前运行模式、策略组和是否存在 DIRECT/COMPATIBLE 路径；禁止在审计过程中切换节点、改变运行模式或上传包含订阅 URL、密钥、控制接口 token 的配置。
- 不为查网络而调用 `wsl.exe` 启动新的 WSL Linux 进程；不读任何 Linux 进程的会话内容。
- **A.3.1 的结果仍是观察性证据**，不等于真正路由防泄漏验证。

### A.3.1 脚本及静态审查交付（2026-10-27）

- 已提交 [只读 HOST 状态观察脚本](CNG-HOST-READONLY-NETWORK-BOUNDARY-A31.ps1)；只检查本地 TCP 7898 监听、`%USERPROFILE%\.wslconfig` 中的白名单字段、WSL Hyper-V 防火墙 ActiveStore 的部分设置与规则数量。
- Windows PowerShell 5.1 **仅解析/AST 检查** GitHub Actions [run 40476301602](https://github.com/KleeCat/claude-network-guard/actions/runs/40476301602) **success**：语法、只读命令白名单、保留变量冲突、文件重定向检查全部通过；**脚本未在 CI 执行**。
- 源脚本 SHA-256：`5CF221E0CFDCB57086216F977E3C7DA0C6F321AEC7BDFAC880EE8AD7226CA8E8`。工作流已恢复为仅手动触发。
- 尚未收到 HOST 执行输出；A.3.1 的 WSL 当前模式与防火墙状态仍为 **UNKNOWN**。只能用户在 HOST 普通 PowerShell 主动决定是否运行，并先核验下载文件哈希。
- 工具只读、不会修改或关闭任何 Claude 进程；如未来需要修改 Claude 本体，必须先告知用户正常关闭 Claude 并等待确认。

## 6. 后续 Go / No-Go

A.3.1 只读观察 → A.4 零写入策略及失效状态模拟 → 独立隔离环境中的定向 WFP/WSL/代理异常对照 → 安全评审 → 才能讨论受控试点与 HOST 保护。缺少任意关键证据，结论仍为 **NO-GO**。

**保留原来的 FIX5 实验程序不变**；不要用它实现新的 WSL 或生产策略，不连接 `CNG-WFP-Lab` 到虚拟交换机。

## 7. 参考文献与证据类型

**微软官方文档：**
- [ALE App ID 是规范化文件名，基于应用程序身份分类](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-)。
- [ALE 重新授权（reauthorization）机制](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)。
- [WSL NAT / mirrored、DNS tunneling、autoProxy、WSL firewall](https://learn.microsoft.com/en-us/windows/wsl/networking)。
- [Hyper-V Firewall 管理包括 WSL 在内的容器出入流量](https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/hyper-v-firewall)。
- [FwpmGetAppIdFromFileName0 获取基于文件名的 AppID](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0)。

**Mihomo 项目文档：**
- [DIRECT 是直连出站](https://wiki.metacubex.one/en/config/proxies/built-in/)；[运行模式含 direct](https://wiki.metacubex.one/en/config/general/)。
- [路由规则可选择 DIRECT，规则自上而下匹配](https://wiki.metacubex.one/en/config/rules/)。
- [代理组可包含 DIRECT 等出站及兼容回退](https://wiki.metacubex.one/en/config/proxy-groups/)。

上述文献描述**平台能力/配置语义**，并不证明当前 HOST 上这些能力已启用、规则已配置或实际命中。
