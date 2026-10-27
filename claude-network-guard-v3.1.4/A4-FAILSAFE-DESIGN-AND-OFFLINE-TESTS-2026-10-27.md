# CNG v3.1.4 — A.4 安全优先 / 故障退化设计与纯离线模拟

**日期**：2026-10-27（JST）  
**状态**：**A.4 纯逻辑模型 20/20 通过；HOST 真实防直连保护仍然 NO-GO**  
**危险操作**：**无**。GitHub Actions 在 Ubuntu 上仅运行 Python 标准库逻辑和测试，未运行任何 WFP EXE、未调用 PowerShell HOST、未操作 Windows 防火墙、Clash、WSL 或 Hyper-V。

## 1. 证据来源：A.3.1 不可忽视的事实

只读 HOST 输出：本地 `127.0.0.1:7898` 由 `verge-mihomo.exe` 监听；`.wslconfig` 声明 `networkingMode=mirrored`、`dnsTunneling=true`、`firewall=true`、`autoProxy=false`。**WSL VMCreatorId 的 Hyper-V firewall ActiveStore `Enabled=False`、`DefaultOutboundAction=Allow`**；记录有 10 条规则（7 Allow、3 Block）。

Microsoft 官方含义：`ActiveStore` 是当前应用设置；`Enabled=False` 表示该 WSL Hyper-V firewall 层没有启用；`DefaultOutboundAction=Allow` 不是默认出站拒绝。不据此推定其它防火墙组件都被关闭，也不认为 10 条规则已实际生效或针对 Claude。

权威日志整理：[A.3.1 HOST 只读报告](A31-HOST-NETWORK-OBSERVATION-2026-10-27.md)。设计上下文：[A.3 网络威胁模型](A3-NETWORK-BOUNDARY-AND-THREAT-MODEL-2026-10-27.md)。

## 2. 防直连设计原则与冲突处理

**目标**：针对逐一注册、逐一核实身份的 Claude Windows EXE，设计仅允许到可信本地代理 `127.0.0.1:7898/TCP` 的新通信尝试，其余目标/协议设计为拒绝。但必须独立证明本地代理真实身份与上游**非 DIRECT**；否则不能宣称防直连完成。

**不能推导的结论**：签名有效不等于防火墙规则命中；有监听不等于 Mihomo 出口不走 DIRECT；Win32 的 `wsl.exe` 父 PID 不等于 WSL 内 Linux 进程流量身份；`mirrored` 配置文件不保证当前 WSL runtime 已采用此模式；WFP 的新连接行为不证明已有长连接被切断。

**失效处理**：提出仅对**已注册且经验证身份**的对象作 fail-closed 的策略意图；但当前没有生产可执行写入路径，不能把模型的 `PROPOSE_DENY` 当成实际已经拒绝了流量。对于未知 EXE、路径变更或共享 WSL，明确标记 `OUT_OF_SCOPE` / `HOLD`，不能因“安全优先”立即全局阻断。

**人工确认**：任何修改 Claude Desktop/Code/Cowork 本体、程序文件、配置、进程、服务前，先请用户正常退出 Claude，并等待明确确认。对于共享 WSL 的扩大限制，用户曾表示可以评估对 ChatGPT 的附带影响，**但每次实际修改必须事先说明影响、恢复方案并取得明确同意**。不得把此前交流当成无限期授权。

## 3. A.4 纯逻辑模拟的输入与输出

模型文件：[`a4_safety_policy_model.py`](a4_safety_policy_model.py)  
测试文件：[`test_a4_safety_policy_model.py`](test_a4_safety_policy_model.py)

输入是 **假设情景**，而非实时 HOST 网络证据：

- 主体分类：Windows Claude、Windows helper、共享 WSL 或其它应用；
- 目标 IP/端口/协议；是否明确注册并验证程序身份；
- 是否验证本地代理入口所属可信进程、上游是否证实为非 DIRECT；
- WSL Hyper-V FW 是否启用及默认出站设置；
- 是否已取得共享 WSL 附带影响的明确同意与独立恢复验证。

模型输出是 **设计意图**，不执行任何网络动作：

| 场景 | A.4 设计意图 | 不能声称 |
| --- | --- | --- |
| 明确注册且身份已验的 Windows Claude，目标精确 `127.0.0.1:7898/TCP`，代理身份和上游非 DIRECT 均有证据 | `PROPOSE_ALLOW_PROXY` | 不代表真实已允许或已安装保护 |
| 已注册 Claude/Helper 试图连接其它端口、IPv4/IPv6 或 UDP | `PROPOSE_DENY_NON_PROXY` | 不代表真实 WFP 已拦截 |
| 代理上游未知、已见 DIRECT、代理不可用或进程身份未知 | `HOLD_UNVERIFIED_PROXY` | 不能声称防直连或“已自动阻断” |
| 未注册/身份过期的 Claude 或辅助 EXE | `HOLD_UNREGISTERED_IDENTITY` | 不能假定父进程 WFP 规则覆盖子进程 |
| WSL 共享出口，未获同意或无恢复演练 | `HOLD_SHARED_WSL_IMPACT` | 不能直接修改 WSL Hyper-V firewall |
| 用户同意共享影响且已有恢复测试（纯假设） | `REVIEW_SHARED_WSL_IN_ISOLATION` | 仍不能授权 HOST 改规则 |
| ChatGPT、Codex、Clash 等非被保护主体 | `LEAVE_OTHER_APPLICATIONS_UNCHANGED` | 不能误当作已配置允许例外 |
| 任何模拟情景调用 `production_gate` | `PRODUCTION_NO_GO` | **永远不能以本模拟授权生产 WFP 写入** |

模型的每个 `Assessment` 固定：`host_mutation_authorized=False`、`real_protection_verified=False`。

## 4. 离线 CI 结果

- Workflow：[`CNG v3.1.4 A4 pure-offline safety-intent model test`](https://github.com/KleeCat/claude-network-guard/actions/runs/40477340707)；
- 结果：**success**；`Ran 20 tests`，`OK`；`A4_OFFLINE_TESTS_COMPLETE_NO_HOST_CHANGES`；
- Python AST import/执行入口白名单检查：`A4_STATIC_IMPORT_AND_RUNTIME_ALLOWLIST_PASSED`；
- 模型演示：`HOST_MUTATION_AUTHORIZED: False`、`REAL_PROTECTION_VERIFIED: False`；
- 模型文件 SHA-256：`6D5C03A486B13F4AD9558AF3084999B4CF55C8389C84A25E320A848E4230B158`；
- 测试文件 SHA-256：`F5218F1B6BAF287A1AEBB236FE1BD2EB379D0AD7A3BFC42C87301DD371C99688`；
- Workflow 已恢复成仅 `workflow_dispatch`，不存在自动 HOST 操作路径。

**解释边界**：20/20 仅说明模拟器对其编码的 20 个设计案例表现符合预期。它们不是对真实 Claude、WSL、Mihomo 实际网络、WFP 过滤器命中或故障恢复的验证。

## 5. 下一项最小、非侵入证据：代理上游路由现状

仍存在最关键的 P0 空白：**Mihomo 是否会为 Claude 请求选择 `DIRECT`**。下一步优先只在 **Clash Verge Rev 界面**观察：

1. 当前模式（Rule/Global/Direct）、正在选择的代理组与节点；确认是否存在/选择 `DIRECT`。不切模式、不切节点。
2. 若 GUI 有只读连接/日志详情，可观察特定 Claude 相关连接是否命中 `DIRECT` 或哪一组规则；**进程名/IP/域名匹配可能不完整，不能仅依赖单次快照作为严格防泄漏证明**。
3. **严禁**分享订阅 URL、控制器 secret、代理密码、账号 token 或完整代理配置；尽量只分享模式、组名称和是否有 DIRECT。
4. 不在 HOST 主动停止 Clash/Mihomo、断网、切换到 DIRECT、改 `.wslconfig` 或启用 Hyper-V firewall；也不启动 WSL 内测试来影响 ChatGPT。
5. 当前阶段不需要关闭 Claude。未来若涉及修改 Claude 本体、配置/服务，先通知用户正常退出并等待确认。

## 6. Go/No-Go

**NO-GO**（当前）：WSL Hyper-V firewall 显示 `Enabled=False` 且默认出站 `Allow`，不能证明 WSL 流量已被有效约束；Mihomo 上游 DIRECT 状态未知；不存在对真实 Claude / helper / WSL 的逐身份可归因 WFP 证据；已有连接、开机期间、异常退出和紧急恢复未经过相应独立隔离验收。

纯逻辑模拟完成不允许跳过上述验证，更不授权对现用 HOST 进行任何 WFP 规则写入。实验虚拟机 `CNG-WFP-Lab` 可保持关机并始终断开虚拟交换机连接，保留 `Before-WFP-Lab` 检查点。
