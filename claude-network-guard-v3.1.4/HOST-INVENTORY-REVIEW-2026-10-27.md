# CNG v3.1.4 — HOST 只读进程盘点解读（2026-10-27）

> **阶段 A 的观察性证据，不是保护已安装或网络流量安全的证明。**
> 仅依据操作者提供的 Windows PowerShell 终端输出。此文有意不保存机器用户名、PID、完整本机路径、网络连接和私人数据。

## 采集证据

- 用户在 Windows HOST 普通 PowerShell 中运行已知版本的 `CNG-HOST-READONLY-INVENTORY.ps1`。
- 脚本 SHA-256 校验通过：`D179462CDA4D0050F9BD0423559437BEF6E92467A2372BD7E760DA68E72665E8`。
- 输出时间：`2026-10-27T08:16:17.6109026Z`（17:16 JST）。
- `Matched running process snapshots: 26` 是**基于名字的候选快照**，不是 26 个“已保护进程”或全部 Claude 组件清单。
- `CNG_HOST_READONLY_INVENTORY_COMPLETE`；没有执行任何宿主机 WFP writer、修改防火墙、虚拟机交换机或 Clash 的操作。

## 观察到的组件和层级

| 类别 | 快照中的证据 | 当前结论 |
| --- | --- | --- |
| Claude Desktop | WindowsApps 下的 `Claude.exe`，MSIX 版本 `3.6556.2.0`，家族 `Claude_pzs8sxrjxfjjc`；11 个此路径下的进程实例 | 作为候选 Windows 客户端身份；仍需逐路径/签名/更新语义审查 |
| Claude Code（Desktop 内置） | 两个 `claude.exe`，位于用户配置下的 `claude-code/2.1.308` 版本树 | 与 MSIX Desktop 属于不同文件路径和应用身份，不得默认共享同一个 WFP App ID |
| Git Bash | 两个 `bash.exe`；其中一个的父进程是上述 Claude Code 进程 | 辅助进程必须单独评估，不可自动认为被父进程 WFP 过滤器覆盖 |
| WSL | 两个 `wsl.exe`，其中一个由 Claude Desktop 启动；另有 4 个 `wslhost.exe` | WSL 内 Linux 网络流量不能未经验证就认定受 Windows `ALE_APP_ID` 规则保护；需要单独的威胁边界 |
| Cowork | `cowork-svc.exe` 服务进程运行；进程路径当前查询不可得 | 服务是否与产品主进程有网络关系、实际路径/发布者和子进程待核实 |
| Clash/Mihomo | `clash-verge.exe`、`clash-verge-service.exe` 和 `verge-mihomo.exe`；后者拥有本地 TCP `127.0.0.1:7898` 的监听 | 仅证明观察到监听，**不证明真实 HTTP CONNECT、代理身份可信或上游没有 DIRECT** |
| Codex | `codex-windows-sandbox-service.exe` | 这是避免误伤的应用，而非自动纳入 Claude 保护范围的目标 |

## 需要纠正的误解

1. **不同 EXE 路径不是相同的 WFP 应用身份。** MSIX Claude Desktop 与可更新的 Claude Code 辅助 EXE 应拆开建模。
2. **父进程受保护不会自然推导出其任意子进程受保护。** Git Bash、WSL、各种构建/执行工具需要逐项识别；尤其不能将 `wsl.exe` 的身份等同于 WSL Linux guest 的网络进程身份。
3. **本地 TCP 7898 处于 LISTEN 不等于上游走代理。** 需要进一步验证代理身份、可观察上游链路、Direct 模式和故障行为，并避免在现用 HOST 做破坏性断网测试。
4. **名称匹配只能生成候选表。** 未出现的程序不代表安全或被阻断；进程快照具有时效性。
5. **FIX5 成功是离线实验结果**：只对固定 LabProbe 的五组回环流量有范围明确的正向证据，不可外推至真实 Claude、WSL、系统其他 EXE 或生产宿主机。

## 下一步：阶段 A.2（设计和只读观察）

优先级 P0：
- **确认产品范围**：Desktop 主进程、内置 Code、Cowork，及 Git Bash/WSL 相关流量到底需要一并保护还是列入 `OUT_OF_SCOPE`。
- **身份审计**：优先只读查看 Claude Desktop 的包身份/发布者、两个 Claude Code EXE 的签名与版本，以及 `cowork-svc.exe` 的服务映像路径与签名。无法读取的项目标记 `UNKNOWN`，不尝试提权或改配置。
- **代理信任边界**：区分 7898 监听、代理身份、规则组实际路径和外网出口是否 DIRECT；当前观察结果只覆盖第一项。
- **WSL 边界设计**：单独设计 WSL 网络路径、重启/代理故障/更新的测试矩阵，不在现用 HOST 上关闭网络服务或添加 WFP 规则。

安全约束：**不在 HOST 执行 WFP writer；不修改 HOST 防火墙、Clash/TUN 或网络；不连接 `CNG-WFP-Lab` 到任何虚拟交换机。** 下一步没有任何安装/保护状态声明。

交叉引用：[生产就绪性路线图](NEXT_PHASE_PRODUCTION_READINESS_2026-10-27.md)；[FIX5 离线实验记录](wfp_lab/FIX5-LAB-VALIDATION-2026-10-27.md)。
