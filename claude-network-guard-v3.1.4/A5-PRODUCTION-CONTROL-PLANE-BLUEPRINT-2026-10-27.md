# CNG v3.1.4 — A.5 生产控制平面蓝图与隔离验收门槛

**日期：** 2026-10-27 JST  
**状态：** 设计合同、纯离线自检通过（**33/33**）；真实 HOST 保护仍 **NO-GO**  
**本阶段改变：** 只向 GitHub 私有仓库写入离线设计/测试文件。**没有执行 WFP、没有停止 Claude、没有操作 Clash、WSL、防火墙或虚拟机。**

## 0. 用户明确要求与不可逾越的边界

- 用户认可严格保护时**可以评估已事先告知的附带影响**（例如 ChatGPT 共享 WSL），但不能因此擅自更改共享防火墙或扩大规则范围。
- **任何对真实 Claude Desktop/Code/Cowork 的修改、进程/服务启停、配置改动之前，必须先提醒用户正常关闭 Claude，并等待其明确确认。**
- A.5 **不是**生产防火墙、安装器、服务、WFP writer。它也不授权在 HOST 安装原型。
- `CNG-WFP-Lab` 保持断开所有 Hyper-V 虚拟交换机，可继续关机，保留 `Before-WFP-Lab`；不在 HOST、Windows11-Dev、Claude 终端、已有联网 VM 执行 FIX5 writer。
- 保留现有 Clash Verge/Mihomo Rule 模式与用户有意设置的 `DIRECT` 规则；不要求用户删除 `DIRECT`、更换节点、修改订阅、关闭 TUN 或服务。不能为验证而让真实代理故障或断网。
- 用户已经提供同一阶段足够的代理组与规则截图，**无需反复要求相同截图**。

## 1. 已知事实与风险分层

| 边界 | A.1–A.3 证据 | 当前风险与禁止推断 |
| --- | --- | --- |
| Claude Desktop | MSIX Claude 3.6556.2.0，`Claude.exe` Anthropic 签名 `Valid` | 路径和签名是只读观察，**不是已注册 WFP AppID**，版本更新后必须重新评估 |
| 内置 Claude Code | 独立版本目录 2.1.308，EXE 签名 `Valid`，大文件哈希被脚本跳过 | 与 Desktop 主进程不是同一个 WFP 路径身份，不能假定单条规则保护两者 |
| Cowork | `CoworkVMService` 为 SYSTEM 服务，`cowork-svc.exe` 有效 Anthropic 签名 | SERVICE 身份已读，**但未知实际哪些网络操作由服务、子进程或 WSL 发起** |
| 本机代理 | 一次只读采样见 TCP `127.0.0.1:7898` 由 `verge-mihomo.exe` 监听 | 监听不是认证的代理所有权，也不是上游非 DIRECT 证据 |
| Mihomo 路由 | Claude API/网站连接经 `ChatGPT/Claude` → 代理；GitHub/日志等 `claude.exe` 连接经 `喵` → 代理；未在截图中发现实际 DIRECT | `喵` 可选 `DIRECT`，有更早的显式 DIRECT 规则；无法证明**所有** Claude/子进程流量无直连 |
| WSL | 存在由 Claude 和 ChatGPT 分别触发的 Windows WSL 进程；`.wslconfig` 声明 `mirrored`、`firewall=true`、`autoProxy=false` | WSL Linux 出站按 Windows `Claude.exe` 身份受控的事实**没有证明** |
| WSL Hyper-V firewall | 对 WSL VMCreatorId 的 ActiveStore：`Enabled=False`、`DefaultOutboundAction=Allow`；规则 10（7 Allow/3 Block） | 不能把当前这一层视为已启用的默认出站阻断；也不代表其他所有防火墙均失效 |
| FIX5 | 离线单一 `CNG-LabProbe.exe`，Baseline/RuleActive/Recovered 5/5 | 未对任何真实 Claude、外网/TUN、WSL 或已有连接建立端到端泄漏防护证明 |

证据见：[Clash 规则观察](A33-CLASH-ROUTING-READONLY-OBSERVATIONS-2026-10-27.md)、[HOST A.3.1 结果](A31-HOST-NETWORK-OBSERVATION-2026-10-27.md)、[A.2 范围报告](HOST-INVENTORY-REVIEW-2026-10-27.md)、[FIX5 隔离实验](wfp_lab/FIX5-LAB-VALIDATION-2026-10-27.md)。

## 2. 拟议架构：两个不同的防漏控制面

### 2.1 Windows 进程控制面（只提出设计）

拟议**逐个注册**的候选主体（将来仍需用户确认）：Windows Desktop 主 EXE、内置 Code EXE、Cowork 服务 EXE，以及实测识别的必要 Windows helper EXE。

**必须通过**以下边界后才可考虑 WFP 设计变更：

1. 应用注册记录包括经验证的绝对 EXE 路径、签名、版本、代码完整性证据，并与 Windows WFP 实际 ALE App ID 读回证据一一对应。签名不是 WFP 身份本身。
2. 从真实进程与网络事件确认它们究竟需要哪些回环 IPC、本地服务、认证和辅助访问。简单限定 `127.0.0.1:7898/TCP` **只是一种候选策略**，可能破坏 Cowork/Code 等功能；不得未经测量就强行用于正式 Claude。
3. 针对所有需要保护的地址族、UDP/DNS/Fake-IP/TUN、IPv4-mapped IPv6、现存连接与重授权事件列出逐主体验收案例。
4. AppID 精确绑定与只管理 CNG 自有 provider/sublayer/filter 对象。其他应用保持现状；谨慎对待 Windows 系统服务、代理进程及共享 WSL。
5. 当原 EXE 被新版本替换或发布者/路径检查失败时标记 **IDENTITY_STALE** 或 **OUT_OF_SCOPE**，不虚报保护已经延续。
6. WFP filter 仲裁与安全恢复须基于独立隔离环境中可归因的真实分类事件；只看到连接失败或任意 `BLOCK` 对象存在不足以宣布成功。

### 2.2 代理出口控制面（不能靠 WFP 入口规则替代）

即使 Windows Claude 只被允许连接本地 7898，Mihomo **自身**仍可能通过 `DIRECT` 或其它规则出口直连。未来整体保护至少要区分：

- **入口身份：** 7898 的确属于可信且预期版本的 Mihomo，而不是被其它程序抢占；
- **入口健康：** HTTPS CONNECT / TCP 回环有效与否，和“代理服务最终出口”分开判断；
- **规则选择：** 进程不同域名可能分别命中 `RuleSet(claude)`、`DomainKeyword(github)`、`MATCH`，不能假定专用组包含所有请求；
- **实际出口：** 对关键 Claude 流量，必须有可核验的最终上游非 DIRECT 证据，且处理失效、回退、配置更新/覆盖的策略；
- **保护退化：** 任一环节不可验证，显示 `PROXY_UNVERIFIED` / `DEGRADED`，而非凭历史截图宣称绝无直连。

**严禁将用于 Claude 的回环阻断方案套到 `verge-mihomo.exe` 本身**：代理需要连接远端上游节点，限制其只能访问自身端口将造成循环死锁。

## 3. 单独设计的共享 WSL / Cowork 边界

Windows `wsl.exe` 只是启动/管理入口，Linux 进程流量不会因此自动落入该 Windows EXE 的所有 ALE AppID 条件。当前 `Enabled=False` 与默认 `Outbound Allow` 是**不能声称 WSL 防直连的负面证据**，不是立即开防火墙的指令。

建议并行比较三种候选方向，**现阶段都不实施**：

- **方案 W0：标记 WSL `OUT_OF_SCOPE`**。优点：不误伤 ChatGPT/开发程序；缺点：不得宣称系统级防泄漏。
- **方案 W1：对共享 WSL 采用整体出口限制**。优点：可能缩小未知 Linux 出口；缺点：ChatGPT 与其它 WSL 应用连带中断、可能影响远控与恢复。必须取得每次变更的明确同意，且先具备**独立的救援与回滚**验证。
- **方案 W2：分离 Claude 工作负载与共享 Linux 工作负载**。优点：若能实际分离，可能实现更精确保护；缺点：需要额外架构、工作负载识别及隔离网络的实测证据。不得假定 WSL distro 或 `wslhost.exe` 名称就构成稳定网络身份。

若未来为 Cowork/WSL 单独搭建测试环境，只能在完全隔离的环境按新设计执行；**不能给原本不接交换机的 `CNG-WFP-Lab` 接入虚拟交换机图方便**。

## 4. 可靠恢复是实施的前置条件，不是失败后的补丁

对生产保护方案必须提前定义以下“已验证”的含义：

| 事件 | 安全目标 | 上线前必须单独测试 |
| --- | --- | --- |
| 代理断开/退出、节点故障 | 不允许受保护应用悄然切到直连 | 独立模拟网络、可归因出口证据；**不得在现用 HOST 故意断网** |
| 程序更新 / Code 路径变化 | 旧身份自动失效，不虚报覆盖新 EXE | 检测旧/新版本并生成新的注册审查清单 |
| 守护程序意外退出 | 不能依赖临时动态会话提供永久保护 | 研究独立的持久性/启动期策略与 BFE 生命周期；不可直接在 HOST 创建规则 |
| Windows 开机 / 睡眠 / BFE 重启 | 不出现未经记录的保护空窗 | 隔离系统的启动与重授权对照 |
| 已有 TCP/UDP 流 | 不把仅测试新连接当成现存流立即断开 | 重授权事件和流量行为同时验证 |
| 紧急停用 / 卸载 | 只删除 CNG 自有对象，不破坏其它 WFP provider、Clash/TUN、远控、WSL | 不依赖本产品网络通道的离线救援；成功恢复可审计 |
| 更广 WSL 策略误伤 ChatGPT | 操作者知情并可恢复 | 每次确认共享影响，演练恢复；**不等同于默认授权拦截** |

Microsoft WFP 官方说明：动态对象随 Session 结束删除；静态、持久、boot-time 对象生命周期不同。ALE reauthorization 也不能被简化为“新增规则会马上切断所有已建立连接”。

## 5. A.5 可执行的只有离线合约与测试

- [`a5_control_plane_design.py`](a5_control_plane_design.py)：**纯逻辑合同**，将 Windows Desktop、Code、Cowork、helper、共享 WSL、非目标应用区分处理；检查身份、AppID、helper、代理上游、可选 DIRECT 路径、网络协议、既有连接、启动/崩溃、回滚、独立恢复等条件。
- [`test_a5_control_plane_design.py`](test_a5_control_plane_design.py)：**33 个纯离线测试**，包括所有 Windows 独立门槛、共享 WSL 的明确同意/恢复门槛、源码不可自行修改 HOST 的行为合同，以及修改 Claude 前必须先关闭的建议。
- [GitHub Actions run 40479503586](https://github.com/KleeCat/claude-network-guard/actions/runs/40479503586)：**success**、`Ran 33 tests`、`OK`；`A5_STATIC_OS_API_AND_IMPORT_ALLOWLIST_PASSED`、`A5_OFFLINE_TESTS_COMPLETE_NO_HOST_CHANGES`。CI 工作流已恢复为手动触发。
- 模型 SHA-256：`EE9F71E39547B2C623E29A87647B06BBA6B217C73DF6399347D470D360592565`；
- 测试 SHA-256：`6106BA1EB6B0201E633E135C635372143162CA2C780A25F829013FADA683FEAD`。

所有模拟 `Review` 都固定：
`production_allowed=False`、`host_mutation_authorized=False`、`real_network_protection_proven=False`。

即便测试中把所有假设证据设置为 True，最高也只能给出 `ELIGIBLE_FOR_ISOLATED_DESIGN_REVIEW`，**绝不产生生产执行授权或 Windows 策略写入**。

## 6. 下一阶段的门槛与路径

**当前结论：NO-GO。** 不能声明真实 Claude 的网络已经由 CNG 保护。

下一步应按以下顺序推进，而不是让用户反复截图或马上安装 WFP：

1. **A.6 纯只读覆盖范围判定**：对真实 Desktop/Code/Cowork/helper 的必要联网行为制定最小化证据清单；只查看已有可读信息，避免采集账户/Token/完整浏览内容。重点区分本地 IPC、WSL 和真实代理出口。
2. **A.7 独立隔离测试设计**：只在严格隔离环境验证分进程 AppID、防火墙仲裁、现存连接、异常终止、真实代理故障；不接入生产网络，不触碰现用 HOST。
3. **A.8 Go/No-Go 安全审查**：逐项批准已覆盖的 EXE、共享 WSL 的可接受影响、独立恢复通道和具体 rollout 操作。缺一项仍为 NO-GO。
4. 如果未来进入可能影响 Claude 的实际操作，**先提示用户关闭 Claude 并等待明确确认**；任何实际 HOST WFP/WSL/Clash 改动还要单独取得授权。

## 7. 官方技术参考

- Microsoft [Application Layer Enforcement (ALE)](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-)：应用身份在 ALE 规范化文件名层进行筛选。
- Microsoft [WFP Object Management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)：Session、动态/静态/持久/开机过滤器的不同生命周期。
- Microsoft [ALE Reauthorization](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)：已建立 ALE flow 的重新授权规则。
- Microsoft [WFP Filter Arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)：子层、权重和 hard/soft block 的优先级语义。
- Microsoft [WSL networking / mirrored mode](https://learn.microsoft.com/en-us/windows/wsl/networking)：WSL mirrored 网络与宿主机不同路径，需独立验证。
