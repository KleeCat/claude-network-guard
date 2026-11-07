# CNG v3.1.4 — A.7 隔离验证设计：IPv6 / Fake-IP / WFP 归因 / Cowork / WSL / 恢复

**日期：** 2026-10-27（JST）  
**状态：** **DESIGN ONLY**。本文件仅定义风险、实验优先级、验收证据与禁止项；不批准、不安排、不自动执行任何实验。  
**当前生产结论：** **NO-GO**。A.4 的 20/20、A.5 的 33/33 是纯逻辑模型通过；FIX5 的三阶段 5/5 仅适用于离线 `CNG-LabProbe.exe`；A.6.1 的 Windows socket 快照不是实际出口归因。

## 0. 安全停机线：所有阶段适用

1. **HOST 冻结：** 不运行任何 WFP writer、`netsh wfp set`、`Set-NetFirewall*`、`Set-NetFirewallHyperV*` 或同类写入；不修改 Clash/Mihomo/TUN/WSL/Windows Firewall/远程控制、Hyper-V 虚拟交换机或网络。
2. 原 `CNG-WFP-Lab` 保持 **Off**；永久不连接任何虚拟交换机；保留 `Before-WFP-Lab` 检查点。本计划**不要求**重新启动虚拟机、运行 FIX5 或修改实验现状。
3. 任何要在未来实际修改、停止、重启、更新、安装真实 Claude Desktop/Claude Code/Cowork（含相关服务和配置）的操作，**必须事先明确通知用户正常关闭 Claude，并等待其明确确认**。本计划不会修改 Claude。
4. 用户认可：为严格保护可以评估对 ChatGPT 的附带影响；**每次**涉及共享 WSL、系统服务或防火墙的实际扩大改动，仍须事先列出影响、可恢复路径和等待明确同意；不能因为一句“没事”就自动授权系统级规则。
5. 只能在**另行核准的严格封闭测试环境**执行未来的非回环、代理故障、WSL 或持久策略实验。不允许为方便而把原 `CNG-WFP-Lab` 挂到 vSwitch；任何新测试网络的搭建本身也须另行审查，**本次不创建虚拟交换机或 VM**。
6. 测试失败必须先执行当次隔离环境的停止/清理程序与只读核验，不能在运行中的规则之上反复试错。禁止把实验 writer 拷贝或用于生产 HOST。

## 1. 证据优先级，避免把不同问题混为一谈

| 等级 | 证据种类 | 能证明什么 | 不代表什么 |
| --- | --- | --- | --- |
| L0 | HOST A.6.1 被动 TCP/UDP 分组、Clash GUI 既有连接记录 | 某一瞬间的 socket 归属与被 GUI 捕捉的规则链 | **不证明**所有流量、真实外网出口或 WFP 归因 |
| L1 | 未启用实验规则的隔离环境 baseline + 正式场景边界 | 证明测试设备/回环 echo 探针在基线具备正常行为 | 不证明任何规则有效 |
| L2 | WFP 对象读回：Filter ID、GUID、Layer、Sublayer、Action、Conditions、flags、AppID | 证明创建/读回的对象与指定输入一致 | 不证明该 filter **被实际命中** |
| L3 | 与测试案例和 Filter ID 关联的**WFP 网络/分类事件**，加上行为差异 | 支撑具体隔离过滤器参与分类/丢弃；需区分规则仲裁与其它系统过滤器 | 不能从单纯 WSA 10013/10060 反推唯一 filter |
| L4 | 代理入口/出站代理链与独立出口证据，覆盖 TUN/Fake-IP/IPv6/DNS/UDP | 支撑**指定范围内**的端到端路径结论 | 不保证所有未观测进程或所有未来网络状态 |
| L5 | 失效注入、开机/崩溃/恢复/撤销的独立对照记录 | 支撑可恢复性、受影响应用范围和守护进程生命周期 | 不是“生产可以安装”许可 |

**验收原则：** 每个结论必须声明测试主体、准确软件身份、网络拓扑、协议、地址族、时间范围、期望行为、实际行为及独立恢复证据；不把“未观察到”写成“被 Block”。

## 2. A.6.1 指向的四项高优先级空白

### R1 — Claude Desktop 2 个 IPv6 Other-or-Global TCP/443 socket

证据：A.6.1 只有 `CLAUDE_DESKTOP_PATH_CANDIDATE | V6_OTHER_OR_GLOBAL | 443 | ESTABLISHED = 2`。

- `V6_OTHER_OR_GLOBAL` 是分类函数的剩余桶，**不证明全球可路由**。socket 的 RemoteAddress 也不等于 TUN 之后真正发出的远端报文。
- 必须分离：Windows `Claude.exe` 身份 → Windows TCP socket → 可能存在的 TUN/重定向 → Mihomo 策略组 → 实际外部代理节点 / DIRECT。
- A.7 仅可设计虚构进程与保留给文档的 IPv6 测试前缀；不把真实 Claude 发往 IPv6 的真实目标记录上传到公共 CI。
- **通过门槛：** 独立隔离环境中对预设 IPv6 情景能把 socket 观察、WFP 规则归因与最终出口逐层对应；并明确 IPv4-mapped IPv6 的行为。
- **现状：** `ROUTE_UNKNOWN`，**不是** `DIRECT_LEAK_CONFIRMED`。

### R2 — Claude Code 3 个 IPv4 198.18.0.0/15 TCP/443 socket

证据：A.6.1 仅提供 `CLAUDE_CODE_PATH_CANDIDATE | V4_BENCHMARK_FAKEIP_CANDIDATE | 443 | ESTABLISHED = 3`。

- `198.18.0.0/15` 是基准测试地址区，**可能**被代理产品用于 Fake-IP，但不能由地址段推导域名、路由归属、是否走代理或是否真实泄漏。
- 未来须在完全模拟环境中分别构造 Fake-IP 开启/关闭、DNS 解析路径、缓存与路由规则变化，记录虚构目标映射及**最终代理出口**。
- **通过门槛：** 解释 `198.18/15` 在该模拟配置中的分配、重写、路由与可归因结果；明确同一证据在真实 HOST 中仍需独立验证。
- **现状：** `FAKEIP_CANDIDATE_UNVERIFIED`。

### R3 — Cowork/Windows helpers/WSL 未归因

证据：`COWORK_SERVICE_NAME_CANDIDATE=1`，本次匹配的 Cowork TCP=0；`CLAUDE_HELPER_PARENT_CANDIDATE=0`，`WSL_WINDOWS_WRAPPER=13`，观察到 Claude 与 ChatGPT 均有 WSL 启动包装进程。

- 0 是**瞬时未观察到**，不是“永不联网”，也不证明已经被过滤。
- Windows 父进程 AppID / PID 不能自动归因 WSL Linux 出站、Cowork VM 内部活动或其它新启动的 helper。
- 模拟必须区分 Windows EXE、Windows SYSTEM 服务、Child process、WSL/Linux 流、代理实际发送的上游流。
- 对共享 WSL 的测试不得在当前 HOST 启用 Hyper-V firewall；当前只读观察显示 `Enabled=False`、`DefaultOutboundAction=Allow`，不能声明其已执行默认拒绝。
- **通过门槛：** 为每个主体逐独立路径和独立恢复演练建立证据，且严格报告对 ChatGPT 的潜在附带影响。

### R4 — 保留的 DIRECT 规则与代理失效

- 用户明确保留既有 Mihomo `DIRECT` 规则及 `MATCH → 喵`；可见 Claude API 命中 `ChatGPT/Claude` 代理，GitHub 与日志流量命中通用 `喵` 代理，截图中未见实际 DIRECT。
- 代理组选择可能变化、规则优先级可能改变、节点失败可能产生回退，或程序绕过代理面板。**不得**以当前截图作永久无泄漏证明。
- 仅在独立隔离的**虚构代理/虚构客户端**环境模拟：入口进程停止、端口被替换、节点失败、通用组切到 DIRECT、规则顺序变化，以及已有连接重授权。
- **通过门槛：** 对每个模拟事件有请求流、预期是否失败/降级、可归因路径与非网络依赖的恢复证据。不要在现用 HOST 真的停掉 Clash 或切换 DIRECT。

## 3. 分阶段、条件触发的测试矩阵

| Case ID | 情景 / 主体 | 隔离环境前置条件 | 预期和充分证据 | 本次状态 |
| --- | --- | --- | --- | --- |
| A7-00 | 输入一致性、模拟主体表、测试数据隐私审查 | **离线文档/纯逻辑**，无需开 VM | 确认输入为虚构地址、伪造进程身份；拒绝泄露日志、密钥 | `DESIGN_ONLY` |
| A7-01 | **FIX5 WFP Filter-ID 命中归因**（现有 4 条） | 日后如需，原实验 VM 只能维持无网卡 UP/无 vSwitch、独立确认和手动许可 | 除回环行为，还需 WFP 层、Filter ID、Action、AppID、时间、协议关联；原 FIX5 中非回环规则**没有正向触发证据** | `NOT_RUN` |
| A7-02 | IPv4 非回环 **正向**规则命中 | **另行核准的完全隔离环境**，原实验 VM 不接 vSwitch | 同一条件下基线可观察、RuleActive 可归因拒绝、Recovered 正常恢复 | `BLOCKED_NO_ENV` |
| A7-03 | IPv6 `::1` / 非回环 IPv6 / IPv4-mapped IPv6 | 回环使用零网卡 Guest，非回环须独立封闭网络 | 核对原始 socket 和 WFP Filter ID，非回环另需外侧报文与出口证据 | `ISOLATED_VERIFIED`，[TCP 095 与 UDP 104 回环实测](A750P0-IPV4-MAPPED-LOOPBACK-CAUSAL-RESULT-2026-11-06.md)已核实映射 TCP `7898` 的放行原因。[双机非回环 216 实测](A750P0-A7-03-NONLOOPBACK-RESULT-2026-11-07.md)完成 36 案，30 个精确 ACK、六个 WFP 丢弃。六个拒绝时窗均无对应的对端报文，临时拓扑已清理 |
| A7-04 | TCP 7898 与其它本地合法 IPC（Cowork/Code） | **虚构应用/echo stub**，不修改真实 Claude | 预期允许/拒绝严格区分；避免把功能必需的 IPC 误判为泄漏 | `ISOLATED_VERIFIED`，[第 016 号隔离实测](A750P0-A7-04-TCP-IPC-RESULT-2026-11-07.md)完成 96 TCP（68 ACK / 28 WFP 丢弃）和 16 管道（8 ACK / 8 错误 nonce 拒绝）。7898 原例外及按 AppID 的候选端口通过；17981/17982 为实验占位，真实 Cowork/Code 兼容性仍未验收。临时环境已清理 |
| A7-05 | Fake-IP 候选 198.18/15 与 TUN/DNS 路由 | 虚构 DNS/TUN/代理模拟，封闭测试 | 明确 fake 地址分配、重定向、最终上游节点与拒绝例外 | `ISOLATED_VERIFIED`，[9bcd 封闭实测](A750P0-A7-05-FAKEIP-TUN-DNS-RESULT-2026-11-07.md)完成 Linux 命名空间内真实 Mihomo 的 31 TCP / 25 DNS、22 最终 ACK、5 REJECT 和四类负对照；8 份抓包与独立目标回放通过。确认显式绑定物理源可绕过该 auto-route；[d0cd 绑定源补充验证](A750P0-A7-05-BOUND-SOURCE-RESULT-2026-11-07.md)证明 fake 前缀优先查询及 prohibit 候选可堵住已测 Fake-IP 绕行 / TUN 停止窗口，绑定真实地址的绕行仍保留；Windows WFP / DNS 与真实应用仍未验收，宿主前后一致、临时拓扑已清理 |
| A7-06 | Windows 辅助 EXE 的路径/更新/签名/父子进程 | 虚构多 EXE 测试树，不能用真实 Claude 身份替代 | 每个 EXE 单独 AppID，路径变化后不能虚报已覆盖 | `PARTIAL_ISOLATED_VERIFIED`，[读取型元数据](A750P0-A7-06-READONLY-APPID-RESULT-2026-11-07.md)及[f075 实际 WFP](A750P0-A7-06-WFP-IDENTITY-RESULT-2026-11-07.md)完成24流/17ACK/7关联丢弃、同路径V1→V2原filter保持、真实父子不继承路径规则及独立恢复；11内层/3外层测试和46+18篡改通过，签名信任、真实应用和其它协议仍未验收 |
| A7-07 | Cowork SYSTEM 服务与子进程归因 | 独立模拟服务账号与虚构请求，不操作真实 `CoworkVMService` | 区分 SYSTEM 服务、helper 与用户态 EXE，不把 0 个 socket 当“无需保护” | `NOT_RUN` |
| A7-08 | WSL mirrored/NAT、Linux 流量与 ChatGPT 附带影响 | 另行批准的封闭 WSL 测试环境，不动 HOST 共享 WSL | Linux 内身份、Windows wrapper、Hyper-V FW 与出口分别归因；恢复独立验收 | `BLOCKED_NO_ENV` |
| A7-09 | Mihomo 上游 DIRECT、代理节点故障、端口抢占 | 只用虚构服务/虚构规则，无真实生产代理 | 不得从入口监听推导出口；降级状态可见，失败不转为意外直连 | `PARTIAL_ISOLATED_VERIFIED`，[Linux 入口身份实测](A750P0-A7-09-INGRESS-OWNER-RESULT-2026-11-07.md)完成 20 案、15 最终 ACK及入口停止/替换/上游故障/pending-stop；有 ACK 的替代 owner 仍不能继承旧信任。A7-05 另覆盖有限 A/B/DIRECT 与节点故障；Windows WFP 实际阻断、其它协议和生产机制仍未验收 |
| A7-10 | 旧连接、ALE Reauthorization、UDP/IPv6 | 严格隔离环境；实验期间采集 WFP 事件 | 用跨策略阶段保留的 socket 及关联 WFP 事件验证重授权 | `LOOPBACK_VERIFIED`，[旧 TCP4/TCP6](A750P0-TCP-ESTABLISHED-DIAGNOSTIC-V1-ACTUAL-RESULT-2026-11-06.md)和[旧 UDP4/UDP6](A750P0-UDP-ESTABLISHED-DIAGNOSTIC-V1-ACTUAL-RESULT-2026-11-06.md)均有零网卡回环样本 |
| A7-11 | 动态 Session 退出、守护进程崩溃、BFE/系统启动 | **独立一次性实验镜像**；事先有不依赖网络的恢复通道 | 明确 fail-open/fail-closed 窗口，重启和异常恢复记录 | `BLOCKED_NO_ENV` |
| A7-12 | 仅删除本产品对象、避免误伤其他程序 | 全程只有虚构对象和非目标对照程序 | 精确对象 ID 列表，卸载后不残留，其他程序不受影响；恢复证据 | `NOT_RUN` |
| A7-13 | 生产风险签署 | 所有前述阻断性 Case 独立验证且用户确认影响 | 明确列出已覆盖 EXE、未覆盖流量、系统救援路径以及风险签署 | **`PRODUCTION_NO_GO`** |

**特别注释：** A7-01 现有 FIX5 过滤器与其行为已通过读回及 5 个 loopback cases，但还没有证据把四条过滤器分别关联到实际 WFP 事件；由于五例均为 loopback，`LAB block non-loopback IPv4` 的条件并未由非回环访问直接测试。已通过的实验不能伪装成 A7-02 已完成。

## 4. 隔离执行前必须准备的“安全三联单”

未来执行 `NOT_RUN`、`BLOCKED_NO_ENV` 或 `PARTIAL` 中尚待验证的范围，都必须先有三份**先于运行产生且人工核验**的材料：

1. **Scope card：** 精确测试机/账户/允许的可执行文件和哈希、网络拓扑、目标应用、唯一 WFP 对象标识、读回条件及退出条件。明确“不是 HOST”；不自动运行 CLI、PowerShell 或 WFP 可执行文件。
2. **Rollback card：** 与应用数据/宿主机网络无关的独立救援路径、原始检查点、过滤器完整撤销与只读校验、基线对照、失败时禁止重试的停机条件。
3. **Evidence card：** baseline / active / recovered 的程序输出、WFP 分类事件 (若启用需说明采集机制与其对网络配置/隐私的影响)、目标 socket 与实际出口证据、每个动作时间、失败码和人员确认。不能仅以 `exit 0` 或 WFP 名称搜索 0 个宣称过滤器归因和全面清理。

`netsh wfp show state` 可以用于只读状态检查，`show netevents` 可查看已有网络事件。**但** `netsh wfp capture start/stop` 会启动和停止诊断采集，`netsh wfp set options netevents=on/off` 会修改 WFP 诊断选项，均不应被误认为“纯只读命令”；目前只在设计文档说明，不允许在 HOST 或现有 VM 直接执行。这些事件机制还须评估必要权限、日志保留与个人网络元数据泄漏风险。

## 5. 什么时候必须停下

- 原实验 VM 的 `Get-VMNetworkAdapter` 出现任何非空 SwitchName、GUEST 活跃适配器异常，或者意外显示 WFP 实验规则残留：**不得运行 writer**。
- 测试依赖更改 HOST、打开真实 Claude 或停 Mihomo 才能进行：**停止，改为设计审查或模拟**。
- 不能证明独立恢复/回滚，或无法将日志脱敏：**停止**。
- 实际 Claude Desktop/Code/Cowork 将被修改/关闭：**先通知用户正常退出 Claude，等待用户确认**。本次不涉及。
- 无法确定非目标应用/ChatGPT 的共享 WSL 影响：**不能扩大过滤范围**。

## 6. 证据来源

- [A.6.1 HOST 快照](A61-HOST-FLOW-OBSERVATION-2026-10-27.md)
- [A.6 覆盖证据矩阵](A6-ACTUAL-FLOW-COVERAGE-MATRIX-2026-10-27.md)
- [A.5 控制平面蓝图](A5-PRODUCTION-CONTROL-PLANE-BLUEPRINT-2026-10-27.md)
- [FIX5 离线实验结果](wfp_lab/FIX5-LAB-VALIDATION-2026-10-27.md)
- Microsoft [ALE reauthorization](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)
- Microsoft [WFP netsh 诊断命令](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-wfp)
- Microsoft [WSL mirrored 网络和 DNS](https://learn.microsoft.com/en-us/windows/wsl/networking)

## 7. 追加进度：离线验收工具（2026-10-27）

- [A.7.1 FIX5 过滤器读回静态审查](A71-FIX5-STATIC-READBACK-AND-ATTRIBUTION-REVIEW-2026-10-27.md)：发现条件语义逐值读回与分类事件 ID 归因缺失，**不推翻原 FIX5 的 5/5 回环行为结论**。
- [A.7.2 离线证据质量检查](A72-OFFLINE-EVIDENCE-GATE-RESULTS-2026-10-27.md)：已实现并测试；最新源测试文件有 **45 项**纯 Python 回归案例（早期报告记录的是初始 42/42 版本），不能由此宣称过滤器实际命中或生产安全。
- [FIX6 严格读回候选](wfp_lab/FIX6-STRICT-READBACK-COMPILE-ONLY-2026-10-27.md)：Windows CI 仅编译读回型与 lab-gated 型并检查导入表；**未执行/未交付二进制**。
- [A.7.4 全仓库自检旁路修正](A74-SELF-AUDIT-AND-WORKFLOW-PRIVILEGES-2026-10-27.md)：**33/33** 纯离线测试；检查自己的工作流、包含行尾参数的触发器及 CI 权限放大。
- [A.7.5 逐流出口证据模型](A75-PROXY-EGRESS-EVIDENCE-GATE-2026-10-27.md)：**42/42** 纯离线测试；严格区分 Windows socket、Fake-IP/TUN、可信代理入口、规则选择与独立上游出口；对 A.6.1 的 Desktop IPv6 / Code Fake-IP 桶仍输出 **INCONCLUSIVE**。
- [A.7.5.1 拒绝事件与出口证据解耦](A751-WFP-PRECONNECT-DROP-EVIDENCE-2026-10-28.md)：**59/59** 纯离线测试（在原 42 项基础上增加 17 项）；WFP 可在建立 socket 前拒绝，不要求已有 ESTABLISHED/上游流；改为要求同一尝试、独立 WFP 分类事件、Filter ID 和时间窗口。汇总的多条 socket 计数不能冒充单条流完整归因。**原 A.7.5 42/42 为历史版本，最新验收以 59/59 为准**。
- [A.7.6 代理故障与动态会话恢复状态机](A76-OFFLINE-LIFECYCLE-AND-RECOVERY-GATE-2026-10-28.md)：**61/61** 纯离线测试。代理入口被替换、节点失败、上游切 `DIRECT`、WFP 动态 session 退出和程序崩溃都会导致报告状态降级并记录故障 latch；恢复必须有新的独立证明（会话退出还要求新策略 generation），不能凭下一张“健康”快照自动清空。**这是 fail-closed 报告逻辑，不是实际断网保护。A7-09 与 A7-11 的真实隔离执行仍为 NOT_RUN / BLOCKED_NO_ENV**。
- [A.7.7 A7-09 / A7-11 隔离实验审查卡](A77-ISOLATED-FAILURE-EXPERIMENT-CARDS-2026-10-28.md)：已整理代理节点故障、DIRECT 回退、端口身份异常、WFP session 退出与启动期的 **Scope / Rollback / Evidence** 卡片；只是审核设计，独立 GUEST 拓扑、Filter ID 证据采集和独立恢复验证均**未批准也未执行**。
- [A.7.8 固定哈希的 FIX6 真实比较器离线测试](A78-PINNED-FIX6-STRICT-COMPARATOR-MOCK-2026-10-28.md)：**15 项源提取器 Python 回归测试 + 43 项原函数 C++ mock 断言，通过**；逐字提取 FIX6 原始比较器，仅用虚构 AppID/字段测试，不编译或运行 Windows WFP writer。识别出预期和实际**同时重复**时原比较器可以接受该输入；现有四条预期 schema 不重复，FIX6 本体未修改、未在 Windows/BFE 环境运行。
- [A.7.9 FIX7 重复字段校验加固候选](A79-FIX7-UNIQUE-CONDITION-COMPILE-ONLY-2026-10-28.md)：**40 项仓库安全回归 + 18 项 FIX6→FIX7 最小变更溯源测试 + 75 项原 FIX7 C++ 比较函数 mock 断言通过**；Windows 两个构建配置**仅编译**并通过导入表检查，**未运行/未分发实验 EXE**。FIX7 为独立候选，原 FIX6 固定 SHA 未改变；FIX7 SHA 已加入 A.7.3 仓库安全门禁。不能将模拟比较器通过等同于真实 WFP/BFE 过滤器读回与分类事件归因。
- [A.7.10 FIX8 实验探针超时与异常清理加固](A710-FIX8-BOUNDED-PROBE-CLEANUP-COMPILE-ONLY-2026-10-28.md)：独立候选 FIX8 仅修改探针子进程/管道处理区，补充并行有界输出、异常退出时的终止尝试及结果核验；**29 项源码安全测试 + 47 项仓库门禁测试（76/76）PASS，Windows 默认只读和实验门控版仅编译、检查 PE 导入表，均未执行或上传。** 源码固定 SHA `0DFE5750CED1AEC2AFE8A4270102FC94398D6D0C854489F6875095212836344E`；FIX7 未改变。**这是静态验证，不是 Windows 子进程异常实测，更非 WFP 正式验收**。
- [A.7.11 真正 Windows API 的合成子进程/管道验收](A711-WINDOWS-PIPE-LIFECYCLE-ISOLATED-FIXTURE-2026-10-28.md)：**20/20 源码提取安全回归 + 5/5 Windows 托管 runner 的真实进程/管道案例通过**。从哈希固定 FIX8 原源码逐字提取进程与管道函数，运行一个完全无 WFP 代码、只允许自启动虚构子进程的临时 EXE，验证正常、12 KiB 大输出、非零退出码、超过 16 KiB 拒绝和卡住的假子进程成功终止（隔离测试超时设为 3.5 秒）。**没有运行 FIX8 完整 WFP writer；Windows 多线程同步管道在 `PeekNamedPipe` 阻塞、后代继承写端和 Probe TOCTOU 等边界仍未实测/解决；生产 NO-GO**。
- [A.7.12 后代进程继承管道写端真实负面测试](A712-INHERITED-WRITER-DESCENDANT-NEGATIVE-2026-10-28.md)：**84/84 Python 安全回归 + 6/6 Windows 合成用例 PASS**，确认 FIX8 可以在直接子进程退出、后代仍持有 stdout 写端时正确报超时，但 **不能保证后代也被终止**。演示中的后代为无 WFP 的自启动测试程序，已按固定短寿命自行退出。需另验 Job Object 的整树清理策略，完整 FIX8 仍未执行，生产 NO-GO。
- [A.7.13 Windows Job Object 整树清理独立证明](A713-JOB-OBJECT-DESCENDANT-CLEANUP-PROOF-2026-10-28.md)：**65/65 Python 静态安全回归 + Windows 实际合成 Job 机制 PASS**。先挂起、将自启动假子进程加入只属于它们的 Job，恢复线程后确认后代继承 Job；关闭 Job 时后代退出，而无关虚构进程继续运行。**这是隔离机制证据，尚未整合到 FIX8 WFP Lab 候选，更不是生产保护。**
- [A.7.14 FIX9 Job Tree NOT-RUN 候选](A714-FIX9-SCOPED-JOB-TREE-COMPILE-ONLY-2026-10-28.md)：将 A.7.13 单独验证过的 Job 管理机制整合进**独立、未运行**的 FIX9 Lab 候选，仅修改受限进程管理区；**54 项仓库安全门禁 + 20 项 FIX8→FIX9 源码差异 + 18 项 Job 机制静态测试（合计 92/92）PASS**，两种 Windows 构建仅编译并静态检查导入表。FIX9 SHA 已固定，完整 WFP 程序未执行；真实实验与生产仍 NO-GO。
- [A.7.15 固定 FIX9 原始函数 Windows 集成运行](A715-FIX9-EXTRACTED-LIFECYCLE-WINDOWS-2026-10-28.md)：**91/91 Python 来源与仓库检查 + 13/13 Windows 合成场景 PASS**。逐字抽取固定 FIX9 的进程/管道/Job 函数，保留原 8000 ms 常量；验证输出边界、超时、正常返回与异常返回两条后代清理路径，以及创建 Job、配置限制、创建进程、加入 Job、恢复线程五种注入失败。关闭前确认后代属于本次 Job，关闭后使用保留的准确进程句柄核验退出；无关自启动对照先确认继续存活，再由测试程序精确收尾。**完整 FIX9 WFP 程序未运行；同步管道、TOCTOU、清理 API 自身失败及真实网络归因仍未解决。**
- [A.7.16 FIX9 清理 API 失败反例](A716-FIX9-CLEANUP-FAILURE-COUNTEREXAMPLES-2026-10-28.md)：在同一 WFP-free 自启动 fixture 中增加六项清理故障，使用真实受保护 Job 句柄关闭失败和缩权 PROCESS 句柄终止失败；FIX9 的 **19/19 场景通过（13 项基线 + 6 项故障组合）**，其中确认正常探针结束后即使 Job 关闭失败、后代仍活，仍可能返回成功。所有状态断言先于独立测试救援，无关 control 保持运行。较早模拟 fixture 因名称守卫不匹配而失败的 run 被保留；修复后其 **13 项基线 + 4 项模拟故障**已在新组合 CI 重跑通过。不能把反例测试通过解读为 FIX9 清理安全。
- [A.7.17 FIX10 显式清理状态候选](A717-FIX10-EXPLICIT-CLEANUP-STATUS-2026-10-28.md)：独立候选把准确 child 终止尝试、Job 一次关闭和最终退出等待纳入显式返回门槛，保留主异常及清理错误。**142/142 Python 来源/差异/仓库检查、FIX9/FIX10 各 19/19 同组 Windows 场景及旧模拟回归通过**；完整 FIX10 两种构建仅编译和检查导入，未执行、未上传二进制。38 次对照执行不是 38 个独立新增场景；错误传播修复不保证被 OS 拒绝的清理已完成，也未逐一确认所有后代。原 FIX5–FIX9 固定源码不变，30 个工作流保持手动触发与只读权限。**完整 WFP、真实网络路径及生产验收仍未完成。**
- [A.7.18 FIX11 管道完成后的期限返回门槛](A718-FIX11-WINDOWS-INJECTED-DELAY-VALIDATION-2026-10-28.md)：**109/109 Python 源码与安全检查通过；FIX10 和 FIX11 各 20/20 Windows WFP-free 测试通过**。测试侧注入超时返回，确认 FIX10 可错误接受，FIX11 能拒绝；不能证明真实 PeekNamedPipe 本身阻塞或整个进程 8000ms 硬超时。完整 FIX11 两种模式仅编译，未运行。
- [A.7.19 真实 Windows overlapped 命名管道取消机制](A719-OVERLAPPED-NAMED-PIPE-CANCEL-REAL-WINDOWS-2026-10-28.md)：**99/99 Ubuntu Python 检查 + 8/8 Windows IPC/自进程案例通过**，两个 pending I/O 实际 CancelIoEx 后均由 GetOverlappedResult 报 ERROR_OPERATION_ABORTED。重复同名实例在实际 runner 被拒绝并报 231 ERROR_PIPE_BUSY；前两次失败 CI 的原因保留。使用测试专属期限、Windows 默认 pipe DACL，尚无后代继承 writer、显式 DACL、继承句柄白名单或整段墙钟严格上界证明。**这不是 FIX12，也没有运行完整 WFP 程序；生产 NO-GO。**
- [A.7.20 真实后代继承写端与精确句柄继承白名单](A720-DESCENDANT-INHERITED-WRITER-HANDLE-WHITELIST-2026-10-28.md)：独立无 WFP 夹具最终 **111/111 Python 安全检查 + 10/10 Windows 真实 Win32 合成测试通过**（保留 A719 八项，新增后代继承/不继承 stdout 对照两项）。确认实际后代继承 stdout 时读取 pending、CancelIoEx 完成、准确 Job Close 后代退出；不继承时管道正常关闭仍确认 Job 回收后代。使用 STARTUPINFOEX 精确 HANDLE_LIST，明确可继承哨兵未泄露；修复 UpdateProcThreadAttribute 的属性值寿命错误。七次失败运行均保留，最终成功 #40629127537。**未加固命名管道 DACL、未证明任意外来客户端/未知后代/全调用硬超时安全、未创建 FIX12 或运行 WFP writer，生产 NO-GO。**
- [A.7.21 显式 named-pipe DACL 与错误客户端先连接拒绝](A721-EXPLICIT-PIPE-DACL-CLIENT-PID-2026-10-28.md)：**133/133 Python 安全检查 + 3/3 Windows 真实 WFP-free API 场景通过**。从当前 TokenUser SID 构造受保护单 allow ACE 的显式 DACL，并从真实对象读回校验；合法自启动客户端先与准确子进程 PID/Job/EXE 核对后才接收数据。同用户错误客户端仍可通过用户级 DACL，但抢连时 PID 不匹配，服务端在读取应用数据之前拒绝；空 DACL 的独立实际实验拒绝同一用户写入。首次 CI 由于 PE 检查 DLL 大小写误报而在运行前失败，复验 #40640165174 SUCCESS，artifacts 0。**同用户身份认证、最小权限 DACL、限制 token 与完整端到端硬超时未解决；未运行 WFP writer，生产 NO-GO。**
- [A.7.22 命名管道精确 DACL 与 deny-only 受限令牌](A722-MINIMAL-PIPE-DACL-RESTRICTED-TOKEN-2026-10-28.md)：独立 WFP-free 实验最终 **159/159 Python 安全检查 + 6/6 Windows 实际 API 案例通过**。原 0x00100002 DACL 被真实客户端拒绝（码 5）；保持客户端请求 FILE_WRITE_DATA+SYNCHRONIZE 不变，仅向管道 DACL 加 FILE_READ_ATTRIBUTES 后成功，因此通过配置是 0x00100082，不包含 FILE_CREATE_PIPE_INSTANCE/GENERIC_WRITE/写属性。还验证宽权限拒绝、第二服务端从可建变为拒绝（码 5）及同用户 SID deny-only 受限 token 拒绝。六次失败 CI 保留，最终成功 #40641867190、artifacts 0。**先创建后 SetSecurityInfo 的权限窗口不适合生产；未证明跨用户/同用户可信客户端、owner 隐含权限、完整硬时限，未运行 WFP writer，生产 NO-GO。**
- [A.7.23 创建即受限 LOGON SID/OWNER RIGHTS 对照](A723-CREATE-TIME-LOGON-SID-OWNER-RIGHTS-2026-10-28.md)：独立 WFP-free Windows 夹具 **183/183 Python 安全/来源单测 + 8/8 真实 Win32 合成案例 PASS**。首次 CreateNamedPipeW 即传入受保护的 LOGON SID ACE（0x00100082），加固版另加 OWNER RIGHTS 仅 READ_CONTROL ACE；GetSecurityInfo 在客户端连入前确认 DACL/owner。相同窄 DACL 的独立对照缺少 OWNER RIGHTS 时 owner 可请求 WRITE_DAC（实际码 0），加固版拒绝该权限（码 5）；同时宽写、写属性、第二实例、deny-only LOGON SID 均拒绝，最窄客户端读写正常。成功 CI #40642735705、artifacts 0；36 个 workflow 恢复手动只读。**仅此合成创建流程消除了 A.7.22 的后置 SetSecurityInfo 过渡窗口；同登录会话恶意进程、跨登录、权限特权绕过、强客户端认证及完整超时/WFP 均未验收，生产 NO-GO。**
- [A.7.24 创建即窄 LOGON SID/OWNER RIGHTS DACL + 精确 PID 同会话抢连](A724-ATOMIC-ACL-PINNED-PID-CLIENT-RACE-2026-10-28.md)：独立 WFP-free 程序最终 **208/208 Python 安全检查 + 5/5 Windows 真正 Win32 合成场景通过**，成功 run #40643777132，artifacts 0。两个测试客户端 LOGON SID、EXE 和私有 Job 相同，错误客户端先连时系统报告 PID 与预先持有的预期子进程不匹配，服务端在应用读取入口前关 pipe/Job，预期进程从未恢复执行且两个准确子进程退出已确认；正确客户端仅在 PID 校验后读取，整轮应用读取入口调用总数 1。两条路径均首次 CreateNamedPipeW 直接使用窄 DACL，无后置 SetSecurityInfo。首次 CI 由于静态审计报错优先级失败（Windows SKIPPED），修复后全通过。**仅验证合成 PID gate，不抗所有同会话注入、句柄转交或 relay，尚无独立秘密强认证、WFP 漏流量和全调用硬超时证明；生产 NO-GO。**
- [A.7.25 受控合法进程中继的原始数据来源与 PID 校验盲区](A725-ORIGINAL-SENDER-RELAY-PID-BLIND-SPOT-2026-10-28.md)：新增独立 WFP-free Windows 真实进程间双管道合成测试，最终 **238/238 Python 安全/来源/仓库检查 + 6/6 Windows Win32 场景通过**（CI #40644882865，artifacts 0）。保留 A.7.24 五项，新增两个同 EXE/LOGON SID/Job 的子进程：错误来源进程向合法进程自己的安全中继管道实际 WriteFile，合法进程 ReadFile 再转发给受保护管道。GetNamedPipeClientProcessId 报告的是合法进程 PID、通过精确进程句柄对照，但服务端因此接受了另一个来源进程最初发送的标记；两个真实子进程在 Job Close 前各自 exit 0。证明 **PID gate 可拒直接错误连接，却不能单独证明上游数据来源**，不能误称加密认证或真实攻击。首次 CI 静态审计报错优先级失败且 Windows SKIPPED，修复后全通过；源码哈希不变。**没有测试句柄转交、强受保护秘密、真实注入/relay 攻击、完整硬时限/WFP，生产 NO-GO。**
- [A.7.26 真实 DuplicateHandle 跨自有子进程复制与客户端 PID 归属盲区](A726-DUPLICATED-PIPE-HANDLE-PID-ATTRIBUTION-2026-10-28.md)：独立 WFP-free 测试最终 **268/268 Python 安全及仓库检查 + 6/6 Windows 实际 API 场景通过**，成功 CI #40647527435，artifacts 0。父进程只拥有自己 CreateProcessW 创建的两个准确子进程句柄，从已打开数据管道的合法子进程复制 client handle 给不同 PID 的子进程；原打开者在另一个进程恢复执行之前已**自然 exit 0**。复制持有者以真实 WriteFile 向同一 pipe 写入并自然 exit 0；服务端 GetNamedPipeClientProcessId 仍报告**已退出的原打开者 PID**，并接受了复制持有者写入的载荷。错误 PID 直接抢连仍在应用读取前拒绝。第一次 CI 因静态审计 const 标记与符号次数过时失败（14 failures + 1 error，Windows SKIPPED），修复审计后全部通过，C++ 源码未变。**前提是父进程具有两个自有子进程 PROCESS_DUP_HANDLE 权限，不代表低权限外部进程可以任意复制别人的句柄；PID 不等于逐次 WriteFile 身份证明。尚无强来源认证、硬墙钟/未知 Job 后代/WFP 真实防泄漏证据，生产 NO-GO。**
- [A.7.27 低权限 PROCESS handle 与同登录会话重新打开权限对照](A727-PROCESS-DUP-HANDLE-CAPABILITY-2026-10-28.md)：独立 WFP-free Windows **294/294 Python 安全/来源门禁 + 8/8 Win32 事件/进程能力场景通过**，成功 CI #40649407571、artifacts 0。低权限 PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE 进程句柄依旧可查准确自身挂起子进程/Job，却在 DuplicateHandle 源及目标位置均返回 Win32 5；完整句柄成功复制同一 Event。但是，对默认进程 DACL 下**自己创建的**相同登录子进程以准确保存 PID 重新调用 OpenProcess(PROCESS_DUP_HANDLE) 返回 0 且复制成功；重新打开低权限仍拒绝。子进程从未 Resume，Job 关闭后确认退出。四次失败 CI 分别为 YAML 启动 0 jobs×2、审计器错误 16 failures+2 errors、负例匹配 1 failure（全部 Windows 未执行），保留历史；第五轮全通过，固定 C++ SHA 不变。**仅为 Event 进程句柄能力实验，未重新运行 pipe/PID、跨用户/硬化进程 DACL、强认证/真实 WFP/完整硬时限，生产 NO-GO。**
- [A.7.28 创建即硬化进程 DACL、受限线程权限检查与创建者能力对照](A728-CREATE-TIME-PROCESS-DACL-RESTRICTED-TOKEN-2026-10-28.md)：独立 WFP-free GitHub Windows 实测最终 **327/327 Python 安全/来源单测 + 9/9 Win32 合成场景通过**（CI #40651411773，artifacts 0）。首次 CreateProcessW 对一个自建挂起子进程指定 LOGON SID 客户端查询/同步/读控制掩码 0x00121000 + OWNER RIGHTS 仅读控制 0x00020000，并从真实进程对象读回；runner 原 token 的 SeDebug enabled，因此用不改变 primary token 的受限线程模拟（实际 SeDebug disabled）检查重新 OpenProcess：QUERY/WAIT=0、DUP=5、WRITE_DAC=5、TERMINATE=5，默认 DACL 对照 DUP=0；创建者已有高权限 PROCESS handle 仍可复制 Event，两个 Job 的原子退出确认。保留 7 次未通过 CI，只有第八次完整 SUCCESS。**仅限定自身 Windows Event/进程对象，不证明特权用户、跨登录、未知副本的隔离；真实 WFP/完整墙钟/TOCTOU 均未验收，生产 NO-GO。**
- [A.7.29 创建者 high PROCESS handle 关闭与低权限能力收敛](A729-CREATOR-PROCESS-HANDLE-QUARANTINE-2026-10-28.md)：一次性 WFP-free Windows 自进程/Event 程序最终 **355/355 Python 安全/来源检查 + 9/9 Win32 API 合成案例通过**，成功 #40651912031，artifacts 0。创建时窄 LOGON SID 0x00121000 + OWNER RIGHTS 0x00020000 DACL/真实 owner/ACE 回读后，先利用 high handle 复制 Event，再只复制 QUERY_LIMITED|SYNCHRONIZE 的 noninheritable 进程 handle，**实际关闭原始 high handle**，保留 low handle 仍能查准确 PID/Job/Wait，却无法 DuplicateHandle（码5）；一次性受限 thread token、实际 SeDebug disabled 后，新申请 PROCESS_DUP_HANDLE/WRITE_DAC 均码5，新申请窄查询码0。线程 RevertToSelf、私有 Job 关闭与准确子进程退出确认。**仅证明本测试自身已知 handle 收敛，无法证明其他进程无副本、管理员无 bypass、消息来源被强认证；生产 NO-GO。**
- [A.7.30 Windows 句柄继承：默认 bInheritHandles / HANDLE_FLAG_INHERIT / STARTUPINFOEX HANDLE_LIST](A730-WIN32-HANDLE-INHERITANCE-EXPLICIT-ALLOWLIST-2026-10-28.md)：一次性 WFP-free Windows 自 EXE 与两个匿名 Event **382/382 Python 安全/来源检查 + 4/4 Win32 真实继承对照通过**（CI #40652334432，artifacts 0）。两个 Event 最初都带继承标志，子进程 bInheritHandles=FALSE 时 0/2 可用，TRUE 无白名单时 2/2 可用；在**敏感 Event 仍可继承**的情况下使用 STARTUPINFOEX + PROC_THREAD_ATTRIBUTE_HANDLE_LIST 精确指定允许的一枚，子进程只看到 1/2；再清除敏感 HANDLE_FLAG_INHERIT、TRUE 无白名单时也是 1/2。四个本程序自身短命子进程均自然 exit 0、私有 Job 关闭。**未检查多线程竞争或未列出的外部句柄表，不构成真实 WFP 或生产身份/流量验收；生产 NO-GO。**
- [A.7.31 主线程对象独立 DACL / 默认 THREAD DACL 对照](A731-PRIMARY-THREAD-OBJECT-DACL-2026-10-28.md)：WFP-free Windows runner **406/406 Python 静态/安全/仓库检查 + 10/10 Win32 真实 THREAD 权限场景 PASS**，成功 #40652724678，artifacts 0。两份自己创建的挂起子进程在**同样硬化的 PROCESS DACL** 下，分别采用默认与首次创建即受限的主线程 DACL；受限线程令牌下加固线程的 QUERY/WAIT=0，SET_CONTEXT/SUSPEND_RESUME/TERMINATE 请求均 Win32 5，默认线程的前两种权限则允许 Win32 0。创建者原有高权限线程 handle 仍可 DuplicateHandle。未调用 SetThreadContext 或 ResumeThread，两个 Job 关闭、子进程退出确认。**证明 PROCESS DACL 不自动保护 THREAD 对象，不代表外部攻击者隔离、真实 WFP 或强认证；生产 NO-GO。**
- [独立一次性 WFP 实验安全三联单草案](A7-ISOLATED-WFP-LAB-SCOPE-ROLLBACK-EVIDENCE-CARDS-DRAFT-2026-10-28.md)：仅编写 Scope/Rollback/Evidence 与五项事先授权门槛，**没有 VM/网络/WFP writer 执行**。原隔离 VM 和 HOST 永久保持冻结；未经用户指定独立 VM、快照、离线控制台及逐场景许可，A7-01–A7-13 仍 NOT_RUN/BLOCKED_NO_ENV。
- [A.7.33 新的一次性无网卡 Hyper-V 虚拟机创建准备](A733-NEW-OFFLINE-HYPERV-VM-PREPARATION-2026-10-28.md)：用户允许继续新建**独立**测试 VM，但尚未授予 WFP writer/网络/真实软件改动权限。已固定 SHA256 的 [本机创建脚本](a733_prepare_separate_offline_hyperv_vm.ps1) **默认只读预检**，唯有用户本机管理员 PowerShell 加 `-Create` 并通过交互确认后才创建一个新的关机 Gen2/2CPU/4GB/64GB VHDX VM（删除全部 VM 网卡，无 vSwitch，无 ISO 安装）；原 `CNG-WFP-Lab` / `Before-WFP-Lab` 仅做前后只读核验。ChatGPT/GitHub CI **不会也不能**访问本机 Hyper-V；静态检查和 PowerShell AST 解析不代表实际 VM 已创建。直到真正完成离线客机和快照恢复，A7-01–A7-13 仍 NOT_RUN/BLOCKED_NO_ENV、生产 NO-GO。
- [A.7.32 独立 GUEST WFP 实测前 Scope/Rollback/Evidence 审批包](A732-ISOLATED-WFP-SCOPE-ROLLBACK-EVIDENCE-2026-10-28.md)：仅 Ubuntu 纯 Python 安全来源与审批拒绝测试，CI [#40653912665](https://github.com/KleeCat/claude-network-guard/actions/runs/40653912665) **445/445 PASS、0 Windows/VM/WFP 程序运行、artifacts 0**。机读冻结清单把新建独立无外网 GUEST、离线控制台、可复核快照恢复、受审 stub/writer SHA、精确过滤器 ID 与分类事件证据列为准入前置；当前有 **27 项事实缺失**，输出 BLOCKED_PENDING_PREFLIGHT。即使模拟全部填满也只能输出 MANUAL_REVIEW_REQUIRED，**绝不自动授权 WFP/VM 动作**。尚无独立环境、回滚、事件采集或用户具体许可，A7-01 至 A7-13 真实实验仍未运行，生产 NO-GO。
- 上述结果仅表示设计/CI 门槛可用，**A7-01 至 A7-13 所有需要真实 WFP/隔离环境的验收案例均尚未执行**。不允许把 mock pass 当作网络泄漏证明，也不能据此部署到 HOST。

**最终状态：** A.7 的离线模型与部分无 WFP 的 Windows 合成组件测试已经运行；第 3 节矩阵中需要真实 WFP、宿主网络或另行隔离环境的验收仍未执行。原实验 VM 不开机、不接交换机，HOST、Claude、Clash、WSL 和所有防火墙保持原样。生产 NO-GO。
