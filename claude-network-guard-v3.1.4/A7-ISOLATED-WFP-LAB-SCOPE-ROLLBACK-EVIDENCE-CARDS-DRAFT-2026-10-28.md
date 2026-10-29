# CNG A.7 — 独立一次性 WFP/BFE 实验批准前的安全三联单（草案，不授予执行许可）

**编制：2026-10-28；状态更新：2026-10-29 JST。DRAFT / AWAITING USER REVIEW / NOT APPROVED / NOT EXECUTABLE。生产 NO-GO。**

本文件只供人工检查与填写。**没有在本阶段创建 VM、网络、vSwitch、管理员角色、WFP 过滤器或诊断采集**。禁止将本文件视为运行授权；在用户对每一项明确确认、独立恢复通道就绪、精确实验对象和具体构建来源固定之前，**不得运行任何 WFP writer、FIX11 的 lab-gated 模式或真实网络流量/防火墙修改命令**。

现阶段已有的 A.7.19–A.7.31 Windows 证据均属于独立 WFP-free 合成组件验证。A7-01 至 A7-13 需要真实 WFP、隔离网络和独立出口归因的验收尚未执行；任何 GitHub Actions 通过都不自动提升此状态。

## Card 1：Scope / 授权范围（必须在启动测试 VM 前完整确认）

| 项 | 当前限定或待用户确认的字段 |
| --- | --- |
| 测试目标 | **只能用独立的可销毁 Windows VM**，不能使用原 CNG-WFP-Lab、用户真实 HOST/共享 WSL、Claude、Clash/Mihomo |
| VM/宿主、操作系统 | **未指定；待用户授权的 VM 名称/主机/系统镜像 SHA256 与版本**。不得猜测具体环境 |
| VM 网络 | 以**无任何共享/外部网络接入**为默认；只有用户另行核准完整独立的实验拓扑、出站拦截与旁路安全后，才允许设计非回环测试。绝不把原 CNG-WFP-Lab 连接 vSwitch |
| 恢复路径 | 需要独立于测试网络和 WFP 状态的 VM 控制台、关机、快照恢复能力；操作者与访问路径待用户确认 |
| 测试账户 | 仅 VM 内的独立实验账号及限定管理员授权；不能复用真实用户会话/密钥/生产 App |
| 可执行文件 | **尚未批准任何可执行文件运行**；用户确认后需固定 lab writer 的精确 SHA、编译器选项、源 SHA pin、启动条件及完整调用 API 审阅 |
| 实验事件与对象 | 只允许本实验创建并有确定 GUID/FilterId/SublayerId 的 WFP 动态 session 对象；失败时不能以名称前缀删除未知对象 |
| 网络目标 | 回环 mock 或用户批准的完全私有测试网；不得触及真实公网、真实 Claude API、WSL 或现有代理 |
| 停止条件 | VM 身份/镜像/网络不确定、权限不足、发现非实验对象、WFP 归因无法独立确认、恢复通道失效、过滤器残留、共享服务受影响：**立即停止、不在失控状态重试** |
| 人工授权 | **尚未获取**。由用户确认具体 disposable VM 与测试网络/快照/控制台可用，再针对确切实验列出是否允许创建和测试 WFP 对象。仅说“继续”不等于批准系统规则修改 |

## Card 2：Rollback / 回滚与事故处置（执行之前预演）

1. **隔离前基线**：在拟用的全新 VM 上，由操作者先确认无生产数据、无原 VM 连接、无共享宿主代理/WSL、无外部依赖；保存测试 OS 版本、网络配置、BFE 可用性及原有 WFP 对象精确 ID 清单。应由独立控制台核对，而不是只读一个程序退出码。
2. **独立快照/关机能力**：在任何 WFP 对象创建前，由操作者确认 VM 可从**不依赖测试网络的控制台**关机并恢复到已知干净快照；演练恢复入口并记录结果。无法核验则实验取消。
3. **限定对象与生命周期**：未来若允许，仅以动态 WFP session 创建明确列出的自有对象；建立 ID→条件→安全描述符→作用域→创建时戳的映射。禁止对其他 provider、filter 或子系统做批量删除、停止、重置或全局防火墙变更。
4. **失败立即收尾**：首个意外错误时停止产生新流量和新规则；通过独立控制台执行**事前批准**的精确 session/对象回滚，并以只读状态检查确认只撤销实验对象、其它对象未变化。未知对象/未知失败码不得在原规则基础上再试。
5. **无法在线撤销**：立即使用独立 VM 控制台关机，断开测试专用实验网络，恢复快照；恢复后只读核验基线 WFP 对象/网络状态、孤儿进程和 Event/日志是否清理。不允许把需联网的 SSH/RDP 作为唯一恢复路径。
6. **禁止触碰**：不允许运行 HOST 的 `netsh wfp set`、`Set-NetFirewall*`、停止 Clash/WSL、修改 Hyper-V 交换机、打开原实验 VM，更不能停掉真实 Claude/ChatGPT 相关服务。
7. **失败证据留存**：保留具体 Windows error、WFP session/filter ID、时间戳、停止原因和独立恢复证据（脱敏）；不上传含真实主机身份/网络目标/访问令牌的原始日志。

**该卡当前未完成条件：**没有批准的 VM、快照和控制台，也没有 VM 级 rollback 演练，不能运行 WFP。

## Card 3：Evidence / 真实过滤器命中及出口归因

至少准备三态独立对照，全部以 **JST 绝对时间**记载并保留原始 Windows UTC 时间戳以便校对。

| 阶段 | 要采集的事实 | 拒绝的错误推论 |
| --- | --- | --- |
| BASELINE | 独立 VM/进程/网卡标识，虚构客户端及精确源哈希，WFP 对象清单、无规则时的允许/拒绝行为、协议与地址族 | 看到 socket 连接成功，不等于已经知道代理真正出口 |
| ACTIVE | 精确实验 provider/sublayer/filter GUID 与运行时 FilterId/Layer/Conditions/Action/flags 的真实回读、与流量关联的 WFP 分类/网络事件 ID、测试流时间和 Socket/AppId，必要时独立出口抓取 | `WSA 10013 / 10060`、只读 WFP state、无 socket 或程序 exit 0 **都不足以单独证明过滤器命中** |
| RECOVERED | 精确删除/动态 session 关闭后的仅实验对象缺失证据、原基线对象不变、模拟请求恢复、网络与独立控制台/快照健康 | 只有 `FwpmSessionClose0` 返回成功不等于未知后代、其它规则或全局状态完全恢复 |

严格分离：进程 PATH/签名身份 → Windows socket → WFP filter ID/事件 → TUN/Fake-IP/DNS → 代理策略与 `DIRECT` 选择 → 独立验证的模拟出口 → 崩溃/回滚。原 A6.1 的 Claude Desktop IPv6 桶与 Code 198.18/15 Fake-IP 仍标注 `INCONCLUSIVE`，不能据用户真实 HOST 快照推断漏流量或已隔离。

**必要失败实验**：虚构代理故障、模拟 DIRECT 选择、IPv6 与 IPv4-mapped、UDP、重授权/已有流量、退出/崩溃和持久层回滚，分别有在未触及 HOST 时的独立恢复证据。涉及新网卡、VM 网络或 WFP 诊断选项需针对具体情景另行用户批准。

**事件采集安全**：`netsh wfp show` 系列在合适条件下可能只读；`capture start/stop` 和 `set options netevents=...` 会引起诊断采集/选项变化，**不能默认为安全只读**。必须记录是否需要管理员权限、日志包含哪些网络元数据及清理方案。

## 进入执行前的最终五项门槛（目前全部未获放行）

- [ ] 用户确认**具体独立 VM**（不是原 CNG-WFP-Lab），并明确允许在该新 VM 中建立测试镜像；如需创建 VM/虚拟网络，需单独列出其对宿主的影响并获得同意
- [ ] 用户确认该独立 VM 的**测试网络隔离设计**和对生产 HOST、共享 WSL、Clash 与 ChatGPT 的零依赖/防旁路控制
- [x] 用户已独立核验**新 Guest 的 Standard checkpoint 与离线恢复路径**；[A.7.46](A746-CLEAN-CHECKPOINT-RESTORE-DRILL-2026-10-29.md) 实际证明恢复前标记文件存在且 SHA-256 为 `A072B05708CE86676452499BEEC3E8CA4FEC5D8580D8D840616F370656BD72F8`，恢复后同一路径不存在，Guest/Host VM 零网卡，原 Lab 检查点不变。此项仅解除环境回滚门槛，不授权 WFP writer。
- [ ] 明确批准每一版 **完整源码 SHA + 构建 SHA + WFP writer 实际运行的安全边界**，列出允许创建的 WFP 对象，禁止使用 GitHub runner 执行 WFP writer
- [ ] 在安全门禁全部满足之后，另行确认首个受限场景（建议先 loopback 基线、真实 Filter ID 回读与事件归因，之后才讨论非回环私网）。批准前所有案例仍 `NOT_RUN / BLOCKED_NO_ENV`

**本文件不是授权确认，也不要求用户现在关闭真实 Claude。生产 NO-GO。**

## 2026-10-29 实际环境状态更新（不构成 WFP 授权）

独立 disposable VM 已确定为 `CNG-A7-Disposable-Offline-20261028`，VM ID `4fd64c9b-5e10-401a-a834-d3996200e315`；安装来源 ISO SHA-256 `B795B52D598BF8FDEA5975844731F4A50C5713876CEFC513884354272B023AF0`；Guest Windows 11 Pro build 26300.9457。基线 Standard checkpoint `A7-Clean-Win11-Offline-Baseline` ID `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f` 已通过真实 marker create → Restore-VMSnapshot → marker absent 的端到端恢复演练；VMConnect 本地控制台已用于安装，HOST Hyper-V 管理/PowerShell Direct 不依赖 Guest 网络；Guest physical NIC=0、HOST VM NIC=0，原 `CNG-WFP-Lab` Off 且原 checkpoint ID 不变。已将这些有证据的字段填入 `a732_wfp_guest_approval_manifest.json`，但 `authorization.state` 仍是 `NOT_GRANTED`，`explicit_case_by_case_permission=false`，`automatic_execution_allowed=false`。

仍未具备/未批准：测试 stub 的精确 SHA-256、完整 WFP fixture/writer 源码及构建 SHA、审查过的 filter schema、精确 Provider/Sublayer GUID、预期 Filter ID/Layer ID、Guest baseline/recovered WFP state hash、与测试流相关的真实 WFP classification/network event 归因方案、non-target stub before/after 证据，以及用户对 A7-01 具体 writer 和对象清单的明确逐项批准。`netevents`/capture 选项仍不允许更改。**恢复演练 PASS 仅满足 rollback 前置条件，不等于 WFP 已测试、未授权对象可运行，或生产可部署。**
