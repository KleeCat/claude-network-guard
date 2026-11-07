# CNG A.7.7 — A7-09 / A7-11 代理失效与 WFP 生命周期实验审查卡

**日期：** 2026-10-28（JST）  
**原始设计时的执行状态：** **DESIGN ONLY / ZERO LIVE TESTS / NO AUTOMATIC APPROVAL**。
**用途：** 将 [A7-09 / A7-11 隔离测试计划](A7-ISOLATED-VALIDATION-PLAN-2026-10-27.md) 的准入与停止条件具体化；结合 [A.7.6 已通过 61/61 的纯离线状态模型](A76-OFFLINE-LIFECYCLE-AND-RECOVERY-GATE-2026-10-28.md)，供将来的隔离实验人工安全评审。本文件不安排任务、不修改配置、不可直接作为执行授权。

**2026-11-07 实际进展：** 上述日期和审批状态保留为原始设计记录。用户后续明确授权持续隔离验证后，[A7-09 Linux 入口身份与故障实测](A750P0-A7-09-INGRESS-OWNER-RESULT-2026-11-07.md)已完成 20 案、15 个最终 ACK，包含同端口 owner 替换、上游故障和 pending-stop；[A7-05](A750P0-A7-05-FAKEIP-TUN-DNS-RESULT-2026-11-07.md)另提供有限节点和 DIRECT 选择证据。当前 A7-09 为 `PARTIAL_ISOLATED_VERIFIED`。Windows WFP、其它协议及生产拦截没有随之批准或验收，HOST 冻结边界保留。下方未填写的 GUEST / Filter-ID 项仍指 Windows WFP 阶段。

## 一、共用严格停止线

- **HOST 零写入：** 不更改现用 Windows Firewall/WFP/Hyper-V/WSL/TUN/DNS、Mihomo/Clash、节点组、Rule/DIRECT/MATCH、远控和真实 Claude；禁止运行 `netsh wfp set` 或任何实验 writer 于 HOST。
- 原 `CNG-WFP-Lab` **Off、无 vSwitch、无网卡外部连通**，`Before-WFP-Lab` 检查点保留；**严禁**为试非回环或上游故障而给原实验机连接交换机。
- 不使用 Claude Desktop/Claude Code/Cowork 的真实 AppID、真实用户密钥或真实访问域名来替代隔离假数据。ChatGPT、Codex 及共享 WSL 不得被测试性全局阻断。
- 目前**没有可批准的独立实验拓扑、可审计独立控制台/回滚方案或真实 WFP Filter ID 归因采集方案**。因此所有真实网络、VM、新 vSwitch、WFP writer、netevents 开关和 capture 操作现在均 **BLOCKED_PENDING_SEPARATE_APPROVAL**。
- `netsh wfp show state` 可被视为观察命令的候选，`netsh wfp capture start/stop`、`netsh wfp set options netevents=on/off` 不属于纯只读命令。任何实际运行还须单独审查权限、日志敏感性和恢复路径。

## 二、审查卡 A7-09：代理节点失败、DIRECT 回退、端口身份变化

### Scope card（执行前必填，不可用本文件代替）

| 必填项 | 目前状态 | 不得跳过 |
| --- | --- | --- |
| 实验目标 | 纯虚构进程 → 虚构 `127.0.0.1:7898` 代理 stub → 虚构上游 | 不使用现用 Mihomo/Clash 进程、节点或账号 |
| 隔离环境 | `UNASSIGNED` / `NOT_APPROVED` | 将来另建一次性 GUEST，如需要非回环必须有明确无外网/无 HOST 泄漏拓扑，绝不借用原实验 VM 的网络 |
| 入口身份 | `NOT_PROVIDED` | 拟议进程哈希、来源、目标命名空间、独立绑定的进程身份 |
| DIRECT 候选 | `SYNTHETIC_ONLY` | 分别模拟专用组代理、通用组合法 DIRECT、规则顺序、节点失败后切换，不推断用户实际规则改变 |
| 协议覆盖 | `NOT_MEASURED` | TCP/IPv4、IPv6、UDP/DNS、Fake-IP 映射与前置连接分别列出可测性 |
| 非目标控制 | `NOT_MEASURED` | 另设无关假应用基线和模拟共享 WSL/ChatGPT 影响，不能破坏真实程序 |

### 干预矩阵（目前只能纯逻辑执行）

| 场景 | 需要分别证明的事实 | 不能仅靠什么推断 |
| --- | --- | --- |
| 正常代理 | 入口 owner、该条请求选中的 route、同流独立上游观察 | 端口正在监听、selector 当前为日本/HK 节点 |
| 上游节点不可用 | 服务 fail/timeout 事件及是否出现新 DIRECT 出站，故障状态是否保持 | “连接失败”直接等于 WFP 已挡住 |
| 通用 Selector 切 DIRECT | 仅假数据下 rule/节点选择变化与最终出口的同流证据 | 用户真实 DIRECT 规则存在就断言已经泄漏 |
| 端口被替换 / owner 错误 | 绑定端口的精确进程身份和时间，旧已验证 owner 不再适用 | 单独看到 `127.0.0.1:7898` LISTEN |
| 程序绕过代理入口 | 逐流边界、协议/IPv6/UDP 观察与 WFP 对应过滤器事件 | 从其它连接的 Mihomo 面板截图外推 |

**通过阈值：** 仅能声明特定模拟场景按预期进入 `DEGRADED` 或 `RECOVERY_REQUIRED`；若未来实际隔离实验要声明已阻断，还需要 case-specific 的实际 WFP `filterId/layerId` + 行为差异、独立外侧报文/出口证据、明确的非目标应用恢复记录。**不允许写“全局无泄漏已证实”。**

## 三、审查卡 A7-11：启动窗口、动态 WFP Session 崩溃和恢复

### Scope card（将来人工评审）

- 精确 GUEST 身份、隔离版本、管理员/服务权限、基线策略列表、独立控制台救援、拟测的 WFP session 对象、对象 owner keys 和 Filter IDs：**全部待填写；不得套用现役 HOST**。
- 明确持久/动态过滤器实验分别是什么。**FIX5/6 使用动态 session，退出会导致对应实验对象被删除**；这是实验资源管理设计，不是持久 kill switch。
- 开机、APP 先于守护进程、BFE 还未就绪、守护进程异常终止、程序更新、新 AppID、休眠恢复、旧连接重授权：每一条设单独 baseline / active / recovered。无法采集实际 Filter ID 时只报告 `NOT_ATTRIBUTED`。
- 每个故障必须保留独立失败时间轴，不能只看一次静态“规则数量大于零”。

### Rollback card（任何真实执行前必须独立验证）

| 要求 | 允许通过的证据 | 不允许的替代品 |
| --- | --- | --- |
| 与应用/网络无关的恢复通道 | 物理或虚拟机本地控制台，且权限与撤销流程在**离线 GUEST**中先验证 | 依赖远程网络、同一个代理进程或同一个 WFP 管理器自救 |
| 只移除 CNG 自有对象 | 试验前后的 Provider/Sublayer/Filter 精确 GUID+ID 差异与引用关系检查 | 直接删除全部规则、只 grep 一次标记为 0 |
| 进程/服务异常退出 | 独立枚举真实 GUEST WFP 对象、动态 session 状态及实际连接行为 | 只观察到 `Close0` 的正常路径日志 |
| 完整回滚后非目标基线恢复 | 同一虚构无关应用的 before/after 实际网络行为 | 仅 WFP 对象清单无错误 |
| 失败时止损 | 明确的隔离控制台关机、快照恢复、停止再试和人工作业记录 | 在未知残留策略上不断重跑 writer |

### Evidence card（真实实验仍未开始）

将来每个独立案例必须有**脱敏**且能核实的记录：实验身份、假进程 SHA、实验拓扑及无外网证明、拟测试 Filter ID/Layer/条件读回、时间窗口、期望动作、前置连接 baseline、故障注入动作、相关实际 WFP 事件、独立网络出口/无包观察、其它假进程对照、关闭 session 后恢复的行为、完整对象撤销与独立救援证据。缺一项就标注 `NOT_VERIFIED`，不得凭“5/5 纯回环”升级为真实生产拦截。

## 四、审批及执行状态

| 检查项 | 状态 |
| --- | --- |
| A.7.6 纯离线报告状态机 | **PASS 61/61**，并非网络验收 |
| A7-09 代理故障真实隔离测试 | **PARTIAL_ISOLATED_VERIFIED**：Linux 入口 / owner / 上游故障部分通过；Windows WFP 与生产范围 **NOT_RUN** |
| A7-11 启动/崩溃/恢复真实隔离测试 | **NOT_RUN** |
| 独立 GUEST/拓扑、回滚与数据采集方案 | **UNASSIGNED / NOT_APPROVED** |
| HOST / Claude / WSL / Mihomo 写入授权 | **NONE** |
| 生产部署 | **NO-GO** |

将来只有收到针对**具体计划、具体副作用、准确对象身份、独立恢复流程**的用户明确批准，才可能开始下一层隔离测试。若涉及真实 Claude 的任何改动，必须首先提醒用户正常退出 Claude，并等待明确确认。

**此阶段仅完成了可复用的审查材料；没有用户操作要求，也没有擅自测试真实系统。**
