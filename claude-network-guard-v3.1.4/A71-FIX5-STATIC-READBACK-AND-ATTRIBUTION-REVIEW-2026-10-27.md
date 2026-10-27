# CNG v3.1.4 — A.7.1 FIX5 源码静态安全审查：读回完整性与事件归因

**日期：** 2026-10-27（JST）。**状态：STATIC REVIEW ONLY**。没有改写 FIX5、运行实验 EXE 或操作 HOST/VM。  
**审查源文件：** [`wfp_lab/CNG-WfpLab-FIX5-RuleActiveAuto.cpp`](wfp_lab/CNG-WfpLab-FIX5-RuleActiveAuto.cpp)，GitHub blob SHA `ba4022322479556fa5ea8b1c03f5f08d68a73945`。  
**风险评级：** 实验功能测试通过，但**生产级审计尚未通过**。下面是可由源码与用户日志直接核验的差距，不能写成已经发生故障。

## 1. 已经得到的功能性证据

先前 GUEST 的 FIX5 日志显示四个 app-scoped 动态 WFP BLOCK 对象创建/元数据读回成功；五个回环探针 RuleActive 表现分别为允许 TCPv4 127.0.0.1:7898 和拒绝 TCPv4 7899、UDPv4 7898、TCPv6 ::1、UDPv6 ::1，`LAB_RULEACTIVE_MISMATCHES=0`，会话关闭后 Recovered 5/5，实验名称标记 0。这是**真实的限定范围功能性通过**。

## 2. 静态发现（有明确代码位置）

### A71-F01 — 读回只比较元数据、**没有对所有条件逐项核实**

[`CheckCommittedFilter`，源码 L350–396](wfp_lab/CNG-WfpLab-FIX5-RuleActiveAuto.cpp#L350-L396)：

- 已检查：`flags` 仅允许 `FWPM_FILTER_FLAG_INDEXED (0x40)`，以及 ID、`FWP_ACTION_BLOCK`、条件个数、Layer GUID、Sublayer GUID。此前 BFE 返回 `flags=0x40` 与当前校验相符。
- **未检查**：`filter->filterCondition[i].fieldKey`、`matchType`、`conditionValue.type`、`conditionValue` 具体值（包括 `ALE_APP_ID` byte blob、`127.0.0.1`、`7898`、`TCP=6`）。
- 因此 `LAB_DIAGNOSTIC_READBACK_MATCHED=4` 应准确描述为 **四条过滤器的元数据结构读回符合预期**，而不是“全部条件内容严格读回一致”。即使偶然存在语义不一致且条件个数没变，也可能不能仅靠这项元数据检查察觉。
- **拟议修正（不在本轮实施）**：在另外的离线代码审查/独立隔离编译分支中，对四条过滤器的完整条件构造**无序的语义集合比较**；每项核对 fieldKey/matchType/value type/value，AppID bytes 与长度；对缺少、重复、额外、意外规范化的条件直接标记 `CONDITION_MISMATCH`，拒绝进入 active probe。先研究 API 的规范化回读表现，不臆断排序固定。
- 现有 FIX5 源码、二进制、实验记录和用户 HOST **均不修改**；后续若有专门修正另开新版本及隔离实验，不覆盖已验收的 FIX5。

### A71-F02 — 四条过滤器的功能覆盖与“实际命中”证据不同

[四条过滤器定义 L515–528](wfp_lab/CNG-WfpLab-FIX5-RuleActiveAuto.cpp#L515-L528)，[五个探针定义 L543–549](wfp_lab/CNG-WfpLab-FIX5-RuleActiveAuto.cpp#L543-L549)。

| Filter 设计角色 | 条件（均 AND AppID） | FIX5 当时哪个回环 Case 可触发该条件 | 能否声称过滤器事件级命中 |
| --- | --- | --- | --- |
| V4 非 127.0.0.1 | remote IPv4 `!= 127.0.0.1` | **无**（全部 V4 探针为 127.0.0.1） | **否**，未做非回环正向命中 |
| V4 非 7898 | remote port `!= 7898` | TCP4 `127.0.0.1:7899` | **否**，观察到失败但没有关联 filterId 的 WFP drop event |
| V4 非 TCP | protocol `!= 6` | UDP4 `127.0.0.1:7898` | **否**，仅 UDP ACK timeout，不是 filter-level 归因 |
| V6 全部 | 所有 V6 上该 AppID | TCP6 和 UDP6 `::1:7898` | **否**，失败与预期相符但缺 WFP 分类事件 |

TCP4 `127.0.0.1:7898` 成功仅说明没有被这些实验 BLOCK 条件拦截，**源码并没有新增一条明确 ALLOW filter**；现有其它系统策略/仲裁不可忽略。

### A71-F03 — WFP 事件字段可提供归因线索，但不等于“只读地自动有事件”

Microsoft [`FWPM_NET_EVENT_CLASSIFY_DROP0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop0) 明确给出 `filterId`、`layerId` 字段；[后续结构 `...DROP1`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop1) 还包括 reauthorization / direction / loopback 等字段。标准化证据需要同时记录：本次实验的临时 filterId→设计角色映射、event filterId/layerId、测试编号、事件时间窗口、预期 AppID、分类结果、是否 loopback 等。

但 [`FwpmNetEventSubscribe0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmneteventsubscribe0) 需要 `FWPM_ACTRL_SUBSCRIBE` 权限，不能在 WFP 事务里调用；**订阅和查询动作是否会实际产生期望的事件**受平台/策略/诊断开关影响。不能写“运行 netsh 就能无副作用获得所有事件”。启用 netevents、启动 capture 均属**有副作用的诊断操作**，需在离线 GUEST 中单独评审、脱敏、限时、授权。

本轮没有订阅、枚举或启用任何 netevent。**事件归因状态：NOT_OBSERVED**。

### A71-F04 — 动态 Session 适于本次实验清理，不代表永久 kill switch

[源代码 L487–580](wfp_lab/CNG-WfpLab-FIX5-RuleActiveAuto.cpp#L487-L580) 使用 `FWPM_SESSION_FLAG_DYNAMIC` 并在正常完成后 `FwpmEngineClose0`。Microsoft [WFP Best Practices](https://learn.microsoft.com/en-us/windows/win32/fwp/best-practices) 推荐动态 session 以便程序退出时删除关联对象。这个选择适合一次性隔离测试，**不能让真实 Claude 在管理程序崩溃/开机早期持续 fail-closed**。生产持久/开机保护机制必须独立设计、隔离测试、具备无网恢复能力。

### A71-F05 — 无法从固定实验 AppID 外推至真实 Claude/Cowork/WSL

使用 [`FwpmGetAppIdFromFileName0`，源码 L495](wfp_lab/CNG-WfpLab-FIX5-RuleActiveAuto.cpp#L495) 对**固定 SHA-256 的 `CNG-LabProbe.exe`** 产生 WFP AppID；未研究真实 MSIX `Claude.exe`、独立 `claude-code`、Cowork SYSTEM 服务、helper/WSL 的 AppID 与流量归属。既有 HOST A.6.1 的 2 个 Desktop IPv6 socket 与 3 个 Code Fake-IP 候选 socket 仍不是泄漏证据，也不是此隔离 Probe 的规则覆盖证据。

## 3. 下一阶段建议与“没有手工参与就继续推进”的边界

在**完全不执行 WFP**的条件下，可编写 Python 标准库的 A.7.2 **证据门槛模拟器**，把缺失的 condition fields、事件 filter ID、测试覆盖/预期结果、Session 清理情况明确标为 `MISSING` / `NOT_VERIFIED`；用虚构输入测试 false positive 保护，禁止从元数据/WSA 错误直接宣称“全过滤器归因通过”。

**停止线：** 需要启动离线 VM、开启 netevent 捕获、建立 vSwitch、修改真实 Claude/Clash/WSL、WFP writer、宿主机网络前，必须先取得针对该操作的明确人工确认；其中真实 Claude 相关变更必须先提醒正常退出 Claude 并等待确认。

**结论：** FIX5 行为验证成功值得保留；**A.7.1 识别的主要差距是过滤条件值的语义读回和事件级归因不足，后续按设计补证，不直接部署实验程序。**
