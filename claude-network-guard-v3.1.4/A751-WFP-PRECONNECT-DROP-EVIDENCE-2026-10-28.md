# CNG v3.1.4 — A.7.5.1 WFP 建连前拒绝与代理上游出口证据分离

**日期：** 2026-10-28（JST）  
**状态：** **纯离线 59/59 测试 PASS、GitHub Actions success；无 HOST/VM 操作；生产 NO-GO。**

## 为什么需要修正 A.7.5

原 [A.7.5 出口证据模型](A75-PROXY-EGRESS-EVIDENCE-GATE-2026-10-27.md) 在同一条逻辑路径上检查 `independent_egress_witness`（独立**上游出口**证据）、`captured_peer_to_boundary`（socket→TUN/代理入口边界）及 `DENIED_WITH_FILTER_EVENT`（被 WFP 拒绝），会产生两种不合理要求：

1. **WFP 在连接建立前就可以拦截**。此时未必产生 `ESTABLISHED` socket，也不应该产生代理/TUN 后的上游出口；旧版把这种情景当成缺少必要上游证据。
2. A.6.1 的 **2 条 IPv6 和 3 条 Fake-IP 候选连接是聚合计数**。即使额外填写几个模拟布尔值，也不能把多条 socket 汇总说成“这**一条**流从进程到出口已完整归因”。

这属于离线模型在证据类型上的缺陷，**不是现实主机发生了泄漏或故障的证明**。

## 新增的保守判断

修改 [`a75_offline_egress_evidence.py`](a75_offline_egress_evidence.py)：

- 为模拟的 WFP 拒绝增加 `connection_attempt_observed`（同次连接尝试是否确实可见）、`independent_drop_event_witness`（独立分类/丢弃事件来源）两个显式字段，并继续要求该事件的 Filter ID 归因、同一尝试关联和时间窗口一致。
- 对 `DENIED_WITH_FILTER_EVENT` 提前独立评估：即使 `socket_count=0`，只要**确有**关联的连接尝试与 WFP 事件，可返回 `SYNTHETIC_REJECT_PATH_CONSISTENT`；**不再要求**代理入口、TUN、Fake-IP 映射或最终出口记录。没有尝试 / 没有事件 / 没有 Filter ID / 时间错位均**不能**给出这个模拟判断。
- 对 `PROXY_UPSTREAM` 与 `CLIENT_DIRECT` 保留原来必须独立证明 socket→边界、规则和最终出口的要求。只有连接尝试、却没有实际建立 socket，仍是 `NOT_OBSERVED`，不能称为“已代理”或“发生直连”。
- 拒绝让 `socket_count>1` 的汇总记录获得任何“单条流路径一致”的肯定结论，返回 `INCONCLUSIVE` + `AGGREGATE_SOCKETS_NOT_INDIVIDUAL_FLOW_EVIDENCE`。
- 用户保留的 `DIRECT` 规则、共享 WSL 的 Linux 身份以及 Cowork 的单独网络主体边界均未改变。规则选择与 WFP 事件如果声称属于**同一条流**但互相冲突，输出 `ROUTE_EGRESS_CONFLICT`，等待检查归因链。
- 返回值始终 `host_mutation_authorized=False`、`real_world_protection_verified=False`、`global_no_leak_proven=False`、`real_world_direct_leak_proven=False`。

**重要：** 每个字段依然是**合成布尔值**，不是实际捕获到的 classify-drop 事件；通过模型并不等于已实测 ALE filterId、BFE 仲裁、真实 IPv6/Fake-IP 路由或生产 fail-closed。

## 验证与 CI

- 原先有 42 项离线测试；这次增加 **17 项**，包括建连前拒绝但无 Established socket、无代理上游、独立 drop 事件缺失、Filter ID 缺失、时间窗口不一致、Fake-IP 未映射时的本地 WFP 拒绝及汇总计数不能升级为单条流证明等。
- GitHub Actions [run 40545290270](https://github.com/KleeCat/claude-network-guard/actions/runs/40545290270)：**Success**，`Ran 59 tests`、`OK`；`A75_PYTHON_IMPORT_AND_CALL_ALLOWLIST_PASSED`、`A75_TESTS_COMPLETE_NO_HOST_OR_WFP_OPERATIONS`、`A75_REPO_GUARDRAILS_ALL_OTHER_WORKFLOWS_PASSED`。
- 源码 SHA-256：`C3F0D954F14CAA1620DE77BD3EF56084B622993DAFFF277E717DD61C2CA0F8D6`；测试 SHA-256：`344D4EFB37886984FA4E24C11A8399B6B67848B024050CB234B2D079C0C90DCB`。
- 临时用于**一次**安全 CI 验证的 push 触发已随后删除；[CI workflow](../.github/workflows/cng-v314-a75-offline-egress-evidence-tests.yml) 恢复为 `workflow_dispatch` 手动触发。
- **未运行**实验二进制、WFP writer、真实代理探针、HOST/WSL 网络命令，也**未上传**实验 EXE。

## 对已有证据的影响与下一道门槛

[A.6.1 观察](A61-HOST-FLOW-OBSERVATION-2026-10-27.md) 仍只有 Claude Desktop 的 2 条 `V6_OTHER_OR_GLOBAL`、Claude Code 的 3 条 `V4_BENCHMARK_FAKEIP_CANDIDATE` 以及 Cowork 当次 0 条匹配 TCP，**全部没有独立端到端出口/事件归因证据**。这次的模型补强**不会**把原快照解释为已拦截、已安全或已发生直连。

真实 WFP 拒绝、TCP/UDP/IPv6 非回环、多进程/Cowork/WSL、开机/崩溃与紧急恢复，仍只能在另外获批准的安全隔离环境中测量；原 `CNG-WFP-Lab` 保持 Off、无 vSwitch，且保留 `Before-WFP-Lab`。必须取得用户明确同意后才可以进行任何真实系统变更。涉及真实 Claude 的变更前先提醒正常退出并等待用户确认。

**最终结论：A.7.5.1 只纠正了证据质量模型。生产部署仍 NO-GO。**
