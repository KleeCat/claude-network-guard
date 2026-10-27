# CNG A.7.2 — WFP 证据完整性门槛与 42/42 纯离线测试

**日期：** 2026-10-27（JST）  
**状态：** 纯离线验收程序和测试 **PASS 42/42**；真正 WFP filter-level 归因仍然 **NOT VERIFIED**，生产 **NO-GO**。  
**没有任何 HOST/VM 操作：** GitHub Actions 在 Ubuntu 上仅运行 Python 标准库的虚构记录逻辑，没有 Windows、WFP、网络、文件读取/写入、子进程或系统配置接口。

## 1. 交付内容

- [`a72_offline_wfp_evidence_gate.py`](a72_offline_wfp_evidence_gate.py)：区分已知元数据、条件语义、五个行为结果、附加的非回环案例、可归因的 classify-drop 事件、会话关闭和名称标记搜索。
- [`test_a72_offline_wfp_evidence_gate.py`](test_a72_offline_wfp_evidence_gate.py)：42 个纯模拟案例；包含错误 AppID、错误匹配运算符/类型/值、重复条件、错误 Flags、错误 Layer、错误或缺失 filterId、事件时间窗口不符、未执行的案例和非目标事件。
- [GitHub Actions CI run 40483671098](https://github.com/KleeCat/claude-network-guard/actions/runs/40483671098)：**success**、`Ran 42 tests`、`OK`；`A72_PYTHON_IMPORT_AND_DIRECT_CALL_ALLOWLIST_PASSED`、`A72_PURE_OFFLINE_TESTS_COMPLETE_NO_WFP_EXECUTION`。
- 模型源 SHA-256 `2F2194616FA6E3B64B04116778BBE16142EFA4B392F6E36E446BAF45A0D3F359`；测试 SHA-256 `83E1A6C3EF3EF87E66CC5A5946A2E1FDDC1354662C9B8E1DADCCEF543733A2D9`。
- CI workflow 已恢复为**仅手动触发**。测试程序没有部署能力。

## 2. 对已知 FIX5 控制台日志的保守判定

| 项目 | 结果 | 理由 |
| --- | --- | --- |
| 四条过滤器元数据结构读回 | `True`（报告值） | `id`、`flags=0x40`、`action=BLOCK`、Layer/Sublayer、条件数量已记录 |
| FIX5 五个 RuleActive 探针的退出码 | `True` | 五个实际 probe 的 expectedExit 与 actualExit 全部匹配 |
| 四条过滤器全部条件语义逐项读回 | `False` | 原 FIX5 `CheckCommittedFilter` **只比较 condition_count，不比较 fieldKey/matchType/conditionValue** |
| 四条过滤器的 classify-drop ID 归因 | `False` | 未提供具体 `filterId` / `layerId` 的网络事件 |
| IPv4 非回环过滤器正向命中 | `False` | 五组 FIX5 流量全部是 loopback，未执行第六个非回环案例 |
| 动态 Session 正常关闭 | 日志记录已确认 | `LAB_DYNAMIC_SESSION_CLOSED` |
| 指定实验名称标记 | 0 条 | 不能据此推论穷尽枚举了所有 WFP 对象 |
| 生产安装许可 | **`False`** | 纯数据模型始终不授权系统写入 |

这一门槛**不会把 A.6.1 中的 Claude Desktop IPv6 与 Code Fake-IP 候选连接当作泄漏证据**。FIX5 的 WFP 实验身份始终是单一 LabProbe，没有真实 Claude/Cowork/WSL 事件数据。

## 3. 为什么还需要进一步的隔离测试

- Microsoft [`FWPM_FILTER0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0) 区分 `numFilterConditions` 与 `filterCondition` 实际数组内容。仅数量一致不等于字段和值一致。
- Microsoft [`FWPM_NET_EVENT_CLASSIFY_DROP0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop0) 包含 `filterId` / `layerId`，可支持归因。要得到可审计事件还需要独立考虑权限、时间窗口、诊断开关及敏感日志。
- 合成的 `synthetic_full_evidence()` 输入虽然令逻辑验证成功，但每份输出依旧 `real_world_event_authenticity_proven=False`、`host_mutation_authorized=False`、`production_authorized=False`；**测试假数据再完整，也不是实际 WFP 证据**。

## 4. 下一阶段固定安全边界

无需用户参与即可继续：静态审查、单独的新候选源码、Windows GitHub CI **仅编译**、离线模型、README 和停止线文档。

但下列动作必须停下来请求用户明确同意，不能由 CI 或助手自动执行：**启动或修改实验 VM、开启 WFP 事件采集、运行任何 lab-enabled 可执行文件、连接 vSwitch、修改 HOST 防火墙/WSL/Clash/TUN、或者修改/关闭真实 Claude**。其中任何 Claude 本体改动前，还必须先明确提醒用户正常退出 Claude，等待其确认。

**原 FIX5 源码、已验收二进制和实验 VM 均保留原状。**
