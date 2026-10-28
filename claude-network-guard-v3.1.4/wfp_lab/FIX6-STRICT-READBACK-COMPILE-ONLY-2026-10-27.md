# CNG v3.1.4 — FIX6 strict filter condition readback（仅编译，绝未运行）

**日期：** 2026-10-27（JST）  
**状态：** **COMPILE ONLY / NOT RUN / NOT DEPLOYED / NO ARTIFACT DISTRIBUTED**  
**说明：** FIX6 是一个全新实验候选源码；旧 FIX5 的源文件、已验收的可执行文件、实验记录和隔离虚拟机均没有更改。**严禁在 HOST 或任何联网 VM 上运行这个 Lab Writer。**

## 1. 为什么需要 FIX6

[A.7.1 静态代码审查](../A71-FIX5-STATIC-READBACK-AND-ATTRIBUTION-REVIEW-2026-10-27.md)确认 FIX5 的 `CheckCommittedFilter` 读回只比对 ID、flags、Block action、Layer/SubLayer、**条件数量**，没有逐字段检查 `filterCondition` 真正的值。原有 5/5 功能结果依然成立，但不能说四条规则的全部条件语义已验证。

FIX6 在**独立的新源文件**里补充：
- `StrictConditionEqual`：比较每个 `FWPM_FILTER_CONDITION0` 的 `fieldKey`、`matchType`、`conditionValue.type`，对 IPv4 地址 `FWP_UINT32`、端口 `FWP_UINT16`、协议 `FWP_UINT8` 做严格值比较，对 `FWP_BYTE_BLOB_TYPE` 的 AppID 做**字节长度和内容比较**（不输出原始 AppID）。
- `StrictConditionsEqual`：对整个条件数组做**无序、一一**语义匹配，不能只因为数量相等就通过。**限制：** 如果 expected 与 actual 两侧都含有相同的重复条件，当前函数也会返回匹配；FIX6 固定的四条 expected schema 本身没有重复项，因此不应声称此辅助函数能**无条件拒绝所有重复输入**。见 [A.7.8 原始比较函数纯离线验证](../A78-PINNED-FIX6-STRICT-COMPARATOR-MOCK-2026-10-28.md)。
- 只有完整匹配四条才会打印新的未来运行标记 `LAB_DIAGNOSTIC_FULL_CONDITION_READBACK_MATCHED=4` 并继续原有 5 个 loopback Case；任何值、字段或类型不匹配都进入异常路径，保持动态 session 清理。
- 仍使用原 FIX5 的 CNG 认可环境变量、**GUEST VM 身份检查、无活动非回环网卡**、人工手输 `LAB ONLY - NO CLAUDE`、SHA-256 钉死的 `CNG-LabProbe.exe`、四条仅 AppID 限定的动态过滤器、总时限和各探针 timeout。源码默认构建时未包含执行 WFP writer 的路径。

**已知限制：** Windows BFE 可能在 API 读回时对条件进行某种规范化；本版采取**不一致就拒绝继续**，是否能在真实隔离 VM 读回完全等价 **尚未测试**。不能从编译通过推断未来会看到上述“FULL_CONDITION”标记，也不能推断 4 条过滤器的 WFP 分类事件已被归因。非回环地址过滤器仍缺正向测试。

## 2. 只读与 Lab Enabled 两种编译方式

- 源码：[ `CNG-WfpLab-FIX6-StrictReadback-NotRun.cpp`](CNG-WfpLab-FIX6-StrictReadback-NotRun.cpp)
- SHA-256：`D9F59A9856C441F4A0739CC210B9D01CB5319F48286236FF9440E1C3539D953E`。
- 默认编译没有 `CNG_ENABLE_LAB_APPLY`，`--lab-apply` 将被拒绝，WFP 写入代码块不编译。
- 实验编译必须**同时**显式启用 `CNG_ENABLE_LAB_APPLY` 与 `CNG_ACK_LAB_BUILD`。CI 只编译、不运行。
- [GitHub Actions run 40484590122](https://github.com/KleeCat/claude-network-guard/actions/runs/40484590122) **success**：
  - `FIX6_SOURCE_SHA256=...` 正确、源安全标记存在；
  - `FIX6_COMPILE_BOTH_CONFIGURATIONS_SUCCESS`；
  - `FIX6_READONLY_EXE_NO_WFP_WRITER_IMPORTS_PASSED`：用 `dumpbin /imports` 验证默认编译 EXE 不导入 `FwpmFilterAdd0`、`FwpmSubLayerAdd0`、`FwpmEngineOpen0` 或几个删除/事务写入函数；
  - `FIX6_LAB_GATE_EXE_WFP_IMPORTS_PRESENT_NOT_RUN`：实验编译确实导入写入 API，但没有运行；
  - `FIX6_PE_INSPECTION_COMPLETE_NO_EXE_EXECUTION`。
- CI **没有执行任何编译产物，没有上传可下载的 EXE，没有安装或修改 WFP 规则**。仅临时 CI 工作区产生可执行文件，工作流完成后没有分发。
- Workflow [.github/workflows/cng-v314-lab-fix6-strict-readback-compile-only.yml](../../.github/workflows/cng-v314-lab-fix6-strict-readback-compile-only.yml) 已恢复为**仅手动触发**。

## 3. 下一个仍需人工同意的门槛

FIX6 从未在 Windows 实验系统上实际运行。将来如果要获得真正读回行为证据，必须重新审查独立隔离方案，并由操作者在 HOST 先重新验证原实验 VM **无 vSwitch**、`Before-WFP-Lab` checkpoint 保留，且 GUEST 虚拟机与 BFE、网络设备状态正确；随后明确取得用户同意后才有可能讨论执行。**本轮不要求用户运行任何命令**，也不自动开启 VM 或启动事件诊断采集。

**尤其禁止**把 LabEnabled 二进制当作生产保护成品、在 HOST 上测试、或连接 CNG-WFP-Lab 虚拟交换机。本版仍是编译通过的候选，不是“真实防直连有效”的结论。
