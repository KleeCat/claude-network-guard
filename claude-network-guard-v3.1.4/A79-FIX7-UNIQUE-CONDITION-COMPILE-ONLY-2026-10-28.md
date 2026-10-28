# CNG v3.1.4 — A.7.9 FIX7 重复字段读回加固与双平台纯离线验收

> **后续独立候选：** [A.7.10 FIX8](A710-FIX8-BOUNDED-PROBE-CLEANUP-COMPILE-ONLY-2026-10-28.md) 已修正从 FIX7 源码静态审查中发现的探针输出与清理时限问题，并完成 **76/76** Python 离线回归及 Windows 双配置仅编译验证。**本页记录的 FIX7 源码仍原样保留**，FIX8 同样未运行且不构成生产防直连证明。

**日期：** 2026-10-28（JST）  
**结果：** **40/40 仓库安全回归 + 18/18 源码溯源回归 + 75/75 真实 C++ 比较器 mock 检查通过；Windows 双配置编译成功；FIX7 NOT RUN；生产 NO-GO。**

## 1. 从 A.7.8 的具体发现出发

[A.7.8 从 FIX6 原源码抽取比较器执行的测试](A78-PINNED-FIX6-STRICT-COMPARATOR-MOCK-2026-10-28.md) 已证实，旧 `StrictConditionsEqual` 在 expected 和 actual **双方都包含相同的重复字段条件**时可以返回 true。FIX6 当前四条预期条件组合分别是 `[AppID, Address]`、`[AppID, Port]`、`[AppID, Protocol]`、`[AppID]`，不存在重复字段；因此这不是已经确认的生产泄漏，而是**未来扩大条件组合时需要防止的安全审计漏判**。

本轮保留原 [FIX6](wfp_lab/CNG-WfpLab-FIX6-StrictReadback-NotRun.cpp) 全部字节与原 SHA-256 `D9F59A9856C441F4A0739CC210B9D01CB5319F48286236FF9440E1C3539D953E`，独立新增一个 **NOT-RUN** 候选：[FIX7](wfp_lab/CNG-WfpLab-FIX7-UniqueFieldReadback-NotRun.cpp)。

FIX7 的 `StrictConditionsEqual` 在原有逐字段比较和一对一匹配之前，增加了对 actual 与 expected **各自全部字段键两两比较**的拒绝逻辑；只要任意一侧重复相同 `fieldKey`，即使对应值、匹配方式或类型不同，也直接拒绝。由于当前固定的四条规则每个字段键只出现一次，这种保守约束与现有预期一致。它**不是泛用 WFP 条件语言的完整实现**，并不声称所有合法 WFP 过滤器都不能多次使用同一字段。

FIX7 SHA-256：`169F55141148031B90720D0779C019C46512649FD195722F495BFCE225D4EAB8`。

## 2. 可审计的最小变更证明

[`a79_fix7_unique_field_proof.py`](a79_fix7_unique_field_proof.py) 先验证 FIX6 的已固定完整文件哈希，再按**唯一批准的源差异**重建 FIX7 候选。唯一允许的变化是：把源码中 `FIX6` 版本名改成 `FIX7`，以及在 `StrictConditionsEqual` 的既有 `bool used[4]` 之前增加字段键重复拒绝逻辑。其它任何字节差异均拒绝编译进入模拟验收。

这个证据门槛有具体好处：不能因为复制一个新的 WFP 实验 writer 文件，而意外改变虚拟机身份保护、动态会话、适配器隔离、人工确认、固定哈希的实验探针或默认只读门控；这些保护逻辑完全继承了**原来未经本次修改的 FIX6**。

- [`test_a79_fix7_unique_field_proof.py`](test_a79_fix7_unique_field_proof.py)：18 项纯离线 Python 测试，覆盖不可随意修改源码、同时检查实际/预期两侧、插入 Windows API 伪代码应被拒绝，以及仅抽取两个比较函数。
- Linux 上只使用伪造的 `GUID`、`AppID`、`FWP_CONDITION_VALUE0` 等结构，编译和运行从 FIX7 **原始函数体逐字抽取**的 `StrictConditionEqual` 与 `StrictConditionsEqual`，不包含 WFP writer。
- 75 项 C++ mock 断言覆盖原有 AppID 字节变异、类型/地址/端口/协议/数量/顺序，以及双方重复字段、同字段不同值、同字段不同类型/匹配方式、三四个条件内的重复和 **24 种四条件排列**。输出 `A79_DUPLICATED_FIELDS_ON_BOTH_SIDES_DENIED`、`A79_REAL_FIX7_SYNTHETIC_CHECKS_PASSED=75`。

## 3. Windows 只编译、不运行、不分发

Ubuntu mock 验证通过之后，[A.7.9 编译工作流](../.github/workflows/cng-v314-a79-fix7-strict-unique-compile-only.yml) 在 `windows-2022` 用 MSVC 对整个 FIX7 单独编译两种构建配置：

1. 默认 `READ_ONLY`（未定义任何实验写入宏）。
2. 带 `CNG_ENABLE_LAB_APPLY` 与 `CNG_ACK_LAB_BUILD` 的 **LAB-GATED 候选**，**仅编译、绝不执行**。

`dumpbin /imports` 静态检查发现默认编译产物不含列出的 `FwpmFilterAdd0`、`FwpmSubLayerAdd0`、`FwpmEngineOpen0` 等 WFP 写入 API 导入；实验候选的特定 WFP 导入符合预期。**导入表检查不是行为形式化验证**，也不是运行授权。

两种 EXE 都没有在 CI 中执行，未发布下载、未上传 artifact。真实 HOST、原 `CNG-WFP-Lab`、Claude Desktop/Code/Cowork、Clash、WSL、Hyper-V/WFP 均未操作。

## 4. 已验证 CI 与仓库安全门禁

- [GitHub Actions run 40614523944](https://github.com/KleeCat/claude-network-guard/actions/runs/40614523944)：**SUCCESS**，18 项 Python 溯源与 75 项 C++ mock 测试成功，Windows 双配置编译及导入表检查成功。
- 进一步更新 [`a73_repository_guardrails.py`](a73_repository_guardrails.py)：将 FIX7 上述 SHA-256 加入 PINNED，把新增的 FIX7 工作流加入必检清单，检查实际/预期两侧重复字段的源码标记，以及拒绝工作流上传 EXE、移除无执行/导入表等安全标记。
- 扩充 [`test_a73_repository_guardrails.py`](test_a73_repository_guardrails.py) 至 **40 项**，新增 7 项 FIX7 失效反例：缺文件、源码哈希篡改、字段防重复逻辑缺失、实验保护缺失、CI 工作流缺失、上传 artifact、CI 安全断言被删。
- [最终 GitHub Actions run 40614765255](https://github.com/KleeCat/claude-network-guard/actions/runs/40614765255)：**SUCCESS**；Linux `Ran 58 tests`、`OK`（18 + 40），75 项真实 C++ mock 检查、全仓库静态安全门禁，及 Windows 两种编译/导入表检查均成功。
- 最初的 [run 40614438286](https://github.com/KleeCat/claude-network-guard/actions/runs/40614438286) 失败于**测试框架自身的 mock 字符串/插入标记转换**，并非 FIX7 被证实错误；修正后均由上述两次成功运行完整复验。
- 临时用于这两次可见 CI 测试的 scoped `push` 已在各次运行排队后立即移除，工作流恢复**仅手动 `workflow_dispatch`**、只读 `contents: read`。无持续 CI 自动执行入口。

## 5. 不可跨过的实际安全门槛

- **FIX7 完整 Windows EXE 从未运行**；编译和 Linux 纯比较器 mock 不能证明 Windows BFE 实际读回条件、ALE Filter ID 归因、规则优先级或 IPv4/IPv6 非回环阻断。
- 原 FIX5 的 5/5 回环行为仍局限于隔离虚拟机；FIX6 仍是未运行候选。FIX7 更没有通过真实代理失效、Cowork/WSL、多进程、现存连接 reauthorization、启动崩溃和独立紧急恢复。
- 任何真实 WFP、VM、新网络拓扑或 Claude/Clash/WSL 变更仍需**事前明确批准和独立回滚证明**。涉及真实 Claude 变更前必须提醒操作者正常退出并等待确认；原 `CNG-WFP-Lab` 保持 Off、无 vSwitch，保留 `Before-WFP-Lab`。

**生产状态：PRODUCTION NO-GO。本阶段仅提升未来实验候选的静态安全质量和可审计性。**
