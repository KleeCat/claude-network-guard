# CNG v3.1.4 — A.7.8 FIX6 原始条件比较函数纯离线验收

**日期：** 2026-10-28（JST）  
**状态：** **15 项 Python 提取器单测 PASS + 43 项 C++ 比较器模拟断言 PASS；FIX6 writer 仍从未执行，生产 NO-GO。**  
**范围：** 仅私有仓库中的离线检查工具、合成模拟数据和 Ubuntu GitHub Actions。没有运行 Windows/WFP writer、配置网络、创建 VM、访问现用 Claude/Clash/WSL 或上传实验二进制。

## 1. 审查目标和实际比较代码

原 [FIX6 的 Windows 编译记录](wfp_lab/FIX6-STRICT-READBACK-COMPILE-ONLY-2026-10-27.md) 证明 C++ **可编译**，但之前没有用可控变异数据执行比较逻辑。为避免只是“写一个看起来相似的 Python 模型”，这次固定原文件：

- [原始 FIX6 C++ 源码](wfp_lab/CNG-WfpLab-FIX6-StrictReadback-NotRun.cpp) SHA-256 **`D9F59A9856C441F4A0739CC210B9D01CB5319F48286236FF9440E1C3539D953E`**，原文件**完全未修改**；
- [`a78_extract_fix6_comparators.py`](a78_extract_fix6_comparators.py) 校验完整文件哈希后，按源文件函数边界提取**同一份源码中的** `StrictConditionEqual` 和 `StrictConditionsEqual` 两个函数体；
- [`a78_fix6_comparator_mock_harness.cpp`](a78_fix6_comparator_mock_harness.cpp) 用仅有虚构 GUID、AppID 字节、WFP 类型简化结构的 Linux mock 代替 Windows API；生成的测试程序**不包含 Windows SDK、WFP writer、真实代理及网络操作**；
- [`test_a78_fix6_extractor.py`](test_a78_fix6_extractor.py) 验证哈希修改、伪造函数、缺少/重复签名、未终止括号以及意外提取 WFP/OS 调用时必须拒绝。

**区别：** Ubuntu 编译并执行的只有“原始两个纯比较函数 + 虚构结构体和输入”的小型 mock，不是 `CNG-WfpLab-FIX6-StrictReadback-NotRun.cpp` 的完整可执行文件，也没有使用它的 WFP 会话/过滤器安装代码。不能把本次结果当成 Windows BFE 读回语义或真实过滤器命中的证明。

## 2. 真实验证到的逻辑行为

43 项模拟断言包含：

- 原始 AppID `FWP_BYTE_BLOB_TYPE` 的内容改变、长度差异、空指针、0 长度、无数据的拒绝；比较完整字节而不是只比较指针或长度。
- `FWPM_FILTER_CONDITION0` 的 `fieldKey`、`matchType`、`conditionValue.type` 必须相同；IPv4 地址 `FWP_UINT32`、端口 `FWP_UINT16`、协议 `FWP_UINT8` 任一内容变动都会拒绝。
- 预期中两条件的**无序**匹配可以接受重排；删除条件、数量不相同、空集合、超过四条件、空条件数组必须拒绝。
- 对 FIX6 的三种两条件形态（AppID + 地址 / 端口 / 协议），实测“实际数组把原第二项换成第二个 AppID”的重复输入会拒绝；IPv6 单 AppID 形态单独测试。
- 恰好 65536 字节的 mock blob 可以比较，超过代码阈值的 65537 字节拒绝；独立数组末尾字节改变亦能拒绝。

### 一个实际发现的边界：双方同时重复则会通过

`StrictConditionsEqual` 的实现是“对每个预期项，找到一个尚未匹配的实际项”；它**不要求预期集合自身唯一**。因此当 *expected* 和 *actual* 都是 `[AppID, AppID]`，真实 FIX6 代码的比较结果是 **true**。A.7.8 的模拟程序把这一事实固定为一项回归证据：

`A78_LIMITATION_DUPLICATED_BOTH_SIDES_ACCEPTED`

这**不能**扩展为“现有 FIX6 四条过滤器会允许错误规则”：当前它们的 expected schema 分别是 `[AppID, Address]`、`[AppID, Port]`、`[AppID, Protocol]`、`[AppID]`，预期项本身不重复。因此对于这四条固定规则，这个边界尚未形成已发现的生产漏洞。但过去文档中的“拒绝所有重复条件”的表述**过于绝对**，今后改变 expected schema 之前应增加显式的双侧唯一性校验并单独验收。

## 3. GitHub Actions 结果

[Run 40611378661](https://github.com/KleeCat/claude-network-guard/actions/runs/40611378661) **SUCCESS**，日志包含：

- `Ran 15 tests`、`OK`、`A78_FIX6_EXTRACTOR_PYTHON_TESTS_PASSED`
- `A78_VERIFIED_UNMODIFIED_FIX6_SHA256=...`
- `A78_EXTRACTED_TWO_EXACT_STRICT_COMPARATORS_ONLY`
- `A78_MOCK_COMPARATOR_COMPILE_SUCCESS`
- `A78_REAL_FIX6_SYNTHETIC_CHECKS_PASSED=43`
- `A78_LIMITATION_DUPLICATED_BOTH_SIDES_ACCEPTED`
- `A78_MOCK_EXECUTABLE_ONLY_NO_WFP_OR_WINDOWS_WRITER`
- `A78_ALL_REPOSITORY_STATIC_GUARDRAILS_PASS`
- `A78_PRODUCTION_AUTHORIZED=False`

源码 SHA-256：
- 提取器：`E55D3ABF33D5F9995027444CCCE442EE5EA95939BC87C2C4CB1CFEB388A4C5F2`
- mock harness：`F164F7F7ECC3C30D6714F389D55008E923DBC26BC29949CF17A5F8354549311A`
- 提取器测试：`881B7FD8CDDA7181129F3F6BA2758574CFB7CCD378C166B0F6609EB4C371E08D`

[A.7.8 CI workflow](../.github/workflows/cng-v314-a78-fix6-comparator-offline.yml) 仅使用一次受限 push 启动模拟测试，随后立即恢复为**仅手动 `workflow_dispatch`**，保留根级 `permissions.contents=read`，无二进制上传。

## 4. 尚未验证及停机线

- 严格比较函数在真实 Windows BFE `FwpmFilterGetById0` 返回结构、指针所有权、字段规范化及过滤器仲裁中的行为仍无运行证据。
- 没有添加或运行任何实验 WFP 规则；已有 FIX5 五个 loopback 用例不等于非回环 IPv4、IPv6/TUN/WSL/真实 Claude 出口已受保护。
- 如要修改 FIX6 源码以加强重复项检查，应另行产生 SHA 固定的新候选，更新安全审查和 CI 编译记录；不得在 HOST 或原 `CNG-WFP-Lab` 自行运行。任何需要真实系统/Claude 变更的测试都需要先征得用户明确许可；涉及真实 Claude 先提醒正常退出并等待确认。

**最终结论：FIX6 的 AppID/地址/端口/协议/字段级比较能力已有强于“仅编译”的纯离线证据；真实过滤行为和生产安全仍 NO-GO。**
