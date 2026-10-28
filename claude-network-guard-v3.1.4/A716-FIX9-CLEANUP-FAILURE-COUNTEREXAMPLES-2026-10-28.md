# CNG A.7.16 — FIX9 清理失败反例与真实 Win32 API 拒绝验证

**日期：** 2026-10-28（JST）  
**状态：正式组合 CI completed/success；142 项 Python 检查通过；新 FIX9/FIX10 各 19 项 Windows 场景通过；旧模拟 fixture 的 13 项基线与 4 项故障回归通过。完整 FIX10 双模式仅编译及 PE 检查通过，未执行。生产仍 NO-GO。**  
**正式 CI：** [run 40624279883](https://github.com/KleeCat/claude-network-guard/actions/runs/40624279883)  
**测试提交：** `4fff7e1e30f1fa97710d78868e5bb400f82af1d8`  
**恢复仅手动触发提交：** `dbbe74e40e346f6f16972535c72186e16e94fe76`  
**关联修复：** [A.7.17 — FIX10 显式清理状态](A717-FIX10-EXPLICIT-CLEANUP-STATUS-2026-10-28.md)

## 1. 要补齐的证据与当前结论

[A.7.15](A715-FIX9-EXTRACTED-LIFECYCLE-WINDOWS-2026-10-28.md) 已验证固定 FIX9 helpers 的十三项 Windows 合成运行场景，但明确没有覆盖 `CloseHandle(Job)` 失败、`TerminateProcess` 失败及它们与初始化错误的叠加。本轮围绕这个缺口保留 FIX9 原始源码，增加六个故障场景，再用同一份测试模板对照 FIX10。

源码已经能够确认一个返回门槛缺口：FIX9 的 `ScopedPinnedJob` 析构在关闭 Job 失败时仅写入 `std::cerr`，`RunPinnedProbe` 正常路径没有检查清理结果。因此，如果直接子进程正常退出、输出管道也已关闭，Job 关闭失败并不会自行阻止函数返回成功。是否仍有后代存活，需要独立观测，不能仅从函数返回值或析构日志判断。

**实测结论：FIX9 正常返回缺口已在真实 Windows API 拒绝条件下复现。** 正式运行记录了 `A716_OBSERVED_RETURN_EXIT=0`，随后确认 `A716_FIX9_RETURNED_SUCCESS_WITH_LIVE_DESCENDANT`：直接子进程已退出，Job 关闭被拒绝，准确 Job 中的后代在独立救援前仍存活。同样的场景在 FIX10 中抛出显式清理异常，记录 `A717_FIX10_REFUSED_SUCCESS_WITH_LIVE_DESCENDANT`。其余五项新增场景也通过候选结果、独立资源状态与救援顺序检查。FIX10 的错误传播和返回门槛修复由 A.7.17 单独说明。

## 2. 旧模拟 fixture 的一次已确认失败

较早的 [run 40623963630](https://github.com/KleeCat/claude-network-guard/actions/runs/40623963630) **实际失败**。该次运行的源码检查、Windows 编译及 PE 导入检查已经成功，但程序启动后输出：

```text
A715_TEST_FAILED UNIQUE_FIXTURE_NAME_REQUIRED
```

原因是旧生成器基于 A.7.15 的已固定模板扩展，保留了要求自身路径包含 `CNG-A715-` 的名称守卫；工作流却把可执行文件命名为 `CNG-A716-fixture.exe`。守卫在 `ParentTests()` 的第一项运行场景之前拒绝执行。**这次失败不能计入任何基线场景或清理故障场景的运行通过记录，也不能用于宣称 FIX9 反例已经复现。**

本轮修正 [旧模拟生成器](a716_cleanup_failure_fixture.py) 的模板外围名称守卫：只允许一个精确匹配，将要求从 `CNG-A715-` 改为 `CNG-A716-`。原样提取的 FIX9 helper 字节保持不变；新增一项名称与工作流一致性回归后，[旧生成器测试](test_a716_cleanup_failure_fixture.py) 共 **14 项检查**，均纳入本轮正式 CI 的 142 项通过记录。

正式组合工作流已成功重跑旧 fixture 的十三项基线和四项模拟故障。旧四项分别为正常返回时 Job 关闭失败、管道滞留异常后的 Job 关闭失败、终止失败但 Job 关闭补救，以及终止与 Job 关闭同时失败。其 wrapper 直接返回 `FALSE` 并设置模拟错误码，在故障点不调用真实清理 API；这与下述实际调用 Windows API 并观察拒绝是不同证据层次。修正后的通过记录属于 run 40624279883，不能改写此前 run 40623963630 的失败历史。

## 3. 新模板、固定来源与真实失败方法

- [生成器](a716_extract_cleanup_fixture.py) 固定完整 FIX9 SHA-256：`E7F86FDDE7438BBC41D7CCC785F9EBEBF8990F43B4EB4C49B0999DBB534EC973`。
- 同一生成器固定完整 FIX10 SHA-256：`72A6B50AE64436B47BF6273C4F584F0D5820EC7B7637F5F6D5B33B8FC506CBDC`。
- [新测试模板](a716_cleanup_failure_windows_fixture.cpp) 单独固定 SHA-256：`86D525D282B9931F3B55DCF039C89326E44A3CE54F5181E5E6F8217CB2FBE385`。
- 四段源文本逐字提取：探针期限常量、`WfpError`、`ScopedHandle`，以及 `ProbeResult` 至 `PrintProbeOutput` 之前的完整 helper 段。保留原始 **8000 ms** 期限；这一数值不等于包括系统调用与清理在内的函数总耗时保证。
- 七个宏只包围这些 helpers，测试观察与救援代码位于宏范围之外。所有被启动的程序均为临时 fixture 自身，参数只选择固定合成模式。生成器拒绝 WFP、网络、任意动态加载、全局进程终止等越界内容，并固定进程创建和句柄复制位置。

### 3.1 Job 关闭失败：由 Windows 保护位真实拒绝

测试创建准确的、未命名且不可继承的 Job 句柄后，通过 `SetHandleInformation` 设置 `HANDLE_FLAG_PROTECT_FROM_CLOSE`，并读回确认该位。候选 helper 调用 `CloseHandle` 时，wrapper 仍调用真实 `::CloseHandle`，立即保存其返回值和失败码；随后断言关闭尝试恰好一次、没有关闭成功、保护位仍在。本轮实际关闭拒绝码为 `0x6`，FIX10 日志明确输出 `JOB_CLOSE_UNCONFIRMED_0x6`；句柄仍受保护由独立读回确认，不能只凭错误码推断句柄寿命。

微软的 [SetHandleInformation 文档](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-sethandleinformation) 明确支持 Job 句柄，并说明设置该保护位后 `CloseHandle` 不会关闭该句柄。测试救援能够清除自己设置的保护位，是这个已知注入原因的特定性质；[CloseHandle 的一般约定](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-closehandle) 没有保证任意失败之后原数值句柄都仍可安全重试。本报告不据此建议生产代码在未知关闭失败后盲目再次关闭。

### 3.2 直接终止失败：用缩权进程句柄调用真实 API

测试保留自身 `CreateProcessW` 返回的准确子进程句柄。需要拒绝终止时，只复制该进程句柄并请求 `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION` 权限，不使用 `DUPLICATE_SAME_ACCESS`，也不包含 `PROCESS_TERMINATE`；随后对这个缩权句柄调用真实 `::TerminateProcess`。实际断言确认每个对应场景的真实拒绝发生一次，错误码为 `ERROR_ACCESS_DENIED`（`0x5`），并在关闭临时句柄前保存错误码。

这遵循 [TerminateProcess 的权限要求](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-terminateprocess)。它验证 helper 在一次受控、真实 API 拒绝下的行为，不能外推为原始完整权限句柄在正常环境中必然失败，也不是修改用户进程 ACL。Job 分配失败及 Job 配置失败仍通过返回错误的 wrapper 触发；组合场景中的清理拒绝才由上述真实 API 调用产生。

## 4. 六项新增场景的实测结果

**六项场景均在 FIX9 与 FIX10 变体中完成并通过断言。** 两种变体各有十九个唯一 case，场景集合完全相同；表中的存活或退出观察全部发生在 fixture 独立救援之前。

| # | 新增场景 | FIX9 实测表现 | 独立资源观测 | FIX10 实测表现 |
| --- | --- | --- | --- | --- |
| 1 | 正常输出路径，受保护 Job 拒绝关闭 | `RunPinnedProbe` 仍返回退出码 0、空输出；析构只记录 Job 关闭失败 | 直接子进程已退出；准确 Job 中已确认的后代仍存活；无关 control 保持运行 | 抛出清理异常，包含 `DIRECT_EXIT_CONFIRMED` 与 `JOB_CLOSE_UNCONFIRMED_0x6`，拒绝成功返回 |
| 2 | 后代持有输出管道，随后受保护 Job 拒绝关闭 | 原管道滞留异常仍可见，关闭失败只有诊断 | 直接子进程已退出，后代仍存活，control 不受影响 | 保留并嵌套原管道异常，同时传播 Job 关闭未确认 |
| 3 | 运行中子进程超时，直接终止被拒绝，Job 关闭成功 | 原超时异常与终止失败诊断；Job 关闭补救已分配成员 | 候选返回控制权后，准确直接子进程句柄在等待内 signaled | 保留主异常与 `TERMINATE_REQUEST_FAILED_0x5`，同时报告 `LAB_DIRECT_EXIT_CONFIRMED_JOB_CLOSE_REQUESTED_WITH_API_ERRORS` 和 `DIRECT_EXIT_CONFIRMED` |
| 4 | Job 分配失败，随后直接终止被拒绝 | 原分配异常与终止失败诊断 | 子进程没有进入此次 Job，仍处于暂停状态；从未真正恢复，没有入口 marker；关闭空 Job 未补救它 | 报告 `LAB_PINNED_PROBE_TERMINATION_UNCONFIRMED wait=0x102`、`TERMINATE_REQUEST_FAILED_0x5`，并保留嵌套主异常 |
| 5 | 运行中子进程超时，直接终止和 Job 关闭都被拒绝 | 原超时异常；清理错误停留在诊断中 | 准确直接子进程仍存活；Job 句柄仍受保护；control 保持运行 | 同时传播终止拒绝 `0x5`、Job 关闭拒绝 `0x6` 与直接退出未确认，并保留嵌套超时异常 |
| 6 | Job 配置失败，随后受保护 Job 拒绝关闭 | 原配置异常可见；构造失败路径忽略关闭失败的返回值 | 没有尝试创建子进程，准确 Job 句柄仍存在且受保护 | 显式初始化失败仍进入清理状态汇总，报告 `DIRECT_CHILD_NOT_CREATED` 与 `JOB_CLOSE_UNCONFIRMED_0x6`，并嵌套配置异常 |

每种变体另重跑并通过 A.7.15 的十三项基线，涵盖输出与退出码、输出上限、超时、后代持有或不持有管道，以及创建、配置、分配和恢复失败。FIX9 原始 helper 没有因这些反例测试而修改。

## 5. 如何区分候选结果与测试救援

直接子进程用创建时返回的准确进程句柄副本持续观测。后代则在候选关闭 Job 之前，通过已完成写入的 marker 获得只含查询与同步权限的句柄，同时核对程序映像、不是当前或直接子进程、仍在运行，以及属于此次准确 Job。随后始终等待同一个进程对象，避免清理后再凭 PID 打开产生的竞态。

测试**不复制 Job 句柄**。[Job Objects 文档](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) 对 kill-on-close 的条件是最后一个 Job 句柄关闭；保留额外 Job 副本会改变被测行为。新模板中的两处 `DuplicateHandle` 都用于进程句柄，分别服务于独立观察和缩权终止拒绝。

`InvokeObserved()` 分别保存函数是否返回、返回值、异常文本、`exception_ptr` 和析构诊断。FIX10 有主异常的组合路径必须通过实际的嵌套异常检查，不能仅凭外层字符串包含主异常文字视为保留成功。候选的资源状态、关闭次数、真实终止拒绝次数、子进程及后代存活、无关 control 保持运行，全部在 `RescueAfterAssertions()` 之前断言。

独立救援只处理本测试持有的准确句柄：清除自己添加的 Job 保护位、关闭同一 Job，必要时终止自己创建的直接子进程，并等待退出。每个相关等待都保留有效进程句柄；不在等待中关闭句柄。`TerminateProcess` 对其他进程的调用具有异步语义，因此一次请求成功不代替退出确认；Job 关闭后的额外终止请求即使失败，也会先完成有界等待，再决定是否确认退出。依据为 [TerminateProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-terminateprocess) 与 [WaitForSingleObject](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject) 的官方约定。

救援完成有独立输出，不回写候选结果。无关 control 先被确认没有受候选或 Job 救援影响，再通过 fixture 自己的句柄终止并等待；不能把 control 的最终退出称为自然退出，也不能用 fixture 的最终补救证明 FIX9 已自行清理成功。

## 6. 组合 CI 实测证据与计数口径

[正式组合工作流](../.github/workflows/cng-v314-a716-a717-cleanup-failure-validation.yml) 的 [run 40624279883](https://github.com/KleeCat/claude-network-guard/actions/runs/40624279883) 已完成，API 状态为 `completed`、结论为 `success`，head 为 `4fff7e1e30f1fa97710d78868e5bb400f82af1d8`。API 最后更新时间为 `2026-10-28T03:04:09Z`，对应 **2026-10-28 12:04:09 JST**。Ubuntu 与 Windows 两个 job 的完整日志已读取并完成结构化核对。

| 层次 | 核对内容 | 实测结果 |
| --- | --- | --- |
| 源码与仓库检查 | 新旧生成器、FIX10 差异、A.7.15/A.7.14 来源检查、仓库安全门控 | Ubuntu `Ran 142 tests` / `OK`；Windows 重复运行其中 30 项，`Ran 30 tests` / `OK` |
| 三个 fixture 编译与 PE | 新 FIX9、新 FIX10、旧模拟 fixture 均使用 MSVC `/W4 /WX`；检查预期导入并拒绝 WFP 或网络导入 | 三者全部通过 |
| 新 fixture 的 FIX9 运行 | 十三项基线 + 六项新场景；唯一 case 数量；独立救援边界 | 19 个唯一 case 全部通过；六次救援确认；正常返回后代仍存活的反例成立 |
| 新 fixture 的 FIX10 运行 | 与 FIX9 完全相同的十九项场景；错误传播与成功返回门槛 | 19 个唯一 case 全部通过；六次救援确认；拒绝成功返回及嵌套主异常检查通过 |
| 旧模拟 fixture 回归 | 名称守卫修正后实际进入十三项基线与四项模拟故障 | 13 个 `A715_CASE_PASSED`、四个独立故障标记及总数 4 均通过 |
| 完整 FIX10 | 默认模式与实验门控模式仅编译、检查 PE | 双模式编译及 PE 检查通过；两个完整可执行文件均未执行 |
| 上传产物 | CI artifacts 列表 | `total_count=0`，没有上传可执行产物 |

新模板定义 **19 个场景：13 项沿用基线 + 6 项新增故障**。FIX9 与 FIX10 合计完成 **38 次场景执行**，并非 38 个独立新用例；两个变体的场景集合完全相同，各有六次 `A716_FIXTURE_RESCUE_CONFIRMED_AFTER_CANDIDATE_ASSERTIONS`，总计十二次。旧模板的 **13 + 4 = 17 次**执行还包括重复基线和已有的模拟故障。本轮 38 + 17 = 55 只能称为场景执行次数，**不能写成 55 个独立新增用例或 55 项真实 API 拒绝测试**。Windows 的 30 项 Python 检查是重复子集，也不能在 142 项之外再计作独立新增测试。

### 6.1 正常返回缺口的真实日志

FIX9 实际返回与独立反例标记：

```text
A716_OBSERVED_RETURN_EXIT=0
A716_FIX9_RETURNED_SUCCESS_WITH_LIVE_DESCENDANT
```

FIX10 在相同场景的实际异常与拒绝成功标记：

```text
A716_OBSERVED_EXCEPTION LAB_ONLY: probe completed but cleanup failed; LAB_CLEANUP_UNCONFIRMED DIRECT_EXIT_CONFIRMED JOB_CLOSE_UNCONFIRMED_0x6 DESCENDANT_EXIT_NOT_INDEPENDENTLY_VERIFIED
A717_FIX10_REFUSED_SUCCESS_WITH_LIVE_DESCENDANT
```

这里 `DIRECT_EXIT_CONFIRMED` 只说明直接子进程退出已经确认；关闭失败和后代独立验证状态仍分别列出。后代在救援前确实存活，是 fixture 的准确进程句柄观测所得，不是由上述错误字符串单独推断。

旧模拟 fixture 的四项标记与完成记录也实际出现：

```text
A716_EXPECTED_NEGATIVE_SUCCESS_RETURN_JOB_CLOSE_FAILED_DESCENDANT_SURVIVED
A716_EXPECTED_NEGATIVE_ERROR_PATH_JOB_CLOSE_FAILED_DESCENDANT_SURVIVED
A716_TERMINATE_FAILURE_JOB_CLOSE_FALLBACK_CONFIRMED
A716_EXPECTED_NEGATIVE_DOUBLE_FAILURE_LEFT_CHILD_RUNNING
A716_FOUR_INJECTION_CASES_VERIFIED=4
A716_LEGACY_THIRTEEN_BASELINES_PLUS_FOUR_SIMULATED_FAULTS_PASSED
```

### 6.2 实际生成 C++ 的 SHA-256

| 运行对象 | CI 记录的生成文件 SHA-256 |
| --- | --- |
| 新模板 / FIX9 helpers | `163DE7AB79E8647D91181518A304EA2BB619C7EF6A512CE17E2191D91006EC55` |
| 新模板 / FIX10 helpers | `77AAC830E304D2846A007CE3E44B89B43BE42182FB3B70349FA751FC5EB1B915` |
| 修正名称守卫后的旧模拟 fixture | `7FA2F4F38B352CC5C509B2B676E144541AA56FE3A40A887CA17FF4CA82F314D5` |

临时的精确工作流路径 push 触发器已由提交 `dbbe74e40e346f6f16972535c72186e16e94fe76` 移除。恢复后本地 preflight 通过，全仓库 **30 个工作流**均为仅手动触发与只读权限；本工作流保留 `workflow_dispatch`、`contents: read` 和不保留 checkout 凭据的设置。该状态与测试提交是两个不同的仓库快照，恢复提交不是本次 CI 实际测试提交。

## 7. FIX9 的限制与生产结论

本轮已确认的 Windows 反例说明这些固定 helpers 在受控失败条件下的表现。正常返回不能替代 Job 关闭结果和后代退出观测；只有析构日志的失败通道不足以让调用者可靠拒绝成功。因此 FIX9 不应因 A.7.15 的正常清理场景通过而获得生产可用结论。FIX10 的显式清理状态传播与对应返回门槛已经通过本轮合成场景验证，详见 A.7.17；这仍不等于完整实验或生产验收。

以下边界仍然存在：

1. 新 fixture 只运行 WFP-free 的自启动测试程序。完整 FIX9 本轮未运行；完整 FIX10 双模式编译与 PE 检查已经通过，两个完整程序均未执行，未授权完整 WFP 执行。
2. 真实 API 拒绝有明确注入条件，不覆盖所有资源耗尽、句柄失效、等待失败、权限变化、内存分配失败及其组合。
3. 直接子进程 signaled 与成功关闭 Job 是不同证据，不能自动提升为所有后代的独立退出确认。默认 Job 后代关系适用于文档所述 `CreateProcess` 路径，不能推广到所有系统服务创建方式或复杂嵌套 Job。
4. 原外层探针哈希与进程创建之间的 TOCTOU、同步管道操作的耗时边界，以及真实 WFP 对象读回、Filter ID 命中归因、IPv6/Fake-IP/WSL/代理出口和故障恢复，均不由本轮 fixture 解决。
5. 本轮工作范围是仓库及 GitHub 临时 runner。没有为用户真实 Claude、Clash/Mihomo、WSL、宿主防火墙、网络配置或原实验 VM 安排变更。真实 Claude 的变更前仍须先通知用户正常退出并等待确认。

**FIX9 的清理错误正常返回反例已复现，FIX10 的相应错误传播已在固定合成场景中通过验证；完整 WFP 与生产验收仍未完成，生产仍 NO-GO。**

## 8. 官方资料

- [SetHandleInformation：支持的对象类型、保护关闭标志及清除掩码](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-sethandleinformation)
- [CloseHandle：失败返回、错误码、通常每个已打开句柄关闭一次，以及关闭进程句柄不等于终止进程](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-closehandle)
- [TerminateProcess：PROCESS_TERMINATE 权限、异步终止与退出后的拒绝](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-terminateprocess)
- [WaitForSingleObject：signaled、超时、失败与等待期间关闭句柄的未定义行为](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject)
- [Job Objects：最后句柄关闭、默认后代成员关系和相关限制](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
