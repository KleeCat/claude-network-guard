# CNG A.7.17 — FIX10 显式清理结果与成功返回门槛

**日期：** 2026-10-28（JST）  
**状态：** **142/142 Python 检查、FIX9/FIX10 各 19/19 Windows 对照场景、旧模拟 fixture 的 13+4 项回归均通过；完整 FIX10 两种配置仅编译与 PE 检查通过，未运行。生产 NO-GO。**  
**CI：** [run 40624279883](https://github.com/KleeCat/claude-network-guard/actions/runs/40624279883)  
**测试提交：** `4fff7e1e30f1fa97710d78868e5bb400f82af1d8`  
**恢复手动触发提交：** `dbbe74e40e346f6f16972535c72186e16e94fe76`

## 1. 要修复的具体问题

[A.7.15](A715-FIX9-EXTRACTED-LIFECYCLE-WINDOWS-2026-10-28.md) 验证了 FIX9 在清理 API 正常工作的情况下能处理直接子进程与受控后代。[A.7.16](A716-FIX9-CLEANUP-FAILURE-COUNTEREXAMPLES-2026-10-28.md) 进一步针对 Job 关闭和直接终止本身失败建立对照。

FIX9 的正常路径先形成 `ProbeResult`，随后析构 `ScopedPinnedJob`。如果此时关闭 Job 失败，析构只写错误日志，函数仍可返回 exit 0；调用方没有结构化失败可用。构造 Job 后的配置失败路径也可能丢掉紧随其后的关闭错误。直接终止失败是否最终留下活动 child，必须结合 Job 是否成功关闭以及准确进程句柄的退出状态判断，不能仅凭 `TerminateProcess` 的返回值推断。

独立候选 [FIX10](wfp_lab/CNG-WfpLab-FIX10-ExplicitCleanupStatus-NotRun.cpp) 把清理移到返回前的显式路径，并把无法确认的结果送入异常处理层。**修复目标是阻止错误的成功报告、保存可用的错误证据；它无法保证被操作系统拒绝的清理请求已经执行成功。**

## 2. 最小变更与错误传播

FIX10 的正常和异常路径均按以下顺序处理，且始终保留准确直接子进程句柄到最后一次等待结束：

1. `RequestStopOnce()` 观察直接 child；若仍运行，尝试一次准确句柄终止，并立即保存错误码。
2. `CloseOnce()` 尝试关闭本次专属 Job，使 Job 清理仍有机会补救直接终止失败；调用前解除成员持有状态，避免析构再次盲目关闭同一个数值句柄。
3. `ConfirmExitOnce()` 必要时等待准确直接 child 最多 5000 ms；只有 `WAIT_OBJECT_0` 才视为退出已确认。
4. `PinnedCleanupHasErrors()` 检查退出确认、Job 关闭结果、终止错误和等待错误。正常工作已经完成也不能跳过这一返回门槛。

Job 改为默认构造后显式 `Initialize()`。因此创建成功、配置失败时对象仍完整存在，统一 catch 能清理并报告，而非依赖一个未完成构造的对象执行析构。

已有主异常且清理也出错时，普通错误消息包含两部分，`std::throw_with_nested` 另外保留原异常对象；无清理错误时原样 `throw;`。析构仅保留不抛异常的兜底，不承担成功状态的唯一判断。

在内存正常可用的已测场景中，主异常和清理状态都可见。诊断构造仍使用 `std::string`、`ostringstream`、`runtime_error`；内存耗尽时的无分配诊断和原异常保留不在本轮覆盖内，不承诺任意条件下都能输出完整双重错误。

## 3. 状态文本的含义

| 输出 | 允许得出的结论 | 不能据此得出的结论 |
| --- | --- | --- |
| `LAB_CLEANUP_UNCONFIRMED` | 本次有关键清理结果无法确认 | 不自动等于每个进程都还活着 |
| `LAB_DIRECT_EXIT_CONFIRMED_JOB_CLOSE_REQUESTED_WITH_API_ERRORS` | 准确直接 child 已退出，Job 关闭调用成功，同时仍保留其他 API 错误 | 不是整个进程树已逐一等待确认 |
| `TERMINATE_REQUEST_FAILED_0x…` | 终止请求返回失败及其原始错误码 | 不单独证明 Job 补救也失败 |
| `JOB_CLOSE_UNCONFIRMED_0x…` | 本次 Job 关闭未成功，错误码被保存 | 不允许针对任意失败盲目重试同一个数值句柄 |
| `LAB_PINNED_PROBE_TERMINATION_UNCONFIRMED` | 准确直接 child 未取得退出确认 | 不能伪装为已经终止 |
| `DESCENDANT_EXIT_NOT_INDEPENDENTLY_VERIFIED` | FIX10 本体没有逐一等待所有后代 | fixture 的后代观测不应被算成候选自身能力 |

从现有调用关系看，`RunPinnedProbe` 抛出的清理异常会阻止调用方把返回值计入该次成功匹配。完整 WFP 调用链仍未执行，本轮只实际验证其逐字抽取的生命周期函数。

## 4. 同一测试程序比较两版函数

[生成器](a716_extract_cleanup_fixture.py) 只接受固定 FIX9/FIX10 两个选项；两个版本使用同一个单独固定哈希的 [Windows fixture](a716_cleanup_failure_windows_fixture.cpp)。四个源码区域逐字抽取，保留原始 8000 ms 探针期限；只在抽取函数周围定义七个观察/注入 wrapper。没有生成完整 WFP 入口，也没有通过任意路径选择可执行目标。

每个版本执行相同 **19 个场景：13 个 A.7.15 基线 + 6 个清理失败组合**。两个版本合计 38 次场景执行，并非 38 个不同的新场景。以下对照结果均已在本轮 CI 实际确认：

| 新场景 | FIX9 实际对照结果 | FIX10 已验证结果 |
| --- | --- | --- |
| 输出完成，后代仍活动，Job 拒绝关闭 | 返回 exit 0，关闭错误只在诊断中，后代仍活 | 拒绝正常返回，报告 Job 关闭未确认；不声称后代已结束 |
| 后代持有 stdout，随后 Job 拒绝关闭 | 原 pipe-linger 异常，后代仍活 | 同时保留 pipe-linger 主异常和 Job 错误，实际验证嵌套原异常 |
| 超时，直接终止被拒绝，Job 成功关闭 | 超时及终止失败诊断，child 最终可被 Job 清理 | 保留超时及终止 API 错误，同时准确报告直接退出已确认 |
| 加入 Job 失败且直接终止被拒绝 | 未恢复运行的 child 仍活，关闭空 Job 无法补救 | 保留 Assign 主异常，明确直接退出未确认 |
| 超时，直接终止和 Job 关闭均失败 | child 在独立救援前仍活 | 同时报告主超时、终止错误、Job 错误和直接退出未确认 |
| Job 配置和随后关闭均失败 | 配置异常，未创建 child，关闭错误未传播给调用方 | 保留配置主异常和关闭错误，未创建 child |

真实 Job 关闭失败由 fixture 在自己准确的 Job 句柄上设置 `HANDLE_FLAG_PROTECT_FROM_CLOSE` 获得。真实终止失败来自准确 child 的受限 PROCESS 句柄：复制时只保留查询/同步权限，再调用真实 `TerminateProcess`。只有创建、配置、分配、恢复等前置故障仍用测试 wrapper 返回指定错误。

两处 `DuplicateHandle` 均为 PROCESS 句柄，不复制 Job。独立后代观察先核对测试程序映像、准确 Job 成员关系和存活状态，再保留只读进程句柄。所有候选结果、活动状态、一次关闭计数及无关对照断言，都在 fixture 自身救援之前完成。

救援只清除 fixture 自己设置的准确 Job 保护标志，并核验自己创建的进程退出。关闭 Job 可启动异步退出，因此救援不能用两次零等待夹一次终止请求来判失败；本轮已修为始终进行最终有界等待，以准确进程句柄 signaled 为依据。无关自启动 control 在候选清理与救援之后均先确认继续运行，再由 fixture 使用自己的句柄收尾。

## 5. 源码与生成物身份

| 内容 | SHA-256 |
| --- | --- |
| 保持不变的 FIX9 完整源码 | `E7F86FDDE7438BBC41D7CCC785F9EBEBF8990F43B4EB4C49B0999DBB534EC973` |
| FIX10 完整源码 | `72A6B50AE64436B47BF6273C4F584F0D5820EC7B7637F5F6D5B33B8FC506CBDC` |
| 公共 Windows fixture | `86D525D282B9931F3B55DCF039C89326E44A3CE54F5181E5E6F8217CB2FBE385` |
| 实际生成 FIX9 helper fixture | `163DE7AB79E8647D91181518A304EA2BB619C7EF6A512CE17E2191D91006EC55` |
| 实际生成 FIX10 helper fixture | `77AAC830E304D2846A007CE3E44B89B43BE42182FB3B70349FA751FC5EB1B915` |

[源码差异审计](a717_fix10_cleanup_status_audit.py) 固定两份完整源码；生命周期区域之外只允许 FIX9→FIX10 版本文字和 `<exception>` 头文件差异。WFP 条件、探针身份和哈希、原始超时常量、VM/适配器/手动确认门槛均保持原约束。原 FIX5–FIX9 源码与 A.7.15 fixture 没有修改。

## 6. CI 与仓库核验

[run 40624279883](https://github.com/KleeCat/claude-network-guard/actions/runs/40624279883) 的两个 job 均为 `success`，运行 API 最终更新时间为 **2026-10-28 12:04:09 JST**（`2026-10-28T03:04:09Z`）。已读取完整 Ubuntu 和 Windows 日志，并逐项计数、核对实际错误文本及生成文件哈希。

| 验证层 | 已读取的实际结果 |
| --- | --- |
| Ubuntu 来源、差异及仓库检查 | `Ran 142 tests` / `OK`；A.7.14、A.7.17 差异审计通过 |
| Windows 来源重复检查 | `Ran 30 tests` / `OK` |
| FIX9 新 fixture | 19 个唯一 case；六次独立救援确认；错误成功返回反例出现 |
| FIX10 新 fixture | 同一组 19 个唯一 case；六次独立救援确认；拒绝错误成功并保留异常 |
| 旧模拟 fixture | 13 个基线 case 与四项独立故障标记全部出现；名称守卫修复有效 |
| 三个 fixture 编译和 PE | MSVC `/W4 /WX` 全部通过；均无 WFP 或网络导入 |
| 完整 FIX10 | READ_ONLY 与实验门控配置编译、导入检查通过；两个 EXE 均未执行 |
| 本次 CI artifacts | API 返回 `total_count=0`；没有上传二进制产物 |

关键实测输出如下。两版的差异发生在 fixture 独立救援之前：

```text
A716_OBSERVED_RETURN_EXIT=0
A716_FIX9_RETURNED_SUCCESS_WITH_LIVE_DESCENDANT
A716_NINETEEN_WINDOWS_CASES_CONFIRMED fix9
A716_OBSERVED_EXCEPTION LAB_ONLY: probe completed but cleanup failed; LAB_CLEANUP_UNCONFIRMED DIRECT_EXIT_CONFIRMED JOB_CLOSE_UNCONFIRMED_0x6 DESCENDANT_EXIT_NOT_INDEPENDENTLY_VERIFIED
A717_FIX10_REFUSED_SUCCESS_WITH_LIVE_DESCENDANT
A716_NINETEEN_WINDOWS_CASES_CONFIRMED fix10
A716_LEGACY_THIRTEEN_BASELINES_PLUS_FOUR_SIMULATED_FAULTS_PASSED
A717_FIX10_TWO_WINDOWS_MODES_COMPILED_ONLY
A717_READONLY_NO_WFP_OR_JOB_IMPORTS
A717_FIX10_GATED_PE_CHECKED_NOT_EXECUTED
A717_NO_WFP_BINARY_UPLOADED_OR_RUN
```

受保护 Job 的实际关闭失败码为 `0x6`，缩权句柄终止拒绝为 `0x5`；失败后仍活动的直接子进程等待返回 `0x102`。这些是本轮准确观测，不假设所有环境或所有清理失败都使用相同错误码。Job 成功补救场景实际输出 `LAB_DIRECT_EXIT_CONFIRMED_JOB_CLOSE_REQUESTED_WITH_API_ERRORS`，并包含原超时、`TERMINATE_REQUEST_FAILED_0x5` 与 `DIRECT_EXIT_CONFIRMED`；分配失败、双重清理失败和配置失败的主异常也均按场景保留。

本轮 Python 组合的 142 项分布为：18 项新 fixture 提取/输出检查、12 项 FIX10 差异审计、14 项旧 A.7.16 模拟 fixture 回归、17 项 A.7.15、20 项 A.7.14，以及 61 项仓库安全门控。Windows 生成前另外重复 30 项新 fixture/差异测试；这些重复执行不能再算成新增测试。

三个实际执行程序均为 WFP-free 自启动 fixture；运行前检查 PE 导入，不允许 WFP 或网络库。完整 FIX10 的 READ_ONLY 与实验门控配置只编译和检查导入表：默认构建不得导入 WFP/Job 操作，实验门控构建必须存在预期 Job/WFP 导入。**两个完整候选 EXE 都不执行、不上传。**

临时触发器仅匹配本次工作流自己的文件路径，CI 排队后立即恢复 `workflow_dispatch`；已读回核对手动版内容。权限仍为 `contents: read`，checkout 不保留凭据。本地全部 30 个工作流通过仓库门控检查。

## 7. 结果边界与后续缺口

- 受控故障可证明错误传播和返回门槛；不能证明这些故障会在用户实际环境发生，也不能把测试救援算成 FIX10 的自行恢复能力。
- FIX10 没有逐一确认所有后代退出；Job 关闭成功是该机制的请求结果，独立 fixture 才观察到指定合成后代的实际结果。
- 本轮没有枚举所有 `WaitForSingleObject` 失败、非标准异常、内存耗尽、嵌套 Job、额外挂起计数及经其他系统服务创建的进程情形。
- 原始 8000 ms 常量加有限清理等待不构成整个函数的绝对八秒承诺；同步 `PeekNamedPipe` 阻塞边界仍未解决。
- 探针哈希检查与创建进程间的 TOCTOU、真实 WFP 对象逐值读回与 Filter ID 归因、IPv6/Fake-IP/WSL/实际代理出口及系统级恢复，仍需独立验收。

本轮未访问或启动原实验 VM，未修改用户真实 Claude、Clash/Mihomo、WSL、宿主防火墙或网络。原 VM 的实际当前状态未在本轮重新查询。任何真实 Claude 变更前仍先通知用户正常退出并等待确认；真实隔离 WFP 实验继续要求事先明确范围与恢复路径。**生产结论仍为 NO-GO。**

## 8. 官方 API 依据

- [CloseHandle：成功/失败返回及一次性关闭原则](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-closehandle)
- [SetHandleInformation：Job 句柄与 HANDLE_FLAG_PROTECT_FROM_CLOSE](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-sethandleinformation)
- [TerminateProcess：所需权限、异步退出及准确进程句柄等待](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-terminateprocess)
- [WaitForSingleObject：signaled、timeout、failure 与句柄寿命](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject)
- [Job Objects：成员关系和最后一个 Job 句柄关闭](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
