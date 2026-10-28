# CNG v3.1.4 — A.7.11 Windows 真实管道/子进程 API 合成验收

**日期：** 2026-10-28（JST）  
**状态：** **20/20 Python 提取与安全测试 + 5/5 Windows 实际进程/管道合成测试通过；FIX8 完整 WFP 程序未运行，生产 NO-GO。**

## 1. 与上一轮仅编译验证的区别

[A.7.10 FIX8](A710-FIX8-BOUNDED-PROBE-CLEANUP-COMPILE-ONLY-2026-10-28.md) 修复了原来的“先等子进程结束、再读取管道”的潜在阻塞路径，也引入对子进程超时异常退出时的定向终止与检查。但之前只做了源码静态门禁和 Windows **compile-only**，没有运行进程生命周期代码，因此无法说明 `PeekNamedPipe`、`WaitForSingleObject`、`TerminateProcess` 在 Windows 上的实际结果。

本次新增 [固定来源的抽取器](a711_extract_fix8_windows_fixture.py)、[无 WFP C++ fixture](a711_synthetic_windows_pipe_fixture.cpp)、[20 项安全测试](test_a711_extract_fix8_windows_fixture.py) 和 [仅限 GitHub runner 的工作流](../.github/workflows/cng-v314-a711-fix8-windows-pipe-fixture.yml)：

- 校验**原始完整 FIX8 文件** SHA-256 `0DFE5750CED1AEC2AFE8A4270102FC94398D6D0C854489F6875095212836344E`，逐字提取原始的 `WfpError`、`ScopedHandle`、`ProbeResult`、`ScopedPinnedProbeTerminator` 与 `RunPinnedProbe`，不包含任何 Windows WFP writer 代码、头文件或链接库。
- 在 GitHub 的 **Windows Server 2022 托管 runner**中，用 MSVC 编译一个 disposable fixture。该 fixture 的子进程只能是通过 `GetModuleFileNameW` 获取的**同一个测试程序**，参数由测试代码固定设置，不会启动 Claude、真实代理或 WFP 实验二进制。
- 正式实验候选保持原始常量 `kProbeTimeoutMs=8000`，合成 fixture 为了缩短独立 CI 回归时间，仅注入 `kProbeTimeoutMs=3500`；**实际 `RunPinnedProbe` 函数体没有改动**。
- 先检查生成源码中不存在 `Fwpm`、`FWPM_`、`FWP_ACTION_`、`fwpmu.h` 等实验相关入口，再通过 `dumpbin /imports` 复核最终测试 EXE 不含 WFP/网络写入 API、包含预期 `CreateProcessW`、`PeekNamedPipe` 和 `TerminateProcess`。

## 2. 已在 Windows 实际通过的五项合成案例

| 场景 | Windows 实际观察 | 不可外推的结论 |
| --- | --- | --- |
| `NORMAL` | 测试子进程正常输出短文本，读取完全、捕获退出码 0 | 不证明真实代理通信成功 |
| `BURST_MORE_THAN_TYPICAL_PIPE_CAPACITY` | 连续写入 12,000 字节，读取端完整接收，无“先等子进程结束”的阻塞 | 不证明所有驱动/多线程/管道模式都不会阻塞 |
| `NONZERO_EXIT` | 退出码 7 被完整保留；不将它误写为成功 | 不证明 WFP 实际拦截成功 |
| `OUTPUT_OVER_CAP_REJECTED` | 输出超过 16 KiB 时拒绝；日志出现 `LAB_PINNED_PROBE_TERMINATION_CONFIRMED` | 不证明所有异常输出都可安全收尾 |
| `STALLED_CHILD_TERMINATED_AND_VERIFIED` | 同一个 fixture 的虚构子进程进入睡眠；超过 3.5 秒后报告 deadline，执行 scoped 终止，并通过 Windows PID 等待状态检查确认其已退出 | 不证明能处理进程树或任意僵死句柄 |

CI [run 40617958407](https://github.com/KleeCat/claude-network-guard/actions/runs/40617958407) **SUCCESS**：

- Ubuntu `Ran 20 tests`、`OK`、`A711_SOURCE_PIN_AND_FIXTURE_SAFETY_TESTS_PASSED`。
- Windows `A711_PINNED_UNMODIFIED_FIX8_SOURCE=0DFE...`、`A711_EXTRACTED_ONLY_PROCESS_AND_PIPE_HELPERS`、`A711_FIXTURE_PE_WFP_FREE_AND_WINDOWS_PIPE_API_PRESENT`。
- Windows `A711_TESTED_REAL_FIX8_PIPE_AND_CHILD_FUNCTIONS=5`、`A711_WINDOWS_FIX8_PROCESS_PIPE_SYNTHETIC_CASES_PASSED`，两处受控异常的日志均有 `LAB_PINNED_PROBE_TERMINATION_CONFIRMED`。
- `A711_NO_WFP_WRITER_OR_REAL_USER_PROCESS_EXECUTED`、`A711_PRODUCTION_AUTHORIZED=False`。**没有运行或上传任何 FIX8 Lab-enabled WFP EXE**。

早期 [run 40617888403](https://github.com/KleeCat/claude-network-guard/actions/runs/40617888403) 的 20/20 源码单测通过，但工作流里的一段安全否定参数说明触发了仓库对实验调用参数的保守静态拒绝，因而 Windows Job **SKIPPED**。随后去掉重复的字面参数检查、保留既有严格 WFP API 禁止与导入表扫描，第二轮通过全部步骤。工作流一次性 `push` 引导事件已在每次 CI 排队后移除，已恢复 `workflow_dispatch` 手动、`contents: read`。

## 3. 未解决的真实边界与下一步停机线

1. [微软 PeekNamedPipe 文档](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-peeknamedpipe) 提示：在**多线程应用的同步句柄**上，该调用本身也可能阻塞。因此即便 fixture 的 3.5 秒定时场景成功，也**不能保证实际 8 秒 deadline 对一切进程/管道调度可严格执行**。在高风险环境中，仍需独立线程/Job 或可取消异步管道设计的逐项验证。
2. 父子关系之外的**继承写端**，可能使原子进程结束后管道 EOF 仍不可见；当前终止 guard 仅作用于**直接创建的、经固定路径调用的测试子进程**，没有证明能自动清理所有后代。
3. FIX8 的哈希固定实验 probe 的路径检查与 `CreateProcessW` 之间仍存在潜在文件替换竞态（TOCTOU），本轮合成 fixture 不验证真实 `RequirePinnedProbeHash` 链路的安全性。
4. 所有五项 Windows 运行测试只涉及**GitHub 托管 runner 上的无网络、自启动虚构 EXE**；原 `CNG-WFP-Lab` 保持 Off、无交换机，未运行任何真实 WFP writer、未捕获分类事件、未验证 BFE 规则仲裁、实际代理或 Claude Desktop/Code/Cowork/WSL 的直连防护。**没有证据可以把这个 PASS 推广为生产已经 fail-closed**。

建议下一步继续纯离线模拟：严格审查进程后代继承写端、探针路径 TOCTOU 和多线程 `PeekNamedPipe` 无法抢占的风险；如必须改变真实 VM/HOST 或真实 Claude，先明确展示目标、影响、回滚和用户逐项授权。任何 Claude 的现实改动前先提醒用户正常退出并等待确认。

**结论：A.7.11 首次获得实际 Windows API 的五种合成行为证据，不是 WFP 或生产安全证据。PRODUCTION NO-GO。**
