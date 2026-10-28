# CNG v3.1.4 — A.7.10 FIX8 子进程有界输出与清理路径加固

**日期：** 2026-10-28（JST）  
**结果：** **76/76 纯离线 Python 回归测试通过；Windows 两种 FIX8 配置编译与导入表检查通过；完整 Windows FIX8 从未运行；生产 NO-GO。**

> **后续独立验证（A.7.11）：** [Windows 实际管道/子进程的 5/5 合成测试](A711-WINDOWS-PIPE-LIFECYCLE-ISOLATED-FIXTURE-2026-10-28.md) 已成功，另有 20/20 源码/fixture 安全测试。它运行的是从本 FIX8 原源码提取函数组装出的**无 WFP 临时测试 EXE**，不是完整 FIX8/WFP writer。故下文“尚未运行 Windows 行为测试”指**本 A.7.10 当次验收**，不再代表当前最新验证状态；多线程同步 `PeekNamedPipe` 可能阻塞、后代进程写端与 Probe TOCTOU 尚未解决，生产仍 NO-GO。

## 1. 上一版的剩余风险

在 [FIX7 严格条件读回候选](wfp_lab/CNG-WfpLab-FIX7-UniqueFieldReadback-NotRun.cpp) 的 `RunPinnedProbe` 静态审查发现以下异常路径缺口（**仅由源代码推断，并非真实 Windows 重现**）：

1. 先执行 `WaitForSingleObject(child, 8000)`，等待子进程完全结束后才从匿名管道 `ReadFile`。如果子进程写输出时管道已满，就可能形成**子进程等待读端、父进程等待子进程退出**的双向阻塞，直到探针超时。
2. 即使子进程已退出，父进程后续的阻塞 `ReadFile` 仍可能等待意外保留的写端（例如继承的句柄），而这段读取**不受前面的 8 秒超时覆盖**。
3. 遇到等待失败或其它异常时仅由 `ScopedHandle` 关闭**进程句柄**，不能把这等同于**实际终止子进程**；原超时分支中对 `TerminateProcess` 和额外等待的返回状态也未充分检查，可能误用“已终止”的措辞。

这些问题影响未来实验中临时子进程与动态 WFP session 的**退出与恢复可信性**，不构成对生产 HOST 已发生问题的证明。

## 2. 独立 FIX8 候选：仅变更受限函数区

原 [FIX7](wfp_lab/CNG-WfpLab-FIX7-UniqueFieldReadback-NotRun.cpp) **完全不修改**，SHA-256 固定为 `169F55141148031B90720D0779C019C46512649FD195722F495BFCE225D4EAB8`。

新增 [FIX8 候选源文件](wfp_lab/CNG-WfpLab-FIX8-BoundedProbeCleanup-NotRun.cpp)，SHA-256：`0DFE5750CED1AEC2AFE8A4270102FC94398D6D0C854489F6875095212836344E`。

FIX8 延续 FIX7 的四条仅作用于哈希固定 `CNG-LabProbe.exe` 的动态 WFP 过滤器、严格 AppID 条件读回、原有人工确认、仅在已确认隔离 Hyper-V GUEST 才能运行实验的编译门控、预先检查无非回环活动适配器、默认 READ_ONLY 和动态 session 析构清理。未修改这些既有安全条件，也未增加任何新的 WFP 写入行为。

仅在原 `RunPinnedProbe` 位置加入以下受限代码：

- `ScopedPinnedProbeTerminator`：只持有当前 `CreateProcessW` 返回的 **哈希固定实验探针**进程句柄。在当前函数异常退出时，若它仍运行，**尝试** `TerminateProcess` 并在最多约 5 秒内检查退出；如果 API 失败或终止状态不明，明确输出失败/未确认警告，**不虚报成功终止**。此功能不能用来停止真实 Claude 或其它用户进程。
- 在同一个循环中使用 `PeekNamedPipe` 读取已到达的输出数据，并用非阻塞 `WaitForSingleObject(child,0)` 检查进程状态；**不再先等子进程完成才开始读取**。管道输出仍保留 16 KiB 上限。
- 读取循环同时要求 **子进程结束与管道写端关闭**；若任一条件未满足，经过 8 秒的模拟设计时限后抛出异常，使进程清理和 WFP 动态会话关闭进入错误路径，避免无期限等待继承的管道句柄。
- 不变更原外层 `kMaxActiveMs=60000`、固定 Probe SHA、USER/VM 隔离与 `FWPM_SESSION_FLAG_DYNAMIC` 安全标记。

**重要限制：** Windows 上 `PeekNamedPipe`、进程句柄终止和动态 session 释放的实际行为**尚未执行验证**。新的清理析构函数只能尝试终止进程，终止失败时无法承诺进程绝对不存在。源码中探针哈希检查与按路径创建进程之间仍有潜在 TOCTOU 窗口；本轮没有宣称它被关闭，也没有对外部连接、服务启动/BFE、驱动失效后的持久阻断作出证明。

## 3. 纯离线验证及仓库防篡改

- [`a710_fix8_probe_lifecycle_audit.py`](a710_fix8_probe_lifecycle_audit.py) 对完整 FIX7 哈希作前置验证，并比较 FIX7→FIX8，除了 `FIX7`→`FIX8` 命名和**唯一受限子进程函数区域**外不允许改动任何源码；额外静态检查进程创建、RAII 析构、非阻塞状态轮询、时限、输出长度上限、错误提示和接口调用顺序。
- [`test_a710_fix8_probe_lifecycle_audit.py`](test_a710_fix8_probe_lifecycle_audit.py) **29 项**源码/失败路径回归，覆盖异常路径遗漏、未授权的 WFP 代码变更、原隔离条件被删除、绕过限时等变异。**这是静态合同验证，不是对子进程/管道行为的 Windows 集成测试。**
- [`a73_repository_guardrails.py`](a73_repository_guardrails.py) 将 FIX8 的源哈希加入 `PINNED`，把 A.7.10 CI 工作流加入必检清单，检查编译仅执行而未运行或上传二进制的安全标记。
- `test_a73_repository_guardrails.py` 从 **40 项增加至 47 项**；新增 FIX8 缺文件、源码哈希改变、缺清理/管道标记、缺隔离门控、缺工作流、上传二进制、缺 Windows PE 导入表验证等 7 项回归。

## 4. 实际 CI 记录

- 首轮 [GitHub Actions 40616999568](https://github.com/KleeCat/claude-network-guard/actions/runs/40616999568)：**success**，29 项 FIX8 + 40 项现有安全回归通过，Windows 两种构建配置编译和 PE 导入表检查通过。
- 固定 FIX8 哈希并扩展仓库安全门禁后，最终 [GitHub Actions 40617156790](https://github.com/KleeCat/claude-network-guard/actions/runs/40617156790)：**success**。Ubuntu 日志中 `Ran 76 tests` / `OK`、`A710_NO_UNREVIEWED_WFP_WRITER_CHANGE`、`A710_ALL_WORKFLOWS_MANUAL_ONLY_READONLY_AUDIT_PASS`；Windows 日志中 `A710_WINDOWS_EXACT_DELTA_AUDIT_PASSED`、`A710_BOTH_FIX8_WINDOWS_CONFIGURATIONS_COMPILE_ONLY_SUCCESS`、`A710_READONLY_PE_NO_WFP_WRITE_IMPORTS`、`A710_GATED_PE_IMPORTS_PRESENT_NOT_EXECUTED_NOT_UPLOADED`。
- CI 使用私有 GitHub Ubuntu/Windows runner，**没有执行两种 Windows FIX8 EXE、没有启动实验 WFP writer、没有上传或分发 EXE**。短暂用于自动获取首次验证证据的 CI 工作流 push 触发已在运行排队后撤销；[工作流](../.github/workflows/cng-v314-a710-fix8-bounded-probe-compile-only.yml) 最终只保留手动 `workflow_dispatch`、`permissions: contents: read`。

## 5. 仍需人工批准的独立实验

FIX5 的既有 5/5 全是回环 VM 行为；FIX6/FIX7/FIX8 均未进行新实际 WFP 行为验收。特别是 FIX8 的终止/管道逻辑未进行 Windows 运行测试，当前只能称为 **COMPILE ONLY / STATIC REGRESSION PASS**。

原 `CNG-WFP-Lab` 继续保持 Off、无 vSwitch、保留 `Before-WFP-Lab` 检查点。不得在 HOST 或连接到用户生产网络的 VM 中执行任何 WFP writer，不能为了测试而停止或更改 Claude/Clash/WSL/Hyper-V/Windows Firewall。任何将来的隔离 GUEST、真实过滤器事件采集或系统改动必须先具备独立恢复证明与**用户逐项明确批准**；真实 Claude 如需修改，必须先提醒用户正常退出并等待确认。

**最终：A.7.10 离线安全加固验证已完成，但不代表生产防直连保护已建立；PRODUCTION NO-GO。**
