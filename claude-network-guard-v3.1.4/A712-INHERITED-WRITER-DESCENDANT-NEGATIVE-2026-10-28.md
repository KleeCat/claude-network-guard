# CNG A.7.12 — 后代继承管道写端的 Windows 负面测试

**日期：** 2026-10-28（JST）  
**验收：** **84/84 Python 安全回归 PASS、6/6 Windows runner 无 WFP 合成测试 PASS；明确确认 FIX8 的后代进程清理边界。**  
**保护状态：** 原 FIX8 未变更、完整 WFP writer 未执行；真实 HOST/Claude/Clash/WSL/Hyper-V/防火墙均未操作，生产 NO-GO。

## 动机

[A.7.11](A711-WINDOWS-PIPE-LIFECYCLE-ISOLATED-FIXTURE-2026-10-28.md) 验证了 FIX8 中真实的 `RunPinnedProbe` 管道/直接子进程处理函数，仍未覆盖“直接子进程退出后，其后代持有相同匿名管道写端”的情况。

FIX8 使用 `ScopedPinnedProbeTerminator` 只持有**直接创建的探针子进程句柄**。其 RAII 析构可以尝试终止直接子进程，但并不自动持有或管理**后代进程**。因此直到独立验证前，不应宣称“整个进程树在超时后已恢复”。

## 实验范围与回滚

新增 [WFP-free fixture](a712_inherited_pipe_writer_windows_fixture.cpp)，从此前 A.7.11 的源文件派生，仍由 [SHA 固定的 FIX8 抽取器](a711_extract_fix8_windows_fixture.py) 提取真实探针函数（FIX8 SHA-256 `0DFE5750CED1AEC2AFE8A4270102FC94398D6D0C854489F6875095212836344E`）。[A7.12 生成器](a712_generate_inherited_writer_fixture.py) 限制新加的 `CreateProcessW` 只能以 `OwnExe()` 为路径，要求源文件无 WFP 过滤器接口、无系统服务或外部进程操作，且总共只有两处进程启动代码。

新测试中的直接假子进程启动**同一无 WFP EXE** 的下一层假进程，明确通过 `STARTF_USESTDHANDLES` 继承标准输出；直接子进程立即结束，后代持有输出写端并只 `Sleep(5500)`。父程序以 3,500 ms 的测试时限调用抽取自 FIX8 的真实管道函数，随后通过只读 `OpenProcess(SYNCHRONIZE)` 和 `WaitForSingleObject` 验证后代在超时瞬间仍运行，并在额外的 4,000 ms 上限内**自然结束**，不会留下长期运行的模拟进程。没有使用 Taskkill、WFP、真实代理或真实 Claude。

## 结果

[GitHub Actions run 40618970656](https://github.com/KleeCat/claude-network-guard/actions/runs/40618970656) 完成且 **SUCCESS**：

- Ubuntu `Ran 84 tests`、`OK`：**47** 项 A.7.3 仓库安全测试、**20** 项 A.7.11 已有固定哈希源测试、**17** 项 A.7.12 新的进程启动范围/有限时长/无 WFP 限制测试。
- Windows 使用 MSVC 编译并只执行一个虚构 `CNG-A712-self-fixture.exe`，导入表不含 WFP API。**6/6** 合成案例 PASS：之前 5 项正常输出/大输出/退出码/超量/直接子进程超时，以及本次新加的**继承写端后代**案例。
- 新案例日志 `A712_CASE_PASSED INHERITED_WRITER_DEADLINE_FAILS_AND_DESCENDANT_REMAINS`，来自实际 Windows 句柄和 PID 状态检查。FIX8 的函数**正确抛出** `probe output pipe lingered after child exit`，没有把管道仍被继承者持有的状态误报为成功。
- 同时确认**直接子进程的清理句柄不会终止后代进程**：超时后该自启动虚构后代仍活着，然后按设置自然退出。日志 `A712_TESTED_REAL_FIX8_PIPE_AND_CHILD_FUNCTIONS=6`，`A712_NO_WFP_WRITER_OR_REAL_USER_PROCESS_EXECUTED`。
- 首次 scoped `push` 用于启动一轮 CI 后随即移除，[工作流](../.github/workflows/cng-v314-a712-inherited-writer-window-fixture.yml) 已恢复**手动 `workflow_dispatch`、`permissions.contents=read`**，不上传任何二进制。

## 结论与下一风险

这是一个在**独立 Windows runner、无 WFP 合成程序**中真实复现的限制：FIX8 能超时失败，但没有整个后代树的强制资源边界。需要考虑在专属测试进程创建前建立配置 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的独立 Job Object，并使用 **suspended 创建 → 分配到 Job → 恢复线程** 来避免 Job 分配前的后代逃逸窗口；需要对 Job 创建/分配失败、进程已经处于其他 Job、派生进程继承标志及独立恢复做专门测试。Job 只允许包裹**自己创建的虚构探针**，不能覆盖真实 Claude 或宿主机其它程序。

该方向目前只是**设计建议、尚未验证或修改 FIX8**。仍有多线程同步 `PeekNamedPipe` 可能阻塞、真实探针路径校验到进程启动的 TOCTOU、真实 WFP/BFE 分类与代理出口没有验证等独立缺口。

**生产安全状态：NO-GO；不得推断已有 Claude 防直连或完整 fail-closed。**
