# A.7.20 — 真实后代继承写端、取消确认和精确句柄白名单

日期：2026-10-28，日本时间。**最终结果：WFP-free Windows 独立测试 PASS；生产 NO-GO。** 本文不代表完整 WFP Lab 或真实 Claude 网络防护验收，也没有创建 FIX12。

## 1. 不变的原件和新实验范围

- 新的独立自启动 Win32 夹具：a720_descendant_inherited_writer_windows_fixture.cpp；完整 SHA-256：**4DC12D267A0CF825D31ED3A5E34321E5A3D46B6FD187DF5C4CA05EFDADF89509**。
- A.7.19 原无 WFP 夹具保持不变，SHA-256：**8FBEFCEEDB5535FBEEDE8DF3DDCCF533C6B1568BCB7372AC221842BB4610D04F**。FIX11 的源码、原超时常量及之前 FIX5–FIX10 候选未改变。
- 源码审计器 a720_descendant_writer_audit.py 固定两个 SHA，并检查仅存在 3 个面向自身测试 EXE 的进程创建点、读取消、Job 成员观察、两种后代模式、句柄白名单及安全约束。该审计无法单独证明 Windows 运行行为。
- 只有 GitHub 托管 Windows runner 上一次性的无 WFP 合成子进程被启动。没有外部目标可执行文件、用户实际 Claude/Clash/WSL、HOST 防火墙或网络适配器操作，也没有启动现有 Hyper-V 实验 VM。

## 2. Windows 真实 IPC 机制

- 输出端为本机随机 128 位管道名称的 CreateNamedPipeW 服务端；启用 FILE_FLAG_OVERLAPPED、FILE_FLAG_FIRST_PIPE_INSTANCE、PIPE_REJECT_REMOTE_CLIENTS 和单实例限制，继续使用真实 ReadFile、CancelIoEx、GetOverlappedResult 及私有事件。输出不得超过 16 KiB。
- 直接子进程先以 CREATE_SUSPENDED 启动，指派到只属于本实验的 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE Job，再 ResumeThread；其后代只能是相同测试 EXE 的自启动进程。
- STARTUPINFOEXW + PROC_THREAD_ATTRIBUTE_HANDLE_LIST 仅将空 STDIN 的读取端与 STDOUT 的写端加入直接子进程句柄继承白名单。STDIN 由一处同步匿名 CreatePipe 创建并立即关闭写端以提供 EOF；**没有把匿名管道当成异步 STDOUT 方案**。
- 父进程故意另建带 HANDLE_FLAG_INHERIT 的 Event 哨兵，明确不列入允许的继承句柄。直接子进程必须确认这个哨兵数值对应 ERROR_INVALID_HANDLE，才能继续生成后代。
- 重要的实际故障修正：UpdateProcThreadAttribute 保留属性 lpValue 指针，最初构造函数中的临时数组已在 CreateProcessW 前失效。最终通过把准许继承的两个 HANDLE 存为 ExactHandleWhitelist 内的 std::array 成员，确保其寿命持续至 DeleteProcThreadAttributeList；原先 CreateProcessW 返回的 Win32 错误 87 在修正后消失。这是针对本 fixture 的证据，不意味着所有 Win32 87 都由该原因引起。

## 3. 最终成功 CI

**[GitHub Actions #40629127537](https://github.com/KleeCat/claude-network-guard/actions/runs/40629127537)**，测试源提交 **8fbee057981a90f3d3cd2445262e93bd54bcf574**；结束于 2026-10-28 03:53:17 UTC，即 12:53:17 JST；run conclusion **SUCCESS**。

- Ubuntu **111/111 Python 安全与来源检查通过**：A720 新测试 23、A719 原审计测试 17、仓库安全门禁 71。Windows 上又重复执行 23 项 A720 源码检查，不能算作额外真实进程场景。
- Windows Server 2022 上 WFP-free 自启动夹具以 MSVC **/W4 /WX** 编译成功，并于运行前进行 PE 导入检查。检查能看到命名管道、Job、进程、CancelIoEx、GetOverlappedResult、UpdateProcThreadAttribute 等预期导入；未发现列出的 WFP、WinHTTP、WinInet、Winsock、Advapi32、Iphlpapi 禁止导入。此检查不等于形式化证明全部间接行为。
- **10/10 个真实 Windows 合成场景通过**：保留原 A719 8 项，并新增两个真实后代对照场景。

| 新增场景 | 核验事实 |
| --- | --- |
| DESCENDANT_INHERITED_WRITER_CANCELLED | 直接子进程退出码为 0；真正的后代继承 stdout 写端并在准确 Job 中存活，读取保持 pending；超时后实际 CancelIoEx，确认 ERROR_OPERATION_ABORTED。关闭 Job 前观察到后代存活且属于该 Job；关闭后使用提前保留的准确后代 PROCESS 句柄独立确认退出。 |
| DESCENDANT_DETACHED_WRITER_NORMAL_EXIT | 真正的后代使用不继承 stdout 的独立启动模式，自行验证 stdout 不是 PIPE；直接子进程码 0、管道正常关闭、无取消请求。后代关闭 Job 前仍活且在准确 Job 中，Job Close 后独立确认退出。 |

两种新增案例都观察到哨兵句柄未继承；无关的自启动 control 保持在 Job 外且存活，只有通过全部独立断言后才由测试程序精确终止。

核心真实日志标记：

- 继承模式：A720_DESCENDANT_DIAGNOSTIC inherited=1 deadline=1 normal=0 exit=4294967295 primary=A719_PROBE_DEADLINE childCode=0 pending=1 cancel=1 ack=1 member=1 afterJobExit=1
- 不继承模式：A720_DESCENDANT_DIAGNOSTIC inherited=0 deadline=0 normal=1 exit=0 primary= childCode=0 pending=1 cancel=0 ack=0 member=1 afterJobExit=1
- A720_TEN_WFP_FREE_WINDOWS_CASES_PASSED=10
- A720_TWO_DESCENDANTS_KILLED_UNRELATED_CONTROLS_PRESERVED
- A720_EXACT_HANDLE_WHITELIST_USED_FOR_ALL_DIRECT_CHILDREN
- A720_NO_WFP_PROGRAM_EXECUTED_OR_BINARY_UPLOADED

该成功 CI 的 GitHub artifacts **0**；完整 FIX11/未来 FIX12/WFP 二进制未在此流程编译、执行或上传。

## 4. 七次历史失败，必须保留

失败不作为通过数计算；每项都有各自的原始 CI 记录。

1. [#40628057226](https://github.com/KleeCat/claude-network-guard/actions/runs/40628057226)：源码审计将注释中的白名单符号误计作第二次实际 API 调用；Windows 跳过。
2. [#40628126583](https://github.com/KleeCat/claude-network-guard/actions/runs/40628126583)：预启动异常被要求不存在的 child 也必须退出的清理断言覆盖；Windows 编译/PE 检查通过但运行失败。
3. [#40628318265](https://github.com/KleeCat/claude-network-guard/actions/runs/40628318265)：新增标准及非标准异常处理后，审计仍按两条而非三条清理观察路径计数；Windows 跳过。
4. [#40628394735](https://github.com/KleeCat/claude-network-guard/actions/runs/40628394735)：CreateProcessW 返回准确 Windows 错误 87（ERROR_INVALID_PARAMETER）。
5. [#40628598996](https://github.com/KleeCat/claude-network-guard/actions/runs/40628598996)：把 NUL 字符设备 STDIN 改为一处真实 EOF STDIN 管道后，错误 87 **仍存在**。不能把 NUL 误称为已证明的根因。
6. [#40628760144](https://github.com/KleeCat/claude-network-guard/actions/runs/40628760144)：修复 HANDLE_LIST 属性值生命周期后，旧 8 项及继承后代案例 **9/10** 通过；不继承 stdout 的对照失败。
7. [#40628949926](https://github.com/KleeCat/claude-network-guard/actions/runs/40628949926)：新增诊断得到对照直接子进程码 15；原后代分支不恰当地将非管道 stdout 也视为非法，导致未写 PID 标记。
8. [#40629127537](https://github.com/KleeCat/claude-network-guard/actions/runs/40629127537)：将 held 与 no-stdout 后代运行分支分开、分别验证其 stdout 句柄类型后，**全项通过**。

所有 CI 触发使用临时且仅匹配新工作流自身路径的一次性 push；触发后立即移除。最新恢复提交 **c957c6347d0f6315db33f9b6a1e4a914de429ef9**。截至本报告写作，仓库共有 **33** 个工作流；A720 已恢复只有 workflow_dispatch、contents: read、checkout persist-credentials: false，无 artifact 上传动作。成功测试中的仓库预检证明移除当次精确触发后其余工作流安全门禁通过。

## 5. 仍未通过的生产安全门槛

- 这不是任何完整 WFP Lab 代码的执行、BFE/Filter ID 归因、真实 Claude/代理/WSL/Fake-IP/IPv6 路由验收或生产断网保障。**生产 NO-GO**。
- 此 named pipe 仍采用 Windows 默认 DACL。随机名称、单实例和 PIPE_REJECT_REMOTE_CLIENTS 不等于已阻止同用户恶意客户端、抢先连接、连接身份伪装等本地访问风险。仍需要显式 DACL、客户端身份确认和竞争失败的 fail-closed 测试。
- HANDLE_LIST 对本次直接子进程有效；并未证明多线程并发 CreateProcess、全局句柄标志竞争、外部进程或未知任意多级后代情形安全。
- 两个已知且保留句柄的后代已独立确认退出，不能推广为所有未知后代都经过独立核验；Job Close 成功也不等于逐一确认整树所有成员退出。
- 一次性测试里的 1500/3500/4000ms 等期限、2500ms 取消完成等待和最多 5000ms 的子进程确认不能证明完整 RunPinnedProbe 的绝对 8000ms 硬性墙钟上界。无法完成取消时该 disposable fixture 的 ExitProcess 兜底绝不可照搬到长期运行服务。
- 尚未解决源码哈希检查与 CreateProcess 之间的 probe TOCTOU，尚无独立 WFP 真实执行和回滚证据。

下一项严格限定为 A.7.21：先用 WFP-free 独立测试验证命名管道显式 DACL、精确客户端身份和被本地错误客户端抢占时的拒绝策略。只有建立独立来源固定、Windows 负面安全测试和隔离/恢复边界后，才可能讨论完整 FIX12 NOT-RUN 候选，且只允许编译，不执行 WFP writer。

参考微软文档：
- https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute
- https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew
- https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights
- https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex

**最终授权状态：PRODUCTION NO-GO；完整 WFP 程序 NOT RUN；真实 Claude、Clash、WSL、HOST 防火墙/网络、原实验 VM 均未触碰。**
