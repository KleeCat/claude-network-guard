# A.7.27 — `PROCESS_DUP_HANDLE` 的句柄能力、低权限拒绝与同会话重新打开反例

**2026-10-28 JST。最终状态：294/294 Python 安全/来源检查、8/8 Windows 无 WFP 的真实 API 合成场景通过。生产 NO-GO。**

本阶段针对 A.7.26 已验证的 Windows 命名管道句柄转交风险，单独回答一个较窄的问题：如果只传递一个**不含 `PROCESS_DUP_HANDLE`** 的进程句柄，是否足以消除复制能力？结论需分为两层：该句柄本身确实不能用于复制；但对**本实验自己创建、保持默认进程对象 DACL** 的同登录子进程，Windows 允许父测试进程重新调用 `OpenProcess` 获取具备复制权限的新进程句柄。因此降低**某一个句柄**的权限，不等于将进程对象与所有同用户调用者隔离。

## 一、源码来源、真实执行环境和严格不变量

- 唯一新增独立 Win32 C++ 源文件：**`a727_process_dup_capability_windows_fixture.cpp`**，完整 SHA-256：**A6321E21502F98F449FF944D876BFC9B59EEAD0FD143434BA933292841E70E9F**。
- 来源门禁 `a727_process_dup_capability_audit.py` 固定逐字节 SHA-256、审阅精确 OS API 调用点和原始日志断言；`test_a727_process_dup_capability_audit.py` 新增 **23** 项包含故意变更源码、取消准确自有 PID 校验、引入外部进程/WFP API、取消 Job 清理等的静态负例。
- 仅在 GitHub 托管的 disposable **Windows Server 2022** runner 运行一份严格命名为 `CNG-A727-cap.exe` 的测试程序。它只用 `CreateProcessW` 创建**一份自身 EXE 的挂起副本**，不允许继承句柄，在 ResumeThread 前赋予自己创建的 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job，并从原始 PROCESS 句柄验证真实 PID、映像路径、Job 成员资格和两者 token 的 `AuthenticationId` 一致。**整个测试从不恢复子进程执行**，结束时关闭该私有 Job 并用准确进程句柄确认退出。
- 唯一 `TerminateProcess` 源码调用是**自创建子进程尚未成功加入私有 Job** 时针对该准确挂起子进程的异常兜底；没有按外部 PID 搜索或终止任何真实进程。
- 测试对象只是通过 `CreateEventW` 建立的**本地手动复位事件**，不是命名管道，不涉及真实网络连接、用户服务、WFP、BFE、Claude、Clash/Mihomo、WSL、用户 HOST、防火墙或原 Hyper-V 隔离 VM。**A.7.26 的命名管道 PID 归属结果没有在本轮重测**，而是独立研究进程句柄权限机制。
- 原 FIX5–FIX11、A.7.19–A.7.26 的源码不变；未创建 FIX12，未编译、执行或上传任何完整 WFP writer/lab 二进制。

## 二、准确的 OS 权限模型和实际实验方法

微软官方 `DuplicateHandle` 文档明确要求**源进程句柄及目标进程句柄均有 `PROCESS_DUP_HANDLE` 权限**。该权限与 `PROCESS_QUERY_LIMITED_INFORMATION`、`SYNCHRONIZE` 是不同的进程对象访问位。`OpenProcess` 则重新针对进程对象安全描述符检查所请求的权限；不因调用者此前拥有的另一个低权限句柄就天然拒绝新请求。

本阶段先用父进程自己的完整 PROCESS 句柄向挂起子进程句柄表复制一份**不可继承、仅 `SYNCHRONIZE` 访问**的同一 Event。此时子进程没有运行，复制到子进程的 HANDLE 数值只在它自己的句柄表有效，**父进程从不对该远端数值直接 CloseHandle**。

然后通过 Win32 `DuplicateHandle` 把原始子进程 PROCESS 句柄裁剪为：

- **低权限**：`PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE`，不含 `PROCESS_DUP_HANDLE`；
- **比较对象**：`CreateProcessW` 返回、具备所需权限的准确完整 PROCESS 句柄；
- **重新打开**：严格从 `GetProcessId(own.process.Get())` 获得准确自有子进程 PID、检查它仍等于原保存 PID 且不是当前进程后，仅对这一个自创建子进程调用 `OpenProcess`，分别申请含与不含 `PROCESS_DUP_HANDLE` 的两种访问掩码。

`DuplicateHandle` 的允许路径除了确认 API 成功，还通过 `WaitForSingleObject` 观察 Event 初始未触发、由父进程 `SetEvent` 后两个不同句柄都显示已触发，验证它们真正引用**同一个 Event 内核对象**，而不是仅验证返回码。

## 三、成功 GitHub Actions 和真实 Windows 结果

**[最终通过的 GitHub Actions #40649407571](https://github.com/KleeCat/claude-network-guard/actions/runs/40649407571)**；固定源码测试提交 **75ae6bfd0ee955d40afa5333344b09d840382684**；创建时间 **2026-10-28 07:20:13 UTC**，完成 **07:20:59 UTC / 16:20:59 JST**；conclusion **SUCCESS**。

- Ubuntu **294/294 项 Python 测试 OK**：本阶段 A.7.27 **23 项**，此前 A.7.19–A.7.26 相关负面测试及扩大至 **92 项**的全仓库 guardrails 检查均通过。Windows 上重复来源验证只是来源测试，不能计为额外 Win32 行为场景。
- Windows Server 2022 以 MSVC **/W4 /WX** 编译一次性测试 EXE，执行前进行 dumpbin PE 预检，明确允许仅审阅过的本机自有 PROCESS、`OpenProcess`、`DuplicateHandle`、Job、Event、token 等 API，禁止 WFP/网络库及跨进程读写内存、远程线程、任何命名管道创建等禁用调用。
- 真实 OS 结果 **8/8**，各有唯一 `A727_CASE_PASSED` 标记：

| 合成场景 | Windows 实际观察 |
| --- | --- |
| EXACT_SUSPENDED_SELF_CHILD_AND_PRIVATE_JOB | 自 EXE 子进程保持挂起，被准确分配至私有 Job，核验 PID、映像、token 登录和存活 |
| REDUCED_HANDLE_RETAINS_QUERY_AND_WAIT | 裁剪进程句柄仍可查询准确 PID/Job，且能等待该挂起子进程 |
| REDUCED_SOURCE_PROCESS_DUP_DENIED | 以不含 PROCESS_DUP_HANDLE 的句柄作为来源调用 DuplicateHandle，返回 **Win32 5 ERROR_ACCESS_DENIED** |
| REDUCED_TARGET_PROCESS_DUP_DENIED | 把这个低权限句柄作为目标进程句柄执行复制，返回 **Win32 5** |
| FULL_EXACT_HANDLE_DUP_SUCCEEDS_SAME_EVENT | 使用保留的准确完整 PROCESS 句柄复制成功，Event 的触发状态通过两个句柄实测一致 |
| OWN_CHILD_DEFAULT_DACL_PERMITS_FRESH_DUP_OPEN | 只对自创建、准确校验 PID 的子进程调用 OpenProcess 申请 PROCESS_DUP_HANDLE 成功，错误码 **0**；随后复制同一 Event 再次成功 |
| FRESH_REDUCED_SOURCE_HANDLE_STILL_DENIED | 同样对准确子进程新打开但只请求低权限的 PROCESS 句柄，再次复制被拒绝，错误码 **5** |
| EXACT_JOB_KILL_CLOSE_EXIT_CONFIRMED | 所有测试句柄关闭后私有 Job 关闭，准确挂起子进程退出已独立确认 |

- Windows 原日志中有 `A727_REDUCED_SOURCE_DUP_ERROR=5`、`A727_REDUCED_TARGET_DUP_ERROR=5`、`A727_FRESH_REDUCED_SOURCE_DUP_ERROR=5`、`A727_REOPEN_OWN_CHILD_WITH_PROCESS_DUP_ERROR=0`、`A727_EIGHT_WFP_FREE_WINDOWS_CASES_PASSED=8`，并明确输出 `A727_PRODUCTION_AUTHORIZED=False`。
- 成功运行的 GitHub Actions artifacts 总数 **0**，没有上传可执行文件，也没有执行任何完整 WFP/FIX11/FIX12。

**统计解释：**八种验收是同一份一次性进程/事件实验的八项不同 API 机制与清理断言，**不是八个独立恶意攻击模拟、八个真实用户进程，或者八项网络防泄漏验收**。

## 四、完整保留的 CI 失败历史

下列四次不计入成功证据：

1. **[#40649051863](https://github.com/KleeCat/claude-network-guard/actions/runs/40649051863)**：第一次 YAML 中一个包含英文冒号的 step name 没有引用，工作流初始化失败，**0 jobs**，无 Windows 程序编译/运行。
2. **[#40649070963](https://github.com/KleeCat/claude-network-guard/actions/runs/40649070963)**：随后立即恢复手动触发配置时产生的第二个失败历史 run，同样**0 jobs**，没有执行程序。
3. **[#40649199025](https://github.com/KleeCat/claude-network-guard/actions/runs/40649199025)**：YAML 修复后实际执行 Ubuntu **294 项 Python 检查，16 failures、2 errors**，Windows job **SKIPPED**。根因是来源审计器要求直接在源码中出现完整的 `..._ERROR=` 文本，源程序实际上通过 `ExpectDenied` 拼接输出，导致静态检查和各类负例误报。
4. **[#40649312309](https://github.com/KleeCat/claude-network-guard/actions/runs/40649312309)**：将审计器固定到确切 `ExpectDenied` 参数后，294 项中仅剩 **1 项失败**，负面测试仍试图删除旧的动态输出文本而非新固定的调用标签；Windows **SKIPPED**。

随后只修改 YAML step name、Python 审计器和负面测试，**C++ 来源 SHA-256 始终保持 A6321E...70E9F**；第五轮 #40649407571 才通过 294/294 与 8/8，失败记录均未篡改。

## 五、严格的边界与生产阻断

1. **特定于本实验的默认进程 DACL。** `OpenProcess(PROCESS_DUP_HANDLE, ...)` 能成功是本次 Windows runner 中调用者对**自己创建且处于同一登录会话**的子进程实际拥有相应对象访问权限；不说明任何普通进程可打开其他任意进程，也不证明跨用户、低完整性、Protected Process 或具有专门硬化 DACL 的进程同样允许。
2. **只是 Event 对象权限机制，不是再测试命名管道 PID。** 上一阶段 A.7.26 已独立证明复制真实 pipe client handle 后 PID 仍报告原打开者；本阶段只检验复制能力能否被进程句柄掩码限制，且该限制能否被新的 `OpenProcess` 授权绕过。
3. **不等于密码学消息来源认证。** 正确的 PID、Job、映像、LOGON SID、随机管道名和低权限 PROCESS 句柄都不能独立证明每条消息的原始发送者，无法代替具有明确独立保护边界的秘密凭据与抗 relay 设计。
4. **既有原始 CNG 核心阻断不变。** FIX11 完整 RunPinnedProbe 8000ms 硬墙钟、hash-to-CreateProcess TOCTOU、未知 Job 多层后代退出、长期服务内 CancelIoEx 完成与清理、真实 WFP/BFE 过滤/事件归因/网络出口和生产 killswitch 尚未在安全环境完成验收。
5. **没有执行生产或隔离 VM。** 本次只有一次性 GitHub Actions runner 上的无 WFP 自进程事件测试；用户机器、原实验 VM、网络和真实软件均未被触碰。

**下一阶段 A.7.28 建议：**在严格 WFP-free 的 disposable Windows runner 内，独立验证对一个**明确创建时就硬化的子进程对象 DACL**，同登录者重新申请 PROCESS_DUP_HANDLE 是否被拒绝；同时验证不影响预期精确 PROCESS_QUERY_LIMITED_INFORMATION / SYNCHRONIZE 的合法读写与收尾。需严格审阅 process owner 隐含权限、是否存在 SeDebugPrivilege 和特权绕过；不能因一个负面场景通过就宣称对管理员或所有同用户攻击者安全。也可先出设计审查而不执行。

## 六、官方依据

- [DuplicateHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)：源/目标 PROCESS handle 均需 PROCESS_DUP_HANDLE，新对象句柄引用同一内核对象。
- [Process Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)：PROCESS_DUP_HANDLE 是独立访问位，进程默认安全描述符继承创建者 token 的 DACL；OpenProcess 依据对象 DACL 检查权限，并说明部分复制权可能取得额外能力。
- [OpenProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess)：对请求访问位做安全检查；SeDebugPrivilege 会改变权限结论。

**最终决定：PRODUCTION NO-GO。完整 WFP writer NOT RUN。FIX5–FIX11、Claude、Clash/Mihomo、WSL、用户 HOST 网络/防火墙与原隔离 VM 未改动。**
