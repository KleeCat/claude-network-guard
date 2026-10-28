# A.7.29 — 关闭创建者高权限进程句柄后的能力收敛：WFP-free Windows 自进程验证

**日期：2026-10-28 JST。最终状态：355/355 Python 来源、安全与仓库门禁通过；9/9 Windows 真实 API 合成场景通过。生产 NO-GO。**

本阶段接续 A.7.27 的“裁剪单个进程 handle 权限”和 A.7.28 的“首次创建即保护进程对象 DACL”。A.7.29 进一步只对**本测试程序创建并保留的所有已知进程 handle**做能力生命周期验证：在创建时就为自己的唯一挂起子进程设置受保护 DACL，复制一份低权限 PROCESS handle，然后关闭创建者原始高权限 PROCESS handle；用低权限句柄继续查询/等待，并在受限线程 token 下验证无法通过 OpenProcess 重新获取 PROCESS_DUP_HANDLE。最后仅靠私有 Job 关闭完成子进程退出。

## 1. 完整来源与严格运行范围

- 新的独立 C++：`a729_creator_handle_quarantine_windows_fixture.cpp`。最终 SHA-256 **B986273B112B61153A8467D0ABF74571328751BEC890A15DC442204E774B85AC**；`a729_creator_handle_quarantine_audit.py` 逐字节 pin 源码及 API 调用/顺序，`test_a729_creator_handle_quarantine_audit.py` 新增 25 项负面检查。
- 严格只在一次性 GitHub 托管 Windows Server 2022 runner 编译/执行 **CNG-A729-quarantine.exe**，该程序通过严格的自身文件名检查，只创建**一个自身 EXE 的挂起子进程**；CreateProcessW 指定 CREATE_SUSPENDED、bInheritHandles=FALSE，加入由自己创建且具有 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 的 Job。子进程在整个实验中**绝不 ResumeThread**；不存在外部 PID 枚举/终止。
- 原 FIX5–FIX11、A.7.19–A.7.28 的源文件保持不变；不创建或运行 FIX12/完整 WFP writer，不调用 BFE/WFP、命名管道、Winsock、网络、Clash、Claude、WSL、HOST 防火墙、原隔离 VM；不上传 EXE/调试产物。
- 一次性 Event 仅用于核实两个 Event handle 实际共享内核对象的信号状态；唯一 TerminateProcess 调用点是**自己刚创建、尚未指派 Job 的挂起进程**在 Job 分配失败时的异常兜底。

## 2. 核验步骤

1. 获取本进程 token 内唯一已启用的 LOGON SID、owner SID 和 OWNER RIGHTS S-1-3-4，首次 CreateProcessW 便传入受保护 SECURITY_ATTRIBUTES：LOGON SID allow 掩码 **0x00121000 = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL**；OWNER RIGHTS allow **0x00020000 = READ_CONTROL**，不授予 PROCESS_DUP_HANDLE/PROCESS_TERMINATE/WRITE_DAC。
2. 在使用任何重新 OpenProcess 检查前，从真实进程对象 GetSecurityInfo(SE_KERNEL_OBJECT) 回读 actual owner、保护标志、两个 allow ACE 的准确 SID 和掩码；验证准确自创建子进程 PID、映像路径、Job 成员资格、token AuthenticationId 和挂起存活状态。
3. 在原始 CreateProcessW PROCESS 句柄仍可用时，创建一枚自身 Event，使用原始高权限句柄把仅 SYNCHRONIZE Event handle 复制进挂起子进程，再复制回本进程作为**高权限句柄确实可用**的正例。
4. 通过 DuplicateHandle 复制该进程对象的低权限 HANDLE，精确请求 **PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE**，bInheritHandle=FALSE。验证它可 GetProcessId、IsProcessInJob、WaitForSingleObject，且对象不是其他外来进程。
5. **正式调用 CloseHandle 关闭本测试唯一保存的原始高权限 PROCESS handle**，并确认句柄槽位变成无效。其后用仅查询/同步权限的 PROCESS handle 试图复制子进程 Event handle，必须得到 ERROR_ACCESS_DENIED **5**。
6. 只对当前 disposable 线程使用 CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)、DuplicateTokenEx、ImpersonateLoggedOnUser，实际 OpenThreadToken 验证 `SeDebugPrivilege` 未启用；针对**通过保留准确低权限句柄 GetProcessId 得出的唯一测试 PID**，新调用 OpenProcess(PROCESS_DUP_HANDLE) 必须返回 **5**，OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE) 必须成功（错误码 **0**），OpenProcess(WRITE_DAC) 必须返回 **5**。调用 RevertToSelf 恢复线程，不修改本进程 primary token 或 runner 系统权限。
7. SetEvent 后通过先前复制的 Event 句柄核验为同一对象，再关闭所有测试 Event/额外查询句柄。最后关闭 Job，并通过保留的低权限 PROCESS handle 独立确认挂起子进程退出。

## 3. 完整成功 CI 与 Windows 实测

**[GitHub Actions #40651912031](https://github.com/KleeCat/claude-network-guard/actions/runs/40651912031)**；测试代码 commit **440994f35c9c4da47df293944d7643a1187de236**；2026-10-28 07:43:25 UTC 创建，**07:44:11 UTC = 16:44:11 JST** 完成，结论 **SUCCESS**；GitHub API artifacts **0**。

- Ubuntu **355/355 Python tests OK**（包括本阶段 25 项新静态负面测试、之前 A.7.19–A.7.28 的来源审计与全仓库 guardrails），Windows 又重复了 A729 的来源负面检查，但这些不应加算为 Win32 场景。
- Windows Server 2022 使用 MSVC **/W4 /WX** 编译唯一 WFP-free EXE，并在运行之前通过 dumpbin 直接 PE imports 预检：包含预期的 Windows token、Process、Job、Event、ACL API；排除了名单内的 WFP、Winsock、WinHTTP、WinInet、Iphlpapi、远程线程及外部内存读写 API。PE import 不独立覆盖所有动态依赖。
- Windows **9/9** 合成 API 场景通过：

| 案例 | 真实检查 |
| --- | --- |
| CREATE_TIME_NARROW_PROCESS_DACL_VERIFIED | 创建时硬化进程 DACL，并读回 owner、LOGON SID 与 OWNER RIGHTS 两 ACE |
| INITIAL_CREATOR_HANDLE_HAS_DUP_CAPABILITY | 原始 PROCESS handle 在关闭前成功复制同一 Event |
| REDUCED_PROCESS_QUERY_WAIT_JOB_PRESERVED | 低权限句柄仍可查询 PID、核对私有 Job 成员及等待存活 |
| CREATOR_FULL_PROCESS_HANDLE_CLOSED | 原始高能力 PROCESS handle 确实已 CloseHandle 且槽位无效 |
| REDUCED_HANDLE_CANNOT_DUPLICATE_EVENT | 低权限 PROCESS handle 复制失败，Windows **5** |
| RESTRICTED_FRESH_DUP_OPEN_DENIED | 受限 thread token 针对同一准确 PID 重新请求 PROCESS_DUP_HANDLE，Windows **5** |
| RESTRICTED_FRESH_NARROW_OPEN_ALLOWED | 同一受限 thread token 新请求 QUERY_LIMITED/SYNCHRONIZE 成功，Windows **0** |
| RESTRICTED_OWNER_WRITE_DAC_DENIED | 同一受限 thread token 新请求 WRITE_DAC 被拒，Windows **5** |
| PRIVATE_JOB_KILL_CLOSE_AND_REDUCED_WAIT | 恢复线程身份后关闭 Job，低权限 PROCESS handle 独立证实子进程退出 |

- 运行日志明确包含 `A729_RESTRICTED_THREAD_SEDEBUG_DISABLED`、`A729_REDUCED_DUP_WIN32=5`、`A729_RESTRICTED_FRESH_DUP_OPEN_WIN32=5`、`A729_RESTRICTED_FRESH_NARROW_OPEN_WIN32=0`、`A729_RESTRICTED_FRESH_WRITE_DAC_WIN32=5`、`A729_IMPERSONATION_REVERTED_CONFIRMED`、`A729_NINE_WFP_FREE_WIN32_CASES_PASSED=9` 以及 `A729_PRODUCTION_AUTHORIZED=False`。
- 本阶段**第一次 CI 即成功**，无失败的 A729 run 需要抵消。临时 own-YAML 路径 one-shot push 仅用于启动一次 disposable CI，随后立即恢复 workflow_dispatch-only。仓库工作流现为 **42** 个，新增工作流只读 contents:read、不保留 checkout 凭据、无 upload-artifact，成功门禁检查所有工作流仍然手动只读。

## 4. 结论边界和阻断

**已经证实**：在此确切一次性合成流程中，创建时硬化对象 DACL 与在保留 low handle 后及时关闭本应用唯一的原始 full PROCESS handle，结合仅本测试线程的受限身份访问检查，可以保持正常 Query/Wait/Job 清理而拒绝在已知路径上的再次 DuplicateHandle/OpenProcess(PROCESS_DUP_HANDLE)。

**没有证实**：整个操作系统中其他进程没有先前获得的 full PROCESS handle、没有管理员或 SeDebug 特权绕过、没有可控的合法子进程、没有 relay 或 DuplicateHandle 的未知旁路。这里没有“证明没有其他副本”的全系统可见性，也没有建立用户真实软件 IPC 的应用级强认证。`PROCESS_DUP_HANDLE` 的拒绝不是密码学安全来源证明。

真实 BFE/WFP 过滤器、事件归因、Claude/Clash/WSL 真实网络漏流量、IPv6/Fake-IP、FIX11 完整 8000ms 墙钟、TOCTOU、后代退出等生产门禁均未执行。**生产严格 NO-GO**。

**下一优先级建议 A.7.30：**在同样一次性 WFP-free 环境中，验证进程句柄 **HANDLE_FLAG_INHERIT / CreateProcessW bInheritHandles** 的实际传递边界及 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 精确 allowlist；测试应是自创建 Event 与自 EXE，记录真正的继承结果而非只检查代码文本。仍不允许对真实 HOST、原隔离 VM、WFP writer 做操作。

## 5. 微软参考文档

- [DuplicateHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
- [Process Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)
- [CreateRestrictedToken](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken)
- [GetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo)

**最终：PRODUCTION NO-GO；完整 WFP NOT RUN；真实 Claude/Clash/Mihomo/WSL/HOST 网络、防火墙及原 VM 均未修改。**
