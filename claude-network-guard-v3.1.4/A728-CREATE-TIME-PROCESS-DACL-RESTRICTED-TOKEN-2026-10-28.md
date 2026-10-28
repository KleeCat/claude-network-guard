# A.7.28 — 首次创建即硬化进程对象 DACL、受限线程令牌及创建者残留权限

**日期：2026-10-28（JST）。最终验证：327/327 Python 安全、来源与仓库门禁通过；9/9 Windows WFP-free 真实 API 合成场景通过。生产 NO-GO。**

## 1. 目的、版本固定与实验边界

A.7.27 已证明：低权限 PROCESS handle 不能被用来 DuplicateHandle，但在 Windows runner 上对**自己创建的默认 DACL 子进程**，同登录父进程仍可能以 OpenProcess(PROCESS_DUP_HANDLE) 重新取得能力。A.7.28 验证新进程对象从首次 CreateProcessW 就设置明确窄 DACL 的保护效果，保留一份默认 DACL 对照，并单独测试创建者原始高权限 PROCESS handle 不能被 DACL 自动撤销的残余风险。

- 新独立 WFP-free C++ 夹具：`a728_create_time_process_dacl_windows_fixture.cpp`。最终逐字节 SHA-256 **E88D5FD721C46053892AA302EC3B1C7392FBED1103EB672758168BB7358CA3A3**。`a728_create_time_process_dacl_audit.py` 固定源码完整哈希和调用点，`test_a728_create_time_process_dacl_audit.py` 包含静态修改/禁用 API /流程顺序负面验证。
- 仅在 disposable GitHub Windows Server 2022 runner 上编译并执行 **CNG-A728-process.exe**。该测试程序最多创建两个**自身 EXE 的挂起副本**，一个带创建时安全描述符，一个保留 Windows 默认 DACL；两个子进程各自先纳入私有 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job，校验准确 PID、同登录 token、程序映像、Job 成员资格，然后始终不调用 ResumeThread。关闭各自 Job 后通过准确句柄确认退出。
- 不运行或上传任何完整 FIX11/FIX12/WFP writer，没有命名管道服务、WFP/BFE、代理、网络、外部 PID 操作或原隔离 VM。真实 Claude、Clash/Mihomo、WSL、宿主网络/防火墙均未改动；原 FIX5–FIX11 和此前 A7.19–A7.27 源码保持不变。

## 2. 真实 Windows 权限机制

- 首次 CreateProcessW 的 lpProcessAttributes 即传入受保护 SECURITY_ATTRIBUTES，保护对象的 DACL 从创建时就包含 **LOGON SID ACE 0x00121000 = SYNCHRONIZE | READ_CONTROL | PROCESS_QUERY_LIMITED_INFORMATION** 与 **OWNER RIGHTS（S-1-3-4）ACE 0x00020000 = READ_CONTROL**，不授予 PROCESS_DUP_HANDLE、PROCESS_TERMINATE 或 WRITE_DAC。未调用 SetSecurityInfo / SetNamedSecurityInfo 更新 DACL。
- 在任何 OpenProcess 新请求之前，通过 GetSecurityInfo(SE_KERNEL_OBJECT)、GetSecurityDescriptorDacl、GetAce、EqualSid、SE_DACL_PROTECTED、ACE 数量和掩码，从真实子进程对象读回 owner 和 DACL。
- **关键环境干扰：**GitHub Windows runner 的原进程 token 中 `SeDebugPrivilege` **确实处于 enabled（日志 A728_ORIGINAL_RUNNER_SEDEBUG_ENABLED=1）**，直接拿此 token 测试拒绝是无效实验前提。因此后来在本 disposable EXE 的**单个线程**上使用 CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) + DuplicateTokenEx(TokenImpersonation) + ImpersonateLoggedOnUser，在实际当前 thread token 上复核 SeDebug **不启用**，然后才对两个自己创建的 PID 调用 OpenProcess。完成后 RevertToSelf；失败无法撤销时仅强制退出 disposable EXE。**原 runner 进程 primary token、系统权限与 HOST 配置均不改动。**
- 该机制只测试当前 runner 上的临时非特权访问检查；不能从此得出管理员/SeDebug 拥有者被成功隔离的结论。

## 3. 最终成功 CI 的完整证据

**[GitHub Actions #40651411773](https://github.com/KleeCat/claude-network-guard/actions/runs/40651411773)**；测试代码 commit **8b3cf7086b37683076264b35d333db547fc3ddd2**；2026-10-28 **07:38:40 UTC 发起，07:39:29 UTC 完成（16:39:29 JST）**，最终 **SUCCESS**；GitHub run artifacts **0**。

- Ubuntu **327/327 Python tests OK**，包含 A.7.28 静态安全负例、此前 A.7.19–A.7.27 来源门禁和扩展的全仓库 guardrails；Windows 对 A.7.28 重复静态源码核验，**不计作另一次 Windows API 测试**。
- Windows MSVC **/W4 /WX** 编译独立无 WFP exe 成功，在执行前检查 PE 所需本机 process/token/DACL/Job/Event API 与禁止的 WFP、网络/远程注入导入。只执行此 WFP-free 自建子进程夹具。
- Windows 日志 **9 种真实 API 合成场景各一条 A728_CASE_PASSED**：

| 场景 | 实际证据 |
| --- | --- |
| HARDENED_CREATE_TIME_EXACT_PROCESS_DACL | CreateProcessW 即受保护 LOGON SID + OWNER RIGHTS DACL、真实对象 readback |
| HARDENED_NARROW_QUERY_WAIT_ALLOWED | 受限线程对硬化进程用 PROCESS_QUERY_LIMITED_INFORMATION+SYNCHRONIZE+READ_CONTROL 打开成功，Win32 **0** |
| HARDENED_FRESH_DUP_OPEN_DENIED | 对同一硬化子进程用 PROCESS_DUP_HANDLE 新开句柄返回 **ERROR_ACCESS_DENIED 5** |
| HARDENED_OWNER_WRITE_DAC_DENIED | 同受限线程新申请 WRITE_DAC 返回 **5** |
| HARDENED_FRESH_TERMINATE_DENIED | 同受限线程新申请 PROCESS_TERMINATE 返回 **5** |
| DEFAULT_CHILD_FRESH_DUP_OPEN_ALLOWED | 第二个独立默认 DACL 子进程允许同令牌新取得 PROCESS_DUP_HANDLE，Win32 **0** |
| DEFAULT_CHILD_FRESH_HANDLE_DUP_WORKS | 对默认进程以新进程句柄复制同一 Event 成功，确认不是仅返回码 |
| CREATOR_RETAINED_HANDLE_STILL_DUP_CAPABLE | 创建者在硬化进程创建时得到的原始高权限 handle 仍能复制 Event，DACL 不能撤销已经授予的能力 |
| BOTH_SUSPENDED_JOBS_KILL_CLOSE_CONFIRMED | 还原 impersonation 后两个独立私有 Job 均关闭，准确子进程退出确认 |

- 日志关键行：`A728_ORIGINAL_RUNNER_SEDEBUG_ENABLED=1`、`A728_RESTRICTED_THREAD_SEDEBUG_DISABLED_CONFIRMED`、`A728_HARDENED_OPEN_QUERY_WAIT_READCONTROL_ERROR=0`、`A728_HARDENED_OPEN_DUP_ERROR=5`、`A728_HARDENED_OPEN_WRITE_DAC_ERROR=5`、`A728_HARDENED_OPEN_TERMINATE_ERROR=5`、`A728_DEFAULT_OPEN_DUP_ERROR=0`、`A728_THREAD_IMPERSONATION_REVERTED_CONFIRMED`、`A728_NINE_WFP_FREE_WINDOWS_CASES_PASSED=9`、`A728_EXACT_BOTH_SUSPENDED_CHILDREN_EXIT_CONFIRMED`、`A728_PRODUCTION_AUTHORIZED=False`。工作流无 artifact 上传步骤，成功运行 artifacts = 0。

## 4. 完整保留的七次未通过 CI 历史

下列失败均保留 GitHub 原始 run，不计为最终成功：

1. [#40650263351](https://github.com/KleeCat/claude-network-guard/actions/runs/40650263351)：Python 324 项中 1 项静态负面测试错误类别预期不符；Windows **SKIPPED**。
2. [#40650364274](https://github.com/KleeCat/claude-network-guard/actions/runs/40650364274)：Ubuntu 通过；Windows 编译时 `LookupPrivilegeValueW` 的 `LPCWSTR` 参数类型错误，C2664；Windows EXE **未运行**。
3. [#40650630197](https://github.com/KleeCat/claude-network-guard/actions/runs/40650630197)：Windows 编译与 PE 预检通过；运行发现 runner 原进程 `SeDebugPrivilege` 已启用，按前置条件 **拒绝继续**；未开始新的访问拒绝实验。
4. [#40650971413](https://github.com/KleeCat/claude-network-guard/actions/runs/40650971413)：新增受限线程模拟后，静态审计仍匹配旧的 defaultPid/hardenedPid 源码片段，导致多项负例报错；Windows **SKIPPED**。
5. [#40651106248](https://github.com/KleeCat/claude-network-guard/actions/runs/40651106248)：静态负面测试删除 restricted impersonation 后，审计器先抛出通用 substring not found 而非专门 fail-closed 错误；Windows **SKIPPED**。
6. [#40651180261](https://github.com/KleeCat/claude-network-guard/actions/runs/40651180261)：静态测试仍断言旧的 `defaultPid != hardenedPid`；Windows **SKIPPED**。
7. [#40651265898](https://github.com/KleeCat/claude-network-guard/actions/runs/40651265898)：Python 检查成功，**Windows 实际 9 个 CASE 均通过**，但 PowerShell workflow 仍要求旧标记 A728_NO_PRIVILEGE_ENABLED_OR_MODIFIED，故 CI 结论失败；修复工作流校验后第八轮 #40651411773 完整 SUCCESS。

以上失败及修复不构成固定源码的生产验证。最终 C++ SHA 为 E88D5F...8CA3A3，任何源码修改都必须重新固定、重新审计并独立 Windows 复验。

## 5. 安全门禁和后续阻断

- 为每次 disposable Actions 验证，仅暂时为新增工作流自身准确 YAML 路径接入一次性 push 触发，触发后立即恢复为 **workflow_dispatch-only**；permissions.contents:read、checkout.persist-credentials:false、无上传动作。新增后仓库合计 **41 个 GitHub Actions workflows**，全仓库静态审计在内存中移除 one-shot 后验证手动只读。
- 原始 CreateProcessW 返回的高能力句柄不会因为随后新 DACL 或受限线程检查而失效；对象 owner、特权调用者、句柄泄漏与同用户进程控制并没有因此获得独立的强防护。
- 生产级来源认证仍无独立受保护凭据，A.7.25 中继和 A.7.26 转交盲区依旧；不能从 PID/DACL/随机名字推出密码学身份。完整 WFP writer 仍未执行，FILTER/事件归因、Claude/Clash/WSL/Fake-IP/IPv6 出口、端到端超时、TOCTOU 和 killswitch 均未验收。

**后续 A.7.29（建议）：**在纯 WFP-free 自建进程/Event 对照中，先用 DuplicateHandle 复制一个仅 QUERY/SYNCHRONIZE 的准确子进程 handle，再关闭全部原始高能力 PROCESS handle，验证此时是否还存在任何本测试留存路径可以进行进程句柄复制；保持私有 Job 可确认退出。测试仅覆盖本应用持有的句柄，不能假设 OS 中其他进程或特权调用者没有另一份副本。

## 6. 微软官方依据

- [Process Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)
- [OWNER RIGHTS SID](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers)
- [CreateRestrictedToken](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken)
- [DuplicateHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)

**最终：PRODUCTION NO-GO。完整 WFP 未运行或上传。真实 Claude、Clash/Mihomo、WSL、用户 HOST 网络/防火墙和原隔离 VM 均保持不变。**
