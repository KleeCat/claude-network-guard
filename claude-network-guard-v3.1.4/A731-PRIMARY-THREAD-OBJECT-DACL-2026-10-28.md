# A.7.31 — 主线程对象的独立 DACL：进程受限不代表线程受限

**日期：2026-10-28 JST。真实 GitHub Actions 成功 #40652724678；406/406 Python 安全/来源/仓库测试 PASS，10/10 Windows WFP-free OS 合成案例 PASS。生产 NO-GO。**

## 1. 目的、边界和精确来源

在 A.7.28–A.7.29 已证实进程对象 `PROCESS_DUP_HANDLE` 权限边界及已有高能力句柄无法被后续 DACL 撤销之后，本阶段检查另一个经常被误认为已同时覆盖的对象：**同一个子进程的主线程**。`lpProcessAttributes` 与 `lpThreadAttributes` 是 `CreateProcessW` 的独立输入，进程对象权限限制不代表主线程对象默认安全描述符也已最小化。

- 仓库源：`a731_thread_dacl_process_isolation_windows_fixture.cpp`，确切源码 SHA-256 固定为 **F595B8E0C9A9EAFCA5CC4250D1F563AB4B897F90B22BBE3F5C45CDA6C64D035B**。独立 `a731_thread_object_dacl_audit.py` 固定全字节哈希、线程 API 来源和安全边界；`test_a731_thread_object_dacl_audit.py` 新增 **21** 项来源/负面安全测试。
- 仅在**一次性 GitHub Windows Server 2022 runner** 上使用本实验的 `CNG-A731-thread.exe` 创建两份自己 EXE 的**挂起**子进程。两个实验进程都在首次 CreateProcessW 就使用同一份受保护 PROCESS DACL；仅 `lpThreadAttributes` 不同：对照使用线程默认 DACL，另一份主线程使用受保护、按 LOGON SID/OWNER RIGHTS 精确授权的 THREAD DACL。
- 两个准确子进程分别纳入各自 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job，独立验证主线程 TID、归属 PID、同登录 token、可执行文件与对象安全描述符。**整个测试不调用 SetThreadContext、ResumeThread 或任何真实线程上下文修改**。私有 Job 结束后确认子进程退出。
- 只使用本人拥有的测试进程、线程和一次性 Event，未访问任何真实 Claude/Clash/Mihomo/WSL、HOST、网络、防火墙、原隔离 VM；原 FIX5–FIX11 和此前 A7.19–A7.30 全部原件不变。完整 WFP writer 没有编译、执行或上传。

## 2. Windows 权限请求：真实对象而非静态假设

- 使用临时 CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) + DuplicateTokenEx / ImpersonateLoggedOnUser 为**本测试线程**建立已验证没有启用 SeDebugPrivilege 的非特权访问检查上下文，结束后 RevertToSelf。未更改进程 primary token 或系统权限。
- 两个实验的 PROCESS DACL **均**受保护，因此对线程对象权限结果的差异不能归因于进程 DACL 是否加固。
- 加固主线程在 CreateProcessW 时直接指定受保护的线程 DACL（LOGON SID narrow query/wait/read control + OWNER RIGHTS 仅 READ_CONTROL），并从**实际线程对象**读取和验证 owner、ACE SID、精确掩码与 DACL 保护标志，先于访问负例。没有通过事后 SetSecurityInfo 收紧。
- 实际 OpenThread 请求的返回值：加固线程查询和等待 **0（允许）**；`THREAD_SET_CONTEXT` **5（拒绝）**；`THREAD_SUSPEND_RESUME` **5（拒绝）**；`THREAD_TERMINATE` **5（拒绝）**。同样已硬化进程对象、但使用默认线程 DACL 的另一子进程，重新打开 `THREAD_SET_CONTEXT` 与 `THREAD_SUSPEND_RESUME` 均为 **0（允许）**。
- 即使线程对象创建时已硬化，创建者**原有** CREATEPROCESS 返回的主线程句柄仍可 DuplicateHandle 出一个具备 THREAD_SET_CONTEXT 的新线程句柄。只验证复制与目标句柄旗标，不执行上下文修改。这是历史能力不被新授权规则自动撤销的残余边界。

## 3. 原始 Actions 证据

**[GitHub Actions #40652724678](https://github.com/KleeCat/claude-network-guard/actions/runs/40652724678)**。源码运行提交 **c7094f8413cd5c600a1573e18a1750a804020230**。GitHub run 创建于 **2026-10-28 07:50:58 UTC**，**07:51:49 UTC = 16:51:49 JST** 完成，最终 **SUCCESS**。

- Ubuntu **406/406 Python tests OK**；其中 A7.31 新增 **21** 项，其余为 A7.19–A7.30 既有静态负面测试及全仓库 guardrails，Windows 又重复 A7.31 的来源审计，**不能计为新的 API 案例**。
- Windows 自有测试程序经 MSVC **/W4 /WX** 编译和 PE 预检，未出现 WFP、网络或线程上下文修改相关禁止导入；只执行 WFP-free 测试 EXE。
- **10/10** 唯一 Windows 合成场景 PASS：

| 实际唯一案例 | OS 检查 |
| --- | --- |
| TWO_SUSPENDED_PROCESSES_BOTH_PROCESS_DACL_HARDENED | 两份自己的挂起子进程都采用相同保护进程 DACL |
| CREATE_TIME_EXACT_THREAD_OWNER_RIGHTS_DACL | 加固主线程首次创建即受限，真实线程 DACL 读回 |
| HARDENED_THREAD_QUERY_AND_WAIT_ALLOWED | OpenThread query/wait 返回 0 |
| HARDENED_THREAD_SET_CONTEXT_DENIED | OpenThread SET_CONTEXT 返回 Win32 5 |
| HARDENED_THREAD_SUSPEND_RESUME_DENIED | OpenThread SUSPEND_RESUME 返回 Win32 5 |
| HARDENED_THREAD_TERMINATE_DENIED | OpenThread TERMINATE 返回 Win32 5 |
| DEFAULT_THREAD_SET_CONTEXT_OPEN_ALLOWED | 默认 DACL 主线程 SET_CONTEXT 请求返回 0 |
| DEFAULT_THREAD_SUSPEND_RESUME_OPEN_ALLOWED | 默认 DACL 主线程 SUSPEND_RESUME 请求返回 0 |
| CREATOR_RETAINED_FULL_THREAD_HANDLE_STILL_PRIVILEGED | 创建者原持有主线程句柄仍可复制带 SET_CONTEXT 权限的句柄 |
| BOTH_SUSPENDED_CHILD_JOBS_CLOSED_AND_EXIT_CONFIRMED | 关闭两个准确私有 Job，确认两个自身子进程均退出 |

- 日志 `A731_RESTRICTED_THREAD_SEDEBUG_DISABLED_CONFIRMED`、`A731_HARDENED_THREAD_QUERY_WAIT_WIN32=0`、`A731_HARDENED_THREAD_SET_CONTEXT_WIN32=5`、`A731_HARDENED_THREAD_SUSPEND_RESUME_WIN32=5`、`A731_HARDENED_THREAD_TERMINATE_WIN32=5`、`A731_DEFAULT_THREAD_SET_CONTEXT_WIN32=0`、`A731_DEFAULT_THREAD_SUSPEND_RESUME_WIN32=0`、`A731_TEN_WFP_FREE_WINDOWS_CASES_PASSED=10`、`A731_NO_SET_THREAD_CONTEXT_OR_THREAD_RESUME_EXECUTED`。
- **artifacts=0**。本阶段首次 CI 即成功，没有失败 A7.31 run。触发时短暂启用仅命中新 workflow 自身 YAML 路径的单次 push，测试后已恢复只允许 workflow_dispatch，contents:read、checkout.persist-credentials:false、无上传动作。仓库工作流总数 **44**。

## 4. 限制与下一阶段的硬阻断

本实验说明 Windows PROCESS DACL 与 THREAD DACL 彼此独立；加固主线程的 ACL 在本次已验证的受限令牌下确实限制新打开；创建者原先已有的高权限 THREAD handle 仍是潜在能力。实验不证明全系统进程/线程句柄已收敛，不代表所有同会话进程、管理员、SeDebug 或恶意注入均被阻断，也不构成消息来源加密认证。

此前 A7.25–A7.26 的进程间 relay/复制客户端 pipe handle 造成的 PID 归属盲区没有消失，FIX11 完整 8000ms 硬墙钟/TOCTOU/未知后代、真实 WFP filter 事件 ID 归因、IPv6、Fake-IP、WSL、代理出口、故障恢复、killswitch 仍缺少需要**另行授权的独立隔离 VM**中的正式实测。

**下一项有实质意义的主线工作**是审核隔离 WFP 验收的 Scope/Rollback/Evidence 三联单，明确完全独立测试环境与用户授权；在此之前不要继续从 WFP-free 句柄案例推断生产防泄漏结论。准备卡片不代表执行许可。

## 5. 官方文档

- [CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)
- [Thread Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/thread-security-and-access-rights)
- [OpenThread](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openthread)
- [DuplicateHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)

**最终：PRODUCTION NO-GO；完整 WFP 未运行；真实 Claude、Clash/Mihomo、WSL、用户 HOST 网络/防火墙与原实验 VM 未改动。**
