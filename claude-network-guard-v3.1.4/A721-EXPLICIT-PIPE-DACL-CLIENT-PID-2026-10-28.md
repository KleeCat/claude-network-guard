# A.7.21 — Windows 显式命名管道 DACL、错误客户端 PID 拒绝实验

**日期：2026-10-28 JST。最终结论：独立 WFP-free Windows 安全机制合成测试通过；生产 NO-GO。** 未创建 FIX12；原 FIX5–FIX11、A.7.19/A.7.20 原文件均未改动。没有执行或上传任何完整 WFP 程序。

## 1. 输入、源码与受限范围

- 新建独立测试源码：a721_explicit_pipe_acl_client_pid_windows_fixture.cpp，**准确 SHA-256：DE6CE163D82963DE5BCA55E92E4CEC92520725F76057CDA289F5987FE69E4798**。
- 配套 a721_explicit_acl_client_pid_audit.py 以源码字节 SHA-256 固定来源，审查不允许 WFP、WinHTTP、Winsock、任意外部进程创建/终止、远程线程及网络控制 API。
- 只运行 Windows 托管 runner 上的一次性 CNG-A721 自启动 EXE；只调用一次 CreateProcessW 代码位置，启动自己的测试可执行文件，并在 CREATE_SUSPENDED 状态下先指派到一次性的 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE Job。句柄保留、Job Close、子进程退出均经检查。没有使用真实 Claude/Clash/Mihomo/WSL/网络接口或原隔离 VM。
- 本机随机 128 位管道名称；使用 PIPE_ACCESS_INBOUND、FILE_FLAG_FIRST_PIPE_INSTANCE、FILE_FLAG_OVERLAPPED、PIPE_REJECT_REMOTE_CLIENTS；阻止第二同名服务端实例创建。
- 管道安全描述符由实际运行账户的 TokenUser SID 构造，使用 ConvertStringSecurityDescriptorToSecurityDescriptorW 从明确的受保护 SDDL DACL 创造；只有一个针对当前 TokenUser SID 的 allow ACE，非 Windows 默认 DACL。再次用 GetSecurityInfo、GetSecurityDescriptorDacl、GetAclInformation、GetAce、EqualSid 从**实际管道对象**读取并验证 SID、ACE 数量及 DACL 受保护标志。
- 此实验的单个 ACE 对当前 TokenUser SID 使用 GENERIC_ALL，目的是证明精确主体限制和同用户错误客户端反例，**不是生产最小权限**；任何以同一用户身份运行的进程也可能被 DACL 放行。没有直接模拟不同 OS 用户令牌、远程主机或跨 Session 的真实攻击。

## 2. Windows 实际合成安全场景：3/3 通过

成功 GitHub Actions：**https://github.com/KleeCat/claude-network-guard/actions/runs/40640165174**。测试提交 **94c2009c34af5d097bd55fb76d3985242ff3506a**。完成于 **2026-10-28 05:49:48 UTC / 14:49:48 JST**，结论 SUCCESS。

- Ubuntu **133/133 Python 安全与范围回归通过**：本阶段新 A721 源码测试 19 项、已有 A720 23 项、A719 17 项、仓库安全门禁增加到 74 项。Windows 另重复 A721 19 项来源静态检查；不能将这些检查当作新 Win32 运行场景。
- Windows Server 2022 MSVC /W4 /WX 编译无 WFP 自启动程序成功；dumpbin 导入确认包含 Advapi32/Bcrypt 的安全描述符、token/SID、ACL、named-pipe PID、Job、进程和取消 I/O API。未见列入禁止名单的 WFP、WinHTTP、WinInet、Winsock、Iphlpapi 或远程线程导入。PE 检查只覆盖直接导入，不是形式化安全证明。
- 真正 Windows API 合成场景恰好三项独立类型，全部通过：

| 场景 | 关键观察与断言 |
| --- | --- |
| EXPECTED_PINNED_SELF_CLIENT | GetSecurityInfo 实际返回受保护的单 TokenUser SID allow ACE；保留准确 self-child PROCESS 句柄，确认本实验 Job 成员、可执行文件路径，以及 GetNamedPipeClientProcessId 返回 PID 与准确子进程相同后，才调用应用数据读取函数并接受预期 payload。Job Close 后确认自身测试子进程结束。 |
| WRONG_CLIENT_FIRST_FAIL_CLOSED | 同一用户、同一测试 EXE 的另一子进程先于预期客户端连接。**用户级 DACL 不会拒绝它**；Windows GetNamedPipeClientProcessId 得到非预期 PID，且与准确错误子进程 PID 一致；服务端拒绝并关闭管道，绝未调用应用层读取分发；预期客户端保持 CREATE_SUSPENDED，从未运行。两名测试子进程均由本次 Job 关闭回收，未针对任何真实用户进程操作。 |
| EMPTY_DACL_DENIES_WRITE | 用受保护空 DACL D:P 创造独立本机命名管道，并通过实际 GetSecurityInfo 确认 ACE 个数为零。同一账户对它调用 CreateFileW(GENERIC_WRITE) 得到 ERROR_ACCESS_DENIED。它是**空 DACL 拒绝实验**，不是模拟某另一个用户被拒绝。 |

关键日志确认为：
- A721_EXACT_SINGLE_USER_DACL_CONFIRMED（两次）
- A721_EXPECTED_EXACT_PROCESS_PID_MATCHED_AND_DATA_ACCEPTED（一次）
- A721_SAME_USER_WRONG_PID_CONNECTED_BUT_REJECTED_BEFORE_READ（一次）
- A721_EXPECTED_CHILD_WAS_NEVER_RESUMED（一次）
- A721_EMPTY_DACL_CONFIRMED（一次）
- A721_EMPTY_DACL_REJECTED_OWN_TOKEN_WRITE（一次）
- A721_THREE_WFP_FREE_WINDOWS_CASES_PASSED=3
- A721_DEFAULT_DACL_REPLACED_BUT_SAME_USER_SPOOFING_NOT_SOLVED
- A721_PID_MATCH_NOT_CRYPTOGRAPHIC_IDENTITY
- A721_NO_FULL_WFP_BINARY_EXECUTED_OR_UPLOADED

GitHub API 对本次成功 run 返回**artifact 数量 0**，没有上传 EXE。

## 3. 保留首次失败记录

第一轮 Actions **https://github.com/KleeCat/claude-network-guard/actions/runs/40640060706** 的 Ubuntu 133/133 测试和 Windows MSVC /W4 /WX 编译均已通过，却在**运行任何 Windows 测试程序之前**因 dumpbin DLL 名称的大小写比较错误而失败：脚本将 bcrypt.dll 误判为没有 BCRYPT.dll。第二轮只将禁止与必需 DLL/导入检查改为 OrdinalIgnoreCase，**不删任何必须或禁止的 API**；对应运行 #40640165174 全部完成。首次失败不能记作 Windows 3/3 通过。

为了触发 CI 曾短暂对新增工作流的**自身准确路径**允许一次性 push，触发后立即移除。最终恢复提交 **c6e480e668e20955008fe83e9cebc18cac206aaa**；所有工作流安全预检在内存中移除准确 one-shot 触发后通过，A.7.21 最终仅 workflow_dispatch、permissions.contents:read、checkout.persist-credentials:false，且没有上传步骤。

## 4. 安全结论的边界

1. **PID 相符不是密码学身份认证。** GetNamedPipeClientProcessId 提供与某 pipe 实例相关的 OS 报告 PID，且本实验又结合保留 PROCESS 句柄、Job 成员与准确本机可执行文件路径减少测试夹具中的混淆，但不构成对不可信同用户进程、令牌窃取、注入/控制流程、继承既有句柄、PID 生命周期竞争或 relay 的全面保护。
2. **明确 TokenUser SID DACL 仍对全部同用户进程授权**，且测试使用 GENERIC_ALL，并未使用严格最小权限位、logon SID、独立受限 token、受控 IPC 握手密钥、双向身份认证、同用户恶意进程抢连压力测试或客户端 token 模拟。
3. 服务端面对错误连接采取拒绝并关闭管道，不会重试误认错误客户端为可信客户端；但未证明所有可用拒绝/重连方案满足业务可用性，也未对实际 Claude 运行做任何验收。
4. I/O 连接和读取的实验等待截止与取消兜底为一次性 fixture 范围；若取消不结束，则 fixture 使用 ExitProcess(74/75) 避免释放悬空的 OVERLAPPED 存储，**不可移植到真实长期运行的生产进程**。未证明整体 8000ms 硬时限或所有未知后代完全退出。
5. 完整 WFP/BFE、filter event attribution、真实 proxy/WSL/Fake-IP/IPv6 流量、生产网络 kill-switch、probe SHA256 校验到 CreateProcess 之间的 TOCTOU 均未解决，故**生产 NO-GO**。

## 5. 后续限定范围

下一步 A.7.22 可先设计并在完全无 WFP 的 Windows runner 测试中比较更窄的读写访问掩码、登录 SID 和客户端凭据/句柄绑定；负面验证来自**不同用户或限制 token**的访问拒绝，以及真实多线程句柄继承/连接抢占竞争。不能因为 A.7.21 三项通过就直接创建或执行 FIX12 WFP writer。

微软 API 文档：
- https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights
- https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid
- https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient
- https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew

**最终授权状态：PRODUCTION NO-GO。真实 HOST、Claude、Clash/Mihomo、WSL、网络、防火墙、原实验 VM 不触碰；完整 WFP EXE NOT RUN。**
