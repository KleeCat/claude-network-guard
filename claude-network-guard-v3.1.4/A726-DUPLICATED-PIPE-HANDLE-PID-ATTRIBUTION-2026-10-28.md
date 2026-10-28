# A.7.26 — 命名管道句柄复制后，实际写入进程与客户端 PID 的归属差异

**2026-10-28 JST。最终结果：268/268 Python 安全/来源检查、6/6 Windows 真实合成场景通过。生产 NO-GO。**

本阶段新增独立的 Win32 WFP-free 测试，真实调用 DuplicateHandle 将合法客户端已经打开的命名管道句柄复制到另一个子进程。在本次 Windows Server 2022 runner 中，**原始打开者自然退出后，复制句柄的持有者仍然能够写入；GetNamedPipeClientProcessId 依然返回原打开者的 PID，而不是执行 WriteFile 的进程 PID**。所以正确的 PID 值不足以证明逐次写入者身份。

## 一、可审计来源及严格实验范围

- 唯一新增 C++ 独立实验：a726_duplicated_pipe_handle_writer_windows_fixture.cpp，源文件完整 SHA-256：**B29D7295028CBDA238630C70D0425FD9A4BA2916044C89A42795555E7824EDF0**。
- a726_duplicated_handle_pid_audit.py 严格固定 C++ 原始字节哈希、已审阅 Win32 API 调用点、两个精确自启动进程的句柄复制目标、创建时 DACL 以及两种 PID 检查的先后顺序。test_a726_duplicated_handle_pid_audit.py 新增 27 项静态和负面回归测试；全仓库 guardrails 增至 89 项。
- 只在 GitHub 托管 disposable Windows Server 2022 runner 上启动重命名的 CNG-A726 独立测试 EXE 及其**自身副本**，子进程先在 CREATE_SUSPENDED 状态创建，随即加入同一个仅供测试使用的 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE Job，再根据精确 PROCESS 句柄恢复。指派 Job 前发生错误时唯一的 TerminateProcess 兜底只面向本测试自己刚创建的挂起子进程。
- 没有按 PID 搜索或 OpenProcess 外部进程。拥有 Job、源与目标 PROCESS handle、映像路径和启用 LOGON SID 的核验全部针对本测试创建的准确子进程句柄。
- 所有管道名称由 BCryptGenRandom 产生 128 位随机后缀，限制在本机专用 CNG-A726 前缀，使用 PIPE_REJECT_REMOTE_CLIENTS、FILE_FLAG_FIRST_PIPE_INSTANCE 和 overlapped I/O；禁止继承服务端或复制客户端句柄。源和目标角色通过受限本地控制管道传递仅在对应进程中有效的句柄数值，没有将其记录到 CI 输出。
- 原 FIX5–FIX11 与 A.7.19–A.7.25 源码不变，没有创建 FIX12，没有编译、执行或上传完整 WFP lab writer，没有修改任何真实 Claude Desktop/Code/Cowork、Clash/Mihomo、WSL、宿主网络、防火墙、BFE/WFP 或原 Hyper-V 隔离 VM。

## 二、创建时 DACL 及精确句柄转交

### 首次创建即受限的三条管道

目标数据管道的 LOGON SID allow ACE 为 **0x00100082：FILE_WRITE_DATA + FILE_READ_ATTRIBUTES + SYNCHRONIZE**；两条双向本地控制管道为 **0x00100083：FILE_READ_DATA + FILE_WRITE_DATA + FILE_READ_ATTRIBUTES + SYNCHRONIZE**。三者均有第二条 OWNER RIGHTS（S-1-3-4）ACE，仅 READ_CONTROL 0x00020000。

服务端在第一次 CreateNamedPipeW 就传入受保护 SECURITY_ATTRIBUTES，随后在任何客户端连接之前通过 GetSecurityInfo、GetSecurityDescriptorDacl、GetAce、EqualSid 及 owner 信息真实回读。这些客户端 ACE 都**没有 FILE_CREATE_PIPE_INSTANCE、GENERIC_WRITE 或 WRITE_DAC**。完全不使用 SetSecurityInfo 或 SetNamedSecurityInfo 的创建后权限变更方式。

### 精确的 Win32 复制流程

1. 父进程把自己的同一测试 EXE 分别启动为**预期原始打开者**和**另一个待接收复制句柄的写入者**。两个准确进程的 PID 不同，均处于初始挂起状态、同一个 LOGON SID 和专用 Job，进程完整映像与 Job 成员身份均独立核验。
2. 只恢复原始打开者。它调用 CreateFileW 打开数据管道，然后将**原始打开句柄在其自身进程内的数值**写入经过对端 PID 核验的第一条安全控制管道。它没有向数据管道写应用载荷。
3. 父进程从经过核验的原始打开者获得 handle 数值后，真实调用 DuplicateHandle，**源 PROCESS handle = 原打开者准确句柄，目标 PROCESS handle = 另一个已挂起的自启动子进程准确句柄**。参数选择 DUPLICATE_SAME_ACCESS、bInheritHandle=FALSE，没有 OpenProcess、已知外部 PID 或用户系统句柄。
4. 父进程给原打开者发送复制完成确认；原打开者关闭控制和原始客户端句柄，**自然退出、退出码为 0**。父进程在恢复第二子进程之前等待并确认，不将 Job 强制杀死作为成功依据。
5. 此时目标管道的 GetNamedPipeClientProcessId 在原打开者**已经退出后**仍然报告原打开者的 PID。父进程随后恢复第二子进程，验证它通过第二条安全控制管道接收了**只在该进程句柄表有效的远端 handle 数值**。
6. 第二子进程没有以名字调用 CreateFileW 打开目标数据管道。它用 GetHandleInformation 确认复制句柄存在且不可继承，再通过这个 handle 执行 WriteFile，发送唯一测试内容 A726-WRITTEN-BY-DUPLICATE-HOLDER。它关闭句柄并**自然退出、退出码为 0**。
7. 受保护服务端随后再检查：GetNamedPipeClientProcessId **等于原打开者 PID、且不等于实际写入者 PID**。只在这些条件下进入应用 ReadFile，读到来自第二进程的完整测试字节；随后关闭管道/Job 并使用准确进程句柄确认两个子进程均已退出。

**区别于 A.7.25：**上轮由合法进程收到另一进程的消息后自己重新 WriteFile；本阶段由**另一个进程持有真正复制的同一 pipe client handle 并直接调用 WriteFile**。服务端客户端 PID 的身份归属没有随着写操作的进程变化。

## 三、最终成功的真实 Windows CI

**[GitHub Actions 成功 #40647527435](https://github.com/KleeCat/claude-network-guard/actions/runs/40647527435)**：测试源码提交 f0749795ae9f2d1064f8ab6ea804b06ca9eb1725，开始于 **2026-10-28 07:02:27 UTC（16:02:27 JST）**，完成于 **07:03:06 UTC（16:03:06 JST）**，GitHub API conclusion **SUCCESS**。

- Ubuntu **268/268 Python 测试 OK**：A.7.26 27 项、A.7.25 27 项、A.7.24 22 项、A.7.23 21 项、A.7.22 23 项、A.7.21 19 项、A.7.20 23 项、A.7.19 17 项、全仓库 guardrails 89 项。Windows 上重复的 A.7.26 来源测试不是新增的 Win32 实测场景。
- Windows 使用 MSVC **/W4 /WX** 编译唯一 WFP-free 自启动测试 EXE，执行前以 dumpbin 检查 PE 导入。经过审阅的 DuplicateHandle、Job、ACL、GetNamedPipeClientProcessId、ReadFile/WriteFile API 均存在，WFP、Winsock、WinHTTP、WinInet、Iphlpapi、CreateRemoteThread 和直接 OpenProcess 导入被门禁禁止。PE 预检不是所有间接执行路径的形式化证明。
- **恰好六种 Windows 真正合成 API 场景通过：**

| 唯一 A726_CASE_PASSED 标记 | Windows 实际验证 |
| --- | --- |
| CREATE_TIME_TARGET_AND_CONTROL_DACLS | 目标管道/控制管道均创建时受限，owner 和两个真实 ACE 回读正确 |
| GENERIC_WRITE_DENIED | 过宽客户端 GENERIC_WRITE 请求被拒绝 |
| SECOND_INSTANCE_DENIED | 另外一个同名服务端实例创建被拒绝 |
| DIRECT_EXPECTED_PID_ACCEPTED | 正确的直接连接者 PID 与已持有的 PROCESS handle 匹配，应用数据在核验后读取，自启动子进程自然退出 0 |
| WRONG_DIRECT_CLIENT_FAIL_CLOSED | 同登录 SID/EXE/Job 的错误 PID 被拒绝，预期子进程仍挂起，应用读取计数不变，Job 关停后准确确认自身进程退出 |
| DUPLICATED_PIPE_HANDLE_PID_ATTRIBUTION_BLIND_SPOT | 原打开者先自然退出 0，复制目标随后真实写入且自然退出 0；服务端 PID 仍为原打开者，实际读取到复制目标所写字节 |

- 原始日志有 A726_OPENER_NATURAL_EXIT_ZERO_BEFORE_WRITER_RESUMED、A726_ORIGINAL_OPENER_PID_REPORTED_AFTER_NATURAL_EXIT、A726_DIFFERENT_CHILD_WROTE_THROUGH_DUPLICATED_PIPE_HANDLE、A726_WRITER_NATURAL_EXIT_ZERO_CONFIRMED、A726_EXPECTED_AND_WRITER_EXACT_JOB_CLEANUP_CONFIRMED、A726_SIX_WFP_FREE_WIN32_SCENARIOS_PASSED=6、A726_APPLICATION_READ_ENTRIES_TOTAL=2、A726_PRODUCTION_AUTHORIZED=False。
- GitHub API 返回 **artifacts = 0**；没有执行、编译或上传任何完整 WFP writer / FIX11 / FIX12。

## 四、严格保留失败的第一轮 CI

**[GitHub Actions 失败 #40647331541](https://github.com/KleeCat/claude-network-guard/actions/runs/40647331541)**：在 Ubuntu 静态检查阶段，审计器曾要求旧版 const 局部句柄值声明，而经过审阅的源码已经把它改成需要传给 overlapped I/O 可写缓冲区的普通变量；同时审计器中载荷符号出现次数不匹配。这导致 **268 项 Python 测试出现 14 failures、1 error，Windows job SKIPPED**：当时没有编译或运行 Windows 夹具。

之后只修正静态审计器及其负面测试，使其与实际源码一致，同时提高对“写入者 PID 校验之前不能读取应用数据”的时序检查优先级。**C++ 固定 SHA-256 未改变**。第二轮 #40647527435 才取得 268/268 + 6/6 全部成功；两次 CI 不混淆、不把失败运行当成功证据。

## 五、不得扩大解释的安全边界及下一阶段

1. **复制句柄需要权限**。微软官方文档规定源与目标进程句柄必须具有 PROCESS_DUP_HANDLE。此实验父进程故意通过 CreateProcessW 获得两个**自己创建的**进程的有效句柄，没有模拟第三方低权限进程强行窃取句柄或提权。结果说明**在合法客户端句柄被有权者复制或交付时，PID 不再能证明每一次写入的真实进程身份**；并非说明任何进程都能无条件复制。
2. **同用户 SID/owner/Job/映像/精确 PID 都不是逐消息秘密身份凭据**。它们能拒绝某些直接错误连接，但不防已合法打开的句柄被转交或被授权者代理写入。没有证明抗本地注入、任意外部句柄窃取或所有 Windows 版本上的行为。
3. **控制管道本身不是生产强认证协议**：本实验通过自有进程身份和受限本地 DACL 交付 process-local handle 数值，不含抗恶意同会话进程的独立受保护秘密，也未证明安全 nonce/证书挑战认证。
4. **端到端清理/硬截止未解决**：overlapped I/O 超时后的 CancelIoEx 等待和无法结算时的 ExitProcess 仅适用于一次性测试；真实 RunPinnedProbe 整段 8000ms 墙钟、未知 Job 后代退出、hash-to-CreateProcess TOCTOU 及异常恢复仍未独立验收。
5. **未测试真实 WFP 防泄漏**：BFE/WFP 写入、过滤器精确事件归因、Claude、Clash/WSL、Fake-IP/IPv6、生产 killswitch 和网络出口拦截均未执行。**生产 NO-GO**。

**建议 A.7.27：**继续在 WFP-free disposable Windows 环境中定义可验证的客户端句柄能力模型、句柄转交者的权限边界以及可信工作负载/服务间的身份绑定，讨论密码学握手时必须明确独立的秘密如何保管及 relay/被控制客户端的威胁。不能把公开 nonce、随机管道名或 PID 直接称为强认证。

## 六、官方 Windows 文档

- [DuplicateHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)：两端需 PROCESS_DUP_HANDLE，复制引用相同对象且目标 handle 值只在目标进程内有效。
- [GetNamedPipeClientProcessId](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid)：只提供管道实例的客户端 PID，不承诺逐次 WriteFile 的调用者认证。
- [Object Duplication](https://learn.microsoft.com/en-us/windows/win32/sync/object-duplication)：跨进程复制后需另用 IPC 传递目标句柄数值。
- [Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)：FILE_CREATE_PIPE_INSTANCE 与具体权限位。

**最终状态：PRODUCTION NO-GO；完整 WFP 未运行；原 FIX11、真实 Claude/Clash/Mihomo/WSL/用户 HOST 网络防火墙和原隔离 VM 均未触碰。**
