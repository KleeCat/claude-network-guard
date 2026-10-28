# A.7.24 — 创建即受限 DACL 与精确 PID 的同登录会话客户端抢连整合验证

**2026-10-28 JST。最终状态：208/208 Python 安全/来源测试及 5/5 真实 Windows WFP-free API 合成案例通过。生产 NO-GO。**

A.7.24 将 A.7.23 首次 CreateNamedPipeW 就使用受限 LOGON SID/OWNER RIGHTS DACL 的机制，与 A.7.21 操作系统报告客户端 PID 和准确持有的 PROCESS 句柄对照，整合在一份新的独立 WFP-free Windows 测试源内。它不是完整 CNG、FIX12 或生产客户端密码学认证。

## 1. 原件、来源和受限执行范围

- 新实验源：a724_atomic_acl_exact_pid_race_windows_fixture.cpp。完整 SHA-256 固定为 **C46BB9E5E402BC5BC6019B8F8BBF1EAAA77BB33AEA775180D55A5D5F981FD619**。a724_atomic_acl_pid_race_audit.py 对原始字节做 SHA-256 检查；test_a724_atomic_acl_pid_race_audit.py 新增 22 项来源/负面测试，严格审阅 API 调用位置、DACL 的创建时边界与错误客户端分支必须无法读取。
- 仅在 GitHub 一次性的 Windows Server 2022 runner 上执行本测试 EXE 以及其自身副本。测试子进程通过唯一 CreateProcessW 调用位置以 CREATE_SUSPENDED 和 bInheritHandles=FALSE 启动，先指派到独立的 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE Job，再按明确身份恢复自己的测试子进程。使用预先保留的准确进程句柄查询 Job、映像和 logon SID，并独立等待退出。
- 唯一的 TerminateProcess 源码位置仅用于本程序自己创建、尚未成功指派 Job 的挂起子进程的异常清理兜底，非针对已有外部进程。
- 原 FIX5–FIX11、A.7.19–A.7.23 C++ 文件均未改变，未创建 FIX12、未编译或执行完整 WFP writer。真实 Claude Desktop/Code/Cowork、Clash/Mihomo、WSL、宿主机网络/防火墙和原隔离 VM 均未被操作。

## 2. 同一份测试中的完整安全边界

### 创建时 DACL，而不是事后补救

- 每条管道名由 BCryptGenRandom 生成 128 位随机部分，包含 PIPE_REJECT_REMOTE_CLIENTS、FILE_FLAG_FIRST_PIPE_INSTANCE 和 FILE_FLAG_OVERLAPPED；服务端句柄不可继承。
- 从当前 token 的 TokenGroups 获取唯一已启用的 SE_GROUP_LOGON_ID。在**第一个 CreateNamedPipeW 调用时**就传入明确的受保护 SECURITY_ATTRIBUTES，而不是先生成宽泛 DACL 再调用 SetSecurityInfo。
- DACL 有且仅有两个 allow ACE：当前 LOGON SID 客户端 0x00100082（FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE），以及 OWNER RIGHTS 特殊 SID S-1-3-4 的 0x00020000（仅 READ_CONTROL）。客户端实际请求 FILE_WRITE_DATA | SYNCHRONIZE，不请求 GENERIC_WRITE、FILE_CREATE_PIPE_INSTANCE、WRITE_DAC 或写属性。
- 连接之前从实际命名管道对象通过 GetSecurityInfo、OWNER_SECURITY_INFORMATION、GetSecurityDescriptorDacl、GetAce、EqualSid、SE_DACL_PROTECTED 等核验 owner、两个 ACE、SID 和访问掩码。不调用 SetSecurityInfo 或 SetNamedSecurityInfo 更新对象。

### 正确客户端与错误客户端的进程身份对照

本轮刻意让两个客户端拥有**同一个登录 SID、同一测试 EXE 映像、同一个私有 Job**，并在独立准确的 PROCESS 句柄上核对 QueryFullProcessImageNameW、IsProcessInJob、GetTokenInformation(TokenGroups)。因此，单独依赖 DACL、同登录 SID、同 EXE 或 Job 成员身份都不能区分它们。

- **正确路径**：预先保留唯一预期子进程句柄，确认进程身份并 ResumeThread。ConnectNamedPipe 完成后，通过 GetNamedPipeClientProcessId 取得实际 PID，与 GetProcessId(预期子进程准确句柄) 比较一致，且此前应用读取计数为 0，才进入唯一 ReadApplicationAfterPidGate 入口；从真实 overlapped ReadFile 和 GetOverlappedResult 接收准确 CNG-A724-EXPECTED 测试载荷。关闭私有 Job 后确认自己的子进程退出。
- **错误客户端抢连路径**：预期子进程保持 CREATE_SUSPENDED，另一份相同 EXE、相同登录 SID、同一 Job 的错误子进程先恢复并用合法窄写权限成功连接。Windows 真实 GetNamedPipeClientProcessId 返回的 PID 与错误子进程准确句柄匹配，却与预期子进程 PID 不同。预期子进程仍处于挂起且存活状态。
- **Fail closed**：服务端对该错误连接绝不调用 ReadApplicationAfterPidGate、也不自动重试或恢复预期进程，而是关闭管道并关闭私有 Job；保留的两个准确 PROCESS 句柄均确认退出。全轮的应用读取入口计数**恰好为 1**，来自正确客户端，错误分支前后计数不变。
- 这是一份**固定源码调用路径 + 精确 Windows PID/句柄 + 测试读取入口计数**组成的合成证据，不代表内核没有缓冲错误客户端写入的数据，也不是覆盖所有可能应用读取路径的形式化证明。PID 不是密码学身份认证，不能自然抵御同用户恶意注入、客户端被控制、句柄转交或 relay。

## 3. 最终成功 GitHub Actions

**[GitHub Actions #40643777132](https://github.com/KleeCat/claude-network-guard/actions/runs/40643777132)**；测试提交 **cdfa9f8a96acc1329b637851b3ef46ac4632d495**；创建于 2026-10-28 06:25:36 UTC，完成于 **06:26:24 UTC，即 15:26:24 JST**。结论 **SUCCESS**。

- Ubuntu **208/208 Python 测试通过**：A724 新 22、A723 21、A722 23、A721 19、A720 23、A719 17、全仓库 guardrails 83 项。Windows 又重复了 A724 源码/负面检查，但不能把这些当成额外 Win32 运行案例。
- Windows Server 2022 以 MSVC **/W4 /WX** 编译独立自启动 EXE，并在实际执行前做 dumpbin PE 预检。包含预期 ACL/owner/Job/进程/PID/overlapped pipe API；不存在审阅名单内的 WFP、Winsock、WinHTTP、WinInet、Iphlpapi 或远程线程直接导入。这不等于对所有间接依赖的正式执行证明。
- **五种真实 Windows API 合成场景，5/5 PASS**：

| 唯一 A724_CASE_PASSED 标记 | 实际核验 |
| --- | --- |
| CREATE_TIME_LOGON_OWNER_RIGHTS_DACL | 第一次 CreateNamedPipeW 使用受保护的 LOGON SID + OWNER RIGHTS 精确 DACL，并从真实对象读回 |
| GENERIC_WRITE_DENIED_BEFORE_CONNECT | 过宽 GENERIC_WRITE 客户端请求被拒绝 |
| SECOND_PIPE_INSTANCE_DENIED | 同名第二服务端实例的创建请求被拒绝 |
| EXPECTED_EXACT_CHILD_ACCEPTED | 正确客户端真实连接 PID 与预先持有的目标 PROCESS 句柄匹配，读取只在 PID 核验后进入，载荷准确，Job 清理确认 |
| WRONG_SAME_LOGON_CLIENT_FAIL_CLOSED | 同 SID/映像/Job 的错误客户端抢连，其 PID 与预期 PID 不同；读取前关闭连接，预期进程未运行；两个准确子进程都被回收 |

- 运行日志包括 A724_VERIFIED_PID_BEFORE_APPLICATION_READ、A724_ROGUE_SAME_LOGON_SAME_IMAGE_SAME_JOB_CONNECTED、A724_WRONG_CLIENT_REJECTED_WITHOUT_APPLICATION_READ、A724_EXPECTED_CHILD_NEVER_RESUMED、A724_BOTH_EXACT_CHILDREN_EXIT_CONFIRMED、A724_FIVE_WFP_FREE_WINDOWS_SCENARIOS_PASSED=5、A724_APPLICATION_READ_ATTEMPTS_TOTAL=1，以及 A724_PRODUCTION_AUTHORIZED=False。
- 成功运行的 **artifacts=0**，没有完整 FIX11/FIX12/WFP 二进制编译、执行或上传，没有任何真实网络流量、WFP filter/BFE 或用户代理操作。

## 4. 必须保留的首次 CI 失败

**[首次 #40643647577](https://github.com/KleeCat/claude-network-guard/actions/runs/40643647577)**：Ubuntu 运行 208 项安全与来源检查，**207 项通过、1 项失败**；负面测试故意在错误客户端路径引入读取调用，审计器正确拒绝，却先报“通用调用数量变化”，没有返回预期的更具体“错误客户端不得读取应用数据”原因。该 run 的 Windows job **SKIPPED**，测试程序没有在 Windows 上编译或运行。

修正只调整静态审计的检查优先级，让错误客户端禁读规则先于一般 API 次数审查执行；**C++ 夹具源码哈希不变**。随后 CI #40643777132 全部通过。不可将失败 run 计为成功证据。

## 5. 安全门禁、开放风险和后续方向

- 两轮 CI 都短暂使用仅匹配新增工作流**自身准确路径**的 one-shot push 触发；每次触发后立即恢复仅 workflow_dispatch。最终恢复提交为 **47db942b29206be0555f6b262de290062d856dfd**。
- 本阶段仓库共 **37 个工作流**，A724 工作流为 workflow_dispatch-only、contents: read、checkout persist-credentials: false，不上传 EXE。成功的 Python 全仓库安全门禁在移除临时 bootstrap 后验证全体工作流仍手动只读。
- **生产强认证尚未解决**：同一登录 SID 仍可能有多个有权打开管道的本地进程；准确 PID/Job/映像检查是限定合成实验机制，不是独立秘密认证。未验证恶意 relay、句柄共享、注入、进程被控制、独立 OS 用户或不同登录 session。
- **完整墙钟截止和回滚尚未解决**：这个一次性 EXE 的 overlapped ReadFile、CancelIoEx 与无法完成时 ExitProcess 的 fail-closed 兜底不能直接用到生产长期进程。未知 Job 多级后代、FIX11 完整 RunPinnedProbe 8000ms 硬墙钟、probe 文件哈希检查与 CreateProcessW 间 TOCTOU 尚无充分真实验收。
- **WFP/真实联网行为仍未执行**：BFE/WFP writer/过滤器 ID 和事件归因、Claude/Clash/WSL/Fake-IP/IPv6 实际出口与 killswitch 没有安全隔离下的真实验证。**生产 NO-GO**。

下一步建议 **A.7.25**：继续只在 WFP-free disposable Windows runner 上构建可复现的本地句柄转交/relay/合法进程受控制反例，明确密钥保护边界；若实现 challenge-response，必须区分公开 nonce 与有独立保护的秘密，不能把单独使用 nonce 的握手称为密码学认证。同时增加取消完成与全调用墙钟上界的安全门槛。未经额外批准，不得运行完整 WFP writer 或改变真实 HOST 网络。

## 6. 微软 API 文档

- [Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)
- [GetNamedPipeClientProcessId](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid)
- [CreateNamedPipeW](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew)
- [ImpersonateNamedPipeClient](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient) — 其模拟的是最后一次从管道读取消息的客户端安全上下文，不能未读取即宣称安全身份认证；失败时必须拒绝后续受保护操作。

**最终授权：PRODUCTION NO-GO；完整 WFP NOT RUN；原 FIX11、真实 Claude/Clash/Mihomo/WSL/HOST 网络/防火墙及原实验 VM 保持不变。**
