# A.7.23 — Win32 命名管道首次创建即受限 DACL、登录 SID 与 OWNER RIGHTS 权限对照

**日期：2026-10-28（JST）。最终验证：183/183 Python 安全与来源检查、8/8 Windows 真实 WFP-free 合成 API 场景成功。生产仍然 NO-GO。**

本次没有创建 FIX12，没有改动 FIX5–FIX11 或 A.7.19–A.7.22 原件；不运行或上传完整 WFP writer。此前 A.7.22 的“先建立单用户 GENERIC_ALL 管道、再调用 SetSecurityInfo 收紧”的临时宽授权窗口，已在本次**独立测试夹具的创建流程中消除**，并未修改真实 CNG 产品源码。

## 1. 可复现输入和严格实验范围

- 新独立 C++ 文件：a723_create_time_logon_owner_rights_windows_fixture.cpp，完整 SHA-256 **B44AE4A1D953627DA7C2D7AE289C6659553133DB22B58BDCF7399D69D5E1FF7F**。a723_create_time_security_audit.py 逐字节固定源码，并限定 API/调用点/实际验证标记；test_a723_create_time_security_audit.py 有 21 项静态负例及来源测试。
- WFP-free Windows runner 上只执行这一个一次性本机测试 EXE。不创建子进程；不调用 WFP/网络代理/WinHTTP/Winsock/实际外部 OpenProcess/TerminateProcess 等源码路径；不操作或接触任何真实 Claude、Clash/Mihomo、WSL、HOST 网络与防火墙、Hyper-V 原隔离 VM 或 WFP/BFE。
- 随机 128 位本机管道名称、PIPE_REJECT_REMOTE_CLIENTS、FILE_FLAG_FIRST_PIPE_INSTANCE、FILE_FLAG_OVERLAPPED、不可继承的服务端句柄。两个对照对象都在各自第一个 CreateNamedPipeW 调用中传入受保护的明确 SECURITY_ATTRIBUTES DACL，**没有默认 DACL 过渡期，也没有 SetSecurityInfo / SetNamedSecurityInfo 后续变更调用**。
- 不使用单纯 TokenUser SID 作为对象客户端 ACE：通过 GetTokenInformation(TokenGroups) 精确查找唯一已启用的 SE_GROUP_LOGON_ID，提取该登录会话 SID 并以 ConvertSidToStringSidW 构造 DACL。不会在日志中输出用户或登录 SID。
- 管道客户端 ACE 精确是 **0x00100082 = FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE**，仍不含 FILE_CREATE_PIPE_INSTANCE（与 FILE_APPEND_DATA 使用相同的 0x4 位）、FILE_WRITE_ATTRIBUTES、FILE_WRITE_EA 或 GENERIC_WRITE。合法客户端 CreateFileW 实际只请求 **FILE_WRITE_DATA | SYNCHRONIZE**。
- 加固对象另有第二个 **OWNER RIGHTS（S-1-3-4）ACE，精确授予 READ_CONTROL（0x00020000），未授予 WRITE_DAC**。对照对象仅少了这个 ACE，其余管道客户端 ACE/创建时点/当前 token 环境保持一致。对象实际创建后，**在任何客户端连接前**，通过 GetSecurityInfo、OWNER_SECURITY_INFORMATION、GetSecurityDescriptorDacl、SE_DACL_PROTECTED、GetAce、EqualSid、Mask、ACE 数量及 TokenOwner 对照核验了真正的对象安全属性。
- OWNER RIGHTS 是 Windows 安全主体的特殊 SID，不是普通的“当前用户 SID”。Windows 文档指出具有 OWNER RIGHTS ACE 时可阻止对象 owner 的默认隐含 READ_CONTROL/WRITE_DAC 的直接赋予；本阶段有真正 Windows 权限请求的对照证据，而不仅靠文档推理。

## 2. 成功 Windows CI、时间及证据

**[GitHub Actions #40642735705](https://github.com/KleeCat/claude-network-guard/actions/runs/40642735705)**；运行源码 commit **af978c19dd16d00785b783abd3f8fedde1b2cc5f**；2026-10-28 06:15:17 UTC 开始、**06:16:03 UTC 完成 = 15:16:03 JST**；最终 conclusion **SUCCESS**。

- Ubuntu Python **183/183 OK**：本阶段 A.7.23 新增 **21** 项，A.7.22 **23** 项，A.7.21 **19** 项，A.7.20 **23** 项，A.7.19 **17** 项，全仓库 guardrails 本次扩展至 **80** 项。Windows 另重复 21 项 A.7.23 源码安全审计，**不是另外 21 次 Windows API 实测**。
- GitHub 托管 Windows Server 2022 以 MSVC **/W4 /WX** 编译一次性测试 EXE，并在**执行前**进行 dumpbin PE 直接导入检查：预期本机 ACL/token/SID/管道 API 存在，列入禁止名单的 WFP、Winsock、WinHTTP、WinInet、Iphlpapi、远程线程/外部进程创建导入不存在。PE 直接导入检查不能证明所有运行时行为；完整源码仍受精确哈希及静态调用点审查。
- **8/8 独立类型的 Win32 合成安全案例通过**，以下每个 A723_CASE_PASSED 标记在 Windows 原日志中出现一次：

| 案例 | Windows 真实观察 |
| --- | --- |
| CREATE_TIME_EXACT_DACL | 首次 CreateNamedPipeW 就传入受保护 DACL；在客户端连接前独立读回 LOGON SID allow ACE 0x00100082 与 OWNER RIGHTS 仅 READ_CONTROL ACE 0x00020000，确认默认 TokenOwner 与实际 owner 对应 |
| DEFAULT_OWNER_WRITE_DAC_CONTROL | **单独**的窄 DACL 管道（同登录 SID、同样首次创建时受限，但故意没有 OWNER RIGHTS ACE），当前 owner 进程请求 FILE_WRITE_DATA+SYNCHRONIZE+WRITE_DAC **实际成功**；日志 A723_OWNER_CONTROL_WIN32=0 OPENED=1 |
| OWNER_RIGHTS_WRITE_DAC_REJECTED | 加固管道执行相同权限请求，被 Windows **ERROR_ACCESS_DENIED 5** 拒绝；日志 A723_OWNER_RIGHTS_WIN32=5 OPENED=0 |
| GENERIC_WRITE_REJECTED | 精确加固管道不允许客户端 GENERIC_WRITE 请求，返回访问拒绝 |
| WRITE_ATTRIBUTES_REJECTED | FILE_WRITE_ATTRIBUTES 请求返回访问拒绝 |
| SECOND_INSTANCE_DENIED_FROM_CREATION | 在允许最多两个同名实例的设置下，试图创建第二服务端被拒绝，**A723_SECOND_SERVER_WIN32=5**；未依赖 FILE_FLAG_FIRST_PIPE_INSTANCE 限制第二实例这一单独机制来误判权限效果 |
| DENY_ONLY_LOGON_TOKEN_DENIED | 用 CreateRestrictedToken 将**本次自身 token 的 LOGON SID** 置为 deny-only，读取 TokenGroups 确认 SE_GROUP_USE_FOR_DENY_ONLY、撤销 enabled，然后经 DuplicateTokenEx、ImpersonateLoggedOnUser 实际请求客户端最窄写入被拒绝，之后 RevertToSelf |
| NARROW_CLIENT_WRITES_AFTER_ATOMIC_DACL | 在首次创建即完成 DACL 的真实管道上，合法客户端仍用 FILE_WRITE_DATA+SYNCHRONIZE 完成 CreateFileW / WriteFile；服务端 ReadFile + GetOverlappedResult 核验完整测试消息 |

- CI 输出 A723_EIGHT_WFP_FREE_WINDOWS_CASES_PASSED=8，以及 A723_FIRST_CREATE_NAMED_PIPE_HAS_EXPLICIT_NARROW_DACL、A723_NO_POST_CREATE_DACL_UPDATE_OR_BROAD_CREATE_WINDOW。
- 成功运行的 GitHub API artifacts 数量 **0**。本 workflow 没有编译、执行、上传完整 FIX11/FIX12/WFP writer；无真实 WFP 过滤器、网络 egress 或 Claude 流量。

## 3. 与 A.7.22 的安全增量及不能泛化的限制

上阶段 A.7.22 的一次性夹具使用先创建后收紧 DACL，因此不能排除创建到变更之间的抢连或被修改窗口。本阶段**仅对全新的独立一次性 Win32 fixture**证明 DACL 随初始 CreateNamedPipeW 一并建立、创建后无需任何 DACL 修改；同时复现了 owner 默认 WRITE_DAC 能力，并在 OWNER RIGHTS 精确 READ_CONTROL ACE 存在时实际消除了**本次 owner token 对该 pipe 的相同 WRITE_DAC 请求**。

但不能宣称生产、其他 Windows token 或高权限上下文已经安全：

1. **同一登录 SID 仍包含多个进程。** 使用 LOGON SID 可以缩小按 TokenUser SID 授权的会话范围，但不是对同一会话每个独立进程的唯一认证。任何具有该登录 SID 且符合访问约束的进程仍可能连接。未执行来自另一个真实操作系统登录会话/不同账户的连接实验；deny-only token 模拟并非跨会话实测。
2. **OWNER RIGHTS 验证针对确定的本机 token/请求。** OWNER RIGHTS ACE 明确改变本实验对象 owner 对 WRITE_DAC 的隐含权限效果；并未验证管理员特殊权限、SeTakeOwnershipPrivilege/SeRestorePrivilege、合法安全描述符更改授权链或真实恶意进程的提权能力。不能从一次拒绝推导所有对象控制能力被彻底消除。
3. **本阶段不验证外来客户端 PID 或握手。** A.7.21 之前使用自启动子进程和 OS 报告的 GetNamedPipeClientProcessId 进行错误客户端抢连拒绝，但这里为限定创建时间与所有者权限，只有本进程测试线程和自身 token；两段证据尚未在一个完整可信客户端握手中整合。PID 相符本身也不是密码学身份认证，尚未证明抗同用户注入、relay、句柄转交或竞争。
4. **无端到端硬超时证明。** 一次性 fixture 的 overlapped read、CancelIoEx 与 ExitProcess 失败兜底不能作为生产长期进程的安全策略；FIX11 的整个 RunPinnedProbe 8000ms 墙钟、未知后代退出以及源码哈希到 CreateProcessW 的 TOCTOU 尚未解决。
5. **没有 WFP 或真实网络泄漏证据。** 真实 BFE/WFP、filter ID 回读和事件归因、代理/WSL/Fake-IP/IPv6 路由、Claude Desktop/Code/Cowork 运行以及产品 killswitch 均未经过隔离验收。因此生产仍 NO-GO。

## 4. 仓库和持续安全门禁

A.7.23 首次 Windows CI 即成功，没有本阶段失败 CI 需要抵消或另算。为触发这一次 CI，新增 workflow 曾在其**自身准确 YAML 路径**上暂时接入 one-shot push，触发后立即恢复仅 workflow_dispatch；恢复提交 **b15579a3f3929f5af322f85b6e6b260a532d0415**。仓库新增后共有 **36** 个 workflow；本阶段 workflow 只有 workflow_dispatch、permissions.contents:read、checkout.persist-credentials:false，无 artifact upload。成功运行的守门审计在临时触发被移除后的仓库内容上核验全部 workflow 手动且只读。

本阶段没有更改 FIX11 或任何需要 WFP 的二进制运行许可，生产**继续 NO-GO**。

## 5. 后续限定建议

**A.7.24 建议：**把 A.7.23 的首次创建即受限 Logon SID + OWNER RIGHTS 对象模型，与 A.7.21 的准确自启动客户端 PID/Job/可执行文件来源检查在单独 WFP-free Windows runner 的同一 IPC 流程内集成；增加同一登录会话下两个自启动测试进程的抢连负面案例和客户端 token/SID 检查，明确 fail-closed 前后的应用数据读入边界。仍需独立检验客户端真正的凭据绑定与防 relay，不能把“PID 报告”直接称为强认证。所有试验应限于 disposable runner，不打开原隔离 VM，更不能运行完整 WFP writer。

## 6. 参考微软官方文档

- [Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)
- [Security Identifiers — OWNER RIGHTS S-1-3-4](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers)
- [TOKEN_GROUPS / SE_GROUP_LOGON_ID](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-token_groups)
- [CreateRestrictedToken](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken)
- [GetNamedPipeClientProcessId](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid)

**最终授权状态：PRODUCTION NO-GO；完整 WFP 程序 NOT RUN；真实 Claude、Clash/Mihomo、WSL、HOST、网络、防火墙与原隔离 VM 均未改动。**
