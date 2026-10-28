# A.7.22 — Windows 命名管道精确授权与受限令牌实验

**日期：2026-10-28 JST。最终状态：WFP-free Windows 机制测试 PASS；生产 NO-GO。** 本阶段没有创建 FIX12，没有运行或上传完整 WFP 程序，原 FIX5–FIX11 及 A.7.19–A.7.21 实验保持不变。

## 1. 可核实源码和实验边界

- 新的独立无 WFP 自进程测试：a722_minimal_acl_restricted_token_windows_fixture.cpp，最终准确 SHA-256：**4CCFC1362ECB93F39AAAF5D265B920F691477EF45833379E1F0BCFB72C9006CB**。a722_minimal_acl_restricted_audit.py 以完整源码哈希及 API/调用点门禁审阅，test_a722_minimal_acl_restricted_audit.py 覆盖失效变体。
- Windows runner 上只执行此一次性本机 EXE。无 CreateProcessW、OpenProcess、TerminateProcess 源码调用、外部子进程、WFP/网络接口；仅操作自身进程令牌、自身短暂线程模拟令牌和 128 位随机命名的本机 pipe。拒绝远端连接，测试服务端 pipe 不可继承。
- 初始仅当前 TokenUser SID 的单 ACE 受保护 DACL 允许此测试进程创建 pipe。服务端为**测试目的**显式请求 WRITE_DAC，先创建一个第二服务端实例以证明配置容量为 2，马上关闭该对照。再以 SetSecurityInfo 修改自身 pipe DACL；随后通过 GetSecurityInfo、GetSecurityDescriptorDacl、GetAce、EqualSid 与 SE_DACL_PROTECTED 独立验证真实对象的 SID、唯一 ACE 和精确 ACCESS_MASK。
- **安全阻断项：这是先创建、后收紧的 DACL 实验。初始单用户 GENERIC_ALL 存在切换窗口，绝不是安全的生产 IPC 初始化方式。** 日志保留 A722_SETSECURITYINFO_POST_CREATE_WINDOW_NOT_PRODUCTION_SAFE。创建时权限、客户端权利和服务端身份需要在后续阶段独立重新设计。

## 2. Win32 权限关键发现

第一次候选 pipe 对象 DACL 为 0x00100002（FILE_WRITE_DATA | SYNCHRONIZE）。虽然从对象读回这个 mask 完全正确，但 CreateFileW 以同样的最小请求打开客户端时返回 Win32 5 ERROR_ACCESS_DENIED；只请求 FILE_WRITE_DATA 也同样返回 5。

经过明确区分用途的诊断矩阵，保持客户端请求 FILE_WRITE_DATA | SYNCHRONIZE 不变，仅将对象 DACL 增加 FILE_READ_ATTRIBUTES 之后，Win32 CreateFileW 实际成功。**最终源文件删除了临时诊断权限矩阵**，仅保存下面经 Windows 运行验证的正式权限组合：

| 属性 | 最终通过配置 |
| --- | --- |
| 实际对象 DACL ACE mask | **0x00100082 = FILE_WRITE_DATA + FILE_READ_ATTRIBUTES + SYNCHRONIZE** |
| 客户端 CreateFileW 请求 | FILE_WRITE_DATA + SYNCHRONIZE，不额外索取 FILE_READ_ATTRIBUTES |
| 明确不授予 | FILE_APPEND_DATA / FILE_CREATE_PIPE_INSTANCE（同 bit 0x4），FILE_WRITE_ATTRIBUTES，FILE_WRITE_EA，GENERIC_WRITE |
| 服务端修改权限 | 仅一次性测试端申请 WRITE_DAC，不向 pipe 客户端授予 |

这证明上述配置在本次 Windows Server 2022 运行中**足够使用**，不是所有 Windows 构建、所有 pipe 模式下数学意义的全局最小权限。named-pipe 对象 owner 的隐含控制权和同用户恶意进程风险仍存在。

## 3. 最终通过的 GitHub Actions

**[GitHub Actions #40641867190](https://github.com/KleeCat/claude-network-guard/actions/runs/40641867190)**。测试 commit **18ebf850add26b881c0e46cf079fea0387fe5fac**；于 **2026-10-28 06:07:15 UTC / 15:07:15 JST** 完成，run conclusion **SUCCESS**。

- Ubuntu Python **159/159 项 OK**：A.7.22 新增 23 项、A.7.21 19 项、A.7.20 23 项、A.7.19 17 项、全仓库安全门禁 77 项。Windows 上重复运行 A.7.22 来源检查，**不应算成另外 23 项 Win32 API 实测**。
- Windows Server 2022：一次性 WFP-free fixture 以 MSVC /W4 /WX 编译通过，PE 预检拒绝 WFP、Winsock、WinHTTP、WinInet、Iphlpapi 与直接外部进程启动等禁止导入。/MT 链接产物曾包含 TerminateProcess 导入，尽管固定源码没有 TerminateProcess 调用；导入符号不能独立证明谁调用了它。因此门禁明确将此类调用交给**固定来源的 C++ 静态禁止审查**，不夸称全部进程 API 导入都不存在。
- Windows 真正执行了 **6 个不同的合成 API 案例，6/6 PASS**：

| 案例标记 | 独立观察事实 |
| --- | --- |
| EXACT_MINIMAL_DACL_READBACK | 真正命名管道上只有精确当前用户 SID 的受保护单 ACE，mask 为 0x00100082，明确不含创建实例与写属性权利 |
| GENERIC_WRITE_REJECTED | 客户端申请 GENERIC_WRITE 被 ERROR_ACCESS_DENIED 拒绝 |
| WRITE_ATTRIBUTES_REJECTED | 客户端申请 FILE_WRITE_ATTRIBUTES 被 ERROR_ACCESS_DENIED 拒绝 |
| SECOND_PIPE_INSTANCE_REJECTED | 同一 pipe 在收紧前可建立第二实例；收紧后第二实例的 CreateNamedPipeW 返回真实错误 5 |
| RESTRICTED_SID_TOKEN_REJECTED | 用 CreateRestrictedToken 将本线程拟模拟的**当前用户 SID**设为 deny-only，DuplicateTokenEx + ImpersonateLoggedOnUser 后请求写入被拒绝，随后立即 RevertToSelf |
| MINIMAL_WRITE_ALLOWED | 客户端仅请求 FILE_WRITE_DATA + SYNCHRONIZE，完成 CreateFileW 与 WriteFile；服务端真实 overlapped ReadFile + GetOverlappedResult 核验了完整载荷 |

- 明确日志标记：A722_SIX_WFP_FREE_WINDOWS_CASES_PASSED=6、A722_FILE_WRITE_DATA_READ_ATTRIBUTES_SYNCHRONIZE_WRITE_READ_CONFIRMED、A722_SECOND_SERVER_ACTUAL_WIN32=5、A722_RESTRICTED_TOKEN_USER_DENY_ONLY_ACCESS_DENIED。
- **构建产物上传 0**（GitHub API artifacts 数量 0）。没有编译、运行或上传任何完整 FIX11/FIX12/WFP writer，也没有真实网络 egress、过滤器或代理/WSL/IPv6 测试。

## 4. 所有失败运行及其准确结论

本阶段先发生六次失败，**不能将它们算入通过数**，均保留原始 run 和代码版本：

1. [#40640680990](https://github.com/KleeCat/claude-network-guard/actions/runs/40640680990)：Windows MSVC 编译成功，但 PE 子字符串门禁误把合法 OpenProcessToken 识别成禁止的 OpenProcess；没有运行夹具。
2. [#40640798683](https://github.com/KleeCat/claude-network-guard/actions/runs/40640798683)：Windows 编译成功，PE 门禁将依赖导入表内的 TerminateProcess 错判为源码直接调用；没有运行夹具。修正后保留对真实 WFP/网络导入的拒绝，以及源码 SHA+API 约束。
3. [#40640951381](https://github.com/KleeCat/claude-network-guard/actions/runs/40640951381)：首次真实 Windows 执行证实收紧前可建第二实例，但 SetSecurityInfo 因服务端缺 WRITE_DAC 失败；依据 CreateNamedPipeW 文档给**测试服务端**增加 WRITE_DAC。
4. [#40641119882](https://github.com/KleeCat/claude-network-guard/actions/runs/40641119882)：5/6 通过，最后正向客户端在原 0x00100002 DACL 下无法打开。
5. [#40641392409](https://github.com/KleeCat/claude-network-guard/actions/runs/40641392409)：5/6，诊断得到所请求权限 FILE_WRITE_DATA + SYNCHRONIZE 及仅 FILE_WRITE_DATA 均返回 ERROR_ACCESS_DENIED 5。
6. [#40641626727](https://github.com/KleeCat/claude-network-guard/actions/runs/40641626727)：5/6；临时权限矩阵在保持客户端请求不变时，额外授予 FILE_READ_ATTRIBUTES 即真实连接成功；此时严格正向源代码尚未修改，运行如实仍为 FAILED。
7. [#40641867190](https://github.com/KleeCat/claude-network-guard/actions/runs/40641867190)：删除临时权限矩阵，最终固定 0x00100082 窄 DACL，**159/159 + 6/6 全部通过**。

CI 使用仅在新增工作流自身准确 YAML 路径变化时生效的临时一次性 push 触发，随后**每次立即恢复 workflow_dispatch-only**。最终恢复提交 **09e9d3838e44581238bfcaf7cdc3b8bbf6a5fa46**。截至此报告写作，仓库共有 **35** 个工作流；A.7.22 工作流仅手动、contents: read、checkout persist-credentials: false，无构建产物上传步骤。成功的全仓库门禁亦验证去掉精确 bootstrap 后其他工作流仍手动且只读。

## 5. 生产仍然 NO-GO 的具体阻断

- **ACL 初始宽授权窗口**：初始单用户 GENERIC_ALL pipe 创建后再 SetSecurityInfo 收紧，存在 TOCTOU；生产必须证明在首个 CreateNamedPipeW 就获得可信分权 DACL，不能移植本实验的后置收紧。
- **同用户不等于可信客户端**：TokenUser SID 的 allow ACE 包括所有同 SID 进程。A.7.21 的 OS PID + 保留进程句柄等检查是指定合成测试边界，尚非可抵抗同用户进程劫持、注入、relay 的客户端认证。
- **对象所有者权利**：不授予 FILE_CREATE_PIPE_INSTANCE、写属性不等于禁止 pipe owner 通过隐含 WRITE_DAC 等控制权修改访问描述符。可信服务端 SID 与独立受限客户端 token 的安全模型仍需证明。
- **模拟的 restricted token 不是跨用户验收**：本实验只使用 CreateRestrictedToken 让本进程当前 TokenUser SID 变成 deny-only，然后短暂模拟，不涉及独立 OS 用户、低完整性、第二登录会话、并发其他线程/外部攻击者。
- **时限和安全关闭尚未一体化**：OVERLAPPED 对象取消后的真实完成、Job 树所有未知后代、整段 RunPinnedProbe 8000ms 硬墙钟、Probe SHA256 检查到 CreateProcess 的 TOCTOU 及真实 BFE/WFP/proxy/WSL/Fake-IP/IPv6 均未验收；一次性 fixture 的 ExitProcess 兜底不能搬入长期服务。
- **配置足够不等于正式全局最小值**：本 Windows runner 证实 FILE_READ_ATTRIBUTES 是此路径的必要补充、0x00100082 足够，但不能泛化到所有 Windows 版本或其他权限组合。

**建议下一阶段 A.7.23：**先做 WFP-free 的“创建即安全”的服务端/客户端不同 token 或登录 SID 权限模型、对象 owner 与本地并发攻击的负面测试；不急于创建 FIX12。完整 WFP writer 只可停留在受控编译研究，未经新审批绝不可执行。

## 6. 微软文档

- [Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)：FILE_GENERIC_WRITE 隐含 FILE_CREATE_PIPE_INSTANCE，应使用具体权限位。
- [CreateNamedPipeW](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew)：服务端 WRITE_DAC 及管道模式、单实例和远程拒绝。
- [SetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setsecurityinfo)：通过现有句柄改变 DACL，不等于安全原子创建。
- [CreateRestrictedToken](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken)：deny-only 和 restricting SID 语义。
- [Named Pipe Open Modes](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-open-modes)：客户端与服务端访问模式适配。

**最终决定：PRODUCTION NO-GO。真实 Claude、Clash/Mihomo、WSL、HOST/网络/防火墙与原 VM 均未触碰；完整 WFP 程序 NEVER RUN。**
