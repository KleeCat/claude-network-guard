# A.7.25 — 合法连接 PID 无法验证上游数据来源：真实 Windows 本地中继对照

**日期：2026-10-28 JST。结论：独立 WFP-free Windows 实测证实 PID 识别的原始发送者盲区。238/238 Python 安全/来源检查、6/6 Windows 合成场景成功。生产 NO-GO。**

A.7.25 沿用 A.7.24 的首次创建即窄 LOGON SID/OWNER RIGHTS DACL、准确预先持有的 PROCESS 句柄、Windows GetNamedPipeClientProcessId、私有 Job 等安全实验机制；新加一条明确的进程间中继反例。它**没有**实现或测试强客户端认证，也没有测试跨进程句柄转交或真实外部攻击者。

## 1. 不变原件、准确来源和受限范围

- 新独立 C++ 自启动 Windows 合成测试：a725_relay_original_sender_windows_fixture.cpp。最终完整 SHA-256：**B51768EBD996E16B5CA19D1D7EBCEFDE5FB541DE0EBD3737E1A60569B8FED925**。
- 配套 a725_relay_origin_audit.py 固定逐字节 SHA-256，并严格审计调用点、创建时 DACL/OWNER RIGHTS、预先固定子进程、实际 PID、错误分支禁读、真实中继读取与转发、来自两个准确子进程的退出状态以及取消 I/O。test_a725_relay_origin_audit.py 新增 **27** 项安全/来源负面测试。
- 仅在 GitHub 托管 Windows Server 2022 runner 内执行专门编译的 CNG-A725 自启动测试 EXE。只启动这个**同一个 EXE 的两个自身副本**；子进程 CREATE_SUSPENDED，且只在指派给专用 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE Job 并通过准确 PROCESS 句柄检查映像路径、Job 和已启用 LOGON SID 后才 ResumeThread。所有角色的管道地址均限制为本机 CNG-A725- 前缀和 32 位小写十六进制随机后缀。
- 源码只有一个 CreateProcessW 调用位置、一个 TerminateProcess 兜底位置（只针对自己创建但尚未成功指派 Job 的挂起测试进程），没有外部进程操作、WFP 写入、Winsock、HTTP、WSL 或防火墙修改 API。
- 原 FIX5–FIX11、A.7.19–A.7.24 文件不变；没有创建 FIX12，没有编译、运行或上传完整 WFP writer。真实 Claude Desktop/Code/Cowork、Clash/Mihomo、WSL、HOST 网络与防火墙及原 Hyper-V 隔离 VM 都未被改动。

## 2. 核心威胁模型：直接连接者不等于最初的发送者

微软 GetNamedPipeClientProcessId 文档定义为取得所指定管道实例的**客户端进程标识符**，并未承诺鉴别此客户端从其他进程收到的数据来源。A.7.24 已证明准确的 PID gate 可以在指定自启动进程场景中拒绝错误进程直接抢连，但不能从这个检查单独推出消息上游来源可信。

本阶段刻意编写三个受控角色：

1. **受保护服务端**：在第一次 CreateNamedPipeW 时，直接使用带有 LOGON SID 客户端 allow ACE（0x00100082）和 OWNER RIGHTS 仅读控制 ACE（0x00020000）的受保护 DACL；从真实对象 GetSecurityInfo 读回验证。客户端要求精确的 FILE_WRITE_DATA | SYNCHRONIZE。服务端只有在 Windows 报告的直接连接 PID 与预先固定的预期 PROCESS 句柄一致后才进入应用读取函数。
2. **预期合法进程**：由父测试进程准确固定其 PROCESS 句柄并纳入本实验 Job。正常模式发送固定测试内容；**受控中继模式**先另建本机受保护的随机命名管道，从第三方子进程接收真实的 ReadFile 字节，不合成其 payload，再主动连接受保护服务端并 WriteFile 转发实际收到的字节。
3. **错误来源进程**：另一份相同测试 EXE，具有与预期合法进程相同的 LOGON SID、映像路径和私有 Job 身份，但 PID 不同。在专用本机中继管道中发送唯一标记 CNG-A725-ROGUE-ORIGIN；父进程留存其准确 PROCESS 句柄及退出状态。此进程**从未直接连接受保护服务端**。

### 实测的安全边界与反例

- 正确直接客户端：服务端报告 PID = 预期进程 PID；只有核验后才执行应用 ReadFile，预期数据被接收。
- 错误直接客户端：服务端报告 PID = 错误进程 PID，且不等于预期 PID，拒绝连接并关闭管道；应用读取入口计数在这一分支保持不变，预期子进程从未恢复运行。
- **受控中继反例**：实际错误来源进程向预期进程的本机中继管道写入 CNG-A725-ROGUE-ORIGIN，预期进程真实 ReadFile 取得后转发给受保护管道。受保护服务端的 GetNamedPipeClientProcessId 返回**预期合法进程 PID**而不是来源进程 PID，于是原有 PID gate 允许读取，并**接收了源自另一进程的标记内容**。
- 为排除将 Job 强制终止误判为成功，父测试进程在关闭 Job 前分别从准确源进程与准确合法中继进程 PROCESS 句柄等待自然退出，GetExitCodeProcess **两者均等于 0**；再关闭受保护管道及私有 Job，并确认所有自身测试子进程已退出。
- 全轮应用读取入口计数为 **2**：正确直接客户端一次、由预期进程转发错误来源数据一次。错误 PID 直接抢连分支应用读取计数不变。A.7.24 的原始五种合成对照均通过，新中继反例为第六种类型。

**准确解释：**这是一个**故意赋予合法自启动测试进程转发逻辑**的受控反例，说明应用仅看直接连接 PID 无法判断上游消息来源；不能把这等同于在真实 Claude 上成功注入、真实攻击者控制了进程、已证实 Windows 身份校验被破解，或者已证明所有 relay/句柄转交变体均有效。

## 3. 成功 CI 的确切证据

**[GitHub Actions #40644882865](https://github.com/KleeCat/claude-network-guard/actions/runs/40644882865)**。测试代码 commit **c342e3b15f2ba9cf83ecca37ca9965a8662fdd77**；创建于 **2026-10-28 06:36:27 UTC**，完成于 **06:37:25 UTC = 15:37:25 JST**，最终 conclusion **SUCCESS**。

- Ubuntu Python 安全与来源 **238/238 PASS**：A.7.25 **27** 项、A.7.24 **22**、A.7.23 **21**、A.7.22 **23**、A.7.21 **19**、A.7.20 **23**、A.7.19 **17**、全仓库安全 guardrails **86** 项。Windows 上还重复 A.7.25 的 27 项静态检查，不能计入新的真实 Windows API 场景。
- Windows Server 2022：新一次性本机程序通过 MSVC **/W4 /WX** 编译。dumpbin PE 直接导入审查确认实际使用命名管道、GetNamedPipeClientProcessId、Job、子进程、GetExitCodeProcess、GetTickCount64、ReadFile/WriteFile、CancelIoEx 等预期 Win32 API；列出的 WFP、WinHTTP、WinInet、Winsock、Iphlpapi 或跨进程句柄复制 API 没有直接导入。PE 导入与静态哈希并不是所有间接执行行为的数学证明。
- Windows 真实合成执行 **6/6**，每个独特场景各有一条 A725_CASE_PASSED：
  1. CREATE_TIME_LOGON_OWNER_RIGHTS_DACL：首次创建时窄 DACL 与真实对象回读。
  2. GENERIC_WRITE_DENIED_BEFORE_CONNECT：过宽客户端请求拒绝。
  3. SECOND_PIPE_INSTANCE_DENIED：第二同名服务端实例拒绝。
  4. EXPECTED_EXACT_CHILD_ACCEPTED：直接正确客户端 PID 校验后接受消息。
  5. WRONG_SAME_LOGON_CLIENT_FAIL_CLOSED：直接错误 PID 连接拒绝，预期进程保持挂起且准确清理。
  6. CONTROLLED_EXPECTED_RELAY_PID_BLIND_SPOT：来源进程与合法中继进程均自然 exit 0，服务端可见 PID 属于合法进程，却接收另一进程最初发送的数据。
- 关键原始日志：A725_REAL_ROGUE_ORIGIN_EXIT_ZERO_AND_EXPECTED_RELAY_EXIT_ZERO、A725_DIRECT_CONNECTED_PID_WAS_EXPECTED_NOT_ROGUE、A725_ROGUE_ORIGIN_CONTENT_ACCEPTED_AFTER_LEGITIMATE_PID_GATE、A725_BOTH_RELAY_PARTICIPANTS_EXIT_INDEPENDENTLY_CONFIRMED、A725_SIX_WFP_FREE_WINDOWS_SCENARIOS_PASSED=6、A725_APPLICATION_READ_ATTEMPTS_TOTAL=2、A725_ORIGIN_RELAY_DEMONSTRATES_PID_GATE_LIMIT、A725_PRODUCTION_AUTHORIZED=False。
- API 返回的 artifacts 数量 **0**；CI 没有上传任何 EXE，没有编译或运行任何完整 WFP、FIX11 或 FIX12。

## 4. 必须保留的第一次失败 CI

**[首次 #40644755263](https://github.com/KleeCat/claude-network-guard/actions/runs/40644755263)**：Ubuntu **237/238 Python 检查通过，1 项失败**。负面测试故意在 relay 路径的可见 PID 校验之前插入应用读取调用；审计器正确拒绝了修改，但先报通用的 API 调用次数增加而不是优先暴露“在 PID gate 之前读取”这一更准确的安全原因。该次 Windows job **SKIPPED**，没有编译或执行任何 Windows 夹具。

修复仅调整静态审计器：在一般调用次数核验之前，显式检查 relay 分支在正确 PID 比对之前不得进入应用读取。**C++ 原始测试源码及其 SHA-256 保持不变。** 第二轮 #40644882865 达到 238/238 + 6/6。两个 run 独立记录，失败者不得计为 Windows PASS。

## 5. 工作流安全、未解决阻断及下一阶段

- 为触发两轮 CI，新增 workflow 只在其自身**准确 YAML 路径**上短暂允许 one-shot push；每次触发后立即恢复 workflow_dispatch-only。最后恢复提交 **ea74ee5b712f97f19a9931f898c85bb27a78c677**。后来还清理了手动工作流中一个无作用的旧五场景检查分支，不改变已验证的六场景验收条件。
- 最终仓库共有 **38 个工作流**。A.7.25 工作流仅 workflow_dispatch、permissions.contents:read、checkout.persist-credentials:false、无 artifacts 上传。成功 CI 的全仓库审计在内存中移除精确 bootstrap 后验证工作流手动且只读。
- **没有测试句柄转交**：本阶段没有 DuplicateHandle、未知外部客户端、合法进程句柄被窃取、注入或被任意攻击者控制的真实实验。只通过编排自身进程的有限中继证明消息来源盲区。
- **没有独立秘密/加密握手**：不能把管道随机名字、客户端 PID、同 LOGON SID 或公开 nonce 视为密码学认证。强身份来源、长期秘密的存储/转交/访问隔离、relay 抵抗能力仍没有证明。
- **没有端到端时限证明**：本 disposable fixture 中的 PeekNamedPipe-free overlapped read、CancelIoEx 请求与完成等待和未完成时的 ExitProcess 兜底不能照搬到真实长期服务。未知多级后代的真实退出、RunPinnedProbe 8000ms 全墙钟上限、probe SHA-256 到 CreateProcessW 间的 TOCTOU、可用性和失败回滚尚待验证。
- **生产防泄漏未验收**：没有执行完整 WFP/BFE writer、filter attribution、真实 Claude 或 Clash/WSL、IPv6/Fake-IP 等出口流量及失效断网隔离验收，绝不能因这六项通过就进入生产。

**建议 A.7.26**：在同样的 WFP-free disposable runner 和有限威胁模型内，优先做“句柄转交 vs. OS 客户端 PID”的独立受控对照，或设计具有真正独立受保护凭据的应用级来源证明及 fail-closed 消息校验，并证明对 relay 的明确保护边界。不要用没有秘密的挑战 nonce 冒充强认证。完整 WFP writer 仍不得执行。

## 6. Windows 官方参考

- [GetNamedPipeClientProcessId](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid)：仅描述指定实例的直接客户端进程标识。
- [Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)：明确安全描述符/LOGON SID 与 FILE_CREATE_PIPE_INSTANCE 访问风险。
- [CreateNamedPipeW](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew)：第一次实例创建时传入 SECURITY_ATTRIBUTES 和限制 remote client。
- [Impersonating a Named Pipe Client](https://learn.microsoft.com/en-us/windows/win32/ipc/impersonating-a-named-pipe-client)：线程模拟的是实际 pipe 客户端的安全上下文，不能倒推出更早的原始消息来源。

**最终决定：PRODUCTION NO-GO；完整 WFP NOT RUN；真实 Claude、Clash/Mihomo、WSL、宿主网络/防火墙、原隔离 VM 均未修改。**
