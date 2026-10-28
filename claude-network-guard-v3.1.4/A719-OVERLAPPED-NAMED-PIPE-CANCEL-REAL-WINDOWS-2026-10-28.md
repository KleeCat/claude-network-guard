# A.7.19 — Windows 真实重叠命名管道 I/O 取消证据（2026-10-28 JST）

**状态：A.7.19 独立 WFP-free Windows 机制测试 PASS；FIX11 保持不变；没有创建 FIX12；生产 NO-GO。**

## 1. 源码和隔离范围

- 来源：a719_overlapped_named_pipe_windows_fixture.cpp，固定 SHA-256：**8FBEFCEEDB5535FBEEDE8DF3DDCCF533C6B1568BCB7372AC221842BB4610D04F**。a719_overlapped_pipe_audit.py 核验准确内容哈希、安全标记、真实 API 的调用位置和 8 项场景的唯一性。
- 只允许 Windows runner 自启动该一次性测试 EXE。使用 CREATE_SUSPENDED，先指派当前子进程到单独的 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE Job，再 ResumeThread；检查准确 Job 成员身份、直接子进程退出及 Job Close 成功。
- 本机命名管道服务端使用随机 BCryptGenRandom 生成的 128 位标识，PIPE_ACCESS_INBOUND、FILE_FLAG_OVERLAPPED、FILE_FLAG_FIRST_PIPE_INSTANCE、PIPE_REJECT_REMOTE_CLIENTS 和单实例限制。服务端句柄不继承，测试客户端写句柄继承。
- 使用真正的 overlapped ReadFile、每次私有事件、WaitForSingleObject、GetOverlappedResult 和 CancelIoEx；**没有通过 PeekNamedPipe 或对匿名 CreatePipe 伪造异步读**。超过 16 KiB 输出即拒绝。
- 测试专用时间：正常 4000ms，卡住的读取及持有写端 1500ms，取消后的完成确认另可等 2500ms，直接子进程最终退出确认可另等 5000ms。**不等于 FIX11 原 8000ms 的完整墙钟保证**。

## 2. 第三次 CI 成功证据

[GitHub Actions #40626894917](https://github.com/KleeCat/claude-network-guard/actions/runs/40626894917)，所测提交 **048f611497eff185cf677ffef769acf64d7913a2**；于 **2026-10-28 03:29:27 UTC / 12:29:27 JST** 以 **SUCCESS** 完成。

- Ubuntu：**99/99 Python 审计测试通过**，包括 A.7.19 的 17 项源码测试、既有 A.7.18 源码测试和仓库安全门禁。Windows 对 A.7.19 的 17 项静态测试另行重复通过，不能算成 17 项真实 I/O 实验。
- Windows 2022：仅编译 WFP-free 自启动夹具，MSVC /W4 /WX 成功。PE 导入检查含 BCryptGenRandom、CreateNamedPipeW、ConnectNamedPipe、ReadFile、GetOverlappedResult、CancelIoEx、Job/进程 API；没有检查名单中的 WFP/WinHTTP/WinInet/Winsock/Advapi32/Iphlpapi 导入。这是**直接 PE 导入检查**，不是对所有间接系统作用的形式化证明。
- **8/8 真实 Win32 合成案例 PASS**：

| 案例 | 观察 |
| --- | --- |
| NORMAL_OUTPUT | 正常标准输出和退出 |
| BURST_PIPE_BACKPRESSURE | 12 KiB 输出成功排空 |
| EXACT_OUTPUT_CAP | 16 KiB 正好接受 |
| NONZERO_EXIT | 保留非零退出码 |
| ASYNC_PENDING_THEN_DATA | 等待后收到短延迟输出 |
| OUTPUT_CAP_EXCEEDED | 超过 16 KiB 拒绝并确认清理 |
| HUNG_CHILD_PENDING_READ_CANCELED | 子进程持有写端但不输出，真实 pending 读超时后发起 CancelIoEx，事件完成，GetOverlappedResult 得 ERROR_OPERATION_ABORTED |
| CHILD_EXITED_PARENT_HELD_WRITER_CANCELED | 子进程已退出，**测试父进程**另持一个本地 writer 句柄，同样确认 ERROR_OPERATION_ABORTED；不代表真实后代继承写端实测 |

- 日志含 **恰好 2 次 A719_CANCELIOEX_OPERATION_ABORTED_CONFIRMED**、8 项不同 A719_CASE_PASSED 标记，以及最终 A719_EIGHT_WFP_FREE_WINDOWS_CASES_PASSED=8。
- 在每个案例中第二次用相同随机 pipe 名称和 FILE_FLAG_FIRST_PIPE_INSTANCE 创建服务端，**8/8 被 Windows 拒绝**，实际错误码都是 **231（ERROR_PIPE_BUSY）**。测试仅认可拒绝错误 ERROR_PIPE_BUSY 或 ERROR_ACCESS_DENIED，第二实例真的创建成功绝不视为通过。
- 这个成功 run 的 GitHub artifacts 数量 **0**；未编译、运行或上传完整 FIX11/FIX12/WFP writer，也没有真实网络探针、VM 或宿主环境变更。

## 3. 必须保留的前两次失败

1. [#40626694332](https://github.com/KleeCat/claude-network-guard/actions/runs/40626694332)：**FAILED before Windows**。两项 Python 单测证明静态审计只检查取消 API 的存在，未准确要求两个调用点；改为严格计数。
2. [#40626759877](https://github.com/KleeCat/claude-network-guard/actions/runs/40626759877)：**FAILED after successful Windows compile/PE audit**。最初假定第二个同名服务端被拒绝时只能是 ERROR_ACCESS_DENIED；Windows 在单实例满额时实际返回 231 ERROR_PIPE_BUSY。放宽的只是明确的**拒绝**状态，仍不允许第二实例创建成功。
3. #40626894917：补充错误码观察与严格安全断言后，源码审计、Windows 8 个场景全部通过。早期两次失败没有被抹去或记作通过。

曾使用只匹配工作流自身路径的一次性 push 启动 CI；**每次触发后立即恢复 manual-only**。最后一次恢复提交：6dd514f2972f93bfc130b3221cf459a4b6bbbf9c。该次 CI 还证明在内存中移除准确 bootstrap 后全部仓库门禁通过。最终仓库共 **32 个工作流**；A.7.19 工作流只允许 workflow_dispatch，权限 contents: read，checkout persist-credentials: false，且没有任何上传构建产物的步骤。

## 4. 仍不足以进入候选或部署的边界

- Windows ReadFile 即使使用 FILE_FLAG_OVERLAPPED，一般可以快速返回，但在特定环境中仍可能同步阻塞。本文只有几种合成实验的通过记录，**不证明任意条件下的严格硬超时**。
- CancelIoEx 只是**请求取消**；必须等待准确 OVERLAPPED/缓冲区真正完成才能释放。此一次性 fixture 对取消无法完成的异常分支采用 ExitProcess(73/74/75) 防止栈上未决 I/O 的悬垂引用，**绝不应直接移植到真实 Claude 或长期运行进程**。
- 实验使用 Windows 默认 pipe DACL、128 位随机名称及拒绝远端连接，但没有证明完整的**显式 DACL、同用户恶意进程抢占连接、客户端身份校验和精确继承句柄白名单**。因此不能据此宣称生产 IPC 安全。
- 第二个超时场景是父测试进程持有 writer，不是现实中的后代进程；现有 Job Close 也没有逐一独立等待所有后代。
- 尚未与 FIX11 的固定 SHA256 LabProbe、超时起止点、显式清理错误报告及 Hyper-V/WFP 安全门槛整合。原本 probe 哈希检查到 CreateProcessW 的 TOCTOU 问题也仍未解决。
- 单次读的超时、取消后收尾、子进程终止和 Job 关闭之间还缺少**整个 RunPinnedProbe 墙钟期限**的定义及失败路径证据。

## 5. 下一步限制范围

后续先做无 WFP 的真实**后代**持有写端测试、句柄白名单/本机 IPC ACL 审查，以及取消永不完成时的生存期策略；有足够证据后再考虑把机制集成成独立 FIX12 NOT-RUN 候选，原 FIX5–FIX11 都保持不变。此 A.7.19 本身不是 FIX12。

## 6. 官方文档

- https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew
- https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-readfile
- https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex
- https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getoverlappedresult
- https://learn.microsoft.com/en-us/windows/win32/ipc/anonymous-pipe-operations
- https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights

**最终状态：WFP writer NOT RUN；Claude/HOST/Clash/WSL/网络/原 VM 未触碰；PRODUCTION NO-GO。**
