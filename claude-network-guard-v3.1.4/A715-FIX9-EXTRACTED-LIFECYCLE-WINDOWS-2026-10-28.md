# CNG A.7.15 — 固定 FIX9 原始进程管理函数的 Windows 集成验证

**日期：** 2026-10-28（JST）  
**状态：** **91/91 Python 源码及仓库回归通过；13/13 Windows 实际合成运行场景通过；完整 FIX9 WFP 程序未运行。生产 NO-GO。**  
**CI：** [run 40621541827](https://github.com/KleeCat/claude-network-guard/actions/runs/40621541827)  
**测试提交：** `18f42462965f548c845cffeb1522eaa7270fe869`  
**恢复手动触发提交：** `a5bc03428bd4c049896b09392fede90bdefadb4b`

## 1. 本轮补上的证据

[A.7.12](A712-INHERITED-WRITER-DESCENDANT-NEGATIVE-2026-10-28.md) 发现 FIX8 的直接子进程终止器不能清理仍持有输出管道的后代；[A.7.13](A713-JOB-OBJECT-DESCENDANT-CLEANUP-PROOF-2026-10-28.md) 独立验证了 Job Object 机制。[A.7.14](A714-FIX9-SCOPED-JOB-TREE-COMPILE-ONLY-2026-10-28.md) 把该机制接入独立 FIX9 候选，完成源码差异检查和 Windows 双配置仅编译，但尚未实际运行新增函数的集成路径。

A.7.15 从完整 SHA-256 固定的 FIX9 中逐字抽取 `kProbeTimeoutMs`、`WfpError`、`ScopedHandle`、`ProbeResult`、两个生命周期 RAII 类及 `RunPinnedProbe`，在 GitHub 托管 Windows Server 2022 runner 上构建一个没有 WFP 或网络调用的合成测试程序。所有子进程均由 `GetModuleFileNameW` 指向这个临时程序自身，参数只选择固定测试模式。

**原 FIX9 源码未修改；完整 FIX9 程序本轮未编译、未运行、未上传。** 本次只有抽取后的 helpers 加测试观察/故障替身得到运行，不代表真实实验探针身份、完整 WFP 程序或生产保护已经验收。

## 2. 来源与测试实现

- [生成器](a715_extract_fix9_windows_fixture.py) 单独校验完整 FIX9 SHA-256：`E7F86FDDE7438BBC41D7CCC785F9EBEBF8990F43B4EB4C49B0999DBB534EC973`。
- [已审查测试模板](a715_fix9_windows_fixture.cpp) 另外固定 SHA-256：`C0D0078F97A8E4FAD545B5A75623599A90C354318660D64F9FD4CAB11D8BEC10`。
- 保留原始 **8000 ms** 轮询期限，没有为让测试更快而改小。这个值不保证整个函数含系统调用及清理总耗时必然小于八秒。
- 六个测试宏只包围原样提取的函数；在正常路径调用真正的 Win32 API。五种故障通过指定 wrapper 返回 `ERROR_ACCESS_DENIED` 注入，不修改 FIX9 本体，也不改变用户系统权限。
- 编译仅使用生成的 C++，不链接 WFP 或网络库；执行前检查 PE 导入，拒绝 WFP、Winsock、WinHTTP、WinInet、Advapi32、Iphlpapi 等导入。
- [17 项来源与生成边界测试](test_a715_fix9_windows_fixture.py)，加原有 20 项 A.7.14 和 54 项仓库安全检查，共 **91 项 Python 检查**。这组数字与 A.7.14 的 92 项属于不同测试组合，不是删除一个失败用例。

## 3. 十三项 Windows 运行场景

| # | 场景 | 必须观察的结果 |
| --- | --- | --- |
| 1 | 正常输出 | 输出字节、退出码正确；真实加入 Job 后才恢复，ResumeThread 返回 1 |
| 2 | 12000 字节输出 | 输出完整读回，不因先等待子进程而堵塞 |
| 3 | 恰好 16384 字节输出 | 安全上限边界仍被接受，输出无损 |
| 4 | 非零退出码 | 子进程的退出码 7 保持可见 |
| 5 | 超过输出上限 | 原函数拒绝，精确直接子进程句柄确认退出 |
| 6 | 子进程挂住 | 原超时拒绝，精确直接子进程句柄确认退出 |
| 7 | 后代继承 stdout，直接子退出 | 原 pipe-linger 异常；已确认属于此次 Job 的活动后代随后退出；无关对照继续运行 |
| 8 | 后代不继承 stdout，直接子正常退出 | 原函数成功返回路径也关闭 Job；活动后代随后退出；无关对照继续运行 |
| 9 | 创建 Job 失败 | 不尝试创建子进程，没有入口 marker |
| 10 | 配置 Job 失败 | 不尝试创建子进程；已经创建的 Job 被关闭 |
| 11 | 创建子进程失败 | 没有 child 产生；已配置 Job 被关闭 |
| 12 | 加入 Job 失败 | 真实挂起 child 未执行 Resume、未写入口 marker，直接子进程最终退出 |
| 13 | 恢复线程失败 | child 已加入正确 Job，但未真正恢复、未写入口 marker，最终退出 |

故障注入验证的是原函数处理指定失败返回的控制流与实际合成子进程清理，**不是**在 Windows 上自然复现资源耗尽、权限问题、嵌套 Job 的全部错误组合。

## 4. 如何避免清理测试的假阳性

直接子进程创建成功后，测试保留它返回的精确进程句柄的独立副本。对后代，测试在被测代码关闭 Job **之前**读取独占写入完成的 marker，取得只含查询/等待权限的进程句柄，并同时确认：同一测试 EXE、不是当前或直接子进程、仍在运行、属于此次确切 Job。之后一直用该句柄等待退出，避免在清理后按 PID 重新打开造成重用或退出竞态。

测试不会复制 Job 句柄，因为 kill-on-close 依赖最后一个 Job 句柄关闭。观察 shim 不抛异常，观察失败也仍调用真实 CloseHandle；所有断言都在 fixture 自身应急清理之前执行。因此不能靠测试外层补杀来把候选清理失败算成通过。

两项后代场景均有不属于此次 Job 的自启动 control。关闭 Job 后先确认它仍在运行，再由 fixture 通过自己持有的精确句柄终止、等待并核验收尾；**不把该对照的最终退出称为自然退出**。后代的自然自退出兜底为 60 秒、退出码 73；测试要求其在关闭后的五秒等待内退出且不是自然退出码。

## 5. CI 与仓库状态

[run 40621541827](https://github.com/KleeCat/claude-network-guard/actions/runs/40621541827) 的两个 job 均成功，结束于 **2026-10-28 11:33:42 JST**（API 时间 `2026-10-28T02:33:42Z`）。已读取完整 Ubuntu / Windows 日志，逐一核对 13 个唯一的 `A715_CASE_PASSED` 输出及最终计数。

- Ubuntu：`Ran 91 tests` / `OK`；固定 FIX8/FIX9 差异审查及全部工作流检查通过。
- Windows：17 项来源测试重复通过；MSVC 使用 `/W4 /WX` 构建成功，PE 导入检查通过；13 项场景完成。
- 实际生成 C++ 的 SHA-256 为 `D9224408F8A0E7EADB153327F7DCD2C46B2DB2BC37AE41571DF5DFB9F6FB3CF6`，与本地同版本确定性生成结果一致。
- 关键运行输出：

```text
A715_CASE_PASSED PIPE_LINGER_DESCENDANT_KILLED_CONTROL_PRESERVED
A715_CASE_PASSED SUCCESS_RETURN_DESCENDANT_KILLED_CONTROL_PRESERVED
A715_CASE_PASSED CREATE_JOB_FAILURE_NO_CHILD
A715_CASE_PASSED CONFIGURE_JOB_FAILURE_NO_CHILD
A715_CASE_PASSED CREATE_CHILD_FAILURE_JOB_CLOSED
A715_CASE_PASSED ASSIGN_FAILURE_NEVER_RESUMED_CHILD_STOPPED
A715_CASE_PASSED RESUME_FAILURE_NEVER_RAN_CHILD_STOPPED
A715_REAL_FIX9_HELPER_CASES_PASSED=13
A715_WINDOWS_THIRTEEN_CASES_PASSED
```

临时、仅匹配 A.7.15 工作流文件路径的 push 触发器在运行排队后已经移除。工作流最终仅 `workflow_dispatch`，权限 `contents: read`，checkout 不保留凭据。现有源码哈希、安全门控和实验确认条件没有放宽；全仓库 28 个工作流通过手动触发及只读权限静态检查。

## 6. 尚未覆盖的事项

1. 同步 `PeekNamedPipe` 在多线程环境的阻塞边界；本轮没有改成异步 I/O，也不宣称所有情况下硬性八秒返回。
2. 外层实验探针哈希校验与实际创建进程之间的 TOCTOU。该哈希门控位于原函数外，本轮 self-fixture 不证明它已解决。
3. CloseHandle(Job) 失败、TerminateProcess 失败及叠加故障；FIX9 的析构日志只表达关闭请求，不含它自己对所有后代退出的核验。
4. 不同嵌套 Job 条件、额外挂起计数、复杂或经其他系统服务创建的后代。微软对默认成员继承描述的是 CreateProcess 路径，不能外推成任意后代全部覆盖。
5. 真实 WFP 对象逐值读回、每条 Filter ID 命中归因、IPv6/Fake-IP/WSL/代理最终出口以及真实故障恢复，仍需专门隔离验收。

原实验 VM 本轮未访问或启动；此前的关机、无交换机安排保持。用户的真实 Claude、Clash/Mihomo、WSL、宿主防火墙及网络配置本轮没有变更。真实 Claude 的变更前继续先通知用户正常退出并等待确认。**生产仍 NO-GO。**

## 7. 官方资料

- [Job Objects：默认后代成员关系与最后句柄关闭](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
- [AssignProcessToJobObject：分配和嵌套 Job 限制](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-assignprocesstojobobject)
- [ResumeThread：返回先前挂起计数，返回 1 才表示此次恢复执行](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-resumethread)
- [PeekNamedPipe：同步句柄的多线程阻塞限制](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-peeknamedpipe)

## 8. 后续补充：清理 API 自身失败（2026-10-28）

[A.7.16](A716-FIX9-CLEANUP-FAILURE-COUNTEREXAMPLES-2026-10-28.md) 已补充本报告第 6 节第三项的指定失败组合：真实受保护 Job 句柄拒绝关闭、受限 PROCESS 句柄拒绝终止及初始化错误叠加。确认 FIX9 在 Job 关闭失败且后代仍存活时仍可返回成功；这不改变本报告十三项原基线通过的历史事实，但说明其证据不足以覆盖清理 API 自身失败。

[A.7.17](A717-FIX10-EXPLICIT-CLEANUP-STATUS-2026-10-28.md) 增加独立 FIX10 候选，将清理结果变成显式返回门槛。最新组合 CI 的 142 项 Python 检查、FIX9/FIX10 各十九项同组 Windows 场景、修正名称后的旧模拟 fixture 十三加四项均通过。完整 FIX10 仍只编译和检查 PE；FIX9 原源码与本报告使用的 A.7.15 fixture 均未改变。失败可见不等于失败的清理请求已经成功；生产仍 NO-GO。
