# CNG A.7.13 — Windows Job Object 整树清理的独立合成证明

> **后续独立候选：** [A.7.14 FIX9](A714-FIX9-SCOPED-JOB-TREE-COMPILE-ONLY-2026-10-28.md) 已把本报告独立测试的 Scoped Job 机制整合入未运行的 WFP 实验候选，完成 **92/92** Python 回归和 Windows 双配置仅编译/导入表检查。**本报告本身仍是无 WFP 的真实 Windows Job 机制测试；FIX9 完整 EXE 从未运行。**

**日期：** 2026-10-28（JST）  
**结果：** **65/65 项 Python 静态安全回归 PASS；Windows Job Object 行为测试 PASS；全程无 WFP EXE 执行。生产 NO-GO。**

## 前置问题
[A.7.12](A712-INHERITED-WRITER-DESCENDANT-NEGATIVE-2026-10-28.md) 已在 GitHub Windows runner 证明：原始 FIX8 的子进程管道函数虽然能在后代仍持有 stdout 写端时报告超时，但其 `ScopedPinnedProbeTerminator` 仅负责直接子进程，**不能保证后代进程被清理**。

## 本轮仅验证 Windows 进程树机制，暂未修改 FIX8

新增 [无 WFP 的独立实验 fixture](a713_job_tree_windows_fixture.cpp)。该源文件仅对 **自身程序的虚构进程**进行管控；每次创建子进程均通过 `GetModuleFileNameW` 指向同一个临时 EXE，没有真实 Claude、Mihomo、WSL 或 WFP 系统调用。

1. 先 `CreateJobObjectW`，设置 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`；将匿名 Job 限于这一组临时测试进程。
2. 建立专用匿名输出管道并确保 reader 不可继承，避免借用 CI 控制台。
3. 调用 `CreateProcessW(..., CREATE_SUSPENDED | CREATE_NO_WINDOW)` 创建直接假子进程，**先** `AssignProcessToJobObject` 并读回 `IsProcessInJob`，**再** `ResumeThread`。若分配失败则仅终止尚未恢复的这一假子进程，拒绝继续。
4. 直接假子进程产生后代，后代通过独立 marker 记录自己的 PID，父测试用 `IsProcessInJob` 确认它**确实属于同一个 Job**，且仍在运行。
5. 另行创建一个**不加入专属 Job**的无关虚构进程作为对照。关闭 Job 后，检查后代在最多 5 秒内退出，而无关虚构进程继续运行并最终自然退出。

## 实测

[GitHub Actions run 40619367193](https://github.com/KleeCat/claude-network-guard/actions/runs/40619367193)：**SUCCESS**。

- Ubuntu `Ran 65 tests`、`OK`：新增 [18 项](test_a713_job_tree_source_audit.py) 的隔离/分配顺序反例测试，加原有 47 项 [A7.3 仓库安全](test_a73_repository_guardrails.py) 测试。
- GitHub 托管 Windows Server 2022 runner 的真实日志：
  - `A713_JOB_ASSIGNMENT_PRE_RESUME_PASS`
  - `A713_DESCENDANT_IN_SAME_JOB_CONFIRMED`
  - `A713_JOB_CLOSE_KILLED_SYNTHETIC_DESCENDANT`
  - `A713_UNRELATED_SYNTHETIC_PROCESS_PRESERVED`
  - `A713_WINDOWS_JOB_CHILD_TREE_SCOPE_AND_KILL_ON_CLOSE_TESTS_PASSED`
- [静态安全审查器](a713_job_tree_source_audit.py) 检查只有一个经限定的 `CreateProcessW` 调用点、禁用 Job breakaway 标志、要求分配先于恢复、确保脚本不接触 WFP /真实程序。编译出的 EXE `dumpbin` 检查只含预期 Job/子进程 API，不含 WFP API。
- 工作流使用单次受限 `push` 引导后已恢复 [仅手动 `workflow_dispatch`](../.github/workflows/cng-v314-a713-job-tree-self-fixture.yml)，GitHub 权限 `contents: read`，没有发布任何可执行文件。

## 严格局限
本结果**证明独立临时测试中**可以在恢复直接子进程之前建立 Job 成员关系，关闭 Job 时清理其中后代，并保留无关虚构进程。它没有验证在**完整 FIX8 的真正 WFP Lab-gated 程序**中引入 Job 后的所有错误路径，也没有验证真实 BFE、IPv6/Fake-IP、Clash 代理出口或真实 Claude 保护。

如果创建/设置/分配 Job 失败，设计必须保持**未恢复进程就拒绝继续**；Job Object 和父进程的生命周期、嵌套 Job 限制及复杂进程树、进程身份与句柄竞态仍需在未来受控环境逐项验证。它也**没有**解决多线程同步 `PeekNamedPipe` 潜在阻塞或 probe 路径哈希到启动之间的 TOCTOU。

原 `CNG-WFP-Lab` 仍 Off、无 vSwitch；HOST/Claude/Clash/WSL/防火墙未更改。任何实际 WFP 或真实 Claude 变更前须提交具体影响/恢复证明并获得用户批准；涉及 Claude 先要求用户正常退出并等待确认。

**生产结论：NO-GO。**
