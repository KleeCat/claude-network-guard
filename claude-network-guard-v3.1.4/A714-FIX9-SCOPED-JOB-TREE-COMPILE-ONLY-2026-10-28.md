# CNG A.7.14 — FIX9 Scoped Job Tree 安全候选，Windows 仅编译

> **后续集成运行证据：** [A.7.15](A715-FIX9-EXTRACTED-LIFECYCLE-WINDOWS-2026-10-28.md) 已从本页固定 SHA 的 FIX9 原样抽取进程管理函数，完成 91 项源码/仓库检查和 13 项 Windows 合成运行场景。该测试使用带观察及故障注入替身的独立无 WFP 程序；**完整 FIX9 WFP EXE 仍未运行**。本页 92/92 保留为 A.7.14 原始仅编译验收记录。

**日期：** 2026-10-28（JST）  
**结果：** **92/92 Python 离线回归通过，FIX9 两种 Windows MSVC 构建均编译成功并完成 PE 导入表检查；FIX9 完整 EXE 从未运行或分发。生产 NO-GO。**

## 动机与直接证据

- [A.7.12](A712-INHERITED-WRITER-DESCENDANT-NEGATIVE-2026-10-28.md) 的 GitHub Windows runner 真实负面案例说明：原 FIX8 能检测直接子进程退出、后代仍持有 stdout 管道的超时，但**不会终止未纳入直接进程句柄范围的后代**。
- [A.7.13](A713-JOB-OBJECT-DESCENDANT-CLEANUP-PROOF-2026-10-28.md) 已独立证明：一个无 WFP 的虚构进程树，先使用 `CREATE_SUSPENDED`，在 `AssignProcessToJobObject` 成功后再 `ResumeThread`，通过 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的专属 Job 关闭操作可以清理运行中的虚构后代，**无关的未入 Job 虚构进程继续运行**。
- 这两项仅是隔离进程实验，不是完整 CNG WFP 程序的实际效果。

## 独立 FIX9 候选设计

保留 [FIX8 原源码](wfp_lab/CNG-WfpLab-FIX8-BoundedProbeCleanup-NotRun.cpp) 不改，SHA-256 固定 `0DFE5750CED1AEC2AFE8A4270102FC94398D6D0C854489F6875095212836344E`。新增 [FIX9（NOT RUN）](wfp_lab/CNG-WfpLab-FIX9-ScopedJobTree-NotRun.cpp)，SHA-256 `E7F86FDDE7438BBC41D7CCC785F9EBEBF8990F43B4EB4C49B0999DBB534EC973`。

修改严格限制为版本名以及原 `RunPinnedProbe` 关联的两个部分：

1. 增加 `ScopedPinnedJob`：为**仅一个经原探针 SHA 固定的实验进程**创建无名称 Job，配置 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`。若 Job 创建或设置失败，则**尚未启动任何探针**，直接拒绝继续；析构时请求关闭 Job，并在关闭失败时输出警告，**不虚称已验证所有后代被终止**。
2. 在原 `RunPinnedProbe` 中，先构造 Scoped Job，再以 `CREATE_SUSPENDED | CREATE_NO_WINDOW` 创建已在原函数中固定路径的实验探针；在运行前 `AssignProcessToJobObject`，失败时不恢复线程且让原有精确直接子进程终止/Job 清理 RAII 收尾。分配成功后才 `ResumeThread`。其余输出轮询、8 秒探针时限、16 KiB 上限、Windows WFP 动态 session 析构、原实验 VM 身份校验与人工确认条件全部不变。

**重要：** 上述工作未在真实 Windows WFP 栈下执行 FIX9；实际 Job 创建/加入失败场景、复杂进程树和长时间运行行为仍需另行验证。 `PeekNamedPipe` 同步句柄阻塞和探针哈希检查与创建之间的 TOCTOU 仍未解决，不应把 Job 加固描述为完整的 8 秒必然超时或真正的 fail-closed。

## 源码门禁与验证

- [`a714_fix9_job_delta_audit.py`](a714_fix9_job_delta_audit.py) 将完整 FIX8 与固定 SHA 绑定，验证 FIX9 **只能新增一段 Job RAII 类和替换一处子进程创建/分配/恢复逻辑**，其余 WFP 条件、身份/网络隔离及原安全门控源码的所有字节必须保持对应一致。
- [`test_a714_fix9_job_delta_audit.py`](test_a714_fix9_job_delta_audit.py) **20 项**来源与最小差异回归；[A.7.13](test_a713_job_tree_source_audit.py) **18 项**专属 Job 作用域/预挂起顺序回归；[A.7.3](test_a73_repository_guardrails.py) 更新到 **54 项**，额外增加 7 项 FIX9 源码 SHA 篡改、实验门控缺失、CI 上传二进制/安全检查删除等反例。
- FIX9 SHA 已加入 [`a73_repository_guardrails.py`](a73_repository_guardrails.py) 的 `PINNED`，连同 [A.7.14 CI](../.github/workflows/cng-v314-a714-fix9-scoped-job-compile-only.yml) 的手动触发、只读权限、禁止 EXE 上传/运行提示纳入全仓库自检。
- [最终 GitHub Actions run 40619854512](https://github.com/KleeCat/claude-network-guard/actions/runs/40619854512) **SUCCESS**：Ubuntu **Ran 92 tests / OK**；Windows 再次通过源最小差异门禁、MSVC 默认只读和双宏实验门控编译，以及 `dumpbin` PE 静态导入检查：默认版没有检查清单中的 WFP 写入/Job API，实验门控版包含预期 Job+WFP 导入。**两个 FIX9 EXE 均未执行，也未作为 artifact 上传**。
- 初轮 [run 40619662949](https://github.com/KleeCat/claude-network-guard/actions/runs/40619662949) 以原先 85 项回归成功完成同样的双构建/PE 检查；最后又固定哈希并增加 7 项仓库门禁回归，遂产生 92 项最终报告。
- 单次 scoped `push` 用于启动 GitHub CI 后已立即撤销；工作流最终仅 `workflow_dispatch`、`contents: read`。没有启动任务循环，也没有运行 WFP writer。

## 未通过的真实环境门槛

原 `CNG-WFP-Lab` 保持 Off、无 vSwitch，保留 `Before-WFP-Lab`；本轮没有修改用户 HOST、Windows Firewall、Mihomo/Clash、WSL/Hyper-V、Claude Desktop/Code/Cowork。真实 WFP 读回、过滤器命中、IPv6/Fake-IP/WSL 出口和恢复行为仍**未执行**。要进入隔离 GUEST 或真实系统测试，需要先有明确目标、执行/撤销步骤、独立救援路径和用户的**逐项明确授权**；任何真实 Claude 变更前必须先要求用户正常退出 Claude 并获得确认。

**结论：FIX9 的受限源码、离线安全门禁及双编译检查通过。生产仍 NO-GO。**
