# A.7.30 — Windows 命名以外的 Event 句柄继承：默认继承、HANDLE_FLAG_INHERIT 和显式 HANDLE_LIST

**日期：2026-10-28 JST。最终结果：382/382 项 Python 安全/来源/仓库检查通过，4/4 类真实 Windows WFP-free 合成继承场景通过。生产 NO-GO。**

本阶段承接 A.7.26–A.7.29 的句柄转交与创建者能力收敛，验证启动**自己创建的新子进程**时，`CreateProcessW bInheritHandles`、单个句柄的 `HANDLE_FLAG_INHERIT`，以及 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 对同一组匿名 Event HANDLE 的实际影响。所有进程与 Event 都是 GitHub 一次性 runner 上本实验创建的局部对象。

## 1. 来源固定与受限环境

- 新独立 C++ 源：`a730_handle_inheritance_allowlist_windows_fixture.cpp`，完整 SHA-256 **AB47CAD7B5EE301226EC85EAB7D5DC1514AB4D3A7EC9DEF71743E1D8ED641331**。`a730_handle_inheritance_allowlist_audit.py` 固定完整源码字节、Win32 API 调用数量、四个场景运行顺序、句柄继承标志前后变化和项目禁止的网络/WFP 调用；`test_a730_handle_inheritance_allowlist_audit.py` 包含 24 项静态来源/负面安全检查。
- 仅在 disposable GitHub Windows Server 2022 runner 运行**CNG-A730-inherit.exe**，它先创建两个不同的**匿名、手动复位且已触发的 Event**，将两个 Event 都设为可继承，再依次只启动**同一个 EXE 的四个短命子进程**。
- 子进程仅接受固定 `--a730-test-own-inherited-events` 参数和这两个 Event 的数值；每个进程 `CREATE_SUSPENDED` 创建后先指派到**唯一私有 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job、通过准确 PROCESS 句柄核对 PID、映像路径和 Job 成员资格，随后 ResumeThread。子进程按父进程给定的可访问/不可访问预期，真正调用 GetHandleInformation，并对应该可用的 Event 使用 WaitForSingleObject(0) 观察已触发状态；必须以退出码 0 自然结束。
- 失败时私有 Job 由自身 RAII 关闭清理。完整正常流程四个真实自启动子进程分别成功自然退出，再关闭父进程 Event 与 Job。
- 没有任何 FIX5–FIX11、A.7.19–A.7.29 原件被修改；没有新 FIX12、WFP/BFE writer、网络或代理 API，原 Claude、Clash/Mihomo、WSL、用户 HOST 网络/防火墙、原隔离 VM 均未被使用或修改。

## 2. 四类真正不同的继承对照

所有场景复用两个准确的匿名 Event HANDLE，在对应实验前独立核验 `HANDLE_FLAG_INHERIT` 实际设置。整个实验未通过第三方进程获取或复制任何句柄。

| Windows 子进程模式 | 子进程可用的 Event | 实测结论 |
| --- | --- | --- |
| `bInheritHandles=FALSE`；两个 Event 在父进程仍带继承标志 | **0/2** | 子进程对两个数值均收到 ERROR_INVALID_HANDLE，阻止继承 |
| `bInheritHandles=TRUE`；两个 Event 都可继承，无显式白名单 | **2/2** | 子进程能访问两个 Event，证明一般继承会暴露父进程未筛选的 Event |
| `bInheritHandles=TRUE + EXTENDED_STARTUPINFO_PRESENT`；真正初始化和更新 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`，仅包含 intended Event | **1/2** | **父进程中的敏感 Event 仍然具有 HANDLE_FLAG_INHERIT**，但此子进程无法访问它；使用白名单将该次创建的继承范围限定到 intended Event |
| 清除敏感 Event 的 HANDLE_FLAG_INHERIT，再 `bInheritHandles=TRUE` 无额外白名单 | **1/2** | 允许的一枚可访问、敏感的一枚 ERROR_INVALID_HANDLE，说明单句柄不可继承标志独立有效 |

以上结果证实 *Win32 当前测试条件下* 的四种权限交互；它们不是四种真实网络攻击模拟，不证明所有进程句柄继承竞争问题或恶意线程提前复制句柄均已解决。

## 3. 最终成功 GitHub Actions

**[GitHub Actions #40652334432](https://github.com/KleeCat/claude-network-guard/actions/runs/40652334432)**，测试源码 commit **55dc483c6ab59275baeaf78036f00b587b51544b**，2026-10-28 07:47:19 UTC 启动，**07:48:03 UTC = 16:48:03 JST** 完成；最终 **SUCCESS**。

- Ubuntu **382/382 Python 测试 OK**，涵盖 A7.30 的 24 项来源/负面测试、之前 A7.19–A7.29 的精确来源 pin、安全守门和本次扩展的全仓库 guardrails。Windows 重复执行了 A7.30 的静态检查，**不另计为新的 Win32 场景**。
- Windows runner 以 **MSVC /W4 /WX** 编译唯一 WFP-free self EXE，执行前通过 PE import 白名单/禁用网络导入检查；真实运行时输出四条唯一的 `A730_CASE_PASSED`：INHERIT_FALSE_BLOCKS_BOTH_EVENTS、INHERIT_TRUE_LEAKS_BOTH_EVENTS、EXTENDED_HANDLE_LIST_ACCEPTS_ONLY_ALLOWED_EVENT、CLEARED_HANDLE_INHERIT_FLAG_BLOCKS_SECRET。
- 真实日志还包含 `A730_ALL_FOUR_CHILDREN_NATURAL_EXIT_ZERO_CONFIRMED`、`A730_FOUR_WFP_FREE_WINDOWS_CASES_PASSED=4`、`A730_DOES_NOT_CERTIFY_UNRELATED_HANDLE_TABLES`、`A730_NO_EXTERNAL_PROCESS_OR_NETWORK_WFP_EXECUTION`、`A730_PRODUCTION_AUTHORIZED=False`。
- API artifacts 总数 **0**；无编译/执行/上传完整 FIX11/FIX12/WFP writer 或外部网络程序。本阶段**第一次 CI 即成功**，没有失败运行。

## 4. 仓库安全与绝不能外推的风险

- 为启动本次受限 Windows CI，新的工作流仅在**自己的准确 YAML 路径**上短暂允许 single-use push bootstrap，然后立即恢复 workflow_dispatch-only。最终仓库共有 **43 个**手动工作流；A7.30 workflow 只有 permissions.contents:read，checkout.persist-credentials:false，不上传 artifact。全仓库守门器在内存中移除 scoped bootstrap 后复核所有既有工作流均仍手动且只读。
- `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 必须结合 bInheritHandles=TRUE 才能生效；需要实际检查每个句柄的继承标志，不能只配置 STARTUPINFOEX 就认为不会泄漏。
- 本阶段没有模拟父进程内的多线程并发创建、在检查与 CreateProcess 之间的句柄标志竞态、同时打开的外部句柄副本或拥有特权的攻击者。子进程只验证**准确传入的两个测试 Event handle 数值**，没有枚举或证明所有可能未预期 HANDLE 不存在。
- WFP/BFE、真实 Claude/Clash/WSL、Fake-IP/IPv6 流量和 killswitch、完整 8000ms 墙钟、哈希检查至 CreateProcessW 的 TOCTOU、未知后代收尾以及生产身份凭据均未完成独立隔离验收；**生产严格 NO-GO**。

## 5. 下一步的权限/环境分界

可以继续进行**只读静态设计审查**或一次性 WFP-free 的多线程继承竞态合成实验，但真正判断 CNG 生产网络防泄漏是否达到设计目标，下一关键验证必须进入**经用户另行授权、完全独立且可销毁的隔离 Windows VM**，在其中执行实际 WFP writer/BFE、出口流量和回滚观测，并与原隔离 VM、用户 HOST、Claude/Clash/WSL 完全脱钩。没有明确授权前，绝不能把合成测试成功当成可以执行写 WFP 的许可。

## 6. 官方文档

- [Process Creation Flags](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags)
- [Inheritance of Handles](https://learn.microsoft.com/en-us/windows/win32/procthread/inheritance)
- [UpdateProcThreadAttribute / PROC_THREAD_ATTRIBUTE_HANDLE_LIST](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)

**最终决定：PRODUCTION NO-GO；完整 WFP 程序 NOT RUN，真实 Claude/Clash/Mihomo/WSL/用户 HOST 网络与防火墙/原隔离 VM 未改动。**
