# CNG v3.1.4 — A.7.6 代理故障 / 动态 WFP 会话 / 恢复证据状态机

**日期：** 2026-10-28（JST）  
**结论：** **61/61 纯离线测试 PASS；A7-09、A7-11 真实隔离场景仍未执行；生产部署仍 NO-GO。**  
**安全边界：** 不运行 WFP、HOST PowerShell、真实 Claude、Mihomo、WSL 或任何实验 VM/EXE；只修改私有 GitHub 仓库中的 Python 标准库纯逻辑、合成测试、仅运行测试代码的 CI 和本文。

## 1. 这次解决的问题

原 [A.7 隔离测试设计](A7-ISOLATED-VALIDATION-PLAN-2026-10-27.md) 中，A7-09 和 A7-11 强调了上游可从代理误回退为 `DIRECT`、端口被抢占、代理节点失败、动态 WFP session/守护进程退出、启动窗口以及独立回滚。此前 A.4/A.5/A.7.5.1 主要检查**单次静态证据是否完整**，尚缺一个能防止“上一次已确认”被错误继承到故障后的离线状态模型。

- 新增 [`a76_offline_fail_closed_reporting.py`](a76_offline_fail_closed_reporting.py)：单对象、单次模拟采样的纯离线状态转移，不接触任何真实网络状态，也没有 WFP 安装、服务控制或文件系统接口。
- 新增 [`test_a76_offline_fail_closed_reporting.py`](test_a76_offline_fail_closed_reporting.py)：61 项回归测试，包括 7 个关键布尔信号的 128 种组合和恢复序列。
- **“Fail-closed”在此仅指报告逻辑不会在缺证或故障后虚报正常，绝不表示主机实际已实现 fail-closed 网络阻断。** `actual_fail_closed_enforced=False`、`real_world_protection_verified=False`、`global_no_leak_proven=False`、`host_mutation_authorized=False` 均为不可被输入修改的固定值。

## 2. 状态和触发条件

| 报告状态 | 触发方式 | 不得推断 |
| --- | --- | --- |
| `OUT_OF_SCOPE` | 非目标应用；共享 WSL 只有 Windows wrapper/整体共享范围，需另行隔离方案和影响确认 | 不能套用 Windows AppID 规则覆盖 ChatGPT/Codex Linux 流 |
| `UNVERIFIED` | 缺身份/过滤器条件读回/流量覆盖/独立上游证据/同流关联；输入倒序或重放 | 不能将 7898 监听、当前 selector 或最近一次 socket 截图认定为永久代理保护 |
| `DEGRADED` | 动态 WFP session 不再存活、代理入口身份不可信、端口不可用、上游直接出口风险、程序崩溃/停止、EXE 身份过期、策略代次切换 | 不能声称已证明发生直连，也不能声称真实主机已阻断 |
| `RECOVERY_REQUIRED` | 曾发生严重故障，最新模拟快照全部变绿，但**旧故障 latch 仍未有独立恢复证据** | 不能清空事故历史并自动恢复“安全”展示 |
| `SYNTHETIC_PATH_CONSISTENT` | 仅虚构的该对象完整输入、未触发未解决故障，并按要求具备新恢复证据 | 不等于真实保护有效或生产部署许可 |

**严重故障不被第一个错误隐藏：** 多个条件同时异常时，报告会收集各个缺口并保存 critical fault latch。例如 WFP session 不在、proxy port 身份不匹配、上游已转 `DIRECT`，都会同时列出，而不是只显示“代理不可用”。

**异常恢复的两层防重放：**
1. 原有严重故障恢复需要完整新模拟证据，`recovery_witness_independent=True`，以及一个**严格大于之前已见值**的 `recovery_serial`；同一个 serial 再出现或当前仍有严重异常都不能清空 latch。序号仅是合成样本的标识，**并非真正的密码学证明或用户授权**。
2. 如果检测到 **dynamic WFP session 消失**，即使下一条采样把 `policy_session_alive` 改成 `True`，仍需看到**更高的 WFP policy generation**、稳定的全部假设证据和随后独立恢复证明才可消除模型 latch。不能用“旧 generation + 假设已恢复”冒充重新建立过滤器。

这解决了一个重要的产品设计风险：动态会话对象会随会话退出删除。**模型发现退出风险后不会默认仍处于阻断状态**。它没有实现持久 WFP policy；该问题仍需要完整的启动、异常退出、恢复、卸载隔离实验才能定方案。

## 3. 与用户现有环境的安全边界

- **保持现有 Mihomo/Clash 所有 Rule、`DIRECT` 规则、`MATCH → 喵` 和 TUN 状态**。若假设某条受保护流在局部入口后被路由到 `DIRECT`，仅记录 `UPSTREAM_DIRECT_SELECTOR_RISK` / `UPSTREAM_DIRECT_EGRESS_RISK`，不直接推断用户 HOST 已泄漏。
- Claude Desktop、独立 Claude Code、Cowork 实际网络 actor、Windows helper 均应各自建立证据对象；**禁止沿用另一个 actor 的“已确认”状态**。
- Windows `wsl.exe` 包装器不能证明 Linux 内进程 AppID；共享 WSL 始终 `OUT_OF_SCOPE`，必须事先单独评估对 ChatGPT/Codex/远程控制的影响。
- 无实际 HOST WFP 分类事件、无实际代理出口独立见证、无真实启动期/守护进程故障采样，不能从本次测试推出“生产可安装”。

## 4. 独立验证记录

GitHub Actions [run 40609367462](https://github.com/KleeCat/claude-network-guard/actions/runs/40609367462)：**SUCCESS**；日志包含：

- `A76_PYTHON_AST_IMPORT_AND_DIRECT_CALL_ALLOWLIST_PASSED`
- `Ran 61 tests`、`OK`；`A76_PURE_OFFLINE_TESTS_COMPLETE_NO_WFP_OR_HOST`
- 虚构稳态：`SYNTHETIC_PATH_CONSISTENT`；虚构 DIRECT 切换：`DEGRADED`；假设路径恢复但无独立证明：`RECOVERY_REQUIRED`
- `A76_ACTUAL_FAIL_CLOSED_ENFORCED: False`、`A76_REAL_WORLD_PROTECTION_VERIFIED: False`
- `A76_ALL_REPOSITORY_GUARDRAILS_PASSED_INCLUDING_SELF_WORKFLOW`、`A76_NO_WINDOWS_OR_WFP_EXECUTABLE_RAN`

源码 SHA-256：`3A6C50EE01F3E71D27FD6A670891988AFC0A695D759E348C7C2BB151CCEA45DA`。  
测试 SHA-256：`58435A6E52A1E94DD9608885C4D774F9FCDD13DDAFB46174EC97EC35D0CC5E71`。

初次单次 CI 启动时，工作流步骤标题包含未经引号包裹的冒号，GitHub YAML 解析失败、**未产生任何 Job**。已修改成无冒号的标题，重新触发 CI 后通过；原始失败不是单元测试失败。测试触发所需的临时 `push` 随后移除，[A7.6 workflow](../.github/workflows/cng-v314-a76-proxy-lifecycle-offline.yml) 已恢复仅 `workflow_dispatch` 且 `contents: read`。没有发布二进制。

## 5. 尚未通过的生产门槛

A7-09/11 实际失败注入、动态 WFP 会话崩溃后的物理网卡行为、系统启动间隙、现有连接 reauthorization、真正的上游 DIRECT 回退证明、断网救援通道均 **NOT RUN**。原 `CNG-WFP-Lab` 虚拟机继续维持 Off/无 vSwitch，`Before-WFP-Lab` checkpoint 保留。任何后续 VM、HOST、Claude、Mihomo、WSL、WFP 操作必须先提交明确的影响/恢复方案，取得用户授权；涉及真实 Claude 变更必须先提醒正常退出 Claude 并等待确认。

**最终状态：A7-09 / A7-11 仅离线状态判定的前置工具完成，实际保护仍 PRODUCTION NO-GO。**
