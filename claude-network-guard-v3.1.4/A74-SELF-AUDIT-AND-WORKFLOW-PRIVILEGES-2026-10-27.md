# CNG v3.1.4 — A.7.4 自检旁路、触发器和 CI 权限安全加固

**日期：** 2026-10-27（JST）  
**状态：** **33/33 纯离线回归测试通过；CI 全仓库检查通过；生产 HOST 仍 NO-GO**。  
**执行范围：** 只修改私有 GitHub 仓库里的 Python 文字源文件、离线测试和 GitHub CI workflow。不运行 WFP、未执行 Windows EXE、未连接虚拟机网卡、未操作 Claude/Clash/WSL/TUN/防火墙。

## 1. 本轮确实发现的误判风险

上一个阶段的 [A.7.3 预检](A73-REPOSITORY-SAFETY-PREFLIGHT-2026-10-27.md) 已经能检测常见 `push:` / `schedule:` 等自动触发与部分静态约束，但是源码存在三个安全缺口：

1. **自身绕过：** `main()` 一直对 `A73_SELF_WORKFLOW` 传入 `ignored_workflow`，导致**检查器永远不检查自己的工作流**。如果该工作流意外启用自动触发或扩大权限，全仓库结果仍可能误判为 PASS。
2. **行尾参数绕过：** 旧正则只把 `push:` + 空值/注释判定为触发，却可能漏掉 YAML 合法的 `push: [main]` 或 `push: {branches: [main]}`。
3. **权限提升遗漏：** 只检查根 `permissions.contents=read`，而 job 或其他层级仍可能申请 `contents: write` 或 `permissions: write-all`。

这些是**静态预检程序的漏报风险**，不是证据表明原工作流真的运行过 WFP writer。

## 2. 实施了什么修正

修改 [`a73_repository_guardrails.py`](a73_repository_guardrails.py)，不修改原 FIX5/FIX6 WFP C++ 代码：

- **删除 `ignored_workflow` 参数和自身豁免**：任何已提交的工作流（包括 A7.3、A7.4）都必须纳入检查。
- 用最小化 `on:` 键解析替换只认空行的正则：只认可恰好一个顶层 `on:` 配置段，事件集合只能包含 `workflow_dispatch`；未知事件、重复顶层 `on`、不支持的标量简写均不能通过。支持 `'on':` 与 `"on":` 两种安全引号。
- 补充 `write` 能力静态拒绝，包括 job 级 `contents: write` 以及 `permissions: write-all`。
- 保留 FIX5/FIX6 hash pin、实验机隔离条件标志检查、FIX6 的完整条件读回及 PE import 检查标志、`--lab-apply` 实际命令保护。静态检查仍不能取代运行时安全证明。
- 增加回归测试覆盖 **自身触发、inline push list/map、未知事件、重复 on、标量 on、job 级提权、write-all**，还验证仅出现在注释中的危险字样不构成假阳性。

## 3. GitHub Actions 验证及回读

- GitHub Actions [run 40496726584](https://github.com/KleeCat/claude-network-guard/actions/runs/40496726584) **SUCCESS**：
  - `Ran 33 tests` / `OK`
  - `A74_BOOTSTRAP_PUSH_DETECTED_AS_UNSAFE_PASSED`：即使是本轮为了运行 CI 使用的临时 `push`，修正后的代码也会准确将其判为违规；
  - `A74_ALL_WORKFLOWS_RECHECKED_INCLUDING_A73_AND_A74_PASSED`：仅在内存中移除**这一个**仅用于启动 CI 的 `push` 后，完整仓库预检通过；其他文件均不改动；
  - `A74_NO_WFP_OR_HOST_EXECUTION`。
- GitHub 本轮测试时源文件 SHA-256：`C40047DC81B9003899900BEC1635F080DB7A541F1E72E6146DD02C0DEB7608A3`；测试文件 SHA-256：`FFB0E9E1D34EB7923F7AF3DA22860838ABC5D5872BB4C0A0E4ED341FDF3A1682`。
- 运行后已提交恢复 [A7.4 CI](https://github.com/KleeCat/claude-network-guard/blob/main/.github/workflows/cng-v314-a74-self-audit-regression.yml) 为**仅 `workflow_dispatch`**。
- 随后又独立从 GitHub 主分支读取所有 **18 个工作流**：顶层事件均只有 `workflow_dispatch`，权限均为 `contents: read`；目前没有保留临时 `push`。**该项检查只证明这 18 个文字文件的对应字段状态**，不证明所有 CI 供应链都绝对安全。

## 4. 安全与下一步

- 静态 YAML 分析不是完整的 GitHub Actions 执行语义形式化验证；未来如使用复杂 `on` 写法，检查器宁愿拒绝并请求审查，也不自动放行。
- A.7.4 不产生生产可执行 WFP 策略，不保证 FIX6 能真实读回完整条件，不解决真实 Claude Desktop IPv6、Claude Code Fake-IP 的实际出口归因。
- 后续无需用户参与的安全任务可以继续研究**端到端代理出口证据模型**，区分 socket、TUN/Fake-IP、Mihomo 规则、最终出口和 WFP 归因；但不在 HOST 上抓包、切节点、重启 Claude 或启用防火墙来补证。
- 未来操作真实 Claude Desktop/Code/Cowork 之前必须先提醒用户正常退出 Claude 并等待明确同意；不启动或联网 `CNG-WFP-Lab`，保留 `Before-WFP-Lab` 检查点。

**生产状态保持 `NO-GO`。本阶段对代码库安全门槛的修正不能被当作真实网络防护已经上线。**
