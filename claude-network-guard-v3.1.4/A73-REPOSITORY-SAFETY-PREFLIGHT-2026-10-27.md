# CNG v3.1.4 — A.7.3 私有仓库静态安全门槛

> **后续安全增补（2026-10-28）：** 本文的 21/21、17 个工作流为 **A.7.3 最初版本历史验收**，不是当前最新的总数。A.7.4 修复了以前的自身工作流豁免并扩充至 33 项；[A.7.9](A79-FIX7-UNIQUE-CONDITION-COMPILE-ONLY-2026-10-28.md) 又将独立的 **FIX7 NOT-RUN 实验候选**纳入源 SHA pin / 编译安全门禁，并将本文件对应的 `test_a73_repository_guardrails.py` 扩至 **40 项**。最终 [GitHub Actions run 40614765255](https://github.com/KleeCat/claude-network-guard/actions/runs/40614765255) **success**：40 项仓库门禁测试与 18 项溯源测试（共 58 项 Python）和 75 项 C++ mock 通过，Windows FIX7 仅编译未执行。**生产仍 NO-GO。**

> **最新 A.7.10 追加（2026-10-28）：** [FIX8 独立 NOT-RUN 实验候选](A710-FIX8-BOUNDED-PROBE-CLEANUP-COMPILE-ONLY-2026-10-28.md) 已加入 SHA-256 pin 与工作流静态安全门槛；`test_a73_repository_guardrails.py` 从 40 项进一步增加至 **47 项**。GitHub Actions [run 40617156790](https://github.com/KleeCat/claude-network-guard/actions/runs/40617156790) 成功执行 29 项 FIX8 源码回归及 47 项仓库回归（合计 **76/76**），并通过 Windows FIX8 两种配置的**仅编译**和 PE 导入表检查。旧版历史测试数量保留作追溯；**实际 Windows WFP 保护与恢复行为仍未验证，生产 NO-GO**。

> **后续安全增补（2026-10-28，A.7.14）：** FIX9 的源码 SHA-256 `E7F86FDDE7438BBC41D7CCC785F9EBEBF8990F43B4EB4C49B0999DBB534EC973` 已加入 `PINNED`；原 `test_a73_repository_guardrails.py` 增至 **54 项**（增加 7 项 FIX9 防篡改/CI 安全门禁）。最终 [CI 40619854512](https://github.com/KleeCat/claude-network-guard/actions/runs/40619854512) 成功完成共 **92 项** Python 静态测试及 FIX9 Windows 双配置**仅编译**；仍未运行 WFP writer、未修改真实系统。以上是最新数量，原文更早的 21/33/40/47 项均是历史验收版本。生产 NO-GO。

**日期：** 2026-10-27（JST）  
**状态：** 21/21 纯模拟回归测试 PASS；仓库只读安全预检 PASS；真实 WFP/Claude 保护仍 **PRODUCTION NO-GO**。  
**执行环境：** GitHub Actions Ubuntu；**没有执行** Windows EXE/WFP writer/PowerShell HOST/VM，未修改 Claude、Clash、TUN、WSL、防火墙或 Hyper-V。

## 交付及验证

- [`a73_repository_guardrails.py`](a73_repository_guardrails.py) 是只读的 Python 标准库仓库检验器；不执行它检查的工作流、可执行文件或命令。
- [`test_a73_repository_guardrails.py`](test_a73_repository_guardrails.py) 有 **21 项**虚构资料回归测试；验证源码哈希改变、隔离标志缺失、手动工作流被改成 push/schedule/PR、权限扩大、实验参数真正出现在执行命令、FIX6 上传实验二进制或缺少默认 PE 安全检查时必须报错。
- [GitHub Actions run 40491629255](https://github.com/KleeCat/claude-network-guard/actions/runs/40491629255) **success**：`Ran 21 tests`、`A73_REPOSITORY_AUDIT_WORKFLOW_COUNT=17`、`A73_REPOSITORY_SAFETY_PREFLIGHT=PASSED`、`A73_PRODUCTION_AUTHORIZED=False`。
- FIX5 维护源码 SHA-256 pin：`07699B0E33998E77F7AC29D4FAF463F1748169916FED01A7DB363484043D8DCA`；FIX6 独立候选源码 pin：`D9F59A9856C441F4A0739CC210B9D01CB5319F48286236FF9440E1C3539D953E`。
- 扫描所有 17 个 CI workflow；首次 bootstrap 时的 A7.3 self workflow 不纳入自动触发检查，随后已被恢复为仅 `workflow_dispatch`，并经 GitHub 回读验证。
- 预检程序 SHA-256：`49ED213B47C1B1DE8AF0079745B61BB36E243F4114B47618674FDCCEEC4FB1DD`（此处 SHA 仅为记录，真实引用请以对应 CI 日志为准）；测试 SHA-256 `6C8895154BB82B23AF176A96A975E5EEC0A73221E3BD4E05C6E59FFDDCB166D6`。

## 发现并处理的 CI 误报

首次 CI [run 40491318733](https://github.com/KleeCat/claude-network-guard/actions/runs/40491318733) 的 19 个合成测试均 PASS，**真实仓库预检报错**：旧版 `cng-windows-lab-binary-artifact.yml` 的安全告示文本中有 `- explicit --lab-apply argument`，检测器将其误当成执行调用。

已更新为仅对真正的工作流参数用法拒绝、对**这一条特定安全说明**予以豁免，并添加反向测试，仍拒绝 `run: ... --lab-apply`。第二次 CI 21/21 PASS，仓库预检 PASS。**并没有实际运行过实验程序**。

## 审计范围与局限

- 这是**静态工作流文本和源码 hash 检查**，不是完整 YAML 语义解析，也不是对任意脚本或未来 GitHub runner 供给链的形式化安全证明。
- 旧 FIX1–FIX5 的部分 **manual-only** 构建工作流保留原有 `actions/upload-artifact`；本次没有运行它们，也没有擅自删除用户已有工作流。新的 FIX6 workflow **不允许上传**实验二进制。
- 成功并不证明 FIX6 的完整条件读回能在 BFE 上运行，更不证明 WFP 事件级归因或 Claude 的实际 IPv6/Fake-IP 出口安全。
- WFP writer、真实 Claude 修改和共享 HOST 网络设置仍需事先单独授权；真实 Claude 的任何改动前必须先提醒用户正常退出 Claude 并等待确认。

**当前结论：** A.7.3 静态预检具备可重复的离线验证标准，保留 FIX5/FIX6 的安全边界；不授权执行或部署实验程序。
