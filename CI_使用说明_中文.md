# CNG v3.1.4 — Windows 原生编译（GitHub Actions 方案）

该包包含 v3.1.4 **原版源码内容（未修改）**，修复了原 ZIP 中一处中文 README 文件名的乱码（文件内容哈希不变），以及新添的 `.github/workflows/cng-windows-compile-only.yml`。

## 为什么使用这条路线

当前 Linux 环境缺少 Windows SDK 和 MSVC。使用 GitHub 托管的 `windows-2022` 构建机，可验证 Windows SDK 原生编译，不需要在现用 Windows 宿主机、Windows11-Dev 或 VM-Gateway 上安装工具。

## 用户需执行的步骤

1. 在 GitHub 新建 **Private** 仓库（不要放账号凭据、订阅配置、代理密钥或会话日志）。
2. 解压此包，将 `claude-network-guard-v3.1.4` 文件夹和 `.github` 文件夹按原始层级加入该仓库。
3. 提交后，在仓库 **Actions → CNG v3.1.4 Windows MSVC compile-only → Run workflow** 手动运行。
4. 检查日志末尾是否出现 `BUILD_AND_DRYRUN_COMPLETE`、`WINDOWS_CI_COMPILE_ONLY_COMPLETE`。若失败，保存编译错误（无需提供账号凭据）。

## 安全范围

- 触发条件只有 `workflow_dispatch`，没有 push 自动运行。
- 不执行 `--lab-apply`，不创建或删除防火墙规则、不停止 Clash、不请求 Anthropic API。
- 原版构建脚本首先检查虚拟机身份，之后编译两份只读/环回 EXE 与一份不可执行的 API 编译对象，仅运行默认 dry-run。
- GitHub Actions Windows runner 是云端执行环境；源码需要上传至 GitHub（即使仓库是 Private，也不能将其视为零第三方接触）。如不希望上传源码，请在自己的隔离 Windows VM 中执行原来的构建脚本。
- 云端 Windows 原生编译成功 **不等于** 真正的 WFP 运行时阻断已验证，也不代表生产部署安全。
- GitHub Actions 的运行权限、可用额度和组织策略由账户/仓库设置决定。

## 验证前提和限制

该工作流在当前 Linux 环境完成路径、源码 SHA 静态检查和 YAML 基本语法解析；**尚未在 GitHub Actions 真正运行**。CI 产生的 Windows 编译报错才是下阶段的有效反馈。


## 2026-10-30 P0G3 post-failure repair (repository-only)

The operator's actual read-only P0G3 result was `UNAVAILABLE_OR_INCONCLUSIVE / READ_ONLY_QUERY_FAILED`. The previous script initialized Security-log flags to false/zero, which cannot be treated as observations after auditpol fails. The subsequent branch tip also contained accidentally duplicated/incomplete script fragments and could not be trusted even though an earlier CI run passed. The repaired observer is pinned by a fresh commit and SHA-256; `UNKNOWN` now represents unobserved metadata, and diagnostic stage/error output is allowlisted. The HOST launcher checks classification/count consistency and does not infer event attribution. No audit policy, WFP, VM, or network write is authorized; `authorization.state=NOT_GRANTED`; production NO-GO. CI results must be attached separately after this commit is tested. Do not run the old pinned HOST launcher.
