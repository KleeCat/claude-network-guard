# v3.1.4 — 离线安全审查与构建准备

## 本版改动

1. **明确 WFP Block 的硬阻止语义**：构建每条 `FWPM_FILTER0` 时显式设置 `flags = 0`，不设置 `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`。Microsoft WFP 仲裁文档说明，未设置该 flag 的普通 filter BLOCK 是 hard block；本项目仍未在 Windows 实测此行为。
2. **修复实验目标临时目录不一致风险**：PowerShell 构建脚本改用 `[IO.Path]::GetTempPath()` 作为输出目录，与 C++ 侧 `GetTempPathW` 的系统解析路径保持一致，避免 `%TEMP%` 与 `%TMP%` 不一致时找不到预期测试程序。
3. **新增回归检查**：模拟器检查 filter flags 必须为 0；新增变异测试，将 flags 改为 `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` 后，模拟器应拒绝过滤器并回滚事务。
4. **补充既有连接测试要求**：ALE_AUTH_CONNECT 新连接授权测试不能证明已有 TCP 连接被中断；Windows 隔离实验计划单独要求测试既有长连接。

## 实际验证

- Python `unittest`: **97 项通过**。
- Linux C++ 替身 API：GNU g++ 和 Clang++ 均通过严格编译与模拟运行。
- 默认只读构建收到 `--lab-apply` 时返回 `APPLY_DISABLED_IN_BUILD`。
- ZIP 文件哈希用于完整性检查，不是数字签名。

## 未验证范围

- 未执行 Windows MSVC / Windows SDK 原生编译。
- 未链接实际 WFP API 对象。
- 未在 Windows 中添加任何 WFP 过滤器。
- 未进行真实 IPv4、IPv6、UDP 或已有连接拦截测试。
- 不构成生产级 Kill Switch，不保护 Claude 账号或生产流量。

## 下一步

只有在独立、与生产网络隔离的 Windows VM 内，使用 MSVC 与 Windows SDK 完成编译和只读 dry-run；成功后再审查实际过滤器实验的风险与回滚方案。禁止在现用远程宿主机运行实验启用路径。
