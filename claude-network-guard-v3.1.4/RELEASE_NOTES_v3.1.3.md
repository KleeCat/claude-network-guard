# v3.1.3 技术变更与验证边界

## 本次实际实现

1. **默认构建物移除 WFP 写入路径**：仅编译只读的 `CNG-WfpLab.exe`；误传 `--lab-apply` 会返回 `APPLY_DISABLED_IN_BUILD`，在 C++ 编译阶段就排除了写入路径。
2. **仅对象文件 API 检查**：`BUILD-AND-DRYRUN-VM-ONLY.ps1` 计划在专用 Windows VM 使用 MSVC 与 Windows SDK 把实验写入分支编译为 `CNG-WfpApi-CompileOnly.obj`，**不链接可执行程序且不运行**。尚未在 Windows 执行此步骤。
3. **严格 mock 结构核验**：Linux 替身 `FwpmFilterAdd0` 不再只检查规则数量，新增对 4 条规则分别检查：应用身份（ALE_APP_ID）、V4/V6 层、随机子层引用、目标地址 `127.0.0.1`、端口 `7898`、TCP(6)、取反匹配、类型与 BLOCK 动作。
4. **7 项反向变异测试**：有意将地址、端口、协议、身份、V6 层、匹配条件和子层写错；编译模拟版并确认 `MOCK_FILTER_CONDITION_REJECTED`、`MOCK_TRANSACTION_ABORT`，无成功提交。
5. **措辞修正**：将 WFP 事务内部的过滤器记录从 “Added” 改为 “Staged”，避免误称未提交规则已经生效。

## 实测结论

- Python `unittest` + Linux C++ 模拟控制流程：**94 项通过**（81 项 v3.1.2 基线 + 3 项构建门禁测试 + 3 项新增源码审查 + 7 项反向变异测试）。
- Linux GNU g++ / Clang++：对自编替身接口的模拟分支与默认只读分支严格警告编译通过。
- ZIP 文件完整性：见 `SHA256SUMS.txt`（文件哈希，非数字签名）。

## 严禁夸大的部分

- **没有 Windows 原生 MSVC 编译测试结果**；不能声称源码已通过 Windows SDK 编译。
- 替身结构/枚举不等于 Windows SDK 的结构/ABI；模拟拦截不是 Windows 过滤器拦截。
- **没有**在任何 Windows 中打开 WFP 引擎、提交过滤器、进行 IPv4/IPv6/UDP 拦截测试，或验证动态会话异常退出后的真实清理行为。
- 现有测试程序仅允许访问环回目标，因此其连接失败不能独立证明真实公网防直连能力。
- 动态会话既不覆盖系统启动前，也不提供守护进程崩溃后的持久防护；这是实验室设计，不是生产 Kill Switch。
- 未覆盖应用更新、子进程、WSL 网络栈、已有连接重授权或与其他安全软件的冲突。

## 继续开发的下一步

仅在专用且与生产环境隔离的 Windows VM 内完成 MSVC / Windows SDK 编译及默认 dry-run；如果编译失败，先修复编译问题并重新做离线测试，不启用任何 WFP 规则。之后再独立设计可审计的实验验证，不以真实 Claude 账号作为测试对象。

## 权威参考（用于 API 语义审核，不代表本地已测试）

- Microsoft WFP ALE Layers: https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers
- Microsoft Filtering Conditions: https://learn.microsoft.com/en-us/windows/win32/fwp/populating-filter-conditions
- Microsoft WFP Object Management: https://learn.microsoft.com/en-us/windows/win32/fwp/object-management
- Microsoft WFP FwpmFilterAdd0: https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilteradd0
