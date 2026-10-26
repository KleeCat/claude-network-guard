# v3.1.4 Windows 测试虚拟机：只编译，不启用过滤器

**现阶段不要在当前宿主机、Windows11-Dev、Claude Code 终端中执行。** 等后续有专门隔离 Windows VM、MSVC 和 Windows SDK，再按本文执行。默认构建根本不包含 WFP 写入调用路径。

## 预计的执行动作

1. 检查 VM 的 SMBIOS 标识（这是误操作防护，不是网络隔离证明）。测试 VM 必须另外确保与生产网络隔离。
2. 由 Developer PowerShell 运行 `wfp_lab/BUILD-AND-DRYRUN-VM-ONLY.ps1`。
3. 在 `%TEMP%\CNG-Lab` 生成只读 `CNG-WfpLab.exe`、只连环回的 `CNG-LabProbe.exe`、以及不可执行的 `CNG-WfpApi-CompileOnly.obj`。
4. 运行默认 dry-run，输出 `No WFP operation performed`、SHA-256、`BUILD_AND_DRYRUN_COMPLETE`。

**不会**运行真实网络探测、发起 Claude 请求、修改防火墙配置或调用 WFP 引擎写入 API。不能把 Windows 原生编译成功当作 WFP 拦截成功。

## 后续审查

- 记录 VS Build Tools、Windows SDK 版本、CL 编译警告与错误码。
- 确认 `.obj` 是对象文件，不是可执行文件；不能通过 `--lab-apply` 启用默认程序。
- 离线模拟结果和 Windows SDK 编译结果应当独立留存。
- 真正的 WFP 拦截实验需要另写独立的隔离环境与审计方案，当前脚本不包含这一阶段。

# Windows 专用虚拟机编译验证清单（尚未执行）

这份清单留作后续阶段。**现在不需要用户运行。**

1. 准备**新建的、非 Windows11-Dev、无用户账号、无重要资料**的专用 Windows 测试虚拟机。关闭互联网/使用仅 VM 内部网络，确认 VM 快照可恢复。不要将本实验挂载到现有生产 VM-Gateway 网络。
2. 在 VM 中预置 Windows SDK 与 Visual Studio C++ Build Tools，进入 VS Developer PowerShell。没有这些工具就只做静态阅读，不在现用宿主机安装。
3. 阅读 `RELEASE_NOTES_v3.1.2.md`；确认 ZIP 与 SHA-256；确认只运行 `wfp_lab/BUILD-AND-DRYRUN-VM-ONLY.ps1`，**不使用 `--lab-apply`**。
4. 核对 `cl.exe` 编译器版本与二进制的 SHA-256；确认两份输出 EXE 的完整路径只在 VM `%TEMP%\CNG-Lab`，默认 WFP 工具输出 `No WFP operation performed.`。
5. `BUILD_AND_DRYRUN_COMPLETE` 只能表示编译与默认 dry-run 成功；如失败，保留 MSVC 错误信息，不关闭 Windows 安全保护，不转为在宿主机测试。
6. 测试结束保留 VM 快照和日志，当前阶段不进行 WFP 过滤器写入、真实 Claude API 请求、Clash 退出或物理网卡故障试验。

⚠ 依靠虚拟机厂商字符串检查，并不能真正证明网络隔离。以上步骤在隔离环境实际准备完成之前全部为**待执行**。


## v3.1.4 新增复核项

- 确认每条 filter 的 `flags` 为 0，未设置 `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`。
- 确认构建输出目录来自 `[IO.Path]::GetTempPath()`，并与 `CNG-WfpLab.cpp` 中 `GetTempPathW` 解析的目标一致。
- 单独记录新建连接与已建立连接的行为；二者不能混为同一验收项。
