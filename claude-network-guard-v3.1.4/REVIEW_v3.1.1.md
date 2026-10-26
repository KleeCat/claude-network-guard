> **历史记录：更新内容与当前状态请优先查看 RELEASE_NOTES_v3.1.2.md**。

# Claude Network Guard v3.1.1 — 离线复核与编译前加固

**状态：在 Linux 环境完成静态检查与 Python 逻辑测试；尚未进入 Windows 虚拟机、尚未编译 C++、尚未执行任何 WFP 规则写入。**

## 本次审查修复

1. **实验规则原子提交**：v3.1 的四条 Block 规则逐条添加，如果其中一条失败，可能短暂产生不完整策略。v3.1.1 在子层和四条规则外围加上 `FwpmTransactionBegin0/Commit0/Abort0`。失败时事务回滚；动态会话进一步保证退出清理。**此为源码设计，Windows 实测未完成。**
2. **测试程序强制环回地址**：原版 `CNG-LabProbe.exe` 可以被手动指向任意数值 IP，可能在 WFP 未生效时产生真实公网连接。新版只允许 `127.0.0.0/8` 与 `::1`，不解析域名，不向公网目标发连接。验证公网阻断能力需单独建立物理隔离的模拟网络环境，而不是把测试 IP 指向公共服务。
3. **隔离虚拟机编译脚本**：`wfp_lab/BUILD-AND-DRYRUN-VM-ONLY.ps1` 检测 Windows 虚拟机身份，使用 MSVC + Windows SDK 编译两个实验 EXE，只运行 WFP 工具的默认 `dry-run`，输出本地构建工件 SHA-256。旧 `BUILD-LAB-ONLY.ps1` 转发到同一安全入口。虚拟机身份判断不等于证实网络隔离，请先确保 VM 独立且无重要资料。
4. **可审计失败状态**：WFP API 创建引擎、子层、过滤器或事务失败时打印错误码，避免只有泛化失败文本。
5. **回归约束**：新增源码与编译脚本安全断言，覆盖事务原子性、默认无写入、测试进程公网拒绝和隔离 VM 检查。

## 明确尚未解决的问题

- WFP 编译 API 参数和 Windows SDK 兼容性尚未得到 MSVC 证实。
- `ALE_AUTH_CONNECT` 对 TCP、UDP、环回和 IPv4-mapped IPv6 的真实行为尚未实测。仅靠模拟不能证明过滤优先级或拦截效果。
- Windows 安全产品共存、WFP 仲裁、现有连接 reauthorization、故障清理和自动更新覆盖均未验证。
- 本包**不包含生产部署程序**。实验 WFP 动态规则退出后自动删除，不是永久 Kill Switch。
- `FwpmGetAppIdFromFileName0` 是按路径获取应用 ID；不能自动覆盖 Claude/MSIX 新版本、Cowork、WSL 或工具子进程。
- 包内的 v3.0/v3.1 架构材料保留历史描述；发生冲突时以本审查说明和最新源文件为准。

## 隔离 Windows VM 的下一步（只编译，不联网）

在**新建且经过确认与现用宿主机隔离的 Windows 测试虚拟机**中，预装 Visual Studio C++ Build Tools、Windows SDK，在 **Developer PowerShell** 内运行：

```powershell
& '.\wfp_lab\BUILD-AND-DRYRUN-VM-ONLY.ps1'
```

脚本会自行检验是否为常见虚拟机，再进行 Windows 编译和默认 dry-run。**不要在宿主机、Windows11-Dev、Claude Code 或远控生产环境执行。**

仅当得到 `BUILD_AND_DRYRUN_COMPLETE` 时，才能说这台测试 VM 的编译及 dry-run 完成；这仍不代表 WFP 规则已生效。完整 WFP 集成测试将另行制订并需隔离 VM 实测。

## 官方依据

- [FwpmEngineOpen0，动态会话关闭清理](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0)
- [WFP 会话与事务](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)
- [获取 WFP 应用 ID](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0)
