# Claude Network Guard（Fort Firewall + 机器级策略防直连方案）

一套面向 **Windows 11 + Claude Desktop（MSIX 版）** 的轻量级、物理级防直连与环境一致性维护方案。

与过去尝试自研 WFP 内核驱动/C++ 过滤器相比，本方案直接采用成熟的 **Fort Firewall 内核驱动（`fortfw`）**、**Claude 原生机器级策略 `egressProxyUrl`** 与 **轻量原生 Win32 启动器** 构成四层闭环：

- **物理零直连**：`Fort Firewall` 仅允许 `Claude`（含子进程与 `cowork-svc.exe`）连接本机回环 `127.0.0.1` / `[::1]`（代理端口及本地调试 IPC）、出站 RFC1918 内网（可选）及单台 SSH 跳板端口（可选），其余所有公网 IPv4/IPv6、公网 DNS、外部 UDP 与内网入站一律在内核层拦截并终止。
- **静默不扰民**：全局保持 `filterMode=ignore`、`block=no`、`askToConnect=0`，绝不对系统内任何其他程序弹窗或阻断。
- **抗升级不丢代理**：通过 `HKLM\SOFTWARE\Policies\Claude\egressProxyUrl` 原生策略 + AUMID 对齐 + MSIX 升级脚本，无论从任务栏 `sihost.exe` 直接激活、经启动器打开还是应用原地升级换目录，都以 fail-closed 方式锁死本地代理端口（代理未启动即断网报错，绝不回退直连）。

---

## 总体防直连架构

```mermaid
flowchart LR
    U["任务栏单图标 / 启动器 / MSIX 自动更新"] --> P["机器策略 egressProxyUrl + ClaudeProxyLauncher"]
    P -->|"锁定 http://127.0.0.1:7897 (fail-closed)"| C["Claude Desktop (app/claude.exe)"]
    C -->|"仅允许 127.0.0.1 / [::1] / 可选内网出站 / 可选 SSH 22"| F{"Fort Firewall 内核驱动 (fortfw)"}
    F -->|"放行本机回环 (代理端口 / 本地隧道 / IPC)"| M["本地代理内核 (如 Clash Verge 127.0.0.1:7897)"]
    F -->|"其余公网 IP / 公网 DNS / 外部 UDP / 内网入站"| X["驱动层阻断并终止 (Blocked)"]
    M -->|"纯代理分流组 (无 DIRECT 兜底)"| E["固定目标地区出口节点"]
```

---

## 仓库结构与脚本速览

| 路径 | 用途 |
| :--- | :--- |
| [src/ClaudeProxyLauncher.cs](src/ClaudeProxyLauncher.cs) | 原生 Win32（C# 5）启动器源码：自动定位最新 MSIX `claude.exe` 并锁定 `--proxy-server=http://127.0.0.1:7897` |
| [scripts/Set-ClaudeProxyPolicy.ps1](scripts/Set-ClaudeProxyPolicy.ps1) | 管理机器级策略 `HKLM\SOFTWARE\Policies\Claude\egressProxyUrl`（写入 / 查询 / 移除，保留同键其他配置） |
| [scripts/Sync-FortFirewallRules.ps1](scripts/Sync-FortFirewallRules.ps1) | 通过 `FortFirewall.exe` 无弹窗静默 CLI 热更新规则文本并绑定当前版本 `claude.exe`、`cowork-svc.exe` 与通配符目标 |
| [scripts/Verify-ClaudeAntiDirect.ps1](scripts/Verify-ClaudeAntiDirect.ps1) | 只读自检脚本：核对策略键、全局静默基线、规则详情、`simulate` 内核仿真矩阵（含非 Claude 对照组）及实时 TCP 审计 |
| [scripts/Build-ClaudeProxyLauncher.ps1](scripts/Build-ClaudeProxyLauncher.ps1) | 自动从 MSIX 提取多尺寸彩色图标打包为 `ClaudeApp.ico` 并用 `.NET Framework 4.0 csc.exe` 编译原生启动器 |
| [scripts/Upgrade-ClaudeMsix.ps1](scripts/Upgrade-ClaudeMsix.ps1) | MSIX 原地升级一键编排：校验 SHA-256 → 清理服务/进程占用（防 `0x80073D02`）→ 安装 → 同步防火墙 → 自动跑完仿真自检 |
| [config/claude-proxy-only.rules.example.txt](config/claude-proxy-only.rules.example.txt) | `Claude Proxy Only` 规则正文参考模板 |
| [config/claude-proxy-only-state.example.json](config/claude-proxy-only-state.example.json) | 规则状态与绑定清单参考模板 |
| [docs/Claude-Desktop防直连配置指南.md](docs/Claude-Desktop防直连配置指南.md) | 完整运维手册（含 Fort Firewall CLI 避坑、时区/定位一致性、Windhawk 任务栏北京时钟视觉方案） |

---

## 快速上手

1. **写入原生机器级代理策略**（管理员 PowerShell）：
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Set-ClaudeProxyPolicy.ps1 -ProxyUrl 'http://127.0.0.1:7897'
   ```
2. **同步 Fort Firewall 规则与精确进程绑定**（默认安装目录 `D:\Apps\FortFirewall`）：
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Sync-FortFirewallRules.ps1 -FortDir 'D:\Apps\FortFirewall'
   ```
   如需同时放行一台远端跳板机的 `TCP/22`：追加 `-AllowedSshIp '<你的跳板IP>'`。
3. **编译原生启动器（可选生成桌面快捷方式）**：
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-ClaudeProxyLauncher.ps1 -OutDir 'D:\Apps\FortFirewall' -CreateDesktopShortcut
   ```
4. **运行只读防直连核验（建议每次升级或改规则后必跑）**：
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Verify-ClaudeAntiDirect.ps1 -FortDir 'D:\Apps\FortFirewall'
   ```
   当且仅当输出 `FAIL=0` 且退出码为 `0` 时表示闭环有效。

---

## Fort Firewall 3.21.8 CLI 关键避坑摘要

- `FortFirewall.exe` 为 GUI 子系统程序，PowerShell 中直接 `&` 调用会异步返回；必须用 `System.Diagnostics.Process` + `-o <outFile> -c ...` 同步等待退出码。
- `prog set-rules <appPath> <filePath>` 的第二个参数**必须是含无 BOM ASCII 规则名的文件路径**，而非规则名文本本身。
- **严禁使用 `prog add`**：在 `3.21.8` 中会弹出桌面 GUI 编辑框，误点确定会覆盖继承和规则；静默绑定必须严格按 `prog allow` → `prog set ... applyChild=...` → `prog set-rules` 顺序执行。
- 详细操作与完整排错见 [Claude-Desktop防直连配置指南](docs/Claude-Desktop防直连配置指南.md)。
