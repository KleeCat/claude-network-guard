# Claude Desktop 防直连与环境一致性配置指南

本文整理了在 Windows 11 上为 **Claude Desktop（MSIX 版）** 构建的完整防直连、版本升级、原生任务栏启动器及环境一致性方案，便于日后排查、复现与版本更新。

> [!NOTE]
> 本文档已完成脱敏处理，不含任何密钥、订阅链接、Cookie 或真实公网 IP。结构化状态参考见 [claude-proxy-only-state.example.json](../config/claude-proxy-only-state.example.json)。

---

## 1. 总体防直连架构与工作原理

这套方案采用**四层闭环**设计，兼顾「物理级不断网防泄漏」与「零弹窗不打扰系统其他软件」：

```mermaid
flowchart LR
    U["用户点击任务栏单图标 Claude / MSIX 自动升级重启"] --> P["原生机器策略 egressProxyUrl / ClaudeProxyLauncher.exe"]
    P -->|"锁定 --proxy-server=http://127.0.0.1:7897 与子进程代理变量"| C["Claude Desktop (app/claude.exe)"]
    C -->|"经由 127.0.0.1 / [::1] 与可选内网、SSH 跳板出站"| F{"Fort Firewall 内核驱动 (fortfw)"}
    F -->|"放行本机回环 127.0.0.1 / [::1] (代理 7897、本地隧道、ADB、IPC)"| M["Clash Verge (verge-mihomo) / 本机服务"]
    F -->|"放行可选 192.168.0.0/16 出站与指定 SSH 22"| L["本地设备调试 / 受控 SSH 跳板"]
    F -->|"其余公网 IP / 公网 DNS / 未授权外部端口 / 外部 UDP / 内网入站"| X["直接拦截阻断 (Blocked)"]
    M -->|"规则模式 RULE-SET / DOMAIN-KEYWORD -> 专用代理组 (无 DIRECT)"| E["目标地区固定出口节点"]
```

四层各自职责：

1. **原生策略 + 启动层双保险强制走代理**：系统注册表写入 Claude 官方支持的机器级策略 `HKLM\SOFTWARE\Policies\Claude\egressProxyUrl = "http://127.0.0.1:7897"`（fail-closed 模式），配合原生启动器注入 `--proxy-server=http://127.0.0.1:7897` 与子进程 `HTTP_PROXY`/`HTTPS_PROXY` 环境变量；无论是点击合并后的任务栏 MSIX 图标、被 `sihost.exe` 直接激活，还是版本自动更新重启，都死锁本地代理端口。
2. **内核防火墙物理锁死**：`Fort Firewall` 在 `fortfw` 驱动层给 Claude 进程（含子进程）仅开放本机回环 `127.0.0.1` 与 `[::1]`（涵盖代理混合端口 `7897`、本地 SSH 转发隧道、ADB `5037`/内部 `socketpair` 及 Python/Node/Gradle 本地 IPC）、可选 `192.168.0.0/16:dir(out)`（纯内网出站）及可选单个 `<ssh-host-ip>:tcp(22):dir(out)`；一旦代理未开或进程试图连接其余任意公网 IP / `443` / 公网 DNS / 外部 UDP，内核层直接阻断并终止，同时对系统内其他所有程序保持静默放行。
3. **代理分流层零直连兜底**：本地代理内核保持「规则模式（Rule）」，`Claude` 相关策略组内仅保留目标固定地区节点且无 `DIRECT`，末尾 `MATCH` 也指向代理组。
4. **系统环境一致性**：Windows 底层时区与定位严格对齐目标节点所在区域时间（例如 `Central Standard Time`，`UTC-06:00`），而右下角任务栏可通过 `Windhawk` 在视觉层单独显示当地时间，兼顾日常看表与环境干净。

---

## 2. Fort Firewall 精确规则配置（只管 Claude，不打扰其他程序）

### 2.1 基础组件与目录

- **软件版本**：Fort Firewall `3.21.8`
- **推荐安装目录**：`<FortInstallDir>`（例如 `D:\Apps\FortFirewall`）
- **服务与驱动**：`FortFirewallSvc` + `fortfw`（均为 `Running`）
- **配套配置脚本**：[Sync-FortFirewallRules.ps1](../scripts/Sync-FortFirewallRules.ps1)

### 2.2 静默无弹窗全局基线

为保证其他软件永远不会弹出「是否允许联网」审批窗，全局基线锁死为：

| 参数 | 配置值 | 说明 |
| :--- | :--- | :--- |
| `filterMode` | `ignore`（命令行 `filter-mode report` 返回退出码 `74`） | 未纳入规则的其他进程一律忽略放行 |
| `block` | `no`（命令行 `block report` 返回退出码 `70`） | 不开启全局拦截 |
| `filterEnabled` | `1` | 启用过滤驱动 |
| `filterLocals` | `1` | 过滤本机回环地址，使 `127.0.0.1:7897` 规则可精确生效 |
| `filterLocalNet` | `1` | 纳入局域网拦截控制（仅当显式放行 `192.168.0.0/16:dir(out)` 时允许内网出站，其余私网与入站仍受控） |
| `askToConnect` | `0` | 禁止弹出连接询问弹窗 |

### 2.3 应用规则 `Claude Proxy Only`

- **规则名称**：`Claude Proxy Only`（类型 `app`，`enabled=1`，`action=allow`，`terminate=1`，`terminateAction=block`）
- **过滤文本**（参考 [claude-proxy-only.rules.example.txt](../config/claude-proxy-only.rules.example.txt)，如需 SSH 跳板可追加 `<ssh-host-ip>:tcp(22):dir(out)`）：

```text
127.0.0.1
[::1]
192.168.0.0/16:dir(out)
<optional-ssh-host-ip>:tcp(22):dir(out)
```

- **行为含义**：
  - 允许命中规则的 Claude 进程（及开启继承后的子进程）访问本机回环 `127.0.0.1` 与 `[::1]`（双向，兼顾代理 `7897`、本地隧道、`adb.exe` `5037` 及其内部随机高位端口 `socketpair`，以及 Python/Node/Gradle 等本地回环 IPC，不漏任何外网流量）；
  - 可选放行 `192.168.0.0/16` 纯内网出站连接（便于 Claude Code 子进程探测局域网设备，避免误报局域网断网）；
  - 可选仅针对单台跳板 IP 精确放行 `tcp(22)` 出站；同一 IP 的 `443`/其他端口、UDP `22` 仍被阻断，且**其余所有公网 IPv4/IPv6、公网 DNS（如 `1.1.1.1:53`）、外部 UDP 及内网入站（如 `192.168.1.1:443/tcp/in`）全部 `blocked` 并在驱动层终止**。

### 2.4 绑定的 4 个目标路径

| 目标路径 | `action` | `applyChild` | 用途 |
| :--- | :--- | :--- | :--- |
| `C:\Program Files\WindowsApps\Claude_*__pzs8sxrjxfjjc\app\**\*.exe` | `allow` | `0` | 通配符覆盖当前及未来所有 MSIX 版 Claude 目录内可执行文件 |
| `C:\Program Files\WindowsApps\Claude_<Version>_x64__pzs8sxrjxfjjc\app\claude.exe` | `allow` | `1` | 当前版本主程序精确规则，开启 `applyChild=1` 继承覆盖渲染/网络/Utility/Claude Code 子进程 |
| `C:\Program Files\WindowsApps\Claude_<Version>_x64__pzs8sxrjxfjjc\app\resources\cowork-svc.exe` | `allow` | `0` | 配套 Cowork 服务进程精确规则 |
| `%APPDATA%\Claude\claude-code\**\claude.exe` | `allow` | `0` | Claude Desktop 内置下载的 Claude Code 二进制规则 |

### 2.5 Fort Firewall CLI 操作避坑要点

1. **GUI 子系统异步返回**：`FortFirewall.exe` 是 Windows GUI 程序，在 PowerShell 里直接用 `&` 调用不会等待命令结束。自动化脚本必须通过 `System.Diagnostics.Process` 启动（`UseShellExecute = $false`，`WaitForExit()`），配合 `-o <输出文件路径> -c <子命令>` 获取真实退出码与文本结果。
2. **规则文件传参**：`prog set-rules <appPath> <filePath>` 与 `prog get-rules <appPath> <filePath>` 的第二个参数**是文件路径**，而不是规则名称字符串；文件内容需为无 BOM 纯 ASCII 文本 `Claude Proxy Only`。
3. **`simulate` 为顶层命名参数命令**：应执行 `simulate <appPath> <remoteIP> port=<端口> proto=<tcp|udp> dir=<out|in>`，不要误拼成 `prog simulate` 或省略键名。
4. **标准用户权限即可调用**：因 `FortFirewallSvc` 命名管道默认开放且未设置管理密码，常规规则更新与仿真校验无需每次弹 UAC。
5. **严禁使用 `prog add` 进行静默维护（会弹窗并冲毁规则）**：在 Fort Firewall `3.21.8` 中，`prog add <path>` 会直接在桌面弹出交互式「编辑应用程序」窗口（默认空白「允许」，既不勾选规则继承也不绑定 `Claude Proxy Only`），手误点「确定」会覆盖 CLI 写好的规则。真正无弹窗静默新增与绑定的顺序为：`prog allow "<appPath>"` → `prog set "<appPath>" applyParent=0 applySpecChild=0 applyChild=1` → `prog set-rules "<appPath>" "<ruleNameFile>"`。
6. **`rule set-text` 热生效与复核**：修改 `Claude Proxy Only` 规则内容时，用 `rule set-text "Claude Proxy Only" <无BOM ASCII文件>` 即可对所有已绑定进程实时生效（无需重启 Claude），改后顺手用 `rule get-text` 与 `rule get` 确认 `terminate=1`、`enabled=1` 未被重置。

---

## 3. 原生代理启动器与任务栏固定

### 3.1 为什么用 C# 原生启动器替代 `.vbs` / `.ps1`

Windows 11 不允许把脚本文件直接固定在任务栏并保持独立彩色图标与无黑框启动。因此使用 .NET Framework 4.0 编译原生 Win32 GUI 可执行文件（`/target:winexe`）。

### 3.2 提取并打包多尺寸彩色图标

由 [Build-ClaudeProxyLauncher.ps1](../scripts/Build-ClaudeProxyLauncher.ps1) 自动从 MSIX 包内 `assets\` 目录读取高分辨率透明背景 PNG（`Square44x44Logo.targetsize-{16,24,32,48,64,96,256}_altform-unplated.png`），按 Vista+ PNG-in-ICO 格式写入 `ClaudeApp.ico`（`256` 在 `ICONDIRENTRY` 宽高字段记为 `0`，`bpp=32`），避免 `app\resources\Tray-Win32.ico` 仅有单色托盘图标的问题。

### 3.3 [ClaudeProxyLauncher.cs](../src/ClaudeProxyLauncher.cs) 启动逻辑与编译语法要求

- **包路径自动发现**：优先遍历注册表 `HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages`，匹配 `Claude_*__pzs8sxrjxfjjc` 并按版本号降序读取 `PackageRootFolder`，拼接 `app\claude.exe`（标准用户可读，无需遍历权限受限的 `WindowsApps` 根目录）；若失败则隐藏调用 PowerShell `Get-AppxPackage -Name Claude` 兜底。
- **固定代理参数**：启动目标 `claude.exe` 时固定传入 `--proxy-server=http://127.0.0.1:7897` 并透传附加命令行参数。
- **未找到包时安全拦截**：若包未安装则直接弹窗报错并退出，不会悄悄拉起未纳管路径。
- **编译器约束**：使用 Windows 自带的 `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe` 编译；该编译器仅支持 **C# 5**，切勿在源码中引入 `$""` 字符串插值、`?.`、`out var` 或 `=>` 表达式体。

### 3.4 桌面快捷方式、任务栏固定与关闭行为

- **Win11 固定到任务栏**：因为 Windows 11 24H2/26H2 内核锁定了后台 `IPinnedList3` 静默固定接口，固定操作需在桌面右键 `Claude (Proxy).lnk` 选择 **「显示更多选项」 -> 「固定到任务栏」**，或直接拖到任务栏。
- **点击右上角 `×` 直接退出进程**：在 `%APPDATA%\Claude\claude_desktop_config.json` 中将 `menuBarEnabled` 保持为 `false`（关闭系统托盘驻留），点窗口右上角 `×` 时彻底退出后台进程。

### 3.5 官方机器级代理策略（`egressProxyUrl`）与任务栏单图标合并

- **任务栏单图标合并（AUMID 对齐）**：在快捷方式属性存储写入 `PKEY_AppUserModel_ID = Claude_pzs8sxrjxfjjc!Claude` 后重新固定到任务栏，启动器图标可与运行中的 MSIX 窗口合并为同一图标。
- **解决 Win11 26H2 绕过启动器的问题**：快捷方式绑定 MSIX AUMID 后，Windows 11 26H2 点击任务栏可能改由 `sihost.exe` 直接激活包体，绕开外部启动器参数。
- **永久方案（Claude 原生机器级注册表策略）**：通过 [Set-ClaudeProxyPolicy.ps1](../scripts/Set-ClaudeProxyPolicy.ps1) 维护：
  - 写入路径：`HKLM\SOFTWARE\Policies\Claude`
  - 键名与类型：`egressProxyUrl`（`REG_SZ`）= `http://127.0.0.1:7897`
  - 工作机制：Claude Desktop（`app.asar` 原生逻辑）启动时主动读取该策略，以 fail-closed 模式锁死 `--proxy-server` 及子进程代理变量（代理未就绪时直接报 `PinnedProxyNotInEffectError`，绝不回退直连）。

---

## 4. 本地代理内核配合与订阅切换安全性

- **监听与模式**：本地代理（如 `Clash Verge` / `verge-mihomo`）监听 `127.0.0.1:7897`（`mixed-port`）并开启规则模式（Rule）。
- **分流策略**：`Claude` 相关域名规则与 `MATCH` 均指向目标地区固定节点组，组内不放 `DIRECT`。
- **更新订阅重载瞬间保护**：即使代理内核重载导致 `7897` 短暂中断，Fort Firewall 依然在驱动层掐断一切非回环流量，物理上不会漏出直连包。

---

## 5. 系统时区/定位一致性与任务栏显示北京时间

### 5.1 底层时区与定位对齐出口区域

- **真实系统时区**：与固定出口节点对齐（如 `Central Standard Time`，`UTC-06:00`）。
- **不要用环境变量 `TZ` 反向伪装**：Windows 下的 Chromium/Electron 读取 Win32 `GetDynamicTimeZoneInformation`，忽略标准 POSIX `TZ` 变量，混用容易导致指纹割裂。

### 5.2 任务栏视觉显示北京时间（Windhawk 方案）

在不改动系统底层时区的前提下，可安装 **Windhawk v1.7.3** 并启用仅作用于任务栏的轻量模块：

1. **`taskbar-clock-customization`**：在 `TimeZones[0]` 设 `China Standard Time`、`zh-CN`，行内分别展示网速与硬件监控/北京时间，鼠标悬停附带 `US CST: %time% %date%` 便于核对系统真实时间。
2. **`taskbar-button-click`**：鼠标中键关闭任务栏窗口，可选 `Ctrl + 中键` 强杀。
3. **`windows-11-taskbar-styler`**：若使用 `Surface` 等样式，可固定 `SystemTray.DateTimeIconContent` 宽度（如 `225px`）并右对齐，防止网速数字跳动引发托盘晃动。
4. **`taskbar-z-order-override`**：作用域限定 `explorer.exe`，设置 `TaskbarZOrder = "interactive"` 避免浮窗遮挡全屏工具条。

### 5.3 附记：电源方案禁用处理器空闲导致 CPU 100% 虚高

若启用硬件监控后发现任务管理器与任务栏显示 CPU 持续 `100%`，多半是某些第三方极致性能电源方案禁用了处理器空闲（`IDLEDISABLE=1`）。对当前激活方案恢复 AC/DC 空闲状态即可恢复真实占用并降温：

```powershell
# 替换为你当前激活的电源方案 GUID（可通过 powercfg /getactivescheme 查看）
$scheme = '<Active-Power-Scheme-GUID>'
$sub    = '54533251-82be-4824-96c1-47b60b740d00'
$idle   = '5d76a2ca-e8c0-402f-a133-2158492d58ad'
powercfg.exe /setacvalueindex $scheme $sub $idle 0
powercfg.exe /setdcvalueindex $scheme $sub $idle 0
powercfg.exe /setactive $scheme
```

---

## 6. 后续版本升级（MSIX 原地升级）维护步骤

1. **必须选用官方 `.msix` 包原地升级**：不要使用 per-user `.exe` 安装器（会脱离 `WindowsApps` 包路径）。
2. **使用自动化脚本处理 `0x80073D02` 占用冲突、同步规则并自检**：
   在提权 PowerShell 中运行 [Upgrade-ClaudeMsix.ps1](../scripts/Upgrade-ClaudeMsix.ps1)：
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Upgrade-ClaudeMsix.ps1 `
     -MsixPath 'C:\Path\To\Claude.msix' `
     -ExpectedSha256 '<可选SHA256>' `
     -FortDir 'D:\Apps\FortFirewall'
   ```
   脚本会自动停止 `CoworkVMService` 与 `claude`/`cowork-svc` 进程、执行 `Add-AppxPackage -ForceApplicationShutdown`、同步新版 `app\claude.exe` 与 `app\resources\cowork-svc.exe` 精确规则，并立即执行完整的 `Verify-ClaudeAntiDirect.ps1` 核验。

---

## 7. 验证清单与实时连接审计

### 7.1 Fort Firewall 内核仿真校验矩阵（由 `Verify-ClaudeAntiDirect.ps1` 自动执行）

| 测试进程 | 模拟目标 | 预期结果 |
| :--- | :--- | :--- |
| 当前 `app\claude.exe` 与 `cowork-svc.exe` | `127.0.0.1` 端口 `7897`/`17897` `tcp out`、`5037` `tcp in/out`，及 `::1:5037` `tcp in/out` | `result=allowed` |
| 当前 `app\claude.exe` 与 `cowork-svc.exe` | （开启内网出站时）`192.168.1.1:443 tcp out`、`192.168.1.1:53 udp out` | `result=allowed` |
| 当前 `app\claude.exe` 与 `cowork-svc.exe` | 内网入站 `192.168.1.1:443 tcp in` | `result=blocked (terminated=1)` |
| 当前 `app\claude.exe` 与 `cowork-svc.exe` | （若配置了 SSH 跳板）`<ssh-ip>:22 tcp out` 允许；同 IP `:443 tcp out` 与 `:22 udp out` 阻断 | `allowed` / `blocked` |
| 当前 `app\claude.exe` 与 `cowork-svc.exe` | 公网 IP（`1.1.1.1` / `160.79.104.10` TCP/UDP `443`、公网 DNS `53 udp out`） | `result=blocked (terminated=1)` |
| 非 Claude 对照进程（`curl.exe`） | 公网与 `127.0.0.1:7897` | `result=ignored` |

### 7.2 实机运行核验命令

```powershell
# 一键只读全量验证（包含策略、服务、规则、simulate 矩阵与实时进程 TCP 审计）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Verify-ClaudeAntiDirect.ps1 -FortDir 'D:\Apps\FortFirewall'
```
