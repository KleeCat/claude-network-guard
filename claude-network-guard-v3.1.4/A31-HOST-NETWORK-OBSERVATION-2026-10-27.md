# CNG v3.1.4 — A.3.1 HOST 网络边界只读检查结果

**日期**：2026-10-27 17:53 JST（用户日志 UTC：2026-10-27T08:53:16.5173263Z）  
**阶段**：只读观察完成，正式保护仍为 **NO-GO**。  
**证据**：用户粘贴的 PowerShell 日志；不含本机用户名、PID、隐私配置或代理凭据。

## 脚本和运行状态

- 固定脚本：`CNG-HOST-READONLY-NETWORK-BOUNDARY-A31.ps1`，SHA-256 `5CF221E0CFDCB57086216F977E3C7DA0C6F321AEC7BDFAC880EE8AD7226CA8E8`。
- 用户终端显示 `A31_SCRIPT_HASH_PASSED`、`A31_HOST_READONLY_OBSERVATION_COMPLETE`、`A31_EXIT_CODE: 0`。
- 操作范围：只读进程名称、指定端口监听、`.wslconfig` 白名单字段和 WSL Hyper-V firewall ActiveStore 部分字段/规则数量。未创建/删除 WFP/防火墙规则，未运行 WSL 内 Linux 流量测试。

## HOST 快照

| 检查项 | 用户日志实际值 | 证据限定 |
| --- | --- | --- |
| 本地 TCP 7898 监听数量 | `1` | 只代表当时存在监听 |
| 监听地址与进程名 | `127.0.0.1` / `verge-mihomo.exe` | 未验证真实代理身份、HTTP CONNECT 或代理上游出口 |
| `.wslconfig` | 存在 | 文件内容是声明性配置，不能证明当前已经应用 |
| `wsl2.networkingMode` | `mirrored` | 若有效，则为镜像网络；当前有效模式未独立验证 |
| `wsl2.dnsTunneling` | `true` | 不能推断 DNS 无泄漏 |
| `wsl2.firewall` | `true` | WSL 配置声明允许防火墙规则过滤 |
| `wsl2.autoProxy` | `false` | 不自动代表所有 WSL 程序一定未使用代理 |
| WSL Hyper-V FW `Enabled` (ActiveStore) | **`False`** | 官方含义：该层防火墙并未启用；仍不能断言其它所有 Windows/WSL 网络过滤均不存在 |
| `DefaultInboundAction` | `Block` | 只有在对应规则引擎有效时才可推断动作 |
| `DefaultOutboundAction` | **`Allow`** | 不具备默认拒绝出站的证据 |
| `LoopbackEnabled` | `True` | 监听的实际访问路径未测试 |
| `AllowHostPolicyMerge` | `True` | 不能凭此推导已合并出站拦截 |
| WSL HV firewall 规则记录数 | `10`（Allow: 7；Block: 3） | **有规则不等于正在生效**，也不证明针对 Claude |

## 关键安全含义

1. **WSL 的 `.wslconfig` `firewall=true` 不等于 Hyper-V 防火墙当前生效**。Microsoft 的 ActiveStore 文档规定 `Enabled` 为 False 时 WSL VMCreatorId 对应的 Hyper-V 防火墙未启用。需区分配置应用时机、ActiveStore 设置和其它网络安全层，而不是立刻改动。
2. `DefaultOutboundAction=Allow` 与 `Enabled=False` 一起出现，意味着**绝不能把当前 WSL 防火墙当作“默认拒绝未经授权连接”的可靠 CNG 保护**。
3. WSL 同时存在 Claude 与 ChatGPT 触发的 Windows 启动进程。不能凭 `wsl.exe` 父进程判断 Linux 侧每条联网流属于谁；对 WSL VMCreatorId 做广泛过滤可能连带影响 ChatGPT 和其它 Linux 工作负载。
4. `networkingMode=mirrored` 仅是配置声明；`dnsTunneling=true`、`autoProxy=false` 都不能证明真实代理出口没有绕行。需要另行设计 Linux/WSL 流量归因和 Mihomo 上游模式验证。
5. **不授权立即“修复”** `Enabled=False`：启用/调整 WSL firewall 会更改共享宿主机网络行为；当前未设计好恢复路径，也没有用户明确授权执行。涉及 Claude 本体的任何修改，先通知用户正常关闭并等待确认。

## 官方依据

- [Microsoft：Hyper-V firewall 概览及 ActiveStore 属性语义](https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/hyper-v-firewall)。页面说明 `-PolicyStore ActiveStore` 返回应用的设置；`Enabled` 表示是否为 WSL VM 启用 Hyper-V firewall。
- [Microsoft：Set-NetFirewallHyperVVMSetting 参数定义](https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallhypervvmsetting)。`-Enabled False` 禁用该 Hyper-V firewall；`DefaultOutboundAction Allow` 不表示默认阻断。
- [Microsoft：WSL 高级配置](https://learn.microsoft.com/windows/wsl/wsl-config)。`.wslconfig` 是 WSL2 全局配置；应用时机和当前运行状态要分开。
- [Microsoft：WSL 网络](https://learn.microsoft.com/windows/wsl/networking)。支持 mirrored/autoProxy/DNS tunneling，但不构成特定 HOST 防直连验收结论。

**下一阶段：** 将这个观察结果作为 A.4 纯离线策略模型的风险输入，不执行 `Set-NetFirewallHyperVVMSetting`、不启动或关闭 WSL、不改 Clash/TUN、不让 `CNG-WFP-Lab` 连接交换机。完成恢复设计和独立隔离测试后，才能讨论生产上线。
