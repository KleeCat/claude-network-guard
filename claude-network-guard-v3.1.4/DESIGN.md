# 更新说明：v3.1.4

最新状态与本次真实测试记录请见 `RELEASE_NOTES_v3.1.4.md`。以下为历史总体架构草案。v3.1.4 默认二进制无 WFP 写入能力，Windows 实机编译及拦截尚未验收。

# Claude Network Guard v3.0 — 离线策略设计与模拟验证（草案）

**交付类型：** 设计与纯逻辑模拟；**不是** WFP 过滤器、安装包、防火墙、驱动、代理程序或网络隔离成品。

## 已知环境快照（依据先前用户提供的实测输出）

- Windows 11 宿主机；Clash Verge Rev 使用 Mihomo TUN。
- `127.0.0.1:7898` HTTP 代理监听已建立，并曾经实测完成 HTTP CONNECT、代理链查询。
- 11 条 `CCCD-P1-Physical-*` 出站 Block 规则：1 条（npm Code）启用，10 条禁用。匹配 WLAN、以太网 4、以太网 5；未覆盖全部虚拟接口。
- Desktop 3.6556.2.0 主程序及 Desktop 内置 Code 2.1.308 通过 TUN/Fake-IP 被观察到；不能简单认定它们已通过 7898。
- 当前原有 Gatekeeper v2.0.5 尚未安装。
- 机器还运行 ChatGPT、Codex、WSL、Hyper-V、远程控制；不可影响这些环境。

上述情况是历史测试快照，不代表创建本文件时重新检验了真实机器。

## 安全目标和设计范围

| 范围 | 设计目标 | 限制 |
| --- | --- | --- |
| 已注册的 Windows 可执行文件 | 仅 TCP 连接 `127.0.0.1:7898`，阻止其他目标 | 只有完成 WFP 实装和集成验收后才能宣称真实生效 |
| 代理进程 | 7898 入口健康、身份和上游代理链可信 | 应独立验证 Mihomo 本身不会走 DIRECT，单靠客户端规则无法保证 |
| 未注册/更新后执行文件 | 显示 OUT_OF_SCOPE，禁止宣称已保护 | 按路径注册不会自动覆盖新版本 |
| Git、Node、WSL、Python 等辅助联网进程 | 必须单独识别、纳入防护或隔离 | 静态 APP_ID 规则不能自动约束所有后代进程 |
| 其他程序 | 不变 | 不创建宿主机全局 Block 或更改默认出站策略 |

## 第一阶段设计的过滤基础

- 优先研究 WFP 系统原生 `ALE_AUTH_CONNECT_V4`、`ALE_AUTH_CONNECT_V6` 层，不以自写内核驱动作为第一版先决条件。
- 建议将不同应用的身份转换为平台认可的 AppId：使用 WFP `FwpmGetAppIdFromFileName0` 等官方接口；不能用模拟器里的字符串匹配充当真实身份绑定。
- 要检查包身份字段是否适用于 MSIX Full Trust 的所有目标进程；不得假定一个 PackageFamilyName 自动约束所有辅助 EXE。
- 避免“全阻止 + 普通允许例外”的策略冲突；应把阻止条件限定为受保护应用的**非授权目的地**，准确匹配 `127.0.0.1:7898` 的应用流量，先在隔离 VM 验证过滤器仲裁。
- 仿真器中的 `proxy_verified` 是测试输入，不是已经实现的可信运行时健康证明，也不能保证监听端口不会被其他本地程序占用。
- 持久化 WFP 规则和 boot-time 策略并不相同，系统启动早期要单独设计、验证；已有 ALE flow 在变更策略时可能需要 reauthorization。
- 现阶段只接受**管理员一次性部署**与**普通用户日常查看状态**的架构方向；没有真实部署代码。

## 纯逻辑模型说明

- 文件 `policy_sim.py` 不调用 WFP、PowerShell、网络、系统服务，也不修改任何配置。
- 只使用手工列明的模拟 EXE 路径，包括 **Example** 用户目录。不是用户真实机器的 EXE 扫描。
- 对匹配的 Windows EXE：当 `proxy_verified=True`，且协议为 TCP、目标为 `127.0.0.1`、端口为 `7898` 时返回 `ALLOW_PROXY`；否则 `BLOCK`。
- 未注册程序一律 `OUT_OF_SCOPE`，**不等于** 真实阻止。只用于提醒“没有保护证据”。
- 此模型无法模拟实际 WFP 层级、过滤器竞争、内核驱动、TUN 虚拟接口、实际 CONNECT、网络故障、程序更新与进程权限。

## 后续集成测试矩阵（未来在隔离 VM 内执行，当前未执行）

1. 静态模拟程序：对已注册程序本地 7898 成功；不同本地端口拒绝。
2. 实际 WFP 集成：分别用 TCP IPv4、公网 IPv6、Fake-IP、UDP 53/443 和 IPv4-mapped IPv6 测试；观察 WFP 事件和网络抓包。
3. 代理异常：监听端口关闭、代理核心退出、节点连接失败、策略组改为 DIRECT，检查是否存在真实公网回退；确认正常恢复。
4. 长连接：新规生效前已建立的连接重新授权或断开情况。
5. 更新与覆盖：MSIX 版本变化、内置 Code 目录变化、Cowork 进程和 Git/MCP/WSL 子进程。
6. 生命周期：开机、用户切换、睡眠恢复、BFE 状态变化、服务重启与意外退出。
7. 维护与回滚：只操作自己创建的过滤器，拥有唯一 provider/sublayer/filter ID；确认回滚不影响远控、ChatGPT、Codex 或原有 Clash。
8. 每次集成测试保留：被测试 EXE 身份、过滤器生效状态、ALE 事件、宿主机网络抓包、客户端 TCP/UDP 结果、异常恢复结果。

**验收原则：** 模拟测试通过 ≠ Windows WFP 集成通过 ≠ 系统级防泄漏全面通过 ≠ 账号政策风险为零。

## 可在任意离线 Python 3.9+ 环境运行

```bash
python -m unittest -v test_policy_sim.py
python policy_sim.py
```

以上命令仅用于离线模型目录，并非要求在用户的宿主机上执行。当前不启用剩余 10 条规则，不关闭 Clash 或 TUN，不安装旧 Gatekeeper。

## 官方技术依据

- https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-
- https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration
- https://learn.microsoft.com/en-us/windows/win32/fwp/object-management
- https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization
- https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0


## v3.1.4 审查补充

- `FWPM_FILTER0.flags` 明确设为 0，不设置 `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`。根据 Microsoft WFP filter arbitration 文档，普通 filter 的 BLOCK 在未清除 action right 时属于 hard block；此语义仍需在 Windows 原生测试环境验证。
- Windows 构建脚本通过 `[IO.Path]::GetTempPath()` 选择测试目录，避免 PowerShell `$env:TEMP` 与 Win32 `GetTempPathW` 因 TMP/TEMP 优先级不同而产生路径不一致。
- ALE_AUTH_CONNECT 测试主要针对新连接授权；已建立连接的行为必须单独测试，不得以新连接被阻断推断现有连接已断开。
