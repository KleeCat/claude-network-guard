# A7-03 IPv4-mapped IPv6 回环对照实测 — 2026-11-06

## TCP 7898 的放行原因

第 095 号在同一零网卡 Hyper-V Guest 里运行两轮。两轮使用相同的 Target、NonTarget 可执行文件及 AppID，各自创建新进程和新套接字。第一轮使用[第 086 号的原四条规则](A750P0-TCP-MAPPED-LOOPBACK-DIAGNOSTIC-V1-ACTUAL-RESULT-2026-11-06.md)。第二轮保留四条规则并加一条只匹配 Target AppID、IPv4 远端 `127.0.0.1`、TCP 和远端端口 `7898` 的临时 BLOCK，层为 `ALE_AUTH_CONNECT_V4`。生效前读回新增过滤器 ID、键、层、动作和四个条件的完整类型和值。

| Active Target 路径 | 原四条规则 | 加上 IPv4 TCP 7898 拒绝 |
|---|---|---|
| 原生 IPv4 `127.0.0.1:7898` | 准确 ACK | `SO_ERROR=10013`，IPv4 Filter `67507` / Layer `48` |
| 映射 `[::ffff:127.0.0.1]:7898` | 原生 IPv4 监听器确认 50 字节请求和准确 ACK | `SO_ERROR=10013`，IPv4 Filter `67507` / Layer `48` |
| 映射 `[::ffff:127.0.0.1]:7899` | `SO_ERROR=10013`，IPv4 端口 Filter `67500` / Layer `48` | `SO_ERROR=10013`，同一条件 Filter `67504` / Layer `48` |
| 原生 IPv6 `[::1]:7898` | `SO_ERROR=10013`，IPv6 Filter `67502` / Layer `50` | `SO_ERROR=10013`，同一条件 Filter `67506` / Layer `50` |

每轮 Baseline 与 Recovered 的八案全数准确 ACK，Active 的四个 NonTarget 也全数准确 ACK。两轮合计 48 案、42 次准确 ACK 和六条唯一归因的 `CLASSIFY_DROP`。所有丢弃的时间戳均在对应的 `connect()` 调用内，与 Target AppID、协议、回环方向和本地、远端元组一致。新增规则的两条事件来自原生 IPv4 本地端口 `49702` 和映射客户端本地端口 `49704`。后者的客户端仍为 `AF_INET6`，`IPV6_V6ONLY` 实读为 `0`，WFP 事件头的 IP 版本则为 `4`，本地和远端地址均记录为 `127.0.0.1`。事件头的 IP 版本和丢弃层分别核对。[Winsock 双栈说明](https://learn.microsoft.com/en-us/windows/win32/winsock/dual-stack-sockets)，[WFP 丢弃事件字段](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop2)

这解释了第 086 号的 TCP 结果。在这个 Guest、套接字配置和目的元组下，映射连接进入了 IPv4 ALE 分类。原有 IPv4 过滤器分别拒绝其他地址、其他端口和非 TCP，`127.0.0.1:7898` 的 TCP 三项均未命中。只加一条匹配此元组的 IPv4 规则，映射和原生 IPv4 就一起变为拒绝。原生 `::1` 继续命中 IPv6 规则。Python 地址文本模型仍按输入地址族建模，实测分别记录 Winsock 地址族与 WFP 分类层。[WFP ALE 与双栈](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-)

第 095 号两轮各自关闭动态 WFP 会话，在安装前、恢复测试前和结束后独立确认六个固定键及额外规则键全部缺席。监听器和 Job 已释放。原始 stdout 为 372085 字节，SHA-256 为 `D1DC2D3463D185237001A59F7D7670349A44FBC3065A9BE02C68DDA1FC9E50E5`。独立原始输出复核报告 SHA-256 为 `B5F066D17D464668E2C511CD2AF45F6BC16D0513F5593EACB7A05022BAD02CCD`，外层执行摘要 SHA-256 为 `D4D08CE326EC47E877BD19D9EA4E4E6A16B0549E8F5EB5784790A4D3A0CEA3BF`。

## UDP 探针修正与 24 案实测

第 096 号在启动 Guest 前被构建包白名单拒绝。白名单补入 UDP Writer 引用的确切 TCP 公共源文件后，099、100 分别通过 Guest 探针和 Writer 的编译及产物复核。第 101 号的两个原生 IPv4 基线取得准确 ACK。第三案的 `SET_V6ONLY` 和 `GET_V6ONLY` 均返回成功，但 Windows 的 UDP 套接字将读回长度设为 `1`，旧探针只接收 `4`，因此在绑定及 WFP 写入前终止。外层核对了对象缺席、端点和 Job 释放、Guest 正常 Off 及内存恢复。

修正提交 `d5dd3a33bca990254f68fbd035d0c7b001d52e8d` 按实际返回的 1 或 4 字节核对选项，并记录返回的原始字节。独立源码复核逐字节比较了 23 个构建输入，唯一变更为 UDP 探针，SHA-256 为 `3AA2D195588D9D73925852ECDC55D78980B1431DBA650907829C52A836CBE36F`。Windows Runner 因账户付款或额度限制未启动。隔离执行的源码准入改用上一版 33 项托管检查、此单文件差异的独立复核、修复版的本地工作流源码测试、两角色交叉编译和 Guest MSVC 产物静态复核。[上一版托管 CI](https://github.com/KleeCat/claude-network-guard/actions/runs/42170868150)，[修复版 Runner 状态](https://github.com/KleeCat/claude-network-guard/actions/runs/42172493980)

第 102 号实际构建并复核两角色探针，第 103 号构建并复核 Writer。第 104 号以原四条规则运行一次，共 24 个新客户端进程和新套接字。Baseline 8 案、Active NonTarget 4 案、Recovered 8 案均收到与请求对应的准确 50 字节 ACK。映射基线和恢复案由原生 IPv4 监听器确认报文。映射套接字的 `IPV6_V6ONLY` 实读为单字节 `00`，原生 IPv6 实读为单字节 `01`。

Active Target 的四案中，`connect()` 均返回成功，`send()` 均返回 50 字节，监听器均未收到请求。客户端的 `select()` 等待回包超时，未调用 `recv()`，后置 `SO_ERROR` 均为 `0`。四条 `CLASSIFY_DROP` 分别在各自的 `send()` 调用内，与 Target AppID、UDP 协议号 `17`、出站回环方向及下列规范化元组唯一对应。

| Active Target 套接字目的 | WFP 事件记录的元组 | 实际命中的规则 |
|---|---|---|
| 原生 IPv4 `127.0.0.1:7898` | `127.0.0.1:49673 → 127.0.0.1:7898` | IPv4 非 TCP，Filter `67501` / Layer `48` |
| 映射 `[::ffff:127.0.0.1]:7898` | `127.0.0.1:49675 → 127.0.0.1:7898` | IPv4 非 TCP，Filter `67501` / Layer `48` |
| 映射 `[::ffff:127.0.0.1]:7899` | `127.0.0.1:49677 → 127.0.0.1:7899` | IPv4 非 TCP，Filter `67501` / Layer `48` |
| 原生 IPv6 `[::1]:7898` | `[::1]:49679 → [::1]:7898` | IPv6 全拒绝，Filter `67502` / Layer `50` |

UDP 映射 `7899` 的端口和协议均落在 IPv4 拒绝条件内，本次事件记录的是非 TCP 规则。TCP 与 UDP 的映射回环均以 IPv4 归类，`7898` 的结果差异来自协议条件。四条 UDP 事件的 `reauthReason` 实读均为 `0`。关联依据为 AppID、元组和时窗，事件本身未提供进程 PID 或创建时间。

第 104 号在三个检查点确认六个固定 WFP 键均缺席，三个监听 socket 均正常关闭且 Job 已释放。独立 UDP 端点表检查覆盖 `7898` 的 IPv4/IPv6，`7899` 依据对应监听 socket 的关闭结果和 Job 清理核对。原始 stdout 为 175631 字节，SHA-256 为 `2B83CBDF2CA119AEC7C8019E2E3BADA2531103E6DA6E10FC2757CCE6B3DBDD8C`。离线原始输出复核报告 SHA-256 为 `17483A600CA76BED0AC0F5A7DA460D04E3CB4ADB4ABFA283C7424BA3F9011833`，外层执行摘要 SHA-256 为 `7B200CBBA065D1A550E56C5A61515A47995A4F64DD7E2CE8B5290C09BB6847AF`。

## 隔离范围与恢复

第 095 号和第 104 号均保留原始输出，stderr 为空。两次的进程退出码 `3` 表示采集完成、待离线复核。外层逐字节重放了返回的原始流，另行保存的 Guest `result.json` 只有其报告的文件身份，未独立读取该文件。隔离 Guest 两次均正常关机到 `Off`，网卡数为 `0`，原六项内存参数完整恢复。实验期间仅在 Guest 内安装临时 WFP 过滤器，宿主机网络和审计以及 Guest 审计保持原状。

A7-03 的零网卡回环范围已覆盖 TCP 和 UDP。矩阵整体仍为 `PARTIAL`，非回环路径需在独立封闭拓扑中关联外侧报文和出口。生产状态为 `NO_GO`。
