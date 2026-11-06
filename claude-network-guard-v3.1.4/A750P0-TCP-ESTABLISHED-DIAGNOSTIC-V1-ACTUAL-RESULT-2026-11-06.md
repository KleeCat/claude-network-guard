# A750 P0 旧 TCP 连接诊断 V1 实际验证记录 — 2026-11-06

A7-10 的这次样本在零网卡 Hyper-V 来宾机内使用 TCP4 `127.0.0.1:7899` 和 TCP6 `[::1]:7898`。四条 Baseline 连接在规则变更期间保持原 client socket、具体本地与远端元组，以及独立监听器的 accept 序号。Active 和 Recovered 阶段各另开四条新连接。成功交换要求监听器收到准确的 50 字节 nonce/用例编号请求，客户端收到准确的 50 字节 ACK。

## 固定源码和执行记录

- Windows SDK 编译、链接、PE、导入和栈检查在源码 `a82cd29ba39045c94fe438f7824f55f8997cc8fc` 上全部通过，共 30 项作业。Writer 最长已检查调用链为 878,016 字节，PE 栈保留为 1,048,576 字节。[CI #151](https://github.com/KleeCat/claude-network-guard/actions/runs/42155241806)
- 077 的脚本生成器改写了三个依赖文件名，Windows 语义预检拒绝发布，队列没有 077 的请求或领取记录。修正生成器后，078 完成固定 Probe 和只读检查工具的 Guest 构建，079 完成 Writer 的 Guest 构建。两次构建均未执行诊断映像。实际 Writer 为 223,744 字节，SHA-256 `901E16307A0666186363ABB777AABC96C3429CBE9E02BFE10F4FC39E648D4601`。
- 080 单次执行，nonce `4f6bca6a2ee34defa559bd3b8abb2fab`，操作 SHA-256 `0EA42A7F4B5FBE67FBCFACFC6F4A67EE95C26BD5AF9D73DBF35AF57C9ED499BF`。Guest 原生进程退出码为 `3`，固定分类为 `TCP_ESTABLISHED_CAPTURE_COMPLETE_REQUIRES_OFFLINE_REVIEW`。stdout 共 81,769 字节，stderr 为空，与 Guest 返回中的字节、长度及 SHA-256 逐项一致。宿主机编排于 `03:28:58.3886512Z` 正常完成。

## TCP 调用和 WFP 事件

下表的每个单元均覆盖 IPv4 和 IPv6。Baseline 四次旧连接交换均完成。离线复核确认 20 条用例记录完整，其中 14 次准确 ACK 均有独立监听器记录。

| 连接和角色 | Active，规则生效 | Recovered，六个固定键读回缺席后 |
|---|---|---|
| 已建立 Target | 本地 `send` 返回 50 字节，随后 `recv` 返回 `SOCKET_ERROR` / `10054`。监听器无对应请求，客户端无 ACK。 | 原 socket 报告终止，无新 `connect` 或数据 I/O。 |
| 已建立 NonTarget | 原连接收到准确 ACK。 | 原连接仍收到准确 ACK。 |
| 新建 Target | 非阻塞 `connect` 最先返回 `10035`，随后 `SO_ERROR=10013`，监听器无对应 accept。 | 新连接收到准确 ACK。 |
| 新建 NonTarget | 新连接收到准确 ACK。 | 新连接收到准确 ACK。 |

完整 WFP 枚举中的四条 `CLASSIFY_DROP` 各自唯一匹配对应 Target 调用的时间窗、具体元组、Target AppID 原字节、TCP 协议、出站回环方向和实际过滤器及层 ID。两条旧连接的事件时间还落在各自的 `send` 区间内。

| 用例 / 事件序号 | 本地 → 远端 | Filter / Layer | 原始 `reauthReason` | 原始 FILETIME |
|---|---|---|---:|---:|
| 旧 TCP4，4 / 0 | `127.0.0.1:49670` → `127.0.0.1:7899` | `67500 / 48` | 5 | 134384093336195774 |
| 旧 TCP6，6 / 1 | `[::1]:49672` → `[::1]:7898` | `67502 / 50` | 5 | 134384093339014133 |
| 新 TCP4，8 / 2 | `127.0.0.1:49674` → `127.0.0.1:7899` | `67500 / 48` | 0 | 134384093341813543 |
| 新 TCP6，10 / 3 | `[::1]:49676` → `[::1]:7898` | `67502 / 50` | 0 | 134384093342155410 |

两条旧连接的值 `5` 都含 Windows SDK 的 `FWP_CONDITION_REAUTHORIZE_REASON_POLICY_CHANGE` 位 `0x1`，两次新建连接的字段值均为 `0`。这组同次观察把已建立连接在策略变化后的 ALE 重授权与新建连接的拒绝区分开来。四条事件均未提供 scope，证据强度限于同次元数据对应。逐包因果、PID 归因、操作系统硬期限和生产防泄漏仍待各自验证。[Microsoft ALE 重授权](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)，[WFP 丢弃事件字段](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop2)，[Windows SDK 标志定义](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/shared/fwptypes.h#L320-L322)

## 离线复核和恢复

首版离线审核要求父进程输出由分离 worker 打印的两条回读标记，原始输出没有这两条标记。复核保留原始文件和原判读结果，并用固定构建回执和源码核对共享映射。固定的 worker 在精确回读四条过滤器及其 provider/sublayer 后才发布四个不同的非零 ID，记录回读时间后才进入 Active。父进程在 worker 退出、Job 确认为空后读取稳定映射。独立复核用同一批原始字节验证了该路径和四个事件关联，未重复运行来宾机。

实验前、Recovered 开始前及实验后均回读六个固定 WFP 键为缺席。12 个客户端和独立监听器正常退出，Job 为空。停止后的端点快照没有匹配的监听或活跃 TCP 连接，允许 `TIME_WAIT`。来宾机正常 Off、零网卡，Startup、Minimum、Maximum、DynamicMemoryEnabled、Buffer 和 Priority 六项恢复。宿主机无首错或清理错误。本次没有变更宿主机 WFP、宿主机或来宾机审计策略。本地凭据代理正常退出，确认凭据已释放且未持久化。

| 留存证据 | SHA-256 |
|---|---|
| 078 Probe 工具构建回执 | `41063599CF243AAB9E923468F40D3F03FA6B3DBE5A39F842474EE9492DF6E51C` |
| 079 Writer 构建回执 | `2AD681658D8A5231286B6D0FBAC9746E4D127CBC1A899B77F5DE6CAEE81577AE` |
| 080 Guest 原生 stdout | `B934CC34EBB54522C342CEE9E778DE8E5B8E5CA1DE087AEB5A00E970E54EB215` |
| 080 Guest 返回及结果 | `5188A2B245B6A4BEEE493A4E689BBD5114899944DC4CEAD42F7DCF8CBCB64ED7` |
| 080 独立原生报告 | `2CAA88DBE572B479655907BE300695C9966B7BFFAD60231DE94D6590EB00AD91` |
| 080 独立复核摘要 | `8F50398B8C2325C78BC106C6D292D26240021588F529EC76FF29A2A67DA6F3BF` |
| 080 宿主机终态 | `7BEB5F5243131A53EE6F30358DF7CADE429A3822410257C3D0E76F6216FFAAA0` |
| 本地凭据代理关闭回执 | `DB3A15413F0AF281F97B994B4D900D43FC7461A1403692E7375826141D293BDB` |

A7-10 已有旧 TCP4/TCP6 的隔离回环证据。[076 UDP 元组样本](A750P0-UDP-TUPLE-DIAGNOSTIC-V1-ACTUAL-RESULT-2026-11-06.md)按用例打开 socket，之后的 [083 旧 UDP4/UDP6 样本](A750P0-UDP-ESTABLISHED-DIAGNOSTIC-V1-ACTUAL-RESULT-2026-11-06.md)单独验证了跨策略阶段保留同一 UDP socket 的行为。生产状态为 **NO_GO**，[PR #1](https://github.com/KleeCat/claude-network-guard/pull/1) 保持 Draft。
