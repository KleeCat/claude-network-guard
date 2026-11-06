# A750 P0 旧 UDP socket 诊断 V1 实际验证记录 — 2026-11-06

第 083 号在零网卡 Hyper-V 来宾机中用 UDP4 `127.0.0.1:7898` 和 UDP6 `[::1]:7898` 验证 A7-10。Target 和 NonTarget 各使用一个 IPv4 socket 和一个 IPv6 socket。四次 `connect()` 都发生于 Baseline。每条流的 PID、进程创建时间、socket 句柄、创建序号以及本地和远端元组在 Baseline、Active 和 Recovered 三阶段保持一致。

## 构建与单次实跑

- Windows SDK 的首次 CI 发现 UDP 入口确认常量和同一编译单元中的冻结 V4 重名。修正后，准确源码 `e7a6962e8842e67bb02df0df2f45de2c86ee3ee6` 的 32 项作业全部通过。Writer 已检查调用链为 549,504 字节，PE 栈保留为 1,048,576 字节。25 份源码闭包 SHA-256 为 `FE0551855DE99C064E3971C4B1EEAE8809B48FB30D0FAFEEB854F292A62C4842`。[首次 CI](https://github.com/KleeCat/claude-network-guard/actions/runs/42158641288)，[修正后 CI](https://github.com/KleeCat/claude-network-guard/actions/runs/42158909250)
- 第 081 号构建并核验两个 Probe 和只读检查工具，第 082 号构建并核验 Writer，两次均在来宾机完成静态检查。实际 Writer 为 201,216 字节，SHA-256 `68E8832F5C985D8B415B489F952CAE3BDFE401070DB4D932A74E34170F07802C`。
- 第 083 号只执行一次，nonce 为 `0c8bd443ac4a4e76b3e52b07e9bc15e5`，执行动作 SHA-256 为 `B1B606D5AF28D6BA7C343E3B27AAB1174A8ACB4BADC38B54DFFEFC3F6886AF61`。Guest 原生进程退出码为 `3`，分类为 `UDP_ESTABLISHED_CAPTURE_COMPLETE_REQUIRES_OFFLINE_REVIEW`。留存 stdout 59,946 字节，stderr 为空，均与 Guest 返回的字节、长度及摘要核对一致。宿主机编排于 `04:15:41.1268996Z` 正常完成。

## 同一 socket 在三个阶段的表现

| 角色 | 本地 → 远端 | Baseline | Active | Recovered |
|---|---|---|---|---|
| IPv4 Target | `127.0.0.1:49665` → `127.0.0.1:7898` | 0，ACK | 4，等待超时，监听器无请求 | 8，原 socket 收到 ACK |
| IPv4 NonTarget | `127.0.0.1:49666` → `127.0.0.1:7898` | 1，ACK | 5，ACK | 9，ACK |
| IPv6 Target | `[::1]:49667` → `[::1]:7898` | 2，ACK | 6，等待超时，监听器无请求 | 10，原 socket 收到 ACK |
| IPv6 NonTarget | `[::1]:49668` → `[::1]:7898` | 3，ACK | 7，ACK | 11，ACK |

12 次 `send()` 均返回 50 字节。用例 4 和 6 分别记录 15 次和 14 次 `select()` 返回 `0`，对应调用区间约 2,875 和 2,856 毫秒。两案的调用轨迹均无 `recv()`，记录的 Winsock 错误为 `0`，后置 `SO_ERROR` 均实测为 `0`。独立监听器的十条记录与其余十案的请求和 ACK 逐字节一致，每帧 50 字节，并与 nonce、用例编号及两端元组对应。用例 8 和 10 在回滚后使用原 socket 完成交换。`SO_ERROR` 记录反映对应时点的一次读取，该读取会清除当时的 socket 错误值。[Winsock SO_ERROR](https://learn.microsoft.com/en-us/windows/win32/api/winsock/nf-winsock-getsockopt#so_error)

## WFP 策略变更事件

两条出站 UDP 回环 `CLASSIFY_DROP` 事件分别唯一匹配一个 Active Target 用例。每条事件的时间都落在相应 `send()` 调用区间内，且与完整本地及远端元组、实际读回的过滤器和层 ID、协议 `17` 以及 348 字节 Target AppID 对应。

| 用例 / 事件序号 | Filter / Layer | 原始 `reauthReason` | 原始 FILETIME |
|---|---:|---:|---:|
| IPv4 Target，4 / 0 | `67501 / 48` | 1 | 134384121313903394 |
| IPv6 Target，6 / 1 | `67502 / 50` | 1 | 134384121342684973 |

两条记录均提供重授权原因 `0x1`，即 Windows SDK 的 `FWP_CONDITION_REAUTHORIZE_REASON_POLICY_CHANGE`。Scope 字段不可用。关联依据为本次事件元数据和用户态 socket 记录，PID 归因、逐包因果、内核 ALE 流对象身份及操作系统硬期限仍未验证。[Microsoft ALE 重授权](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)，[WFP 丢弃事件字段](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop2)，[Windows SDK 标志定义](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/shared/fwptypes.h#L320-L322)

## 清理和可重放记录

实验前、Recovered 开始前和实验后，六个固定 WFP 键均读回缺席。四个客户端和独立监听器正常退出，Job 清空，停止后端点快照没有匹配的 UDP 服务端点。来宾机正常 Off、零网卡，Startup、Minimum、Maximum、DynamicMemoryEnabled、Buffer 和 Priority 六项均恢复。来宾机执行没有首错、清理错误或自动重试。本次宿主机 WFP 和审计策略、来宾机审计策略均未修改。

| 留存证据 | SHA-256 |
|---|---|
| 081 Probe 和只读工具静态回执 | `81F026CD40D255FC90A08B4EA2D9488E07E73171F5C1E8A5159D30C6BDC8CDA7` |
| 082 Writer 静态回执 | `D851E8CD26F6BD3EA7BEAF5A3605F1A4ADB2DAEF1DE4DE9DE54D76CC36032F69` |
| 083 执行准备闭包 | `F5D5355781F7E5A50BB0AD74DE56E81FD70F6D300647DFD46714328D9A893221` |
| 083 Guest 原生 stdout | `6DD71F4813D9D7E757E9E919659CF6A15D96B56B052A4E4BD10D7E75CE08A86F` |
| 083 Guest 返回及结果 | `BE6CC1A8A2CA1316CBEE520A5F435586F3F95D4195BFDC6F5C88295E80750696` |
| 083 宿主机核验摘要 | `8BDA319C0292B49A4D83BDE99CD5EDF7FCFBF60B38B5AA71E1D8E2D9EA916C0A` |
| 083 原生离线报告 | `E0A3E2157512E9834D86FE5D655889B166525C6D2E0596BC0D4FEABC8221DD12` |

独立复核以同一批原始字节重新核对了四条 socket 的身份、12 条调用轨迹、10 对请求和 ACK、两条 WFP 事件及正常退出。结合[旧 TCP4/TCP6 的 080 样本](A750P0-TCP-ESTABLISHED-DIAGNOSTIC-V1-ACTUAL-RESULT-2026-11-06.md)，A7-10 的零网卡回环范围已验证。非回环和 IPv4-mapped IPv6 另列于 [A7 验证计划](A7-ISOLATED-VALIDATION-PLAN-2026-10-27.md)。生产状态为 **NO_GO**，[PR #1](https://github.com/KleeCat/claude-network-guard/pull/1) 保持 Draft。
