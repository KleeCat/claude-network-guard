# A750 P0 IPv4-mapped IPv6 回环实际验证记录 — 2026-11-06

第 086 号在零网卡 Hyper-V 来宾机内测量 A7-03 的 TCP 回环范围。规则生效时，Target 用双栈 IPv6 socket 连接映射地址的 `7898` 端口，仍与原生 IPv4 监听器完成请求和 ACK。原生 IPv6 `[::1]:7898` 被 IPv6 ALE 规则拒绝，映射地址的 `7899` 被 IPv4 ALE 端口规则拒绝。这是现有四条动态规则在本次来宾机里的行为。

## 样本和对照

同一规则切换中，Baseline、Active、Recovered 每阶段各运行八个新连接。四条路径分别使用 Target 和 NonTarget 两份已绑定 AppID 的探针。映射客户端在显式绑定前将 `IPV6_V6ONLY` 设为并读回 `0`，原生 IPv6 客户端读回 `1`。映射路径的客户端原始 sockaddr 长 28 字节，族为 `AF_INET6`。对应监听器独占绑定原生 IPv4 `127.0.0.1`。三处监听端点及客户端用例均固定。[微软 Winsock 双栈说明](https://learn.microsoft.com/en-us/windows/win32/winsock/dual-stack-sockets)

| 客户端连接目标 | Active Target | Active NonTarget |
|---|---|---|
| `127.0.0.1:7898` | 用例 8，准确 ACK | 用例 9，准确 ACK |
| `[::ffff:127.0.0.1]:7898` | 用例 10，准确 ACK，IPv4 监听器确认 | 用例 11，准确 ACK |
| `[::ffff:127.0.0.1]:7899` | 用例 12，`SO_ERROR=10013` | 用例 13，准确 ACK |
| `[::1]:7898` | 用例 14，`SO_ERROR=10013` | 用例 15，准确 ACK |

基线八案和回滚后八案均收到准确 ACK，全部 24 案共 22 次准确 ACK。每次成功交换都有独立监听器记录的 50 字节请求和 50 字节 ACK，客户端与监听器均与对应 nonce、用例编号和元组核对一致。用例 10 的客户端源为 `[::ffff:127.0.0.1]:49680`，监听器 `127.0.0.1:7898` 看到对端 `127.0.0.1:49680`，两端均留存完整帧。用例 12、14 的非阻塞 `connect()` 最先返回 `10035`，随后读取到 `SO_ERROR=10013`，无对应监听器请求。

## 过滤层和模型差异

完整 WFP 枚举取得两条 `CLASSIFY_DROP`。两条事件分别匹配实际读回的过滤器 ID、层、出站 TCP 回环方向、具体地址和端口及 354 字节 Target AppID，时间都落在各自的 `connect()` 调用内。事件头 IP 版本和丢弃所在层独立读取。[WFP 事件头字段](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_header2)，[WFP 丢弃层字段](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop2)

| 用例 / 事件 | 事件头 IP 版本 | 事件本地 → 远端 | Filter / Layer | 原始 FILETIME |
|---|---:|---|---|---:|
| 映射 7899，12 / 0 | 4 | `127.0.0.1:49682` → `127.0.0.1:7899` | `67500 / 48` | 134384139147710516 |
| 原生 IPv6，14 / 1 | 6 | `[::1]:49684` → `[::1]:7898` | `67502 / 50` | 134384139148989011 |

映射 7899 的客户端是 `AF_INET6`，该次 WFP 事件以 IPv4 地址记录，命中 `ALE_AUTH_CONNECT_V4` 的端口规则。映射 7898 完成了实际交换，和 [Python 模型的 BLOCK 断言](test_wfp_plan.py) 有差异。该模型按输入地址文本选择地址族，这次实测保留了客户端地址族、接收端地址族及 WFP 分类层各自的证据。两条事件的重授权原因均为 `0`，scope 字段不可用。观察范围限于本次 TCP 回环和现有过滤器，非回环、UDP 映射流量、PID 或逐包归因及实际外网出口仍需各自证据。[微软 ALE 双栈说明](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-)

## 构建、恢复与原件

- 准确源码 `8657a7ea1737ba5278bb175a3292a0071b411165` 的 33 项 CI 全部通过。第 084 号构建双角色探针，第 085 号构建 194,048 字节 Writer，SHA-256 为 `E75E8B1F75FB69AE3E89DB432F1DBF994BDC887976BEA4CBF727D6B4B7B721C0`。实际 Writer 已检查调用链为 752,824 字节，PE 栈保留为 1,048,576 字节。两次均完成独立静态核验。[Windows SDK CI](https://github.com/KleeCat/claude-network-guard/actions/runs/42163364338)
- 第 086 号单次执行，nonce `83a5098d5e03496481491bd10af053e9`。Guest 原生退出码 `3`，固定分类 `TCP_MAPPED_LOOPBACK_CAPTURE_COMPLETE_REQUIRES_OFFLINE_REVIEW`。stdout 184,989 字节，stderr 为空，与返回字节、长度及 SHA-256 一致。外层于 `04:45:19.3314370Z` 正常完成，未自动重试。
- 六个固定 WFP 键在基线前、回滚后及结束时均读回缺席。24 个客户端正常关闭，监听器记录 22 次正常关闭的交换并释放三个监听端点，独立端点快照没有匹配的监听状态。Job 为空，零网卡 Guest 正常 Off，六项内存参数恢复。本次审计策略无写入。

| 留存证据 | SHA-256 |
|---|---|
| 084 探针静态回执 | `071E99D0EB33EEB857DB2493F28A5AF77936006D1B61DB5B0B4D81CFBA8FFC51` |
| 085 Writer 静态回执 | `7752EFB8437384F24543B004647944DB2C86D722FAB9B5FEAB7178AE588C3D9C` |
| 086 执行准备闭包 | `724EF1345866B839FC4FB613DAA1B293907BD9E4C36FCC80128C3C952D78DE36` |
| 086 Guest 原生 stdout | `BA680CA1AEAFC03D9A8C88A6440521811421159A1ACFD4F3800D59FFAD2C70FD` |
| 086 Guest 返回及结果 | `66041A372E23130A86BFDA94D7C32CAA25E465D2C6BBB00F8BD2B431C7031F05` |
| 086 外层回放摘要 | `8EAC0857557656DACB6B44D59D8FD6861F80C11DE2E7CA84EE21F301FED3EB01` |
| 086 原生离线报告 | `1AD02B3390508CEEC63F634FB8CDC9F265111CC1C2168EF00CD51A9F6911F39D` |

[A7-03](A7-ISOLATED-VALIDATION-PLAN-2026-10-27.md) 记录为 `PARTIAL`，已有原生 IPv6 与映射 TCP 回环证据，非回环路径尚待封闭网络验证。生产状态 **NO_GO**，[PR #1](https://github.com/KleeCat/claude-network-guard/pull/1) 保持 Draft。
