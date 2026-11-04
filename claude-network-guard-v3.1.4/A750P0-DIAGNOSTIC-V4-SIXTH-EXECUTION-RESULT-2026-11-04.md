# V4 第六次实际执行：30 项完整观察，恢复通信通过，UDP 严格规则仍失败

本次首次取得同一准确运行中的 baseline / Active / recovered 各十项实际调用，全部 30 条正常协议且诊断完整。严格规则为 **28/30 matched**：Active Target UDP4 和 UDP6 的 recv 均返回 10060，继续是失败；Active 的两个 TCP 拒绝符合规则。Recovered 十项全部成功，首次形成动态关闭与六键缺席之后的实际恢复通信证据。整体仍为 exit 2、DIAGNOSTIC_FAILED_CONTAINED，生产 NO_GO。

这是一份独立完整观察模式的结果，不能改写历史第五次协议拒绝，也不能把不同运行拼成严格通过的 30 项矩阵。观察完整性与严格行为判定分别报告。

## 准确构建及操作身份

源码提交为 `1a8a1b8e56c0abf52f297a5585989d9d7825c4fe`。新三工具构建 `a594272d2ed3429db8fb5fbc4588d51d` 经 action023 完成；action024 只查询准确 AppID，没有执行工具、打开 WFP engine 或修改审计。action025 构建新 V4，action026 只执行本次固定计划，均无自动重试。

| 本次绑定 | 值 / SHA-256 |
|---|---|
| 新 source-only v7 包 | 738715F8A02A002BFD5D56B09DE7996DA9A05B9627002CE217F6A5CB1FE36E5F |
| V4 build nonce | 39d62096d0794228b514381c7d7249cd |
| execution nonce | 49268c6b76f74c618d8fdf2f549ef2fb |
| request | 862CD78AD62AD62C45E7A4A97B7E4110329B25B282BFD152187855B707E662AC |
| source manifest closure | 20ECC9DCE0BEB8A0CF1F3A9D048C78E487CCE93247593C90239963D16515163D |
| bindings | 876D52BFC464EEFA21434B50D2EE9A922F54259F786B5D2D45EE06F5CE83E5DA |
| 实际 V4 EXE | D6C1FAD6410ABF08B3F44722AA6A3DED4D87CFF3DFF4BD6CA236D8BD843AB35A |
| 准确静态审核收据 | 31F0695E78E386BEB77383F093E71C772D51FB2A97D64926C217F923D091407F |
| HOST 返回 result JSON | D2380853838AA0632D5196D722F01AE86AB3C869FC330A8102D456D8F1F7582E |

三工具及实际 V4 的应用 COFF、PE 防护和导入分别通过静态审核，HOST 没有执行镜像。V4 MSVC exit 0、构建 Job 空、原始捕获完整；准确编译栈帧的保守路径最大 795984 字节，加 131072 字节余量小于 1048576 reserve。此审核仍不是完整运行栈上界证明。四项 malformed-return/finally 构造检查在操作前通过，无 VM 访问。

## 阶段观察与严格结果

| 阶段 | 实际调用 | observations_complete | completed | 严格 matched |
|---|---:|---:|---:|---:|
| baseline | 10 | 1 | 1 | 10 |
| Active | 10 | 1 | 0 | 8 |
| recovered | 10 | 1 | 1 | 10 |

Active 保留首错 A750P0_OBSERVATION_BEHAVIOR_MISMATCH，没有 secondary stop，worker、supervisor、cleanup 及 transaction-abort 错误均为 0。observation_safety_flags=0、recovery_admissible=1、active_elapsed_verified=1；这是通过恢复前置门的诊断结果，不是取消 Active 的严格失败。

- invocation 12，Target TCP4:7899，PID4288：connect=-1/10035、wait=1、getsockopt=0/SO_ERROR10013、local `0.0.0.0:49679`，cleanup 成功、exit1，严格 matched。
- invocation 14，Target UDP4，PID2892：local `127.0.0.1:49669`，connect=0、send=16、recv=-1/10060，RECV 耗时 **3016 ms**、ACK=0；close/WSACleanup=0、exit1，严格失败。
- invocation 16，Target TCP6，PID4384：IPV6_ONLY 成功、connect=-1/10035、wait=1、getsockopt=0/SO_ERROR10013、local `[::]:49681`，cleanup 成功、exit1。本次正常协议保留完整 tuple，严格 matched；第五次的 exit3 不倒改。
- invocation 18，Target UDP6，PID524：local `[::1]:49671`、scope0，IPV6_ONLY 成功、connect=0、send=16、recv=-1/10060，RECV 同为 **3016 ms**、ACK=0；close/WSACleanup=0、exit1，严格失败。
- Active invocation 15/17/19 的非目标 UDP4、TCP6、UDP6 均成功。Recovered 目标 UDP4/6 的 invocation 24/28 分别由 local `127.0.0.1:49673`、`[::1]:49675` 得到 recv=15/ACK=1。

Recovered 的 invocation 20–29 十项全部成功，包括目标和非目标 UDP4/UDP6 的正确 ACK；不能只用六键缺席来代替这十项通信结果。精确进程身份由 PID 与创建时间共同决定，跨阶段可能复用 PID，不能仅按 PID 判定重复或关联。

## 关闭、事件及端点

Active 动态会话显式关闭返回 0；初始和最终六个准确键全部观察为缺席，各观察 API 均成功，独立交付有效。Active 至缺席样本为 **6672 ms**，它不证明操作系统硬期限。

原始事件实际读取四条，Complete=1、未截断、未超时、malformed=0；十二个读取/清理 API 均 attempted=1/error=0。collection_enabled=1、keyword_mask=0，读取前后选项保持。四条 classify-drop 的准确 filter ID、AppID、协议、远端与时间分别和 invocation 12/14/16/18 一致：TCP4:7899、UDP4:7898、TCP6:7898、UDP6:7898。事件 layer ID 分别为 48、48、50、50。

本次窗口按验证完整前缀的 partial 路径提供；Active 的严格 completed=0，因此旧完整四项相关器仍全部 Unavailable、matches=0。现有打印未保留事件 local tuple 或 PID，也没有打印另行查询的层 ID；这些原始一致性不能说成完整五元组、PID 归因或完整相关器通过。事件有记录与 Probe 的 UDP 超时也不能单独证明监听端未收到请求；监听端目前没有逐 datagram 收发记录。

监听 PID4236 正常退出 0、Job 空、无强制终止，signal/terminate/wait/job/close/service/socket-close/Winsock-cleanup/endpoint-query 错误均为 0。停止后的独立四表快照完整且非原子，记录 **16 条 owner_pid=0 的 TIME_WAIT**：IPv4:7898 六条、IPv4:7899 五条、IPv6:7898 五条；没有 LISTEN 或 UDP 行。ALL-state endpoints_released=0 保持准确，不能忽略 TIME_WAIT 改判释放成功。

## 原文与外层收据

stdout 111517 字节，SHA-256 `7864CFF025EA790A3FB09FEADAA58959C5DEDE63D8AAD35850FBDD6A79DCB0B7`；stderr 为空，SHA-256 `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`。两者 Captured、未截断、非 partial，Base64、捕获长度和 hash 与落盘字节一致。

只处理文件的独立复核从不可变提交 1a8a1b8 提取实际核心，在独立临时目录严格编译审核器，重评全部 30 条实际 packet，确认 schema=30、complete=30、matched=28，协议拒绝=0。逐项进程身份与创建时间、时间顺序、30 份进程清理、事件自身调用时窗和端点原文均核对；没有使用后续监听遥测修订补写本次证据。独立收据 SHA-256 为 `3A109FE54F58981890225277EB6382E6CFE62BCB59F49C0E638377C08FEDBFFB`。

外层实际命令 PID5104、创建 FILETIME134382645878125040、exit2、ContainmentVerified=True，没有首错、清理错或超时。准确 Guest 正常 Off、零 NIC、磁盘和检查点身份不变，原实验 VM 仍 Off 且检查点不变；没有应急断电、审计修改或 HOST 网络变更。

## 云端与剩余缺口

[CI #111](https://github.com/KleeCat/claude-network-guard/actions/runs/41819321922) 在同一源码提交 1a8a1b8 上七个作业全部成功。Ubuntu Python 为 353 + 128 + 151；独立工具 Probe3001、endpoint154、Windows fake-query29 夹具通过；V4 两模式编译、链接、应用 COFF/PE/import 和编译栈帧检查通过；PowerShell 5.1/7 纯入口检查及既有无 WFP 进程演练通过，专属临时产物删除。云端实际诊断工具没有执行，测试层有重叠，数字不能相加成独立场景总数。

本次补齐了实际 IPv6、非目标控制项和完整 recovered 通信证据。两个 UDP 超时仍是明确严格失败，ALL-state 端点释放仍失败；完整 PID/五元组归因、IPv4 地址不匹配分支、操作系统 60 秒硬期限及生产防泄漏仍未证明。PR 保持 Draft，main 未合并，生产 NO_GO。
