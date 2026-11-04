# V4 第八次实际执行：完整监听记录中缺少两项目标 UDP 读取

入口统一修复后，本次再次完成 baseline / Active / recovered 各十项实际调用。30 条正常协议、完整诊断，严格 matched 为 **28/30**；Active Target UDP4、UDP6 的 recv10060 继续失败，recovered 十项全部成功。新增监听快照正常 sealed、完整且无错误，保留十条实际 recv16 / ACK send15 记录，与十次成功 UDP 调用逐一对应。两项目标 Active UDP 调用被完整覆盖，但在本次稳定 listener 的完整留存中没有观察到相应 tuple 的成功 recvfrom。

该结论补充了监听端读取证据，不证明 datagram 从未入队、指定过滤器的完整因果或客户端 PID 归因；sendto API 接受 ACK 也不代替 Probe 的 ACK 接收。两项超时继续是严格失败，整体 exit2、DIAGNOSTIC_FAILED_CONTAINED，生产 NO_GO。

## 准确输入、构建和执行

源码为 `dac054654ed090af82867d7197b9db62e27f4dc9`。三工具沿用已静态审核的构建 `a594272d2ed3429db8fb5fbc4588d51d` 及其准确 AppID/bindings；没有将旧镜像当作新 V4。action029 构建，action030 执行，各为独立单次操作，无自动重试，历史第七次零调用失败保持原样。

| 本次绑定 | 值 / SHA-256 |
|---|---|
| build nonce | bd2e27d135264767ac226c4a137d8703 |
| execution nonce | f08e3b5eebe84ed882f86f23e8e38b6f |
| request | E2E09B07751594306759215064F12E5FE251869374F35C92AEB5A9BD67EC1565 |
| source closure | 55F3574697B7BBDA2940BF308ED7D75B069B24D69559F5E9590B776566B67721 |
| bindings | 876D52BFC464EEFA21434B50D2EE9A922F54259F786B5D2D45EE06F5CE83E5DA |
| 实际 V4 EXE | B7B5D4BD193011191E973B992B5CB4D39EB267B0484BE327244B44F324455E76 |
| 准确静态审核收据 | 65F9FE8DE331C635809F962F858A2A566B4E9BEC6E301CED0F9A6B6F0BCC3A87 |
| HOST 返回 result JSON | D2C2DC35EC8A94B72B445A13B2712F6F56479282A6150393042285B8E0D12612 |

准确 Guest 严格 MSVC exit0、Job 空、构建捕获完整；应用 COFF、PE 防护、导入及实际编译固定栈帧审核通过。最大保守路径 795984 字节加 131072 余量小于 1048576 reserve，仍不是完整运行栈上界证明。HOST 没有执行任何镜像。入口前四项 malformed-return/finally 构造检查通过，无 VM 访问。

## 三阶段及 UDP 逐项对应

| 阶段 | 全部实际调用 | 完整诊断 | 严格 matched | UDP 调用 | listener recv16 / ACK send15 |
|---|---:|---:|---:|---:|---:|
| baseline | 10 | 10 | 10 | 4 | 4 |
| Active | 10 | 10 | 8 | 4 | 2 |
| recovered | 10 | 10 | 10 | 4 | 4 |

Active observations_complete1、completed0，保留 A750P0_OBSERVATION_BEHAVIOR_MISMATCH，无 secondary stop；observation_safety_flags0、recovery_admissible1、active_elapsed_verified1。worker/supervisor/cleanup/transaction-abort 错误均为 0，没有把完整观察当成严格通过。

- invocation14，Target UDP4，PID2672、local `127.0.0.1:49669`：connect0、send16、recv=-1/10060，RECV **3016 ms**，ACK0，cleanup 成功，严格失败。
- invocation18，Target UDP6，PID508、local `[::1]:49671`、scope0：IPv6 option 成功，connect0、send16、recv=-1/10060，RECV **3015 ms**，ACK0，cleanup 成功，严格失败。
- 十次成功 UDP 分别为 baseline4/5/8/9、Active15/19、recovered24/25/28/29，均有唯一的准确 family/address/port/scope 与接收时间对应，listener 收到完整 ping，ACK sendto 返回15/error0，Probe 实际 recv15/ACK1。

UDP 容量32、记录10、receive_attempts10、would_block0、dropped0、overflow0，service/socket-close/Winsock-cleanup 错误均为0。parent PID4080/创建134382657665927461，listener PID4256/创建134382657666663788；producer_started1、sealed1、ready_snapshot_verified1，覆盖 FILETIME134382657666896965 至134382657747876723。

独立文件复核从不可变dac0546提取准确核心，重新构造实际UdpListenerObservation，Windows与GCC的结构大小均为11880字节，UdpListenerObservationComplete重新判定为true。逐项验证十二个UDP Probe完整调用时窗都位于producer覆盖范围内，再按实际getsockname的family/address/port/scope与recv时间匹配：十项各有唯一成功记录，invocation14/18零匹配。无重复或歧义记录，没有从其他运行补齐缺失项。

本地 tuple 来源明确为 BOUND_CONFIGURATION，五端点 ready 快照另行准确核验，不伪装成额外 getsockname 查询。记录没有客户端 PID；按 Probe 实际本地 tuple 和时间对应不增加独立 PID 归因能力。

## 关闭、事件与停止后端点

Active 显式关闭完成、返回0，初始/最终独立六键全部为准确 not-found 类型的 Absent，各观察 API 成功。active 至缺席样本为 **6687 ms**，之后确实完成十项 recovered 成功通信；仍不证明操作系统60秒硬期限。

四条既有 classify-drop 读取完整，无截断、超时或 malformed；十二个 API 均 attempted1/error0，采集选项前后不变。它们分别和 invocation12/14/16/18 的准确 filter67500/67501/67502/67502、Target AppID、协议、远端及各自调用时窗一致，layer48/48/50/50。事件仍没有 local tuple 或 PID，查询层 ID 未直接打印；原完整相关器因 Active completed0 继续四项 Unavailable、matches0。新监听记录不将这些原始元数据升级成五元组或 PID 证明。

监听正常 exit0、Job 空、未强制终止，服务与生命周期清理错误均为0。停止后四表完整、非原子，保留 **16 条 owner_pid0 的 TIME_WAIT**：IPv4:7898 六条、IPv4:7899 五条、IPv6:7898 五条，没有 LISTEN 或 UDP 行。ALL-state endpoints_released0 保持准确；第七次零服务时的空表不能替代本次结果。

## 原文、独立复核与外层

stdout118557字节，SHA-256 `49A9DDEF106D4D83F03350A6C9843185AD082472DE09643DD3AFB376ACB3CCBB`；stderr为空，SHA-256 `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`。均Captured、未截断、非partial，Base64、长度与哈希逐字节相符。

独立只读复核确认准确源码哈希匹配build request、全部30个packet有效且诊断完整、严格matched28；进程身份和时序、三阶段门、四条事件、六键、监听稳定交付和端点原文均核对。独立收据26065字节，SHA-256 `BBD8F939326906A44E9454222CCC8C459E816D4F7BA3CF5469F61B162AEAA884`。复核只处理文件，没有执行网络或WFP。

外层命令 PID3408、创建 FILETIME134382657663556647、exit2、ContainmentVerified=True，无首错、超时或清理错。准确VM正常Off、零NIC、磁盘/检查点身份不变，原实验VM仍Off且检查点保持；无应急断电、审计或HOST网络变更。批次结束后本机 broker 于11:37:05Z 返回 CredentialDisposed=True、CredentialPersisted=False；没有延长180分钟记忆期限或持久化凭据。

## 云端复验与剩余边界

[CI #113](https://github.com/KleeCat/claude-network-guard/actions/runs/41822101275)在同一源码dac0546上七作业全部成功：Ubuntu Python353 + 128 + 155；严格MSVC诊断核心31697构造检查；Probe3001/endpoint154/fake-query29夹具；V4两模式COFF/PE/import/编译栈帧审核；PowerShell5.1/7纯入口及既有无WFP进程场景通过，专属临时产物删除。实际云端诊断工具未执行，测试层重叠，不相加成独立总数。[CI #112](https://github.com/KleeCat/claude-network-guard/actions/runs/41821154938)也曾在旧dd1c七作业成功，但未检出第七次实际入口错误，不能代替运行验证。

当前已取得本次完整恢复通信、监听端有界读取/ACK证据和准确分类元数据。两个UDP10060继续严格失败；ALL-state端点释放、事件完整五元组/PID归因、IPv4地址不匹配分支、操作系统硬期限和生产防泄漏仍未证明。PR保持Draft、main未合并，生产NO_GO。
