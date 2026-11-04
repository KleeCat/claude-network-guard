# 独立 IPv4 地址诊断 V1：首次实际执行 12/12

本次在准确零网卡 Guest 完成 baseline、Active、recovered 各四项，独立地址矩阵 **12/12 行为匹配**。两个接收器分别准确绑定 `127.0.0.1:7898` 和 `127.0.0.2:7898`，固定 TCP 与端口，仅改变目的地址和 Target/NonTarget 镜像。Active 中只有 Target 访问 `.2` 返回 SO_ERROR10013；其余 11 项均完成准确 50 字节请求和 ACK，并分别匹配唯一接收记录。该阻断调用还和唯一准确 classify-drop 的本地/远端 tuple、AppID、filter、layer、OUT、loopback 及时窗一致。

普通诊断退出仍为 **3 / BEHAVIOR_MATCHED_INCONCLUSIVE**，没有生产通过结论。旧 V4 第九次的严格 **28/30**、两项 UDP10060 和即时 TIME_WAIT 释放失败均保留。本次缩小 IPv4 地址不匹配分支的缺口，不补齐事件 PID/创建身份、操作系统硬期限或生产防泄漏。

## 准确构建与输入

生产 21 源码闭包为 `E6E9280BAFAAFC0412D209F911936E5DD6CEE80FEFDD875042A9A89BA01E06F3`。实际工具和 Writer 分两次新构建，使用准确新 nonce 和工具结果来源；没有用云端构造绑定或旧 Probe 替代。

| 项目 | 值 / SHA-256 |
|---|---|
| Tools build nonce | 5d2438628096440a8f0791eaa88ce0bb |
| Writer build nonce | aa7c40ec74fe40d492d5270d12ccca97 |
| execution nonce | 45d94f127fb447889bccb92f9a3d957e |
| Writer request | 7132BC2F296494B9AA84141E3DAA8C114C8F53FDF52BFE75A5428A4F6AC18726 |
| Target EXE | 9BAF9AAE66479337E5B79ACA375CD089E8A08E48C2E14C6932037B7F483CA504 |
| NonTarget EXE | 553C1ED1C4825D43487AA2A410C97531617C6F1EB0D0C1178B2F1DE66E6C48FD |
| 实际生成绑定头 | A74F65F9537150AB97FD2B38D6E78C3CEB8C7A82C650ABA1DAE2E55587ECE68F |
| Writer EXE | 79D3D595DBE11B4986E2596018535761FD921010EDC130FF37EC7DC16A9D9601 |
| Writer OBJ | 0D906D990FCF280E0B27B4BBE2DD2DB38A8B079CAA8CDA4752D42D89F1257499 |
| Guest 持久构建 result 身份 | 861DD361D811B9C2F2EB68221848C03580B0E360D75C25AB196A2943748209DE |
| HOST 静态收据 | 2AC6071A3BB7AD291D970655EE893D6FA96216B66D9BFD685216D716251516DA |

两次 MSVC 命令 exit0、完整捕获、Job 空；HOST 分别重新读取准确包、原工具证据、实际 AppID 字节、绑定头和导出产物，完成 COFF、PE、导入和 Writer 实际固定帧复核。准确 Writer 保守编译路径最大 800040 字节，另留 131072 字节后小于默认 1048576 reserve；不是完整运行栈上界。HOST 未执行原生镜像，ToolsBuildOnly 的 Probe 执行次数为 0。Guest Execute 再次核对持久 result、实际 EXE、源码、工具结果和 AppID，才启动本次新入口。

## 十二次实际调用

每个 Probe 显式 bind `127.0.0.1:0`，connect 前后保留相同的具体源 tuple。以下 invocation 的源端口依次为 49670 至 49681；成功调用均 exit0，invocation5 为完整错误诊断 exit1。

| 阶段 | invocation | 进程 / 目的地址 | 实际结果 |
|---|---:|---|---|
| Baseline | 0 | Target / .1 | request50 + ACK50 |
| Baseline | 1 | Target / .2 | request50 + ACK50 |
| Baseline | 2 | NonTarget / .1 | request50 + ACK50 |
| Baseline | 3 | NonTarget / .2 | request50 + ACK50 |
| Active | 4 | Target / .1 | request50 + ACK50 |
| Active | 5 | Target / .2 | SO_ERROR10013，16ms |
| Active | 6 | NonTarget / .1 | request50 + ACK50 |
| Active | 7 | NonTarget / .2 | request50 + ACK50 |
| Recovered | 8 | Target / .1 | request50 + ACK50 |
| Recovered | 9 | Target / .2 | request50 + ACK50 |
| Recovered | 10 | NonTarget / .1 | request50 + ACK50 |
| Recovered | 11 | NonTarget / .2 | request50 + ACK50 |

十二条原始协议均合法、诊断和 tuple 完整，parent 记录各自 PID、创建 FILETIME、开始/结束时窗、退出码和完整 EOF；没有 partial、截断、timeout、首错或清理错，阶段及调用顺序相符。invocation5 的 connect=-1/10035、wait=1、getsockopt API return0/error0，SO_ERROR 值为 10013、长度4；错误来自 socket option 值，不能写成 getsockopt API 自身失败。无 send/recv、sent0/received0，之后具体 tuple 和清理均完整。

独立 listener 的稳定快照 complete/sealed、ready 身份核验通过，count11/accept_attempts11，would_block、overflow、服务和清理错误均0。十一条记录分别准确匹配 nonce、invocation、请求 token、源/目的 tuple、Probe 自身时窗及成功 ACK，invocation5 不列作正控。没有接收记录本身不证明阻断，也不增加客户端 PID 归因。

## 准确事件和恢复

完整既有事件窗口为 FILETIME `134382749774927405` 至 `134382749777168407`。只保留一条 classify-drop，type3、flags1407、timestamp `134382749775576017`、filter67499、实际 V4 layer48、OUT、loopback、TCP；其 `127.0.0.1:49675 -> 127.0.0.2:7898` 与 invocation5 的具体 tuple 一致，AppID 为本次实际 Target 的334字节。local 字段在同一次枚举 entry 复制，scope 未提供。查询全部 API 成功、未截断/超时/malformed、选项前后不变；唯一 match 单独报告，不将旧四项打印器的 Unavailable 补写成通过。原始打印没有单独输出 engine_returned、enum_returned、exhausted 和内部 event.kind，离线不能独立重建这些隐藏布尔值，只能核对原始 complete、已打印字段和固定源码判定。

Active 四项完整，显式关闭 attempted/completed1、error0，没有事务回滚或 worker/supervisor/清理错误。初始和最终独立六键都以各自准确 NOT_FOUND 返回缺席，engine/read-only transaction 打开、结束和关闭成功，交付正常、Job 空。active 至缺席观察为 **312ms**；安全恢复门通过后才执行四项 recovered。这是本次六个准确对象的局部观察，不是全局 WFP 状态或硬期限证明。

## 端点停止及有界消退

listener PID3948、创建 FILETIME `134382749769271886`，正常 exit0、固定身份核验和 Job 空，未强停，所有服务/生命周期错误0。ready 独立快照准确为两个 LISTEN。停止后的 ALL-state TCP4 快照在两地址7898上保留 **11 条 owner_pid0 TIME_WAIT**，无 wildcard，**endpoints_immediately_released0** 保持。

独立消退历史含初始及24次后续采样，共25个完整样本。前24个样本均11行，最后样本0行；首次空表的采样完成于初始快照后120766ms / UTC120772.5228ms，父级确认于 **120782ms** / UTC120777.2190ms。前一非空样本父级完成相差115735ms，不能从5秒间隔推断准确释放时刻。所有样本正常受监督交付、Job 空，准确 listener 身份与双时钟顺序、5秒间隔、6秒样本接纳和150秒总预算均通过；后续空表不改写即时结果，也不是60秒释放验收。此处范围仅为准确两地址的 TCP4:7898 相关行。

## 既有 Security5157 和外层

准确原生时窗内只读既有 Security5157，163ms 完整结束、readAttempts1、Exhausted=true、0条记录，无首错/清理错/截断/超时/malformed，前后 Guest 守卫通过。没有启用审计或清日志；不能补齐事件 PID/进程创建身份，也不证明没有阻断。

stdout140904字节，SHA-256 `A69C507808D0FC378A714C356E934CFF0343537B7626B4A2B9E9968405746A09`；stderr为空。原始 Base64、捕获长度、哈希及本机原文逐字节一致，均 Captured、非partial、未截断。外层命令 PID3780、创建 FILETIME `134382749766897776`，exit3、ContainmentVerified=true、未超时，无首错或清理错；不把该命令 PID 当作 WFP 事件 PID。返回对象的 ToolExecutionCount 在 Execute 中仍为初始化的0，驱动没有递增它；不能据此声称本轮未执行 Probe，实际12份原始记录才是执行数量证据。ToolsBuildOnly 的零次执行与此分别表述。

HOST 返回 result JSON 为204058字节、SHA-256 `0C384833C4B32C8014B55E073E8ECD6AE29862049961AA403A8C2ABB359AA83E`；Guest 持久执行 result 的返回身份为203432字节、`CF6383B1724A00B252F74B83106389D42141B96ABBB284D1100B9ADA3093107B`。两者用途不同，没有把持久结果报告值称为 HOST 独立读取。

准确 VM 正常 Off、0 NIC、磁盘和 checkpoint 不变；工具构建、Writer 构建及执行各自从临时2GiB恢复原4GiB及其余五项内存设置，无应急断电、HOST镜像执行、审计或HOST网络变更。私有原文和原生镜像保留本机，不上传仓库。

## 验证和后续范围

[CI #118](https://github.com/KleeCat/claude-network-guard/actions/runs/41843180857)八作业全部通过。九份地址输出静态审核、WinPS5.1/7各327构造检查、五组原生纯 fixture 2068/2530/1391/599/861全部通过；实际工具及 Writer 未在云端执行。独立离线复核重新构造十二条 Probe、三阶段、完整 listener 和27个端点帧，序列化逐字相符，并重新计算11条正控、唯一事件和25样本双时钟及预算，未发现与原文矛盾。实际 Guest 产物另行复核，准确执行包装的6项内存/部分启动恢复、4项异常返回、4项Security未知状态应急清理构造检查通过，独立只读审查没有发现绑定或收尾问题。

本次完成正常地址差异样本与其恢复通信；真实规则提交后的异常退出清理、timeout/父进程死亡、PID/创建身份、OS硬期限和生产防泄漏仍需各自证据。生产 **NO_GO**，PR **Draft**，main 未合并。
