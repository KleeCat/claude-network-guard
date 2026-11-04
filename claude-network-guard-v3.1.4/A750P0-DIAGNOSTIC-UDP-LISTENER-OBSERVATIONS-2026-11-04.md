# V4 被动 UDP 监听记录与完整性边界

第六次实际诊断取得完整 30 项观察及十项成功 recovered 通信，但 Active 的目标 UDP4/UDP6 均为 send16 后 recv10060。既有 drop 事件与 filter/AppID/协议/远端/时间一致，原监听端没有逐 datagram 收发记录，不能进一步区分请求是否被读取与 ACK 发送路径。新增记录只补充这个取证缺口，不增加包、调用或重试，不改变严格 Probe oracle、三阶段恢复门或 ALL-state 端点释放规则。

## 独立角色及有界记录

仅 V4 使用新的 `--p0-diagnostic-listener` 内部角色及 `DiagnosticListenerShared`。旧共享 listener 文件和旧 V3 字节不变。新角色继续使用原四句柄继承白名单、创建时加入 Job、自镜像、父子 PID/创建时间核验、heartbeat 和五个回环端点；复用既有 Socket、PrepareSocket 与 TCP 服务辅助，仅在原 UDP 单次 recvfrom / ping 校验 / 单次 sendto 周围留存证据。

跨平台记录定义位于现有诊断核心，Windows 生产者和 mapping 位于 V4 cpp，闭包仍为原十二份源码。记录数组仅存在于 mapping 及父进程的预分配 unique_ptr 堆快照，局部使用单条记录与有界缓冲，不重新引入大栈数组。

固定最多 32 条 append-only 记录，不覆盖早期证据。溢出保存 overflow、dropped_records 并撤销完整性。正常 select idle 不生成 datagram；WOULDBLOCK 只计数。成功接收及其他接收错误保留原始记录，错误后维持原服务停止语义。每条包含：

- 连续序号、固定端点、socket 原值和本地 bind 配置来源。
- recvfrom 前后 FILETIME、原始 return、立即捕获的 WSA error。
- 有界 sockaddr 原文字节与长度、解析后的 peer family/address/port/scope。
- 成功收到的有界 payload 原文、长度及 exact ping 检查。
- ACK attempted、sendto 前后时间、原始 return 和立即捕获的 WSA error。

错误先于取时或格式化保存。输出为 `A750P0_DIAGNOSTIC_V4_UDP_LISTENER` 和逐条 `A750P0_DIAGNOSTIC_V4_UDP_DATAGRAM`。本地来源写为 BOUND_CONFIGURATION，另列真实 ready_snapshot_verified；它不是实际 getsockname 原文，也不在失败路径无条件写 VERIFIED。客户端 PID 归因始终为 0。

## 稳定交付及解释边界

producer 仅在正常清理且服务和清理没有错误时 sealed。父进程只在准确子进程停止、Job 空之后复制记录，再解除 mapping。完整性另要求正常 exit0、未强制终止、所有生命周期/服务/清理错误为 0、准确 ready 五端点快照已核验、magic/version/bytes/capacity 及父子 PID/创建时间一致、producer 已启动并 sealed、无溢出或丢失记录、计数/序号/时序完整，以及 raw sockaddr、解析 tuple、固定 ping 与 ACK 返回一致。

强停、未 sealed、溢出、身份/时序/计数不符或任何错误仍保留有界 raw，但 complete=false。缺少或不完整快照不能当成零请求证明。日志完整性不表示某个 Probe 的整个调用被覆盖，文件复核还须逐项确认其调用时窗位于 producer.started..finished，再与 Probe 实际 getsockname 的 family/address/port/scope 和调用时间匹配。固定 payload 没有 invocation token，重复 tuple 或记录必须保持歧义。

sendto 返回完整 ACK 长度只表示本机 API 接受，不代替 Probe 的 ACK 接收。零匹配最多说明“该稳定 listener 的本次完整留存中没有观察到对应 tuple 的成功 recvfrom”；它不证明 datagram 从未入队、具体网络丢弃位置、指定 filter 因果或客户端 PID。10060 仍严格失败，TIME_WAIT 仍不计释放成功；新记录不能补写任何历史运行。

## 验证状态

- 严格 GCC C++17 与 ASan/UBSan 各 31697 checks 通过，保留原 31580 项，新增 117 项构造检查覆盖协议/身份、未 sealed、溢出、缺记录、计数、序号、时序、sockaddr、payload、ACK 错误及畸形输出长度；没有执行真实网络或 WFP。
- 独立只读审查核对正常/失败交付、资源顺序、无额外包或重试、大对象存储和原门禁不变；修正了一处不完整输出中的无条件 VERIFIED 标签。
- 相关六个 Python 模块共 151 tests 通过；Windows PowerShell 5.1 的 V4 Guest 纯构造检查 191 项通过。各层有重叠，不相加为独立总数。
- 新版准确 Guest MSVC、COFF/PE/import、编译栈帧和真实遥测结果须在新 nonce 下另行记录；本段本地检查不代表已经运行。

## 后续实际验证

[第七次](A750P0-DIAGNOSTIC-V4-SEVENTH-EXECUTION-RESULT-2026-11-04.md)因新旧内部角色标记不一致在Preflight停止，零项Probe、不完整快照，不提供零请求证据。修复三处统一常量并新增四项role-flow回归后，[第八次](A750P0-DIAGNOSTIC-V4-EIGHTH-EXECUTION-RESULT-2026-11-04.md)取得正常sealed的完整十条UDP记录和完整30项实际调用。十个成功UDP有唯一记录对应，两项Active目标调用被完整覆盖但无相应成功recvfrom记录；严格UDP10060、TIME_WAIT和无PID归因边界保持。[CI #113](https://github.com/KleeCat/claude-network-guard/actions/runs/41822101275)在准确dac0546源码上七作业成功，相关Python已增至155；详细哈希与独立复核见实际结果文档。
