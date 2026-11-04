# V4 第四次实际执行：UDP 接收超时及既有分类丢弃事件

第四次独立 V4 诊断完成，准确 Guest 正常关闭；整体仍为 `DIAGNOSTIC_FAILED_CONTAINED`、exit 2。实际调用为 **baseline 10、active 5、recovered 0**，前 14 次符合原严格规则，第 15 次 Target UDP4 的 RECV 返回 10060，保留失败。新部分窗口成功读取两条既有分类丢弃事件，补充了过滤侧原文，不改变完整相关器或任何生产结论。

## 准确构建和执行绑定

修订为 `e7185a248dbfcb24b040147f3901bf6b6928d9e7`，包含此前已观察 pending TCP4 tuple 的表达修复及部分原始事件窗口。构建 nonce `ac2994c7acc846569ae9dd6f42288dd5`，执行 nonce `5dea9bec08604276a2f1bb7e5f6519ca`；分别通过 action019、action020 单独执行，没有自动重试。

新的三个工具先在准确 Guest 完成构建 `4ec180273cbd475c941a2d8c36026d93`，应用 COFF、PE、导入及完整原文独立复核通过。随后两个准确 AppID 只读查询返回 0，并生成新的真实 bindings。16 文件 V4 输入包单独创建，历史包未覆盖。

| 绑定或产物 | SHA-256 |
|---|---|
| V4 request | 4CC24A1B1B213B2D56B474A370978AB2EAB64B714235521EACC2F6B100994A63 |
| 12 文件 source manifest | 7467E216B1A62BC49D11C202EB49129142F3B6C04DDD342C4F6AB820D3766A8F |
| Guest driver | 109A779623E5AC4BDF36B92E9D9FA76DA9F28F004BC1308302721D1B10C8A54F |
| 实际 V4 EXE | 2D7F58A6A96A58515E7CFDB4D9D8FDDE0B16ED5025B08D9860DF318D5C7CF0B1 |
| 实际 V4 OBJ | E70C3311DEF65AA6AAE7F77D1CD2A5E0A44678AC5628FB7DCDA2D1963F7C4121 |
| 准确产物静态审核收据 | 04D71971F207B295BBCBD76200366B753930379A4856A6870573C8BE54D8C028 |
| HOST 返回结果原文 | BC6BEDE276AEA7A7484BAE11F253EFB83857B6300163289260AB45FE13C24A46 |

准确 MSVC 构建 exit 0，自有 Job 清空，四份构建原文完整，COFF、PE 防护及导入审核通过。固定栈帧保守路径最大仍为 794400 字节，加 131072 字节余量小于 1048576 字节 reserve；这不证明完整运行栈上界。审核不在 HOST 执行镜像。

## Probe 实际返回

所有 15 条记录均有完整原文、有效 PID/创建时间、无进程超时、无进程主错和清理错。invocation 从 0 至 14 连续，不能用计数补写后面的调用。

另一次只处理文件的独立复核用当前真实 C++ 解析器和 EvaluateProbeRecord 重新评估全部 15 条原始 packet：15 条 schema valid、15 条 diagnostics complete、14 条 matched，唯一不符为 invocation 14。严格 GCC C++17 编译通过，未调用网络或 WFP。独立复核收据 SHA-256 为 `91BF963A331535C67E9BF2BCB6E28178E3BA4683E35F394784A0077CAAAEF648`。

- invocation 12，Target TCP4 `127.0.0.1:7899`：PID 5100，创建 FILETIME 134382627434112363，实际窗口 134382627434143775～134382627434562838。connect 返回 -1/10035，等待可写返回 1，getsockopt 返回 0、SO_ERROR 值为 10013；getsockname 返回 `0.0.0.0:49679`。正常协议成功表达该已观察形状，exit 1、diagnostic_complete=1，SOCKET_CLOSE 与 WSA_CLEANUP 均返回 0。该行与严格预期拒绝一致，尚无 PID 归因证明。
- invocation 14，Target UDP4 `127.0.0.1:7898`：PID 1116，创建 FILETIME 134382627435390387，实际窗口 134382627435427820～134382627465980021。RECEIVE_TIMEOUT、connect 和 getsockname 成功，局部 tuple 为 `127.0.0.1:49669`；send 返回 16、错误 0，recv 返回 -1、即时 WSA 错误 10060、耗时 3000 ms，ACK 不匹配。SOCKET_CLOSE 与 WSA_CLEANUP 均为 0、diagnostic_complete=1、exit 1。严格 oracle 继续判 `EXPECTED_BEHAVIOR_MISMATCH`。

这里首次取得独立 V4 的 UDP 具体失败阶段。不能用此次 packet 补写旧 V3 的阶段，不能从 send=16 单独推导交付，也不能把 recv=10060 本身当成阻断成功。API 语义见[UDP 证据说明](A750P0-DIAGNOSTIC-UDP-EVIDENCE-NOTES-2026-11-04.md)。

## 既有事件原文和解释范围

`mode=partial count=5 valid=1`，窗口为 134382627433069136～134382627465980021。collection_enabled=1、keyword_mask=0，选项类型有效且读取前后不变；12 个事件 API 状态均为 attempted=1/error=0。观察完整，count=2，无截断、超时或 malformed；未开启采集、修改审计或 engine 选项。

| 原始事件 | timestamp | filter ID | layer ID | protocol | 远端 | direction | loopback |
|---|---:|---:|---:|---:|---|---:|---:|
| index 0 / type 3 | 134382627434202906 | 67500 | 48 | 6 | 127.0.0.1:7899 | 14593 | 1 |
| index 1 / type 3 | 134382627435481566 | 67501 | 48 | 17 | 127.0.0.1:7898 | 14593 | 1 |

两条记录的 326 字节 AppID 原文都与本次准确 Target AppID 一致，timestamp 分别落在 invocation 12、14 的准确窗口内，filter ID 对应本次四个 active ID 67499/67500/67501/67502 中的 TCP7899、UDP7898。它们支持本次原始分类丢弃元数据与上述调用窗口一致，UDP 超时不能仅解释成“没有过滤侧证据”。

但现有保留格式没有事件 local 地址/端口，也没有 PID 字段；不能声称完整五元组或 PID 归因。已查询的 layer_v4 数值未单独打印，这里保留原始 layer_id=48，不据此增加未经输出证明的映射结论。完整四项相关器仍对 invocation 12/14/16/18 全部报告 `Unavailable`、matches=0，`PROCESS_IDENTITY_PROVED=False`。此次部分观察不是四项完整覆盖。

## 关闭、缺席观察和监听清理

Active 动态会话 close_attempted=1、close_completed=1、close_error=0，worker/supervisor/cleanup 错误均为 0。初始及最终独立六键查询都观察缺席，active 至缺席样本为 3375 ms；仅支持该局部时点，不证明 OS 硬期限或 recovered 通信。

监听进程 PID 1144、创建 FILETIME 134382627423850251。开始时五个固定端点精确属于该进程；停止后进程退出 0、Job 空、未强制终止，service/socket-close/Winsock-cleanup/endpoint-query 等错误均为 0。独立 ALL-state 四表快照完整，**九条**残留全部是 TCP TIME_WAIT、owner_pid=0：IPv4 7898 四条、IPv4 7899 三条、IPv6 7898 两条；没有 LISTEN 或 UDP 残留。`endpoints_released=0` 保持，不忽略 TIME_WAIT，也不宣称释放通过。

## 留存、外层守卫与后续状态

stdout 为 62177 字节，SHA-256 `E221D220648E9FDA41F536904FD058FE45E63F178CEBDF2DE065B77B5A8C7CD6`；stderr 为空，SHA-256 `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`。两份 Base64、长度和哈希均与准确 HOST 文件一致，State=Captured、Truncated=False、Partial=False。原文仅保存在 nonce 所属本机证据目录，没有发布原生镜像或凭据。

HOST 独立复核确认命令 PID 5112、创建 FILETIME 134382627421362716、exit 2、ContainmentVerified=True、无 timeout/主错/清理错。Guest 前后身份、管理员、build 26300、0 NIC 和时区守卫通过；外层无首错或清理错，正常 VM Off，没有应急断电。准确磁盘、唯一检查点、原实验机 Off 及其检查点身份保持。

本次 strict 矩阵未通过。NonTarget UDP Active、Active IPv6 和整个 recovered 尚无本次调用证据，PID 归因、完整四项覆盖、端点释放、硬期限及生产防泄漏仍未验收，生产 **NO_GO**，PR 维持 Draft。已成功推送到该源码修订；新 CI dispatch 暂报 GitHub HTTP 502，没有取得 #110 运行，CI #109 仅属于此前的源码。
