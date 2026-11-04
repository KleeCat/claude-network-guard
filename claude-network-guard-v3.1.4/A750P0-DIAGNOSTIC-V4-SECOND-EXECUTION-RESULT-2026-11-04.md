# Diagnostic V4 第二次实际执行：协议拒绝与 TIME_WAIT 证据

执行 nonce `cafede5f67744103925957102e1d7d92` 于 `2026-11-04T10:09:56Z` 正常结束。准确构建 `2f4bd7b36673495c836f2d99095722ef` 的 EXE SHA-256 为 `DF874CE613820795DCC1A28B4241C8DA428138D6C73952A425C7507E67BAE899`；已完成本机准确 COFF/PE/import/固定帧审核及 [CI #108 七作业复验](https://github.com/KleeCat/claude-network-guard/actions/runs/41811852391)。没有再次发生首次的栈溢出。

## 实际行为记录

共 **13 条实际 Probe 记录：baseline 10、active 3、recovered 0**。前 12 条符合各自预期，第 13 条失败；不能补成 30 次通过，也不能与旧 V3 拼接。

invocation 12 是 Target TCP4 `127.0.0.1:7899`，PID 1016，创建与起止时间完整；退出 3，输出只有 48 字节的 `CNG_PROBE_DIAGNOSTICS_V2_INTERNAL_SCHEMA_ERROR`。外层保留 `A750P0_FIRST_CASE_MISMATCH:DIAGNOSTIC_PROTOCOL_INVALID` 后停止。producer 在严格 Format 失败时丢弃了原 packet，因此本次无法判断其 Winsock stage 或即时错误码；不能据此声称它已返回预期 10013。源码中的 wildcard/非零本地端口限制只是一个待原始字段核验的疑点，不是已证实根因。

本次 UDP4 仅 baseline invocation 4/5，两身份均 `CONNECT=0`、`SEND=16`、`RECV=15`、ACK 匹配，退出 0。**active UDP invocation 14 尚未执行**，本次没有定位旧 V3 的 10060 阶段。后续先补 producer 在 Format 失败时的独立有界原始字段，不改变严格 Parse/Assess、退出 3 或阻断判据。

stdout 为 50823 字节，SHA-256 `456D91802C0EE9A2AD0B680D33B61C6E2F86F87D8F2FC45DEBBE62A8A8D3F9ED`；stderr 为空，SHA-256 `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`。两份原文完整回传并独立核对，无截断或 partial；原文及辅助解码保留本机。

## 端点释放的实际原因

listener_ready 的完整四表快照记录五个固定端点由 listener PID 4580 拥有，`owned_exactly=1`。listener_stopped 快照完整、无截断或 malformed，仍有八个匹配：

| 本地元组 | 数量 | TCP 状态 | owner_pid |
|---|---:|---|---:|
| 127.0.0.1:7898 TCP | 4 | TIME_WAIT（11） | 0 |
| 127.0.0.1:7899 TCP | 2 | TIME_WAIT（11） | 0 |
| [::1]:7898 TCP | 2 | TIME_WAIT（11） | 0 |
| 127.0.0.1:7898 UDP | 0 | — | — |
| [::1]:7898 UDP | 0 | — | — |

没有 LISTEN 或 UDP 残留，八条均为 TIME_WAIT。listener 正常退出 0、Job 清空，forced=0；socket/Winsock/Job/handle/query 清理错误全为 0。ALL-state 严格规则因此正确给出 `endpoints_released=0`，不能忽略 TIME_WAIT 或称全部端点已释放。这只解释本次记录，旧 V3 缺少残留明细，不能倒推旧 run 必定相同。

## 独立清理与收容

active 动态会话关闭 attempted/completed 均为 1、error 0，四个 filter ID 已记录。初始和最终独立 observer 均正常交付，六准确键全 Absent；逐键的非零值是相应 expected-not-found 结果，engine open、snapshot begin/end、engine close 均为 0。active 至缺席样本 234ms 不证明硬期限或 recovered 通信。

Guest 命令退出 2、分类 `DIAGNOSTIC_FAILED_CONTAINED`，进程树 containment 确认、未超时、前后守卫通过、cleanup errors 为空。外层 action012 `Succeeded=true` 仅说明完整收集了受控失败结果，不代表矩阵通过。准确 VM 正常关闭，EmergencyVmOff=false，最终 Off/0 NIC，磁盘路径及检查点身份不变，原 VM 仍 Off。未自动重试、未恢复检查点、未改审计策略。

recovered 与 existing-event 观察未运行。生产仍 NO_GO，没有新的 filter/PID 归因、硬期限或防泄漏证明。

## 后续：拒绝包的有界原始证据

该次第 13 个 packet 已被旧 producer 丢弃，无法补回。后续独立 Probe 仅增加拒绝路径的原始 fallback：最多 4096 字节，保留全部 stage 的 attempted、signed return、立即 Winsock 错误和时间，以及 socket、SO_ERROR、本地 tuple 与身份标量；地址以最多 64 字节十六进制记录，附原长度及截断标记。独立 `CNG_PROBE_DIAGNOSTICS_V2_REJECTED` 标头和 `schema_valid=0` 明确区分该数据，正常 Parse 继续拒绝，producer 继续 exit 3。未更改 Assess、网络步骤、10013 规则或端点释放标准。

严格 GCC 和独立 ASan/UBSan 各通过 2882 项合成检查。最大宽度字段、13 个 stage 全满、8192 字节地址时实际输出 1935 字节。此次只验证证据保留与拒绝边界；下一次是否重现以及真实原因，必须由新 nonce、新 Probe 制品和实际原文确定。准确源码清单、三工具构建及 V4 闭包 pins 随该独立版本重新固定；历史包与已记录结果保持原样。
