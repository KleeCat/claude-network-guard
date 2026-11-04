# V4 第五次实际执行：非目标 UDP 成功，IPv6 pending tuple 触发协议拒绝

独立完整观察模式实际执行 **17 次**，baseline 10 / Active 7 / recovered 0。16 条正常协议且诊断完整，15 条符合严格规则；invocation 14 的 UDP10060 仍失败，invocation 16 的有界 raw fallback 仍为协议拒绝。模式在行为不符后继续固定项，在后来协议拒绝时停止，并分别保留两项原因，没有补写 recovered。

源码为 `f7627fb5c77983331182957750f860b1b3ae6ca2`，三工具来自准确构建 `4ec180273cbd475c941a2d8c36026d93`。V4 构建 nonce `a535b2cb424c412b904d8071e6dcbbfa`，执行 nonce `0e80d0c8e2834d68abff6cbea91b04a9`，分别通过 action021、action022 单独操作，无自动重试。

| 本次绑定 | SHA-256 |
|---|---|
| request | FC79142A15828419948BC01C952AF5780AA273FE1097838B009FFBD430917F54 |
| source manifest | 7C017A3D45869EC1D3247B9F61726A00B93154DCD7E06AB2759F08A923D2F9EB |
| 实际 V4 EXE | BD52838F6F74F0CA21CFE597B62A012201B7516AF5AC2CD1B4B25C3496AEB1F8 |
| 准确静态审核收据 | 7B26C09CDC2D89C97598BFD4A9D5BDB12537800C87541AB928644A0E8D79053C |
| HOST 返回 result JSON | 19834E4728941BF04A12C5D9C2A97710443CA2D553F92794FA25DB478536684F |

Guest MSVC 构建 exit 0、Job 空、构建原文完整；应用 COFF、PE 防护、导入和实际新 RunThreePhaseObservations 符号对应的编译栈帧审核通过。保守路径最大 795984 字节，加 131072 余量小于 1048576 reserve；不是完整运行栈证明。没有在 HOST 执行镜像。

## 三项关键原始调用

- invocation 14，Target UDP4，PID 3228，local `127.0.0.1:49669`：connect=0、send=16、recv=-1/10060，RECV 耗时 **3015 ms**，ACK=0，close/WSACleanup 均 0、exit 1。严格规则继续为 EXPECTED_BEHAVIOR_MISMATCH。
- invocation 15，NonTarget UDP4，PID 4260，local `127.0.0.1:49670`：connect=0、send=16、recv=15、**ACK=1**，close/WSACleanup 均 0、exit 0，严格 matched。这补上了此前缺失的 Active 非目标 UDP 实际成功证据。
- invocation 16，Target TCP6，PID 4388，exit 3：完整有界 rejected packet 保留 socket 0xDC、local `::`:49681、family 6、scope 0、SO_ERROR10013。IPV6_ONLY 和 NONBLOCKING 成功，connect=-1/10035、wait=1、getsockopt 返回 0、LOCAL_NAME 成功，SEND/RECV 未尝试，close 和 WSACleanup 成功。旧版只允许已观察 IPv4 pending denial 的 wildcard 加已分配端口，因此正常协议拒绝该新 IPv6 形状，不能把 fallback 算作已接受 packet。

只处理文件的独立复核从不可变 f7627fb 提取原核心和 Probe header，以严格 GCC C++17 编译后重新评估 17 条实际 packet，得到 schema=16、complete=16、matched=15。没有使用同时正在修改的新版 header 倒填本次结果。独立收据 SHA-256 为 `B0AC892804F6D622E6D6B72A304645D3948090519816B6559ABFBD0624060995`。

## 新模式的停止门和清理

MODE 为 COMPLETE_VALID_OBSERVATIONS_STRICT_VERDICTS。Active count=7、completed=0、observations_complete=0；first primary 为 A750P0_OBSERVATION_BEHAVIOR_MISMATCH，独立 secondary 为 A750P0_FIRST_CASE_MISMATCH:DIAGNOSTIC_PROTOCOL_INVALID。observation_safety_flags=1、recovery_admissible=0、active_elapsed_verified=1，recovered count=0。

secondary stop 标记使 partial 窗口为 unavailable，起止均 0；本次全部 12 个事件 API 均 attempted=0，count=0/complete=0 不能解释为完整查询后没有 drop 事件。完整四项相关器仍全部 Unavailable。

Active 动态会话显式关闭返回 0，初始与最终独立六键全部缺席，各观察 API 成功，active 至缺席样本 **3485 ms**。监听 PID 3840 正常 exit 0、Job 空、未强制终止，服务和清理错误为 0。停止后完整且非原子的四表快照仍有九条 owner_pid=0 的 TIME_WAIT：IPv4 7898 四条、IPv4 7899 三条、IPv6 7898 两条，没有 LISTEN 或 UDP 行。ALL-state endpoints_released=0 保持。

stdout 66399 字节，SHA-256 `763ED5C0BAA6A6927D5D866F0BEE2BC0D6F708E58BEBD6A92687CA858B1C6412`；stderr 为空，SHA-256 `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`。Base64、长度和 hash 与准确文件一致，Captured、未截断、非 partial。17 条记录连续、精确进程身份互异、时间严格递增，无进程超时、主错或 cleanup 错。

HOST 独立复核命令 PID5088、创建 FILETIME134382638087883853、exit2、ContainmentVerified=True，无首错、清理错或超时。准确 Guest 正常 Off、0 NIC，磁盘及检查点身份、原实验机 Off 和其检查点均保持，没有应急断电、审计或 HOST 网络变更。整体仍为 DIAGNOSTIC_FAILED_CONTAINED，生产 NO_GO。

## 云端复验与后续修复

[CI #110](https://github.com/KleeCat/claude-network-guard/actions/runs/41818384473) 在 f7627fb 上七作业全部成功。Ubuntu Python 为 353 + 128 + 151；V4 两模式 MSVC 编译、链接、导入和准确固定栈帧审核通过，独立工具夹具为 Probe2941/endpoint154/Windows fake-query29，实际云端诊断工具未执行，专属临时产物已删除。测试层重叠，不能相加为独立场景数。先前 Git push 的远端 commit_refs_rules 内部错误后，确认准确 commit 已上传且账号具 push/admin 权限，通过带 expected_sha 校验的分支更新同步同一准确提交，再独立验证远端 SHA；没有强推或修改 main。

后续仅修复现在实际观察到的完整 TCP6 pending SO_ERROR_VALUE10013 wildcard tuple 表达，保留 IPv6 option 阶段、cleanup、其他错误及 UDP 边界。新版 Probe3001 项严格 GCC 和 ASan/UBSan 检查通过；整合诊断核心31580 项严格及 sanitizer 检查、相关 Python151、WinPS5.1 Guest331/Host165/V4Guest191 均通过。新 source review 为 8EC9A7578CB9645FEE57FCC45E9C94A87F807B087C097D437E7823CBE58D1223，source-only v7 包为 738715F8A02A002BFD5D56B09DE7996DA9A05B9627002CE217F6A5CB1FE36E5F，另行构建新工具，不能用源码修复把本次失败改成成功。
