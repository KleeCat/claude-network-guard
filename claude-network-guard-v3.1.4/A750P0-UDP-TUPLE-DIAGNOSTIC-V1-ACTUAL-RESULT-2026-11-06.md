# A750 P0 UDP 元组诊断 V1 实际验证记录 — 2026-11-06

在同一台零网卡 Hyper-V 来宾机中，先构建并核验固定制品，再演练协调进程退出后的审计恢复，最后单次运行 UDP 元组诊断。真实调用使用两个固定 Probe、IPv4/IPv6 回环地址和 UDP 7898。每个阶段各执行 Target UDP4、NonTarget UDP4、Target UDP6、NonTarget UDP6，计划共十二次。成功交换要求收到准确的 50 字节 nonce/序号 ACK。Probe 分别留存连接前后的 `getsockname`、Winsock 立即错误和 `SO_ERROR`。

## 来源及前置运行

- [CI #146](https://github.com/KleeCat/claude-network-guard/actions/runs/42142678416) 在原生制品源码 `854875a99e5f17bd87164e95cf3f688c8deb2928` 上完成全部 27 项作业。实际构建锁定 24 个编译输入，闭包清单 SHA-256 为 `39CD09CA6539629765D251CBE05FF2F6C3C77DF3863E254683BDE1A0B75BE4D0`。
- [CI #148](https://github.com/KleeCat/claude-network-guard/actions/runs/42146565733) 在审计和证据源码 `e987f3d87c361ef2eefdfb3e6bfff5b13560f23e` 上完成全部 28 项作业。构建、Windows PowerShell 5.1/7 和 Python 审核使用该流程中的固定输入。

| 单次操作 | 实际结果 | 固定审核依据 SHA-256 |
|---|---|---|
| 071 ToolsBuildOnly | 两个不同的 Probe EXE，各 45,568 字节。实际 AppID 为 336 和 342 字节，从来宾机取得后重建 1,070 字节的绑定头。独立审核复算的规范回执逐字一致。 | `86F0640CA96453F574C5AB292D0BEA1FADC4A71854707393FB4388E63B38A07C` |
| 072 Writer BuildOnly | 242,176 字节的 Writer PE，SHA-256 `AA27D98EAFF8D108DF2CE6D80185C906645988499DC6668E1D325A84BA41ED00`。审核的有限主线程、工作线程和监听器帧分别为 343,560、289,224、2,944 字节，各加 131,072 字节余量后仍在 1 MiB PE reserve 内。 | `711BFB5AAA6279E31B9A8E548855CDD018D0D0D38FD0CEE5FD1F0CD04D5FB99A` |
| 073 RestoreRehearsal | 协调进程按计划退出 `73`，看门狗记录 `ParentExited`，Connection Failure 的子类别及有效审计位均为 `0 → 2 → 0`。PacketDrop 始终为 `0`，宿主机独立读回原值。实际回执通过 117 项检查。 | `C3C8514EFA26F32E4992FA2F361C59E2BBF3F8F0508FF5147A294624A70FDC6A`（宿主机终态） |

071、072 仅构建与核验制品。073 仅演练恢复，没有执行 Probe 或放行 Security 5157 读取。这三次均正常关机，宿主机逐项读回了来宾机的原始六项内存设置。

## Execute 074

- 执行 nonce `ef3e16e9ec6148ab90f4fd2085ab1526`。前置独立审核通过 294 项检查，确认九份载荷与 073 逐字一致、14 项来源绑定相同。审核报告 SHA-256 `643CBE01AA59901AC09BCD386912C1F6777330551C54FCCBD0C2F19402AA5B01`。
- 操作 SHA-256 `B3F11051E4C74D9C4345210499FF51BFE519E0D08BB409C98CA1F64E01C38D05`。包装器 SHA-256 `AB0C1B4E22E86FFA42916C6288068D38112CB17FF109094AEFB1F3F05B7CEFD1`，由本地代理在 `2026-11-06T02:17:32.8108558Z` 领取一次。发布门测得 Windows 可用物理内存为 7,541,776 KiB。

### 原生十二次调用及独立观察

| 阶段 | Target UDP4 | NonTarget UDP4 | Target UDP6 | NonTarget UDP6 |
|---|---|---|---|---|
| Baseline | 准确 ACK | 准确 ACK | 准确 ACK | 准确 ACK |
| Active | `recv=-1`，WSA `10060` | 准确 ACK | `recv=-1`，WSA `10060` | 准确 ACK |
| Recovered | 准确 ACK | 准确 ACK | 准确 ACK | 准确 ACK |

十二次均完成 50 字节 `send`，连接前后均留存一致的具体本地元组，随后 `SO_ERROR` 查询均以返回值 0、即时错误 0、值 0、长度 4 完成。Active Target UDP4（序号 4）本地 `127.0.0.1:49669`，`recv` 耗时约 3,012.15 ms。Active Target UDP6（序号 6）本地 `[::1]:49671`，耗时约 3,011.18 ms。两项均无 ACK，已封存的监听快照中也无对应请求 token。其余十项均有独立的准确请求和 ACK。原生候选退出 `3`，留存 stdout 为 101,403 字节，SHA-256 `675DB704D1631FF2CC726E44F7AC1FFAF7A924B848D3BD2EAEA7BD44A2E3D211`，stderr 为空。

同次 WFP 枚举保留了两条记录。它们分别与序号 4、6 的具体元组、连接至接收的时间窗、Target AppID、出站回环标记、协议 UDP17 以及过滤器/层 ID `67501/48`、`67502/50` 一致，均无 scope 字段。监听进程正常退出且 Job 为空，两个 socket 和 `WSACleanup` 返回 0。启动端点快照有两个匹配项，停止后完整的非原子 UDP 端点快照为零，`released=1`。六个固定 WFP 键在实验前及关闭后均读为缺席。

### 5157 放行拒绝及恢复

Guest 保留 `UDP_TUPLE_V1_ACTIVE_EVIDENCE_MISSING`，因为重定向输入下的 Writer 提示符 `> ` 紧接在 RUN 记录前。外层保留 `CFA1_HOST_GUEST_RESULT_DISPOSITION`，没有生成 Ready、Host Ack 或 Security 5157 查询结果。两项 Security 关联均为 `Unavailable`。原生输出和回执保留原字节。来宾机审计由看门狗恢复，宿主机在正常关机前独立读回原值，受限恢复检查记录为 `AlreadyOriginal` 且未再次写审计。准确来宾机正常 Off、零网卡、六项内存恢复；无应急关机或自动重试。

固定的 Guest result SHA-256 为 `703D2E2D327234EBAEE0462EE8A0E2F74A2E9202DC4BF114BEBA9C022DAE6F9B`，宿主机终态 SHA-256 为 `A5FEB56AABFBA32E8C97F1308183718481E44A80A0A8C9BDAA7B403359A6CD52`。修复提交 `d15f031626623f777a471bf7ef30bb9cdce2e396` 仅让两个解析器接受 RUN 的准确 `> ` 前缀，保持 nonce、唯一性、其他记录及原始哈希校验。用原始 074 字节复算得到 Active FILETIME `134384051238068182` 至 `134384051302123774`；这是只读重放，074 的拒绝记录和 5157 结论仍按当时留存。

实际原生报告独立核验 1,186 项。报告 SHA-256 为 `665502B1F722A52C09A5C98CFDAD989AB2480D81E1D09BF7FB289ED67D1B05E8`。新版离线复核单独核对了代理回执、审计和恢复；其 SHA-256 为 `A254F2875FAAE201ACDD4929897B617988A9AB84FC3E01F938996136809CEA21`。两套修复后的解析器对原始字节得出的时间窗完全一致，重放回执 SHA-256 为 `5BA043C61EF394BA5930D05EE5E333FCBC09CFD6296DBADEC8634BA9B4EB367E`。

## 修复后验证

[CI #149](https://github.com/KleeCat/claude-network-guard/actions/runs/42150164271) 在精确源码 `d15f031626623f777a471bf7ef30bb9cdce2e396` 上完成全部 28 项作业。Window 解析器的 SHA-256 为 `44F1B5513C8B5DA62089A07D09D5DDA8D6967E7CA2585983245E7A3FB3FD13AB`。两份生成脚本分别只替换了它们嵌入的 Window 哈希。编译输入闭包和既有 Guest 制品保持精确绑定。新演练与实跑分别用新的 nonce 和操作编号单次提交。

075 于 `02:35:02.8140216Z` 领取，`02:36:14.7203778Z` 成功终结。前置独立审核 321 项，SHA-256 `3904ACE8255086FE5189B8E9007A250D89090DD5E4B87F2ACE3AA8111CD7A6F0`。随后实际回执通过 117 项核验，协调进程按计划以 `73` 退出；Connection Failure 子类别和有效审计值均 `0 → 2 → 0`，PacketDrop 始终为 `0`。看门狗恢复后，宿主机独立读回原策略。来宾机正常 Off，六项内存设置恢复。075 未运行原生候选或读取 Security 5157。宿主机终态 SHA-256 `E935785E879BF46CBD5C015005B79EFCCEE75C35605B79D71DBD6FCD9988BC5E`，作为 076 的同源演练凭据。

### Execute 076 实际结果

076 的 nonce 为 `2c90c0d0b4724641b296252eb3b10d25`，操作 SHA-256 `B39760226E9A07BE8A8EA9C01DDAA4A2AFA898512983038906A59B39175BB955`。前置独立审核 213 项，SHA-256 `ECD09D027C9C1F13E9889640FB155E14DC5516D2FF94B2FE17BAB10AB1C122AE`。代理于 `02:41:55.0296534Z` 领取，于 `02:43:25.1988251Z` 成功终结，无重试。原生进程确认收束后退出 `3`；Guest 外层完整留存，分类为 `DIAGNOSTIC_COMPLETE_REQUIRES_OFFLINE_CORRELATION`。离线审核的 19 个证据阶段全部通过。

12 次都发送 50 字节，连接前后具体本地元组一致，12 次后置 `SO_ERROR` 均实际为 `0`。Baseline 与 Recovered 各四次收到准确 ACK，Active 两项 NonTarget 也收到准确 ACK，十项均与独立监听器的请求及 ACK 记录逐条对应。两个 Active Target 的 `recv` 原始返回均为 `-1`、即时 Winsock 错误 `10060`，未收到 ACK，监听快照中也没有相应请求 token。

| Active Target | 本地 → 远端 | `recv` 耗时 | 同次 WFP 过滤器 / 层 | Security 5157 | EventData `ProcessID` |
|---|---|---:|---|---|---:|
| UDP4，序号 4 | `127.0.0.1:49669` → `127.0.0.1:7898` | 2,999.0223 ms | `67501 / 48` | `Matched`，记录 `15146` | 4404 |
| UDP6，序号 6 | `[::1]:49671` → `[::1]:7898` | 3,004.3752 ms | `67502 / 50` | `Matched`，记录 `15147` | 4452 |

同次 WFP 枚举完整返回两条记录，各自唯一匹配目标元组。两条记录的 scope 字段均缺席。独立监听器正常退出、Job 为空，停止后完整的非原子端点快照为零，`released=1`。实验前后六个固定 WFP 键均读为缺席；本次从 Active 到确认缺席的观测值为 6,437 ms。

看门狗于 `02:43:12.6847136Z` 读回原审计，宿主机于 `02:43:13.5022155Z` 通过 PowerShell Direct 独立读回，并回传绑定 Ready 哈希的 Ack。原始 stdout 绑定的 Active FILETIME 为 `134384065853049151` 至 `134384065916329841`。日志读取前的来宾机采样为 `02:43:16.3193579Z`。一次读取器实例三次 `ReadEvent`（两条记录与一次耗尽），1,212 ms 结束读取，1,460 ms 完成导出。两条原始 XML 分别为 1,469 和 1,457 字节。离线相关器核对同次窗口、具体元组、Target AppID、出站方向、UDP17、过滤器和层 ID，以及 XML 中记录的 `EventData/ProcessID`。这些字段在两个目标调用上各有一条唯一匹配。

| 留存证据 | SHA-256 |
|---|---|
| 原生 stdout，101,403 字节 | `311312401F1C856114E389B7C898422D205499BB7A49839B7CEC511D1E421736` |
| 原始 Guest result | `3AB61075C6966C84A95C24512C6FDC35560663E53087EFD886474C406CE362A3` |
| Host 原始 return | `E5FDF9485A73405038BAF898F5162148C86F8391D930BEDEEA3700E094DD07A2` |
| Security Ready / Host Ack | `2E5EEA9F71426594BA0140D93C65CDEFD627993A5EFAA7033EEEC122ECCEBD42` / `13974B4BAF6F63983AC4FA714FAF155FB0E3612ADF5E7BFE4482C9F4E5CA99DC` |
| 宿主机终态 | `6CC7551DB9A59C80E0E22FA0DF5DF4705AF1BC065568147F02C45DEB734E8692` |
| 原生独立复核（1,211 项检查） | `55917A2B1F39F66D446057A900E35F98A5FCFF3783C543D1E4394D562CE17A28` |
| 离线证据及相关结果 | `DC4CABEADDE06A1F53B02AFF86846694B7928F15845ED545EE52BDFFFFA3B0F0` |

最终，Connection Failure 子类别及有效审计值均 `0 → 2 → 0`，PacketDrop 始终为 `0`。宿主机在关机前再次读回原值，零网卡来宾机正常 Off。Startup、Minimum、Maximum、DynamicMemoryEnabled、Buffer 和 Priority 六项均恢复，无应急关机或清理错误。代理进程正常退出，并记录凭据已释放、未持久化。关闭回执 SHA-256 为 `211B40EFE96A03743478E52867575448B5D3537275425A9CD8C2DE28F1C9CE8B`。

本记录仅覆盖隔离来宾机内的回环样本及其恢复证据。Security XML 中的 PID 是记录字段。进程创建身份、规则因果、作用域、操作系统硬截止和生产防泄漏均未在本次证实。旧 30 项严格判定保留为 28/30。生产状态为 **NO_GO**，PR #1 保持 Draft。
