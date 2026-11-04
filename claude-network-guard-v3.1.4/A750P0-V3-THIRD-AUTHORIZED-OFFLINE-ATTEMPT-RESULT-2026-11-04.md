# V3 第三次单次授权操作：部分行为失败、离线证据恢复与日志留存修复

本次确实在指定零网卡 Guest 内完成本地构建并启动候选。固定 30 次计划实际执行 **15 次：baseline 10、active 5、recovered 0**；其中前 **14** 次符合严格输出规则，第 15 次目标 UDP 返回 `WSAETIMEDOUT / 10060`，触发首次不匹配停止，候选退出码 **2**。结论为 **`INCOMPLETE_OR_FAILED`**，完整矩阵 **未通过**，生产 **`NO_GO`**。

本页区分候选自报记录、HOST 返回记录、独立离线核验及尚未观察的事项。单次时长、六键缺席及端点行为不能代替 PID 归因、完整 WFP 覆盖或生产防泄漏验收。

## 授权、输入及操作结束

用户在第二次结果和 CI #93 策略修复已经披露后指示“你继续跑，需要我干涉的再找我”。结合此前“再执行一次固定 30 次回环实验”“无法确认进程树已回收时允许紧急关闭这台 VM”“不要自动重跑”的明确范围，本次仅启用一个新 nonce，执行一次 HOST 入口。没有在失败后自动启动第四次操作。

- 批准消息引用：`codex:01a19f0e-adbe-7240-b8d3-e58eae39ba5e/message/01a1a550-9788-7490-ac28-82726cba9d46`。
- 唯一 nonce：`676d73dbc889424eaaef7d4652a733f3`。
- 指定 VM：`CNG-A7-Disposable-Offline-20261028`，UUID `4fd64c9b-5e10-401a-a834-d3996200e315`。
- 原关闭提案索引：`82473EA4D6338823500A68DD3BDFB2F01FF1C8A03CE292F8EB6A1B3689D46ED9`。
- 已启用包索引：`D71F8682083119050D1A6FEA183DFA21DAF516CA9047AB86FAF9F305532CF74A`。
- 本次已批准 scope：`4E69B30B597ACDFCFAE65D6911E640C9A3BBF69C0946C6E7F9DC7659ECC02ADD`。
- 实际候选源码 SHA：`B9350FB93522C0506823E298FD384581BA5C2836B7AEFF71E0CD861AC8B1CFAA`；17 项构建输入 manifest SHA：`8B009503F8346547BC8B563B5F8D7B1419FEA3A0925E7D4F783EA23363281F79`，与前次源码相同。

启动前核对指定 VM 的 Off、零网卡、唯一磁盘、检查点及原实验 VM 的 Off 状态。可用内存已满足固定 4 GiB 启动要求，未再次要求用户释放内存。独立包复核确认 21 个 payload 文件和索引匹配，仅三处授权门禁有批准的文本差异。准确 VM 启动一次，HOST 入口调用一次。

HOST 返回的 Guest 结果包含 `BuildStarted=true`、`CandidateStarted=true`、`ExitCode=2`、`PrimaryError=V3_RUNTIME_CANDIDATE_FAILED_OR_UNEXPECTED_EXIT`、`PostGuestGuardPassed=true`，临时 EXE/OBJ 删除未获确认。本次候选 PID 为 4904，创建 FILETIME 为 `134382486895234996`，EXE SHA 为 `BD3CB66B35F55CF69595FBB4E32B68EFBF86621326F20400F459CA32803E66E8`。这些是实际 Guest 运行身份，不是 CI 产物。

远程父、子任务均正常返回且诊断没有策略恢复错误；依照包装器“恢复核验成功后才返回输出”的路径，可以推断本次临时 Process 策略和环境恢复检查通过。没有另存恢复前后策略值的独立快照，不能将这一推断写成独立遥测。

HOST 保守地报告 `A750P0_V3_GUEST_CONTAINMENT_UNVERIFIED`。按准确 PID 救援时该父进程已不存在；这不能独立证明整棵树及所有策略对象已清空。入口于 **2026-11-04 15:51:37 JST** 按批准应急关闭准确 VM。此后 VM 保持 Off、零网卡，没有自动重启、重跑、恢复检查点或网络配置更改。

## 恢复出来的实际运行记录

| 阶段或检查 | 本次记录 | 能支持的结论及限制 |
| --- | --- | --- |
| 初始独立观察 | 六键均为各类型 NOT_FOUND；engine open、只读事务开始/结束、engine close 均为 0 | 本次创建前六个准确键缺席 |
| baseline | 10 次全部成功，两个身份覆盖五个固定回环端点 | 当前时段的基线通信符合预期 |
| active 创建 | 四个非零且不重复 filter ID：67499–67502 | 严格创建/回读路径已经返回；不能单凭 ID 证明命中归因 |
| invocation 10、11 | 目标、非目标 TCP `127.0.0.1:7898` 成功 | 两次均符合预期 |
| invocation 12 | 目标 TCP `127.0.0.1:7899`，exit 1、FAILED、10013 | 符合 access-denied 行为规则；仍无独立 filter attribution |
| invocation 13 | 非目标 TCP `127.0.0.1:7899` 成功 | 符合预期 |
| invocation 14 | 目标 UDP `127.0.0.1:7898`，exit 1、FAILED、10060，3040.8751 ms | 首次行为不匹配，`FAILURE_NOT_ACCESS_DENIED`；超时不算阻断成功 |
| active 关闭 | `close_attempted=1`、`close_completed=1`、close/abort error 均为 0 | 关闭调用确实返回；与之后独立观察分别记录 |
| active 进程监督 | worker 42、supervisor 33、预期失败路径，Job 空、监督/清理 API error 均为 0 | 候选内部报告该树清理完成；不能代替 HOST 所需的独立 containment 证明 |
| 最终独立观察 | 六键均 NOT_FOUND、四个 API error 均为 0，观察进程退出且 Job 空 | 六键局部恢复观察一致 |
| active 至缺席样本 | 3375 ms | 仅一次实际时长，不证明 60 秒操作系统硬期限 |
| recovered | 0 次，进程未尝试 | 恢复后的通信行为未验证 |
| existing events | 未尝试，所有观察尝试标记均为 0 | 不能写成已收集且没有事件，更不能写成归因通过 |
| listener 清理 | stopped=1、job_empty=1、exit=0，**endpoints_released=0**，已列 API error 均为 0 | 监听进程清理与端点全释放是不同条件；端点释放检查未通过 |

实际首错为 `A750P0_FIRST_CASE_MISMATCH:FAILURE_NOT_ACCESS_DENIED`，总体 primary 枚举为 4、cleanup flags 为 0。最后的独立 listener 清理行仍报告端点未全释放；不能用较早的 cleanup flags=0 覆盖它。严格 oracle 保持原样：**10060 不接受为预期阻断**，失败立即停止，没有补齐或推定后续 15 次结果。

## 离线取证的边界和文件身份

应急关闭前已有 Guest 结果返回到 HOST，但旧入口没有在同一返回对象中携带原始 stdout/stderr。直接只读挂载原磁盘链时，新运行目录不可见；核对 Windows、用户目录和两个已知 Probe 哈希后仍如此。这个视图中的缺失不能证明实验没执行。

随后从已关闭、未附加的原磁盘链创建**独立动态 VHDX 副本**，只将副本以可写方式挂载，恢复可读视图后提取本 nonce 下的受界文本。没有重启 Guest，也没有在副本中执行 Writer、Probe 或 WFP。原磁盘链仅被读取；前后两文件的长度与 SHA 均一致。不能从视图差异断言具体 NTFS 故障原因。

| 原链文件 | 字节数 | 取证前后相同 SHA-256 |
| --- | ---: | --- |
| 当前 `_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx` | 18,519,949,312 | `F821D0F7D37676741519F14AEC3E79DE7D095C827F6F4B6F2485E623B46AA227` |
| 父 `CNG-A7-Disposable-Offline-20261028.vhdx` | 20,338,180,096 | `67BFA6C8660B37C7C6ACE22202EF806A6DE552C5D55C9436C73D90A8CFA08313` |

取证于 **2026-11-04 16:03:07 JST** 结束，报告 errors 为空；31,142,707,200 字节的自有副本已卸载并删除，原链与副本均未附加，准确 VM 为 Off。只导出文本，没有导出 Writer 二进制。副本视图中 EXE/OBJ 仍存在，不能报告 Guest 的临时构建产物已经删除。

| 可用文本 | 字节数 | SHA-256 |
| --- | ---: | --- |
| `candidate.stdout.txt` | 12,959 | `F8DE65921375899FEEBCB2605251B245928A70D769D68F813B3EF4561ABA3568` |
| `candidate.stderr.txt` | 0 | `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855` |
| `build-identities.json` | 623 | `5B2D8018D431DEA9373734F6A1304F428DFB36EC8D9CD1F75FC911695C153B16` |
| `guest-result.json` | 1,298 | `8C28C8EDBA1411983777410C33E5D9D797C7B7954733CC7AAA9D410B5457947C` |

恢复的部分其他文件为全零数据，包括 `build-result.json`、`build.stdout.txt`、`guest-before.json`、`guest-after.json`、`owner.json`、`source-delta.json` 和 `package-run-identity.json`。保留其原始哈希与长度，但不将它们解析成有效 JSON，不从中证明构建、前后守卫、所有权或清理成功。有效证据由 HOST 已返回对象及上列可读文本分别支持。

本机原始记录位置：

- `C:\CDKTemp\CNG-V3-Operation-676d73dbc889424eaaef7d4652a733f3`：批准收据、输入包、关闭后的取证报告及 `offline-copy-replayed-text`。
- `D:\VSBT22\CNG-A750P0-V3-Runtime-676d73dbc889424eaaef7d4652a733f3`：HOST 结果及作业诊断。

原始私人输出不随仓库公开。原激活收据中的 `runtime_executed=false` 是**启用当时的状态**，不能当作运行结束证明；早期 consumed 摘要中的 0/null 也早于文本恢复。另存后续恢复评估说明 15 observed、14 validated，保留原摘要不覆盖。

## 本轮源码修复

1. Guest 在返回原有单次操作结果前，固定捕获 candidate/build 各自 stdout/stderr 四个文件；保留原始字节，以 Base64、长度及捕获字节 SHA 表示。每文件 256 KiB，总计 1 MiB。截断只保存明确标记的前缀，不伪造完整文件哈希；缺失、读取失败、未观察分别表示。
2. 捕获前核对准确 nonce 目录和 owner 绑定，拒绝非本机、非规范或 reparse 路径，读取时持有文件 pin。清理过程中单个 Dispose 失败独立追加 cleanup error，继续保存诊断，保留最初行为错误。
3. HOST 在保存 Guest 返回对象后、进入 containment 分支前，严格检查完整字段集合、四文件顺序、数值/布尔类型、nonce/scope、上限、Base64、长度、哈希和状态一致性。只在本次收据所属目录下新建固定 `guest-inline-text`，使用 CreateNew、Flush(true)，重验落盘长度和哈希；不再联系 Guest。
4. 留存完整与实验成功分别表示。保存失败不会清除 rescue 标志、覆盖原始失败或跳过应急关闭。四个文件 Captured 仅表示所观察文件的字节已捕获，不证明生产者已完成全部输出。
5. 离线 reviewer 修复为累计相互独立的问题，避免遇到首条行为不匹配后漏掉 listener 清理失败。完整矩阵、退出码、原始字节与严格行为规则继续作为通过条件。

这些修复没有修改候选 C++、已有两个 Probe 或共享 C++ 构建输入，没有对 10060、TIME_WAIT 或端点所有权放宽规则。本次运行使用旧入口；新日志回传代码尚未在实际 Guest 中执行。

## 新的关闭提案及验证

- runtime review 原始 SHA：`01F51FC09F4818B687F2F0F85D7369F8D1AF8751D349DF687D567AD5F33C4F8D`。
- 新 scope SHA：`7BD9EF3C949E1F3BA085B462AB7448B418B636AF6100F91B3D4D584C52FC28F4`。
- 新关闭提案包索引 SHA：`33497A4CFEEDC48FC9EDA374070B17E898DB8D0C0664C3208A6C9D60723D53A4`，21 个源码 payload 和索引，无 EXE/OBJ；目录 `C:\CDKTemp\CNG-V3-Runtime-Proposal-InlineText-20261104`。

本机 PowerShell 5.1：新增 Guest 原始捕获 16 项、Dispose 故障 6 项、HOST 校验保存 38 项通过；既有 Guest 40 项、HOST 作业诊断 13 项、构造策略 17 项、真实惰性策略 5 项及源码包 6 项通过。HOST 新测试实际将 Guest helper 的输出经 PSSerializer 往返后保存，覆盖无效 UTF-8 原始字节、空文件、截断、缺失、篡改及路径拒绝；测试未访问 VM 或 WFP。

[CI #94](https://github.com/KleeCat/claude-network-guard/actions/runs/41791056639) 在 `76d762e888d8fc7fd16f84a810b4d56052061e17` 上五作业全部通过：

- Ubuntu **481 项 Python 检查**（353 + 128），48 个工作流的人工触发与关闭授权门守卫通过。
- Windows Python 两组 **62 + 93** 项通过，无跳过。
- PowerShell **5.1 和 7** 分别通过：新增 Guest 原始捕获 16 项、Dispose 故障 6 项、HOST 校验保存 38 项；既有 Guest 40 项、作业诊断 13 项、构造策略 17 项、真实惰性策略 5 项及源码包 6 项通过。双版本均记录 `V3_RUNTIME_DRIVERS_TESTED_WITH_ALL_RUNTIME_GATES_CLOSED=True`。
- 本机与云端关闭包索引完全一致，均为上列 `33497A4C…`。
- 既有 **728 项 C++ 合成用例**（481 + 57 + 73 + 117）及 **13 个无 WFP 的真实 Windows 进程场景**（4 + 9）通过；测试层有重叠，不能相加为独立检查总数。
- V1/V2/V3 默认只读编译、适配器编译及观察器检查通过。既已批准的 Writer 对象/链接/PE/导入静态复核通过，临时对象和目录删除，未执行或上传 Writer。

| 作业 | Job ID | 结果 |
| --- | ---: | --- |
| 静态范围与授权守卫 | 126444279207 | SUCCESS |
| Windows 双版本入口及默认只读编译 | 126444391273 | SUCCESS |
| 无 WFP 进程夹具与共享 C++ | 126444391113 | SUCCESS |
| Writer 仅对象审核 | 126444391377 | SUCCESS，临时副本删除 |
| Writer 仅链接审核 | 126444391049 | SUCCESS，临时目录删除 |

CI #94 对象审核 SHA 为 `E44963791070D3E97C03A66D2E65CD22AB8FE0B615BB427267413570045D1CD6`（1,607,046 bytes）；独立链接对象 SHA 为 `BC9157F9709D9B0D4C55C21803AC20FD93AFA181AF2C852A4993B0C6929A93E6`（1,607,042 bytes），EXE SHA 为 `99E142E9715EFE71AA31622BF539730B489E71B782C906A76FBC7ECE16732E67`（532,992 bytes）。这些身份只对应已经删除的云端静态制品，与本次 Guest 的实际运行 EXE 分开。

修复后的离线 reviewer 对实际恢复原文正确返回 **1**，结果为 `INCOMPLETE_OR_FAILED`、15 observed / 14 validated，同时保留 UDP raw mismatch、listener cleanup、未完成 phase/process/event 等独立 findings。完整构造记录仍只能返回 `BEHAVIOR_AND_LOCAL_RECOVERY_CONSISTENT_INCONCLUSIVE`。另一个只读审查对照 HOST 记录、候选原文及取证报告，未发现改变本页结论的问题。

CI 通过证明源码修复的受测行为，不证明新入口已在真实 Guest 中运行。此前 [CI #93](https://github.com/KleeCat/claude-network-guard/actions/runs/41787324058) 的策略修复记录继续保留。

## 仍需处理的实际问题

后续源码工作已继续完成独立版本诊断工具及受界编译审核，见[诊断源码与下一步构建范围](A750P0-DIAGNOSTIC-SOURCE-PREPARATION-REVIEW-2026-11-04.md)。它们尚未在 Guest 构建或运行，也没有接入本页实际运行的旧 V3。下列问题的实际根因仍未被新工具观察。

UDP 现有输出只有最终 WSA error，无法确定 connect/send/recv 的具体失败阶段。3040.8751 ms 与三秒接收等待一致，但这只是线索，不能据此确定根因。后续应通过版本化、受界诊断保留各阶段返回值、即时 WSA error、字节数、耗时和本地 tuple；V3 合并 stdout/stderr，当前 oracle 严格要求三/四行，不能随意追加输出而不更新协议。修改 Probe 后必须绑定新 Probe hash 和新的运行 scope。

端点释放检查当前只输出布尔值，没有残留行的 TCP state、tuple、owner PID 明细，因此不能断言本次就是 TIME_WAIT。后续应输出同一快照中的受界端点残留明细与截断标记，再根据实际证据处理生命周期；不能通过忽略 closing/TIME_WAIT、只数 LISTEN 或允许地址复用来掩盖失败。

本次批准已消费。新的日志回传 scope、未来 Probe/Listener 诊断版本和新的 Guest 实跑均不能复用 `676d…` 的单次批准。A732 及仓库运行门禁仍为 `NOT_GRANTED`，准确 VM 保持 Off，PR 保持 Draft。首次操作的未知执行状态不因第三次结果而被倒推；第二次的加载拒绝结论继续保留。
