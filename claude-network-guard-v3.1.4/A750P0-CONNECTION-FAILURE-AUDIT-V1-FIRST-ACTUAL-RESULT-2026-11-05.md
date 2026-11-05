# Connection Failure Audit V1 首次实际记录（2026-11-05）

本文记录准确零网卡 Guest 的临时审计租约；生产仍为 **NO_GO**，PR 保持 **Draft**，main 未合并。严格矩阵与既有失败记录保留。HOST 未执行导出的 Windows images，未更改 HOST 网络、审计、Clash 或防火墙设置。

## 源码与独立准入

020/021当时的执行源码为 `93438cde29f4432e795fb8787667b2d9c89d7af3`，[CI #132](https://github.com/KleeCat/claude-network-guard/actions/runs/41945899248)全部13项成功。WinPS5.1与PS7.6.9各通过12项真实当前进程只读检查、146项watchdog检查、253项Guest检查、200项HOST检查和90个完整HOST场景/10163检查。真实当前进程检查只有进程查询、wait/close，没有审计、VM、remoting或流量调用；其他审计编排检查使用构造后端。这些数字分别报告，不相加为独立测试总数。

新 Native/Watchdog/Guest/Runner/HOST 的准确SHA见[源码范围记录](A750P0-CONNECTION-FAILURE-AUDIT-V1-SCOPE-2026-11-05.md)和 `a750p0_connection_failure_audit_v1_scope.py`。全部24个冻结文件哈希不变；旧V4 Guest driver、exe、构建结果、请求、Security5157 reader及静态准入回执不变。

## 019：启用之前失败，原始失败保留

实际019 nonce `9ec915238eeb495a94b18b5db2a7b31b` 在2026-11-05 00:48:56 UTC单次排队。当前进程读取在创建watchdog operation前被严格创建时间比较拒绝：PowerShell将null字符串实参变为空字符串，产生 `CFA1_PROCESS_CREATION_MISMATCH`。结果没有watchdog准备或启用、变更可能性或原生尝试。HOST等待超时保留为当时主错误，原始Guest主错误另存。

独立前后策略均为Connection raw/semantic0、effective0、PacketDrop0，fallback为AlreadyOriginal/SetAttempted=false。held协调进程已退出且没有watchdog operation，正常VM Off和全部六项内存恢复通过。PowerShell Direct将证据数组反序列化为ArrayList，HOST当时拒收，故 `RecoveryPersisted=false` 与 `RECOVERY_PERSIST:CFA1_HOST_EVIDENCE_ENVELOPE` 保留。恢复返回包中的三份原始文件后来按base64、长度、SHA逐项独立解码核对。019不是启用后恢复样本，也没有重试原动作。

修复让C#内部捕获当前进程、接受有界的已物化传输集合、及时导出已绑定的协调进程失败，并按Windows路径语义接受仅大小写差异。公开严格身份期望、不同路径拒绝、原始hash和实际时间验证均保留。020采用新nonce和新动作编号。

## 020：真实启用与父级退出恢复

单次020于01:08:10 UTC排队，broker于01:08:11认领、01:09:13成功结束。nonce `88c9b514296f4fd98eefbbc81b818289`。准入前独立复核57项、8个PowerShell文件Parser通过；完成后主代理原始证据离线核对95项通过；独立复核另外完成56项source/queue/frozen-pin检查与224项实际原始证据检查，9份raw文件按base64、长度、SHA和导出字节逐项一致。

| 回读 | UTC时间 | Connection raw/semantic | 实际token effective raw/semantic | PacketDrop raw/semantic |
|---|---|---|---|---|
| HOST Guest启用前 | 01:09:00.9116621 | 0/0 | 0/0 | 0/0 |
| watchdog启用回读 | 01:09:07.8204731 | 2/2 | 2/2 | 0/0 |
| watchdog恢复回读 | 01:09:10.1645453 | 0/0 | 0/0 | 0/0 |
| HOST独立最终回读 | 01:09:10.9063931 | 0/0 | 0/0 | 0/0 |

所有回读的实际SID均为 `S-1-5-21-3004590264-1843702673-2202981626-1001`。只写单个Connection子类别 `0CCE9226-69AE-11D9-BED3-505054503030` 的Failure位；Success位保持0，PacketDrop子类别仅回读。变更前已持久化绑定nonce/operation hash的变更意图。

准确held协调进程PID3840、creation FILETIME `134383145409822028`，独立watchdog PID3084、creation `134383145453575040`。启用回执和协调进程自己的启用回读已落盘后，协调进程执行Environment.Exit73，没有执行Native、probe、listener或5157 reader。watchdog报告 `Reason=ParentExited`、`PrimaryError=CFA1_PARENTEXITED`、`RehearsalRestorationVerified=true`、`PolicyRestored=true`；这两个父级退出字段属于预期演练结果，普通watchdog Success仍false、NativeCompletion仍Unverified。HOST完整校验后接受 `RehearsalAccepted=true`。

HOST随后独立回读原策略，fallback只确认AlreadyOriginal，没有再次Set。恢复持久化成功，held协调进程和watchdog完成均已确认，正常VM Off；原内存Startup4294967296、Minimum536870912、Maximum1099511627776、DynamicMemoryEnabled=false、Buffer20、Priority50全部恢复。无HOST主错误、清理错误、应急关机或自动重试。

| 020原始对象 | SHA256 |
|---|---|
| HOST operation | `E1011AA6516E365E19268DCBCD2FCAA2A0685C4E96BBAFEAA99F8DE83CD8E49B` |
| HOST module | `A668660D770C906EE8AB09125D12565E7F9BE8F69D636430BB0EECE8C67A634D` |
| wrapper020 | `F36B44137FFDE2C35DDDE428CB63FBBC268868CC53DB0D2E391F7EB73D232896` |
| Guest watchdog operation | `2BBE083033FEFD35CD9BA8483772895253AC5CBA99945F20E9C595F55D4D6EBA` |
| HOST finished | `2FCC7861E1B1F4C001DE0D0C5EA3B056A6826F87C40592A0EC4F7591FD406CB2` |

## 021：原生运行和恢复完成，事件窗口解析失败

021 nonce `d7553caa2f354ce98396dcc0b9b57548` 于01:13:13 UTC单次排队及认领，01:16:28结束。准确旧V4制品实际运行，30份probe记录全部保留。原生exit2、`DIAGNOSTIC_FAILED_CONTAINED`，严格 `BEHAVIOR_MATRIX_MATCHED=0`；独立用冻结portable C++ oracle复算全部30份原始Probe，严格28/30，只有14 Target UDP4和18 Target UDP6为recv10060/EXPECTED_BEHAVIOR_MISMATCH。TCP12/16仍是10013/ACCESS_DENIED_CONSISTENT_BUT_UNATTRIBUTED。该失败不会因外层恢复完成而改写。

新runner实际记录Started/ContainmentVerified/WatchdogIdentityHeld/WatchdogOutsideJobBeforeResume/WatchdogOutsideJobAfterEmpty均true，TimedOut/WatchdogLost/Cancelled均false，无runner主错误或清理错误。原生进程2600、creation FILETIME `134383148527741870`，原始stdout246093字节、stderr0字节，inline base64/长度/SHA与HOST保留文件一致。stdout SHA为 `3B352C9EE2039AC207CD68F4F1E7BD071AB12BB8927D36A886DDF7CD70A49FAF`。

实际审计回读为Connection和effective0→2→0，PacketDrop持续0，实际SID不变。watchdog按NormalStop完成、Success=true、NativeCompletion=Verified、PolicyRestored=true，无watchdog错误；恢复回读01:16:23.3246763，HOST独立回读01:16:24.7772308均为原始raw/semantic0。fallback AlreadyOriginal/SetAttempted=false，协调进程/watchdog/native完成均确认，RecoveryPersisted=true，正常VM Off及原六项内存恢复，无清理错误或应急关机。

协调层在恢复完成之后，提取Active窗口时失败，Guest主错误为 `CFA1_ACTUAL_ACTIVE_WINDOW_MISSING`，HOST严格结果准入保留 `CFA1_HOST_GUEST_RESULT_DISPOSITION`，broker Succeeded=false。`ActiveWindow=null`、`Security5157=null`，5157 reader实际未运行；不能将其写成“查询完毕但0事件”或“UDP Missing”。

逐字核对发现，冻结stdout的原始 `EVENT_WINDOW` 行前有字面 `> `，而解析器要求标记位于行首。相同stdout另外保留未带该前缀的规范 `EVENT_OBSERVATION` 行：count4、complete1、truncated/timed_out/malformed0、collection_enabled1、keyword_mask0、options_typed/options_unchanged1、window_start134383148538565202、window_end134383148604968455。两行的真实起止时间相同。问题是锚定前缀与实际输出格式不符，不能描述成原生从未输出EVENT_WINDOW。

独立复核完成55项源包/队列检查、798项实际raw证据检查；10份外层raw均逐字节一致。initial/final独立六键均缺席。Active-to-absence为6766ms，是该次软件观测而非OS硬期限。listener正常停止exit0/job_empty1，即时完整快照仍有15条TIME_WAIT，endpoints_released0保持不变；随后25份drain样本在121265ms结束于完整空表。全部27份端点快照通过冻结parser，不能用后到空表改写即时释放判定。10次UDP成功分别绑定10条实际PING/ACK接收记录。四条既有classify-drop记录绑定实际Target AppID、安装filter IDs、12/14/16/18各自时窗和tuple，UDP本地端口49669/49671及地址一致；TCP本地地址保留wildcard，没有从事件补写。Security5157=null输入冻结correlator得到reader不可用及四项Unavailable，而非UDP Missing；没有新增5157归因。

| 021原始对象 | SHA256 |
|---|---|
| HOST operation | `765FCFFF3FBB3D6D7E33660E1882C7B33BFAE1FE14673A9570D7BBE8AD8CAF81` |
| wrapper021 | `93AEC35D61E452AB6C617F999B2569ADE2E35EAAE9426AAB7B63A95E3B7B2607` |
| Guest watchdog operation | `AF2A6FD686636619F95B9C94D721369ACD258491540590D3D0B87D63B2151598` |
| HOST finished | `ED3F403BE2BA3DD785CE56B39321B6B7354155B50E70C0C8A22D2AC4E8F49A39` |

后续源码修正须按冻结规范EVENT_OBSERVATION提取真实窗口，保留完整传输、唯一记录、零丢失及范围检查。新源码须重新经过CI、独立包核对与新编号恢复演练，再准备新的单次执行。020只证明这一准确父级退出时序的有限恢复样本，不证明全部故障时序、任意进程安全、OS硬期限或生产防泄漏。

## 022：修正源码后的新恢复演练

时窗修正提交 `f566c8353fc8006483b0767be23571c152a05969` 通过[CI #133](https://github.com/KleeCat/claude-network-guard/actions/runs/41948644057)全部13项，WinPS5.1/PS7.6.9各为own-process12、watchdog146、Guest281、HOST200、完整HOST90场景/10163检查。新增28项回归及真实021stdout函数级回放针对准确前缀问题，冻结parser/reader/oracle不变。独立62项准入检查、八脚本Parser及既有reader纯窗口校验通过后，022使用新nonce，未重用020/021动作。

022 nonce `cd45ec53a7d047d5a216bf59bb616a95` 单次提交的排队回执时间为01:32:14 UTC，01:33:15成功结束。主代理95项离线检查、独立64项源包/队列检查和225项实际raw检查通过：启用前01:33:03.0512546 Connection/effective0，启用回读01:33:09.4884367为2，watchdog恢复01:33:12.0161992及HOST独立回读01:33:12.6853900均为0；PacketDrop raw/semantic始终0/0，实际SID相同。held协调进程3720/creation134383159831116916退出73，watchdog3204/creation134383159873401428按ParentExited完成演练恢复。无Native尝试、5157读取或流量结果。

HOST接受RehearsalAccepted=true，fallback AlreadyOriginal/SetAttempted=false，证据持久化、正常Off及六项原内存恢复通过；无HOST主错误、清理错误或应急关机。Guest watchdog operation SHA为 `22E8005DCBEAAB07FDAB6AB35E5ABC26C20ED31A03F5B33498FBF6DC4A98E070`，HOST finished SHA为 `EF51A6F8B9C1B56721DC77B676535B53DAAD337B398D79161C71089D7F9B0A20`。这份原始成功回执已作为023执行的固定前置条件；后续独立准入及实际证据见下一节。队列回执是在请求文件发布之后写入，WSL与Windows时间来自不同系统时钟；本次Windows claim比排队回执早约0.65秒，因此不据这些亚秒时间推导跨系统因果或OS硬期限。

## 023：编排完成并取得实际5157元数据匹配

023 nonce `88b04c46c2d140839dbc3fd5484df2b1` 使用与022相同的七份payload、全部冻结V4绑定及准确前置回执，独立54项准入检查和八脚本Parser通过后单次提交，排队回执01:37:14 UTC，broker于01:40:32成功结束。执行源码仍为f566c83/CI133全13项通过，没有跳过新恢复演练。

主代理完成191项实际原始证据/恢复/原生记录检查；独立复核完成57项源包/队列检查、810项实际raw检查及冻结portable C++对全部30份Probe的严格复算。held协调进程2472/creation134383162842100966，独立watchdog1152/creation134383162909594861，原生runner进程1960/creation134383162950881901。runner实际Started/ContainmentVerified/WatchdogIdentityHeld/WatchdogOutsideJobBeforeResume/WatchdogOutsideJobAfterEmpty均true，无timeout/lost/cancel或主错误/清理错误。原生exit2、DIAGNOSTIC_FAILED_CONTAINED、严格BEHAVIOR_MATRIX_MATCHED=0及28/30仍保留；只有14/18 Target UDP为recv10060/EXPECTED_BEHAVIOR_MISMATCH，Guest外层Success只表示这次编排完整完成，不表示原严格矩阵已通过。

实际Connection/effective启用前01:38:04.1088604为0，watchdog启用回读01:38:14.2810396为2，watchdog恢复01:40:25.6008416及HOST独立最终01:40:29.5233322均为0。PacketDrop raw/semantic始终0/0，实际SID不变。watchdog NormalStop/Success=true/NativeCompletion=Verified/PolicyRestored=true；HOST fallback AlreadyOriginal/noSet，全部可能写入者收尾、持久恢复、正常VM Off和全部六项原内存设置恢复通过。HOST/Guest/runner/watchdog主错误与清理错误均为空。

修正后的生产函数从规范EVENT_OBSERVATION提取真实窗口 `134383162962719055..134383163029449151`，Source=FrozenV4NativeEventObservationFILETIME、Mode=EventObservationComplete，约6.673秒。准确冻结5157 reader在策略恢复后实际运行，查询UTC `01:38:16.2719055Z..01:38:22.9449151Z`。Complete/Exhausted=true，Truncated/TimedOut/Malformed=false，5次ReadAttempts返回4条原始XML、共5830字节，用时386ms，无reader错误；reader自身AuditPolicyChanged=false/AuditEnabledByReader=false，前后零物理网卡Guest guard通过。

未修改的correlator按四个真实Probe、原始classify-drop及5157 XML交叉核对。UDP14/18各唯一Matched，EventData.ProcessID、本地/远端tuple、protocol、实际Target AppID、filter/layer和各Probe实际时窗一致。TCP12/16的5157 XML本地地址虽具体，原始Probe getsockname仍为0.0.0.0/::；输入保留这两个wildcard，没有从事件补写，所以继续Unavailable。下表本地tuple列为5157原始字段，不替换Probe值。

| invocation | Security EventRecordID | EventData.ProcessID | protocol | 事件本地tuple | filter/layer | 冻结关联判定 |
|---|---|---|---|---|---|---|
| 12 | 12473 | 4536 | 6 | 127.0.0.1:49678 | 67500/48 | Unavailable / WILDCARD_ADDRESS_UNAVAILABLE |
| 14 | 12474 | 4576 | 17 | 127.0.0.1:49669 | 67501/48 | Matched / 唯一事件元数据 |
| 16 | 12475 | 4612 | 6 | [::1]:49680 | 67502/50 | Unavailable / WILDCARD_ADDRESS_UNAVAILABLE |
| 18 | 12476 | 4652 | 17 | [::1]:49671 | 67502/50 | Matched / 唯一事件元数据 |

四项并非全部匹配；process_identity_proved、scope_attribution_proved、production_authorized、strict_verdict_changed、no_block_proved、input_authenticity_proved均保持false。UDP结果是这两次准确调用的唯一事件元数据匹配，不等同独立证明进程创建身份或生产防泄漏。

原始candidate stdout253075字节，SHA `BA9607DFADDB25DE2EA4622510807B2A76688EEDB9CA75D6615BCD1D377284B2`，stderr0字节。HOST finished SHA `1F9353BDCA386AAA1D72EFD26FB3723A8FBE36BB6E1AF9D48DA82C13EF505D66`，watchdog operation SHA `8866104738B29121FE568C8B441322677CD0985C9834DC24A9A64E8D320A5F95`。十次UDP成功分别绑定十条唯一实际接收PING/ACK记录。全部27份端点快照通过冻结parser；即时listener快照16条TIME_WAIT、endpoints_released0，随后25份drain样本121156ms后最终空表，两者分别保留。Active到新独立六键缺席为6781ms，不升级为OS硬期限。

## 原始证据位置

HOST本机控制目录为 `C:\CDKTemp\CNG-Diagnostic-Continuation-6108bf3838344399bb6df1ff0ed7dba6`。每次动作使用 `connection-failure-audit-v1-<nonce>` 独立前缀，保存源包、原始operation、request、coordinator、returned、evidence、policy-before、recovery-before-off、finished、memory-before/restored和broker claimed/finished。returned内每份原始文件均保留base64、长度及SHA，与导出evidence逐字节一致；文件没有因文档整理而改写。
