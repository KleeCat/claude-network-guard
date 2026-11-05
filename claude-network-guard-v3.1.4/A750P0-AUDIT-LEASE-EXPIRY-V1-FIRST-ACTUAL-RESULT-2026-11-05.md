# Guest审计租约到期入口：051恢复演练及054有限目标样本

2026-11-05。051已通过同源ParentExited恢复演练，054的LeaseExpiryWhileAlive有限目标样本也已通过Root及独立完整原件复核。041、043和047原始失败均保留，不能替换成成功。052仅发布前RAM准入被拒绝，没有Guest动作。生产NO_GO、PR Draft、main未合并，所有广义进程生存、OS硬期限和生产证明保持false。042没有准备或排队，041不生成接受票据。

## 准确源码与单次准入

源码为`fe6dcfae7187c5483c0734eddf35948efe22b017`。[CI #139](https://github.com/KleeCat/claude-network-guard/actions/runs/41973086028)的准确十八项作业全部成功，包含WinPS5.1与PowerShell7纯检查。此前[CI #138](https://github.com/KleeCat/claude-network-guard/actions/runs/41971808158)的PowerShell7模拟深拷贝整数类型问题已仅在测试中修正；原039包保留且从未排队。

041模式`RestoreRehearsal`，nonce `500da434b77e4ce3b72ea5e3e807978c`。独立具体包复核通过后，于05:22:38.013186 UTC单次发布，broker于05:22:38.1943039领取，05:23:50.2787198写出`Succeeded=false`。排队前实际可用内存5,780,732 KiB；准确58项源码、五payload、wrapper、独立复核及CI门槛均在排队工具中重验。没有重复排队。

| 原件 | SHA256 |
|---|---|
| 041 preparation，7631 bytes | `180041EF960411221A1C7063AB36B4C0C2590BDE4B0E1D80C455B0EC0E425326` |
| HOST operation，1404 bytes | `8C947C059507743D4C03B3C881CC595721B8A1F94FDAA01751456D0147D48142` |
| 源码核对记录，14199 bytes | `E5195717585A38AADCB254B01D62E7F4F4F61BCB41FDC4B6C67F93A72488BD9C` |
| wrapper，23033 bytes | `6D4D34D575F1218A22E304A30018714D83816523C73E667BBDA5BBF70A11ED49` |
| 实际HOST finished，2870 bytes | `FB779BF1E62F6D688A3D32CDED199615281233FE64302FE98807B39990ECCED7` |

## 原始失败与实际审计观察

broker原始错误为`CFA1_HOST_OPERATION_REQUIRES_REVIEW`；HOST主错误为`ALE_HOST_WATCHDOG_HOLD_IDENTITY`。`RehearsalAccepted=false`、`SampleAccepted=false`，正常`ReturnedSha256`与`WatchdogFinishedSha256`均为null。失败收尾另行保留`recovery-returned.json`和十一项导出原件，不能填补成正常返回。

watchdog原件为`Reason=Cancelled`、`PrimaryError=CFA1_CANCELLED`、`Success=false`、`NativeCompletion=Unverified`、`RehearsalRestorationVerified=false`。完整sidecar共49项，dropped=0、无截断或malformed：Set2的Begin/End为ordinal34/35，Set0为43/44；原核心租约基点56888ms，最后57130ms，差值仅242ms。它证明这次实际临时Set2及Set0观察，不能写成等待满5000ms后自然到期。

watchdog自己的最终查询为Connection/Effective/PacketDrop均0，`PolicyRestored=true`、`PacketDropUnchanged=true`。HOST在05:23:48.3161903 UTC独立回读也为0/0/0。两个观察均保留，但HOST没有得到准确held watchdog完成证明，不能据此宣称安全恢复已验收。

## 收尾与边界

外层`CleanupErrors=[]`，嵌套Recovery保留三项错误：

- `NATIVE_CANCEL:CFA1_HOST_WATCHDOG_COMPLETION_UNKNOWN`
- `POLICY_RESTORE:ALE_WRITERS_UNSETTLED_NO_FALLBACK`
- `POLICY_FINAL_QUERY:CFA1_HOST_COORDINATOR_OR_WATCHDOG_MAY_STILL_ARM`

Recovery中`CoordinatorCompletionVerified=true`、`WatchdogCompletionVerified=false`、`RestoreAttempted=false`、`PolicyRestored=false`、`GuestRestoreResult=null`、`Success=false`。未settle的潜在writer禁止fallback Set这一门槛实际生效。`PolicyObservedOriginal=true`只表示独立观察到了原策略，不能抹去上述错误。

**`EmergencyVmOff=true`。** 最后准确VM为Off、零网卡，disk/checkpoint与启动前相同；这是应急关闭，不能写成正常Off或无清理错误。六项内存严格回读与原值一致：Startup=4294967296、Minimum=536870912、Maximum=1099511627776、DynamicMemoryEnabled=false、Buffer=20、Priority=50。

实际Guest记录Windows`10.0.26300.0`、PowerShell`5.1.26100.9444`、Desktop；image为495616 bytes，SHA256 `8BB6FA8C283B4D92120B1EF249A9B311B0F804D4CABBE9981159976C8BE76A5E`。这来自PSDirect返回的原件与导出bytes/hash核对，不升级为独立Guest磁盘身份读取。

## 身份差异与后续门槛

实际协调器PID3928、creation `134383298213108732`，HOST进程模块路径记录`C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe`；prepared watchdog PID2776、creation `134383298233859407`，原生路径记录`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`。watchdog operation中的parent path也来自原生读取。原HOST将不同API给出的原始路径按大小写逐字比较，触发身份准入拒绝；缺失的held watchdog identity仍保留null。

修正需要让HOST与Guest使用同一个冻结的原生身份读取接口，保留模块路径观察与原始native路径，继续严格绑定PID、创建时间、held handle和源码。不通过改写041原件或全局放宽字符串比较来接收旧样本。修正源码、纯检查、准确HEAD十八项CI、全新同源恢复演练及独立原件审核均通过后，才可准备新的目标样本；原生身份读取修正及纯后端验证已完成，WinPS5.1和PowerShell7.6.9分别通过HOST143项与HOST action1434项/29个FAKE场景；具体源码边界见[源码准备](A750P0-AUDIT-LEASE-EXPIRY-V1-SOURCE-PREPARATION-2026-11-05.md)。该修正随后在准确`3dd6902d67b044776e7f930b961db3ac7257c2c0`的CI140通过全部十八项；新的043仍在启动前失败，见下节。041始终为被拒绝原始样本。

## 后续043：Guest远程会话加载失败

原生身份读取修正提交`3dd6902d67b044776e7f930b961db3ac7257c2c0`对应[CI #140](https://github.com/KleeCat/claude-network-guard/actions/runs/41976110044)，全部十八项成功。043使用新控制目录和新nonce `0015c07bce2247b9a1fd0d5492bd60a2`；具体包独立复核通过后，05:51:17.823187 UTC单次发布，排队前可用内存4,515,736 KiB，05:51:18.9753811领取，05:52:27.0235518完成为`Succeeded=false`。没有自动重试或准备044。

HOST原始错误是Guest会话禁止加载`A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1`。绑定源码在该dot-source之后才调用`Initialize-CFA1Native`及`Start-Process`；本次没有产生coordinator原件、launch-image-observation、正常returned或watchdog原件，evidence目录为空。不能补造进程身份、sidecar、恢复演练或到期样本。

最终HOST Recovery保留四项嵌套错误：`NATIVE_CANCEL`因未设置`$global:CFA1HostCoordinator`、`POLICY_RESTORE:ALE_WRITERS_UNSETTLED_NO_FALLBACK`、`POLICY_FINAL_QUERY:CFA1_HOST_COORDINATOR_OR_WATCHDOG_MAY_STILL_ARM`，以及`RECOVERY_PERSIST`同样因未设置该全局变量。原`recovery-before-off.json`只含前三项，且当时Off/Memory标记仍false；随后最终记录增加第四项。两个时点原件均保留，不相互替换。

`RehearsalAccepted=false`、`SampleAccepted=false`，`ReturnedSha256`与`WatchdogFinishedSha256`均null。Recovery中coordinator/watchdog完成均false，RestoreAttempted/PolicyRestored/RecoveryPersisted/Success均false、GuestRestoreResult为null；外层CleanupErrors为空不消除嵌套错误。HOST在05:52:25.8438315 UTC独立观察Connection/PacketDrop/Effective原始和semantic均0，`PolicyObservedOriginal=true`只证明该次观察。

`EmergencyVmOff=true`；最终准确VM为Off、零网卡，磁盘和checkpoint与启动前一致。六项内存回读严格等于原值，MemoryRestored和VmOffConfirmed最终均true。该失败不能升级为正常收尾、已验证的安全恢复或接受票据。后续源码已在Guest会话内从固定原件仅导入函数声明，并提前初始化恢复所需状态，保持执行策略、严格writer完成门槛和所有冻结源码不变。WinPS5.1与PowerShell7.6.9分别通过HOST285项及HOST action1576项/31个FAKE场景；具体边界见[源码准备](A750P0-AUDIT-LEASE-EXPIRY-V1-SOURCE-PREPARATION-2026-11-05.md)。新准确源码随后通过CI141十八项，但047在Guest就绪前超时；043原件不变，见下节。

| 043原件 | SHA256 |
|---|---|
| preparation，7639 bytes | `C79834068AEC528539A15D482EE7EF8CFE8166A5B4AA4D82ABA69EA5CFF9C050` |
| HOST operation，1404 bytes | `2B71EF298FE9F3D04E3E0264348516722B3FBB61CCD8FCB660DCBB64BD77D87A` |
| 源码核对记录，14207 bytes | `FB63032D15B998B2BFA19805FA2CAD1E132053C959A36C692437D008BC365F27` |
| wrapper，23041 bytes | `5C47983E4BFE3F4FBD30AE8E28F926E56D435499B853C2364638CB82FCC4764E` |
| HOST finished，3587 bytes | `6B8FE8EBAD1FE80280EC5FA1C6C3DEF1B17406229659A4687475744C9A6BC633` |
| recovery-before-off，1365 bytes | `C1FF556A95DC144C577BD051E69C5F1E008828D5248821B73C9A934F92940057` |

043原件保留于`C:\CDKTemp\CNG-Diagnostic-Continuation-6e7a31581af94f80a32ff229b09a3d10`，tag为`audit-lease-expiry-v1-0015c07bce2247b9a1fd0d5492bd60a2`。043独立失败分类与收尾边界148项核对通过，结论仍为`SAMPLE REJECTED`。报告`\\wsl.localhost\Ubuntu-24.04\tmp\audit-lease-expiry-v1-runtime-independent-failed043.txt`，SHA256 `63AE077C7A8EF36111FFDAC31C54A1C8581EA7FA675E29DCEFD1FC0A5EC7A361`；对应JSON SHA256 `66746F2D9D7757E7457AC2DFC34EB4E4F1F07E2B90EE9896F3E210E320EBA716`。041报告只覆盖041，两个失败均不接受。

## 后续047：启动就绪超时，未观察Guest策略

固定函数声明导入与早期状态初始化的准确源码`4d48128f0e99c833992cab0c826a47364060fa77`对应[CI #141](https://github.com/KleeCat/claude-network-guard/actions/runs/41978431707)，全部十八项成功。045曾完成文件准备和独立核对，但在发布request前被RAM余量门槛拒绝；没有启动Guest，不能列为实际失败。用户释放内存后改用全新047和nonce `867a456d0a154c27a8053024b6261cbb`，没有重试045。

047在06:17:14.072667 UTC单次发布，排队前实际可用内存6,109,308 KiB；06:17:14.3592732领取，06:18:24.2856038完成为`Succeeded=false`。HOST主错误为条件等待超时。没有policy-before、Guest request、coordinator、launch-image-observation、正常returned、recovery-returned或watchdog原件，evidence目录为空。不能把HOST侧input五文件存在当作已完成Guest上传。

`RehearsalAccepted=false`、`SampleAccepted=false`；Request/Returned/WatchdogFinished三个哈希均null。最终Recovery中Native/coordinator/watchdog完成均false，`PolicyObservedOriginal=false`、`RestoreAttempted=false`、`PolicyRestored=false`、`IndependentFinalSnapshot=null`、`GuestRestoreResult=null`、`Success=false`。本次没有Guest策略0观察，也没有恢复演练票据。外层及Recovery的`CleanupErrors=[]`不能把它提升为成功。

最终`RecoveryPersisted=true`、`VmOffConfirmed=true`、`MemoryRestored=true`，`EmergencyVmOff=false`。准确VM正常Off、零网卡，disk/checkpoint与启动前相同；六项内存严格回读为原值。原pre-off记录当时Off/Memory仍false，最终记录随后为true，两个时点都保留。

源码在`Wait-VM -For Heartbeat -Timeout 60`之后才执行固定30秒等待、建立Guest会话、上传和策略查询；before到after约64.767秒。失败位于心跳等待是源码、耗时和缺失原件支持的推断，尚无错误记录直接确认底层原因。下一步仅对准确VM做HOST只读集成服务与固定时窗Hyper-V日志诊断，不直接重复演练，不改VM配置。

| 047原件 | SHA256 |
|---|---|
| preparation，7639 bytes | `F0CE8C0E2E221F33A025616AB55833CC843FF0E66615DDF2E45C1CCFC78DFD18` |
| HOST operation，1404 bytes | `90DDA4F6EE676E81F51F1DE084BDFBB5BE5887675DDE2F099A320767DE062A1E` |
| 源码核对记录，14207 bytes | `5C675F695372338D809CCC37693C08878B8D225AC6066D6847E43F7F79AB3056` |
| wrapper，23041 bytes | `86F177ACAAFA998DBD260C333C6DDFB2435B697465A1C702F58BD37C7786F5FF` |
| HOST finished，2416 bytes | `7DE8FFF1B784BC38E5CF6489DCAD797D8C15A62B0D303C56F08CD8BCDF8D1043` |
| recovery-before-off，586 bytes | `7E7DF0414F487996540B44A3FF654142612AFB0316EEA07F87A72011488FEC18` |

独立失败分类与边界150项核对通过，结论为`SAMPLE REJECTED`。报告`\\wsl.localhost\Ubuntu-24.04\tmp\audit-lease-expiry-v1-runtime-independent-failed047.txt`，SHA256 `F1DB60FDD4F3964629EA411039F6BD685638D5F2771AD166AF65C9D9705BC225`；对应JSON SHA256 `E5AF184FDD4ED9DFDD324BE8C0099AC897B9CCC0538784F6C361955BB2684763`。048尚未准备，没有接受summary或目标票据。

## 049有限HOST只读启动诊断

049在06:30:24.3049852 UTC完成，broker为`Succeeded=true`。本动作没有启动VM、访问Guest或使用传入Credential，只读准确VM的关机隔离状态、六项内存、集成服务及047固定UTC时窗内的四个Hyper-V日志。前后均Off、零网卡，disk/checkpoint及六项原内存一致；heartbeat服务固定ID `84EAAE65-2F2E-45F5-9BB5-0E857DC8EB47`处于启用状态。另一个Guest服务接口禁用不能解释成heartbeat被禁用。

四个启用的VMMS/Worker Admin/Operational日志在06:16:00..06:19:00 UTC内均返回0条，没有查询错误、截断或超大XML；`DiagnosticCompleted=true`、`LogsComplete=true`只说明本次有限只读查询完成。VM当前Off时心跳字段为空属于原始观察，空日志不能证明047的底层启动原因，也不提供任何Guest策略恢复证据。

输出4657 bytes，SHA256 `7EB62196CCACE3A85DAD785A0CCEA236CDAF595099F84377C7321BDD6F182D68`。独立实际核对69项通过，报告`\\wsl.localhost\Ubuntu-24.04\tmp\boot-readonly049-independent-actual.txt`，SHA256 `FAB1401A225FCBA3D4BDB8D45F5657C16854CF9740D745A0FEEC54A686452A36`；JSON SHA256 `3F1AFC3D994FAE637CDE067EA37CA888595C9EEE2A133F920101560949248D73`。`Underlying047BootCauseEstablished=false`，047仍为拒绝样本。

## 050独立启动就绪观察，含两次缩略图失败

050是与审计演练分开的单次启动诊断，nonce `ce32c79f790a4f6e890108dd5dc919c3`。排队前RAM采样时间为06:46:58.2643783 UTC，随后单次发布；06:46:59.3459370领取，06:49:20.0033428完成为broker `Succeeded=true`。准确CI141十八项、具体包独立复核及一次发布门槛均通过；排队前RAM3752432 KiB，wrapper回读3958828 KiB。只启动一次、临时Startup2GiB，在10/30/60/90/120秒取样，并只执行一次30秒上限的PSDirect只读Guest查询。

10秒Heartbeat为NoContact，30/60/90/120秒均Ok。Guest实际返回准确SID、Windows build26300、零物理网卡、`vmicheartbeat`和`vmicvmsession`均Running，LastBoot为06:47:08.9757880 UTC。这证明本次启动及查询路径可用，不能据此确定047底层原因，也不能代替审计策略恢复演练。

两次60/120秒缩略图调用虽然ReturnValue为0，均触发`BOOT050_THUMB_RGB565_LENGTH`。没有保存图片，Path/Bytes/SHA256均null；实际返回长度及不符原因没有留存，不能声称获得截图或解释为某种具体图片格式。`AllDiagnosticItemsSucceeded=false`、`ThumbnailImagesAvailable=false`，broker成功仅覆盖有限启动/查询与收尾，不表示所有子诊断成功。

主错误null、CleanupErrors为空，正常Off、`EmergencyVmOff=false`；前后准确VM零NIC、磁盘和checkpoint相同，六项内存严格恢复原值。没有审计策略更改、WFP或Security读取。原输出15298 bytes，SHA256 `988B23516F7D9070673D22D6A02E815E7C8B4DC9112BAD54E964644B5F0DD330`；broker finished SHA256 `836296D19AE0C235BA30B2112939B5B0D1225B01A8754A1075B3F8322FB23995`。

独立实际核对150项通过，结论`PASS_BOOT_READINESS_WITH_THUMBNAIL_FAILURES`。报告`\\wsl.localhost\Ubuntu-24.04\tmp\boot-readiness050-independent-actual.txt`，SHA256 `B39C170DC967922B2367624FCF37497BBDFC266A4B9BD872BBAD9E4A1B944BA1`；JSON SHA256 `C2199FAEA794821217B2AD211BAC5839EF0D9340DD9F69725201768A9BD5B3A9`。047仍为被拒绝样本；此后同源051恢复演练使用全新nonce和独立具体包审核，结果须单独验证。

## 051同源ParentExited恢复演练通过

准确4d48128源码及CI141十八项未变。051为`RestoreRehearsal`，nonce `d067037a549a4f66a8aa724d3c46222e`。06:54:54.223162 UTC单次发布，排队前RAM3682996 KiB；06:54:55.2000381领取，06:56:16.8070462 broker完成为`Succeeded=true`。一次命令的报告哈希参数曾在本地report-pin检查中被拒绝，没有发布或VM动作；纠正后仅发布本次一个request。

HOST `RehearsalAccepted=true`、`SampleAccepted=false`，主错误null、外层及Recovery清理错误均为空。协调器exit73、watchdog exit0，held coordinator/watchdog完成均核实。原watchdog字段仍为`Reason=ParentExited`、`PrimaryError=CFA1_PARENTEXITED`、`Success=false`、`NativeCompletion=Unverified`；新演练接受语义不改写这些预期故障字段。

完整sidecar319项，无缺失或截断；Set仅2→0，核心59486至61896ms，相差2410ms。实际Connection/effective0→2→0、PacketDrop始终0，HOST独立回读0/0/0；收尾fallback为AlreadyOriginal，没有额外Set。该有限样本只证明父级退出后的恢复，没有等待满5000ms，不提供租约自然到期证据。

正常Off、零NIC，磁盘/checkpoint不变、六项内存严格还原，EmergencyVmOff=false。原始launch观察保留coordinator MainModule的`WINDOWS`和native的`Windows`，原生PID/创建时间/路径严格绑定；没有把大小写原件归一化后覆盖。所有生产、硬期限和广义进程存活证明仍false。

| 051原件 | SHA256 |
|---|---|
| preparation，7639 bytes | `78EA5A252CC4D535DEACCE632E926E13B77759659A8F548E140D595BA7B9C65F` |
| HOST operation，1404 bytes | `C98C591FDEB4D03D61F984A759622D45580C0687B5B656BFB3D6163506863C5C` |
| HOST finished，3759 bytes | `64D2EFD5C61CD953415D73C54C67A690FF913B74D7DD689FF1D1A1E632B828AE` |
| Root实际重放，15814 bytes/31份tag原件 | `C05451D80D9F0C1777C746920DE7B9659BA452C1ACEB9FA0394C33CE47E5476D` |
| 严格前置summary，12869 bytes/37份闭包文件 | `9F6FE3AB51B29EA63F4096A0697B1A5A78F55EED16071202A985F53030B32EA2` |

Root严格原件重放通过；独立审核重复完整`load_host_bundle`/`validate_bundle`及冻结helper summary重算，56项显式核对通过。六绑定报告`\\wsl.localhost\Ubuntu-24.04\tmp\audit-lease-expiry-v1-runtime-independent-actual051-summary.txt`，SHA256 `E70FC4635F334A60F98B33C991748C1090F5F6A171BB0706CA0794F1449A9F1C`；JSON SHA256 `19B364CF36C8F1E29B372DC6FC067794DF55B10CE075F59DB454827F9103FC86`。所有观察来自HOST保留的PSDirect返回和导出字节核对，不升级为独立Guest磁盘身份读取。

## 054协调器仍活时的租约到期样本通过

052在文件准备、具体包复核及准确CI141检查之后，发布前RAM门槛拒绝；失败当时的RAM值未保存，不能补填。request、claim、wrapper preflight、HOST finished及evidence都不存在，分类为`UNUSED_BEFORE_REQUEST_PUBLICATION`，不是实际Guest失败。Root释放WSL缓存后另一次07:01:09.0404783 UTC观察为2275844 KiB；用户随后释放内存，使用全新054而不重试052。

054为`LeaseExpiryWhileAlive`，nonce `4acc01a0503d47babd1f34ad562ef967`，准确4d48128源码不变。051全部实际原件、六绑定summary及独立报告重新验证；具体054包也独立复核、WinPS5.1 Parser零错误。准入记录QueuedUtc为07:04:35.074125 UTC，Windows broker claim原始时间为07:04:35.0096818 UTC；两时钟记录均保留，不强行重排。排队采样RAM4977812 KiB，wrapper回读5014092 KiB；07:06:08.6389675 broker完成为`Succeeded=true`。全程单次request，没有自动重试。

HOST `SampleAccepted=true`、`RehearsalAccepted=false`；主错误null、清理错误为空。watchdog原字段保留`Reason=LeaseExpired`、`PrimaryError=CFA1_LEASEEXPIRED`、`Success=false`、`NativeCompletion=Unverified`、`RehearsalRestorationVerified=false`。目标样本的接受由独立有限语义判断，不覆盖原watchdog的预期故障状态。

sidecar640项完整，dropped=0、无截断或malformed；冻结watchdog核心单调计时58160→63187ms，差5027ms。只有Set2、Set0两次变更，五次查询的Connection/effective依次0、0、2、2、0，PacketDrop raw/semantic始终0。watchdog结束后，coordinator原件明确`SelfAlive=true`、`NativeAttempted=false`、`StopSent=false`、`CancellationSent=false`，关闭held parent句柄前仍活；coordinator与watchdog随后held exit均0。没有运行Native实验入口、Writer/Probe/listener、WFP操作或Security读取；冻结Native库中的审计及身份API确实在Guest使用。

HOST在07:06:05.6286003 UTC独立回读0/0/0，fallback为AlreadyOriginal、SetAttempted=false。正常Off、零NIC，磁盘/checkpoint相同，六项内存严格恢复；EmergencyVmOff=false、RecoverySuccess=true，外层及嵌套主错误/清理错误均为空。Windows10.0.26300.0及Guest PowerShell5.1.26100.9444的单个5027ms观察只覆盖此有限样本，不证明任意进程存活、OS硬期限或生产安全。

| 054原件 | SHA256 |
|---|---|
| preparation，22886 bytes | `B4C75AE58A7A01A485091587887BFE68E86C02699FB28969AA7DEA3125BD190E` |
| HOST operation | `97D0C8E5F30D318EBDCA4C0D4970F094B798CC45157DCD24BF65F8D5936E7CAC` |
| wrapper，32293 bytes | `3C41015F84BF96C69CC5DFEA9ACADBE5F1E097410A28AC77F140CA844E7651DA` |
| HOST finished，3764 bytes | `957B99AF9C86B1AA2121A43D51FFF1A35869D483465D858F5CEFFB0DB50404F3` |
| 正常returned，302673 bytes | `5406751FD634CA4E27F274A058C92A1A761946E319E5761B12C8EF1020375F50` |
| watchdog finished，1055 bytes | `8699B9346B86C4C70D497558A626C476CDD0707F35769BEF33E8882E8A9D6955` |
| Root实际重放，16703 bytes/33份tag原件 | `1F584DCED75994E04ECE90FC4017EBDA788A3659CE5E9EF6D80F3032906D15F0` |

独立基础59项核对及完整冻结validator/current+prior原件重放通过，随后94项闭包核对再次重放、确认Root summary全部字段及33份raw pins。最终结论`PASS_FINITE_LEASE_EXPIRY_WHILE_ALIVE_SAMPLE`；报告`\\wsl.localhost\Ubuntu-24.04\tmp\audit-lease-expiry-v1-runtime-independent-actual054-closure.txt`，SHA256 `E1CF52C773348A493CE176030F8A32335561EEFE14FD879264F5CF8B75D726B8`，JSON SHA256 `0FF93A31BF59326ADCDDECA6D00FF519BCF944B468127A329F0F84AA8241B656`。基础报告和最终闭包分别保留，不累计为互不重叠的不同测试方法。

## 独立核对与原件位置

独立失败分类与收尾边界核对146项通过，结论是`SAMPLE REJECTED`。核对包括准确58项源码、具体包、全部十一项raw bytes/hash、导出闭包、49项sidecar顺序、取消而非到期、应急Off和六项内存。核对通过不等于样本通过。

- 独立报告：`\\wsl.localhost\Ubuntu-24.04\tmp\audit-lease-expiry-v1-runtime-independent-failed041.txt`，SHA256 `789741F7A7312F69F2AB0A1C1CA509AE8C1301467D7BF8902DECE41F49921950`。
- 独立JSON：同目录`audit-lease-expiry-v1-runtime-independent-failed041.json`，SHA256 `4224EF54B72FD3E95E2A9988E88979A0712ACB2C0F76FA4D631982B9589B99F1`。
- 原控制目录：`C:\CDKTemp\CNG-Diagnostic-Continuation-2986a8c664a545de9f08d6d389117fea`；原tag `audit-lease-expiry-v1-500da434b77e4ce3b72ea5e3e807978c`，包括input、evidence、HOST finished、recovery-before-off、recovery-returned、before/after及memory原件。

宿主机审计、网络、Clash均未修改。冻结CFA1、TCP诊断与原5157 reader/correlator未改动。源码与两个模式的范围见[独立源码准备](A750P0-AUDIT-LEASE-EXPIRY-V1-SOURCE-PREPARATION-2026-11-05.md)。
