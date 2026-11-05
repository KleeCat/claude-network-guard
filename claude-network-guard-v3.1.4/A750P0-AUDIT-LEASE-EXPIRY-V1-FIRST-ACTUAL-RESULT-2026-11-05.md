# Guest审计租约到期入口：实际失败演练与保留边界

2026-11-05。041是失败且已取消的实际Guest样本；不是通过的ParentExited恢复演练，也不是五秒LeaseExpired目标样本。生产NO_GO、PR Draft、main未合并，所有广义进程生存、OS硬期限和生产证明保持false。042没有准备或排队，041不生成接受票据。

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

`EmergencyVmOff=true`；最终准确VM为Off、零网卡，磁盘和checkpoint与启动前一致。六项内存回读严格等于原值，MemoryRestored和VmOffConfirmed最终均true。该失败不能升级为正常收尾、已验证的安全恢复或接受票据。后续源码已在Guest会话内从固定原件仅导入函数声明，并提前初始化恢复所需状态，保持执行策略、严格writer完成门槛和所有冻结源码不变。WinPS5.1与PowerShell7.6.9分别通过HOST285项及HOST action1576项/31个FAKE场景；具体边界见[源码准备](A750P0-AUDIT-LEASE-EXPIRY-V1-SOURCE-PREPARATION-2026-11-05.md)。新准确源码的十八项CI和全新同源演练仍待完成，043原件不变。

| 043原件 | SHA256 |
|---|---|
| preparation，7639 bytes | `C79834068AEC528539A15D482EE7EF8CFE8166A5B4AA4D82ABA69EA5CFF9C050` |
| HOST operation，1404 bytes | `2B71EF298FE9F3D04E3E0264348516722B3FBB61CCD8FCB660DCBB64BD77D87A` |
| 源码核对记录，14207 bytes | `FB63032D15B998B2BFA19805FA2CAD1E132053C959A36C692437D008BC365F27` |
| wrapper，23041 bytes | `5C47983E4BFE3F4FBD30AE8E28F926E56D435499B853C2364638CB82FCC4764E` |
| HOST finished，3587 bytes | `6B8FE8EBAD1FE80280EC5FA1C6C3DEF1B17406229659A4687475744C9A6BC633` |
| recovery-before-off，1365 bytes | `C1FF556A95DC144C577BD051E69C5F1E008828D5248821B73C9A934F92940057` |

043原件保留于`C:\CDKTemp\CNG-Diagnostic-Continuation-6e7a31581af94f80a32ff229b09a3d10`，tag为`audit-lease-expiry-v1-0015c07bce2247b9a1fd0d5492bd60a2`。043独立失败分类与收尾边界148项核对通过，结论仍为`SAMPLE REJECTED`。报告`\\wsl.localhost\Ubuntu-24.04\tmp\audit-lease-expiry-v1-runtime-independent-failed043.txt`，SHA256 `63AE077C7A8EF36111FFDAC31C54A1C8581EA7FA675E29DCEFD1FC0A5EC7A361`；对应JSON SHA256 `66746F2D9D7757E7457AC2DFC34EB4E4F1F07E2B90EE9896F3E210E320EBA716`。041报告只覆盖041，两个失败均不接受。

## 独立核对与原件位置

独立失败分类与收尾边界核对146项通过，结论是`SAMPLE REJECTED`。核对包括准确58项源码、具体包、全部十一项raw bytes/hash、导出闭包、49项sidecar顺序、取消而非到期、应急Off和六项内存。核对通过不等于样本通过。

- 独立报告：`\\wsl.localhost\Ubuntu-24.04\tmp\audit-lease-expiry-v1-runtime-independent-failed041.txt`，SHA256 `789741F7A7312F69F2AB0A1C1CA509AE8C1301467D7BF8902DECE41F49921950`。
- 独立JSON：同目录`audit-lease-expiry-v1-runtime-independent-failed041.json`，SHA256 `4224EF54B72FD3E95E2A9988E88979A0712ACB2C0F76FA4D631982B9589B99F1`。
- 原控制目录：`C:\CDKTemp\CNG-Diagnostic-Continuation-2986a8c664a545de9f08d6d389117fea`；原tag `audit-lease-expiry-v1-500da434b77e4ce3b72ea5e3e807978c`，包括input、evidence、HOST finished、recovery-before-off、recovery-returned、before/after及memory原件。

宿主机审计、网络、Clash均未修改。冻结CFA1、TCP诊断与原5157 reader/correlator未改动。源码与两个模式的范围见[独立源码准备](A750P0-AUDIT-LEASE-EXPIRY-V1-SOURCE-PREPARATION-2026-11-05.md)。
