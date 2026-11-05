# Guest 审计租约到期：独立源码准备

2026-11-05。生产 NO_GO，PR 保持 Draft，main 未合并。此入口验证协调器存活且没有发送 STOP/CANCEL 时，独立 watchdog 是否按自己的租约到期路径恢复 Guest 审计。源码、纯后端检查、实际 Guest 样本分别记录；本文件不预先宣称实际执行成功。

## 固定范围

新入口只携带五项 PowerShell 源码：冻结的 CFA1 NATIVE、被动携带且不导入的冻结 RUNNER，以及新增的 AUDIT-LEASE-EXPIRY-V1 WATCHDOG、GUEST、HOST。不执行 Writer、Probe、listener、WFP 操作或 Security 日志查询，不生成新的 C++ 可执行文件。旧 CFA1 五脚本、TCP 诊断入口、冻结 V4 与 5157 reader/correlator 保持原字节。

NATIVE SHA256 `F98AE1786C4563023DD26CB4959DD1525363ACA535A421B3CCFE22273B696D97`；RUNNER SHA256 `7834BC182E2FDF162566F8223466DC436C7E5B73A9DA2E411D522A9090B3BEF5`。新增 WATCHDOG 内的 `Invoke-CFA1WatchdogCore` 保留原文；原审计恢复函数不变。仅观察层包裹后端，原返回值和异常原样传递；观察失败使样本不完整，不能阻止核心恢复。

## 两个独立模式

`RestoreRehearsal` 使用自身准确源码与新 nonce。协调器持久保存 enabled 后以 73 退出；watchdog 保留原 ParentExited、Success=false、PrimaryError=CFA1_PARENTEXITED 与 RehearsalRestorationVerified 的原义。只有 HOST 检查准确持有进程、完整原件、独立原策略回读、正常 Off 和六项原内存后，才能生成该源码的演练票据。

`LeaseExpiryWhileAlive` 必须使用自身同源码演练票据。协调器保持存活，等待 watchdog 自己到期并完成恢复，不主动发送 STOP/CANCEL，也不调用正常路径的 Restore。watchdog 原结果保持 Reason=LeaseExpired、PrimaryError=CFA1_LEASEEXPIRED、Success=false、NativeCompletion=Unverified、RehearsalRestorationVerified=false。单独的 SampleAccepted 字段只表示这一有限预期样本通过，不能改写原 watchdog 判定。

两个模式均固定原 operation.Mode=Rehearsal、LeaseMs=5000；Connection/effective 原值必须为0，暂时增加 Failure 位为2，再恢复0；PacketDrop只读且必须保持0。GPO、权限、SID、准确 VM、原内存或任何原始证据不符均停止准入。

## 观察记录与真实验收

sidecar逐项记录原核心 NowMs 返回、同轮 ParentAlive、变更意图持久化、SetBegin/SetEnd、Query、取消回执、结束回执及关闭 held parent 前的再次存活检查，同时保留 UTC 和 Stopwatch ticks/frequency。计时基点来自原核心在 mutation 成功持久化时最近一次 NowMs；不以观察器时钟替代。原 finished 先持久化，之后才能发布独立观察记录。

目标验收必须从实际 raw 重建：完整且无丢弃/截断的有界 sidecar；恰好 Set2、Set0；原核心租约差值至少5000ms；到期同轮及关闭 held parent 前均存活；核心取消回执先于恢复 Set；最后查询原策略；协调器在 finished/sidecar 哈希读取后独立确认自己的准确 identity、存活和原策略。原生、停止、协调器主动取消和 fallback Set 均不能在成功目标路径发生。

数据检查器拒绝重复 JSON 键、未知字段、类型漂移、nonce/源码/进程创建身份不符、raw bytes/hash不符、pending发布残留、观察不完整及因果顺序不符。目标模式还逐项核对原核心的完整9项准备前缀、可重复5项等待轮、14项启用序列、可重复4项已启用轮和最后到期恢复序列；准备等待达到15000ms或非终止已启用轮达到5000ms均不能伪装成继续轮询。HOST保留实际 Windows/PowerShell image/version与真实退出码；回传JSON不自动升级为独立 Guest 磁盘身份。

## 失败收尾与实际边界

故障收尾顺序为 CANCEL、等待准确 held coordinator/watchdog 结束、核对持久变更意图，再条件恢复并独立查询。writer未settle时禁止fallback Set。恢复完成后正常关闭准确零网卡 Guest，再恢复 Startup/Minimum/Maximum/DynamicMemoryEnabled/Buffer/Priority 六项内存并严格回读。应急关闭、错误或缺失证据均保留为失败，不覆盖既有动作、不自动重试。

本次五秒租约属于软件计时观察，不证明OS调度硬期限、任意进程存活或持续生产防泄漏。UniversalProcessSurvivalProven、OsHardDeadlineProven、ProductionReady 始终false；既有WFP清理期限样本不代替本入口的审计租约到期证据。宿主机网络、审计与Clash保持不变。

## 验证状态

首次源码提交时，源码与纯后端验证已完成，实际Guest样本尚未执行；后续041失败结果见文末。根代理复跑 Python 源码与证据模块17项检查，以及相邻 CFA1/TCP scope 44项检查，全部通过；17项已含10项 evidence 检查，不能重复累计。Windows PowerShell 5.1 的纯测试分别为 watchdog38项、Guest63项、HOST82项及完整 HOST action1083项/23个FAKE场景；原 C# 仅编译声明，不调用原生 API。数据加载器还使用两种模式的完整FAKE落盘原件验证14项接收与拒绝案例，不能当成实际Guest结果。

源码范围检查通过，46个历史文件的独立SHA256与原watchdog核心保持原字节。源码独立复核包含完整核心回调等价性、不同独立查询UTC、相同对象镜像、stage闭包、持久意图归属、原件缺失及publication readiness边界；纯测试不访问实际VM、审计、网络、broker或凭据。

既有手动工作流增加3个纯检查作业，原15项保留，总计18项执行作业。新源码commit后的准确HEAD必须获得全部18项成功，才可排队同源码、全新nonce的RestoreRehearsal；目标样本还必须重放该演练全套原件并经过独立审核。首次准确HEAD的CI结果见下；旧CI137不能作为本入口通过证据。实际演练、目标结果及原始失败字段应另文归档。


## 首次准确CI与PowerShell测试副本修正

源码提交`711da064435ce702053f9a1818418b04bdfbafe2`对应[CI #138](https://github.com/KleeCat/claude-network-guard/actions/runs/41971808158)，十八作业中十七成功，只有新增PowerShell7纯检查失败。该作业watchdog38项、Guest63项通过，随后HOST模拟测试在`ALE_RECOVERY_COORDINATOR_IDENTITY`停止；Windows PowerShell5.1的完整新检查成功。

独立复现确认测试的JSON深拷贝在PowerShell7将原`System.Int32` ParentPid变为`System.Int64`，而WinPS5.1仍保留Int32；PID值、创建身份与image均相同。生产恢复入口继续要求准确类型，不放宽guard。测试副本改为保留原.NET类型的序列化深拷贝，并显式验证错误PID、创建身份、image与整数类型仍被拒绝；修正后的HOST88项与HOST action1083项/23个FAKE场景已在本机WinPS5.1和官方校验的便携PowerShell7.6.9分别通过，RemoteBlocksExecuted与真实API计数均为0。新增六项断言覆盖类型保留正例及五项错误身份负例。新准确HEAD的完整十八项CI仍须另行成功。

039已为原源码生成完整包并通过具体包只读复核，但没有排队或启动Guest。该包和原始失败CI保留原样。修正提交必须使用新动作及新nonce，并获得自己的全部十八项CI成功后，才可继续实际演练；不能将未执行039写成失败Guest样本或同源演练票据。


## 首次实际结果

修正测试副本后的准确源码`fe6dcfae7187c5483c0734eddf35948efe22b017`已通过[CI #139](https://github.com/KleeCat/claude-network-guard/actions/runs/41973086028)全部十八项，但[实际041恢复演练被拒绝](A750P0-AUDIT-LEASE-EXPIRY-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)。HOST身份核对失败后取消watchdog，原核心仅242ms、Set2后Set0；应急Off与六项原内存回读保留。它不能生成同源接受票据，五秒目标模式尚未执行。身份读取修正必须另行验证并使用全新演练。


## 原生身份读取修正的源码验证

新HOST在既有Guest PSDirect启动块内加载并hash固定原生库，使用冻结`CngCfa1.Native.OpenHeld`读取协调器和watchdog的原始PID/创建时间/image；参数均显式提供，临时native handle在finally关闭，原managed held process继续持有。不在宿主机对Guest PID执行原生进程查询，不修改GUEST、WATCHDOG、原生库或离线evidence schema。

原MainModule路径和native路径分别保留在HOST侧`launch-image-observation.json`中，不放入Guest stage原件allowlist。仅允许固定ASCII WinPS路径的MainModule大小写变体与原生tuple连接；native路径和预期完整tuple仍严格一致，错误PID、创建时间、路径别名、Unicode、类型及未知字段均拒绝。同源前置演练必须重读这份原件，缺失或改变不能准入。

修正后HOST为128977 bytes，SHA256 `89742EE01EAB9C2F634E7FFCEC8A9FBAFC5AF1FE31B26300A204E71193AAD028`，仍低于131072限额。WinPS5.1与便携PowerShell7.6.9分别完成HOST143项、HOST action1434项/29个FAKE场景；Python17项、46个冻结文件/原core及Parser7通过。这些纯测试的实际Native/VM/策略/网络调用计数为0，原041未改写。该修正随后通过CI140十八项，043实际演练仍因远程脚本加载失败被拒绝，见下节；不能以纯检查代替实际验收。


## 043远程加载失败与下一修正

原生身份读取修正的准确`3dd6902d67b044776e7f930b961db3ac7257c2c0`已通过[CI #140](https://github.com/KleeCat/claude-network-guard/actions/runs/41976110044)全部十八项；全新043仍因Guest远程会话禁止dot-source固定Native脚本而在协调进程启动前失败。[实际记录](A750P0-AUDIT-LEASE-EXPIRY-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)保留空evidence、四项最终Recovery错误、应急Off与六项原内存回读。独立原策略0观察不等于恢复验收，043不生成同源票据，044未准备或排队。下一修正只处理Guest内固定函数声明导入和早期状态初始化，继续禁止未settle writer的fallback；对应源码与纯检查已完成，准确新CI及全新同源实际演练仍待通过，详见下节。


## 固定原生函数声明导入与早期失败恢复

Guest启动块不再dot-source磁盘Native脚本。它在保持文件pin期间检查准确SHA256、文件及祖先reparse、ParseInput错误，且要求恰好一个`Initialize-CFA1Native`函数声明；只导入顶层FunctionDefinitionAst，再调用固定初始化函数。原Native字节不变，不执行Native顶层语句，不修改HOST或Guest执行策略。原生进程身份与审计API仍只在Guest会话内调用。

上传块和启动块入口均先初始化held coordinator/watchdog/runtime/identity/image-observation全局状态，覆盖启动块未开始、请求失败、定义导入失败或Start-Process结果不明。partial collector对缺失held coordinator安全保留false和null，保存已存在原件而不编造身份或完成。HOST仍在远程调用前保守记录CoordinatorLaunchAttempted=true；缺失或模糊writer仍未验证，不增加“确认没有启动”的快速通过分支，继续禁止fallback Set。

新HOST为130544 bytes、SHA256 `F8CCD19153DB51A849EDD7E14F08C2674F9A8ABC4B9781068F389439CCFB3C07`，距离原131072限额还剩528 bytes。范围模块只更新这一准确HOST pin；GUEST、WATCHDOG、原Native、Runner、离线evidence及46个冻结文件/core未改动。

最终字节在WinPS5.1.26100.9711和便携PowerShell7.6.9分别通过HOST285项与HOST action1576项/31个FAKE场景。新增回归执行实际提取的上传、启动、取消和collector块，使用受限Process策略与惰性模拟声明验证：哈希/解析/reparse/缺失与重复initializer、initializer抛错、请求失败及Start-Process失败均保留主错误；文件pin保持，顶层语句和真实进程边界不执行，早期partial原件保留但不能接受。测试finally还原本进程策略环境；产品代码没有策略写入。

根代理完整复核四文件差异，并完成17项不同的Python源码/证据检查与源码范围复核；重复导入的10项evidence测试不重复累计。两运行时三个改动PowerShell文件的AST均零错误。上述均为纯后端和定义边界验证，原043失败不改写；准确新提交仍需全部十八项CI成功及全新同源恢复演练、独立原件审核，随后才能准入五秒目标。


## CI141与047启动超时

准确源码`4d48128f0e99c833992cab0c826a47364060fa77`已通过[CI #141](https://github.com/KleeCat/claude-network-guard/actions/runs/41978431707)全部十八项。045仅在排队前RAM门槛被拒绝，未发布request或访问Guest；用户释放内存后使用全新047，仍在启动就绪阶段超时，未产生Guest策略快照、协调器或watchdog证据。[实际记录](A750P0-AUDIT-LEASE-EXPIRY-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)保留`PolicyObservedOriginal=false`、最终RecoverySuccess=false、正常Off及六项原内存恢复；150项独立边界核对结论为SAMPLE REJECTED。源码与约64.767秒耗时支持心跳等待阶段的推断，底层原因须由固定VM的只读日志诊断确认。047不生成同源票据，048未准备；之后取得的051/054是独立新样本，见下节。

049有限HOST只读诊断确认heartbeat集成服务启用，固定时窗四个Hyper-V日志查询完成且0条，不能确定047原因。随后050独立启动诊断在10秒观察NoContact、30/60/90/120秒Ok，单次PSDirect只读查询成功，正常Off及六项内存恢复；两次缩略图均因字节长度检查失败，未获得图片。150项独立核对通过仅覆盖该次有限就绪与收尾。051此后按准确4d48128源码、全新nonce和独立具体包核对执行恢复演练，Root与独立原件重放均通过；050不作为审计演练接受票据。


## 051恢复演练及054五秒目标的实际边界

051为准确4d48128的同源ParentExited恢复演练：核心观察2410ms、coordinator exit73/watchdog exit0，原watchdog预期失败字段保留；Root完整重放和56项独立核对及六绑定summary核对通过。没有把该2410ms演练写成五秒自然到期。

052仅发布前RAM门槛拒绝，没有request/Guest动作，不重试。用户释放内存后，全新054通过具体包审核、准确18项CI141和4977812 KiB即时RAM，单次执行LeaseExpiryWhileAlive；Root严格重放接受样本，核心58160→63187ms、观察5027ms。Coordinator仍活、没有STOP/CANCEL，策略0→2→0且PacketDrop0，HOST独立回读原策略；正常Off、六项内存还原、无cleanup或fallback Set。独立054基础59项及94项闭包核对、完整冻结validator/current+prior原件重放均通过；具体原件、接受字段及有限证明见[实际记录](A750P0-AUDIT-LEASE-EXPIRY-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)。没有运行Native实验入口、Probe、WFP操作或Security读取；冻结Native库中的审计及身份API确实在Guest使用，不提供OS硬期限或生产许可。
