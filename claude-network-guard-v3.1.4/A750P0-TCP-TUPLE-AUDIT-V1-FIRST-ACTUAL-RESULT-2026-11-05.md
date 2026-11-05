# 独立 TCP tuple 诊断：真实构建、恢复演练与执行记录

后续独立057在原037窗口完整读出两条Security5157，另行取得与原invocation4/6及WFP0/1的唯一可用字段对应，见[057历史读取及有限离线元数据记录](A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-RECORDED-RESULT-2026-11-05.md)。本文件保留原037/038失败及冻结相关器Unavailable；较晚观察不接受旧运行或证明创建身份/scope。

2026-11-05。生产 NO_GO，PR 保持 Draft，main 未合并。已完成的实际结论：Tools032、Writer025及036恢复演练通过；037已完成十二项TCP原生诊断，随后5157读取首调用抛超时异常，整个动作保持FAILED_CLOSED。038已对同一原窗口单次只读补读，首次ReadEvent仍抛超时异常，保持FAILED且未重跑Native；026及034的预检失败原件继续保留。

## 准确源码与真实构建

[CI #137](https://github.com/KleeCat/claude-network-guard/actions/runs/41958029583) 对准确提交 `3ae547cb1c6a58a7b0cb27077ca17546346ee3c1` 的十五个作业全部成功。源码十九项 manifest 为 `F259CE24DD3ABFF142DBF4BE5C038B140A232F4BEA50F0F639009F0D98F540C2`。后续新增文件仅用于外部准入、数据适配与观察，不改变这批生产源码或冻结 V4。

Tools031 的编译返回包含正确 Schema，但旧 HOST 投影枚举了 Hashtable 的适配属性，丢失业务字段。原始 returned 已保留，031 为失败，EmergencyVmOff=true；最终准确 VM Off、零网卡、六项原内存恢复。新适配从已保存 raw JSON 解析单个对象，再严格验证和排除准确三项 remoting 字段，另存派生结果及两端哈希；未知字段保留给严格 schema 审核。WinPS5.1 的459项纯检查包含真实031的42→39字段逐值及JSON类型、四种字典序列化形态和边界拒绝，不能代替实际构建。

Tools032 nonce `98b5bcd11bea488e8b69b711e5c711dc` 于 `03:09:03.697526+00:00` 单次入队、`03:10:09.8749425Z` 成功结束。七项制品共739057字节，五份raw文本共25160字节；两份真实Probe的PE、应用COFF、导入、不同AppID原始字节及1070字节生成header均审核通过。主代理51项恢复/传输检查及独立141项文件断言通过；正常Off、零网卡、六项内存严格恢复，无主错误、清理错误或应急关机。Probe没有执行，Guest AppID API结果与持久结果身份仍是所报告的Guest观察，没有独立重查。

Writer025 nonce `4eaf7f18680041058aac9fcdeb61260f` 使用准确Tools032回执及header构建，于 `03:14:19.491325+00:00` 单次入队、`03:15:30.8212539Z` 成功结束。四项制品共2366796字节，四份raw共27312字节；真实Writer PE为258048字节。主代理51项及独立144项文件检查通过，完整reviewer重算与保存回执严格一致。最大已审编译链799800字节，加131072字节余量小于1048576字节reserve；main/worker根及五条保守路径保留，完整运行栈上界证明仍false。025构建阶段未执行Writer，准确VM正常Off、零网卡、全部六项原内存恢复，无错误或应急关机。

## 两次演练预检停止与独立观察

026 nonce `6e4bd81b0bdd43e1bdbc080b5c435794` 的具体包通过79项及八脚本Parser后，在 `03:19:13.573117+00:00` 单次入队；`03:19:16.1656321Z` 停于首个 `CFA1_HOST_EXACT_VM_ISOLATION_CHANGED`。没有before、memory、policy、协调器或Guest结果文件，evidence目录为空。独立失败复核35项。Recovery.MemoryRestored=true仅来自未触及内存的闭包；VmOffConfirmed=false表示没有执行停止/确认，不能据此声称VM正在运行。失败条件的具体条款和原因仍UNKNOWN。

033 是单独的只读观察，不使用Guest凭据，不启动、停止或修改VM。`03:24:45.3419294Z` 的十五项事实全部严格true，同一份原Host guard独立调用通过；准确VM Off、零网卡、磁盘、空DVD及checkpoint均符合要求，原VM Off且无已连交换机，六项内存与025恢复记录相同。主代理核对及独立40项通过；另42项FAKE后端纯场景没有复现独立/嵌套调用差异。033没有修复状态，也不能回证026时各条件相同。

034 nonce `2d21da54ff21435f877a64b8bd3a2c81` 以新编号、nonce和原Host源码入队。外层原guard只读预检与内层原guard均通过，两份八项身份事实相同；`03:33:47.5785005Z` 随后记录 `CFA1_HOST_MEMORY_PREFLIGHT_REQUIRES_REVIEW`。未触及内存、启动VM、连接Guest、启用审计或执行Native。独立失败复核75项。原脚本没有保存同期内存读数，只能确认预检类别；稍后 `03:34:23.6754205Z` 的独立Win32_OperatingSystem观察为888292KiB空闲，释放WSL缓存后 `03:35:04.2712171Z` 为1451412KiB，均低于原3145728KiB门槛。这些稍后读数不能写成034的同步值。

用户再次释放内存后，`03:37:29.5142460Z` 读数为2126648KiB，仍未达原门槛。`03:39:37.5832282Z` 后续观察升至5310652KiB，036入队前为5113148KiB。后续准备包只增加同期HostMemoryObservation与新编号，不放宽固定内存或隔离条件，不覆盖失败记录，不自动重试。

## 036 准确源码恢复演练

036 nonce `26b6d349eae74ca283036a9ca96ca1d6` 于 `03:42:48.417404+00:00` 单次入队，`03:44:02.3071537Z` 成功结束。同期原guard检查通过；`03:42:49.6616233Z` 可用内存5108208KiB，全部六项原内存与原HOST快照严格一致。十一项源码绑定、准确Tools032及Writer025回执保持。

Guest Connection/effective审计由0临时变2；held coordinator PID3868、创建FILETIME134383238282401664以预期73退出；独立watchdog PID3888、创建FILETIME134383238338332570记录ParentExited并将其恢复0，PacketDrop始终0。Watchdog普通Success=false、PrimaryError=CFA1_PARENTEXITED属于本演练预期，RehearsalRestorationVerified=true；HOST RehearsalAccepted=true，独立终态语义均为0。主代理106项及独立149项文件断言通过；九份原始证据6132字节逐项核对。没有执行Native或5157查询，准确VM正常Off、全部六项内存恢复，无主错误、清理错误或应急关机。这是本次有限父级退出恢复样本，不证明任意进程死亡或OS硬期限。

## 037 首次真实 TCP 诊断与读取失败

037 nonce `e3b171ff0c024435b20c37b61c65a9d4` 在具体包130项及八脚本Parser通过后，于 `03:47:41.041705+00:00` 单次入队，`03:48:57.1119210Z` 以失败结束。入队前可用5188464KiB，同期preflight5208812KiB；原guard、全部六项原内存及准确源码门槛未变。

原生实际执行baseline / Active / recovered各四项，12/12行为匹配。Active只在Target TCP4 invocation4与Target TCP6 invocation6得到完整10013，其余十项均有各自nonce/invocation的真实request50/ACK50，并与唯一listener实收/实发记录及自身时间区间、对端tuple匹配。十项正控包括四项recovered。

两项阻断的Probe在调用前后均报告准确本地地址，TCP4为127.0.0.1:49674→127.0.0.1:7899，TCP6为[::1]:49676→[::1]:7898；分别与唯一原始WFP classify-drop的67500/layer48、67502/layer50、准确Target AppID、OUT/loopback和自身调用时窗一致。scope未提供，WFP事件没有独立PID/creation；不得升级为进程身份或完整作用域证明。

初始和最终独立六键均缺席，动态会话显式close成功；Active到缺席328ms属于本次软件观察。held listener PID920/creation134383241281715918正常exit0、Job空，无存活LISTEN。即时ALL-state表仍有十行：九条owner0 TIME_WAIT及一条IPv6 LAST_ACK（报告owner920），故endpoints_immediately_released=0；没有消退或父级端点查询，不能写成所有socket释放或归因通过。

原生exit3、BEHAVIOR_MATCHED_INCONCLUSIVE，stdout88195字节完整、stderr0。Connection/effective由0→2→0、PacketDrop0，watchdog正常停止并确认NativeCompletion Verified，HOST独立回读原值、fallback AlreadyOriginal未Set；准确VM正常Off，全部六项内存恢复，无应急关机、HOST审计变化或清理错误。

实际5157读取在恢复之后，原时窗为 `134383241287479678..134383241289915855`（03:48:48.7479678Z..03:48:48.9915855Z）。reader已创建，但第一次ReadEvent抛超时异常；ReadAttempts=1、ElapsedMs=447、CapturedBytes=0、Records=[]、Complete=false、Exhausted=false。TimedOut=false保留其原义：它没有触达3秒总预算，不表示ReadEvent未超时。不能声称完整零事件或Missing。GuestPrimary=CFA1_SECURITY5157_READ_INCOMPLETE、HOSTPrimary=CFA1_HOST_GUEST_RESULT_DISPOSITION，整个037保持失败。冻结5157 correlator对invocation4/6均给Unavailable/READER_UNAVAILABLE。

主代理439项核对通过，只表示与上述失败及原生有限结果一致，不把整体判为成功。独立754项断言通过，十份原始回传文件140910字节及frozen5157重放与主代理逐值相同；038后续只读补读使用独立新nonce、同一原窗口及未改reader，保留037原件与失败结论。

## 038 对原窗口的独立只读补读

038 nonce `f4a6265626ab44a79ad223cfc9f4241c` 在具体包825项独立核对及Windows Parser通过后，于 `04:21:25.347042+00:00` 单次入队、`04:22:28.6116899Z` 以失败结束。入队前可用5976960KiB、实际preflight5992656KiB；原隔离guard、六项原内存、四十项准确committed源码及三十五份037原件逐项length/SHA绑定未变。

只读补读仅导入冻结5157 reader，调用一次原窗口 `134383241287479678..134383241289915855`，没有重跑Writer、Probe、listener、WFP或审计租约。Reader创建成功，但第一次ReadEvent再次抛超时异常，ReadAttempts1、Elapsed420ms、CapturedBytes0、Records[]、Complete/Exhausted=false、TimedOut=false。HOST Primary=RO038_SECURITY5157_UNAVAILABLE、CleanupErrors=[]；原037与新038均保留失败，冻结correlator对原invocation4/6仍为Unavailable/READER_UNAVAILABLE。不能解释为完整零事件、Missing，也不能据此判定异步写入或具体根因。

返回件是单个PSDirect JSON字符串在HOST以UTF8编码保存的2070字节，SHA256为 `C2EA6CA1E1A5FAA2CE8895947E9EC024E650BF24FFE2ABC22D09B84B6DF70466`；GuestDiskRawBytesProved与IndependentGuestIdentityProved均false。Guest原Process=Undefined、effective=Restricted，临时只将当前Process设置Bypass，finally恢复原Process/effective/environment并核对四个持久scope不变；SID前后均为准确用户，Guest包装Primary=null、CleanupErrors=[]。准确VM正常Off、全部六项内存严格恢复，无应急关机。主代理120项原始事实/哈希/恢复/冻结相关器核对通过，只表示与本次失败准确一致，不升级为读证成功。独立552项检查通过，其中69项核对本次文档、PR描述和提交文本；独立冻结相关器重算与主代理逐值一致。

## 已完成对象的哈希

| 对象 | SHA256 |
| --- | --- |
| Tools032实际静态回执 | `0C992374BCDABADF5FE2B9603B5920A07D8B0F9CCB08D06C400719DA0D225227` |
| Writer025实际静态回执 | `B6706C94686A8926355492D7CBFB110837B9AEDC154A66883C33C34690ECE9A2` |
| Writer025准确PE | `3EAABD3EBE6BCA85F00B78583CE5A47721A498AA107AFFE73DF99D901D1D52A3` |
| 026失败Hostfinished | `F91D0397163CCDFB9C4F4E3B0411AD1B9F4CEB54831835BDEB1FE1354BA01CE6` |
| 033只读结果 | `140FEE898B40A875573945BE94BE6DF35174352B0C5742876D21FBE8D7206A70` |
| 037失败Hostfinished | `123DA012148F4B46457970357AD894CF85F346FB6C00684683EADDEA3B124A64` |
| 038失败Hostfinished | `3CCB9BEF940F67AE2F00EC062113760D43FE55A94608A8967F5871208C9FCE81` |
| 037完整Native stdout | `3B77E2FBD89E21CE098A9C939615C8BF74CB485FF2AEA043F3BBE40BD61AAB2C` |
| 036成功Hostfinished | `403B773524296754382144A50E48ACFB80834FBEEDC24CE75FE626487528FF55` |
| 034失败Hostfinished | `325F0BBD0F3FABC5417E1D61628C5FE8D273FB655A3B0C1AE8F847BA14A38623` |

原始控制目录为 `C:\CDKTemp\CNG-Diagnostic-Continuation-2986a8c664a545de9f08d6d389117fea`；各动作单次、原始记录不覆盖，凭据只在原broker内存中按既定时限保留。宿主网络、审计和Clash未改变。冻结V4严格28/30、既有UDP5157样本及宽泛证明false的结论保持。
