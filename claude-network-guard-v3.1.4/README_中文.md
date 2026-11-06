## 当前状态（2026-11-06，UTC+08）｜旧流重授权与 IPv4-mapped IPv6 回环

- [IPv4-mapped IPv6 回环对照实测](A750P0-IPV4-MAPPED-LOOPBACK-CAUSAL-RESULT-2026-11-06.md)记录了零网卡 Guest 的 TCP 095 和 UDP 104。映射 TCP `7898` 经 IPv4 ALE 分类，原四条规则均未拒绝该元组。临时补一条精确 IPv4 TCP `7898` 拒绝后，原生 IPv4 和映射连接均命中同一规则。映射 UDP `7898`、`7899` 均命中原有 IPv4 非 TCP 规则，原生 `::1` 命中 IPv6 规则。两次共 72 案、62 次准确 ACK、10 条可归因丢弃事件，均正常关机并恢复内存。A7-03 非回环仍待验证，生产 **NO_GO**。

- [旧 UDP socket 实际记录](A750P0-UDP-ESTABLISHED-DIAGNOSTIC-V1-ACTUAL-RESULT-2026-11-06.md)记录了隔离来宾机的单次 083。规则生效时，两个 Target socket 的 `send` 均返回 50 字节，监听器无请求，客户端等待超时。回滚后，两条原 socket 均收到准确 ACK。四条流共 12 案、10 次准确 ACK，两条对应的 WFP 丢弃事件重授权原因均为策略变更。来宾机正常 Off、零网卡，六项内存设置全部恢复。

- [旧 TCP 连接实际记录](A750P0-TCP-ESTABLISHED-DIAGNOSTIC-V1-ACTUAL-RESULT-2026-11-06.md)记录了隔离来宾机的单次 080。IPv4/IPv6 两条旧 Target 连接在规则生效后 `recv` 均返回 `10054`，回滚后原 socket 仍终止，新连接恢复。四条 WFP 丢弃事件分别对应两条旧连接和两次新建连接，`reauthReason` 分别为 `5` 和 `0`。20 个用例及独立离线复核通过，来宾机正常 Off，六项内存恢复。
- [UDP 元组诊断 V1 实际记录](A750P0-UDP-TUPLE-DIAGNOSTIC-V1-ACTUAL-RESULT-2026-11-06.md)保留了 071/072 实际构建、073/075 父进程退出恢复演练、074 原生证据及外层读取拒绝，以及修复后的单次 076。第 076 号 12 次均发送 50 字节，10 次取得准确 ACK，Active Target UDP4/UDP6 原始 `recv` 均为 `10060`，12 次后置 `SO_ERROR` 均实测为 `0`。独立监听器正常退出，停止后 UDP 端点快照为零。
- 076 在宿主机独立确认审计恢复后完整读出两条 Security 5157，两个目标探针分别有一条唯一的同次事件元数据匹配。零网卡来宾机正常 Off，六项内存设置全部恢复，本地凭据代理正常退出。[CI #149](https://github.com/KleeCat/claude-network-guard/actions/runs/42150164271)准确修复源码 28 项全部通过。生产 **NO_GO**，PR 保持 Draft。

## 历史状态（2026-11-05，UTC+08）｜审计租约有限样本通过，5157 V2 完整读出两条历史事件

- [UDP原生发布修复后实际记录](A750P0-UDP-TAIL-DIAGNOSTIC-V1-NATIVE-PUBLICATION-RESULT-2026-11-05.md)：准确e092dd9的[CI #145](https://github.com/KleeCat/claude-network-guard/actions/runs/42023542401)25项全部通过，Tools067、Writer068实际Guest构建及独立制品审核完成。新Execute070取得12份正式tail共37802字节，全部与原UDP的nonce、PID+creation和Packet绑定；十二次后置SO_ERROR均实际测0，包含Active Target14/18。原RECV10060、严格28/30（10/8/10）、Nativeexit2及即时endpoints_released0保留。Root108项文件/Host检查、独立23812项有限断言及113输入/12审核输出复读通过；准确VM正常Off、零NIC、六项内存恢复，无Host首错、清理错或自动重试。069仅因跨时钟RAM年龄门发布前拒绝；新queue按同一monotonic起点保留严格30秒窗口及原准入门，48项纯测试/Root重放、独立60用例通过。

- [UDP尾部独立诊断首次实际记录](A750P0-UDP-TAIL-DIAGNOSTIC-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)：准确fe0f23f的[CI #144](https://github.com/KleeCat/claude-network-guard/actions/runs/42002001691)全25项通过，Tools058与Writer060实际Guest构建及独立PE/COFF/import/绑定审核完成。Execute061原30调用完整、严格28/30，两项目标UDP仍recv10060；尾部捕获以UDP_TAIL_FILE_SET拒绝，无有效尾部值或accepted receipt。准确VM正常Off、零网卡、原六项内存恢复，无应急关闭或自动重试。
- 后续只读064对旧061目录两次盘点均为12个非空 `.txt.tmp`、无正式文件，未读内容；Root109项、独立647项及96份输入闭包核对通过。Host文件对照中，保持原目录share1的native class10单文件名重命名成功，目标冲突时拒绝覆盖；三个用例独立279项审核通过，但WRITE_ATTRIBUTES打开成功、未测reparse变更。产品已实现显式原生导入、严格leaf和pending资源保留；集成后44项Python、31564项构造断言及双Shell各252项纯测试通过。新Windows构建与Guest正式发布后来已由067/068/070另行验证；061自身仍无可接受尾部值，实际pending分支与生产性质仍未证明。

- [051恢复演练与054租约到期目标](A750P0-AUDIT-LEASE-EXPIRY-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)的Root严格原件重放通过：准确4d48128及CI141十八项、同源051父级退出演练后，054在协调器仍存活、无STOP/CANCEL时观察租约核心58160→63187ms（5027ms），Guest Connection/effective0→2→0、PacketDrop0，HOST独立回读原策略。协调器/watchdog均exit0、正常Off零NIC、六项内存恢复，无清理错误或额外fallback Set。054独立基础59项及94项闭包核对、完整原件重放均通过；有限样本不证明OS硬期限或生产安全。052仅发布前RAM准入拒绝，无Guest动作，未重试。

- [Security5157 V2只读诊断](A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-SOURCE-PREPARATION-2026-11-05.md)在父目录修复后的准确79092f5、[CI #143](https://github.com/KleeCat/claude-network-guard/actions/runs/41989658730)21项全部成功后，取得新的[057完整历史窗口读取](A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-RECORDED-RESULT-2026-11-05.md)：三次ReadEvent捕获两条XML后耗尽，核心951ms、导出观察1090ms，RECORDED_COMPLETE/Available。Record13074为EventData PID4320、127.0.0.1:49674→127.0.0.1:7899、filter67500/layer48；13075为PID4360、[::1]:49676→[::1]:7898、filter67502/layer50。两层原始返回及三份保存文件逐字核验，Root固定Python与独立145个首次原件描述符/最终闭包检查通过；Process策略及六项内存恢复、正常Off零NIC，无清理错误。没有Native/WFP重跑或Guest审计写入。另经独立原始字节分析，分别与原037 invocation4/6及WFP0/1得到唯一可用字段对应，Target实际336-byte AppID逐字一致，XML比WFP晚40µs/29.1µs且各在同一Probe自有区间；仅属事后元数据关系。此为较晚读取037窗口的新样本，进程创建身份、scope、跨provider精确事件身份及硬期限仍未证明。
- [首次056暂存失败](A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-FIRST-ACTUAL-RESULT-2026-11-05.md)仍拒绝：原d17adcf的CI142全21项通过后，因Guest C:\CDKTemp父目录缺失而在策略事务/reader之前失败，三层错误及正常收尾原件保留；055仅发布前RAM拒绝。修复的双Shell各216项HOST/289项编排、新增29项实际目录/junction断言和独立源码复核，不能改写旧056、037/038或冻结相关器Unavailable。

- 历史[047恢复演练被拒绝](A750P0-AUDIT-LEASE-EXPIRY-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)：准确4d48128的[CI #141](https://github.com/KleeCat/claude-network-guard/actions/runs/41978431707)十八项通过后，在Guest启动就绪前条件等待超时。没有Guest策略快照、协调器或watchdog原件；`PolicyObservedOriginal=false`、RecoverySuccess=false，准确VM正常Off、零网卡及六项原内存恢复保留。045仅在发布前RAM准入失败，047没有自动重试；048未准备。心跳等待定位仍是推断；049有限日志未确定原因，050单次启动/查询成功但两次缩略图失败，051/054是之后独立取得的新样本。

- 后续[043恢复演练同样被拒绝](A750P0-AUDIT-LEASE-EXPIRY-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)：准确3dd6902的[CI #140](https://github.com/KleeCat/claude-network-guard/actions/runs/41976110044)十八项通过后，Guest远程会话阻止加载固定原生脚本，失败发生在协调进程启动之前。没有coordinator/watchdog原件或sidecar；最终Recovery保留四项嵌套错误、采用应急Off，独立策略观察0、零网卡及六项内存原值已回读。043不接受、044未准备；会话内固定函数声明导入、提前状态初始化及失败原件保留已修正，双Shell各HOST285项/编排31场景1576项通过，准确4d48128的CI141十八项随后通过，047仍在启动就绪前超时；之后051同源演练通过，旧043仍拒绝。

- Guest审计租约入口的[首次实际041演练被拒绝](A750P0-AUDIT-LEASE-EXPIRY-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)：[CI #139](https://github.com/KleeCat/claude-network-guard/actions/runs/41973086028)十八作业全部通过后，HOST遇到`ALE_HOST_WATCHDOG_HOLD_IDENTITY`。原件为Cancelled、核心242ms内Set2→Set0，不能视为ParentExited或五秒到期；HOST独立观察策略0，但held watchdog完成未证实，采用应急Off并恢复六项内存。样本与演练均未接受，042未准备/排队；原生身份读取源码已修正，两个运行时的HOST143项及29个FAKE场景通过；对应CI140十八项随后通过，043仍在启动前失败；之后051同源演练通过，旧041仍拒绝。

- 新增[Guest审计租约到期独立入口源码准备](A750P0-AUDIT-LEASE-EXPIRY-V1-SOURCE-PREPARATION-2026-11-05.md)，用于同源父级退出演练后，验证协调器仍存活且未发STOP/CANCEL时的五秒租约恢复。保留原watchdog核心与原LeaseExpired失败字段，以独立SampleAccepted评估有限预期样本；新观察前缀已收紧并经纯后端边界核对。首次[CI #138](https://github.com/KleeCat/claude-network-guard/actions/runs/41971808158)十七项成功，PowerShell7的HOST模拟深拷贝触发严格整数类型检查；测试副本已修正，HOST88项和完整23个FAKE场景在WinPS5.1/PowerShell7.6.9分别通过，准确fe6dcfa的CI139十八项已通过。039仅准备未排队；041、043与047实际演练均失败；之后051同源演练及054目标已有Root严格原件重放通过，详细边界见最新实际记录。

- [独立TCP tuple诊断](A750P0-TCP-TUPLE-DIAGNOSTIC-V1-SOURCE-PREPARATION-2026-11-05.md)已完成[实际构建、恢复及首次通信](A750P0-TCP-TUPLE-AUDIT-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)。[CI #137](https://github.com/KleeCat/claude-network-guard/actions/runs/41958029583)在准确3ae547c上十五作业全部成功；Tools032、Writer025实际静态审核与同源036父级退出恢复演练通过，准确VM均正常Off并恢复六项内存原值。
- 037实际baseline / Active / recovered各四项，**12/12行为匹配**；仅Active Target TCP4/6 invocation4/6为10013，其余十次request50/ACK50与唯一listener实际交换及具体tuple一致。两项具体本地端口49674/49676与唯一WFP drop的filter67500/67502、查询layer48/50、准确AppID和自身时窗匹配；WFP事件scope/PID证明仍缺失。
- 原生exit3、**BEHAVIOR_MATCHED_INCONCLUSIVE**，初始/最终独立六键缺席，Active到缺席328ms；held listener正常exit0/Job空、无LISTEN，即时表仍有9条TIME_WAIT及1条LAST_ACK，released=false、没有drain。Guest审计0→2→0、PacketDrop0，HOST独立确认与正常Off/六项内存恢复完成，无应急关闭或清理错误。
- 037整体仍为**FAILED_CLOSED**：恢复后首次Security5157 ReadEvent在447ms抛超时异常，Complete/Exhausted=false、Records=[]；冻结相关器对两项均为Unavailable/READER_UNAVAILABLE，不能写成完整零事件或Missing。038已对同一原窗口单次只读补读，首个ReadEvent仍在420ms抛超时异常，Complete/Exhausted=false；两项关联仍Unavailable，未重跑Native。Guest临时Process执行策略与六项原内存恢复，准确VM正常Off，无清理错误。026隔离预检失败原因UNKNOWN、034内存预检失败及[首轮构建失败](A750P0-TCP-TUPLE-DIAGNOSTIC-V1-FIRST-BUILD-RESULT-2026-11-05.md)全部保留；旧V4严格28/30、023的UDP5157样本及生产NO_GO不变。

- [首次独立地址实验](A750P0-ADDRESS-DIAGNOSTIC-V1-FIRST-EXECUTION-RESULT-2026-11-04.md)在准确零网卡 Guest 完成 baseline / Active / recovered 各四项，**12/12行为匹配**。保持TCP和7898，仅改变Target/NonTarget及127.0.0.1/.2；Active只有Target/.2返回SO_ERROR10013，其余11次完整request50/ACK50并匹配唯一receiver记录。
- invocation5具有具体源127.0.0.1:49675，并和唯一既有classify-drop的filter67499、实际layer48、Target AppID、OUT/loopback、TCP、远端127.0.0.2:7898及自身时窗一致。scope仍未提供，事件无PID；不能把元数据匹配升级为进程创建身份归因。旧V4严格**28/30**及两项UDP10060保持。
- 动态会话显式关闭成功，初始及最终独立六键均缺席，active至缺席样本312ms，之后四次recovered通信成功。listener正常exit0、固定身份及Job空；即时仍有11条TIME_WAIT，**endpoints_immediately_released0**。25个独立消退样本在约120.8秒后首次完整空表，不改写即时结果或证明60秒OS硬期限。
- 准确Security5157时窗只读163ms完整结束、0条事件；没有启用审计，PID/创建身份仍缺失。完整原始输出140904字节及Base64/哈希一致；独立离线重算12协议、11交换、27端点帧、事件和双时钟消退，结果一致。没有独立重建原始打印未输出的内部事件布尔值。
- [CI #118](https://github.com/KleeCat/claude-network-guard/actions/runs/41843180857)八作业全部成功，九份地址输出静态审核、PS5.1/7各327项及五组纯fixture2068/2530/1391/599/861通过。两份Probe及Writer实际Guest构建另行复核COFF/PE/imports、AppID/绑定来源和800040字节编译路径+128KiB余量；不是完整运行栈上界，云端未运行实际工具。
- [提交后Worker直接退出首次实际结果](A750P0-COMMITTED-WORKER-EXIT-V1-FIRST-EXECUTION-RESULT-2026-11-04.md)已完成准确Guest构建、实际制品复核和单次实跑：初始六键缺席、独立midpoint全部Present且四ID67499..67502与安装一致；一次CAS后heldWorker29/Supervisor33/WorkerError2，Job空，新的final六键缺席。无显式close、Probe/listener或应急清理；exit3为**EXPECTED_FAULT_CLEANUP_SAMPLE**，普通成功false。gate至final查询差31ms/UTC34.8499ms，仅属本次采样。
- [CI #119](https://github.com/KleeCat/claude-network-guard/actions/runs/41849221964)九作业全部成功，WinPS5.1/7各334项及新1920项纯fixture通过；新实际编译路径202024字节+128KiB<1MiB。独立原文复核及在明确固定源码/默认值前提下的C++重放一致，未声称所有Evidence字段均已逐项打印；原始stdout16628字节完整，实际构建/运行均正常Off、0NIC并恢复原4GiB。
- [真实Deadline首次实际样本](A750P0-COMMITTED-DEADLINE-V1-FIRST-EXECUTION-RESULT-2026-11-04.md)已取得：提交、独立Present回读和唯一CAS放行后固定Sleep45000，原监督器实际Deadline3、held Worker98/Supervisor33、正常Job0、新final六键缺席。完整原始证据重建506字段并经portable Assess复算通过；故障树观察parent30015ms，宽泛硬截止/生产证明仍false。用户释放内存后，fresh构建011与运行012各单次成功，VM正常Off/0NIC/原内存还原；[准备与首次内存预检记录](A750P0-COMMITTED-DEADLINE-V1-SOURCE-PREPARATION-2026-11-04.md)保留。
- [Supervisor异常退出首次实际样本](A750P0-COMMITTED-SUPERVISOR-DEATH-V1-FIRST-EXECUTION-RESULT-2026-11-04.md)已取得：一次终止准确held Supervisor97，保留Shared原始Pending0/worker元数据259和held Worker实际退出0；正常Job0、新final六键缺席，独立private Job哨兵在故障前、Job空时及final后存活，再private stop一次、exit0/own Job0。538数值字段及384 GUID字节完整重建通过；[CI #122](https://github.com/KleeCat/claude-network-guard/actions/runs/41858945292)十一个作业成功、WinPS5.1/7各347项、纯fixture2382项。准确构建013/运行014各单次正常完成，Off/0NIC/原内存恢复，有限样本与生产边界保留。
- 地址入口实际exit3、**BEHAVIOR_MATCHED_INCONCLUSIVE**；上述三个故障入口各自取得有限清理样本，新增父级死亡结果见后。准确VM正常Off、0NIC，临时2GiB已逐项恢复原4GiB及其余设置，无应急断电或HOST网络/审计变更。[父级死亡首次实际样本](A750P0-COMMITTED-PARENT-DEATH-V1-FIRST-EXECUTION-RESULT-2026-11-05.md)已取得：held Parent96/Supervisor0/Worker0、不同observer Job0、新Outer final六键缺席及独立Sentinel存活收尾；tested Job明确不可查询，独占因果false。673数值字段及384 GUID字节完整重建，19项突变拒绝；[CI #128](https://github.com/KleeCat/claude-network-guard/actions/runs/41874092544)全12项通过，准确017构建/018实跑各单次正常完成；其他故障时序、任意无关进程安全、PID/OS硬期限及生产防泄漏仍需各自证据。生产**NO_GO**，PR **Draft**，main未合并。下方保留各历史时点。

- [仅来宾 Connection Failure 临时审计租约](A750P0-CONNECTION-FAILURE-AUDIT-V1-SCOPE-2026-11-05.md)已取得[真实恢复及5157样本](A750P0-CONNECTION-FAILURE-AUDIT-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)：020/022父级退出演练通过，023完整编排完成；实际Connection/effective0→2→0、PacketDrop0，HOST独立确认、正常Off及六项内存还原。[CI #133](https://github.com/KleeCat/claude-network-guard/actions/runs/41948644057)准确f566c83全13项通过，双Shell各Guest281及90完整HOST场景/10163检查。023的5157完整查询取得4条原始XML，冻结correlator对UDP4/6各唯一Matched；TCP4/6因Probe本地wildcard仍Unavailable，进程身份/作用域证明仍false，严格矩阵仍为28/30。独立57源包/810原始证据检查和冻结oracle复算通过，未改写失败项。019及021历史失败保留；生产NO_GO不变。

## 历史状态（2026-11-04，第九次执行）：V4取得准确UDP事件tuple与停止后的空表样本

- [第九次实际结果](A750P0-DIAGNOSTIC-V4-NINTH-EXECUTION-RESULT-2026-11-04.md)完成baseline / Active / recovered各十项，30条正常协议和诊断完整，严格匹配保持**28/30**。Active Target UDP4/UDP6仍recv10060失败，分别3015/3016ms；recovered十项成功，整体exit2、DIAGNOSTIC_FAILED_CONTAINED。
- [同次枚举本地字段与独立相关器](A750P0-DIAGNOSTIC-LOCAL-TUPLE-AND-DRAIN-2026-11-04.md)已取得准确Guest实际验证。两条UDP分别和唯一classify-drop的实际本地/远端地址及端口、AppID、filter、查询层ID、OUT和调用时窗一致；TCP Probe仍为wildcard，不能用事件字段补齐。scope未提供、事件没有PID，旧相关器及严格行为不改写。
- 即时四表完整，仍有16条owner_pid0的TIME_WAIT，**endpoints_released0**保持。新增25个独立消退样本由16行降至7行再至0；首次完整空表于初始快照后120828ms采样、120844ms父级确认。它证明本次较晚采到空表，不证明准确消退时刻、PID归因或60秒OS硬期限。
- 准确Security5157窗口只读查询138ms完整结束、0条事件；不能补齐PID/创建身份，也不证明没有阻断。原十条完整UDP监听记录与十次成功UDP逐项对应，两项目标Active tuple没有成功recvfrom留存。
- 动态引擎关闭及初始/最终独立六键缺席通过，active至缺席样本6672ms。准确VM正常Off、0NIC、磁盘/checkpoint不变，无应急断电或审计/HOST网络变更。构建和运行临时使用2GB启动内存，各自结束后逐项恢复原4GB及其余设置；先前4GB启动内存不足的失败证据保留。
- [CI115](https://github.com/KleeCat/claude-network-guard/actions/runs/41833405680)七作业全部成功：Linux Python353+128+186、Windows新增31项离线读证测试、MSVC诊断31760及消退409构造检查、WinPS5.1/7各Guest197/Security177、V4两模式COFF/PE/import/固定帧审核及既有检查。实际Guest产物也单独通过静态审核；最大保守编译路径808960字节加131072余量小于1MiB reserve，仍不是完整运行栈上界。
- 两项UDP10060严格失败、即时ALL-state释放、TCP wildcard/PID/进程身份、IPv4地址不匹配分支、OS硬期限和生产防泄漏仍未验收。新增[独立12项地址诊断源码](A750P0-ADDRESS-DIAGNOSTIC-V1-SOURCE-PREPARATION-2026-11-04.md)用两个准确接收器、请求/ACK token 和具体源 tuple 检验127.0.0.2:7898地址条件；四组纯构造检查通过，新Windows入口及Guest构建仍在验证，尚无新实验实际结果。用户持续授权必要工作；生产**NO_GO**，PR Draft，main未合并。下方记录保留各自历史时点。

## 历史状态（2026-11-04，第八次执行）：V4 取得完整 UDP 监听记录及十项恢复通信证据

- 持续推进中的[本地事件字段及端点消退补证](A750P0-DIAGNOSTIC-LOCAL-TUPLE-AND-DRAIN-2026-11-04.md)已确认旧采集器丢弃flags表明已提供的local地址/端口，新增同次枚举及独立关联；即时TIME_WAIT释放失败不改写，另行进行有界只读消退观察。新源码尚待准确MSVC/Guest实际验证，不能当成第八次新增事实。
- [第八次实际结果](A750P0-DIAGNOSTIC-V4-EIGHTH-EXECUTION-RESULT-2026-11-04.md)在同一准确零网卡 Guest 中完成 baseline / Active / recovered 各十项，30 条正常协议和诊断均完整，严格 matched 为 **28/30**。Active Target UDP4/UDP6 分别在 recv 3016/3015 ms 后返回10060，仍失败；recovered十项全部成功，包括目标UDP4/UDP6的正确ACK。完整监听快照记录十次recv16/ACKsend15，与十次成功UDP唯一对应；两项目标Active调用被完整覆盖，但其tuple在稳定listener留存中无成功recvfrom，不能升级为网络丢弃或PID归因。
- [第七次实际结果](A750P0-DIAGNOSTIC-V4-SEVENTH-EXECUTION-RESULT-2026-11-04.md)在新监听角色 Preflight 失败，实际 Probe 为 0，producer/ready 未启动，UDP 快照不完整。已定位并统一 Start、内部 Dispatch 与 wmain 的角色参数，新增可拒绝本次旧外层标记和缺失 VM/NIC 守卫的回归；相关 Python155、WinPS5.1 纯检查191通过。后续第八次已另用新 nonce 取得完整监听记录，不能将本次 count0 解释为无请求或补写第六次结果。
- 四条既有 classify-drop 的准确 filter ID、AppID、协议、远端与时间分别和 TCP4:7899、UDP4:7898、TCP6:7898、UDP6:7898 调用一致。原文没有事件 local tuple 或 PID；Active completed=0，旧完整四项相关器仍全部 Unavailable。只能报告元数据一致，不能报告五元组、PID 或完整相关归因通过。
- 动态会话显式关闭及独立六键缺席观察通过，active 至缺席样本 6687 ms；监听正常 exit0、Job 空。独立 ALL-state 四表仍有 16 条 owner_pid=0 TIME_WAIT，无 LISTEN/UDP，**endpoints_released=0** 保持。准确 VM 正常 Off、0 NIC，磁盘及检查点身份不变；本次不证明操作系统硬期限或生产防护。
- [CI #113](https://github.com/KleeCat/claude-network-guard/actions/runs/41822101275)在相同源码 dac0546 上七作业全通过：Ubuntu Python 353 + 128 + 155、严格MSVC诊断核心31697及Probe3001/endpoint154/fake-query29构造检查、V4 两模式编译/链接/COFF/PE/import/编译栈帧审核及既有 Windows 检查通过。云端实际诊断工具未执行，临时产物删除；测试层重叠，不合并成独立场景总数。
- 独立 V4 修复了首次实际栈溢出，将大证据对象移到堆；准确编译固定帧保守路径现为 795984 字节，加 128 KiB 余量小于 1 MiB reserve，仍不是完整运行栈证明。后续有界 rejected packet 保留和 TCP4/TCP6 pending SO_ERROR10013 tuple 表达修复逐次绑定新包与新镜像，历史失败原文保留。[首次](A750P0-DIAGNOSTIC-V4-FIRST-EXECUTION-RESULT-2026-11-04.md)、[第三次](A750P0-DIAGNOSTIC-V4-REJECTED-EVIDENCE-RESULT-2026-11-04.md)、[第四次](A750P0-DIAGNOSTIC-V4-FOURTH-EXECUTION-RESULT-2026-11-04.md)、[第五次](A750P0-DIAGNOSTIC-V4-FIFTH-EXECUTION-RESULT-2026-11-04.md)记录各自实际及缺失证据，不能跨运行拼接。
- [完整观察模式](A750P0-DIAGNOSTIC-COMPLETE-OBSERVATIONS-2026-11-04.md)分开 observations_complete 与严格 completed，只在完整合法且唯一问题为行为不符时继续原固定计划；恢复仍须通过关闭、六键 VerifiedDelivery/缺席、时钟/期限和监听安全门。[部分事件窗口](A750P0-DIAGNOSTIC-V4-PARTIAL-EVENT-WINDOW-2026-11-04.md)只提供有界既有原始事件，不放宽旧相关器。[UDP 证据说明](A750P0-DIAGNOSTIC-UDP-EVIDENCE-NOTES-2026-11-04.md)保留 API 成功、数据交付及归因的区别。
- [被动 UDP 监听记录](A750P0-DIAGNOSTIC-UDP-LISTENER-OBSERVATIONS-2026-11-04.md)新增仅 V4 的独立角色和 32 条 append-only 留存，记录原单次 recvfrom 与 ACK sendto 原值、即时错误、tuple/payload 和时间；不增加包或重试。完整性要求正常 sealed、准确身份、ready 快照及干净交付，失败/溢出保持不完整。严格及 sanitizer 各 31697 checks、相关 Python151 和 WinPS5.1 纯检查191通过；第八次准确原生构建及真实遥测已完成，不能补写第六次证据。
- 两项 UDP10060、ALL-state 端点释放、完整 PID/五元组归因、IPv4 地址不匹配分支、60 秒操作系统硬期限和生产防泄漏仍未验收。用户持续授权必要构建、诊断、实跑与修复；历史固定提案的 NOT_GRANTED 保留原貌。生产继续 **NO_GO**，PR 保持 Draft，main 未合并。下方记录仅代表各自历史时点。

## 历史实际结果（2026-11-04）：V3 第三次执行 15 次，UDP 超时触发失败停止

- 用户继续指示后执行了一个新的单次操作，Guest 本地构建及候选确实启动。恢复的原始记录为 **baseline 10、active 5、recovered 0**；前 **14** 次符合严格规则，第 15 次目标 UDP 返回 **10060 超时**，候选退出 2。完整 30 次矩阵未通过，详见[第三次授权操作及证据恢复记录](A750P0-V3-THIRD-AUTHORIZED-OFFLINE-ATTEMPT-RESULT-2026-11-04.md)。
- 四个临时 filter ID 已记录；关闭调用返回 0，之后独立观察六个准确键均缺席，active 至缺席样本为 3375 ms。它只支持本次局部观察，不证明恢复后通信、filter/PID 归因、硬期限或生产防护。
- 监听进程退出、Job 已清空，但 **endpoints_released=0**；未执行 recovered 或事件观察阶段。10060 不当作预期阻断，未放宽规则或补齐缺失调用。
- HOST 不能独立确认候选树 containment，按批准应急关闭准确 VM。之后 VM 保持 **Off、0 网卡**，没有自动重启、重跑或检查点恢复。独立磁盘副本取证恢复文本，原链前后哈希一致，临时副本已卸载删除；部分全零文件保留为不可用，Guest EXE/OBJ 删除未获证明。
- 已修复原始输出留存：Guest 返回固定四份受界原始文本及捕获哈希，HOST 在 containment 前校验并落盘；Dispose 清理错误独立保留。离线 reviewer 同时报告行为不匹配与监听清理问题。新关闭 scope 与源码包另行绑定，尚未在 Guest 执行；候选和两个 Probe 保持原样。[CI #94](https://github.com/KleeCat/claude-network-guard/actions/runs/41791056639) 五作业通过，包括 481 项 Python 及 PowerShell 5.1/7 各 60 项新增留存检查。生产 **NO_GO**，PR 为 Draft。
- 已完成[独立分阶段 Probe 与端点诊断源码及构建审核](A750P0-DIAGNOSTIC-SOURCE-PREPARATION-REVIEW-2026-11-04.md)。[CI #100](https://github.com/KleeCat/claude-network-guard/actions/runs/41796598121) 六作业全部通过：543 项 Python、2839 项 Probe 构造检查、154 项端点构造检查、29 项 Windows 假查询，以及既有 728 项 C++ 构造用例、13 项无 WFP 进程场景；不同测试层有重叠。七个应用 COFF 与六份 PE/导入检查通过，实际工具仅编译后删除，未执行。旧 V3/两个 Probe 保持原样；新包尚未在 Guest 构建或运行，没有重启 VM 或发起第四次实验。

## 历史结果（2026-11-04 JST）：第二次授权操作定位到 Guest 入口执行策略拒绝

- 第二次明确批准的单次操作已结束。新增诊断捕获父、子任务 `Failed` 及原因：执行策略拒绝加载本次 Guest 入口。结合唯一调用顺序可判断本次没有进入编译或 Writer 阶段；这不是 Guest 自报遥测。有效 Probe 记录仍为 **0/30**，详见[第二次授权操作结果](A750P0-V3-SECOND-AUTHORIZED-OFFLINE-ATTEMPT-RESULT-2026-11-04.md)。
- 救援缺少本次运行身份文件，入口按已批准规则应急关闭准确 VM；随后只读复核为 **Off、0 网卡、VHD 未附加**，未自动重启、重跑或恢复检查点。首次失败的执行状态仍 UNKNOWN，不能用此次原因倒推。
- 已完成源码修复：仅在 Guest 单次操作进程内暂设执行策略并恢复核验，组策略存在即拒绝；分别保留首错与清理错误。新增 17 项构造策略检查、5 项真实惰性子进程检查在 PowerShell 5.1/7 均通过，[CI #93](https://github.com/KleeCat/claude-network-guard/actions/runs/41787324058) 五作业全部成功，包括 477 项 Python、728 项 C++ 合成用例及既有 13 项无 WFP 进程场景；各层有重叠。
- 新范围及源码包哈希已单独绑定，仓库门禁仍关闭；修复未在真实 Guest 中运行，也不是第三次实验授权。候选 C++ 及共享构建输入保持原样，生产 **NO_GO**。

## 历史结果（2026-11-04 JST）：首次授权离线操作未获验证结果，指定 VM 已应急关闭

- 用户批准的单次操作已进入 HOST/Guest 流程。指定零网卡 Guest 的身份、时区及两个 Probe 哈希通过，随后远程作业未正常完成，未返回 Guest 结果；入口按授权应急关闭准确 VM，后置守卫确认 Off、网卡仍为 0。
- **可验证调用记录为 0/30，实际调用次数、构建结果及候选是否启动均未知。** 本次没有 Probe 原始记录、动态过滤器回读或六键恢复证据，不能记成过滤/恢复通过，也不能断言 Writer 没有执行。详见[首次授权操作结果](A750P0-V3-FIRST-AUTHORIZED-OFFLINE-ATTEMPT-RESULT-2026-11-04.md)。
- 应急关闭后没有自动重启、检查点恢复或重跑。只读离线取证未发现本次目录，已撤销挂载；该缺失不能证明未执行，底层作业根因仍未知。
- 已修复入口未在删除远程作业前保存状态、Reason 和子作业错误的诊断缺口。新增 13 项纯构造/AST 检查在 PowerShell 5.1/7 均通过，[CI #92](https://github.com/KleeCat/claude-network-guard/actions/runs/41767366578) 五作业成功；源码门禁保持关闭，旧启用包和本次证据保留原样。这项修复不构成新的实验授权。
- 当前 V3/17 个构建输入保持 CI #91 的相同哈希，生产仍 **NO_GO**。此前 `NOT_GRANTED` JSON 是原始历史提案；用户确实批准了本次限定操作，后续新实验仍需单独决定。

## 历史准备（2026-11-04 JST）：真实 WFP 单次运行准备及审核材料完成，CI #91 通过

- 已补齐实际 Probe 原始输出序列化、严格运行提案、离线证据检查器、默认关闭的 HOST/Guest 入口及纯源码包。来源、范围、完整文件集合及两个入口自身均由哈希绑定；源码包不包含 Writer EXE。
- [首次离线运行审核请求](A750P0-V3-SINGLE-OFFLINE-RUNTIME-REVIEW-REQUEST-2026-11-04.md)已明确一次 Guest 本地构建、固定 30 次回环调用、动态会话关闭、独立六键观察、失败救援及指定可丢弃 VM 应急关闭；没有自动重跑、重启或检查点恢复。
- [准备验证记录](A750P0-V3-RUNTIME-PREPARATION-RESULT-2026-11-04.md)列出当前候选、manifest、scope 及 21 文件源码包索引的完整 SHA。[CI #91](https://github.com/KleeCat/claude-network-guard/actions/runs/41764806257) 五作业全部通过：474 项 Python 检查、728 项 C++ 合成用例、13 项无 WFP Windows 进程场景，以及两个 PowerShell 版本的入口/源码包纯检查；不同测试层有重叠。
- 当前候选 SHA 为 `B9350FB93522C0506823E298FD384581BA5C2836B7AEFF71E0CD861AC8B1CFAA`；仓库 Writer 阻挡保持。云端对象编译与链接继续只做静态检查和清理，不执行 Writer。
- 实际 WFP 矩阵仍 **0/30**。所有新运行/启用/应急关闭门禁及 A732 均为 `NOT_GRANTED`，生产 **NO_GO**。完整一致记录及退出码 3 也只能支持不可判定结果，PID 归因、地址不匹配分支、硬截止和生产防护仍未证明。

## 历史验证（2026-11-04 JST）：完整 V3 Writer 编译、链接及静态检查通过；CI #89 五作业成功

- 用户批准的云端链接审核已完成，详见[完整结果和产物哈希](A750P0-V3-AUTHORIZED-WRITER-LINK-RESULT-2026-11-04.md)。Writer EXE 未执行、上传或部署，临时源码、对象、EXE 与诊断文本均已删除。
- [CI #89](https://github.com/KleeCat/claude-network-guard/actions/runs/41760046013) 在 `1c532f8` 上五个作业全部成功：416 项 Python 检查、Windows 28 项链接审核回归，以及既有 723 项 C++ 合成用例和 13 项无 WFP 进程演练通过。Python 驱动和 C++ 用例有重叠。
- #87/#88 的编译与链接已成功，但导入检查未识别 Winsock 序号导入。现通过同 runner DLL 导出表及前后哈希核对解决，保留必需项、禁止项与完整失败记录，没有硬编码序号或修改候选 C++。
- 候选及 16 个共享输入、原始 Writer 阻挡和 A732 均保持原样。链接器解析已验证；真实 WFP 矩阵仍为 0/30，运行时恢复、PID 归因及生产防护等仍待验收，生产保持 NO_GO。

## 历史准备（2026-11-04 JST）：CI #86 四个现有作业通过；V3 链接审核已准备，尚未授权或执行

- 新增独立云端链接审核作业、文件检查工具及[具体审核请求](A750P0-V3-WRITER-LINK-ONLY-REVIEW-REQUEST-2026-11-04.md)。作业保持 `if: ${{ false }}`，工具保持 `LINK_REVIEW_AUTHORIZATION = "NOT_GRANTED"`；本轮没有链接 Writer。
- [CI #86](https://github.com/KleeCat/claude-network-guard/actions/runs/41758508368) 在 `db12133` 上四个既有作业全部通过，新链接作业明确 **SKIPPED**。新增 22 项纯文件/伪 PE/导入文本及工作流负面检查在 Ubuntu 与 Windows 均通过；Windows 无跳过。
- Ubuntu 共 **410 项 Python 检查**通过；既有 **723 项 C++ 合成用例**和 **13 项无 WFP 的 Windows 进程场景**复验通过。Python 驱动与 C++ 用例有重叠，不合并成独立总数。
- 之前已授权的完整 Writer `/c` 编译复验通过，临时对象和源码已删除。候选、16 个共享 C++ 文件、原始编译阻挡和 A732 状态均未改变。现有对象审核作业和工具保持原样。
- 下一步请求仅覆盖云端编译、链接、PE/导入检查及删除产物；具体命令、初始输入哈希、失败清理及必要修正复验范围均已准备供审核。尚未批准链接或运行，真实 WFP 矩阵仍 **0/30**，生产保持 **NO_GO**。

## 历史验证（2026-11-03 JST）：V3 完整 Writer 分支仅对象编译通过，CI #85 四作业成功；未链接或运行

### 本轮新增实现

- V3 已接入同一套实际 C++ 代码：30 次 baseline / active / recovered 目标与非目标调用、独立进程监督器、首次失败停止、动态会话显式关闭和独立六键查询。V1/V2 保持原样。
- 监督器在创建子进程时绑定私有 Job，消除创建后再分配的残留窗口；显式继承列表不包含 Job。父进程在 Job 仍打开时核验自有进程退出和树清空。
- 独立监听端固定拥有五个回环端点。进入每个阶段、安装规则之前以及每次探针前后都检查监听进程身份和端点归属；清理时检查所有 TCP 状态，存在残留就不能报告端点已释放。
- 新增只读取现存 WFP 网络事件的模块，保留原始记录、AppID、时间、端点、filter/layer ID 和独立清理错误。四个预期阻断案例逐项进行保守关联；缺失、重复、截断或错误保持不可判定，不更改采集或审计设置。
- 异常退出后保留稳定的部分探针、过滤器和关闭证据；分别记录“已尝试关闭”和“关闭调用已返回”。初始与最终六键观察都会输出，避免丢失初始碰撞或查询失败原因。

### 实际验证结果

[CI #85](https://github.com/KleeCat/claude-network-guard/actions/runs/41577707925) 在工作流提交 `f3a171b` 上四个作业全部 SUCCESS；候选 C++ 与 `e445850` 相同：

- Ubuntu **388 项 Python 检查**通过，包括 14 项新增对象编译范围与临时目录回归。
- 共享 C++ 构造数据用例：矩阵 **481**、六键恢复 **57**、流程与失败处理 **68**、事件匹配 **117**；共 **723**，无真实 WFP 或流量调用。Python 检查包含这些 C++ 测试的驱动，不能叠加成独立总数。
- 无 WFP 的真实 Windows 进程演练：原夹具 **4** 个，共享夹具 **9** 个，合计 **13** 个场景通过，包括父进程死亡、活动监督器死亡、挂起子进程清理和缩减预算。
- MSVC `/W4 /WX`、三个适配器 `/c`、V1/V2/V3 默认只读编译、PowerShell 5.1/7、观察器导入/清单及 48 个工作流的人工触发约束通过。监听端、事件读取和六键 WFP 适配器没有链接或运行。
- 用户已明确批准完整 Writer 分支的云端 `/c` 审核；本次严格 MSVC 编译通过，无需修改候选 C++。原始源码及 16 个共享文件哈希验证通过，临时副本仅删除一行指定阻挡，产生 AMD64 COFF 对象后即删除，未链接、运行或发布 Writer 产物。详见 [授权对象编译结果](A750P0-V3-AUTHORIZED-WRITER-OBJECT-COMPILE-RESULT-2026-11-03.md)。
- #84 在编译前遇到 Windows 短路径测试误报，规范测试路径后经 #85 通过；#80 的命名遮蔽及 #82 的 IPv6 包含顺序失败也保留原始记录。详见 [V3 集成与证据记录](A750P0-V3-SHARED-LIFECYCLE-INTEGRATION-2026-11-03.md)。

### 尚未被这些检查证明的事项

真实 WFP 三阶段矩阵仍为 **30 项计划、0 项执行**。仓库 Writer 条件分支仍有无条件 `#error`；获授权的 CI 临时副本已完成完整 Writer 启用配置的对象编译，但未链接或运行。监听端真实通信、实际过滤/关闭恢复、60 秒操作系统硬期限、独立 PID 归因、IPv4 地址不匹配分支和生产防泄漏均未验收。事件记录没有 PID 字段，元数据匹配不等于进程身份归因。O322 仍只覆盖六类策略对象与选项指纹，不能替代完整 WFP 状态哈希。

此前 P0G2/P0G3 被动读取已完成：既有 WFP 事件窗口无可用记录；两个 WFP 审计子类别均为 NONE，Security 日志 3,206 条记录中的目标事件为 0。无需重复相同被动查询。P0G4 仍只有合成恢复测试，未执行审计策略修改或真实恢复。

### 当前授权边界

[Writer 分支对象编译请求](A750P0-V3-WRITER-COMPILE-ONLY-REVIEW-REQUEST-2026-11-03.md) 已获用户明确授权并执行完成，历史原始哈希和范围保留。该授权仅覆盖云端 MSVC `/c` 及必要修正复验，不包括链接、运行、HOST/Guest 操作、真实回环流量、WFP 写入或审计修改。新工作流保留仓库原始编译阻挡，只操作带有本次运行所有权标记的临时目录。

A732 `authorization.state=NOT_GRANTED`，生产 **NO_GO**。宿主机、Guest、WFP、防火墙、Clash/Mihomo、WSL、VM 网络及审计策略均未改变，PR 保持 Draft。下方旧阶段记录仅代表当时状态，不是重跑旧命令的指令。

---
## A.7.50O31 实测完成：差异已定位到会话元数据与采集时间

实际执行结果：两份 WFP 状态快照均为 1,782,883 字节，原始 SHA-256 不同，但结构 SHA-256 相同 `BCCE78889F7A88DF80747D432CBB0849D2E7BDCEFA3962C7E178B800019C7D10`，元素总数均为 37,201；集合计数相同（filters 498、providers 13、providercontexts 335、layers 99、callouts 90、sublayers 22）。路径级差异仅为 `wfpstate/sessions/item/processid`、`wfpstate/sessions/item/sessionkey` 和 `wfpstate/timestamp`，各有 2 个变化出现；属性值路径变化为 0。`netevents` 选项指纹保持一致，Guest 物理网卡=0，原失败证据保留，最终宿主机隔离复核通过，未写入 WFP 或进行网络探测。

历史故障：O32 因根路径识别漏掉嵌套 filters/callouts 集合（误得 0/0 而非 498/90）触发计数门禁并中止。O321 随后实际通过，六类集合计数均匹配，规范化对象内容哈希多重集全部零差异。详见 [O321 实测记录](A750O321-POLICY-OBJECT-DIFF-RECOVERY-2026-10-29.md)。该结果只证明两份快照的策略对象内容一致，不证明真实流量行为或生产防泄漏。

授权仍 `NOT_GRANTED`，生产 NO-GO。

---
## 历史记录：A.7.50O2 快照采集完成；旧计数逻辑中止

实际 A.7.50O2 生成了两份各 1,782,883 字节的 WFP 状态快照，SHA-256 分别为 `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579` 与 `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`。两者不同；XML Fragment 扫描成功，但原计数器寻找字面 `<filter>` 等元素导致所有对象计数为 0，不能据此认定 WFP 状态为空。`netevents` 选项指纹前后相同，Host/Guest 隔离复核通过，没有 WFP 写入或网络探测。

历史阶段记录：A.7.50O3、O31、O321 均已实际完成；O31 将原始哈希差异定位到会话元数据与采集时间，O321 进一步证明六类策略对象内容多重集一致。O322 随后生成可复用聚合摘要；当前下一步为 P0G1 只读 GUID 冲突预检及 P0 范围/schema 审查。授权仍 `NOT_GRANTED`，生产 NO-GO。

---

历史故障记录：原 A.7.50O 因多根 XML 解析失败，原目录已保留；A.7.50O2 随后生成两份快照并通过最终隔离复核。O3/O31 完成差异分析，O32 的嵌套集合计数故障已由 O321 修正并实测通过。O322 此后已实际通过；最新操作入口见顶部 P0G1 计划，不重跑旧脚本、不运行 writer，生产继续 NO-GO。

---
## 历史记录：A.7.50O2 XML Fragment 修正版（已执行，旧计数逻辑导致整体验收中止）

原 A.7.50O 实际运行已通过宿主机预检，但 `XmlDocument.Load` 因 WFP 状态文件含多个根元素而失败；第二份快照和最终宿主机复核未完成。原 Guest 证据目录必须保留，不能重跑旧脚本。

A.7.50O2 已执行并保留两份快照；对象计数逻辑导致整体验收中止。后续 O3/O31、O321 和 O322 已完成实际分析；早期 [A.7.50O32](A750O32-POLICY-OBJECT-MULTISET-DIFF-PREPARED-2026-10-29.md) 故障已由后续记录闭环，不重跑 O2。授权仍 `NOT_GRANTED`，生产 NO-GO。
## 2026-10-29 A.7.50M 实测通过：两个合成程序的 WFP AppID 指纹不同

用户实际 PowerShell Direct 输出确认：目标 Probe AppID SHA-256 `B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802`（184 字节），独立非目标 Probe AppID SHA-256 `8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2`（196 字节），`A750M_TWO_WFP_APPID_HASHES_DISTINCT_VERIFIED=True`。Guest 物理网卡为 0，未执行 WFP 过滤器枚举、写入或网络探测，Host/Guest 隔离复核通过。

完整证据：[A.7.50M 实测记录](A750M-READONLY-DUAL-APPID-FINGERPRINT-PREPARED-2026-10-29.md)。AppID 区分通过仍不是 RuleActive 时的非目标放行证据；`authorization.state=NOT_GRANTED`，生产 NO-GO。

---

## A.7.50M 已实测 PASS：两个合成程序的 WFP AppID 指纹不同

实际只读 `FwpmGetAppIdFromFileName0` 核验已通过：目标 AppID SHA-256 `B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802`（184 字节）；非目标 AppID SHA-256 `8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2`（196 字节）。Guest 物理网卡=0，未执行 WFP filter 枚举/写入或网络探测，Host/Guest 隔离复核通过。

详情见 [A.7.50M 实测记录](A750M-READONLY-DUAL-APPID-FINGERPRINT-PREPARED-2026-10-29.md)。此项只证明两个合成路径对应不同 AppID，不代表 WFP 规则运行时有效。`authorization.state=NOT_GRANTED`，生产 NO-GO。

---
## 2026-10-29 A.7.50L 已实际执行：独立非目标合成程序 L1 基线 5/5 PASS

**用户实际 HOST 管理员 PowerShell 回传**表明 A.7.50L 在新建零网卡可丢弃 Guest 成功：独立非目标 C++ 程序 MSVC 编译退出码 `0`，`A750L_NO_WFP_IMPORTS_IN_NON_TARGET_BINARY=True`，程序 SHA-256 `E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE`（289792 字节），与原目标 Probe `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF` 分开。TCP4 7898/7899、UDP4 7898、TCP6 7898、UDP6 7898 五个 `127.0.0.1` / `::1` 固定案例均 `EXIT=0;SUCCESS=True`，脚本退出码 `0`，测试监听器结束且端口释放 `A750L_TEST_PORTS_STILL_BOUND=0`；Guest 物理网卡=0，HOST 后置 VM/原实验机/检查点隔离复核通过。

这是**没有新实验 WFP 规则的独立非目标 L1 baseline**，并非 WFP RuleActive 时非目标放行、filter/事件归因、故障恢复或生产防泄漏证据。完整证据见 [A.7.50L 实测记录](A750L-NONTARGET-LOOPBACK-L1-SCOPE-AND-EVIDENCE-2026-10-29.md)。本次授权范围只包括合成回环基线；`a732_wfp_guest_approval_manifest.json` 的 `authorization.state=NOT_GRANTED` 未变，WFP writer / `--lab-apply` 未执行，生产 **NO-GO**。后续保留的 A.7.50L `PREPARED_NOT_RUN` 文本只是历史准备记录。

---
## 2026-10-29 A.7.50L 新增范围：独立非目标程序本地回环 L1（脚本已准备，未运行）

用户已明确允许在新建零网卡 Guest 内执行**另一份独立非目标合成程序**的固定本机回环 TCP/UDP 基线，不允许 WFP writer、动态规则写入、真实 Claude/Clash/WSL 或 HOST 网络变更。已完成 [A.7.50L 实施卡及固定哈希入口](A750L-NONTARGET-LOOPBACK-L1-SCOPE-AND-EVIDENCE-2026-10-29.md)、独立源码和受限 HOST/GUEST 脚本的仓库静态审查；**截至目前只提交 GitHub，尚未编译或在 Windows Guest 运行 A.7.50L，5/5 结果仍未知**。此前 A.7.50H 目标 Probe 5/5 通过、A.7.50I/I2 只读 WFP 计数及隔离补验通过，不代表这次独立非目标程序已经通过。

本阶段不更改 A.7.32 授权清单。生产状态继续 NO-GO。

---
## A.7.50J 后续门禁审查（只读文档）

A.7.50I/I2 的 Guest 只读枚举与 Host/Guest 事后隔离验收已经 PASS；后续的 [A.7.50J 审查](A750J-WFP-READONLY-MILESTONE-AND-GATE-DESIGN-REVIEW-2026-10-29.md) 发现现有门禁要求把部分实验后证据放进实验前检查，并记录候选源码与审批对象标识的尚未解决差异。该项仅为仓库静态审查，没有新的 Guest 命令，也没有 WFP filter 写入许可；`authorization.state=NOT_GRANTED`，生产 NO-GO。

---
## 2026-10-29 A.7.50I2 最终闭环：零网卡 Guest WFP 只读盘点 + HOST 验收 PASS

**实际用户回传**：A.7.50I2 原有只读产物的补验已全部 PASS。`A750I2_HOST_INITIAL_GUARD_PASSED=True`、`A750I2_FINAL_HOST_AND_GUEST_ISOLATION_VERIFIED=True`、`A750I2_EXISTING_READONLY_BUILD_ARTIFACTS_VERIFIED=True`、`A750I2_ENUMERATOR_NOT_REEXECUTED=True`、`A750I2_WFP_WRITER_NOT_RUN=True`、`A750I2_PRODUCTION_NO_GO=True`。Guest Windows build `26300`、零物理网卡、原实验机 Off、原 checkpoint 和基线未改变；枚举程序已退出，进程残留数为 0。源文件 SHA-256 `1167E295A2731DDA7FF7419148571B94E6E2F249511829161F26EE8785ABB57B`，原编译的只读 EXE SHA-256 `2E66ED1522CDEB3D51932E6F9A06CFAD322CC5E2111C6B50962028FBA34E43DE`，284,160 字节，六个允许的 WFP 读/引擎生命周期导入验证通过，无 writer 编译标志。

这给先前 A.7.50I 的成功枚举补齐了**事后 Host/Guest 隔离核验**，没有重跑 WFP 枚举。可信的访问权限内 WFP ALE 统计为 V4 **50**（BLOCK 8 / PERMIT 40 / OTHER 2）、V6 **74**（BLOCK 8 / PERMIT 64 / OTHER 2）。它们只是当时可读过滤器的分类快照，**不是** WFP 阻断成功、Filter ID/事件归因、全局状态 before/after hash、真实代理防直连或生产防护证据。[完整 A.7.50I + I2 实测记录](A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md)。

**WFP writer / `--lab-apply` 继续 NOT_GRANTED / NOT_RUN；A.7.32 Gate 不修改授权字段，生产 NO-GO。** 此处后面的早期 `A750I2 POSTCHECK_PENDING` 文字为保留的历史现场，不代表当前状态。旧 A.7.50I 全量安装/编译/枚举命令不可重复运行。

---
## 2026-10-29 A.7.50I 最新实测：WFP 两层只读枚举 PASS，最终 HOST 复核待补

用户的实际 Host/Guest PowerShell Direct 输出证明：`A750I_COMPILE_EXIT_CODE=0`、`A750I_ONLY_SIX_WFP_READONLY_IMPORTS_VERIFIED=True`、`A750I_ENUM_EXIT_CODE=0`；只读枚举得到 `ALE_AUTH_CONNECT_V4` 可读过滤器 **50**（BLOCK 8 / PERMIT 40 / OTHER 2），`ALE_AUTH_CONNECT_V6` **74**（BLOCK 8 / PERMIT 64 / OTHER 2），合计跨两层 **124**。已生成的只读枚举程序 SHA256 为 `2E66ED1522CDEB3D51932E6F9A06CFAD322CC5E2111C6B50962028FBA34E43DE`，Guest 物理网卡数为零。

原 HOST 执行入口在读取 Guest 返回数据时把编译器输出的源码文件名与 PSCustomObject 合成了数组，`Set-StrictMode` 下访问 `$result.CompilerExitCode` 产生 `PropertyNotFoundStrict`；因此**最终 HOST 隔离后置检查没有执行，整阶段仍需补验**。已修正仓库中的数组处理，并另行准备 [A.7.50I2 现有产物与隔离只读补验](A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md)：它不重新编译、不运行枚举程序、不修改 WFP。**不要重新执行 A.7.50I**，因其 HOST/Guest 暂存目录已建立，先执行单独补验即可。

以上统计仅是当时账号有权读取的两层 WFP filter 的动作分类快照；**不是**真实过滤器阻断归因、变化前后全量 WFP 哈希、生产防直连证据或 WFP writer 授权。A.7.32 授权仍 `NOT_GRANTED`，生产仍 `NO-GO`。下文较早 `A750I NOT_RUN`/仅准备的文字属于历史状态。

---
## A.7.50I 下一步：仅 WFP 读取盘点（已准备，未执行）

在 **A.7.50H 五项仅回环 L1 真实测试 5/5 PASS** 之后，新增 [A.7.50I 只读 WFP ALE 层盘点前置包](A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md)。当前只在 GitHub 编写了固定哈希的 C++ read-only 过滤器枚举程序及 HOST PowerShell Direct 守卫，不曾在新 Guest 编译或运行。其预期只读取 `ALE_AUTH_CONNECT_V4/V6` 的可枚举 filter 数量及 BLOCK/PERMIT/OTHER 分类计数，**不打印 AppID、Filter ID、路径或网络数据，不调用任何 WFP 写入 API**。编译产物需先经 `dumpbin` 检查 6 个精确允许的只读 `Fwpm*` 导入，使用严格 VM UUID/零网卡/原实验机不变门禁。

**A.7.50I 仍是 NOT_RUN，必须由宿主机本地管理员执行特定审核命令才能取得结果；不等于 WFP filter 写入授权。** A.7.32 的 `authorization.state=NOT_GRANTED`、生产 `NO-GO` 均未改变。出现任何失败一律先诊断、不盲重试。

---
## 2026-10-29 最新进展：A.7.50H Guest 零网卡回环 L1 5/5 实测 PASS

**用户实际执行**固定 GitHub blob+SHA-256 的 A.7.50H HOST/Guest 脚本，准确新 Guest `CNG-A7-Disposable-Offline-20261028` 的只读身份、VM 网络与检查点预检通过。测试期间启动的合成服务仅绑定 `127.0.0.1` 与 `::1`，编译于 A.7.50F 的哈希固定 Probe 在五个预设案例均返回 `EXIT=0;SUCCESS=True`：IPv4 TCP 7898、IPv4 TCP 7899、IPv4 UDP 7898、IPv6 TCP 7898、IPv6 UDP 7898。Guest 脚本退出码 `0`，`A750H_TEST_SERVER_STOPPED=True`、`A750H_TEST_PORTS_STILL_BOUND=0`；Guest 物理网卡数 `0`，HOST 再次验证零网卡 VM、基线检查点和原实验机不变。运行与回滚证据见 [A.7.50H 真实验收结果](A750H-LOOPBACK-ONLY-L1-BASELINE-SCOPE-PREPARED-2026-10-29.md)。

**结论严格限定为 L1 回环基线通信和临时测试监听器清理成功**，不是 Filter ID/Layer ID、WFP classify/drop、真实代理上游、IPv6 非回环、DIRECT 防泄漏、故障恢复或生产防护的证据。测试脚本未调用 WFP writer；但这次没有独立的 WFP before/after 过滤器状态快照，不应将没有修改动作等同于全球 WFP 状态完整证明。完整 WFP writer、`--lab-apply` 和其他网络/宿主机变更仍然 **NOT APPROVED**；A.7.32 `authorization.state=NOT_GRANTED`，生产 **NO-GO**。

以下旧版内容保留历史原貌；凡其中记载 A.7.50H `NOT_RUN`、尚未 Windows 编译或还应运行旧 BUILD 脚本的语句，均已由本最新实测状态取代。

---
## 2026-10-29 A.7.50F 已验证状态（优先于下方历史文档）

已在**新建零网卡** Hyper-V Guest `CNG-A7-Disposable-Offline-20261028`（VM UUID `4fd64c9b-5e10-401a-a834-d3996200e315`）中，完成官方 MSVC 14.44.35207 / Windows SDK 10.0.26100.0 离线安装、编译器冒烟测试、GitHub 私有仓库中三个固定源码文件经 PowerShell Direct 的 SHA-256 校验传输，以及**默认只读** C++ 构建与 dry-run。实际回传标记：`A750_COMPILER_EXIT_CODE=0`、`A750_DEFAULT_DRYRUN_PASSED=True`、`A750_PROBE_HELP_ONLY_PASSED=True`、`A750F_BUILD_EXIT_CODE=0`、`A750F_PINNED_READONLY_BUILD_VERIFIED=True`。构建过程中没有定义 WFP 写入宏、没有生成 writer `.obj`，也未运行 `--lab-apply`；Guest 与宿主机验证的 VM 网络适配器均为 0，原 `CNG-WFP-Lab` 与基线检查点不变。

实际 Guest 产物 SHA-256：只读 `CNG-WfpLab-READONLY.exe` 为 `0521E54C01251C91BB7A77C1DE7582FFB448A5E004702DF4B6FCF3243B0A686A`；回环 `CNG-LabProbe.exe` 为 `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`。Probe 只运行了 `--help`，没有执行连接测试。**没有在这个新 Guest 中实际添加、读取、命中过或撤销 WFP filter；当前编译与 dry-run PASS 不构成真实拦截验证、生产许可或防直连证明。生产仍为 NO-GO。**

权威最新证据：[A.7.50 完整实测记录](A750-ZERO-NIC-MSVC-SMOKE-AND-READONLY-SOURCE-BUILD-2026-10-29.md)；新只读构建入口：[`A750-READONLY-COMPILE-DRYRUN-VM-ONLY.ps1`](wfp_lab/A750-READONLY-COMPILE-DRYRUN-VM-ONLY.ps1)。**禁止按下方历史命令直接运行 `BUILD-AND-DRYRUN-VM-ONLY.ps1`**：旧脚本包含未经本阶段批准的 WFP writer 对象编译分支，且与目前源码的双重编译标志不一致。下一项涉及任何 WFP filter 写入或 `--lab-apply` 时，必须另行完成 Scope/Rollback/Evidence 审查并取得本次明确授权；此记录不能自动授权。

---
# Claude Network Guard v3.1.4 — Windows 编译准备 / 严格离线审查版

**优先阅读**：`RELEASE_NOTES_v3.1.4.md`、`WINDOWS_VM_BUILD_CHECKLIST.md`。

本版源于 v3.1.2，专门解决“源码结构看似正确但实际过滤条件不符合设计”的离线测试盲区，并把可执行构建与 WFP 写入 API 验证分离。

- 默认编译的 `CNG-WfpLab.exe` **没有编译 WFP 写入路径**。即使传入 `--lab-apply` 也会返回 `APPLY_DISABLED_IN_BUILD`，不会打开 WFP 引擎。
- 只有加上 `CNG_ENABLE_LAB_APPLY` 的单独 **.obj 对象编译** 才包含 WFP 写入源码，仅用来验证将来与 Windows SDK/MSVC 的兼容性；**不会链接成可执行文件，也不会运行**。
- 新增严格的 C++ 替身 API 检查，验证每一条过滤器的 App ID、层、子层、匹配类型、地址、端口、协议和 BLOCK 动作。
- 新增 7 种有意写错的过滤条件（变异测试），要求模拟器拒绝规则并回滚事务。
- 整体 **97 项离线测试通过**（含新增硬阻止标志和临时目录一致性检查），仍然**没有** Windows SDK/MSVC 原生编译或 Windows WFP 拦截证据。

**本项目不是已部署的 Kill Switch，不是 Claude、Clash、Codex 的配置程序。** 不要在当前远控宿主机、现有 Windows11-Dev 或 Claude Code 终端执行测试二进制。Windows 编译验证只能在新建的隔离测试虚拟机内进行。本版还显式将过滤器 flags 设为 0，避免设置 `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` 使 BLOCK 变成可覆盖的 soft block；构建脚本使用与 C++ `GetTempPathW` 对应的系统临时目录 API，避免 `%TEMP%` 与 `%TMP%` 不一致导致目标路径错位。当前无需用户操作。

## 离线 Linux 测试（不需要网络）

```bash
python3 -m unittest discover -p 'test_*.py' -v
```

注意 `offline_wfp_mock/` 中的 `fwpmu.h`、`windows.h` 是**自编的极小替身**，并不是微软 SDK。GNU/Clang 通过只能验证模拟控制流程，不验证真实 Windows 头文件、ABI、编译或拦截。

## Windows 隔离实验室编译（未来任务，不要在宿主机执行）

独立隔离 Windows VM 中需 Visual Studio C++ Build Tools、Windows SDK 和 Developer PowerShell。包内 `wfp_lab/BUILD-AND-DRYRUN-VM-ONLY.ps1` 自动检查虚拟机身份后：

1. 编译只能 dry-run 的 `CNG-WfpLab.exe`；
2. 把 WFP 写入路径编译为 `CNG-WfpApi-CompileOnly.obj` **但不链接也不执行**；
3. 编译仅支持回环目标的 `CNG-LabProbe.exe`；
4. 仅执行默认 dry-run，记录哈希和 `BUILD_AND_DRYRUN_COMPLETE`。

该脚本不调用 `--lab-apply`、不修改 Windows 防火墙或 WFP 规则；编译失败时不得宣称成功。虚拟机身份检测不是隔离证明，实际 VM 还应与生产网络隔离。

---

## 旧版材料

以下保留历史说明以供审计，不代表当前安全状态。

# 历史版本：v3.1.2（仅离线审查与模拟）

请**先阅读 `RELEASE_NOTES_v3.1.2.md`**。新增 C++ Linux 模拟测试仅验证本地控制流程，绝不能当作 Windows 原生编译或 WFP 拦截已成功。**不要在现用宿主机、Claude Code 终端或 Windows11-Dev 中运行实验程序。**

---

# v3.1.1 离线源码审查与虚拟机构建准备版

**本压缩包包含 v3.1 的历史说明。最新修复与真实验证范围请先阅读 `REVIEW_v3.1.1.md`。**

# Claude Network Guard v3.1 — WFP 实验室原型源码

> **状态：Windows 原生源码原型 + 离线模型检查；不是成品，不可在现用宿主机执行。**

此包是 v3.0 离线设计的增量版本。内含 Windows WFP C++ 用户态实验代码，但**尚未在 Windows 编译或集成测试**。在当前 Linux 容器中运行的只是 Python 逻辑/静态断言，不能将结果描述为 WFP 真正拦截成功。

## 主要内容

- `DESIGN.md`：上一版架构/边界。
- `policy_sim.py`、`test_policy_sim.py`：上一版 21 项纯逻辑测试。
- `wfp_plan.py`、`test_wfp_plan.py`：v3.1 的四条 WFP 过滤器条件模型与源码安全检查。
- `wfp_lab/CNG-WfpLab.cpp`：**只有在显式启用实验模式时**才会调用 `FwpmEngineOpen0`、`FwpmGetAppIdFromFileName0`、`FwpmSubLayerAdd0`、`FwpmFilterAdd0`。
- `wfp_lab/CNG-LabProbe.cpp`：独立的 TCP 数字 IP 测试客户端，不访问 Claude 账号。
- `wfp_lab/BUILD-LAB-ONLY.ps1`：仅编译，不运行实验程序。
- `wfp_lab/VM_TEST_PLAN.md`：隔离虚拟机测试步骤、需要取得的证据和失败恢复策略。

## 四条拟测试的临时 Block 过滤器

1. `ALE_AUTH_CONNECT_V4`：测试 EXE + 目标 IPv4 != `127.0.0.1` → BLOCK。
2. `ALE_AUTH_CONNECT_V4`：测试 EXE + 目标端口 != `7898` → BLOCK。
3. `ALE_AUTH_CONNECT_V4`：测试 EXE + 协议 != TCP → BLOCK。
4. `ALE_AUTH_CONNECT_V6`：测试 EXE 全部 IPv6 → BLOCK。

以上都是**阻止规则**，没有另加 Allow 例外。其设计目标是在系统原有允许出站策略下，只为测试 EXE 留下 IPv4/TCP `127.0.0.1:7898` 这一种可能出口。原型使用独立动态会话及动态子层，没有创建任何持久化过滤器；进程结束或调用 `FwpmEngineClose0` 后由 BFE 删除此会话创建的对象。

**警告：** 其他 WFP 子层、已有安全策略、旧连接和重授权会影响 `NO_BLOCK_RULE_MATCH` 后的实际行为。[Windows TCP 与 UDP 回环对照](A750P0-IPV4-MAPPED-LOOPBACK-CAUSAL-RESULT-2026-11-06.md)分别记录了 IPv4-mapped IPv6 的 Winsock 地址族与 WFP 分类结果。其他路径见 [A7 隔离验证矩阵](A7-ISOLATED-VALIDATION-PLAN-2026-10-27.md)。

## 安全保护

- **不接受任意程序路径。** 只允许 `%TEMP%\CNG-Lab\CNG-LabProbe.exe`，不加载 Claude.exe、Cowork、Codex、Git、WSL 等路径。
- 默认运行方式只打印 dry-run 计划。
- 即使提供实验参数，也会通过只读 SMBIOS 标识检查是否为常见虚拟机；未识别则拒绝。此外仍要求独立实验 VM 环境变量确认及人工输入确认短语。检测到虚拟机并不等于证明与宿主机完全隔离。
- 临时会话时长 25 秒，无内核驱动、无系统全局默认出站更改。
- 不读取 Anthropic 账号、Token、Claude 配置或代理节点凭证。
- **不要在你目前远程控制的 Windows 宿主机上运行 `--lab-apply`；不要在 Claude Code 内执行这些文件。**

## 目前的验收边界

本次完成：原有 21 项 Python 测试 + 新增 Python 规则模型及源代码静态检查。

本次未完成：Windows SDK/MSVC 实机编译、真正的 WFP 过滤器安装/删除、Windows 网络隔离集成验收、Claude 实际防直连验证、代理故障测试。真实编译和运行如报错，不要在生产环境修补，先在隔离 VM 中定位。

## 权威参考

- Microsoft WFP dynamic session: https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0
- Engine lifecycle: https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0
- App ID: https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0
- Filtering conditions: https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer
- Filter condition types: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filtering-condition-data-types
- Filter arbitration: https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration
