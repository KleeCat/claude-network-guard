# 已提交过滤器后终止 Supervisor V1：源码准备

此入口准备一个有限的 Supervisor 异常退出清理样本。后续已取得[首次准确Guest实际结果](A750P0-COMMITTED-SUPERVISOR-DEATH-V1-FIRST-EXECUTION-RESULT-2026-11-04.md)：held Supervisor97/Worker0、原始Pending0、正常Job0、新final六键缺席，mandatory独立哨兵存活并正常停止；以下准备和首次CI失败按实际时序保留。[Worker exit29 实际样本](A750P0-COMMITTED-WORKER-EXIT-V1-FIRST-EXECUTION-RESULT-2026-11-04.md)与[Deadline V1 准备和内存预检记录](A750P0-COMMITTED-DEADLINE-V1-SOURCE-PREPARATION-2026-11-04.md)保留各自结论。

初始独立 reader 必须确认准确六键缺席。Worker 复用原安装函数，在动态会话中提交并完整回读六键及四个实际 filter ID；新的独立 reader 必须观察对应六键全部 Present、四 ID 一致。父级从实际持有句柄核对身份、创建 FILETIME、镜像、Job 和存活信息，再以唯一 CAS 放行。Worker 发布 acknowledge 和唯一 park mark，保留实际 context 起点及预算，然后固定 Sleep45000，期间不合作检查父级或 Supervisor 存活；若睡眠返回则 ExitProcess28，不能成为接受样本。

父级借用仍持有的真实 fault rescue Job 句柄，确认其中恰为 Supervisor 和 Worker，并对准确 held Supervisor 执行一次 TerminateProcess97。实际 parent/Shared.started 起点偏移最多5000ms，调用前、紧邻调用与调用返回的时间戳均必须距离 Supervisor 30000ms 截止至少5000ms。独立审查发现原先只检查调用前时间，调度延迟可能让晚到调用误判通过；新回归先复现此误判，再要求返回时间也满足预算。此闭区间约束仅用于样本准入，不构成 Windows 同步 API 的硬时限承诺。

fault 路径必须依次从 held handles 观察 Supervisor exit97、Worker 实际退出、正常 rescue Job active0，并在 parent 30000+10000ms 观察预算内收净。Shared.outcome 始终保留原始 Pending0，Shared.worker_exit 前后保持未回填元数据259；最终 Worker exit 从已等待到信号的 held handle 读取，保留任意实际 DWORD，包括0。不得把这条路径改写为 Deadline、WorkerError、普通成功或 VerifiedDelivery，不得使用 parent 应急 TerminateJobObject、Child destructor 兜底或提前关闭 Job 成就通过。随后新的独立 reader 必须确认准确六键缺席。

哨兵是本入口强制创建的真实同镜像进程，拥有父级单独创建并持有的 private Job、stop event 和 ready event。显式继承白名单只有 private stop、private ready、只读 parent 句柄，不含 WFP mapping、故障树句柄或 Job。终止前和 fault Job 清空后都必须从 held sentinel handle 实际查询它不属于该 fault Job，且一直存活；final reader 后重新核对身份、镜像和存活，再只用它自己的 stop event 正常结束，要求 exit0、自己的 Job active0、无应急清理。哨兵保留60000ms有限寿命，构造或收尾失败会使样本不被接受。

输出完整序列化 Evidence 所需安装、规范 GUID、四ID、六键 row kind/suffix、读 API、四树身份、双时钟、原始 Shared 状态、kill 调用及 mandatory sentinel 字段。安装成功 API 字段仍来自未改动安装函数正常返回的成功蕴含，没有增加失败 API 逐项插桩。出口3 / EXPECTED_SUPERVISOR_DEATH_CLEANUP_SAMPLE 仅表示这个固定样本接受；出口2 / SUPERVISOR_DEATH_CLEANUP_NOT_ESTABLISHED 保留失败或缺失证据。无 Probe、listener 或 Security 查询。

生产 include 闭包18文件：原13文件和 committed-worker-exit 核心/adapter 均不变，增加本例核心、Windows adapter 和入口；加纯 fixture 共19源码。完整清单摘要 E1647E668635836EE2E631815DCE07A4C1B4703A0D3F829F7A5B4C36055C2449，生产清单摘要4FB896C14832A82DFEFA10BBA917833E3DA48F9F7A9AC95D91A5AC8C679D81C3。Guest 输入22个文本文件，逐项固定18源码、原绑定头、两份PowerShell与request；复用原三工具身份，不构建或运行工具。因复用固定 held adapter，执行哈希环境变量仍为 CNG_COMMITTED_EXIT_EXE_SHA256。

新编译审核要求十个实际 MSVC unwind anchors，并单独计算 main、Worker、sentinel dispatch 根路径，以及 RunFault → fault hook → observe → 原 RunObserved 嵌套 reader 和 sentinel spawn。默认1MiB reserve与128KiB未建模余量固定。Writer 必须从 kernel DLL 导入终止、Job membership 和 sentinel event APIs；纯fixture 的 application COFF 禁止真实进程、事件、Job、网络及WFP调用，仅保留链接CRT额外加入的 kernel ExitProcess/TerminateProcess/GetCurrentProcess/GetCurrentProcessId 四项准确导入例外；四项在 application COFF 中仍全部禁止。新增第十一个 hosted Windows 作业，三个images均先静态审核，只有纯fixture可执行，拥有产物最终删除。

当前严格GCC、ASan/UBSan及泄漏检查、Linux1MiB栈检查各2382项通过；新编译审核46项、Guest制品审核48项构造测试通过，Windows PowerShell5.1纯Guest驱动347项通过。Linux三组Python分别353、128、472项通过。以上均未访问VM或执行本入口。单次BuildOnly动作013已准备但未排队，18源码/22文本文件全部经独立字节核对，完整wrapper独立审核无阻塞问题；Windows Parser及6项内存/启动恢复、4项malformed-return纯检查通过。真实hosted MSVC/PS7、准确Guest构建、独立制品复核及单次实际执行仍待证；准备工作不替代这些结果。用户释放内存后，先行Deadline动作011已单次排队，未自动重试。

所有宽泛证明字段保持false：普通成功、PID/事件归因、完整运行栈、OS硬截止、持续网络fail-closed、父进程死亡、生产防泄漏均未证明。生产NO_GO，PR保持Draft，main未合并。

## 首次 hosted 编译与CRT导入复核

[CI #121](https://github.com/KleeCat/claude-network-guard/actions/runs/41858202596)的新作业 WinPS5.1及PS7各347项通过，三个实际image均编译/链接成功；Writer实际COFF/PE/import和固定帧审核通过，最大202328字节，Worker198680，独立sentinel dispatch66392，嵌套midpoint145152；纯fixture固定帧42848，均保持默认1048576 reserve和131072未建模余量。

纯fixture尚未执行时，导入审核拦住实际MSVC CRT加入的GetCurrentProcessId（同一导入表还含GetCurrentProcess）。其application COFF真实API符号审核已通过；修正只允许这两项和既有ExitProcess/TerminateProcess四个准确名字从kernel32/kernelbase出现于链接后的PE，application COFF直接引用、import thunk、错误DLL及近似名字仍拒绝。新增回归后47项编译审核和48项制品审核共95项通过。此记录保留首次审核失败，不把它改写为完整CI通过；后续新提交仍须一次完整hosted验证。拥有产物正常删除。

## 修正后的完整hosted验证

[CI #122](https://github.com/KleeCat/claude-network-guard/actions/runs/41858945292)在ccc7350上十一个作业全部成功，首次失败仍保留在#121。Linux三组353/128/473项通过；Windows新增审核380项及另一组93项通过。新作业WinPS5.1和PS7各347项、实际三个MSVC输出的COFF/PE/import及固定帧审核通过，纯fixture2382项运行通过，Writer和默认只读image均未执行，拥有产物清理完成。Writer最大202328、Worker198680、sentinel dispatch66392、嵌套midpoint145152、initial/final140784、sentinel creation136016、纯fixture42848字节，各加131072余量低于默认1048576 reserve；完整运行栈仍未证明。准确Guest动作013在此之后单次排队，后续真实结果单独记录。

准确Guest构建013与执行014随后各单次完成，无主错误、清理错误、应急关机或自动重试，最终Off/0NIC、原磁盘/checkpoint一致、六项内存恢复。全部538数值/布尔字段及384规范GUID字节经独立portable Evidence重建通过，九项突变拒绝；具体held身份、双时钟、kill区间、真实哨兵及原始哈希见首次实际结果。
