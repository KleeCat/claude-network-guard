# 已提交过滤器后终止 Parent V1：首次实际结果

2026-11-05 07:41（UTC+8）的准确零网卡Guest单次样本得到 `EXPECTED_PARENT_DEATH_CLEANUP_SAMPLE`，原生入口退出3。Parent完成提交、完整回读、独立midpoint六键Present及四ID一致后，只用一次CAS放行Worker；Worker发布acknowledge与park后固定Sleep45000，不合作检查父级。Outer一次终止准确held Parent96，随后从held句柄实际观察Supervisor0、Worker0，自己仍持有的不同observer Job实际active0，新的Outer final reader观察六键缺席。独立Sentinel在故障前、observer Job空后及final后均存活，再private stop一次、exit0、own Job active0。

Supervisor/Worker实际退出0均原样保留。原生Shared在前后仍为Pending0、worker-exit元数据259，没有改写成Deadline、WorkerError、普通成功或VerifiedDelivery。被终止Parent独自拥有的tested fault rescue Job没有向Outer保留句柄，其死亡后的active明确不可查询；实际observer Job0不能替代这个未知状态。独占KILL_ON_CLOSE因果、普通成功及所有宽泛证明字段仍为false。

## 固定输入、云端审核与准确Guest构建017

[源码准备记录](A750P0-COMMITTED-PARENT-DEATH-V1-SOURCE-PREPARATION-2026-11-04.md)保留CI123至127的具体失败和修正。[CI #128](https://github.com/KleeCat/claude-network-guard/actions/runs/41874092544)在`bef269d`上全12项成功：Linux353/128/596项、Parent WinPS5.1/PS7驱动各347项、纯构造fixture2387项通过。三个MSVC输出完成源码、COFF、PE导入和固定栈帧审核后，只运行纯fixture；Writer与默认只读image未在云端执行，拥有产物删除成功。

- Build nonce：`2a87aad2d13e4849ab9278a731846b30`。
- 18生产源码、22文本输入；旧13文件及committed-worker-exit两份helper逐字不变。
- 生产清单SHA-256：`350B0500AC943578077D685A60D98CE518AFDB005C3E7164AC3F4C76E01A7988`。
- Guest driver：`BC861C4760C1755C96C749DA6D24C99B2A2F94F6834ACE037017CB02404BCB15`。
- Request：`FC5EB93F61767CE43BA99D6E35A03FFD65E4CAE59C775E2E60F917ED4AA8F923`。
- 准确Guest EXE：`D3BDE2B6E173BEE326A447733947C7DAF6D359C0627F9A400DC8E6A3BAE5FF48`。
- 准确Guest COFF：`EACB978FBF304DA4E9AD9F390FAB6C793F498C91DD24FD08BC14E528F6442AE7`。
- Guest报告的持久build result：56026字节，`F07DB2CFE2853C1ED3A6EC75839830553549B67DBB00C1CAD61E9D3DF393D7BE`。

用户在Windows本机输入新会话凭据后，017仅排队一次，07:37:38正常结束。候选入口未在构建动作执行，VM正常Off、0NIC、原磁盘/checkpoint一致，六项内存设置还原，无主错误、清理错误或应急关机。HOST data-only reviewer重新核对实际导出COFF、PE、DLL导入和固定帧；准确静态receipt SHA-256为`F4B5300ABFEFD0DAEAC22F2DC0F8637B6D195BED11C7AC9A7331FC128950487E`。

准确Guest制品的16个具名必需unwind锚点与两个新角色helper全部通过。snapshot固定帧40字节，最大本地路径199080、Worker198680、Outer141224、Parent141576、sentinel dispatch132088字节；保守嵌套Outer final reader140704、Parent initial/midpoint141056字节。最大值加131072未建模余量低于原1048576 reserve，没有提高`/STACK`，不据此声称完整运行栈上界。旧工具及AppID只保留固定绑定元数据，本入口没有运行Probe、listener或endpoint工具。

## 单次执行018、身份与存在性

Execution nonce为`d8fcc9f9a8af44cca2171bc400199d63`。实际018包装器的action SHA-256为`A51F6F8668453554718B15812CB530D5B146BAF3AF4B39BB50EDC1FC2F5D53EF`，operation为`C79B36D783F8B0CE1BE218430E42F8995B9D8684E79D2F58BB1AC5AC63B38FF8`。独立74项具体包装器核对及Windows Parser的6项恢复、4项畸形返回检查通过后，仅排队一次，无自动重试。Guest native 180秒、HOST300秒、两份raw各2MiB/总4MiB及unknown-containment应急处理保留，未将软件等待称作OS硬期限。

Guest前后guard分别为07:41:36.0260347与07:41:37.9877485，均为准确DESKTOP-PKUS0NG、build26300、SID、管理员、Microsoft Virtual Machine、China Standard Time及0 physical NIC。cmd容器PID3768、创建FILETIME134383092974513078，退出3、ContainmentVerified=true、TimedOut=false；它与原生Outer3748和被测Parent2020身份分别记录。

| 角色/观察树 | Parent PID / 创建FILETIME | Supervisor PID / 创建FILETIME | Worker PID / 创建FILETIME | 结果 |
| --- | --- | --- | --- | --- |
| initial reader | 2020 / 134383092976934976 | 3952 / 134383092977084407 | 3968 / 134383092977177477 | 六键Absent，正常reader交付 |
| fault | 2020 / 134383092976934976 | 2704 / 134383092977374010 | 532 / 134383092977468323 | held Parent96、Supervisor0、Worker0 |
| midpoint reader | 2020 / 134383092976934976 | 1340 / 134383092977695174 | 2656 / 134383092977797048 | 六键Present，四ID一致 |
| final reader | 3748 / 134383092976414075 | 2824 / 134383092978141078 | 1060 / 134383092978230414 | 新Outer reader六键Absent |

Outer实际身份为3748 / 134383092976414075，held被测Parent为2020 / 134383092976934976；final reader的parent等于活着的Outer，与死亡Parent不同。规范六键为A75032207A324D008000000000000001/02/11/12/13/14，安装filter IDs67499、67500、67501、67502与完整回读及独立midpoint一致。initial/final的准确not-found结果、midpoint成功查询、四树held身份、镜像、API及收尾字段均完整保留。

## 实际故障调用、两个Job范围与Sentinel

| 时点 | GetTickCount64 | 相对Supervisor起点 |
| --- | ---: | ---: |
| 被测Parent fault起点 | 45468 | -16ms |
| Supervisor / Shared起点 | 45484 | 0ms |
| 唯一CAS release | 45531 | 47ms |
| Worker acknowledge / park | 45546 | 62ms |
| kill before / called / returned | 45546 | 62ms |
| held三进程退出、Outer observer Job0 | 45546 | 62ms |
| 新final查询完成、Sentinel正常停止与收净 | 45578 | 94ms |

kill count1、请求exit96、API成功/error0。调用前、紧邻调用与返回均保留29938ms原Supervisor预算，满足至少5000ms；独立Outer在注入时也满足30秒收尾预留。三个UTC FILETIME分别134383092978096113、134383092978096162、134383092978097554。called至returned为0.1392ms，called至final查询完成为单调32ms/UTC30.2599ms。Outer整个样本45421至45578为157ms；这些只是本次采样间隔。

Parent在发布前实际核对被测rescue Job中的Supervisor/Worker active2及成员关系。Outer从确切Parent拉取两个受限、不可继承的后代进程句柄，另一次本地只读Sentinel复制单独计数；所有句柄继承白名单和源码生命周期均不向Outer提供tested Job handle。Outer实际查询自己的不同observer Job，注入前active3，held三进程退出后active0，始终持有到空。Parent死亡后的tested Job则明确为`empty_query_attempted=false`、`active_available=false`、`active_processes=4294967295`、`OWNER_TERMINATED_NO_RETAINED_HANDLE`；源码所有权前提与实际Job查询分别记录，独占清理因果证明保持false。

Sentinel实际PID2600、创建FILETIME134383092976829758，wait-parent为Outer3748；自己的Job cookie480、private stop484，与observer Job460不同。Parent在故障前从只读held Sentinel句柄实际查询它不属于tested Job；Outer在故障前及自己的observer Job空时分别查询Sentinel不属于observer Job460，final后再复核准确身份、镜像与存活。随后只对private event484 SetEvent一次，held Sentinel exit0、own Job active0，无应急清理或提前关闭Job。后两次observer成员查询没有被称为死亡后的tested Job成员查询。

fault路径没有显式close WFP会话、Probe/listener/Security查询、Outer TerminateJobObject救援或提前关闭observer Job。所建立的是这个固定Parent终止样本的后代退出、不同observer Job空、独立六键缺席和此Sentinel存活。

## 外围恢复、原始数据与独立复算

07:41:40.5978783外围正常结束，primary=null、cleanup=[]、EmergencyVmOff=false、OriginalMemoryRestored=true、AutomaticRetry=false。准确VM Off、0NIC、磁盘/checkpoint一致，Startup4294967296、Minimum536870912、Maximum1099511627776、DynamicMemoryEnabled=false、Buffer20、Priority50六项恢复。HOST没有执行导出的Windows images，没有改变HOST网络、审计或Clash。

- stdout：76881字节，`116026E4E8F4C94939D473F47EC7E755A13BFDC56FC6D4E8141D5987849458F6`。
- stderr：0字节，`E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`。
- HOST返回JSON：115372字节，`FEAD39B70C847203DF114D46776DB1FD69C97D54C7E297A3A21517C54ADBEE68`。
- Guest报告的持久result：114742字节，`E03D051AF064BE1BA618BFE41915346B32D274DC53A345061D50221AA5191E04`；未独立重新取回Guest持久文件原字节，保持报告身份范围。

原文件与inline Base64、观察前后长度、SHA、total、nonpartial/nontruncated逐项一致。独立声明展开与实际serializer集合交叉核对后，从真实raw明确重建全部673个数值/Boolean/枚举Evidence叶字段及24条规范GUID的384字节，共1057个显式Evidence叶字段；20个Assessment字段与portable Assess重新计算一致，没有用Good fixture或未打印默认值替代。695条FIELD记录还包括两个本地duplicate API字段，缺失、重复、额外字段和非法范围均拒绝。

严格GCC重放接受实际样本，19项有意义的突变拒绝，覆盖超预算返回、多次kill、observer未查/非空、伪造tested Job可查询或active0、保留Job handle、合作Worker、错误Sentinel及final残留等；六组任意held Supervisor/Worker DWORD退出变体仍可接受。主代理再次严格编译并执行该纯重放，通过相同判断。安装成功API状态仍来自冻结安装函数正常返回的成功蕴含，没有增加失败API逐项插桩。

本结果不证明任意无关进程安全、事件PID/进程创建归因、OS硬期限、完整运行栈、独占KILL_ON_CLOSE因果或持续生产防泄漏。生产NO_GO，PR保持Draft，main未合并；旧V4严格28/30及两项Target UDP10060失败保持原结论。
