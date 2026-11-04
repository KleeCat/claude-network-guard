# 已提交过滤器后终止 Supervisor V1：首次实际结果

2026-11-04 的准确 Guest 单次样本得到 EXPECTED_SUPERVISOR_DEATH_CLEANUP_SAMPLE，原生入口退出3。提交并完整回读后，独立 reader 确认六键及四个实际ID存在；父级唯一放行，Worker 发布 park 后固定 Sleep45000，父级一次 TerminateProcess97 终止准确 held Supervisor。随后实际观察 Supervisor97、held Worker0、正常 fault rescue Job active0，新的独立 reader 六键缺席。真实独立哨兵在终止前、fault Job 清空后和final后保持存活，再通过自己的private stop event正常退出0、自己的Job active0。

Worker的实际退出0完整保留。Shared.outcome前后都是原始Pending0，Shared.worker_exit前后都是未回填元数据259；本样本没有改写为Deadline、WorkerError、普通成功或VerifiedDelivery。Worker退出码不是本例的预设98，本例也不要求固定Worker退出码。

## 固定输入、hosted验证与准确构建

[源码准备记录](A750P0-COMMITTED-SUPERVISOR-DEATH-V1-SOURCE-PREPARATION-2026-11-04.md)保留独立审查发现并修复的调用前后预算缺口，以及首次[CI #121](https://github.com/KleeCat/claude-network-guard/actions/runs/41858202596)的CRT导入审核失败。修正后的[CI #122](https://github.com/KleeCat/claude-network-guard/actions/runs/41858945292)十一个作业全部成功：Linux353/128/473项，Windows380及93项审核；新Guest驱动WinPS5.1/7各347项，纯fixture2382项通过。三个实际MSVC images完成静态审核，只有纯fixture执行，拥有产物正常删除。

- Build nonce：e352ef7cf836468ba9ade6fe3ae2a41f。
- 18生产源码/22文本输入；旧13源码及committed-worker-exit两份helper均未修改。
- 生产清单：4FB896C14832A82DFEFA10BBA917833E3DA48F9F7A9AC95D91A5AC8C679D81C3。
- Guest driver：523EEFC8646C24B2CCB0111B307C36C1C861CB135D6EA9FC8C8D8A5088D48496。
- Request：55413692622BB3194A0CF12972E636A6017F8D04CB04938EB38AA6B7F0C965BF。
- 准确Guest EXE：51D2231C2A4F200BF60EA2B106BC33CC6DEE286D9EBADFD4BE344638381A8300。
- 准确Guest COFF：D716026CA48BF8F10FF74A1C645740D9FC85A699390950FF85BF2626A2D066EE。
- Guest报告的持久build result：56034字节，5BE579394D143F2C43D5BB785C6A80594268249699C724A158153F00C89049C7。

动作013经完整包和独立wrapper复核、Windows Parser及6+4项纯恢复检查后，在CI122全部通过之后仅排队一次。15:38:27Z构建正常结束，候选入口未执行，VM Off/0NIC及原磁盘/checkpoint一致，六项内存设置还原，无主错误、清理错误或应急关机。随后HOST data-only reviewer核对实际导出COFF、PE、DLL导入和固定帧，静态receipt为A264BF3D38ECC3EEDBBE84DB8D75E3F8B766B993CD8C4FB23FAD13757FF21AF4。

准确制品最大固定帧保守路径202328、Worker198680、sentinel dispatch66392、嵌套midpoint145152、initial/final140784、sentinel creation136016字节，各加131072余量低于默认1048576 reserve。没有改变/STACK，也没有据此声称完整运行栈上界。原三工具及AppID仅保留固定旧绑定元数据，未构建或运行Probe/endpoint工具，HOST未独立重查询Guest AppID API。

## 单次执行014与持有身份

执行nonce为de45d72ead5c4646a9f46babe820a38f。准确action014与operation、receipt、EXE和build result全部哈希绑定，独立全文审核及Windows Parser/6+4项纯检查通过后，仅排队一次，无自动重试。Guest native Job180000ms、HOST300秒、两份raw每份2MiB/总4MiB和unknown containment应急处理保持原约束。

前后Guest guard均为准确DESKTOP-PKUS0NG、build26300、SID、管理员、Microsoft Virtual Machine、China Standard Time和0 physical NIC；UTC分别15:41:56.8835517Z与15:41:58.8777742Z。cmd容器PID3736、创建FILETIME134382805183422532、退出3，ContainmentVerified=true、TimedOut=false；该命令身份不同于原生入口父级3768 / 134382805185262953。

| 观察树 | Supervisor PID / 创建FILETIME | Worker PID / 创建FILETIME | 实际结果 |
| --- | --- | --- | --- |
| initial | 3752 / 134382805185656569 | 3952 / 134382805185757699 | 六键Absent、正常reader交付 |
| fault | 3936 / 134382805186089119 | 3920 / 134382805186184477 | 原始Pending0、held Supervisor97/Worker0、正常Job0 |
| midpoint | 720 / 134382805186440875 | 568 / 134382805186536344 | 六键Present、四ID一致、正常reader交付 |
| final | 2264 / 134382805187070802 | 2952 / 134382805187157187 | 六键Absent、正常reader交付 |

规范六键仍为A75032207A324D008000000000000001/02/11/12/13/14，实际filter IDs67499、67500、67501、67502。initial/final的准确not-found查询和midpoint成功查询均完整保留；install四ID与独立midpoint一致。四树held身份、创建时间、镜像、Job、API和正常收尾核对均通过。

## 原始状态、调用区间与哨兵

| 时点 | GetTickCount64 | 相对Supervisor起点 |
| --- | ---: | ---: |
| parent Spawn前起点 | 45453 | -15ms |
| Supervisor / Shared起点 | 45468 | 0ms |
| 唯一CAS release | 45515 | 47ms |
| Worker acknowledge / park | 45531 | 63ms |
| kill before / called / returned | 45546 | 78ms |
| Supervisor退出、Worker退出、fault Job0 / fault finished | 45546 | 78ms |
| final query / final finished / sentinel正常停止与收净 | 45578 | 110ms |

park实际context起点45468、execution30000、固定Sleep45000、publication1，fallback未调用。kill由实际父级对held、准确pinned Supervisor执行，调用计数1、请求exit97、API返回成功、error0，三个调用区间时间点都剩29922ms，满足至少5000ms余量。

实际调用前、紧邻调用、返回的UTC FILETIME分别134382805187042211、134382805187042367、134382805187043423。调用区间0.1056ms；随后held Supervisor退出观察134382805187056077、Worker退出134382805187059670、fault Job empty134382805187059742，顺序在UTC上分明。单调时钟这些顺序观察可同tick，不人为推进时钟。fault树起点至结束为93ms/UTC97.8793ms，kill至final query为32ms/UTC24.8122ms；这些是一次采样间隔，不是OS硬时限保证。

真实哨兵PID3948、创建FILETIME134382805185983404，父级仍为3768。父级创建并持有的own Job cookie508、private stop event512，与fault rescue Job cookie560不同；继承白名单由固定创建路径限制为private stop、private ready及只读parent句柄。实际own-Job membership查询成功；终止前及fault Job空时，分别从held sentinel handle实际查询对Job560 membership=false，API attempted=true/error0。final之后重新核对准确身份、镜像和存活，再只对event512 SetEvent一次，返回成功，held哨兵exit0、own Job active0，无应急清理或提前关闭Job。stop至退出的UTC观察差2.2688ms；安全寿命60000ms仅为有限兜底，本次未触发。

fault路径没有显式关闭WFP会话、Probe、listener、Security查询、parent TerminateJobObject救援或提前关闭rescue Job。六键在新的final reader中缺席；普通完成和VerifiedDelivery均false，最终宽泛证明字段全false。

## 外围恢复与原始证据复核

15:42:01.7908576Z外围正常结束，primary=null、cleanup=[]、EmergencyVmOff=false、OriginalMemoryRestored=true、AutomaticRetry=false。准确VM Off、0NIC、磁盘/checkpoint一致，Startup4294967296、Minimum536870912、Maximum1099511627776、DynamicMemoryEnabled=false、Buffer20、Priority50六项恢复。HOST未执行导出的Windows images。

- stdout：26821字节，502D80ABFEECF381C3D5360DAF371EA296CC5E031C2CCA23778E25BD22104F5A。
- stderr：0字节，E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855。
- HOST返回JSON：48667字节，573FCA9C2A27DB25577EB30021FE2420FB502CF115F274479DBFC2B35E9F6210。
- Guest报告的持久result：48034字节，F872E9ABE9BAF469A5AF464C9777D7FDFA68A341F685B9E24F927177C38A8482；未独立重新读取Guest持久文件原字节，保持报告身份的范围。

原文件与inline Base64、观察前后长度、SHA、total、nonpartial/nontruncated均一致。独立复核从原始记录明确重建全部538个数值/布尔Evidence成员及384个打印的规范GUID字节，严格GCC portable C++重新计算Assess得到接受；九项突变负例拒绝，另外六个held Worker退出值保持接受，验证准入没有错误要求固定98或拒绝真实0。主代理再次严格编译并执行同一纯重放，通过相同判断。安装成功API状态仍来源于冻结安装函数正常返回的成功蕴含，没有增加失败API逐项插桩。

本结果仅建立这个固定Supervisor终止样本的清理和此哨兵存活。它不证明父进程死亡、任意无关进程安全、完整运行栈、OS硬期限、PID事件归因、持续网络fail-closed或生产防泄漏；生产NO_GO，PR保持Draft，main未合并，旧严格30项及历史28/30不变。
