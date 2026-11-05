# Security5157 V2：057完整读取原037历史窗口

2026-11-05。独立动作057在修复Guest暂存父目录后，完整读出原037时间窗的两条Security5157事件。Root固定校验器和独立原件复核均接受本次有限诊断：`RECORDED_COMPLETE`、`ReaderComplete=true`、`Availability=Available`。这是较晚读取旧窗口取得的新记录；原037/038的读取失败、056的暂存失败和旧相关器Unavailable结论继续保留。

本次没有重跑Native、Probe、listener或WFP实验，没有修改Guest审计、HOST审计/网络/Clash。生产仍NO_GO，PR Draft，main未合并；进程创建身份、独立Guest身份、IPv6 scope、OS硬期限和生产防泄漏均未因此获证。

## 准确来源与单次准入

源码提交为`79092f500725211897cf9f4754d0948f19a293f0`，包含[056后父目录准备修复](A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-FIRST-ACTUAL-RESULT-2026-11-05.md)。[CI #143](https://github.com/KleeCat/claude-network-guard/actions/runs/41989658730)为准确提交的首次手动运行，21个作业全部成功；没有自动重跑。原Guest reader和Python校验器、35份冻结依赖及workflow字节未改。

057使用新nonce `ed96ab42dd6c46dba63d67e2d830e8cf`。具体包独立复核重新验证45项源码/workflow、56项source manifest、59份历史原件共987308 bytes、120项runtime pin和八份准备文件。Windows PowerShell5.1.26100.9711及PowerShell7.6.9对准确包装脚本Parser-only均零错误，没有在该检查中执行包装脚本。

发布前重新核对准确21项CI、全部来源、无未完成动作、broker至少六分钟余量及即时RAM。保留的Windows采样为`2026-11-05T07:54:07.9211365Z`、4627564 KiB，高于3670016 KiB门槛；随后仅发布一次。broker于`07:54:11.9192491Z`认领，`07:55:10.9896879Z`完成，Succeeded=true、AutomaticRetry=false。旧055/056没有重试。

| 057准备原件 | Bytes | SHA256 |
|---|---:|---|
| Preparation | 44233 | `8EC18E3F919C2A5C05AA8AD4BAC65648AF0263763DA113702ABF18E5A1A5F9FA` |
| HOST operation | 1937 | `2D64C2A092705A225A87902911933511D98C9A707316E59B975C2B394B0874B7` |
| Source receipt | 38431 | `6FCDD4143EBB0B92B0793E1BEB6DE1D36801FE3B0C5802549E840933C7B0661D` |
| Wrapper | 37852 | `E70FD25D938470BFB37699D61BAAB25B8D5BA8A0DFACC0D079C25E5DC9B0DE10` |
| 独立具体包报告 | 3977 | `1E8DE39ECAB2633384446506BA44AD0A9B1FB021C2BC8D3D3519A448674A6B1D` |

## 实际读取、保存字节及软件时间

唯一PSDirect dispatch完成固定源码上传、暂存、临时Process策略事务、原始Guest文件入口和导出。读取窗口严格为UTC `2026-11-05T03:48:48.7479678Z`至`03:48:48.9915855Z`，包含端点，FILETIME为`134383241287479678`至`134383241289915855`。Security/LogName、EventID5157、正向读取及TolerateQueryErrors=false与原请求一致。

实际Guest为PowerShell5.1.26100.9444、CLR4.0.30319.42000，EventLogReader assembly为System.Core4.0.0.0；BatchSize观察为64，没有赋值修改。三次ReadEvent请求超时均为2000ms，前两次得到记录，第三次返回null并观察耗尽；ReadAttempts=3、RecordCount=2、CapturedBytes=2924、Complete/Exhausted=true。ReadExceptionObserved、TotalBudgetExceeded、Truncated、Malformed均false，primary为空、cleanup列表为空。

第一次读取观察从127ms至489ms，实际该次调用362ms；核心ElapsedMs=951。metadata/XML保存、关闭及读回、Base64导出和主要封装序列化之后，Finalization观察1090ms，ReaderCompleteAfterExport=true，低于3000ms软件预算。最后固定封装、传输、HOST接收及OS原生挂起不在此观察时点覆盖范围，HardDeadline=false。该成功样本不能反推旧037/038异常根因，也没有从超时文字补写错误码1460。

HOST先保存10297字节的外层dispatch原始字符串，再保存其RawJson的9472字节严格UTF8编码。两者包含关系逐字核对；内层三份canonical Base64解码与实际保存文件的长度、哈希、内容完全相同，目录成员恰为两份XML和metadata。Guest保存及读回的ToXml渲染字节经传输核验，不构成独立Guest磁盘或身份取证。

| 057结果原件 | Bytes | SHA256 |
|---|---:|---|
| 原始外层dispatch | 10297 | `A74F842B956D27D54D217002F11272FCED752ABE9F1201845D76B14ED876CE28` |
| 原始内层export | 9472 | `C608CAF4940E47801563ABAF31A2681D1B0C5238AF1386E2514A0D0063B48978` |
| record-000.xml | 1468 | `E225E2173B95755C22118406822C3030624BD4FFAAB6E6D0844B3A98EEEE8F21` |
| record-001.xml | 1456 | `6572497A8DC59E98EF50A06266B472F73B239AF3EAE65773083471AB7E22BF63` |
| metadata.json | 3660 | `A9EDCF204F8A65E1F7DA984BD58E0F0D89B3917507B7F323310DD14CC9CBB27E` |
| HOST finished | 5144 | `C836250B12AF43AF3E516CB316630C1AEF97135166EE1F0902A9FB2D44DEC46D` |
| Wrapper finished | 820 | `0C68EBD61BEB7DF2308C84D407DED09CDAF4CF800E5C5FE916449B922991AD0D` |
| Root实际重放摘要 | 27630 | `2B6DE6310C6AFF639FF4F85258EB5E9C423ED5C72F0C0A48F63A8DB694CB7239` |

## 两条历史事件的原始字段

| RecordID | UTC | EventData PID | TCP源 → 目标 | FilterRTID | LayerRTID |
|---|---|---:|---|---:|---:|
| 13074 | 03:48:48.7551113Z | 4320 | 127.0.0.1:49674 → 127.0.0.1:7899 | 67500 | 48 |
| 13075 | 03:48:48.8765178Z | 4360 | [::1]:49676 → [::1]:7898 | 67502 | 50 |

两条Protocol均为6、Direction原文`%%14593`、IsLoopback原文`%%1825`、InterfaceIndex=1。Application均为原Target Probe的NT device小写路径：`\device\harddiskvolume3\users\kleecat\appdata\local\cng-a750p0-diagnostic-preparation-98b5bcd11bea488e8b69b711e5c711dc\build\cng-tcptupleprobe-diagnostic-v1-target.exe`。

采用EventData.ProcessID；System.Execution ProcessID均为4，不能将该值用作Probe PID。XML没有进程创建时间；InterfaceIndex也不是IPv6 ScopeID。以上表格保留事件自身字段；下文另行核对与037 Probe/WFP的事后元数据关系，没有将事件字段回填到缺失的原始Probe或WFP记录。

## 与原037的有限离线元数据对应

另一个独立检查器从原037 returned envelope核对result.json实际Base64字节，再从内嵌candidate stdout独立重建全部12条Probe及packet长度、PRE/POST tuple、PID、创建时间和每条自有调用区间，并与原work提取结果逐条比较；两条原WFP drop也从同一stdout解析。057 metadata/XML与实际raw-returned export字节单独对应。没有导入仓库模块、调用冻结correlator或构造V2→V1投影。

对全部12次Probe及两条WFP记录逐项比较后，Record13074唯一对应原invocation4/WFP index0，Record13075唯一对应invocation6/WFP index1。Protocol、源/目标地址及端口、Target实际AppID、filter/layer和原始direction字段一致；EventData PID分别与4320/4360一致。Probe的PRE/POST本地tuple自身完整一致，没有用XML补齐Probe。

| 原invocation | Probe自有调用区间，FILETIME | WFP时间，FILETIME | XML时间，FILETIME | XML减WFP，100ns tick |
|---|---|---:|---:|---:|
| 4 | 134383241287479678..134383241288002696 | 134383241287550713 | 134383241287551113 | 400 |
| 6 | 134383241288698368..134383241289278969 | 134383241288764887 | 134383241288765178 | 291 |

两种provider的时间分别落在同一唯一Probe的自有调用区间，XML分别比WFP晚40µs和29.1µs。比较没有设置时间容差，没有要求时间完全相等，也没有证明两种provider记录是同一个原始事件。

Target AppID采用原037真实成功的AppIdQueries，336 bytes / `6668AC6B4F20B3DB98702DB51DAC7D1F1FB0491D26ABE93B063CAFB4FD1594A7`；其Base64、Hex、长度和SHA一致，实际字节与WFP target binding和两条WFP记录一致。只移除一个UTF-16LE终止NUL，路径与XML Application严格相等，没有大小写折叠、DOS路径推测或别名归一化。filter属于原active非零集合，layer与原IPv4/IPv6查询层ID一致。两侧地址各自验证为loopback；XML IsLoopback资源token保留原文，没有解码资源表。

该结果仅为`PASS_FINITE_OFFLINE_METADATA_JOIN_ONLY`。XML缺少创建时间，WFP缺少PID且scope_available=0；scope_raw=0和XML InterfaceIndex=1均没有补成scope证据。Probe自报创建时间保留为自己的观察，不提升事件进程身份。ProcessIdentityProved、ProcessCreationMatchProved、FilterAttributionProved、ScopeAttributionProved、ExactCrossProviderEventIdentityProved及全部no-block/硬期限/生产字段仍false。原037整体仍FAILED_CLOSED/CFA1_SECURITY5157_READ_INCOMPLETE，原037/038冻结关联仍Unavailable。

独立报告`\\wsl.localhost\Ubuntu-24.04\tmp\security5157-v2-tcp037-metadata-independent-final-report.md`，4768 bytes / `36DC46348289839616626E3583FB221D2B442139148DC28E4F1AF6376E812B66`；机器结果97117 bytes / `8EEB63103DBF8D4E8A3430DAA4B1DCEF0D28A22686EC9C56BE6E3ECE46252C75`；实现33541 bytes / `5C99339769C8A6AA1D102257BC6E2CF9D6E9B9EBF074AD9CF2055A10E6404BD2`。机器结果保留2320项文件/字段断言，不能当成2320个独立真实场景；12份证据输入与检查器共13份首次描述符在输出前重读一致，其中六份历史输入也与057固定历史manifest一致。Root阅读完整报告与实现，并再次核对全部13份描述符、两条唯一关系及时间差，没有执行该会创建输出的检查器。所有关联工作仅为本地原件读取，没有新的VM、PowerShell或外部API操作。

## 策略与VM收尾

HOST和外层dispatch保留相同的Process策略事务：前后Process均Undefined、effective均Restricted、environment均null；MachinePolicy、UserPolicy、CurrentUser和LocalMachine四项前后均Undefined。RestoreRequired、Restored、PersistentUnchanged均true，sidecar与原始返回一致。Guest只临时使用Process Bypass，持久scope和HOST策略没有写入。

HOST GuardBefore为`07:54:23.9295484Z`，GuardAfter为`07:55:05.5189184Z`；准确VM `4fd64c9b-5e10-401a-a834-d3996200e315`均Off、零NIC，磁盘和checkpoint身份一致。临时Startup由4294967296变为2147483648，最终六项配置逐项恢复：Startup4294967296、Minimum536870912、Maximum1099511627776、DynamicMemoryEnabled=false、Buffer20、Priority50。

VmOffConfirmed、MemoryRestored、SourceClosureUnchanged均true，EmergencyVmOff=false，HOST/wrapper主错误均null、cleanup列表均空。HOST结束于`07:55:09.5258809Z`，wrapper及broker依序完成。独立复核验证的是这些实际保留回执，没有再次访问VM或策略API。

## Root重放与独立复核

Root使用预先冻结的新inspector `work/inspect-security5157-reader-v2-stage-parent-fixed.py`，36574 bytes / `B85F53CC45F32F596AAA61900EB0BB57D0D0E97D52A6C4ADC578943C104FC6EA`。它保留旧算法，只替换已审HOST及scope两个pin，并对实际原始envelope调用固定Python `validate_export`；没有仅信任HOST的ReaderComplete。摘要位于`\\wsl.localhost\Ubuntu-24.04\home\kleecat\Projects\Codex\2026-11-03\new-chat-2\work\security5157-reader-v2-action057-actual-verified-summary.json`，绑定28份RawFiles，OfflineDisposition=LATER_WINDOW_COMPLETE。

独立审核者使用另外编写的文件/Git检查器，先读取准入、broker、HOST、wrapper、两层原始传输、policy、metadata/XML，再与Root摘要比较；没有导入或执行prepare/queue/Root inspector。45项准确Git对象、八份准备文件、120项runtime pin和59历史原件重新核对通过；145个首次读取字节描述符及目录最终成员再次复验一致，tag内21个文件，28份Root RawFiles均与原件匹配。

最终报告`\\wsl.localhost\Ubuntu-24.04\tmp\security5157-v2-stage-parent-independent-actual057-final.md`，8219 bytes / `C776151A2187B3CB9A8CA252FB80611AAF577DD8DF6FC5C05B2CD59CDEB43127`；机器证据75762 bytes / `08087C8EF1904CA293FB3E857733F8F21578704E0988CA450A313022156C79D5`，检查器20246 bytes / `4013BC291946B737FFD081642DEF90333892F18B13A020C5717518A8B4899D26`。独立检查首次在全部断言和机器结果写出后，stdout摘要访问不存在的Errors键；修正显示为ReadExceptionObserved后完整重读至单独confirmed输出，exit0，两份机器结果逐字相同。实际原件和已有报告没有覆盖。

所有实际原件位于`C:\CDKTemp\CNG-Diagnostic-Continuation-6e7a31581af94f80a32ff229b09a3d10`的057及`security5157-reader-v2-ed96ab42dd6c46dba63d67e2d830e8cf`前缀下。源码复核、具体包和实际结果的报告分别保留，不将纯测试、Parser-only或较晚历史读取写成原037/038成功。Original037Accepted、Original038Accepted、StrictVerdictChanged、NativeRepeated、IndependentGuestIdentityProved、ProcessIdentityProved、NoBlockProved、HardDeadlineProved、OsHardDeadlineProved和ProductionReady均false。
