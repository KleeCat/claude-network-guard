# 已提交过滤器后终止 Parent V1：源码准备

此入口已完成独立 Parent 死亡有限清理样本的源码准备、[CI #128](https://github.com/KleeCat/claude-network-guard/actions/runs/41874092544) 全12项验证及[首次准确Guest实际结果](A750P0-COMMITTED-PARENT-DEATH-V1-FIRST-EXECUTION-RESULT-2026-11-05.md)。用户完成本机凭据输入后，017构建与018实跑各仅执行一次，held Parent96 / Supervisor0 / Worker0、不同observer Job0、新Outer final六键缺席及独立Sentinel存活收尾均通过。此前的 [Worker 直接退出](A750P0-COMMITTED-WORKER-EXIT-V1-FIRST-EXECUTION-RESULT-2026-11-04.md)、[真实 Deadline](A750P0-COMMITTED-DEADLINE-V1-FIRST-EXECUTION-RESULT-2026-11-04.md)及 [Supervisor 异常退出](A750P0-COMMITTED-SUPERVISOR-DEATH-V1-FIRST-EXECUTION-RESULT-2026-11-04.md)保持各自结论，不能替代父级死亡的实际证据。

新 Outer 控制器在创建时把被测 Parent 放入自己的 observer Job。Parent 独自创建原生 fault rescue Job，冻结 Supervisor 再创建原有 inner Job。Outer、Sentinel 及所有显式继承白名单均不持有被测 rescue Job；Outer 只从确切已创建的 Parent 进程拉取两个受限、不可继承的 Supervisor/Worker 进程句柄。额外同进程复制的只读 Sentinel 观察句柄单独计数，不能把跨进程传输次数冒充全部 DuplicateHandle 次数。

Parent 使用原安装函数完成动态会话提交和完整回读，独立 initial reader 必须观察六键缺席，新的 midpoint reader 必须观察六键全部 Present、四个实际 filter ID 与安装一致。它在核对准确 held 身份与存活后只用一次 CAS 放行 Worker。Worker 发布 acknowledge 和唯一 park mark，再固定 Sleep45000，不合作检查父级存活。Parent 在被测 Job 仍有效时实际确认 Supervisor/Worker 成员关系、active2，并从只读 held Sentinel 句柄实际确认它不在该 Job 中，然后一次发布完整控制快照并保持 Job 打开。

Outer 验证控制协议、身份、nonce、发布次数和稳定快照，以两个受限 DuplicateHandle 拉取准确后代进程句柄，并重新核对 PID、creation FILETIME、镜像、原生 Shared、完整 pins、存活及自己的 observer Job 成员关系。initial/midpoint 读者退出后 observer Job 必须恰有 Parent/Supervisor/Worker 三个进程。Outer 对创建得到的准确 Parent handle 一次调用 TerminateProcess96；调用前、紧邻调用及返回时间均须保留至少5000ms原30秒 Supervisor 预算，Parent 与 Supervisor 实际起点偏移最多5000ms。独立 Outer 总预算固定60秒，故障注入时另预留至少30秒供退出、final reader 及 Sentinel 收尾。软件预算和采样不能证明操作系统硬期限。

成功路径必须从 held handles 观察 Parent exit96 及 Supervisor/Worker 的实际退出 DWORD；后两者不强制改写为98、97或0。原生 Shared 的实际 Pending/ParentExited 和 worker-exit 元数据单独保留，不改写为普通成功。Outer 始终保持自己不同的 observer Job 打开，实际观察 active0；其应急终止、提前关闭或任何清理错误都会拒绝样本。

被终止 Parent 所拥有的 fault rescue Job 在最后所有者消失之后无法再由 Outer 查询。记录必须明确 `empty_query_attempted=false`、`active_available=false`、`active_processes=UINT32_MAX`、`OWNER_TERMINATED_NO_RETAINED_HANDLE`。该未知状态与实际查询为空的 Outer observer Job 分别命名。源码审查的句柄所有权前提单独记录；独占 KILL_ON_CLOSE 因果证明始终 false，不通过保留另一个测试 Job handle 来改变实验条件。

最终全六键缺席观察必须由 Outer 下新的完整 reader 树执行，其 parent 身份等于活着的 Outer，与已死亡的被测 Parent 不同。只要 Parent 曾创建，即使未发布 ready，也须在明确的失败清理后尝试 final reader，因为提交可能发生于 ready 之前。缺失快照、协议错误和失败后的缺席只能作为失败证据保留，不能成为接受样本。

mandatory Sentinel 由 Outer 创建于独立 private Job，其只读 wait-parent 也指向 Outer。Parent 在发布前实际查询它不属于被测 Job；Outer 在故障前、observer Job 空后和 final reader 后实际核对其身份与存活，并查询它不属于仍持有的 observer Job。之后只信号一次其私有 stop event，要求实际 exit0、其自己的 Job active0，再关闭 Job。没有把后一次 observer 成员查询称为已失去句柄的被测 Job 成员查询。

实现使用独立 portable assessment 和原始字段序列化；原13文件及 committed-worker-exit 两份 helper 保持冻结，不引入 Supervisor-death 或 Deadline 源码依赖。新入口默认只读，真实角色、DuplicateHandle 和终止路径仅在既有三编译标志打开时存在。新的 hosted 作业先审核全部 COFF、PE、导入与默认1MiB reserve固定帧路径，随后只运行纯构造 fixture，最后删除本作业拥有产物。源码准备、构造测试和编译结果均不构成真实 WFP 清理样本。

用户持续授权必要构建、诊断、实跑与修复。先前内存凭据会话满180分钟后正常销毁；新的本机凭据会话继续采用仅内存保存及180分钟期限，没有保存密码或改变 HOST 网络、审计或 Clash。虚拟机实际动作仍使用准确 VM、零网卡、磁盘及 checkpoint 守卫、独立 nonce、受界原始文本、失败应急关闭和六项内存恢复；本轮没有自动重跑既有动作。

普通成功、事件 PID/进程创建归因、OS硬期限、完整运行栈、持续网络 fail-closed、独占 KILL_ON_CLOSE 因果和生产授权均保持 false。生产 NO_GO，PR Draft，main 未合并。


本地准备验证已完成：Linux 三组 Python 检查分别通过353、128、580项；其中 ParentDeath 编译审查56项、Guest 制品审查51项，共107项。严格 GCC、ASAN/UBSAN 和1MiB栈下的 portable fixture 通过2387项断言，覆盖1158个拒绝变体和30个构造接受样本；这些数字均不代表真实 WFP 执行次数。独立 native 审查复核了263个直接字段及实际 GUID 序列化。

Windows PowerShell 5.1 的 dormant Guest 驱动通过347项构造测试，没有访问虚拟机或执行 native 制品。实际015构建包装器另通过语法分析、6项内存/启动恢复检查和4项畸形返回清理检查；22个打包文件及18个生产输入均已独立核对，015仍未排队。首次12项云端作业随后手动启动，具体结果及修正见下文。

编译审查保留严格的 `.pdata` 锚点要求。`noinline` 不保证MSVC一定为尾调用或叶函数发出unwind元数据；如果实际编译触发缺失帧拒绝，必须依据真实输出修正源码或补充可验证的分析，不能把未知帧当成零栈。Writer 最终导入同时应用应用对象中的严格禁止规则，仅对准确必需API例外；回归已拒绝 `FwpmCalloutAdd0`、`FwpmConnectionPolicyAdd0`、`CreateRemoteThread` 和 `OpenServiceW` 等额外导入。

初次源码提交 `6e08b5d` 冻结的完整19文件构造闭包摘要为 `E1C4D85B4AD51C9172573E00D8E66AAE3FA7F8E19E0AB19EDDA918B5D627DD0F`，18文件生产摘要为 `1B78AACC468C0736E2D532216429CF526E7F32F9B21DFBDCC16BCBC6166C73D2`。新增原生文件身份如下：

| 文件 | 字节数 | SHA-256 |
| --- | ---: | --- |
| `a750p0_committed_parent_death_v1.hpp` | 25387 | `44524F7C7AA81C3639F87A0748602D03A49DD8BCF5E9610B97F2B0F3FFE1AC48` |
| `a750p0_committed_parent_death_v1_test.cpp` | 44711 | `B509FDB8E89E774865EB88A14BFC4D250A87B92E83D46323F978DBE9DCA74291` |
| `a750p0_committed_parent_death_v1_windows.hpp` | 44163 | `B60D62CABB412572D86A66A45E2AA56FCADAC22A53809A0EC288390501BC79A5` |
| `wfp_lab/CNG-WfpLab-A750P0-Committed-Parent-Death-V1.cpp` | 48201 | `A6EEDFE7C2D6DD2BC3B3D47242E7AB2CF1A97521A1EDCA828EF25CEE65AD0C97` |


首次 [CI #123](https://github.com/KleeCat/claude-network-guard/actions/runs/41865832240) 在 `6e08b5d` 上实际完成三个 MSVC 对象与 PE 的编译链接，WinPS5.1/PS7 驱动各347项通过；随后默认只读对象审查拒绝了 `??_C@_0HB@GPMNIEFP@CNG_COMMITTED_PARENT_DEATH_V1?5d@`。这是完整 dry-run 提示字符串的 MSVC 修饰符号，不能当作已经编译进来的 Writer 分支。该失败记录保留，纯 fixture 按门禁跳过，拥有制品正常删除；尚未据此宣布 Writer 导入或固定帧审核通过。

修正仅为该准确符号加入数据形态验证：完整113字节含 NUL 的提示必须与源码逐字一致；符号必须在初始化、可读、不可写且不可执行的 `.rdata` 内定义，类型必须为数据，存储仅允许 external/static，整个所在节不得有任何重定位。未跳过其他字符串、近似名字、函数、未定义符号、API或分支检查。四项新回归先复现原拒绝，再验证精确接受及错误字节、形态、重定位与隐藏分支的拒绝，Parent 编译/制品两组共111项通过。原生源码、19文件闭包、18文件生产摘要及已准备015的全部绑定保持不变；下一次云端审核仍须独立通过原有导入与 `.pdata` 栈帧门禁。


随后 [CI #124](https://github.com/KleeCat/claude-network-guard/actions/runs/41867219821) 在 `cab7697` 上通过准确只读字符串的数据验证，但在最终 PE 的活动 API 审核中拒绝 `_register_thread_local_exe_atexit_callback`。实际 dump 还包含同源的 `_register_onexit_function`；二者都来自 `api-ms-win-crt-runtime-l1-1-0.dll`。保守的 `Reg*` 名称规则在去除前导下划线后误匹配了这两个 CRT 注册函数。首次及第二次失败均保留，未执行 Writer、只读 image、纯 fixture 或 Guest。

修正仅接受上述两个准确名字且来源集合必须恰为该 runtime DLL，分别用于 Writer 和纯 fixture/默认只读的最终链接审查。原四项 kernel CRT 例外保持独立、没有扩大，应用 COFF 中的这两个直接符号、已定义符号及导入 thunk 仍拒绝；错误 DLL、多个来源、近似名及其余 `Reg*` API 也不获例外。两个新回归补齐准入和拒绝，Parent 编译/制品测试共113项通过，并已对CI124实际 readonly导入文本重新执行活动API审查通过。独立171项边界验证中15项准确接受、156项拒绝均符合预期。生产及 `.pdata` 栈帧门禁保持不变，后续云端结果仍待确认。


第三次 [CI #125](https://github.com/KleeCat/claude-network-guard/actions/runs/41868400704) 在 `42a0afc` 上通过默认只读对象与导入审查，随后严格 Writer COFF 在主要符号记录拒绝 `__WSAFDIsSet`，尚未进行 Writer 固定帧审查。新入口只是通过宏重命名旧 `wmain` 后包含整个冻结 V4；旧入口仍具有外部链接，其旧监听分支使用 `FD_ISSET`。当前失败本身不能证明该符号是否有重定位、是否属于旧分支或是否从实际新 `wmain` 可达，不能据此添加 Winsock 例外。

修正仅在新 Parent `.cpp` 的宏及 include 之前增加 `[[maybe_unused]] static int CngUnusedLegacyV4Entry(int,wchar_t**);`，让后续被重命名的旧定义继承内部链接。未修改任何网络API名称，也未修改冻结15文件、共享安装函数或编译标志。新入口为48427字节、SHA-256 `CE6F0EC0CB4BA9B4B9B34B44E054CF9535D012E465DB0D7FFFD2BB32D0E79245`；独立审查与015原包逐字比较，确认只加入两行说明和该前置声明。是否实际消除了无用旧分支必须由后续MSVC COFF原门禁确认。

原015及其22文件包完整保留，并标为因新源码版本而失效，未执行。新的18生产文件摘要、19文件构造闭包和Guest驱动pin将重新冻结，另准备fresh构建动作；不会覆写或排队旧015。


新版本的完整19文件构造闭包为 `99BF485DA340432445DF445DE9168B16DA238C361938823B61C7027D8ECBB030`，18文件生产摘要为 `B2EB69AEBEDFFBB9CD50A58E8817CF88C41C2007024C1E887876C903F4A2D813`。对应Guest驱动仍为33033字节，新SHA-256为 `6CFCC818A319A5E2EF95355C84A7F098AC9AD321743EB205BCAF2DAC2E69FAB9`。新的21文本文件纯测试stage通过WinPS5.1驱动347项；编译/制品Python测试69+51共120项通过。

Writer对象若继续被拒绝，审查器将额外输出最多65536字节的静态诊断JSON：主要禁止符号的准确字段、节属性、全部入向重定位计数及有界来源样本、真实wmain本地代码图状态，另附有界`.drectve`与weak target/search元数据。记录明确不把本地图中的缺边解释成无引用，也不把诊断作为替代接受证据；解析、格式化或stdout失败均保留原拒绝异常。七项新增构造回归覆盖这些失败保持和输出上限。

fresh BuildOnly动作016使用独立nonce `db1ff4790f2f468894e237519b8fc131`，22个文本文件及所有源码和驱动pin重新绑定；动作SHA-256为 `284A2112AB14844A58CC3376125FED66BF7BE7DFD4B3A01E22C32DDFE800EF2F`，operation摘要为 `5EE6E375900FFD645845ED080A061E7708E0CAB4B3B0DEE6879F60F43C8F153A`。动作仅已准备，准确Guest构建与运行仍未执行；旧015没有被覆盖。


第四次 [CI #126](https://github.com/KleeCat/claude-network-guard/actions/runs/41871079951) 在 `0a85c01` 上继续通过默认只读对象和导入审查。Writer失败诊断完整列出6个主要禁止符号，已不包含此前的`__WSAFDIsSet`：`FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`以及`FWPM_CONDITION_IP_REMOTE_ADDRESS`、`FWPM_CONDITION_IP_PROTOCOL`、`FWPM_CONDITION_IP_REMOTE_PORT`、`FWPM_CONDITION_ALE_APP_ID`。实际记录均为section0、storage2、type0、value0；全部入向重定位计数保留，有界样本均为REL32。来源既包括安装函数，也包括若干不在本地wmain图中的已包含条件helper；不存在一般可达性证明。aux数量未在该诊断中作为字段导出。

这些准确名称是[Microsoft SDK fwpmu.h](https://raw.githubusercontent.com/microsoft/win32metadata/main/generation/WinSDK/RecompiledIdlHeaders/um/fwpmu.h)中的GUID对象，普通声明由[guiddef.h](https://raw.githubusercontent.com/microsoft/win32metadata/main/generation/WinSDK/RecompiledIdlHeaders/shared/guiddef.h)展开为外部const GUID。新的例外仅作用于Writer COFF主要记录，要求六个准确原始名字且section0/type0/storage2/value0/aux0；aux0是新的准入要求，不能冒充此前诊断已测量的字段。定义、函数类型、weak、非零value、附带aux、大小写/装饰/thunk/近似名均拒绝；aux扫描、最终PE导入、readonly和fixture仍用原严格名字规则。这是固定源码闭包中的准确SDK数据声明例外，不是单凭type0或REL32证明不可调用的通用分析。

三个新增回归后，Parent编译72项及制品51项共123项通过；独立107项内存构造边界检查符合预期。原生源码、两个manifest、Guest驱动和016包保持不变，Writer导入与`.pdata`帧门禁仍需后续云端通过。

第五次 [CI #127](https://github.com/KleeCat/claude-network-guard/actions/runs/41872605969) 在 `c5698d3` 上完成12项作业，其余11项通过。Parent作业实际编译链接三个输出，WinPS5.1/PS7驱动各347项通过，默认只读及Writer的COFF/导入检查通过，随后严格栈审查拒绝 `REQUIRED_COMMITTED_PARENT_DEATH_COMPILED_FRAME:control_snapshot`。原复制函数虽然标为noinline，八组简单赋值仍可编译为没有独立unwind记录的叶函数。纯fixture依门禁跳过，拥有制品正常删除；本轮没有执行Writer或访问Guest。

修正把原八组赋值逐字移到独立noinline字段复制helper；原名snapshot函数调用它后执行局部volatile完成标记的写入和读取，以保留真实调用返回后的路径。没有增加验证、异常或运行API，紧急清理后采用部分证据的语义也保持不变。审查器策略与1MiB reserve不变，所有必需帧仍须实际存在；下一次MSVC结果仍必须证明此修正。独立43项构造COFF验证中1项两层复制调用接受、42项拒绝符合预期，覆盖所有必需unwind缺失、包括新helper的超预算、错误reserve、递归和断开的嵌套snapshot路径。

新的Windows adapter为44554字节、SHA-256 `D8C4F8901919D4BA8141CC281CC9C9300FBE3C25738ECBDAE3BB2F495971BFE2`；Guest驱动为33033字节、SHA-256 `BC861C4760C1755C96C749DA6D24C99B2A2F94F6834ACE037017CB02404BCB15`。19文件闭包为 `E2F1B89BA3E99AFE2562394F4A0E35F628CCBF3DE93DAA822D9006E9E5D15814`，18文件生产摘要为 `350B0500AC943578077D685A60D98CE518AFDB005C3E7164AC3F4C76E01A7988`。冻结15文件未变，Parent编译/制品123项及fresh WinPS5.1纯驱动347项通过。

未排队的016及其22文件完整保留，并有源码失效记录；fresh 017使用独立nonce `2a87aad2d13e4849ab9278a731846b30` 和22文本文件包。动作SHA-256为 `149003D7B829A87869ABD1945F05665C1919653B023568C0D956E031037E1F0F`，operation摘要为 `762632CAF97B665F3ADA570BA9AE9D106A8681C2124FC05ADEA9DA8378A8CC9A`。实际包装器通过6项恢复及4项畸形返回清理构造检查，准确Guest构建和运行仍未执行。

第六次 [CI #128](https://github.com/KleeCat/claude-network-guard/actions/runs/41874092544) 在 `bef269d970d594e79af1734be238027e9660d18c` 上全12项作业成功。Linux三组实际通过353、128、596项。Parent作业 `126729066430` 的WinPS5.1与PS7驱动各347项，三个MSVC输出的准确源、COFF、PE导入和固定帧审核通过后，仅运行portable构造fixture，2387项通过；Writer与默认只读image均未在云端执行，拥有产物删除成功。

本次实际编译的16个具名必需unwind锚点与两个新角色helper共18项全部符合原规则。`control_snapshot`实测固定帧40字节，包含字段复制helper和返回槽的本地路径为56字节；没有通过给缺失必需帧填零解决失败。准确Writer对象SHA-256为 `334E7FEFA1BF9F0E03EFB97BC63DE1B712577D54CFAACD810BFDC9A564FEBECD`，PE为 `7338222310060FF36A391C231569768BAB9175B17F35ED52D147A5B29E525D42`，仅代表本次云端制品，不能替代后续准确Guest制品身份。

| 本次实际审核路径 | 固定帧与返回槽字节数 |
| --- | ---: |
| main最大本地路径 | 199080 |
| Worker最大本地路径 | 198680 |
| Outer角色最大本地路径 | 141224 |
| Parent角色最大本地路径 | 141576 |
| Sentinel分派最大本地路径 | 132088 |
| Sentinel创建最大本地路径 | 132872 |
| 保守嵌套Outer final reader | 140704 |
| 保守嵌套Parent initial/midpoint reader | 141056 |
| portable fixture最大本地路径 | 40944 |

上述最大199080字节另加131072字节未建模余量，仍低于原1048576字节reserve；没有提高`/STACK`。该门禁只覆盖已编译固定帧与保守本地代码引用图，完整运行栈、OS硬期限与实际故障清理证明仍为false。

017的独立包装器审查另验证22文件、18项有序生产pin及41项静态不变量，归一化nonce与operation摘要后动作正文与016完全一致。冻结编译helper采用挂起创建、分配Job、随后resume；Parent/Sentinel角色的创建时Job机制另行保留。该审查没有改变原有完成字段转换、导出role唯一性及关闭前隔离守卫的精度限制，也没有访问Guest。2026-11-04 17:09 UTC复核新的凭据broker仍在运行，ready/finished/error均不存在、动作request为空；017尚未排队，没有自动重试或新增VM动作。继续准确Guest构建需要完成既有Windows本机凭据输入；密码不写文件或聊天。


2026-11-05 07:37:38（UTC+8）017准确构建正常完成，实际导出COFF/PE/导入/固定帧重新审核通过；07:41:40的018实跑正常完成，分类EXPECTED_PARENT_DEATH_CLEANUP_SAMPLE、exit3。两个动作均Off/0NIC、六项内存恢复、无主错误/清理错误/应急关机或自动重试。新的本机凭据输入已完成，上述17:09 UTC等待状态仅为历史记录。

[首次实际结果](A750P0-COMMITTED-PARENT-DEATH-V1-FIRST-EXECUTION-RESULT-2026-11-05.md)明确区分queried Outer observer Job0与tested Job不可查询；实际Shared仍Pending0/worker元数据259。独立复核从全部673个数值/Boolean/枚举Evidence叶字段和384 GUID字节显式重建1057个叶字段，20个Assessment字段一致；严格GCC重放接受，19项突变拒绝及六组任意held退出变体通过。普通成功、PID/OS硬期限、完整运行栈、独占KILL_ON_CLOSE因果和生产证明仍false。
