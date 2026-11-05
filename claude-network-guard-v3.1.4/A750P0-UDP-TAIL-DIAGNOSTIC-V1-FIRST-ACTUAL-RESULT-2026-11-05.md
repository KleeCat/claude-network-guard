# UDP 尾部诊断 V1：首次实际构建、捕获拒绝与文件发布诊断

本记录区分实际原件、后续观察与待验修复。Tools058、Writer060、被拒绝的 Execute061、只读目录盘点064及主机文件发布对照均已实际完成；原生发布修复已实现并通过本地纯测试，尚未完成新版本Windows构建或Guest运行，不得从主机文件对照推断Guest修复成功。

## 已完成的 Tools058

源码为 `fe0f23f6503136d43282654f18fc9fbf7a9d9bf8`，对应 [CI #144](https://github.com/KleeCat/claude-network-guard/actions/runs/42002001691) 的 25 项执行全部成功。云端仅做源码、构造数据和编译审查；实际新工具在指定零网卡 Guest 中另外构建。

实际 Tools build nonce 为 `2c650ab9034747b9a56d09e54efca729`，单次 broker action058 于 `2026-11-05T09:41:46.9930020Z` 完成。三份实际工具的 PE、COFF、导入、AppID 与工具绑定均通过文件复核。Root 收据与另一个独立审查者重新生成的 canonical 收据逐字一致。

| 实际制品 | 字节 | SHA-256 |
|---|---:|---|
| Target EXE | 83968 | `6190E52ED1058C147C5C679B82ACAD237131F0F009FD6FA1B6221759C4E91330` |
| NonTarget EXE | 83968 | `A0987D546747E3B0F80407D534C51BAD8946FDB698931851236705E258F9A5C4` |
| Endpoint EXE | 40448 | `7B303D76EF02D93F901749AF97A60B6192F88B2E27CAB349B1E2AAF5370DA365` |
| Host 原始 remoting return | 75551 | `8F0921F8F12472A2E9D20C0A7C53E5D6A8CE15BA542739780751A34BF13B3874` |
| Guest 保存结果的返回身份 | 74935 | `7F8EFAA2F5BE12166F6D660A7617D4A0DE6D4709598B7EA01F74F389EAC2BEAD` |
| 实际 Tools 静态收据 | 17534 | `BB65B9B68946ACAE01538B1C88849B99A7506295F35FB993349F6A37E725EEBB` |

Guest 保存结果身份来自原始返回对象，未重新读取 Guest 磁盘，不能称作 Host 独立读盘证据。Host 原始 remoting return 先保存后读取属性，传输字段保留；这两个哈希用途不同。

静态导出包含十二个有效负载文件及一个 manifest，共 1,437,869 个有效负载字节。独立审查直接解码 PE 导入并与 Dumpbin 原文对照：Target 和 NonTarget 各 11 个 DLL、101 个导入 token；Endpoint 为 12 个 DLL、117 个 token。静态帧与余量检查属于有限编译结果审查，不证明完整运行栈上界。

本次 ToolsBuildOnly 没有启动 Probe 或 Writer，没有 WFP 或审计写入。准确 VM 正常 Off、零网卡，原磁盘和 checkpoint 不变；临时 Startup 为 2 GiB，原 4 GiB Startup 和其余五项内存设置均恢复。编译器 helper 独占读锁按记录正常释放，未发生应急关机、自动重试或 Host 镜像执行。

Root 完成 112 项文件检查。独立实际制品审查完成 5,021 项有限断言并固定 99 份输入；它们是字节、结构和关联检查，不能当成独立真实运行场景数相加。独立报告为 `udp-tail-tools058-actual-independent-v1-report.md`，9,768 字节，SHA-256 `3527E128EA120D7BF832617269AD17ECA830F62376427F809E0FBF9A039CD787`。

## Writer059 发布前拒绝与 Writer060 实际构建

Writer059 的 build nonce 为 `eb44579f000b4af786b743b339609690`。它通过具体包、双引擎 ParserOnly 和独立队列审查，但实际发布门在 RAM 检查处拒绝；`QueuePublished=false`，没有 request、claim 或 Guest 构建输出。其 admission/rejected 记录保留，编号不再复用。随后单独诊断 Windows 可用内存为 2,888,648 KiB；释放 WSL 可回收缓存后为 2,995,544 KiB，仍低于 3,670,016 KiB 门槛。该诊断读数不是发布门缺失的原始 RAM 数值，不能相互替代。

全新 Writer060 的 build nonce 为 `7048bc4f3d2749e7a6170d554e0038ba`，preparation SHA-256 为 `0A6DA44DDA6E82A19D6E005C7A94BE9D0C396997E49322C904A61D2E6BA212DD`。其实际 wrapper 与 059 仅在 nonce、action 和派生 operation 哈希上变化，两个 PowerShell ParserOnly 均通过。新的具体审查完成后，用户确认释放内存；060 在发布门读取 5,514,940 KiB 后于 10:20:50 UTC 单次发布，10:22:05.5443415Z 正常完成。Root 的 170 项文件检查及产品静态重算通过；独立实际产物审查也已完成，完整 canonical Writer 回执与 Root 原始字节相等。独立审查直接解码实际 PE 的 15 个 DLL、228 个导入 token，并自行解码 COFF 的 11 个必要帧和 804,584 字节编译链。90,873 项断言主要为 COFF 字段、重定位、unwind 和图遍历检查，不是独立真实运行次数；131 个输入 pin 在最终复读中不变。报告 14,360 字节，SHA-256 `DAC60AAB0100D5C830DC9B653509585975FAED5AA2A7F0735D301D66F07A17F9`。

| Writer060 实际制品 | 字节 | SHA-256 |
|---|---:|---|
| Writer EXE | 237568 | `7B78145FC5848E8B7004C611BB09B8BEDC1966E3146D0EA8F319E5C8086C25DD` |
| Writer OBJ | 1366090 | `35F689D19BF44115216CF63F2ADA07F47B937ABDF043E2B8C304D9FCBE4B9553` |
| Host 原始 remoting return | 107698 | `55B94593F94911A4FDB0423707C44CAF4EE5C690FA56FE7E4800B425B622CA3E` |
| Guest 保存的 Native V4 build result 返回身份 | 51521 | `01B6505022C0A7B676E63FA51D805D4C9359A83C5AFF58BF8D725FED3640DA9E` |
| Guest 保存的 UDP outer build result 返回身份 | 107076 | `1A7F787F87F3C070C6ED5BE6F506D0F3B8272C68514A3DC008562C1434AD8CEE` |
| Root 静态收据 | 16940 | `44B3C5FD774033EC96F3D2EF886F2BD22BD40D6661A0EA7BE2E534187C84028E` |

未来 Execute 的 build hash 必须用 Native V4 保存身份；outer 保存身份与 Host remoting-return 身份分别保留。两份 Guest 保存身份均为原始返回中的报告值，没有新增 Guest 磁盘读取。有限编译路径审查为 808,960 字节，加 131,072 字节余量后低于 1,048,576 字节 reserve；不是完整运行栈上界。Writer060 的 Host 记录无首错或清理错，准确 VM 正常 Off，原六项内存设置恢复，compiler-helper 锁释放；构建路径没有执行 Writer 或 Probe，也没有修改审计或进程执行策略。

## Execute061：实际尾部捕获被拒绝

Execute061 的 execution nonce 为 `e1cf9349e6fd401a98409bc609b00452`，preparation SHA-256 为 `3018747C04CE3C3CD5331E7758A8C66320B108E0DE7E492B80DE0CFEF30CC3C3`。准备脚本原先使用三项工具栈回执字段名，与实际 Writer 的 frozen V4 字段不匹配；现仅替换为 `pe_stack_reserve_bytes`、`maximum_reviewed_compiled_bytes`、`unmodeled_headroom_bytes`，阈值和余量未变。新的独立审查确认全部 41 个 guard 属性、19 个 operation 属性和实际非栈判据可解析。Root 在 Windows PowerShell 5.1.26100.9711 与 PowerShell 7.6.9 中解析完整具体 wrapper，并截取其原始 3,081 字符只读 guard，使用实际 operation 和三份锁定文件在 StrictMode 下求值，两者均通过。具体执行包的 152 份输入最终哈希复读不变，完整包与真实回执重算通过。

061 在重新确认准确源码 CI #144 全 25 项、发布前可用内存 3,817,000 KiB 和会话时限后，于 `10:40:42 UTC` 单次发布。实际 Host 内存预检为 3,793,108 KiB。Guest 完成后，Host 在 `10:43:55.5656936Z` 以 `UDP_TAIL_EXECUTE_RAW_CAPTURE_REQUIRES_OFFLINE_REVIEW` 拒绝；broker 于 `10:43:58.9133333Z` 记录 `Succeeded=false`、`AutomaticRetry=false`。没有重排或复用 061。

原有三阶段 30 条调用和原始文本全部保留：baseline 10/10、Active 8/10、recovered 10/10，严格结果 **28/30**。invocation14 的 Target UDP4 与 invocation18 的 Target UDP6 均为 `RECV=-1 / WSA_LAST_ERROR=10060`，child exit1；成功 connect、SEND16、3,000ms 接收等待及清理 API 原值保留。Native 为 exit2、`DIAGNOSTIC_FAILED_CONTAINED`。这些记录中的原 `SO_ERROR` stage 未尝试，原 Packet 的 `so_error=0` 不能当作新增尾部实测值。原即时 listener `endpoints_released=0` 也保留，未据此升级恢复或端点释放结论。

Guest 尾部容器实际为 `ReadAttempted=true / Complete=false / Error=UDP_TAIL_FILE_SET / Files=[] / PacketEvidence=[] / TotalCapturedBytes=0`。Host 的 tail 导出目录为空，成功导出 manifest 未生成。最终 Host 检查准确失败于四项：Complete、Error、唯一尾部文件数量 0 而非 12、TailRawCaptureComplete。产品完整捕获 reviewer 对原始字节拒绝为 `UDP_TAIL_GUEST_RAW_ONLY_BOUNDARY`，没有生成 accepted capture receipt。

这只证明捕获为零，不证明 Guest 目录实际为空。Guest 在条目数量不等于十二或第一条条目不合规时都会使用同一错误标签，而且没有导出目录清单。因此尾部 API return、即时 WSA error、SO_ERROR 值、长度、哨兵和查询时钟全部不可观察，不能写成实测零或 API 失败。

| Execute061 原始边界 | 字节 | SHA-256 |
|---|---:|---|
| Host 原始 remoting return 与后续属性读取文件（逐字相同） | 695126 | `A115B4B3AA12E278C3CAB375E17849F11F9D2F48D1D013DAB7B86F9B5FE61A79` |
| candidate stdout | 253229 | `3D12636E228F1E481EA423AA0277413FA6D0740CE0DAD3B68D8CE2DACDF72F1E` |
| Guest 保存 Native Execute 结果的返回身份 | 343042 | `98CA226C758FC6B2EAF2736ACE7958386CFFD87B3644C67B3A9271C2A919206B` |
| Guest 保存 outer Execute 结果的返回身份 | 694500 | `FE7C19D03567A55C10BE634DDCAB5E8E98599A445F92A569D38DA5DF62E8965E` |

stderr 为空。完整原始 Native 对象保留，原始返回与后续属性读取逐字相同；两份 inline 文本与 Host 导出逐字一致。两份 Guest 保存身份仍为返回描述符，没有新增 Guest 磁盘读取；本次 Execute 的 WinsockBefore/After 为 null、Toolchain 为 []，不能声称取得新的 Winsock 不变观察。

Host 保留捕获拒绝首错，CleanupErrors 为空；准确 VM 由 Off→Running→正常 Off，零网卡、磁盘和 checkpoint 不变，原六项内存逐项恢复，没有应急断电、自动重试或 Host 镜像执行。Root 新的拒绝样本检查完成 87 项文件核对。独立审查自行重建全部三十 Packet、阶段、原值、PID/创建身份、canonical bytes 和严格判定，与固定产品解析逐项一致；15,130 项有限断言、40 份输入最终复读不变，不是额外真实运行次数。独立报告 14,308 字节，SHA-256 `AB80F0A56A0C0F83B6C8AF5C3093E272B5BA99E8E5B3358EB43597BC93689599`。

061 保持被拒绝，后续观察不能补写本轮尾部数据或改写本轮严格判定。

## 只读目录盘点064

062与063分别在实际队列发布前因可用内存不足被拒绝；request、claim与Guest输出均未创建，两个编号保留且不复用。用户再次确认释放内存后，全新064于11:23 UTC单次发布，11:24:50 UTC正常完成。盘点只读取旧061固定目录的元数据，不读取文件内容或哈希，不执行任何Probe、Writer、socket、WFP或审计操作。

原始返回为35,655字节，SHA-256 `0B05B9BAFCEA8D0BC719C09129EDE45AA81FB7AE07423FF2FBDD324BD2FE76C5`。两次非递归枚举均得到12个普通单文件条目，全部以 `.txt.tmp` 结尾，大小3,131至3,195字节；没有正式 `.txt`，没有溢出。两次条目数量、顺序、元数据和目录事实一致。该结果是11:24 UTC的后续观察，不能冒充061执行时的原始目录捕获，更没有取得任何尾部API值。

Host正常关闭准确VM，零网卡及原六项内存设置逐项恢复；没有首错、清理错、应急关机或自动重试。Root完成109项核对。独立复核自行重算全部元数据比较，完成647项有限断言并最终复读96份输入，均保持不变；报告 `udp-tail-inventory062-actual-independent-v1-actual064.json` 为84,464字节，SHA-256 `EA87D1403B738A9F22D4A9E7986DAD64B6EAA89886314819ED6DB1342200BBE1`。这些是文件检查数量，不是额外真实运行次数。没有创建accepted tail receipt。

## 主机文件发布对照与原生重命名候选

在全新、独立的Host临时目录中复现产品原Win32调用顺序：原目录access0x81/share1、源文件access0x40010080/share0、同一文件对象的0x10080 reduced handle、写入、flush及关闭writer均成功；绝对目标的SetFileInformationByHandle class3返回即时error32，完整临时文件保留。分别改变目录共享、目录访问掩码和源共享的单变量对照中，仅目录share1→3能够发布；该变体放宽既有合同，未接入产品。Win32 held-stage RootDirectory加简单文件名的另一个独立对照返回error87，也未采用。

新候选保留原有目录与源文件的全部访问、共享和生命周期限制，改用显式NtSetInformationFile class10、RootDirectory=NULL和单组件文件名。AMD64结构偏移0/8/16/20、sizeof24，IO_STATUS_BLOCK16字节；本例32字节UTF16文件名使用56字节零填充缓冲区。每例仅调用一次，不重试、不覆盖、不删除。

Host文件fixture `Test-UdpTailNativeRename-V2.ps1` 为29,084字节，SHA-256 `BD336EA5DDA4DE1D4B530F804BFB12A7398E0AB938BF53D9F1C570267D383003`。三个独立子进程均退出0，stderr为空：

| 模式 | 实测结果 | 原始stdout SHA-256 |
|---|---|---|
| Publish | 单次native返回STATUS_SUCCESS，最终仅有内容及哈希正确的38字节正式文件，临时名消失 | `E13E312355279B5372B17D65B1E06C415080BD69752FF4C17FA9F70A1F236C12` |
| Collision | writer关闭后才CreateNew不同目标哨兵；单次native返回0xC0000035，49字节哨兵和38字节临时文件的身份、内容、哈希均保留 | `01E5F6819050EFE43E674CCE107DDF01AE43CD343DBF32AA202CA1EEDF1B3DEC` |
| PinCapabilities | 空目录、pins仍持有时，DELETE、WRITE_DATA和APPEND_DATA打开均error32；WRITE_ATTRIBUTES(0x100)打开成功并关闭 | `2202322DDDAE719E8A3323F3408EDE90CD7BFD30414001ADD0895A4B6CFA1D26` |

能力探测仅打开句柄，没有执行FSCTL_SET_REPARSE_POINT或移动目录，也没有无pin正控制；不能据此声称完全阻止reparse或目录竞态。现有实现仍依赖受控目录的前提。三个实际调用都未返回STATUS_PENDING；fixture的保留资源分支只经源码和纯构造检查，不能称为实际异步完成验证。以上均为Host文件操作，不访问Guest、不调用socket或WFP；不能据此确认Guest061的确切失败syscall或修复成功。

独立只读Host复核完成279项检查，25份输入最终哈希复读不变，结论为 `PASS_FINITE_HOST_BEHAVIOR_SUPPORTS_REVIEWED_PRODUCT_CANDIDATE_ONLY`。报告 `udp-tail-native-rename-v2-host-results-independent-v3-20261105-45ce2953.md` 为6,247字节，SHA-256 `1FD42F656A08DEC216B322A965E427D90E509246DB5B9BDB246FA59B8B34B7BF`；机读报告50,259字节，SHA-256 `D0C5791658FD94320A932C94CFAFF699BBD7048B19F548D887C6724FD3950F66`。两个重命名用例的owned handles分别6/6和8/8，能力探测4/4，均逐个关闭成功。执行descriptor未记录RunnerSha256及完整命令行；当前runner与先前冻结哈希相等，只能作为来源限制下的一致性证据。

## 已实现的原生发布修复与本地验证

产品使用显式NTDLL导入和仅对两种UDP Probe开放的精确导入门禁，保留原目录share1、原30调用、原Packet及全部严格判定。仅精确STATUS_SUCCESS=0算发布成功；IOSB零值不能替代原生返回值。新Probe拒绝旧SetFileInformationByHandle、动态loader及额外Nt/Zw能力，Endpoint、Fixture和Writer没有取得新原生能力；原有栈分析及余量上限不变。

syscall之前建立的堆上lease持有内联重命名缓冲区、IOSB、源reduced handle及全部祖先pins。异常STATUS_PENDING只释放智能指针对该lease的自动回收责任，资源保留至专用短寿命Probe进程退出；不读取IOSB、不重试、不等待，也不执行后续文件API或提前释放。普通终态通过noexcept移动将句柄归还原有清理路径。该保留方式不适用于长期服务，且实际Windows pending未出现，不能当作真实异步完成验收。

Root在集成后的真实源码运行44项Python reviewer/scope测试，全部通过；严格GCC `-Wall -Wextra -Wpedantic -Werror -Wconversion -O2` 构建及合并后的协议、解析、发布测试通过，新增原生构造和所有权测试输出31,564项断言通过。Windows PowerShell 5.1.26100.9711与PowerShell7.6.9解析两份修改后的脚本，并分别运行252项纯断言，通过。作者另以ASan/UBSan运行同一可移植测试，没有报告错误；Root未重复该项。上述数量包含重叠验证，不能相加为实际Windows或网络场景总数。

独立产品候选审阅完成，结论为 `PASS_FINITE_SOURCE_AND_PORTABLE_PRODUCT_CANDIDATE_REVIEW`，未发现需修改的问题。审阅者使用独立Python bytes/大整数/UTF16LE oracle核对8,009个leaf，并以自己的C++资源模型覆盖24,592个status/资源数/矛盾IOSB组合；严格编译、ASan/UBSan及两个抛异常回调的预期编译拒绝通过。12组pending仅为构造资源模拟，未调用Windows API。报告 `udp-tail-native-product-independent-v1-report.json` 为11,267字节，SHA-256 `48A5D211495A6526A226327F65F51D9B5041571CFBC5383C6002AD72BA0FB17B`；五份候选输入、四份冻结Git原件及14份验证制品均已最终复读核验。

源码范围仍为47文件、7个tool sources和既有12文件Tools包；29个历史冻结文件、8个SUPPORT输入及完整wire协议逐字保持。只刷新七个新源码/测试的最终pins；scope/test/workflow仍作为外部pins。新的准确提交CI、实际PE/COFF/import和Guest发布仍待验证，未创建新的accepted capture receipt。

生产结论仍为 NO_GO，PR 保持 Draft，main 未合并。
