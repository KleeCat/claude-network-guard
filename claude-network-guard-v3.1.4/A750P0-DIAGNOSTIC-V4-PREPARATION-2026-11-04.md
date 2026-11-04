# 独立 Diagnostic V4 准备与准确 Guest 绑定

用户持续授权必要构建、诊断、实跑及修复；无需重复审批。生产仍为 NO_GO。旧 V3 候选、旧 Probe 和严格 oracle 不修改。

V4 是独立诊断入口，使用 Probe V2 的分阶段错误、原始记录、实际 PID/创建时间及 ALL-state 端点快照。失败行计数后仍保留 partial 原文与进程证据；active 失败后继续动态会话关闭和独立六键检查。main 在行为失败后仍停止 listener，并通过独立受监督进程观察四张端点表。超时 10060 不得作为阻断成功。返回 3 只表示行为矩阵匹配，归因、监听身份、硬期限及生产授权继续为 false。

准确源码：`wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp`，SHA-256 `DC3D2BA237E5851A8B33C767D4F8777A4021D02F0472A896CBF8E13E4B9CDF75`。递归闭包为 12 文件，共 219853 字节；manifest SHA-256 `C2A317D54DA4495062882D2E39B75223C2B6A659F2D1C03F5B21606580156662`。

## 云端编译审查

人工工作流第七作业 `windows-diagnostic-v4-compile-review` 在独占暂存目录内使用两份相同源码。默认只读目录物理上没有 bindings；writer 目录只注入显式 FABRICATED 的构造 header，SHA-256 `924FD09102D3FB450343E97C824C0D0DAE6C7804F2EE65EE5CAF9D979873EE2F`，1020 字节。它不是实际 Guest 身份，不可用于激活。

两个模式使用 MSVC `/W4 /WX /O2 /MD /EHsc /std:c++17` 编译，再按 console AMD64、ASLR/NX/高熵及 manifest 保护链接，检查 COFF、PE、导入和同 runner Winsock 导出。两个输出均不执行、不上传，最后仅删除该 run 所属目录。只读模式额外拒绝 WFP、socket、进程、Job 和 registry 等实验导入。

29 项新纯检查通过；连同 V3 编译、链接及 workflow 检查为 71 项。本节尚未记录一次真正的 V4 云端编译成功；应以之后的具体 CI 结果为准。

## 准确 Guest AppID

`a750p0_diagnostic_guest_bindings_review.py` 每次请求及生成 header 都重新验证三个实际 Guest COFF 后再验证三个 PE/import，绑定原始 export manifest、静态审核结果、nonce、精确路径、长度及文件 hash，不接受手写 PASS。Guest 脚本同时锁住两个 probe，核对 owner/SID 和准确离线 Guest，再仅通过 `FwpmGetAppIdFromFileName0` 取 AppID 长度/hash。不得从路径或云端制品猜测 AppID，不返回 AppID blob，不打开 WFP engine、不修改 WFP/audit、不运行工具。

新增 Python 检查 17 项、WinPS 5.1 纯 fixture 56 项通过；连同完整静态 reviewer 回归为 102 项 Python 检查。此时准确 Guest 三工具尚未全部构建成功，未产生实际 AppID 或真实 bindings header。后续独立 BuildOnly 和 Execute 必须使用真实结果，并分别留存。

## CI #103 的首个结果

[CI #103](https://github.com/KleeCat/claude-network-guard/actions/runs/41805473250) 其余六作业通过，第七 V4 作业在 Windows 纯 fixture 中失败：测试按 LF 字符串比较实际 CRLF 输出，尚未调用 MSVC。仅对该测试的比较统一换行，不改原始制品或导入审核内容；等待后续 CI 的实际编译结果。该 run 的 owned cleanup 成功。

[CI #104](https://github.com/KleeCat/claude-network-guard/actions/runs/41806314358) 的其余六作业通过，V4 两模式均通过严格对象编译；Writer 链接以六个 SDK GUID 的 LNK2019 失败，尚未执行 PE/import 后检。新 V4 链接命令显式加入 `Uuid.lib`，不修改候选源码或 GUID 值，等待后续结果。该 run owned cleanup 成功；未执行两个 V4 输出。

## CI #105 与后续真实 Guest 准备

[CI #105](https://github.com/KleeCat/claude-network-guard/actions/runs/41807036870) 的七作业中六项通过；V4 两模式均已通过严格对象编译和链接，第七作业在只读 PE 的 `TerminateProcess` 导入处停止。清理成功，两个 V4 输出均未执行。后检现对准确只读应用 COFF 的全部主符号执行禁止项筛查，再把每个 PE 导入绑定到具体 DLL；仅允许准确应用对象无直接引用、且该精确导入来自 Kernel32/KernelBase 的链接新增依赖。没有证明它具体来自 CRT，也没有证明最终镜像缺少终止进程能力。直接或修饰名引用、错误 DLL 和其他禁止项继续拒绝。新增八项回归，37 项 V4 检查及 113 项相关 Python 检查通过，等待下一次真实云端复验。

准确零网卡 Guest 的第六次三工具构建 `4853dfbaf9334919a95e3f0976f34a45` 已于 `2026-11-04T09:19:35Z` 成功结束。三次命令均 exit 0、Job 清空，十份文件回传；三个应用 COFF 及三个 PE/import 独立审核通过。原有可选编译器 helper 的临时独占读锁已释放，文件 hash 不变，原遥测设置保持原值，虚拟机正常关闭。随后两次只读 AppID 查询成功，未打开 WFP engine、未修改 WFP、未执行三个工具；生成的真实 bindings 为 1441 字节，SHA-256 `C336C8691F8631A155C53D29A874A29C835E19BBCB5AC12DF67342FAF3815124`。前面的失败记录仍保留。

独立 Guest 入口 `A750P0-DIAGNOSTIC-V4-GUEST.ps1` 已完成 186 项 Windows PowerShell 5.1 纯检查及只读审查。BuildOnly 和 Execute 分别调用；Execute 必须重新核对准确请求、构建结果 hash、EXE、源码副本、bindings 和三个工具，另用独立执行 nonce。stdout/stderr 各保留最多 1 MiB，exit 2/3 与原文及清理错误一同返回。进程树无法确认时要求外层关闭准确 VM，生产、归因和硬期限证明始终为 false。该纯检查同时纳入 Windows PowerShell 5.1 和 PowerShell 7 云端作业。

已准备真实 V4 BuildOnly 请求 `988b0648a84c4938be99e928662ecaf9`，原始请求 SHA-256 `FDD517DC43DC5AA6E6F7917FC32F0EABBB67F912B2DED0BBF255182DD447806A`。本节尚不声称该次构建或 V4 运行成功；以之后的准确返回值、产物审核及运行原文为准。

## CI #106 的 V4 审核通过及 PS7 兼容修正

[CI #106](https://github.com/KleeCat/claude-network-guard/actions/runs/41809284180) 的独立 V4 作业已通过：两模式对象编译、链接、PE 和导入审核均成功，两个输出未执行，owned 清理成功。只读应用 COFF 为 21364 字节，严格符号审核通过；最终 PE 的 `TerminateProcess` 来自 Kernel32，依照准确应用对象无直接引用的规则记录为链接新增导入。Writer 对象 1245495 字节、EXE 214016 字节。

该 run 仍整体失败：新加入的 Guest 纯检查在 WinPS 5.1 通过 186 项，但 PS7 缺少 `[IO.Directory]::CreateDirectory(path, acl)` 重载。现分别使用 .NET Framework 的原重载和现代 .NET 的 `FileSystemAclExtensions.Create(DirectoryInfo, DirectorySecurity)`，均在创建时设置相同受保护 ACL；没有先宽松创建再补权限的路径。新增五项真实目录安全描述符检查，WinPS 5.1 的 191 项通过，PS7 等待新 CI 验证。已实际构建的 Guest 包仍保留原 7156853C... 入口，不回写历史输入或结果。

真实 V4 BuildOnly `988b0648a84c4938be99e928662ecaf9` 已完成：命令 exit 0、Job 清空、四份原文完整，PostGuestGuardPassed=true。准确 EXE 为 214016 字节，SHA-256 `05C8B6C47E1CB32A2BC42E326C110E5A9A0FFA447012CBB56EA79DC5DF587413`；对象为 1245405 字节。仅为 HOST 数据审核取回的副本使用 `.bin` 文件名，未在宿主执行。准确对象格式、PE 防护和同 Guest Winsock 导出解析后的 imports 审核通过；Guest 持久化构建结果 SHA-256 `C2B51DD95A80AED04FD9DE47811539A626515F420C24D5D97EEAB2CBE46EC128`。可选 helper 文件未改变，临时锁已释放，虚拟机正常关闭，尚未执行 V4。

## CI #107 与首次实际执行

[CI #107](https://github.com/KleeCat/claude-network-guard/actions/runs/41809861298) 七作业全部通过，WinPS 5.1 和 PS7 各 191 项 V4 Guest 纯检查通过。Ubuntu Python 分组为 353 + 128 + 130；V4 独立作业另跑 37 项重叠回归，两模式完整编译/链接/静态审核和清理通过，未执行云端输出。

准确 V4 首次实际执行已发生，但以栈溢出 `0xC00000FD` 结束。526 字节 stdout 与空 stderr 完整保留，Job 清空、正常关机，无新矩阵行。详见[首次执行结果及准确 COFF 栈帧定位](A750P0-DIAGNOSTIC-V4-FIRST-EXECUTION-RESULT-2026-11-04.md)。后续只修复独立 V4 的大局部堆分配，不改旧严格规则；旧包和结果保持原样。

## 栈修复的准确 Guest 重编译与静态回归

新构建 `2f4bd7b36673495c836f2d99095722ef` 已于 `2026-11-04T09:57:52Z` 正常结束：命令 exit 0、Job 清空、四份原文完整，Guest 后置守卫通过，准确 VM 正常 Off，helper 原文件不变并释放锁。新源码 SHA-256 `AF7866A697968F138DD6BD7D84ACC06B24E328DACFF0629C2F9795294155D9BE`，98531 字节；12 文件闭包 manifest SHA-256 `5152DF52F42609ADC92D13D555CBCD2518F8B77650B772AF4B8F4F5622D7364B`。

准确 EXE 为 215040 字节，SHA-256 `DF874CE613820795DCC1A28B4241C8DA428138D6C73952A425C7507E67BAE899`；OBJ 为 1269936 字节，SHA-256 `EFF8F78A7DEC10537AD8A9780221A084604E83DB09446AC529753CFA18BA1905`。原始请求 SHA-256 `809C4313D264E9104D2F5219C9712D07A83B53B956C90E50717CBC2EA4D21287`，Guest 持久化构建结果 SHA-256 `6A796AB106534BDDFF4E3DD841BD6B2E4748290FD4FDEA8097187028A72B06D0`。HOST 副本仅作数据审核，COFF、PE 防护及准确 Guest Winsock 导入解析通过。

新增独立审核器从真实 COFF `.pdata` relocation 绑定 `.xdata` UNWIND_INFO，计入固定分配、寄存器 push 和返回地址，再保守遍历本地代码引用；尾调用和回调引用也按嵌套计算。准确旧对象拒绝：1142944 + 131072 > 1048576；新对象实际引用图最长链 790024 字节，额外保守路径最大 794400 字节，加 128 KiB 未建模余量后仍剩 123104 字节。PE 必须保持 1 MiB 栈。它是编译固定帧回归，不证明 CRT/系统/异常路径的完整运行栈上界。

18 项新纯检查通过，连同编译审核、来源、Guest 静态制品、bindings 及 workflow 为 119 项；其中含完整审核入口拒绝大栈对象的新检查，未用 mock 绕过栈审核。WinPS 5.1 的 191 项入口纯检查通过。此时新 EXE 尚未执行，新云端整轮结果待后续记录。

## CI #108 全部通过

[CI #108](https://github.com/KleeCat/claude-network-guard/actions/runs/41811852391) 在 `1e30188fa5ffbc3a5f9a318da073bddff41b9d29` 的七作业全部成功。Ubuntu Python 为 353 + 128 + 149（630 项）分组；V4 Windows 作业另跑 56 项重叠检查，真实 MSVC 两模式的完整编译、链接、COFF/PE/import 审核通过。新 Writer 的实际编译帧回归同样得到最大 794400、余量 131072、PE stack reserve 1048576，未执行两个云端输出，owned 目录删除成功。WinPS 5.1/PS7 各 191 项 V4 Guest 纯检查通过；只读作业的 Windows Python 62 + 93、既有进程监督、三诊断工具及 V3 Writer 对象/链接审核均通过。不同测试层有重叠，不合并为独立用例总数。

新准确 Guest EXE 的第二次独立 Execute 使用 `cafede5f67744103925957102e1d7d92`，绑定已通过固定帧与导入审核的准确构建、请求和结果哈希。此段只记录启动，最终诊断结论以后续结果文档为准。
