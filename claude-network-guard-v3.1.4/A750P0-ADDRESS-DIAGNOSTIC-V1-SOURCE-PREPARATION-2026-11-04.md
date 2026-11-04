# 独立 IPv4 地址差异诊断 V1：源码准备

本文件保留准备与构建各阶段的历史状态；后续已完成[首次准确 Guest 实际执行，12/12 行为匹配](A750P0-ADDRESS-DIAGNOSTIC-V1-FIRST-EXECUTION-RESULT-2026-11-04.md)。下文“尚未执行”等表述对应各段当时状态，当前结论以实际结果文件为准。

本实验用于补充旧 30 项矩阵没有实际覆盖的 IPv4 地址条件。第九次 V4 的实际结果仍为严格 28/30；本文件中的新源码和构造检查不能改写那次结果，也不表示新的 Guest 实验已经执行。

## 实验变量与正控

两个合作接收器分别准确绑定 TCP4 `127.0.0.1:7898`、`127.0.0.2:7898`，启用 exclusive bind，并通过实际 getsockname 和独立端点表检查核对地址及监听进程。每阶段固定四次调用：

| 阶段 | invocation | 进程身份和目的地址 | 预期 |
| --- | --- | --- | --- |
| Baseline | 0、1、2、3 | Target/.1、Target/.2、NonTarget/.1、NonTarget/.2 | 四次完整请求及 ACK |
| Active | 4、5、6、7 | 同上 | 仅 5 预期阻断，其余三次完整请求及 ACK |
| Recovered | 8、9、10、11 | 同上 | 四次完整请求及 ACK |

所有调用都使用 TCP、7898 端口和相同的 50 字节请求/ACK 协议，只改变目的地址和进程身份。Active invocation 5 的目的 `127.0.0.2:7898` 满足端口和 TCP 条件，只触发 Target AppID AND IPv4 remote-address-not-equal-127.0.0.1 的地址过滤条件。新 Target 与 NonTarget 从同一独立源码构建为不同镜像，必须重新取得实际哈希和准确 AppID；不能复用旧工具绑定。

请求为 `CNG_ADDR_REQ1 <32 位小写十六进制 nonce> <两位 invocation>\n`；ACK 为 `CNG_ADDR_ACK1 ...\n`。两者准确为 50 字节，含 LF，不含 NUL。nonce 和 invocation 同时出现在实际报文与原始诊断记录中。

## 原始调用、进程与恢复证据

Probe 在 connect 前显式 bind `127.0.0.1:0`，立即取得实际源地址及分配端口；结束前再次 getsockname 核对 tuple。每次 select、send、recv 和清理调用分别保留 signed return、即时 WSA error 和耗时。pending connect 的 SO_ERROR 值与 getsockopt API 本身的错误分开保存。短 ACK、错误 token、缺少具体源 tuple、超时、输出截断或清理失败均不会成为预期阻断。

父流程每次最多保留 32768 字节原始输出，并记录准确 PID、process creation FILETIME、开始/结束时窗、退出码、EOF、部分输出和错误。Probe 使用独立 Job、显式继承句柄清单、挂起创建和恢复前 Job 核对；外层另有独立 supervisor/worker 与创建时 Job 约束。原始数据不完整即停止推进。

初始六键观察必须经过独立受监督交付且全部缺席，才进入 Baseline。Active 结束或失败后始终尝试独立六键恢复观察；只有全部四条 Active 记录完整、动态会话显式关闭、worker 停止、Job 空、清理无误、准确六键全部缺席且活动至恢复观察小于 60000ms，才进入 Recovered。完整但行为不符合预期的 Active 数据可以在安全恢复后继续收集 Recovered，最终矩阵仍保持失败。不同阶段的时序和 PID/creation 组合也分别核对。

这些检查保留观察到的过程证据，不构成操作系统同步 API 的硬返回期限或任意故障下的完整恢复证明。

## 接收器和既有事件关联

监听器最多保存 16 条交换记录、每条最多 256 次调用。它处理 TCP 部分收发，并在至多 100ms 等待切片之间检查 parent、stop 与 heartbeat。每条交换保留实际 accept、local/peer tuple、精确请求、发送 ACK 字节数、独立调用记录及高精度 FILETIME。错误 token、重复 invocation、溢出或不完整清理都会使 collector 不完整；完整零行也不能证明阻断。

只有持有的 parent/listener 身份、稳定共享快照、正常退出和 Job 空均确认后，父级才取得快照并关联 11 个正控。每项需要自己的完整成功 Probe、相同 nonce/invocation、相同具体源/目的 tuple、位于 Probe 时窗内的唯一完整交换。invocation 5 始终不是正控，缺少接收记录不会被解释为阻断。

地址阻断关联器只接受完整 Active 数据、独立且完整的既有事件查询，以及唯一 ClassifyDrop 的准确 AppID、`filter_ids[0]`、实际查询到的 V4 layer、OUT、loopback、TCP、远端 `127.0.0.2:7898`、本地 `127.0.0.1:<Probe 分配端口>` 和 Probe 自身时窗。采集器从同一次 FwpmNetEventEnum2 行保留 local 字段。新的只读 observer 还核对返回目标 AppID 的准确哈希；缺字段、事件重复或查询不完整均不能匹配。没有事件 PID，也不能用时间、tuple 和 AppID 匹配代替进程创建身份归因。

独立 ALL-state TCP4 快照包含两地址的 7898 端口及 wildcard 冲突。TIME_WAIT 仍使即时 Released=false；后续有界只读消退采样单独记录，不能改写即时判定。父级 Stop 不直接查询端点表，端点观察由独立 worker 执行。

## 验证状态和范围

主代理已分别严格 GCC 编译并运行五组纯构造数据检查：Probe 2068、三阶段核心 1391、listener 2530、关联器 599、端点消退 861。对应组件的 ASan/UBSan 检查也通过。这些数量属于不同层次，不合并成独立真实场景总数。

新增 Windows 入口已接通独立阶段 worker、六键恢复、准确事件、监听交换和有界端点消退。26 文件递归闭包及旧 13 文件固定身份检查通过；32 项新增编译审核构造检查和相关回归合计 147 项 Python 检查通过，现有三组静态检查分别为 353、128、186 项且全部通过。新增云端第八个作业将分别审核默认只读、Writer、两份 Probe 与五个纯 fixture 的 COFF、PE、导入，以及新实际调用路径的栈帧；准确 MSVC 和 Guest 结果尚未取得。Windows PowerShell 5.1 的 327 项 Guest 驱动构造检查通过；本机没有 PS7，兼容性由新增云端作业核对。云端只允许执行构造数据 fixture；实际工具和 Writer 只做静态编译审核及删除产物。Guest 驱动分别提供 ToolsBuildOnly、BuildOnly 和 Execute，构建模式不会执行 Probe 或 Writer。两个新工具需要准确 AppID 和生成绑定头；Writer 构建及执行还必须核对工具准备结果、nonce、源码集合、工具行和生成头的来源。真实新实验必须使用准确 Guest 新构建产物，再独立完成 HOST 静态复核后运行。

旧 V3/V4 源码、旧 Probe、旧 30 项预期与所有历史实际记录保持各自原貌。当前没有本地址实验的真实执行结果；PID/进程创建身份、OS 硬期限和生产防泄漏仍未验收，生产继续 NO_GO，PR 保持 Draft。

## 首次实际 Windows 静态构建

[CI #116](https://github.com/KleeCat/claude-network-guard/actions/runs/41840854760) 的原有七个作业全部通过。新增地址作业的九份输出均严格编译和链接成功，PS5.1 与 PS7 的 Guest 构造检查各为 327 项通过。准确新 Writer 的保守固定栈路径最大 800040 字节，加 131072 字节未建模预留后低于默认 1048576 字节；这不构成完整运行栈上界证明。

该地址作业在导入审核阶段失败：沿用旧 V3/V4 的 required 集合要求 `GetExtendedUdpTable`，本 TCP4 实验没有该调用，且未使用的 legacy 代码已被链接器删除。因此 fixture 尚未在此次云端运行；所有拥有的临时输出已清理，没有运行 Probe 或 Writer。新地址审核器使用独立 required 集合，仅去除该 UDP API 要求，并核对其余 required API 来自正确 DLL；旧审核器不改写。新增缺少 TCP、缺少其他 required、错误 DLL、未解析 ordinal、禁用 API 和失败导入原文保留检查。

新增 HOST 文件复核器对准确 Guest 包、result、原始捕获、导出、两 Probe COFF/PE/imports、实际 AppID 字节及固定绑定头分别核对；Writer 还必须重新复核原工具证据并检查准确新入口栈帧。它不会在 HOST 执行制品，也不会把 Guest API 观察值描述成独立重查询。当前 37 项地址编译审核检查、37 项 Guest 制品构造检查通过，修正后的云端结果仍待取得。

## Windows 构造测试栈修正

[CI #117](https://github.com/KleeCat/claude-network-guard/actions/runs/41842051816) 的原有七个作业继续全部通过。地址作业的九份输出已全部通过 COFF、PE 和导入审核，新 Writer 的准确编译栈路径仍为 800040 字节。随后 Probe 2068、listener 2530 项构造检查通过；三阶段 fixture 非零退出且没有断言文本，后两组未执行，不能把该作业写成通过。拥有的临时输出已完整删除，Probe/Writer 未执行。

三阶段 fixture 含大量按值 Backend 和 Phase 构造对象。GCC 测得其 main 固定帧为 535296 字节；本次将这些构造对象和副本改为堆存储、三份 Phase 原地初始化后，main 为 6592 字节，1391 项原检查全部保留。Evidence main 原为 26912 字节，无需修改。两组严格 GCC、ASan/UBSan 和 Linux 1 MiB 栈限制均通过；旧 fixture 在 Linux 1 MiB 限制下也通过，因此 Windows 退出原因仍需通过准确 MSVC 后续结果判断，不能只凭 Linux 推断。

现在五个纯 fixture 也必须在执行前检查准确 main 的编译固定帧引用链，并保留 128 KiB 预留、默认 1 MiB PE 栈；不允许提高 /STACK 绕过。执行时逐项保留实际退出码。新增构造检查拒绝无 main 帧和超预算 fixture，地址审核共 39 项。生产 21 源码和已准备工具包的身份均未因此改变。

## 完整云端复验及准确 Guest 工具构建

[CI #118](https://github.com/KleeCat/claude-network-guard/actions/runs/41843180857) 在 e2cf857 上八个作业全部成功。新增地址作业的九份输出通过严格 MSVC 编译、COFF、PE 及导入审核；WinPS5.1 和 PS7 各 327 项构造检查通过。五组原生纯 fixture 分别为 Probe 2068、listener 2530、三阶段 1391、事件关联 599、端点消退 861，实际退出码均为 0。逐项执行前的保守固定帧引用链分别为 44152、520672、163880、48968、27344 字节；准确 Writer 路径最大 800040 字节，均在默认 1 MiB reserve 内另留 128 KiB 余量。实际 Probe 和 Writer 未在云端执行，所有拥有的输出清理成功；栈审核仍不等于完整运行栈上界。

随后在准确零网卡 Guest 完成独立 ToolsBuildOnly，nonce `5d2438628096440a8f0791eaa88ce0bb`。编译命令 exit0，原始捕获完整、Job 空、前后 Guest 守卫通过，两个 Probe 执行次数为 0。HOST 只读审核实际导出的两份对象、PE、导入、原始输出、实际 AppID 字节及生成绑定头，全部通过；没有在 HOST 执行制品。Target EXE SHA-256 为 `9BAF9AAE66479337E5B79ACA375CD089E8A08E48C2E14C6932037B7F483CA504`，NonTarget 为 `553C1ED1C4825D43487AA2A410C97531617C6F1EB0D0C1178B2F1DE66E6C48FD`；绑定头为 `A74F65F9537150AB97FD2B38D6E78C3CEB8C7A82C650ABA1DAE2E55587ECE68F`。Guest API 观察值没有被描述成 HOST 独立重查询，Guest 持久 result 身份与 HOST 返回 JSON 的哈希分别保留。

工具构建正常收尾，准确 VM Off、0 NIC、磁盘及 checkpoint 不变，启动内存从临时 2 GiB 恢复为原 4 GiB，其余五项内存设置逐项相符；没有主错误、清理错误或应急断电。可选编译 helper 的只读锁已释放、二进制身份不变。后续 Writer 使用本次准确工具结果和生成头，在独立构建及静态审核完成后才允许执行。

## 执行计数字段的后续修正

首次实际结果保留的 Execute 返回对象把 ToolExecutionCount 留在初始化的0，但实际十二条 Probe 原文证明它们已执行。后续驱动在 Execute 中将该字段置为 null，表示没有单独采集并验证工具执行总数；构建模式继续准确为0。成功、预期诊断失败、超时、未知 containment、捕获后异常及入口拒绝的构造路径均检查 null，WinPS5.1 共333项纯检查通过。没有改写首次结果文件或重跑地址实验；跨版本状态须使用准确原始记录和对应驱动身份。PS7复验与下一次新源码云端检查一并完成。

[CI #119](https://github.com/KleeCat/claude-network-guard/actions/runs/41849221964) 已在后续 f0b2205 上完成全九作业复验；地址驱动 unavailable 计数修正的WinPS5.1与PS7各333项检查均通过，地址五组原生纯fixture实际exit0。首次地址实验的旧原始执行记录仍保持原貌，没有因此重跑该实验。
