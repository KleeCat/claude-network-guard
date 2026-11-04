# 已提交过滤器后 Worker 直接退出 V1：源码与构建准备

本文件保留准备阶段历史状态；后续已完成[首次准确Guest实际清理样本](A750P0-COMMITTED-WORKER-EXIT-V1-FIRST-EXECUTION-RESULT-2026-11-04.md)。下文“尚未取得”等表述对应各段当时状态，当前结论以实际结果文件为准。

本实验补充此前正常显式关闭动态会话以外的一个有限异常场景：Worker 在四条过滤器完整提交并 readback、独立进程观察六键存在后，调用固定 `ExitProcess(29)` 绕过局部 `Session` 和 C++ 析构。当前文件记录源码准备状态，准确 Guest 构建、实际退出及恢复结果均尚未取得。

## 触发条件与接受范围

父级首先通过新的受监督独立 reader 确认准确六键全部缺席。Worker 使用原有 `InstallTemporaryFilters` 安装相同 provider、sublayer 和四条过滤器；只有该函数正常返回后才发布动态会话、commit、四个实际 filter ID 和完整 readback 的成功事实。父级持有 worker、supervisor 和自身进程句柄及创建 FILETIME，重新核对镜像路径与固定文件身份、进程存活和 Job 归属，再运行新的独立 reader。该 midpoint 必须看见准确六键和相同四个实际 ID，才允许通过一次 compare-exchange 放行退出门。

Worker 随后固定调用 `ExitProcess(29)`。旧 supervisor 对该退出保留 `Outcome::WorkerError`，收净 inner Job 后返回 33；新入口明确保持普通 `Succeeded()==false`，不会把此异常过程当成普通运行成功。父级仍持有句柄，按顺序确认 Worker 与 Supervisor 退出、创建身份不变和 rescue Job 实际为零，再关闭 Job。任何超时、错误、应急 TerminateJobObject 或在确认空之前关闭 Job 都无法成为接受样本。

在进入可能修改 WFP 的流程前即记录 attempted；随后无论安装、midpoint、异常退出或清理失败，都尝试新的独立 final reader。只有初始缺席、完整安装、唯一 gate、固定异常组合、正常收净进程树、最终准确六键缺席和双时钟顺序均通过，才返回入口退出码 3 / `EXPECTED_FAULT_CLEANUP_SAMPLE`。出口 2 表示未建立清理样本。没有 Probe、listener、网络连通性或矩阵调用。

这只检验当前固定 Guest 与固定异常的一次清理观察，不证明持久网络 fail-closed、完整故障覆盖、进程事件 PID 归因、OS 同步 API 硬返回期限或生产防泄漏。新纯核心的相关证明字段始终为 false。旧 V3/V4 13 文件、30 项严格 oracle 和历史 28/30 结果不改写，生产继续 NO_GO，PR 继续 Draft。

## 原始证据与局限

输出分别保留三个 reader 和 fault tree 的 PID、创建 FILETIME、held handle / identity / image / Job 检查、实际 exit、Job 计数、错误和双时钟。六键使用规范 GUID 字段顺序序列化，避免 Windows GUID 内存布局与可读 GUID 混淆。四个 ID、安装发布、门释放、Worker acknowledge/exit call 和实际进程退出观察均单独记录。

安装成功字段来源明确为 `SUCCESSFUL_UNCHANGED_INSTALL_RETURN`：旧安装函数正常返回蕴含的成功事实。安装失败没有新增逐项 API 状态插桩，不能声称 engine-open、transaction-begin、commit 字段包含各次真实失败 API code；失败保留统一错误、原异常文本和 native primary code，无法满足接受条件。

新父级 adapter 复用原 `Shared`、`Spawn`、`Supervisor`、`Worker` 和 `Dispatch`，只增加持有身份与一次 parent hook。初始、midpoint 和 final reader 都独立派生自己的 supervisor/worker。EXE 以只读共享锁固定并核对 HOST 审核所得 SHA-256。所有实际运行仍需准确零网卡 Guest 的原有环境确认、固定入口参数、32 位小写十六进制 nonce 与精确 stdin 确认语句。

## 构建、包与静态检查

生产闭包为旧 13 文件加三个新文件，共 16；加纯 fixture 共 17 文件。新 Guest 驱动逐项固定生产源字节数和 SHA-256，使用已存在的三份工具身份和准确生成绑定头，不运行工具。旧工具文件在 Guest 构建及执行期间分别锁定和重哈希；驱动只保留既有 AppID 元数据，实际安装仍由旧 native 函数重新查询并核对 AppID。

HOST 构建输入共 20 个文本文件：16 源码、绑定头、两份 PowerShell 和 request。准确构建动作尚未排队。它沿用既有 exact-VM 守卫、临时 2 GiB 启动内存、结束后原 4 GiB 及其余设置恢复、只读 compiler helper 锁、完整捕获、未知 native 状态应急收尾和正常 Off 核对。Windows PowerShell 语法检查、6 项内存/启动恢复和4项 malformed-return 清理检查已通过；这些是构造检查，没有访问 VM。

新增云端第九个作业只编译、链接和审核 Writer、默认只读 image 与纯 fixture，执行前检查真实 COFF/PE、导入及固定栈帧；实际 Writer 与只读 image 均不执行、不上传。Writer 禁止 Winsock、网络事件、Audit、注册表写入和 WFP delete 导入。新栈审核要求真实编译路径包含 `fault_run → fault_hook → observe → reader_run`，避免遗漏 parent 同一栈上的嵌套 reader；保留默认 1 MiB reserve 和128 KiB 未建模预留。只有纯 fixture 完成自身 COFF、PE、导入与栈审核后可执行，全部拥有产物最终删除。完整运行栈上界仍不在此证明范围。

已完成严格 GCC、ASan/UBSan、泄漏和 Linux 1 MiB 栈限制下的1920项纯核心检查。37项新增编译审核构造检查与相关回归合计161项通过；WinPS5.1 的334项 Guest 驱动构造检查通过。新增 HOST 文件复核器的36项构造检查通过，实际未排队包16源码/20文件的格式及全部哈希核对通过；准确 hosted MSVC、PS7、实际 Guest 制品复核和执行结果待后续补充。

## 完整 hosted Windows 复验

[CI #119](https://github.com/KleeCat/claude-network-guard/actions/runs/41849221964) 在 f0b2205 上九作业全部成功。Linux 三组 Python 分别353、128、296项通过；不同层次不合并为独立真实场景总数。新作业的三个输出全部完成严格 MSVC 编译和链接，实际 COFF、PE 与导入审核通过，WinPS5.1和PS7各334项 Guest 构造检查通过。

准确 Writer 的保守固定帧引用链最大202024字节，独立核对的嵌套 midpoint 路径144240字节、initial/final reader路径140176字节；纯 fixture 的准确路径32720字节。各自加131072字节未建模余量后低于默认1048576字节 reserve，未提高 /STACK，仍不构成完整运行栈上界。只有通过自身静态检查的纯 fixture 在云端执行，1920项全部通过；Writer与默认只读 image未执行，拥有源码副本和所有原生输出清理成功。

随后将准确20文件包、request和单次BuildOnly动作008送入既有授权 broker。该步骤将生成 Guest 的准确新产物；完成后仍须独立文件复核，不能把云端 fabricated binding 对应的构建当成实际 Guest 构建或 WFP 结果。
