# 已提交过滤器后 Worker 停顿与真实 Deadline V1：源码准备

本实验单独验证提交后的真实监督器截止时间路径。此前直接 `ExitProcess(29)` 的[首次实际样本](A750P0-COMMITTED-WORKER-EXIT-V1-FIRST-EXECUTION-RESULT-2026-11-04.md)保留原结论；新入口没有改写旧 V1、V3/V4、30项严格 oracle 或历史28/30结果。后续已取得本入口[首次实际Guest Deadline结果](A750P0-COMMITTED-DEADLINE-V1-FIRST-EXECUTION-RESULT-2026-11-04.md)：Outcome3、held Worker98/Supervisor33、正常Job0和新final六键缺席；以下准备及首次内存预检记录按实际时序保留。

初始独立 reader 必须确认准确六键缺席。原 `InstallTemporaryFilters` 正常返回并发布四个实际 ID 后，新的受监督 reader 必须观察六键全部 Present，且四 ID 与安装一致。父级核对实际持有的进程句柄、创建 FILETIME、镜像、Job 和存活信息，以一次 CAS 释放门。Worker 发布 acknowledge、实际 context 起点、30,000ms执行预算和唯一 stall mark，随后固定 `Sleep(45000)`；期间不调用 `RequireAlive`，以便触发原 Supervisor 的真实 Deadline，而非合作式自退。若 Sleep 返回则 `ExitProcess(28)`，此 fallback 无法成为接受样本。

新纯核心检查实际两个单调时钟起点：parent 在 Spawn 前的起点和 Supervisor 在 Worker 创建前的 Shared.started，起点偏移最多5000ms；放行必须距离 Supervisor 截止至少5000ms。只有原 Supervisor 实际返回 `Outcome::Deadline(3)`、held Worker exit98、Supervisor exit33，普通完成和 VerifiedDelivery 均false、正常 owned Job收净、无 parent 应急救援，并在 parent 30,000+10,000ms观察预算内完成，才继续接受判断。随后新的独立 reader 必须确认准确六键缺席，且和先前 reader/fault tree 使用不同子进程创建身份。

输出逐项序列化重建 `deadline::Evidence` 所需字段：规范安装 GUID、四ID、恢复 row kind/suffix、完整观察与持有身份、双时钟、gate与stall计数、实际预算与context、fallback全部字段、普通成功和 sentinel 全字段。实际 Shared.worker_exit 仅标记为 stall 发布时元数据；最终 Worker exit 来自 held handle，不能混为相同来源。安装成功 API 字段仍来自原安装函数正常返回的成功蕴含，未增加失败 API 逐项插桩。

接受出口3 / `EXPECTED_DEADLINE_CLEANUP_SAMPLE`只表示这个固定 Guest、固定源码、固定停顿方式的一次清理样本。出口2 / `DEADLINE_CLEANUP_NOT_ESTABLISHED`保留失败或缺失证据。无 Probe、listener 或 Security 查询，不证明持续网络 fail-closed、PID事件归因、Supervisor/父进程死亡、无关进程存活、完整运行栈、OS同步API硬期限或生产防泄漏。相关宽泛证明字段始终false，生产NO_GO、PR Draft、main未合并。

生产 include 闭包17文件，为旧13文件加原 committed-worker-exit 核心/Windows adapter、新 deadline 核心和入口；加纯 fixture 共18源码。完整编译清单摘要 `3D32CA9386D5732F85B0684755B12FF492A7A558BF2B4990376482A2AD0AAD16`，生产清单摘要 `24D6A3106FCC9BF076DF58249DFAD7714F0941927B4140D99909499B66608903`。Guest输入21个文本文件，逐项固定17源码、绑定头、两份PowerShell与request的字节数和SHA-256。复用原有三工具身份与实际绑定，不构建或运行工具；因复用固定adapter，执行哈希环境变量仍为 `CNG_COMMITTED_EXIT_EXE_SHA256`。

新增第十个 hosted Windows 作业编译/链接 Writer、默认只读 image 和纯fixture；审核实际 COFF/PE、DLL导入、默认1MiB reserve及128KiB未建模余量，必须找到真正 Deadline anchors 与 `fault_run → fault_hook → observe → reader_run` 嵌套路径。Writer 必须从kernel32/kernelbase导入Sleep，禁止网络、网络事件、Audit、注册表写入和WFP delete。只有纯fixture通过自身导入和栈审核后可执行；实际images不执行、不上传，拥有源码副本和产物最终删除。

已完成2013项严格GCC纯检查；另有ASan/UBSan、泄漏和Linux1MiB栈检查由独立实现复核通过。40项新编译审核和42项HOST文件复核构造测试通过，实际未排队的17源码/21文件包全部哈希及格式核对通过，Windows PowerShell5.1的342项纯Guest驱动检查通过。单次BuildOnly动作010已准备但尚未排队，Windows Parser、6项内存/启动恢复及4项malformed-return纯检查通过，没有访问VM。其后仍须真实hosted MSVC/PS7、准确Guest构建、独立静态复核及单次真实运行；这些待证项目不能由纯构造通过替代。

## Hosted Windows结果与HOST预检

[CI #120](https://github.com/KleeCat/claude-network-guard/actions/runs/41853521815)在8ae96b9上十作业全部成功。Linux三组Python分别353、128、378项通过。新作业WinPS5.1和PS7各342项纯Guest检查通过，三个准确MSVC输出均完成COFF/PE及导入审核。Writer最大保守固定帧引用路径202216字节，独立Worker路径198680字节，嵌套midpoint144832、initial/final140672；纯fixture35792。各自加131072未建模余量后低于1048576 reserve，未改变/STACK，仍不构成完整运行栈上界。只有纯fixture执行，2013项全部通过；Writer/默认只读image未执行，拥有产物清理通过。

唯一BuildOnly动作010在HOST内存预检处失败，尚未执行Set-VMMemory、Start-VM、Guest上传、编译或候选入口。最终准确VM保持Off、0NIC和原磁盘/checkpoint；temporaryMemoryTouched=false，原设置未改动，不能把OriginalMemoryRestored=false误读为修改后恢复失败。原复合预检要求固定4GiB且禁用dynamic、HOST可用至少3145728KiB；随后只读HOST测得约2.8–2.9GiB，低于既定门槛。清理WSL任务缓存后仍未达标，已请求用户释放约512MiB；没有关闭用户应用、降低门槛或反复启动。

保留010失败全部记录，另准备fresh nonce的BuildOnly动作011，源码/驱动/绑定字节未变，只有request nonce与外围身份不同；17源码/21文件哈希核对、独立wrapper复核、Windows Parser及6+4项纯恢复检查均通过。准备时011尚未排队，等待内存条件实际变化。随后用户释放内存，HOST可用5159212KiB；011与经实际制品审核后的012各单次执行成功，正常Off/0NIC/六项内存还原，无应急和自动重试。完整结果及有限证明范围见上述首次实际记录。
