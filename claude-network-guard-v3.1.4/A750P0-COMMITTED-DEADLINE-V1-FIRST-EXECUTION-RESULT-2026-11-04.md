# 已提交过滤器后 Worker 停顿与真实 Deadline V1：首次实际结果

2026-11-04 的单次准确 Guest 样本得到 EXPECTED_DEADLINE_CLEANUP_SAMPLE，原生入口退出3。Worker 在提交、独立 Present 回读与父级唯一放行后固定 Sleep45000；原 Supervisor 实际报告 Outcome::Deadline3，held Worker exit98、held Supervisor exit33，正常 owned rescue Job active0，随后新的独立 reader 确认六键缺席。此结果只接受一个有限 Deadline 清理样本。

## 输入和准确构建

旧动作010在内存预检处停止的记录完整保留，没有被重试或改写。用户回复“已释放”后，HOST只读实测可用5159212KiB，高于原3145728KiB门槛；固定4GiB、dynamic禁用的原复合准入不变。fresh动作011只排队一次，Guest BuildOnly完成；15:29:11Z正常Off、0NIC、原磁盘/checkpoint一致，六项内存设置恢复，primary/cleanup错误均无，未执行候选入口。

- Build nonce：6eda8c5e61f84d9cb1629236fc75d4e4。
- 17生产源码/21文本输入；生产清单摘要24D6A3106FCC9BF076DF58249DFAD7714F0941927B4140D99909499B66608903。
- Guest driver：269EB11B6F65F8A92F95C1B46AD60251BF1E058F9851172AA3A752200B29D771。
- Request：0EBCF1CE7C7DED368841D3B778F45778E2640D011EFDEE6B4B6ED7286B1E5A99。
- 实际EXE：B76B6BD4D6E9DECBE416C0B05641BAAFA803DD7942E467356C347AB4E751F36C。
- 实际COFF：2DF172EA7490FD2BAD871C69895EF99299AB710768F802DF97869CBD203C7C4F。
- Guest报告的持久build result：55619字节，464CEFAB3AC1A9FC499DC75DBB5E2253A6CFD698990E45A2A16536F637E95F71。

HOST上的data-only reviewer核对完整包、原绑定语法及保留工具身份元数据，审核实际导出COFF、PE、导入和固定帧。最大202216、Worker198680、嵌套midpoint144832、initial/final140672字节，加131072余量均小于默认1048576 reserve。十个作业全部通过的[CI #120](https://github.com/KleeCat/claude-network-guard/actions/runs/41853521815)与准确Guest构建各自保留证据；HOST未加载或执行导出images，固定帧审核不代表完整运行栈上界。

## 单次运行012

执行nonce为c0c3a46fa8ff4fba87e5581ab5b51767。准确外围绑定静态receipt、build result及EXE哈希，经独立全文审核和Windows Parser、6项内存/启动恢复、4项malformed-return纯检查后，仅排队一次。180000ms native Job与300秒HOST等待界限、两份raw每份2MiB/总4MiB、unknown containment应急处理保持原约束。

前后Guest guard均为DESKTOP-PKUS0NG、build26300、准确SID、管理员、Microsoft Virtual Machine、China Standard Time和0 physical NIC；UTC分别15:31:53.4158048Z与15:32:25.2659303Z。返回ContainmentVerified=true、TimedOut=false、primary/cleanup无错误。15:32:28.1518869Z外围正常结束，EmergencyVmOff=false、OriginalMemoryRestored=true、AutomaticRetry=false；VM Off、0NIC、原磁盘/checkpoint一致，Startup4294967296、Minimum536870912、Maximum1099511627776、DynamicMemoryEnabled=false、Buffer20、Priority50六项全部还原。

cmd容器PID3776、创建FILETIME134382799148146321，仅为外层命令身份。原生入口父级为held PID3884、创建FILETIME134382799149968227；不得混同两者。

| 观察树 | Supervisor PID / 创建FILETIME | Worker PID / 创建FILETIME | 实际结果 |
| --- | --- | --- | --- |
| initial | 3812 / 134382799150326646 | 3844 / 134382799150417940 | 六键Absent、正常reader交付 |
| fault | 1636 / 134382799150650894 | 988 / 134382799150744829 | Outcome3、Worker98、Supervisor33、正常Job0 |
| midpoint | 1380 / 134382799150972520 | 2248 / 134382799151065231 | 六键Present、四ID一致、正常reader交付 |
| final | 3780 / 134382799450727198 | 3848 / 134382799450831299 | 六键Absent、正常reader交付 |

所有身份均来自实际held handles及创建时间检查。六键使用规范GUID字节A75032207A324D008000000000000001/02/11/12/13/14，四个实际filter ID为67499、67500、67501、67502。initial与final分别得到各对象准确not-found返回值；midpoint六项API成功、返回对象，四ID与install一致。三个reader均为不同的Supervisor/Worker创建身份，完整读API及正常清理均满足准入。

## 两个实际时钟与清理

| 时点 | 实际GetTickCount64 |
| --- | ---: |
| parent Spawn前起点 | 45406 |
| Shared / Supervisor起点 | 45421 |
| 唯一CAS release | 45468 |
| Worker acknowledge / stall mark | 45484 |
| held Worker退出、Supervisor退出、Job清空与fault finished | 75421 |
| final query开始 | 75437 |
| final tree finished | 75453 |

两个起点相差15ms；release在Supervisor起点后47ms、剩29953ms，符合至少5000ms放行余量。stall在起点后63ms，实际context起点45421、execution30000、请求Sleep45000、唯一publication1；fallback未调用，exit code与时间戳均0。stall时Shared.worker_exit259只表示尚未回填的元数据，最终98来自信号后的held Worker handle。

Supervisor起点至held退出观察为30000ms，parent起点至fault finished为30015ms，满足本例40000ms观察预算。fault finished的UTC FILETIME为134382799450717541，与fault tree开始134382799150642125相差30007.5416ms；两种时钟分别保留，不以UTC反推单调起点。fault树无parent应急清理、无提前关闭rescue Job、无普通完成、无VerifiedDelivery；没有Probe、listener或Security查询。final确认缺席后，三个reader与fault树均正常收净。

## 原始证据与独立重建

- stdout：20242字节，3FDA6CDFAFDF526214FFFAD936D8A775777ED2DA4D78F25A8107EE7EA89B976C。
- stderr：0字节，E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855。
- HOST返回JSON：39544字节，E319E6E923B19298BD5262979EE359586A753D920FAAB33B07F08F73CB601585。
- Guest报告的持久result：38919字节，82127ED0905A1A188065C59C6F553E6DA2D0A2A43F39F40E70D99C109E4988DC；HOST未独立重新取回该持久文件，保持“报告身份”的范围。

HOST逐项核对两份raw原文件、inline Base64、观察前后长度、SHA-256、total与partial/truncated=false。独立复核从准确原始输出读取506个数值/布尔字段，规范GUID、所有恢复行、安装、持有身份、双时钟、gate/stall/fallback与sentinel字段全部进入新的portable C++ Evidence，严格GCC编译后重新计算Assess，得到cleanup_sample_accepted=true；六项突变负例均拒绝。没有用Good fixture的成功值补齐遗漏字段，也未运行原Windows image。

这证明固定Guest、固定源码与固定停顿方式的一次Deadline清理。sentinel represented=false，本样本没有无关进程存活证据；Supervisor死亡/父级死亡不由此样本证明。普通成功、PID事件归因、完整栈、OS硬截止、持续网络fail-closed及生产防泄漏均未证明，宽泛证明字段保持false。旧严格30项oracle和历史28/30未改，生产NO_GO、PR Draft、main未合并。
