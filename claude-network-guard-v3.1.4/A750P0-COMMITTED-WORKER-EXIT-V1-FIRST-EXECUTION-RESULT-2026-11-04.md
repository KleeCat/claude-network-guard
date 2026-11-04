# 已提交过滤器后 Worker 直接退出 V1：首次准确 Guest 结果

2026-11-04 UTC+08，在用户持续授权的准确零网卡 Guest 中完成一次独立构建和一次固定异常实验。原始记录支持本次 **EXPECTED_FAULT_CLEANUP_SAMPLE**：四条过滤器提交、独立 midpoint 看见准确六键和相同四个 ID、一次 gate 后 Worker 实际退出29、Supervisor33、Job实际为空，新的独立 final reader 再次确认六键缺席。普通运行成功保持 false；这不是完整异常覆盖、OS硬期限或生产防护验收。

## 准确源码、构建和制品

源码为 f0b2205 的独立入口，旧V3/V4的13文件及旧严格30项oracle不变。16生产源的manifest SHA-256为 `BA1B76AB930B91491A2617CD3FC1A74C95271ED478B5E9E7A4B3F97E590FA189`；20文件包的request为 `B9B50F336E3A1E94110A302ADFA6F85D1FA1C6197FB0438B156D863533063F4D`。准确BuildOnly nonce为 `b9ec5325d5d8468eb172d629efc40f13`，execution nonce为 `e6cae35792734afa87863dac9b97e677`。

[CI #119](https://github.com/KleeCat/claude-network-guard/actions/runs/41849221964)九作业全部成功，三组Linux Python353/128/296、WinPS5.1和PS7各334项Guest构造检查、新native纯fixture1920项通过。准确cloud Writer只做严格编译、COFF、PE、导入和固定帧审核，不执行。最大保守编译路径202024字节、嵌套midpoint144240、initial/final reader140176；纯fixture32720，各自加128KiB余量后低于默认1MiB栈。它仍不是完整运行栈上界。

随后准确Guest BuildOnly编译实际exit0、Job空、完整捕获及前后守卫通过。HOST数据复核器重新读取准确包、inline raw及实际导出COFF/PE/imports，再次通过相同栈审核；没有在HOST执行制品。旧三工具锁定及重哈希，AppID字段保留原API响应的元数据；reviewer没有独立重查询API，实际安装由冻结native代码再查询并核对AppID。

| 准确Guest制品或记录 | SHA-256 |
| --- | --- |
| EXE | `FAA4428DBA25AB583E239F00308A2023A831DD7054741A28E1EDD56CA1119C70` |
| OBJ | `FBC09F10BB4141803FFB73C8CC1535BFF39221117E775D49F6E367E4097F5033` |
| Guest报告的持久build-result | `4A4146E85FBC3B5AAD066293DD7019D8A4B45FEAA3F5A7920EE4904B9A2DB65F` |
| HOST接收的BuildOnly JSON | `05C5D7B758EBEB527F7FAEC40688AC4A07643217C23D45ADC94E4F6072B4346E` |
| HOST静态receipt | `AFA8FD20DF39E8379FEEEF44181533DB1640B8C4C7EF60A09FD3BABA2D0F982B` |

BuildOnly在14:40:14UTC正常结束，准确VM Off、0NIC，临时2GiB逐项恢复原4GiB及其余五项设置。helper只读锁释放且二进制不变，没有主错误、清理错误、应急断电、候选执行或WFP写入。

## 原始记录与实际进程

运行前实际包装脚本经过Windows语法、6项内存/启动恢复和4项未知返回清理检查，另由新独立代理只读核对。执行cmd实际PID3772、creation FILETIME `134382769964367846`，正常结束exit3、contained、无timeout。它与native parent PID3972不同，不能混用。

所有reader及fault树均保留并重验held process handles、PID/creation、镜像固定与哈希、创建时Job归属、实际存活和退出、Job查询。四组parent均为PID3972、creation `134382769966165004`。八个子进程的PID/creation组合均不同。

| 场景 | Supervisor PID / creation FILETIME | Worker PID / creation FILETIME | 实际outcome / exits |
| --- | --- | --- | --- |
| initial reader | 3968 / `134382769966605328` | 3952 / `134382769966714568` | Completed1 / Worker0 / Supervisor0 |
| 安装与故障树 | 716 / `134382769967000618` | 248 / `134382769967120860` | WorkerError2 / Worker29 / Supervisor33 |
| midpoint reader | 1656 / `134382769967618729` | 2728 / `134382769967741138` | Completed1 / Worker0 / Supervisor0 |
| final reader | 1072 / `134382769968161172` | 3228 / `134382769968254423` | Completed1 / Worker0 / Supervisor0 |

四组树均实际确认Worker和Supervisor退出后再查询rescue Job为0，并持有Job至确认空，未提前关闭或进入parent应急清理。三组reader正常交付，fault的 `completed=0`、`expected_exit=0`、`VerifiedDelivery=false`、普通 `Succeeded=false`；worker/supervisor/cleanup/primary error均为0。预期异常与普通成功分别保留。

## 安装、独立存在观察、唯一退出门与恢复

initial reader完整打开只读引擎、开始和结束snapshot、关闭引擎，准确六键全部返回各自类型的NOT_FOUND且无object；四个filter ID为0。它完成后才启动故障树和实际安装。

冻结安装函数成功返回，动态会话、事务commit、provider/sublayer及四条完整filter readback通过，四个ID为 **67499、67500、67501、67502**。安装未abort，也未显式close。ID只在本次准确Guest、nonce和时窗中比较，不跨运行复用。成功API字段明确来源于 `SUCCESSFUL_UNCHANGED_INSTALL_RETURN`；失败时没有逐API失败插桩，不能把其统一错误码当成实际失败API code。

midpoint在独立supervisor/worker内查询，相同六个规范GUID全部Present、API error0且有object；四个ID与本次安装逐项一致。fault Worker和Supervisor的held身份及存活重新核对后，父级一次CAS成功释放退出门，`release_count=1`，Worker acknowledge后实际调用固定ExitProcess29。这个路径绕过局部Session和C++析构，原文的close_attempted/completed均为0。

父级随后观察到Worker29、Supervisor33和Job空，才启动新的final reader。它正常交付、准确六键全部缺席且ID全0，引擎/snapshot/close调用均成功。本轮没有Probe、listener、网络事件查询或Security5157查询。没有represented sentinel，因此不声称额外无关进程存活检验通过。

## 双时钟观察

| 事件 | UTC FILETIME | GetTickCount64 ms |
| --- | --- | --- |
| install开始 | `134382769967400561` | 45437 |
| install readback完成/发布 | `134382769967440834` | 45437 |
| midpoint查询完成 | `134382769968007439` | 45500 |
| 唯一gate释放 | `134382769968079495` | 45515 |
| Worker记录ExitProcess调用 | `134382769968096858` | 45515 |
| 父级观察Worker退出 | `134382769968130718` | 45515 |
| 父级观察Supervisor退出 | `134382769968152416` | 45515 |
| fault Job空观察 | `134382769968152491` | 45515 |
| final六键查询完成 | `134382769968427994` | 45546 |

gate释放至final查询完成，单调tick差31ms、UTC差34.8499ms；Worker记录exit call至final差31ms/33.1136ms。它们是本次记录和采样时差，不是准确OS退出时刻、最坏时延或硬返回期限。GetTickCount64粒度与UTC观测不同，两套数值分别保留，不合并或人为校正。

## 原始字节和独立复核

完整stdout **16628字节**，SHA-256 `A41AE0B79D42FEDC6FEC1F2288316A0467D3FF1329770DA50F56FC56937095B8`；stderr0字节，空文件SHA-256 `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`。固定两份输出的Base64、捕获前后长度、完整/无截断标志及磁盘文件逐字节相同。HOST收到的runtime JSON为34481字节、SHA-256 `F84A1797B082846B05F5D30BF443F127FD2F5A4CAE954638E4FF07CB6AFE2F42`；Guest报告的持久JSON为33853字节、SHA-256 `AA4BCB2B41CBAD3BBC0DD215B29D46FB15792084445E75BFB57AC9AFB0CA0ACA`。两类JSON身份分别保存；HOST没有读取并独立重哈希Guest持久JSON原始字节。

新的独立只读代理逐项检查全部打印动态字段、真实布尔类型、两份原始文件、GUID/ID、held进程状态和双时钟，并在明确以下源码前提后生成纯C++ Evidence。严格GCC重放Assess通过；更改Worker exit、parent emergency、midpoint ID、release_count的四项负例均被拒绝，主代理再次编译复核一致。原文没有序列化每个Evidence成员：install.keys由冻结入口固定赋值；recovery的kind/suffix由固定kSixKeys遍历决定；未represented的sentinel其余字段保持默认；fault ordinarySucceeded可由实际outcome/exits推得false。不能把在这些源码前提下的纯核心重放描述成“所有成员均从原文独立重建”。

完整私有证据位于 `C:\CDKTemp\CNG-Diagnostic-Continuation-213bc3e16b3b4d469495d567b0171a6b\committed-exit-v1-execution-e6cae35792734afa87863dac9b97e677-evidence`；实际EXE/OBJ不上传至仓库。

## 收尾与剩余范围

运行于14:43:20UTC正常收尾，准确VM Off、0NIC、磁盘及checkpoint身份不变、原VM Off；临时2GiB恢复原4GiB，六项内存设置逐一相同。没有主错误、清理错误、应急断电或自动重试。HOST没有运行镜像、修改网络或审计；没有改动或应用Clash配置。

本次只建立准确提交后Worker直接退出的清理样本。提交后deadline、Supervisor/parent丢失、无关进程存活、PID事件归因、OS硬期限和生产防泄漏仍需各自证据。地址实验12/12及旧V4严格28/30保持各自原始结论；生产继续 **NO_GO**，PR **Draft**，main未合并。
