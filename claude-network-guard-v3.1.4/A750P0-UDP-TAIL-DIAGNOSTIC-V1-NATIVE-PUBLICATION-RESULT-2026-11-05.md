# A750 P0 UDP tail 原生发布修复后的实际构建与执行记录 — 2026-11-05

当前记录准确源码 `e092dd941665175b9dd5175546c3282d6c093174` 的后续验证。
[CI #145](https://github.com/KleeCat/claude-network-guard/actions/runs/42023542401)
在该 head 上由 `workflow_dispatch` 单次触发，25 项作业全部成功。此前
[首次实际记录](A750P0-UDP-TAIL-DIAGNOSTIC-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)
中的 Execute061 仍是被拒绝的捕获：完整原三十项严格匹配 28/30，未接受任何
尾部值。稍后的目录元数据和 Host 文件对照不能补写其缺失内容。

## 修复及来源边界

新的短生命周期 Probe 用显式 `NTDLL!NtSetInformationFile`、原生 class10、
NULL root 和准确简单文件名执行同目录、禁止替换的重命名。保留原目录
share-read、独占源文件、受界 write/flush、复制降低权限句柄后关闭 writer
的顺序。只把准确终结 status0 当作发布成功。意外 pending 分支在调用前
已持有缓冲区、IOSB、源句柄及目录句柄，并保留至专用 Probe 进程退出；
实际 pending 尚未观察，不能把该资源策略移用到长驻服务。

修复没有改写冻结 V4 Writer、原 Probe Packet、原三十调用或原严格规则。
原生能力的 COFF/PE/DLL 审核只扩充两个新 Probe 角色；Endpoint 和 Writer
保留各自原能力门。目录检查只证明受控实验目录的边界，没有任意管理员
或内核攻击下的路径安全证明。

本记录使用三类不同结果身份：Guest 保存结果的返回描述符、outer 保存
结果的返回描述符，以及实际留存的 Host remoting 字节。前两者本次没有
另外读取 Guest 磁盘；实际 Host return 的长度和哈希由保留字节直接计算。
后续 Execute 的 `ExpectedBuildResultSha256` 绑定 Native 保存的 V4 build
身份，不能使用 outer 或 Host return 哈希替代。

## Tools067 实际构建

Build nonce 为 `d933589b56464a8b8fd06467a1566f41`。单次 action067 于
14:32:11 UTC 发布，14:33:36 UTC 正常完成，发布门 RAM 为 4,687,284 KiB。
准确零网卡 VM 正常 Off，六项原内存设置恢复，Host 首错为 null、清理错
为空，compiler helper 锁释放且文件未改。BuildOnly 路径只编译和导出，
没有运行 Probe、Endpoint 或 Writer。

| 实际制品 | 字节 | SHA-256 |
|---|---:|---|
| Target Probe EXE | 83,968 | `3B6EFE37E99CF5AC650EF0AAF3A95F589D6693D5C58F6DE2B140AA0F60E59637` |
| NonTarget Probe EXE | 83,968 | `DD2BF1C325D4C28B761B950B04D77E202736775AE1656B08EBDDB80C7B29CA64` |
| Endpoint EXE | 40,448 | `DEA587CB06FA41CBA39A35F72374E2486D69EB5A87E5778EC118CA0F4BFC7C85` |
| Host 原始 return | 76,086 | `5A5BC4FA60C76F84CBFF60E38EFDF95830431C1CBFEE8E51CC695AC1880C5BF4` |
| Root accepted Tools receipt | 17,534 | `C8DE74831A4FA84EE9855EC1E98A39BF3517DA1CB36335E11EA624744DB22D26` |

十二份 payload 总计 1,441,283 字节。独立 PE 解码确认两个 Probe 各有
12 个 DLL、101 个 import token，原生入口准确为
`NTDLL!NtSetInformationFile`，没有旧 Win32 rename、额外 Nt/Zw 或动态
加载入口；Endpoint 的 12 个 DLL、117 个 token 没有新增原生能力。
实际 AppID status0、路径、哈希和 generated binding header 均已核对。
Probe、Endpoint 的有限编译帧链分别为 4,968 和 11,160 字节，各加指定
131,072 字节余量后低于 1 MiB reserve。

独立复核完成 39,803 项有限文件及结构检查，99 份固定输入最终复读不变，
另行从实际文件重算产品 canonical receipt，与 Root accepted 原件逐字
相等。文字报告 3,681 字节，SHA
`2412722C3937CB56280EB6258A086111B708D2C0BC5F9B1CFD1B8E417A4DB5F2`。
这些检查主要涉及 COFF 记录、重定位、帧和文件，不是额外真实网络用例。

## Writer068 实际构建

Build nonce 为 `dd83340b43384cfea0611a35d2140e0e`，单次 action068 于
14:42:03.7212600 UTC 成功终结。发布门 RAM 为 4,743,896 KiB。准确零网卡
VM 正常 Off，原六项内存全部恢复，Host 无首错或清理错，无应急关闭或
自动重试；helper 锁释放且二进制未变。compiler exit0、contained、未超时。

| 实际制品或身份 | 字节 | SHA-256 |
|---|---:|---|
| Writer EXE | 237,568 | `A26B622D536948B20B266510AADBC5B6A105B9CE0182C3C0029906B97FF10E91` |
| Writer OBJ | 1,366,090 | `286EED63D99976272DAE99AD7E35FFDA8FB8ED1927C263D523CB6832656623B9` |
| Native 保存的 V4 build 描述符 | 51,521 | `80A9F7868EEE70933AA9957614C720B1553F4F25B25D3DD4353F38E4A4EAE929` |
| outer 保存的 UDP build 描述符 | 107,076 | `F068E555A3E1B2695E29C4874D162796326EF8D0CEA770FB6CC10A616C339B4A` |
| Host 原始 return | 107,698 | `C727804509D79B49D937D891A504FD928F68FA9B6000F3296CB9F5C3C77BA88E` |
| Root accepted Writer receipt | 16,940 | `8035D4493BCC730E9FCF55444251671FF40D45B81434CEB7EE98059CC66E43AE` |

六份 payload 总计 1,631,191 字节，四份原始 inline 文本与导出逐字相等。
独立核对 47 个 Git 源、十三份冻结 Writer 源、17 文件实际 include 闭包、
12/17 两份输入包、真实 Tools067 AppID 与 generated bindings；从实际
EXE 直接解码的 15 个 DLL、228 个 import token 与完整 Dumpbin 一致。
Writer 没有新增 NTDLL 或 Nt/Zw named import。

独立 COFF/unwind 重建的最大编译链为 804,584 字节，五条保守路径最大
808,960 字节，加 131,072 字节余量为 940,032，小于 1,048,576 reserve。
这只是有限编译固定帧审查，不证明 CRT、分配器、异常和 OS 调用在内的
完整运行时栈上界。独立复核完成 92,367 项有限检查，130 份输入最终复读
不变；产品 Writer/Tools canonical receipt 也分别重算并逐字相等。
文字报告 6,709 字节，SHA
`1B8BBA21B410C40BD38BD7B29D1A78E13911E6D25E66F511450C244FF72E9A5E`。

## 未发布动作及内存样本时钟修正

Tools065 因实际发布门 RAM 不足被拒绝，没有 request、claim 或 Guest
构建。后续读数和 WSL 缓存回收不能充当原发布门读数。066 另行准备后，
旧三小时 broker 于 12:34:39 UTC 自然到期并确认销毁内存凭据；066 从未
发布。用户释放内存并在本机重新输入后，新 broker 才进行 067/068。

Execute069 具体包通过 13,125 项有限独立检查、143 份输入复读和双
PowerShell 完整解析及真实收据只读 guard 后，在发布前第一次内存年龄
检查被拒绝。没有 pending/request、claim 或 VM 启动，编号未复用。
随后一次诊断保留的 Windows UTC 比 WSL return UTC 快 0.335814 秒，
调用单调耗时 0.607378 秒，可用内存 5,599,092 KiB。该后续诊断说明
跨时钟域年龄判断会拒绝刚取得的样本；它不能冒充原069的实际内存值。

新队列 helper 已改用本地 monotonic 时钟覆盖完整内存读取至最终发布
窗口，维持严格 `0 <= elapsed < 30 seconds`、原 3.5 GiB 内存门和六分钟
会话余量。原 UTC 样本字段仍保留并校验格式；旧 helper、旧准备和拒绝
记录均原样保留。作者 48 项纯 stub 测试及 Root 的同套重放通过；独立
审核另完成 47 项静态检查和 60 个纯内存用例、650 项队列断言。新 helper
为 31,681 字节，SHA
`488594CC6CADE48EA222081067AB8C849F1926243BD7C854B5D1AD4CA0299842`。
独立检查特别覆盖最终 report/helper descriptor、pending 字节复读的耗时，
确认最终 monotonic 门位于所有复读之后、唯一 `os.link` 紧前。

070 的执行 nonce 为 `b2ad717d1e51475abf1c2103c1102360`，preparation SHA
`984ADF2B52998966391C371D8CEA7C9DEE9E4B388E28F1E81D413C370D221827`。
具体包与队列独立复核共通过 16,454 项有限检查，144 份输入最终复读不变。
完整 operation、54 字段 preparation 和八份输出已独立逐字重建；双
PowerShell 完整解析及真实三锁收据 guard 通过。独立文字报告 4,119 字节，
SHA `476D0D8061D40D2996F0A99DEEAC4845B50E1720E8865FCC10C2B843B4D81CF2`。
这些前置检查本身不证明070实际执行结果。

## Execute070 实际捕获与测得的零值

070 于 15:01 UTC 单次发布，broker 于 15:01:21.5722564 UTC 领取该请求。发布前内存样本为
5,851,716 KiB，时间 15:01:12.0334373 UTC。15:02:35.6502850 UTC
broker 正常终结，`Succeeded=true`、`AutomaticRetry=false`。Host 无首错或
清理错，准确零网卡 VM 正常 Off，原六项内存全部恢复，无应急关闭。

此次十二份正式尾部文件均成功捕获、导出并与准确 UDP 调用逐一绑定，
合计 37,802 字节；没有临时文件、额外文件或缺失调用。每份文件的
nonce、PID、process creation FILETIME、名字、双时钟顺序和 nested 原
Packet canonical LF 都已核对。OS 确实重用了部分 PID，因此关联必须同时
使用 creation 时间和 nonce；PID 单独相同不能合并进程。原始 stdout 中
CRLF Packet 字节与 canonical LF 有不同长度和哈希，均分别保留。

| Phase | UDP invocations | 原 Probe 结果 | 后置 SO_ERROR 查询 |
|---|---|---|---|
| baseline | 4、5、8、9 | 四次 request/ACK 成功 | 四次 ret0、length4、value0 |
| Active Target | 14、18 | 原 RECV=-1、即时 WSA error10060 | 两次 ret0、length4、value0 |
| Active NonTarget | 15、19 | 两次 request/ACK 成功 | 两次 ret0、length4、value0 |
| recovered | 24、25、28、29 | 四次 request/ACK 成功 | 四次 ret0、length4、value0 |

十二次 API error 均为0，选项值均 available/valid；这里的0是查询实际
写回的值。它只表示各自后置采样时刻没有读到 pending socket error，
不能倒推出更早时刻的状态、解释 kernel drop 原因，或覆盖原 RECV10060。
原三十项严格匹配仍为 **28/30**，分阶段为 **10/8/10**，失败 invocation
仍为14和18。Native 为 exit2、`DIAGNOSTIC_FAILED_CONTAINED`，已知 containment、
无 timeout、无 Native 首错或清理错，原 verdict 没有升级。

| 实际字节或结果身份 | 字节 | SHA-256 |
|---|---:|---|
| Host 原始 remoting return | 438,544 | `A35649863AAFEEA38EA41E5B324B83A50A7AEAF9C600F1C7A7A02B3BEEBE1895` |
| candidate.stdout.txt | 126,153 | `E6217D037ACF9E4C6B379A340BFE9791A1D6C3FD734D88F338261270DF77A37D` |
| Native 保存结果的返回描述符 | 173,606 | `A9F1ACADEDCEC8B0BE6C088CBC22EF49B5F861B9AE153942EF8431D2EE9A989B` |
| outer 保存结果的返回描述符 | 437,918 | `E585886913C2C6F8F43280BB8CB4BABFBCA870E0A9C356AA7BD0B63EA6025301` |
| Root accepted capture receipt | 184,672 | `71D782AD5A54F291905D9A160DDEAD814850FE9024FE776D7E2BF1CED390C507` |

Root 108 项文件及 Host 检查通过，产品 reviewer 从原始字节重算三十条
原 Packet、十二份 tail、Guest projection 和完整关联。收据保留完整
original Native，不把 Guest 的原始采集布尔值当成离线关联结论。实际
制品与 Host 恢复收据仍独立于这份 capture receipt。专职独立审核先不调用产品、不读取 accepted receipt，从原件独立重建
三十条 Packet 的全部阶段及十二份 tail 的完整32字段，再比较完整
canonical receipt，字段和原始 canonical 字节均与产品及 Root 收据相等。
该审核通过 23,812 项有限断言、113 份输入 pin；最终另复读113份输入和
12份审核输出。Root 也重新核对其全部 pins。独立文字报告 9,361 字节，
SHA `06F59F48E397D66835E73162C3E7579149FB66925BD4478EE36FE2ED696961E0`；
完整机读结果 1,394,329 字节，SHA
`D3273CCF0B1289F9AC840F0E6AFD539691DBAFF18FE3C7D6FDBA7F4E8267264E`。
这些有限文件断言不是额外真实用例，capture接受不提高原即时监听释放谓词。

## 同次附带观察与限制

同次 WFP 观察完整取得四条 classify-drop，local 字段来自同次枚举。
UDP14和18分别与唯一 WFP tuple 记录对应：filter67501/layer48、
127.0.0.1:49669→127.0.0.1:7898，以及 filter67502/layer50、
[::1]:49671→[::1]:7898；AppID、调用时窗和可用元数据一致。WFP 未提供
scope、PID 或 creation，旧严格 event matcher 四项仍为0，完整 filter
coverage 与进程身份归因仍为 false。没有新审计写入或5157查询。

UDP listener 快照 sealed/complete，十条 recv16/ACK15 与十次成功 UDP
一一对应，两个目标 Active tuple 没有成功 recvfrom 留存。其退出为0、
Job空且无服务关闭错误；即时全状态端点表仍有16条残留，15条TIME_WAIT
和一条LAST_ACK，`endpoints_released=0`。drain只保存初始样本后以
`UnexpectedResidual`（code4）停止，`observed_empty=0`，没有把这次当作
仅TIME_WAIT的消退样本。进程退出、Job空和端点表为空是不同观察。

动态会话关闭返回0，初始和最终独立六键均缺席；Active到缺席6656ms
是本次软件观测值。原严格28/30、原即时监听释放失败和历史061拒绝均
保留，不能由这次成功捕获覆盖。实际 pending 分支也没有新的观测。

生产防护、精确进程/drop 因果、OS 硬期限和运行时总栈上界仍未证明。
PR 保持 Draft，main 未合并；Host 网络、审计和 Clash 配置保持原样。
