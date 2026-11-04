# V4 第九次实际执行：准确 UDP 事件 tuple 与停止后空表样本

本次完成 baseline / Active / recovered 各十项正常协议与完整诊断，严格匹配仍为 **28/30**。新增同次枚举字段使两项 Active Target UDP 首次各自得到唯一准确五元组 classify-drop 匹配；其 recv10060 继续是严格失败。监听停止后即时保留16条TIME_WAIT，独立历史的第25个样本在约120.8秒后观察到完整空表。两类新增事实不改写旧严格行为或即时释放结果。

既有Security/5157在准确窗口内完整读取0条记录，不能补齐事件PID或证明没有阻断。整体仍exit2、DIAGNOSTIC_FAILED_CONTAINED、生产NO_GO，PR保持Draft。

## 准确输入与实际构建

C++实现为660f076，离线读取器与CI入口为c2b8c36。原三工具沿用准确构建a594272d2ed3429db8fb5fbc4588d51d及其已核验AppID/bindings；新V4使用独立nonce、17文件输入及实际Guest产物。

| 本次绑定 | 值 / SHA-256 |
|---|---|
| build nonce | 769cc1466dc44723b3f12b690139240e |
| execution nonce | 53005ba1668f4f929d806055910fd5d1 |
| request | 6D8FE959CA4DCBE4A40ED7910F466114D777A9E32EF73544AEA2BD0D024053A1 |
| source closure | 6C49D74F891CAA090D2E0711F1DA5E3F09F1B1AA06D4A73130AAE2CBE4D4FFB7 |
| bindings | 876D52BFC464EEFA21434B50D2EE9A922F54259F786B5D2D45EE06F5CE83E5DA |
| 实际V4 EXE | D15B4C64A36FA0AA02D78C3416471A88C37A34178750D37323C561310E72751C |
| 实际V4 OBJ | 7E57B8F36FB61C6A3B0B01EC957501A778C6259FCC8931439FC47977A10DD633 |
| 准确静态收据 | F9ECE5B2439D4F7834486E42669A0386BBE481CB27761634CE00C9D85BFC5892 |
| HOST返回result JSON | 35C2ED08A9D959340DB5D65BC71E6E0040144F5DC6A72CD13F6C23E6D414736C |

先前新包3e18e22373cd4c7f95dcd0e9ac264eb5在Start-VM处分配4GB启动内存失败(0x8007000E)，尚未进入Guest；失败原文保持。本次新nonce经独立审查及纯恢复测试，将准确隔离VM临时改为2GB，构建和运行分别结束后均关机并逐项恢复原4GB启动及其余五项内存设置，没有关闭HOST应用或改网卡。

实际MSVC构建exit0、捕获完整、Job空。COFF、PE防护、导入和实际固定帧审核通过，保守路径808960字节加131072余量小于1048576 reserve，仍不是完整运行栈上界。HOST未执行镜像。执行脚本在准确收据后才排队；4项malformed-return、6项内存/部分启动恢复、4项Security未知状态应急关闭构造检查通过，全部不访问VM。

## 三阶段与准确事件

| 阶段 | 实际调用 | 完整诊断 | 严格匹配 | 成功UDP及对应listener记录 |
|---|---:|---:|---:|---:|
| baseline | 10 | 10 | 10 | 4 |
| Active | 10 | 10 | 8 | 2 |
| recovered | 10 | 10 | 10 | 4 |

Active observations_complete1、completed0，primary仍A750P0_OBSERVATION_BEHAVIOR_MISMATCH；observation_safety_flags0、recovery_admissible1、active_elapsed_verified1。显式关闭attempted/completed1、返回0，初始及最终独立六键均准确Absent，API全部成功。active至缺席样本6672ms，之后十项recovered通信成功；这些单次样本不证明操作系统硬期限。

四条原始classify-drop完整、无截断/超时/malformed，12个API均attempted1/error0，采集选项前后不变。实际查询IPv4/IPv6 ALE层ID分别48/50。每条本地字段均在同一次枚举的同一entry复制，source_index与原始记录一致，flags1407/0x57F提供local地址及端口，未提供scope。

| invocation | 实际Probe本地tuple | 远端tuple | filter / layer | 新tuple结果 | 原严格行为 |
|---|---|---|---|---|---|
| 12 Target TCP4 | 0.0.0.0:49678 | 127.0.0.1:7899 | 67500 / 48 | Unavailable，Probe为wildcard | SO_ERROR10013匹配 |
| 14 Target UDP4 | 127.0.0.1:49669 | 127.0.0.1:7898 | 67501 / 48 | 唯一Matched，event1 | recv10060，3015ms，失败 |
| 16 Target TCP6 | [::]:49680 | [::1]:7898 | 67502 / 50 | Unavailable，Probe为wildcard | SO_ERROR10013匹配 |
| 18 Target UDP6 | [::1]:49671 | [::1]:7898 | 67502 / 50 | 唯一Matched，event3 | recv10060，3016ms，失败 |

两条UDP还逐项匹配实际Target AppID、OUT、loopback、协议和调用时窗；没有用事件地址补齐TCP Probe的wildcard，也没有把缺失scope写成已知0。原相关器因严格Active completed0继续四项Unavailable，新tuple结果单独报告。事件没有PID，完整PID/进程创建身份和所有分类覆盖仍未证明。

完整UDP监听快照sealed、ready核验、容量32/记录10、receive_attempts10，would_block/dropped/overflow及服务/清理错误均0。十条recv16/ACKsend15分别唯一对应baseline4/5/8/9、Active15/19、recovered24/25/28/29的准确peer tuple及时间。Active14/18被完整时间窗覆盖，其tuple没有成功recvfrom留存；这不证明datagram从未入队，也不增加客户端PID归因。

## 停止后有界消退

监听PID928、创建FILETIME134382708669491306，正常exit0、Job空、未强停，所有服务及生命周期错误0。即时独立四表完整，保留16条owner_pid0的TIME_WAIT：IPv4:7898六条、IPv4:7899五条、IPv6:7898五条，无LISTEN或UDP；cleanup.endpoints_released0准确保持。

独立消退历史保留25个完整样本，含初始快照重复保留为drain_0。前23个样本均16行，第24个7行，第25个0行。最后一次空表样本开始于170859ms，父观察完成170875ms；初始快照起点50031ms，因此首次空表采样完成相差**120844ms**，UTC相差**120842.1147ms**。上一个非空样本完成相差115797ms，不能从5秒间隔推断准确释放时刻。

每个独立样本的准确listener身份、父级VerifiedDelivery、双时钟顺序、至少5秒等待、6秒样本接纳预算和150秒总预算均满足；最大父级单样本观察47ms。新report为ObservedEmpty、history_complete1、observed_empty1、initial_released0。它证明本次稍后采到空表，不改写即时结果，不证明PID归因或60秒OS硬期限。共27个完整帧(ready、immediate及25个历史帧)通过独立离线读取器。另一独立审查逐项重算了全部停止门、样本双时钟与预算，未发现与原文矛盾。

## 既有Security5157与外层

在原生事件窗口FILETIME134382708677455926至134382708743375276，准确UTC XPath只读Security5157；reader138ms、readAttempts1、Exhausted/Complete均true、记录0，无截断/超时/malformed/首错/清理错，前后准确Guest守卫通过。既有日志缺少候选不能成为NoBlockProved；离线相关器对两条具体UDP为Missing，对两个wildcard TCP为Unavailable。没有启用审计、订阅或清日志；进程PID及创建时间证明仍缺失。

stdout253233字节，SHA-256 AFCFC2E4CA4BA7D1B4D3E60CA4C79DDD73C425B14B55C13C10EFC220E72A1E6D；stderr空，SHA-256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855。均Captured、非partial、未截断，原Base64、长度及哈希逐字节核对通过。原始证据保留在本机，没有上传私有原文或原生镜像。独立审查重新解码全部30项13-stage协议、顺序/身份/时窗/清理和严格10/8/10统计，并逐项复算两条事件tuple及十条成功UDP监听对应，结果一致。

外层PID3908、创建FILETIME134382708666470393，exit2、ContainmentVerifiedTrue，未超时，无首错或清理错。准确VM正常Off、0NIC、磁盘及checkpoint不变，原实验VM保持Off；临时内存已恢复，无应急断电、HOST镜像执行、审计或HOST网络变更。凭据继续仅保留在当前本机broker的原180分钟内存期限内，以执行后续已授权工作，没有重新持久化或提前释放。

## 复验与剩余工作

[CI115](https://github.com/KleeCat/claude-network-guard/actions/runs/41833405680)在c2b8c36上七作业全部成功：Linux Python353+128+186；Windows新增31项纯文件检查；MSVC诊断31760、端点消退409构造检查；WinPS5.1/7各Guest197及Security177；V4两模式COFF/PE/import/固定帧审核及原有检查通过。云端实际诊断工具未执行；重叠测试层不合并成独立总数。

本次缩小了两项缺口：准确UDP分类事件tuple，以及干净停止后的较晚空表采样。两项UDP10060严格失败、即时ALL-state释放、TCP wildcard/PID/进程身份、IPv4地址不匹配分支、操作系统硬期限和生产防泄漏仍未验收。后续独立12项地址诊断使用实际正向接收器验证127.0.0.2:7898条件，继续保留旧30项结果。生产NO_GO，PR Draft，main未合并。
