# V4 本地事件字段及停止后端点消退补证

用户要求继续推进，不能将一批实验结束视为整个任务完成。第八次实际结果仍为30项完整、28项严格匹配，两个UDP10060失败及即时ALL-state释放失败保持。此变更处理已确认的采集字段丢失，并添加独立、有界的后续观察；源码构造测试不代替下一次准确Guest运行。

## 已确认的字段丢失

第八次四条事件的原始flags均为1407/0x57F，SDK的LOCAL_ADDR_SET(0x2)和LOCAL_PORT_SET(0x8)均存在。旧TypedEvent和CopyEvent只保存远端字段，故历史文本没有保留已提供的本地具体值。历史记录不能恢复这些数值，不能补写。SCOPE_ID_SET(0x80)未设置，scope只能保持未提供。

依据：[FWPM_NET_EVENT_HEADER2](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_header2)、[微软SDK原文](https://raw.githubusercontent.com/microsoft/win32metadata/main/generation/WinSDK/RecompiledIdlHeaders/shared/fwpmtypes.h)。

新的V4专用DetailedEventObservation包裹原EventObservation，并保存按准确index和raw flags绑定的local地址/端口/scope。V4专用读取器在同一次FwpmNetEventEnum2的同一个entry中复制新旧字段，然后才释放系统内存；没有二次枚举拼接。只读引擎选项、层ID和前后选项检查保持。scope不存在时明确打印scope_available=0。原TypedEvent、Windows共享adapter及完整相关器字节不变。

独立关联要求准确完整的Active观察、Probe协议与即时诊断、父级VerifiedDelivery、唯一filter IDs、同一事件读取窗口、完整事件交付、实际layer查询值、AppID、OUT、loopback、协议、两端地址/端口及单次调用时窗一致。重复事件为Ambiguous，缺字段或缺交付保持Missing/Unavailable。Probe只有wildcard地址的TCP拒绝不能用事件地址补齐。该关联输出与旧strict matched分开；PID没有事件字段，仍不证明PID归因。

微软[ALE层](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers)将UDP分类点放在发往新远端tuple的首个数据包；[send语义](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-send)不保证对端交付。已查文档没有承诺UDP ALE拒绝必经Winsock返回10013。新证据不是将10060改判成功；它用[准确classify-drop filterId](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop2)进一步检验实际分类行为。

## 单独观察TIME_WAIT消退

即时listener_stopped快照及cleanup.endpoints_released保留原值。只有准确listener正常exit0、Job空、未强停、生命周期错误全为零且初始snapshot完整时，才允许新增观察。新核心保留最多31个完整快照，间隔5秒，总预算150秒；每次预留6秒独立supervised ALL-state样本接纳预算，并同时核对父子单调时钟与UTC。TIME_WAIT不是Released，任何其它残留或不完整、时钟/身份/交付问题立即停止并保留。

native::Run的前置OwnExe等准备不受5000+1000ms设置覆盖，完整Observe可能超过6秒；返回后超出接纳预算仍不可判空，不宣称OS保证6秒返回。已有事件在等待前读取。原180秒Guest命令上限不变；仅在候选已耗时不超过20秒时启动补充观察，保留至少10秒输出/退出余量，否则明确报告OUTER_EXECUTION_HEADROOM并保持未证明。后续真实完整空表只能形成observed_empty，不能改写即时快照、宣称PID或证明操作系统60秒硬期限。历史放在堆中；没有大局部数组。

完整输出可能超过原1MiB，因此V4固定原文上限调整为每文件2MiB、stdout/stderr合计4MiB，保留原有长度、哈希、Base64、partial和truncated检查。外层新操作必须使用一致上限；溢出仍不完整，不丢掉早期失败。

## 只读既有5157事件

新增独立PowerShell reader只读准确Guest已有Security/5157，使用准确FILETIME窗口和UTC XPath。保留EventData.ProcessID（不用System.Execution.ProcessID）、Application、方向、两端地址/端口、协议、FilterRTID、LayerRTID、事件时间及RecordID和完整XML/UTF-8哈希。字段缺失、重复、无效或窗口外均保留并撤销完整性；零事件不证明没有阻断。该脚本不启用审计、不订阅、不清日志。

ReadEvent请求至多250ms，单调时间检查总计3000ms，最多64行、单XML32KiB、累计512KiB。构造、ToXml及Dispose不提供可取消OS期限，外层准确VM supervisor负责硬终止；超时返回不能成为Complete。纯Windows PowerShell5.1构造检查177项通过；还没有真实Guest事件结果。依据：[微软5157结构](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5157)。

## 验证与执行状态

- 严格GCC及ASan/UBSan诊断核心各31760项构造检查通过，其中新增scope/重复候选/字节交换/父级交付等回归。
- 独立端点消退核心严格GCC及ASan/UBSan各409项构造检查通过，含晚到空表、双时钟预算、失败样本及所有非TIME_WAIT状态。
- V4相关Python62 tests、Windows PowerShell5.1纯Guest检查197项通过。独立审查发现并修复新相关器缺少父级VerifiedDelivery门的问题。
- 此时尚未取得新Guest编译或实际运行。须继续云端MSVC/COFF/PE/import/编译栈帧审核，准确Guest新nonce构建及单次运行，再据真实原文更新结果。

生产仍NO_GO，PR保持Draft。历史10060、TIME_WAIT和归因限制不从构造输入补齐。

## CI114后续验证

[CI114](https://github.com/KleeCat/claude-network-guard/actions/runs/41831075379)在660f076源码上七项作业全部成功。MSVC诊断核心31760、端点消退409构造检查通过；PowerShell5.1和7分别通过Guest197和Security5157 reader177项纯检查。V4两模式编译、COFF/PE/import以及实际编译固定帧审核通过，保守路径808960字节加131072余量小于1048576 reserve；不代表完整运行栈上界。所有云端实际诊断工具均未运行。

准确Guest新17文件构建包已固定哈希。用户已在Windows凭据窗口重新输入一次；新构建操作3e18e22373cd4c7f95dcd0e9ac264eb5在Start-VM处因4GB启动内存分配不足(0x8007000E)失败，尚未进入Guest或编译。原文错误已保留，最终准确VM保持Off、零网卡、原磁盘及checkpoint。此处没有新的Guest运行结果，后续使用新nonce处理已确认的资源问题，不覆盖本次失败证据。

## 独立离线复核工具

新增Security5157关联器直接重解析reader保留的完整XML，重新核对UTF-8长度、SHA-256、准确Guest双guard、UTC查询窗口及逐字段候选。只使用EventData.ProcessID；同一PID、应用路径、tuple、filter/layer及调用时间一致仅形成metadata匹配，事件没有进程创建时间，不能证明进程身份。重复候选或一个事件被多个Probe共享保持Ambiguous，完整零事件保持Missing；任何不完整reader记录保持Unavailable。20项纯文件测试通过。

新增端点快照读取器接受完整CNG_ENDPOINT_SNAPSHOT_V1帧，重算Complete、Released、OwnedExactly与OnlyTimeWait，并拒绝与打印结论相矛盾的计数、行和标志。合法不完整快照保留为不完整，不能变成空表。11项测试覆盖全部12种TCP状态、PID零、wildcard、scope、UDP、截断及35项以上矛盾变异；两个新工具合计31项本地测试通过，并加入Linux及Windows的纯文件CI检查。本地三个完整Python组共353+128+186=667项通过，新CI尚待执行。

只读兼容性检查解析了第八次历史原文中的两个完整帧：ready为完整且准确拥有5行；即时停止后为完整的16条TIME_WAIT、reasons=6、Released=false。此项只检验历史格式与读取器一致，没有新的Guest运行、后续消退样本或期限证明；私有历史原文未加入仓库。

## 准确Guest实际结果

[第九次执行](A750P0-DIAGNOSTIC-V4-NINTH-EXECUTION-RESULT-2026-11-04.md)已完成：30项完整、严格28/30；UDP14/18取得同次枚举的唯一准确tuple事件匹配，10060继续失败，TCP wildcard仍Unavailable。25个独立消退样本在120844ms父级确认完整空表，即时16条TIME_WAIT及endpoints_released0不改写。既有5157查询完整但0条，PID仍未补证。实际产物静态审核、独立原文复核及[CI115七作业](https://github.com/KleeCat/claude-network-guard/actions/runs/41833405680)全部通过；准确VM正常Off、0NIC，临时2GB启动设置已恢复为原4GB，无首错/清理错或应急断电。
