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
