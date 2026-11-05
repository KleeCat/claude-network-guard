# 独立 TCP tuple 诊断：首轮实际工具构建与收尾修复

后续进展：Tools032、Writer025及036恢复演练已通过；037完成十二项TCP原生诊断，但5157首读抛错而保持整体失败；038对原窗口单次只读补读仍在首个ReadEvent超时，未重跑Native，详见[新的实际结果](A750P0-TCP-TUPLE-AUDIT-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)。下文保留首次构建时点，不能用后续成功改写029。

2026-11-05。生产 NO_GO，PR 保持 Draft，main 未合并。CI #136 的十五个作业全部成功；实际 Tools029 在准确零网卡 Guest 中完成两份 Probe 的编译、AppID 查询及导出，但完整构建准入失败。030 已单独恢复六项原始内存值。尚无获准的实际 Tools 静态回执，新 Writer、恢复演练及十二项通信尚未执行。

## 已完成的准确提交编译

[CI #136](https://github.com/KleeCat/claude-network-guard/actions/runs/41954880336) 对提交 `3539e7668d21e471d8ee633d49336489ae480eb5` 的十五个作业全部成功，包括新的 TCP 工具/Writer 编译审核及 Windows PowerShell 5.1、PowerShell 7.6.9 的审计纯测试。新 Writer 的保守编译路径为 799800 字节，加 131072 字节余量小于 1048576 字节 reserve；这不是完整运行栈上界证明。新审计纯测试含 Watchdog 146、Guest 310，以及完整 HOST 102 场景、10217 检查，均使用构造边界，不能算作实际 Guest 通信。

CI #134 先因便携 fixture 的端口窄化告警停止，修正提交为 `68d5cab`；CI #135 随后因最终 Probe 的两个 CRT 注册函数被宽泛 `Reg` 前缀误拒而停止。提交 `3539e76` 只接纳来自精确 CRT DLL 的两个完整名称，仍先检查准确映像角色及应用 COFF，仍拒绝应用对象直接引用、错误或混合 DLL 来源、序号与改名。这两次失败不属于实际 Guest 通信。

## 024、028、029 与 030 的分别结论

| 动作 | 实际结果 | 不能据此声称的结论 |
| --- | --- | --- |
| 024 ToolsBuildOnly | 内存预检停止；未修改内存、启动 VM、连接 Guest 或运行编译器；独立失败复核 36 项通过 | 没有实际 Tools 制品，未通过实际静态审核 |
| 028 ToolsBuildOnly 准备 | 新 nonce 的具体准备包复核 77 项通过；仍未排队，因旧凭据会话时限不足而保留 | 不是实际构建或重试成功 |
| 029 ToolsBuildOnly | 新会话单次入队，工具编译、AppID 查询、七项制品和五份原始文本导出完成；正常关机后内存恢复命令失败，完整准入也被传输字段及固定 Cmd 路径大小写检查阻止 | 没有获准的完整 Tools 回执；不能进入 Writer/通信 |
| 030 内存修复 | 独立具体包复核 56 项通过后单次执行；只将 Startup 恢复到 4 GiB，六项读回与原始快照逐项一致；准确 VM Off、零网卡，未启动或访问 Guest | 不改写 029 的失败记录，也不使 029 取得完整构建准入 |

024 属于旧控制目录 `C:\CDKTemp\CNG-Diagnostic-Continuation-6108bf3838344399bb6df1ff0ed7dba6`。Windows 可用内存不足原有 3 GiB 门槛，清理可回收缓存后仍不足；用户关闭应用释放内存，后续只读观察达到约 5.7 GiB。旧凭据会话在 `2026-11-05T02:35:26.1322998Z` 自然到期并记录 CredentialDisposed=true、CredentialPersisted=false，所有已入队动作均已结束。

新控制目录为 `C:\CDKTemp\CNG-Diagnostic-Continuation-2986a8c664a545de9f08d6d389117fea`。新 broker 和具体 029 的独立复核为 145 项，三个 PowerShell 文件仅解析，零错误。用户在本机窗口输入凭据；ready 时间为 `2026-11-05T02:38:31.3532491Z`。凭据仍仅在进程内存保留，时限 180 分钟，动作不自动重试。

029 nonce 为 `392e58cfe03e4ab2a21ab9b5a0005456`，单次排队时间 `02:38:53.377206+00:00`，结束时间 `02:40:05.2898266Z`。HOST 临时将 Startup 从 4 GiB 改为 2 GiB，准确 VM 的磁盘、checkpoint 和零网卡约束未变。正常关闭后，新增的恢复命令把 DynamicMemoryEnabled=false 与 Minimum、Maximum、Buffer 放在同一次 Set-VMMemory 调用中，Hyper-V 拒绝该组合。原始 finished 保留 PrimaryError=null、非空 MEMORY_RESTORE 清理错误及 OriginalMemoryRestored=false；这不是成功完成。

030 nonce 为 `c1a8a19746e849e1a790b19f9dd4b9ef`，在 `02:45:02.6477184Z` 成功结束。修复先要求精确 VM Off、零网卡，且五项未改设置没有漂移；仅写 Startup，随后读回全部六项。原值为 Startup=4294967296、Minimum=536870912、Maximum=1099511627776、DynamicMemoryEnabled=false、Buffer=20、Priority=50。原始 029 文件保持不变，030 使用独立的操作、前后快照和结果文件。

## 实际制品检查的准确范围

029 的独立失败复核通过 135 项文件断言：七项导出制品共 739057 字节，五份原始文本共 25160 字节，原始哈希与返回记录一致。两份真实 Probe 的 PE、应用 COFF、最终导入、独立 AppID 原始字节和生成的 1070 字节绑定头文件均通过低层检查。生成头文件 SHA256 为 `000E8CC74450BD21E173737FBCBD65C74C9F512C553EC1A0A386F72C36C79BB7`。ToolExecutionCount=0、ExecutionRequested=false、AuditPolicyChanged=false。

完整 reviewer 仍拒绝原始结果：顶层多出 PSComputerName、RunspaceId、PSShowComputerName 三项 PowerShell remoting 字段；Cmd 工具身份报告 `C:\WINDOWS\System32\cmd.exe`，固定比较值为 `C:\Windows\System32\cmd.exe`。独立复核仅在明确标记的内存诊断视图中排除这三项并比较 Cmd 大小写，以确认后续低层检查；没有覆盖、规范化或替换原始证据，也没有生成可准入的静态回执。

后续包装器将先不可覆盖地保存原始 returned 对象，严格验证三个传输字段，再另存不含这三项的派生结果与前后哈希回执；未知字段仍交由原有严格 schema 拒绝。Cmd 修复只允许固定完整 Windows 路径的大小写变化，保留原报告值；其他工具和 SDK 路径、文件身份字段及其顺序继续精确校验。内存包装器只恢复实际改变的 Startup，再核对六项原值。这些修复须完成独立复核、准确提交的 CI 和新 nonce 单次 Tools 构建，不能追认 029 成功。

## 证据锚点与后续门槛

| 原始对象 | SHA256 |
| --- | --- |
| 十九项生产源码 manifest | `F259CE24DD3ABFF142DBF4BE5C038B140A232F4BEA50F0F639009F0D98F540C2` |
| 029 Guest 构建驱动 | `848EEDDE13FD1EF6ADC26AA5A64FDC9E0D3A36BBC576CD5BEA3724D8308F7131` |
| 029 HOST build-result 原始字节 | `03AAC570DF8EB445C720FBAEF4B254AE2C3CD61E42C5C0DBE6FAF523680F4E6A` |
| 029 HOST build-finished | `20869943D0C10C7473B77C8EC64584C7B571916A65B35AE42F8E67B79B320E72` |
| 030 memory-restored 独立回执 | `D7FC6087EDC26AC4B0D9334966A4EB37534E0AFE9061864C86FB62EEAF9F8879` |
| 030 broker finished | `E9AA9F66E20961ECFA06B734A40CDA624B0C1A0ABE5E80763895670EF8A1EE6E` |

冻结 V4 的 28/30 及 023 两项 UDP 唯一 5157 元数据匹配保持原结论。新十二项 TCP 实验必须另经实际 Tools 审核、实际 Writer/栈帧审核、准确源码的 RestoreRehearsal 和实际 Execute，再使用未修改的 5157 相关器判断。进程创建身份、完整作用域归因、OS 硬期限及生产防泄漏证明仍为 false；宿主机网络、审计和 Clash 未改变。
