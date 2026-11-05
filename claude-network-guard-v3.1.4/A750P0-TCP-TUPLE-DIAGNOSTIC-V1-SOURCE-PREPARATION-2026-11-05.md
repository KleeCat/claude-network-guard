# 独立 TCP4/TCP6 显式本地绑定诊断：源码准备

2026-11-05，生产NO_GO；PR保持Draft，main未合并。本记录保留源码准备和构造验证。后续[CI #137](https://github.com/KleeCat/claude-network-guard/actions/runs/41958029583)在准确3ae547cb1c6a58a7b0cb27077ca17546346ee3c1的十五作业全部通过；Tools032、Writer025和同源036恢复演练实际通过。037完成十二项TCP有限诊断，但5157首读抛错，整体保持FAILED_CLOSED；038对原窗口单次只读补读仍在首个ReadEvent超时，未重跑Native，详见[真实构建、恢复和通信结果](A750P0-TCP-TUPLE-AUDIT-V1-FIRST-ACTUAL-RESULT-2026-11-05.md)。[首轮构建及修复](A750P0-TCP-TUPLE-DIAGNOSTIC-V1-FIRST-BUILD-RESULT-2026-11-05.md)保留029失败和030单独内存恢复。

## 目的与固定计划

023 的冻结 V4 严格结果仍为 28/30。其四条真实 5157 中，UDP4/6 分别取得唯一元数据匹配，但 TCP4/6 的原始 Probe 本地地址为 wildcard，冻结相关器因此保持 Unavailable。本实验新增独立入口、工具身份和结果，不改写 V4 或使用事件地址填补 Probe 缺失字段。

固定十二次调用：baseline / Active / recovered 各四次，依次 Target TCP4、NonTarget TCP4、Target TCP6、NonTarget TCP6。TCP4 为 127.0.0.1:7899，TCP6 为 [::1]:7898。仅 Active invocation 4 和 6 预期完整 10013 诊断；其余十次必须完成各自 nonce/invocation 请求与准确 ACK，并和唯一监听记录匹配。

新 Probe 在 connect 前显式 bind 127.0.0.1:0 或 [::1]:0；IPv6 设置 IPV6_V6ONLY。记录分配后的具体本地 tuple 并在结束时核对，分别保留 API 返回、即时错误、等待结果、SO_ERROR、部分收发及清理。监听进程固定两端点、独占绑定，保留准确 PID/creation、Job、交换原文与 tuple。WFP 仍使用冻结安装器的四条规则和六键独立回读；事件关联只检查本次实际 filter、实际 layer、准确 Target AppID、具体 tuple 与自身调用时窗。

即时 ALL-state 端点表保持原始结果，TIME_WAIT 不视为已立即释放。新清理谓词分别要求 held listener 正常退出、Job 空和无存活监听；它不覆盖历史消退数据或证明 OS 硬期限。

## 审计租约与构建准入

新增版本化 HOST/GUEST/WATCHDOG 和独立构建驱动。旧 CFA1 五份生产脚本与 V4 十三项依赖逐字节冻结。新 watchdog 的策略/恢复核心不变；仅在准确零网卡 Guest、准确用户 SID 中临时启用 Connection Failure，保留 Success、只读 Packet Drop，结束后恢复并由 HOST 独立确认。新的固定命令验证入口使用冻结 C# 进程收容核心，拒绝错误命令、路径、nonce、确认文本和预算。

Execute 必须提供同一源码、工具、构建结果及静态回执的已接受恢复演练，演练 nonce 不得等于 Execute nonce。工具路径保留冻结安装器要求的 CNG-A750P0-Diagnostic-Preparation 前缀，同时使用独立 TCP 文件名和 schema。

构建依次执行 ToolsBuildOnly、实际工具/AppID/COFF/PE 审核、BuildOnly、实际 Writer/编译栈帧审核。源码闭包为十九项生产输入（十三项冻结依赖加六项新增）及四份便携 fixture。Probe 必须具有来自实际 ws2_32 导出的十二项 Winsock 导入，包含 bind/getsockname；ordinal 从实际 export dump 解析。应用 COFF 先审核，再准许受限 CRT 最终链接例外。1 MiB reserve 和 128 KiB headroom 只是编译路径检查，不是完整运行栈上界。

## 当前验证

- 新 Python 四组共 101 项通过；相邻既有检查 190 项通过。
- 独立严格 g++ 构造执行：Probe 8435、listener 4051、experiment 1391、evidence 429 项通过；这些属于构造数据，不是实际网络调用。
- Windows PowerShell 5.1 惰性构建驱动 327 项通过；审计监督、Guest、HOST 纯测试通过，完整 HOST 编排 102 场景、10217 检查通过。所有审计、VM 和通信边界均为注入构造。
- 独立租约复核 19 项通过，原生集成与编译/制品审核源码检查通过。后续 CI #136 对 `3539e76` 的十五项作业全部成功；最大保守编译路径 799800 字节加 128 KiB 余量小于 1 MiB reserve，仍不证明运行栈上界。

这些层次互有覆盖，不相加为独立实际场景总数。上列为源码准备阶段的验证；后续准确3ae547c/CI #137已取得实际构建、036父级退出恢复及037有限TCP样本。037的5157读取未完成，两项关联仍Unavailable；进程创建身份/作用域归因、完整运行栈、OS硬期限及生产防泄漏仍未证明。任何实际失败均须保留原始证据，以新nonce单次动作推进必要修复。
