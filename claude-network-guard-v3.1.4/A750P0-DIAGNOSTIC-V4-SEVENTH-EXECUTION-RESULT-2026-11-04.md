# V4 第七次实际执行：监听角色入口不一致，零项 Probe

新增 UDP 监听记录的第七次实际执行在 Preflight 失败，baseline / Active / recovered 均为 **0 项实际 Probe**。新监听子进程 exit2，producer_started=0、sealed=0、ready_snapshot_verified=0；父进程保留了快照，但 complete=0。不能将 count0 解释为监听端没有收到请求，也不能补写第六次的 30 项记录。整体为 exit2、DIAGNOSTIC_FAILED_CONTAINED。

源码为 `dd1c4f1b61e70139bdb256df3701cfc369dd9e8e`。action027 构建 nonce `349edc7530064a8ea1fc40cc5ecc7b7d`，action028 执行 nonce `2ff2d607db5d4ac985c976c2fa6a9881`；每项独立单次操作，无自动重试。

| 本次绑定 | SHA-256 |
|---|---|
| request | 6F06E5FC47244CE78465054FC71C7800FE3F19836FD2C87D5356F1128C8BCA21 |
| source closure | 0B63006D05B5A19C8F582A052465DED8FA6AFD3AE172158C1CAABA34D2A07DF5 |
| 实际 V4 EXE | 42C8A6A9632A4820501EFDE59388EC3310158E97D2C611EBA0C61923AA42C9FD |
| 准确静态审核收据 | F5A4FC4950F287E54A73828BD206E79A642A5F90322C1234FE20E5A8EEC32384 |
| HOST 返回 result JSON | 255627DD0A3126E6125EC0E95F5E2AA3A2B58CD877180151C7BD7986A02B0BFC |

Guest 严格 MSVC exit0、Job 空、原文完整；准确应用 COFF、PE 防护、导入及编译栈帧审核通过。保守路径 795984 字节加 131072 余量小于 1048576 reserve，仍不代表完整运行栈证明。编译与静态审核没有发现以下运行入口问题；云端静态成功也不代表监听实际启动成功。

## 原文及源码支持的根因

精确源码中，新 Start 和内部 Dispatch 使用 `--p0-diagnostic-listener`，wmain 的外层判断仍使用旧 `--p0-listener`。新子进程因此绕过内部角色分派，落入普通参数拒绝分支 return2。此源码推断与本次 listener exit2、producer/ready 均未启动一致。分离监听子进程自身 stderr 没有单独捕获，未声称读到了它的 INVALID_ARGUMENT 文本。

三阶段均 count0、observations_complete0、completed0；primary=Preflight、active_attempted0、final_observer_attempted0、recovery_admissible0。初始/最终六键及十二个事件 API 均未尝试，不能写成完整观察后无对象或无事件。没有进入本次 Active 安装或固定网络调用。

UDP 快照 snapshot_present1、complete0、count0、receive_attempts0、producer_started0、sealed0，ready 未验证；父子 PID/创建时间与快照绑定保留。独立复核以不可变 dd1c4f1 核心重构快照，Windows 和 GCC 的结构大小均为 11880 字节，无 ABI 大小差异。即使伪传 stable=true，纯验证器仍因 producer/封存不完整而拒绝。它不是可用零请求证据。

监听正常停止、Job 空、无强制终止，exit2，父侧 signal/terminate/wait/job/close 等错误为 0。停止后四表完整、非原子、没有匹配行，本次 endpoints_released=1 属实；监听没有 ready 或服务流量，它不能代替成功运行后的释放验收，也不能倒改第六次的 16 条 TIME_WAIT。

stdout 10318 字节，SHA-256 `2CC98C7B261CA2ED293C534234532B2240FBCB159AA51834ABBE0C4EDA17C541`；stderr 为空，SHA-256 `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`。两者 Base64、捕获和观察前后长度、hash 均一致，Captured、未截断、非 partial。独立收据 SHA-256 为 `572514CF22664940B4762C952B2AFA30F24FA9E77D994B2552B912C818A62CCA`。

外层实际命令 PID4280、创建 FILETIME134382654045516072、exit2、ContainmentVerified=True，无首错、超时或清理错。准确 VM 正常 Off、零 NIC，磁盘与检查点、原实验机 Off 和其检查点保持；无应急断电、审计或 HOST 网络变更。

## 入口修正与后续验证

后续修正将 Start、内部 Dispatch、wmain 外层判断统一到同一个 kDiagnosticListenerRole 常量；wmain 中准确 Guest 与零网卡守卫继续位于角色分派之前。新增静态 role-flow 校验接入输入审核，明确拒绝本次旧外层参数、spawn/内部参数漂移及缺失 VM/NIC 守卫；四项 Python 回归含相应负面变体。相关 Python155、WinPS5.1 纯检查191通过；独立源码复核未发现门禁变化。诊断核心和 31697 项构造用例源码保持，严格 UDP10060 和 ALL-state 规则不变。

新构建和执行各用新 nonce，实际结果另记。本次失败不会被新源码或后续调用改判成功。生产 NO_GO，PR 保持 Draft。
