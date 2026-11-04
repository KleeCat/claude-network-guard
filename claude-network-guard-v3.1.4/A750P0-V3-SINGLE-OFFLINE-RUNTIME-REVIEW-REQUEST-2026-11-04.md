# V3 首次离线 WFP 行为与动态恢复观察审核请求

后续更新：第二次单次操作确认 Guest 脚本加载被执行策略拒绝；此后用户继续指示，第三次操作实际执行 15 次、14 次符合预期，目标 UDP 的 10060 超时触发失败停止，关闭后六键缺席但监听端点释放未通过。详见[第三次实跑及证据恢复](A750P0-V3-THIRD-AUTHORIZED-OFFLINE-ATTEMPT-RESULT-2026-11-04.md)和[第二次操作及策略修复](A750P0-V3-SECOND-AUTHORIZED-OFFLINE-ATTEMPT-RESULT-2026-11-04.md)。本页原始 SHA、命令和首次授权范围均为历史记录；新日志留存 scope 未获新的实跑批准。

**授权与执行状态更新：用户已明确批准本请求，并另外允许恢复 Saved VM、释放内存后继续。限定操作已进入 HOST/Guest 流程，但未取得可验证的运行结果，指定 VM 已按授权应急关闭。可验证 Probe 记录为 0/30，实际调用次数及候选启动情况未知。详见[首次授权操作结果](A750P0-V3-FIRST-AUTHORIZED-OFFLINE-ATTEMPT-RESULT-2026-11-04.md)。本页以下内容保留原始审核请求及当时关闭包的身份；后续诊断源码修复或新包不属于重新运行授权。**

状态：`PREPARED_REQUIRES_EXPLICIT_RUNTIME_APPROVAL`。这是待批准的具体操作方案，尚未运行。A732 保持 `NOT_GRANTED`，生产保持 `NO_GO`。现有云端 Writer 编译、链接、静态检查授权已经执行完成；它没有授予 Writer 执行、Guest WFP 写入或 VM 紧急断电权限。

## 请求批准的完整范围

在准确的零网卡可丢弃 Hyper-V Guest 内，重新核验身份与隔离，传入纯源码包，使用已安装的固定工具链本地构建一次，然后执行一次 V3：固定 30 次回环调用、四条动态过滤器的创建及严格回读、显式会话关闭、独立六键恢复观察、现存事件读取和证据保存。任何步骤失败即停止，不自动重试。

同一操作请求包含必要的失败救援：先尝试按 nonce、scope、准确镜像路径、创建时间及哈希核验本次父进程；若构建或候选进程树的回收仍无法证实，允许**仅将 UUID `4fd64c9b-5e10-401a-a834-d3996200e315` 的可丢弃 VM 紧急关闭**。这会使该 VM 的未落盘数据丢失。不会自动重启或恢复检查点，断电也不算 WFP 恢复通过。两项权限当前各自保持关闭，必须一并得到明确批准才能启用这一完整入口。

第一次操作只回答“固定行为与局部动态恢复证据是否一致”。即使全部记录一致，最终结论仍是 `INCONCLUSIVE`。不请求 PID 归因验收、完整 WFP 状态一致性验收或生产部署。

## 固定输入及授权绑定

- V3 原始源码 SHA-256：`B9350FB93522C0506823E298FD384581BA5C2836B7AEFF71E0CD861AC8B1CFAA`，76,874 字节。
- 17 个构建输入的共享 manifest 原始 SHA-256：`8B009503F8346547BC8B563B5F8D7B1419FEA3A0925E7D4F783EA23363281F79`。
- [运行提案 JSON](a750p0_v3_runtime_review.json) 原始 SHA-256：`82C24EB9E7B7F8B3FF8869ADA606851255F3BAA8B3EC484DCCDF676F389223D9`。
- 规范化 scope SHA-256：`23DF74B9F8FE5C07975E1AD8776F407C880ECEB3C89CD93A148151420DD27E56`。
- [源码包工具](a750p0_v3_runtime_bundle.py)固定包含 21 个 payload 文件及 `package.json`：候选、16 个共享 C++ 输入、共享 manifest、运行提案 JSON、HOST/GUEST 两个入口。不包含 EXE、OBJ 或任何云端 Writer 制品。
- [HOST 入口](wfp_lab/A750P0-V3-HOST-RUNTIME-REVIEW.ps1)与 [Guest 入口](wfp_lab/A750P0-V3-GUEST-RUNTIME-REVIEW.ps1)目前第一处实际动作均为 `NOT_GRANTED` 拒绝。HOST 的紧急关闭门禁及源码包启用工具门禁也为 `NOT_GRANTED`。

本次已生成并验证的关闭门禁提案包索引 SHA-256 为 `7C1B2BA93B3B8A1F684782CD625986148947D28F16EFE48318F488E7ECD39456`。同一提交输入可确定性重建该值；后续任何输入修改都必须重新审核索引。

源码包的 `package.json` 原始 SHA 绑定全部文件及两个入口自身。构建和验证命令只处理本地源码文件：

```powershell
python -B .\a750p0_v3_runtime_bundle.py build C:\CDKTemp\CNG-V3-Runtime-Proposal
python -B .\a750p0_v3_runtime_bundle.py verify C:\CDKTemp\CNG-V3-Runtime-Proposal --expected-sha256 <新生成的提案索引SHA>
```

获得明确批准后，记录批准消息引用，并仅启用工具的 `RUNTIME_PACKAGE_ACTIVATION_AUTHORIZATION`。`stage-approved` 先严格复核上述原始提案包，再在**新目录**只作三处替换：HOST/GUEST 的 `RuntimeAuthorization` 各从 `NOT_GRANTED` 改为 `GRANTED`，HOST 的 `EmergencyPowerOffAuthorization` 作同样替换。工具逐字节核验其余内容不变，生成新的 21 文件索引及 SHA，记录原提案 SHA、批准 scope、批准消息引用和三个差异。原提案及仓库 Writer 阻挡保留，提案 JSON 的未授权状态作为历史提案保留；不伪造已观测字段。

```powershell
python -B .\a750p0_v3_runtime_bundle.py stage-approved C:\CDKTemp\CNG-V3-Runtime-Proposal C:\CDKTemp\CNG-V3-Runtime-Approved --expected-proposal-sha256 <已审核提案索引SHA> --approved-scope-sha256 23DF74B9F8FE5C07975E1AD8776F407C880ECEB3C89CD93A148151420DD27E56 --approval-reference <明确批准消息引用>
```

此命令现在会在读取或写入文件前拒绝。启用工具仅生成文本源码包，不访问 VM，不编译或执行。它不放宽原始提案包验证器。

未来在 HOST 管理员 Windows PowerShell 中的唯一运行入口如下；索引 SHA 必须使用启用副本的新值，nonce 为新生成的 32 位小写十六进制值：

```powershell
& C:\CDKTemp\CNG-V3-Runtime-Approved\wfp_lab\A750P0-V3-HOST-RUNTIME-REVIEW.ps1 -PackageRoot C:\CDKTemp\CNG-V3-Runtime-Approved -ExpectedPackageManifestSha256 <启用包索引SHA> -ScopeDigest 23DF74B9F8FE5C07975E1AD8776F407C880ECEB3C89CD93A148151420DD27E56 -RunNonce <本次唯一nonce> -ApprovalReference <明确批准消息引用>
```

这里只描述待批准操作，未执行该命令。

## 环境及前后守卫

准确 VM 名称：`CNG-A7-Disposable-Offline-20261028`；UUID 如上。必须处于 Running、Hyper-V 网卡总数 0、唯一磁盘为脚本固定的 `_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx`、DVD 为空，且唯一基线检查点 UUID 为 `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f`。原 `CNG-WFP-Lab` 必须 Off、未连接交换机且检查点 `ab477f2d-9128-49e1-925b-4986a78e5d5b` 保持原样。任一变化均拒绝运行，不自动“修复”环境。

Guest 必须为 Microsoft Virtual Machine、`DESKTOP-PKUS0NG`、Windows build 26300、物理网卡 0、时区 `China Standard Time`，以管理员身份通过 PowerShell Direct 操作。记录 UTC 与 Guest 本地时间；不以此前 JST/China Standard Time 混用的旧时间标签代替实际时钟。

已有两个 Probe 只复核，不重编、不替换：

| 身份 | Guest 路径（相对 `%LOCALAPPDATA%`） | EXE SHA-256 |
| --- | --- | --- |
| TARGET | `CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe` | `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF` |
| NONTARGET | `CNG-A750L-NonTarget-L1\CNG-NonTargetProbe.exe` | `E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE` |

候选在运行时重新核验两者 AppID 指纹。历史指纹和具体字节数在 JSON 中固定；历史观察不能代替本次复核。

当前干净检查点早于工具链及 Probe 安装，恢复会撤销准备工作；本次不自动恢复它。任何失败均保留现场及日志，再判断下一步。

## Guest 本地构建与一次运行

只复制已核验源码。Guest 在 `%LOCALAPPDATA%\CNG-A750P0-V3-Run-{nonce}` 新建独占目录，保留 owner、批准引用及哈希。使用 MSVC `14.44.35207`、Windows SDK `10.0.26100.0`；固定临时副本仅去掉一条 155 字节 Writer `#error`，其余 17 个输入逐字节保持。使用 `/W4 /WX /EHsc /std:c++17 /c` 及两个实验宏，再链接 AMD64 Console、NX/ASLR EXE。清空 CL、_CL_、LINK、_LINK_ 覆盖变量。

执行前静态检查 PE 结构、可执行入口、必需和禁止导入。Winsock 序号仅通过同一 Guest 系统 DLL 的静态导出表解析，前后 DLL 哈希一致；不复用云端序号映射。记录工具及产物哈希，输入在构建后再次核验。

确切镜像名为 `CNG-A750P0-Candidate-V3.exe`，唯一参数 `--lab-apply`。`CNG_VM_LAB=I_ACKNOWLEDGE_ISOLATED_VM` 只设置在子进程环境。持有准确 `Process`，在发送一次 stdin 确认串前排他保存 `run-identity.json`，然后发送现有源码协议的 `A750 P0 DRAFT - NOT APPROVED - NO RUN` 并关闭 stdin。该历史确认串不是授权来源，明确用户批准和本次 receipt 才是授权记录。

同一个 nonce 无法再次使用。没有自动重编、重跑、故障注入或扩大端点的路径。

## 规则及固定 30 次调用

使用动态会话，六个准确 GUID 为 `a7503220-7a32-4d00-8000-0000000000` 后缀 `01`（provider）、`02`（sublayer）、`11` 至 `14`（四个 filter）。运行前必须通过新鲜六键缺席检查。sublayer 权重 256，filter flags 为 0、weight 为 `FWP_EMPTY`、action 为 BLOCK。

四条规则只匹配 TARGET AppID：V4 远端地址不等于 `127.0.0.1`、V4 远端端口不等于 7898、V4 协议不等于 TCP，以及 V6 全阻断。创建后严格回读并保存本次数值 filter ID。没有持久规则、第三方 provider 修改或删改无关策略对象。

按 baseline → active → recovered 顺序，每阶段按下表端点顺序，逐项 TARGET 然后 NONTARGET：每阶段 10 次，共计划 30 次。NONTARGET 全部预期放行，baseline/recovered 的 TARGET 也全部预期放行。

| 端点 | ACTIVE TARGET 预期 |
| --- | --- |
| TCP `127.0.0.1:7898` | 放行 |
| TCP `127.0.0.1:7899` | 阻断 |
| UDP `127.0.0.1:7898` | 阻断 |
| TCP `[::1]:7898` | 阻断 |
| UDP `[::1]:7898` | 阻断 |

监听器仅拥有这五个回环端点；每阶段、规则安装前和每次调用前后核验监听进程及端点归属。任一现有端口占用、身份错误、输出异常或超时均停止；不终止端口的其他所有者。清理检查包括 TCP TIME_WAIT，若仍有端点行就不能报告监听清理已验证。

没有访问外部地址，因此 V4 地址不匹配规则的实际覆盖仍未证明。

## 时间、失败与救援

- 每探针最多 8 秒，准入预算受剩余时间限制；active worker 50 秒，清理预留 10 秒。最坏十个探针预算无法全部放入 60 秒，慢案例必须中止并保持未完成。
- 构建等待预算 180 秒，候选父进程等待预算 210 秒，HOST 对远端 Guest 作业等待 420 秒。连接、传输及前后守卫并不是这三个 wait 的总耗时证明。
- HOST 的独立准确父进程救援等待 10 秒。这些是软件等待预算，均不宣称操作系统硬截止已经得到证明。
- 首次错误、worker/supervisor 退出、Job 清理、事务 abort、engine close“已尝试/已返回”及六键观察分别保留。父进程退出不能代替 Job 树清空或六键恢复。
- Guest 构建超时、候选非正常状态、输出或清理失败会要求 HOST 救援；远程作业破损或缺失结果也保守认定回收未验证。准确父进程救援后仍无法证明子树回收时，进入另有明确批准的指定 VM 紧急关闭路径。
- 不终止无关进程；不修改宿主机防火墙、Clash/Mihomo、真实 Claude、WSL、VM 网络、审计策略或 WFP 事件采集选项。

## 证据保存和验收

原始 stdout/stderr 按字节异步保存，包括失败时的部分输出。每个 Probe 记录实际 PID、创建 FILETIME、UTC 窗口、退出码、原始输出十六进制。保存初始/最终六键、四个 filter ID、phase/worker/supervisor 清理、监听及事件观察进程清理证据。只有已经返回的调用才能支持相应成功标记。

成功操作删除 owner、路径及哈希均匹配的本次 EXE/OBJ；失败时保留证据目录。HOST 只导出 `.json/.txt/.log`，每文件最多 2 MiB、总量 16 MiB、最多 64 文件，并比对传输后哈希。不会导出 Writer EXE。若紧急关闭 VM，Guest 原始证据保留在其磁盘，不能声称已经完成导出。

[离线检查器](a750p0_v3_runtime_evidence.py)要求实际顺序的 30 条完整记录、严格 Probe 协议、进程身份、活动过滤器标识、关闭完成、六键缺席及全部相关清理通过。事件读取不可用可保持不可判定，但已经启动的事件观察进程清理失败不能忽略。超大文件明确标记截断且不给出完整文件 SHA，避免前缀哈希冒充文件身份。

```powershell
python -B .\a750p0_v3_runtime_evidence.py <导出的candidate.stdout.txt> --exit-code <guest-result中实际退出码>
```

候选预期退出码 **3** 表示行为可能一致但归因不可判定。退出码 2、少于 30 条、异常字段、清理失败或截断均保留失败/未验证。四个元数据关联即使成功也不是 PID 归因：net-event 数据没有 PID。现存事件可能为空，本次不启用新采集或审计。

O322 历史摘要只是六类策略对象与选项指纹，既不新鲜也不是完整 WFP 状态哈希。本次首次观察不追加策略快照采集，不把该摘要写成运行前后全状态验收。

## 已完成的准备验证

[CI #90](https://github.com/KleeCat/claude-network-guard/actions/runs/41762803620) 已在 `29841c0` 五作业成功，覆盖当前候选新增的原始输出序列化及关闭状态：450 项 Python 检查、728 项 C++ 合成用例、13 项无 WFP 的 Windows 进程演练，以及完整 Writer 严格编译、链接、静态检查和临时产物清理。Writer 未执行。

本次 [CI #91](https://github.com/KleeCat/claude-network-guard/actions/runs/41764806257) 在 `fa0b30d2f961d362f7cedd90074ba3d0655f26a6` **五作业全部通过**：474 项 Ubuntu Python 检查；Windows 既有 62 项及当前 86 项 Python 检查无跳过；728 项 C++ 合成用例、13 项无 WFP 真实 Windows 进程场景及完整 Writer 编译/链接/清理复验通过。Python 驱动与 C++ 用例不能合并计数。

两个操作入口、最终 scope 绑定、包校验与三处启用转换均已验证。Windows PowerShell 5.1 和 PowerShell 7 各通过 HOST 纯检查、40 项 Guest 构造用例及 6 项源码包正反例；云端重建的源码包索引 SHA 与本地一致。PowerShell 检查仅提取纯函数和 AST、执行关闭门禁，未调用 Hyper-V/Guest/runtime body。完整结果与临时产物身份见[准备验证记录](A750P0-V3-RUNTIME-PREPARATION-RESULT-2026-11-04.md)。

最终仍需明确用户批准上述**一次离线动态实验及指定 VM 失败紧急关闭**，随后才可生成启用副本、取得一次 Guest 管理员凭据并实际执行。静态通过、构建通过、旧授权或本提案自身均不代表这次运行已经批准。
