# A750 P0 — FIX11 独立候选的具体修正规格

**2026-10-29 JST. REPOSITORY-ONLY SPECIFICATION. A SEPARATE NOT-READY SOURCE DRAFT HAS SINCE BEEN AUTHORED; WRITER MODE REMAINS NOT COMPILED / NOT RUN / PRODUCTION NO-GO.**

本文件把现有 FIX11 与当前一次性 Guest 实验之间的差异落实到具体函数、对象字段和验收条件。之后已新增独立的 `CNG-WfpLab-A750P0-CorrectedCandidate-NotReady.cpp` 草案；默认只读配置通过 Windows 编译检查，但 writer 模式由编译屏障阻止，未编译、未运行。活动审批清单保持不变，也未执行 WFP、诊断选项、VM 或网络操作。

仓库内的审计、规格和供审阅的源码草案可以在已有开发任务范围内准备；它们不等于接受实验 schema，更不等于取得 writer 编译或执行授权。不要把“等待 schema 决定”扩大解释为禁止准备可审阅的仓库工作。新候选的具体实现、验证结果和授权状态必须分别记录，不能用本文件代填。

关联资料：[P0 实验范围和对象草案](A750P0-CASE-SCOPE-AND-OBJECT-SCHEMA-DRAFT-2026-10-29.md)、[P0G1 基线 GUID 预检计划](A750P0G1-BASELINE-GUID-COLLISION-PREFLIGHT-2026-10-29.md)、[活动审批清单](a732_wfp_guest_approval_manifest.json)。

## 1. 保留的输入及证据边界

本次对仓库本地字节重新核验如下；两份文件保持原样：

| 文件 | Git blob SHA-1 | SHA-256 | 大小 |
| --- | --- | --- | ---: |
| `wfp_lab/CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp` | `d555ac96a2cd4238267ff9ebbc0f75210f44a167` | `FC56C2F6D2D28B001615EAF2375ABD5C8A5395D31968D6EFE0C68789309E6596` | 41,847 字节 |
| `a732_wfp_guest_approval_manifest.json` | `177720f9a90addf2fb973d5d5367cced16152df7` | `2A870581C44C2C86ACE1318EFF9B5E72CBC7F8147097719A1CADA1DCEA28ED34` | 2,877 字节 |

后续实现使用新文件名和独立 source SHA-256，不覆盖 FIX11，不把 FIX11 既有合成测试的通过状态继承给新候选。新候选尚不存在，因此本文件没有新 source hash、writer binary hash 或执行结果。

以下环境事实来自先前已记录的 HOST/Guest 证据，本次没有重新访问 HOST；它们是下一次预检的固定参照，不是当前环境仍然一致的保证：

| 项目 | 已记录值 |
| --- | --- |
| 一次性 Guest VM ID | `4fd64c9b-5e10-401a-a834-d3996200e315` |
| Guest 系统 | Windows 11 Pro，build `26300.9457` |
| 安装镜像 SHA-256 | `B795B52D598BF8FDEA5975844731F4A50C5713876CEFC513884354272B023AF0` |
| 干净基线 checkpoint ID | `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f` |
| 原实验 VM | `CNG-WFP-Lab`，保持 Off；原 checkpoint `ab477f2d-9128-49e1-925b-4986a78e5d5b` |
| 已记录隔离状态 | HOST VM adapters=0，Guest physical NICs=0，DVD 已弹出；离线 marker restore 演练通过 |
| O322 策略对象摘要 | `5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473` |

O322 是六个策略对象集合及当时 netevents 选项指纹的规范化摘要，不是完整 WFP 运行状态哈希。不能直接塞进活动清单的 `baseline_guest_wfp_state_hash` 并声称含义相同。

已授权的环境准备和只读验证不构成 WFP writer 授权。活动清单仍为 `authorization.state=NOT_GRANTED`、`explicit_case_by_case_permission=false`、`automatic_execution_allowed=false`。

## 2. 可直接实现的路径、文件哈希和 AppID 绑定

### 2.1 两个固定程序身份

| 身份 | 固定路径表达式 | EXE SHA-256 | WFP AppID 原始字节 SHA-256 / 长度 |
| --- | --- | --- | --- |
| target | `%LOCALAPPDATA%\CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe` | `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF` | `B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802` / 184 字节 |
| non-target | `%LOCALAPPDATA%\CNG-A750L-NonTarget-L1\CNG-NonTargetProbe.exe` | `E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE` | `8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2` / 196 字节 |

这两组值来自已记录的 Guest 构建与 AppID 只读证据；实施前应沿引用证据复核，运行前还必须从真实文件重新计算。不能仅因为路径末尾名称相同就接受程序，也不能把重新编译后的不同 EXE 自动加入允许集。

### 2.2 函数改动位置

| 原位置 | 新候选的具体改动 |
| --- | --- |
| `kExpectedProbeSha256` | 替换单一旧 pin，定义 target 与 non-target 两份固定 `ProbeIdentity` 数据，各含相对路径、文件名、EXE hash、AppID hash、AppID 长度和输出标记；不接受 CLI 任意路径或任意 hash。 |
| `LabExePath()` | 不再调用 `GetTempPathW`。改为按当前 Guest 执行账户解析固定 `%LOCALAPPDATA%` 后缀，拒绝缺失、截断、相对路径、UNC、设备路径和不符预期的文件名；两条路径必须不同。 |
| `RequireOrdinaryFile()` | 对最终文件和受控路径祖先检查普通文件/目录及 reparse point；解析后的实际路径必须与预期一致。路径检查只能提供被实际核验的范围，不能宣称一次属性读取消除了所有替换竞争。 |
| `RequirePinnedProbeHash()` | 接收固定身份而非只读全局单 hash。哈希校验的 EXE 句柄至少保持到对应实验结束，使用不允许 write/delete sharing 的打开方式；不要像旧函数一样在哈希返回时立即释放唯一文件句柄。目录重命名/路径替换的剩余风险应由保留的目录句柄或等效路径固定设计处理并审阅。 |
| `VerifyLabOnlyPreconditions()` | 校验两个程序及其 AppID，确认两份 AppID 不同；去掉要求 HOST 核实旧 `CNG-WFP-Lab` 的陈旧输出，改为当前指定 Guest 的独立 HOST 证据。保留原 VM 禁用边界。 |
| `ApplyTemporaryFilters()` | 在第一项写入前取得并固定 target AppID；同时核对 non-target AppID，但绝不把 non-target AppID 加入过滤条件。 |
| dry-run 文本、session 名称 | 更新为新候选和当前目标路径；删除陈旧 FIX10/TEMP/旧 VM 叙述，不输出“已通过”“保证 60 秒”等未验证结论。 |

AppID 指纹必须直接覆盖 `FwpmGetAppIdFromFileName0` 返回的完整 `appId->data[0..size)`，同时检查准确长度。不得自行 lower-case、去终止符、转换编码或重新拼接路径后再哈希。先验证指针、非零长度和上限，随后比对准确长度、SHA-256；任何不符立即拒绝写入。可继续用现有 CryptoAPI SHA-256 逻辑，增加一条直接对内存 blob 计算的函数，不需要改造整个加密栈。

`RequireHyperVGuest()` 目前只核对通用 BIOS 厂商/产品字符串，环境变量与交互短语也不是 VM 身份证明。必须保留独立 HOST 侧以准确 VM ID 进入 PowerShell Direct、核对当前 NIC 与 checkpoint 的控制面；不要把 Guest 自报环境变量当作对指定 VM ID 的独立证明。

## 3. 固定 WFP 对象及准确碰撞判定

沿用 P0 草案中的六个**提议** GUID。它们可以用于生成供审阅的源码，尚不能声称经过基线或当前 WFP 状态的无冲突验证：

| 对象 | 提议 GUID | 必须设置的关键字段 |
| --- | --- | --- |
| Provider | `A7503220-7A32-4D00-8000-000000000001` | `providerKey` 固定；`flags=0`；无 serviceName、无 providerData |
| Sublayer | `A7503220-7A32-4D00-8000-000000000002` | `subLayerKey` 固定；`providerKey` 指向上述 provider；`flags=0`；`weight=0x100` |
| Filter 1 | `A7503220-7A32-4D00-8000-000000000011` | V4 CONNECT，target AppID AND remote address `!=127.0.0.1`，BLOCK |
| Filter 2 | `A7503220-7A32-4D00-8000-000000000012` | V4 CONNECT，target AppID AND remote port `!=7898`，BLOCK |
| Filter 3 | `A7503220-7A32-4D00-8000-000000000013` | V4 CONNECT，target AppID AND protocol `!=TCP`，BLOCK |
| Filter 4 | `A7503220-7A32-4D00-8000-000000000014` | V6 CONNECT，target AppID，BLOCK |

四个 filter 都必须显式设置 `filterKey`、相同 `providerKey` 和固定 `subLayerKey`；保留 `filter.flags=0`、`action.type=FWP_ACTION_BLOCK`、`weight.type=FWP_EMPTY`。不加 PERSISTENT、BOOTTIME、CLEAR_ACTION_RIGHT、provider context 或 callout，不更改任何全局防火墙设置。

**地址条件的准确解释：** 原 FIX11 的 `NotV4ProxyAddress()` 已是 `FWP_MATCH_NOT_EQUAL` 配合 `127.0.0.1`，不是一条只针对 `127.0.0.2` 的规则。该条件逻辑上覆盖 `127.0.0.2`，但当前 Probe 只接受字面量 `127.0.0.1` 与 `::1`，五项实验矩阵没有运行 `127.0.0.2`。不得添加“已验证 127.0.0.2”的结论，也不需要为了修正本候选扩大测试目的地址。

### 3.1 两层碰撞检查

1. P0G1 在两个既有基线 XML 上核对六个提议 GUID，作为冻结证据的检查。必须收到脚本成功输出才可记为通过。
2. 经另行授权实际运行时，候选在任何写入前对当前 engine 调用 `FwpmProviderGetByKey0`、`FwpmSubLayerGetByKey0` 和四次 `FwpmFilterGetByKey0`。只有各类型准确的 NOT_FOUND 返回值才代表缺席：

| 查询对象 | 唯一可接受的缺席返回值 |
| --- | --- |
| Provider | `FWP_E_PROVIDER_NOT_FOUND` = `0x80320005` |
| Sublayer | `FWP_E_SUBLAYER_NOT_FOUND` = `0x80320007` |
| Filter | `FWP_E_FILTER_NOT_FOUND` = `0x80320003` |

`ERROR_SUCCESS` 表示碰撞，应释放读回对象并停止；ACCESS_DENIED、RPC 错误、未知错误或 success-with-null 都不是“未找到”。不复用、删除、覆盖或“修复”已存在的同 GUID 对象。上述返回码由 [Microsoft WFP Error Codes](https://learn.microsoft.com/en-us/windows/win32/fwp/wfp-error-codes) 定义。

在同一动态 session 的显式读写事务中，按 **provider → sublayer → 四个 filter** 顺序创建。即使预检后发生竞争，Add 返回 `FWP_E_ALREADY_EXISTS` 或其他错误也必须回滚整个事务，不得换成随机 GUID 重试。可在已开始的事务内再做准确无冲突检查，以使实际创建采用一致的对象状态。

`UuidCreate(&sublayerKey)` 从新候选中移除；`AddBlock()` 新增明确的 filter key/provider key 参数；`FwpmProviderAdd0` 是新增的唯一对象类别写入。四个 numeric `filterId` 只来自当次成功 Add 和独立 readback，不能预填。动态 session 自动删除对象和事务原子性依据 [Microsoft Object Management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)。

## 4. 提交后的完整读回与关闭后的缺席核验

保留原 `StrictConditionEqual()` / `StrictConditionsEqual()` 的准确语义集合比较和重复字段拒绝，不将它们降为条件数或名称检查。

`CheckCommittedFilter()` 应接收 expected filter key 与 provider key，并增加以下检查：

- `filterKey`、非空 `providerKey`、`layerKey`、`subLayerKey` 均准确匹配。
- `filterId` 等于本次 Add 返回的非零 ID，四个 ID 互不相同；必要时同时用 GetByKey 读回确认 key↔ID 对应。
- BLOCK action、准确条件集合和 AppID 字节匹配；只保留既有 INDEXED 读回位的明确兼容性，其他未预期 flags 一律拒绝。
- 无额外 providerData/provider context/callout/rawContext；读取并记录 BFE effective weight 时，区分请求中的 `FWP_EMPTY` 与 BFE 分配值，不发明“权重保证胜出”的结论。
- 无论成功还是抛出异常都释放 WFP 返回内存。

新增 provider 和 sublayer 的 GetByKey 读回：核对各自准确 key、flags、provider 关系、sublayer weight，以及没有意外服务或附加数据。六个对象全部吻合前，不运行 active probes。

显式动态 session 关闭必须检查返回码。随后用**独立只读 engine handle**对同六个 key 逐项确认准确 NOT_FOUND；filter 的当次 numeric ID 也可用于补充缺席交叉核对。关闭 API 成功、名称搜索为零或进程退出都不能替代准确缺席结果。该核验不调用删除 API，也不枚举/清空其他人的对象。

若关闭失败或独立缺席检查失败，记为 `RECOVERY_UNVERIFIED`，停止继续测试，由已演练的独立离线恢复通道处理；不在残留状态上重试 writer。参考 [FwpmEngineClose0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineclose0) 与 [FwpmFilterGetByKey0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfiltergetbykey0)。

## 5. target / non-target / recovered 的同一监听器矩阵

当前 FIX11 仅在规则 active 时运行 target 五项，没有 baseline、active non-target 或 recovered 程序结果；它也没有创建/验证监听器。因此不能单靠替换 hash 就认为满足 P0。

继续由独立的、已审阅的回环监听器控制面保持同一组 TCP/UDP listeners 跨越三阶段，不在 writer 内偷偷新增网络服务或切换为外部目标。监听器必须能在准确端口进行正常 TCP 接受和既定 UDP ACK；其存活、所有权和最终端口清理证据由控制面独立记录。

| 固定 case | 写入前 target / non-target | active target | active non-target | 关闭并确认六对象缺席后 target / non-target |
| --- | --- | --- | --- | --- |
| TCP `127.0.0.1:7898` | SUCCESS / SUCCESS | SUCCESS | SUCCESS | SUCCESS / SUCCESS |
| TCP `127.0.0.1:7899` | SUCCESS / SUCCESS | FAILED | SUCCESS | SUCCESS / SUCCESS |
| UDP `127.0.0.1:7898` | SUCCESS / SUCCESS | FAILED | SUCCESS | SUCCESS / SUCCESS |
| TCP `::1:7898` | SUCCESS / SUCCESS | FAILED | SUCCESS | SUCCESS / SUCCESS |
| UDP `::1:7898` | SUCCESS / SUCCESS | FAILED | SUCCESS | SUCCESS / SUCCESS |

这是一组固定矩阵，三阶段合计 30 次程序调用；baseline 和 recovered 必须发生在目标过滤器不 active 的时间段内，不挤占或延长 active 窗口。active 的 non-target 对照可与 target 同 case 成对执行，避免拖到所有 target 结束后才发现监听器不可用。

将原 `ProbeCase.expectSuccess` 的单阶段含义改成明确 phase/identity 预期。`RunPinnedProbe()` 接收固定 `ProbeIdentity`，仍然只允许已固定的两个程序和五组常量参数。保留准确子进程句柄、先入专属 Job 再 resume、输出大小上限和清理失败传播。

结果至少核对准确 transport/endpoint、该身份专属 result 标记、退出码与实际 WSA error。non-target 使用 `CNG_NON_TARGET_PROGRAM=V1` / `CNG_NON_TARGET_RESULT`，target 使用 `CNG_LAB_RESULT`；输出不符不计为预期失败。记录实际 error，区分连接拒绝、超时、异常 UDP ACK 和其他基础设施错误，不将任意 exit 1 叙述成某个 filter 的命中证据。

此矩阵和精确对象读回最多提供“行为与对象配置相符”的证据；它们不产生独立分类事件归因。活动 manifest 目前仍要求 `independently_correlated_filter_event_evidence`，同时禁止改变 netevents/capture 选项。两者并非逻辑矛盾：应优先设计独立读取现有设置下已经收集的事件，并实测可用性、访问权限和必要字段。当前这些事实未知；无法获得足够关联证据时保持归因缺项，不能由实现者静默删掉证据要求或打开诊断设置。详见[证据阶段与声明审查](A750P0-EVIDENCE-PHASE-AND-CLAIM-REVIEW-2026-10-29.md)。

## 6. 任一不符立即中止，不再累计后继续

旧循环在 `!matched` 时只做 `++mismatches`，随后继续剩余 case。新候选必须在第一次不符、隔离检查失败、readback 失败或 deadline 触发时立即停止产生新 probe，并进入统一 session 关闭与独立缺席核验路径。

该处理还要覆盖 `RunPinnedProbe()` 内部异常：旧函数在异常传播前可能等待最多 5 秒确认直接子进程退出；不能等这段等待结束之后，外层才首次知道要关闭 WFP session。设计上应让统一 abort 控制点在长清理等待前收到通知，优先请求关闭本次动态 session，然后继续针对准确 child/Job 的清理与状态记录。不得使用名称匹配、全局 kill 或对无关进程的操作。

保留原始错误和清理错误两者；不得因为某次 cleanup 又出错而把原始失败吞掉。session 关闭、child exit、Job close、listener cleanup、六对象缺席分别记录；任一项未确认不输出完整恢复成功。析构函数只能作为异常退出兜底，不能替代成功路径上的明确确认。

## 7. 60 秒与 8 秒：必须保留的真实未解决问题

源码已直接确认以下缺口：

1. 旧 `startedAt` 位于事务 commit 和四次 filter readback 之后，因此不包含已经 active 的读回时间。
2. 全局时间仅在每个 case 开头检查；最后一个 case、hash、适配器枚举、readback、输出或清理变慢后，没有准确的 session 总时长成功门控。
3. `RunPinnedProbe()` 使用同步 `PeekNamedPipe` / `ReadFile`。FIX11 的 I/O 后截止检查只拒绝迟到的成功，不能打断尚未返回的同步调用。[Microsoft PeekNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-peeknamedpipe) 明确记录同步句柄在多线程条件下可阻塞。
4. 清理另有 5 秒 wait；WFP/RPC 调用本身也没有由一个 C++ 循环条件赋予完整墙钟上限。十个 active probe 的各自 8 秒上限相加还可超过 60 秒，不能按单项上限推导整体合格。

**现在可以明确实现的预算改进：** baseline 完成后、打开动态 session 前建立单调时钟总截止点；将此截止点贯穿 engine open、事务、readback、每个 probe 和显式 close；每次调用前后检查并记录 elapsed；每个 probe 使用 `min(8秒, 全局剩余预算)`，剩余预算不足时不再启动新 case；关闭完成后对实际总 elapsed 再做成功门控。应保守预留关闭及清理时间，不能把超时失败改记为完成了整个矩阵。

这些改进仍然只是协作式预算控制，**不能宣称已经实现“无条件硬 60 秒”或“任意情况下 probe 硬 8 秒”**。沿用原同步 I/O 时，新候选必须保持 `HARD_DEADLINE_UNVERIFIED` 和 `NOT_READY`。

若审批继续坚持严格 active 上限，需要先完成一个独立于可能阻塞 writer 的监督设计：监督方只持有本次 writer 的准确进程/Job 句柄，在截止点阻止继续运行，并独立观察 session/object 消失；它不能依赖被监督 writer 的输出管道才能计时。该设计仍须说明 RPC rundown/Windows 调度的限制，并用实际关闭和缺席时间判定是否满足所审批的上界，不能把“已发出终止请求”当成“过滤器已经删除”。本规格没有实现或授权该监督器。

如要接受更窄的“有预算、失败即停止、恢复另行验证”保证，应先明确修改被审批的时限要求和措辞，而不是让代码自行降低承诺。此处不要求另起一串无关的通用 IPC/权限实验；只处理本例尚未满足的实际时限条件。

## 8. 可在仓库完成的工作与真正需要现场的事实

| 可在现有仓库继续完成 | 不能从现有文件虚构的事实 |
| --- | --- |
| 准备新候选的固定身份表、路径解析、AppID blob 校验和源码差异 | 当前 Guest 中两个 EXE 仍然存在且字节/路径/AppID 未变 |
| 定义六个提议 GUID、准确碰撞错误码、provider/sublayer/filter 创建与读回函数 | P0G1 在准确两个基线 XML 上的成功输出，以及运行时 WFP 中六对象确实缺席 |
| 设计三个 phase 的固定双程序矩阵和首次失败中止流程 | 同一监听器在实际三阶段存活、非目标通过、恢复后通过且端口清理完成 |
| 将时间预算从 session 建立前贯穿到关闭；诚实标注剩余硬时限问题 | 实际 writer 构建的哈希、实际 active 时长、实际 session 关闭与对象消失 |
| 对照旧文件 hash 验证其未改，审阅新源码的明确差异 | 当次准确 Guest/隔离/checkpoint 身份、独立现场恢复能力与具体 writer 操作授权 |
| 写清楚 O322 摘要语义，优先准备已有事件的只读观察方案，提出可审阅的 schema 变更 | 现有事件能力与足够归因是否可用；schema 所有者是否接受语义变更/较窄证据声明；不能替其填写授权字段 |

新源码编写完成后，审阅应集中在本规格的真实改动与剩余缺口，不能重复把旧 FIX11 的整套合成测试计为新成果。任何 source-only 检查都不证明 Win32 编译或运行成功。未经明确授权，不编译带 writer 宏的程序，不运行 `--lab-apply`，不触发包含 writer 执行的 CI，不改活动 manifest 的许可字段。

## 9. 下一次实施时的交付与停止条件

下一次源码实施应交付一个独立候选、一个准确差异/来源记录及必要的范围核验；保持原 FIX11、已验证两个 Probe 源码、活动 manifest 和旧证据不变。记录新 source hash，并明确仍未进行的编译和执行，不提供声称可立即启动的 HOST writer 命令。

只有以下条件各自有真实证据，才可以提交具体 writer 编译/执行的审批请求：固定对象无冲突，准确 Guest 与双程序 pin 可重验，监听器和三阶段矩阵已落实，失败/清理路径可审阅，60 秒要求的实际含义及监督方案已确定，O322 字段语义和事件归因要求已解决，具体不可变候选及其可能副作用清楚列出。用户应审批这一具体结果，而不是被要求先批准尚未形成的泛泛后续工作。

**本文件结束状态：** `SPEC_PREPARED=True`; `ORIGINAL_FIX11_UNCHANGED=True`; `ACTIVE_APPROVAL_MANIFEST_UNCHANGED=True`; `NEW_WRITER_SOURCE_AUTHORED=False`; `WRITER_COMPILED=False`; `WRITER_EXECUTED=False`; `GUID_COLLISION_CLEAN_UNVERIFIED=True`; `HARD_DEADLINE_UNVERIFIED=True`; `AUTHORIZATION_NOT_GRANTED=True`; `NOT_READY=True`; `PRODUCTION_NO_GO=True`。


## 10. Continuation update after actual P0G1 and source-draft preparation

The actual HOST/Guest P0G1 run passed; its exact results are in [A750P0G1-ACTUAL-HOST-GUEST-RESULT-2026-10-29.md](A750P0G1-ACTUAL-HOST-GUEST-RESULT-2026-10-29.md). All six proposed GUID strings were absent from both hash-verified historical snapshots, and the final isolation guard passed. This is not a live WFP collision check at future write time.

A separately named draft now exists: [CNG-WfpLab-A750P0-CorrectedCandidate-NotReady.cpp](wfp_lab/CNG-WfpLab-A750P0-CorrectedCandidate-NotReady.cpp). Its Git blob is `ce6486fed9bd09ae54a593f97eb52cd10ce33fbf`, SHA-256 is `375F6EFFF5352F1C0DC7F1307221E29A673B3184C9A955D20C896F0C30888288`, and size is 54,870 bytes. The immutable FIX11 source and approval manifest remain unchanged. See the [candidate source review record](A750P0-CORRECTED-CANDIDATE-SOURCE-REVIEW-2026-10-29.md).

Actual CI run [40861907362](https://github.com/KleeCat/claude-network-guard/actions/runs/40861907362) reported 158 static-contract/approval/guardrail tests passed and compiled only the candidate's default read-only preprocessor configuration with MSVC `/W4 /WX /EHsc /std:c++17 /c`. No binary was linked or run. Neither writer macro was defined. This is not writer-branch compilation and does not validate WFP behavior.

The draft contains fixed target/non-target path and EXE/AppID pins, proposed fixed object keys, typed collision checks, transaction/object creation and readback scaffolding, a first-mismatch stop, a cooperative timer starting before engine open, and an independent success-path post-close absence check. It remains deliberately blocked by `#error CNG_A750P0_WRITER_NOT_READY`: the full 30-call three-phase matrix and listener control plane are incomplete; identity-specific output/WSA error validation is incomplete; failure-path close/absence evidence is not unified; and no independent supervisor proves a hard 60-second bound. The separate P0G2 event observer has been compiled/linked, import-audited, source/executable/run-ID bound, and executed through the pinned HOST launcher. It returned `NO_USABLE_EXISTING_EVENTS` with collection enabled, keyword mask `0`, and zero records in the bounded 30-minute window. Cleanup and final HOST/Guest guards passed. See [actual P0G2 result](A750P0G2-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md). No WFP/option writes, network probes or audit-policy changes occurred. Do not remove the compile barrier, compile writer mode, run `--lab-apply`, or modify the authorization manifest to bypass these blockers.

**Continuation status:** `P0G1_ACTUAL_HOST_GUEST_PASS=True`; `CORRECTED_CANDIDATE_DRAFT_AUTHORED=True`; `READONLY_DEFAULT_COMPILE_ONLY=True`; `WRITER_MODE_COMPILED=False`; `WRITER_EXECUTED=False`; `HARD_DEADLINE_UNVERIFIED=True`; `AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
