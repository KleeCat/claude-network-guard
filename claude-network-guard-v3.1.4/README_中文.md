## 当前状态（2026-11-03 JST）：CI #78 全部通过，独立进程四场景实测完成；WFP Writer 仍未就绪

### 已完成且有实际证据的事项

- **P0G2 被动 WFP 网络事件检查：**Guest 内事件采集已启用，30 分钟窗口没有可用于本轮归因的现存事件（NO_USABLE_EXISTING_EVENTS）。
- **P0G3 Security 审计可用性检查：**Filtering Platform Connection 与 Packet Drop 均为 NONE；Security 日志已启用、共 3,206 条记录，最近 1,800 秒内 5152/5153/5156/5157 均为 0。HOST/Guest 只读检查及隔离后置检查通过；没有启用审计策略、修改日志设置、写入 WFP 或生成网络探测。
- **P0G4 合成恢复与看门狗：**双审计项恢复模型及独立进程临时文件看门狗完成；本轮 Windows 合成看门狗 17 项、双审计项恢复模型 15 项测试通过。只证明合成状态，不证明 Guest 审计策略的真实恢复。
- **11 月 3 日恢复修正：**合成看门狗改由监督进程独占状态写入，阻止迟到 Producer 在恢复后重新写入；冲突和协议失败返回非零。双 GUID 模型保留同时发生的主错误和全部恢复错误，遇到外部变更不覆盖。新增纯监督器状态机，固定 Worker/Job 身份、首错停止、60 秒预算及关闭后六键独立核验。详见 [监督器与恢复审查](A750P0-SUPERVISOR-AND-RECOVERY-REVIEW-2026-11-03.md)。
- **独立 Windows 进程演练：**CI #78 已实际通过无 WFP C++ 自测试的正常退出、Worker 异常、进程树挂起超时、监督器死亡四个场景。父测试进程在救援 Job 仍打开时独立确认两个子进程退出和 Job 清空；无关哨兵存活检查通过。#75～#77 的原生场景失败记录保留：诊断确认隐藏控制台额外启动两个 conhost，改用 DETACHED_PROCESS 后通过，严格进程计数和清理断言未放宽。
- **GitHub Actions #78：**[运行记录](https://github.com/KleeCat/claude-network-guard/actions/runs/41565003445) SUCCESS，验证提交 `7eb2177`。Ubuntu **353 项**测试通过；Windows 重复验证其中 **62 项**监督器/恢复 Python 测试及 **9 项**原生源码检查，另有 **4 个实际进程场景**通过。MSVC `/W4 /WX`、PE 导入检查、PowerShell 5.1/7、V1/V2 默认只读编译和观察器来源绑定均通过；Writer 分支未编译或运行。
- **V1/V2 候选：**V1 保留原样，SHA-256 `375F6EFFF5352F1C0DC7F1307221E29A673B3184C9A955D20C896F0C30888288`。V2 新增显式 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`，只允许 stdin 与共享 stdout/stderr writer 句柄继承；Git blob SHA-1 `e3508ee10c84fe502dae4c86189d484e185a301f`，SHA-256 `C252B6726A15A3485F1EEA56CC2985A3ADE2B629760AC296FE88B87D7C41942C`。详见 [V2 句柄继承审查](A750P0-CORRECTED-CANDIDATE-V2-HANDLE-ALLOWLIST-REVIEW-2026-11-02.md)；#74 已通过对应来源合同和顺序检查。
- **GitHub Actions #70：**[运行记录](https://github.com/KleeCat/claude-network-guard/actions/runs/41450611803) SUCCESS；Ubuntu 286 项 Python 测试通过，包含 60 秒活动预算算术检查。
- **GitHub Actions #71：**[运行记录](https://github.com/KleeCat/claude-network-guard/actions/runs/41451108112) SUCCESS；Ubuntu 294 项 Python 测试通过，包含 V2 句柄继承静态合同。Windows 完成默认只读配置 compile-only、P0G3 PowerShell 检查和 P0G4 合成看门狗检查。**V2 的句柄继承实现位于 Writer 条件编译分支内，因此此次默认分支编译没有编译或执行该实现。** A.7.30 的独立 Windows 夹具是底层 API 机制证据，不是 V2 调用路径实测。
- **GitHub Actions #72：**[运行记录](https://github.com/KleeCat/claude-network-guard/actions/runs/41451537824) SUCCESS；295 项 Python 测试通过，V2 SHA-256 和字节数固定检查通过，Windows 对 V1/V2 默认只读分支完成 object compile-only。
- **GitHub Actions #73：**[运行记录](https://github.com/KleeCat/claude-network-guard/actions/runs/41452152710) 失败；Ubuntu 一项新增测试的换行定位断言写错，Windows job 未运行。失败记录保留，未计为通过。
- **GitHub Actions #74：**[运行记录](https://github.com/KleeCat/claude-network-guard/actions/runs/41452260851) SUCCESS；299 项 Python 测试通过，补充验证 V2 句柄配置顺序、Job 分配先于 ResumeThread、五个目标案例的覆盖缺口及 60 秒预算；Windows 只读检查全部通过。Writer 分支仍未编译或运行。

### 当前候选与尚未通过的门槛

- 三阶段矩阵仍为 **30 项计划、0 项实际执行**；26 项故障注入合同仍是未执行设计。当前 V2 活动循环仍只有 5 个目标程序案例，没有实现 5 个非目标对照，也没有 baseline/recovered 两阶段调用。
- 完整活动阶段计划为 10 次顺序调用；当前每次探针 8,000 ms，探针最坏时间合计 **80,000 ms**，比请求的 60,000 ms 超出 **20,000 ms**，尚未计入引擎、事务、读回、关闭和六键独立核验。6,000 ms/次也会耗尽全部预算而不给其他工作留时间。算术检查不构成操作系统墙钟保证。
- 真实 WFP 生命周期的独立硬截止监督器尚未集成或验证；新状态机和无 WFP 进程演练不能替代这一要求。动态会话结束后的六个自有 WFP 对象实际独立缺失核验、真实失败路径恢复、恢复阶段目标/非目标行为及独立事件归因均未完成。
- O322 摘要只覆盖六类策略对象集合与一次 netevents 选项指纹，**不是完整 WFP 运行状态哈希**，不能未经单独批准填入完整回滚状态字段。

### 授权与安全边界

`a732_wfp_guest_approval_manifest.json` 的 `authorization.state=NOT_GRANTED`，`explicit_case_by_case_permission=false`，`automatic_execution_allowed=false`。生产继续 **NO-GO**。不修改宿主机 WFP、防火墙、Clash/Mihomo、WSL、VM 网络或真实 Claude；不更改审计策略，不触发 Writer，不把合成测试结果表述为真实过滤器归因或防泄漏证明。

### 下一步

下一步将已经独立演练的 Worker/Job 所有权、单调时钟边界、首错停止，与候选的真实会话关闭和六键独立核验逐项对接；保持 60 秒约束和 30 项矩阵，不擅自改变验收要求。任何 WFP 写入、审计策略修改或活动 Guest 流量实验，都必须先完成独立 Scope/Rollback/Evidence 审查并取得明确的逐项授权。

**当前分支验证工作流已恢复为 workflow_dispatch-only。下方保留历史阶段记录；旧的“当前/下一步/NOT_RUN”措辞仅代表当时状态，以本节及各阶段最新记录为准，不作为重跑旧脚本的指令。**

---
## A.7.50O31 实测完成：差异已定位到会话元数据与采集时间

实际执行结果：两份 WFP 状态快照均为 1,782,883 字节，原始 SHA-256 不同，但结构 SHA-256 相同 `BCCE78889F7A88DF80747D432CBB0849D2E7BDCEFA3962C7E178B800019C7D10`，元素总数均为 37,201；集合计数相同（filters 498、providers 13、providercontexts 335、layers 99、callouts 90、sublayers 22）。路径级差异仅为 `wfpstate/sessions/item/processid`、`wfpstate/sessions/item/sessionkey` 和 `wfpstate/timestamp`，各有 2 个变化出现；属性值路径变化为 0。`netevents` 选项指纹保持一致，Guest 物理网卡=0，原失败证据保留，最终宿主机隔离复核通过，未写入 WFP 或进行网络探测。

历史故障：O32 因根路径识别漏掉嵌套 filters/callouts 集合（误得 0/0 而非 498/90）触发计数门禁并中止。O321 随后实际通过，六类集合计数均匹配，规范化对象内容哈希多重集全部零差异。详见 [O321 实测记录](A750O321-POLICY-OBJECT-DIFF-RECOVERY-2026-10-29.md)。该结果只证明两份快照的策略对象内容一致，不证明真实流量行为或生产防泄漏。

授权仍 `NOT_GRANTED`，生产 NO-GO。

---
## 历史记录：A.7.50O2 快照采集完成；旧计数逻辑中止

实际 A.7.50O2 生成了两份各 1,782,883 字节的 WFP 状态快照，SHA-256 分别为 `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579` 与 `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`。两者不同；XML Fragment 扫描成功，但原计数器寻找字面 `<filter>` 等元素导致所有对象计数为 0，不能据此认定 WFP 状态为空。`netevents` 选项指纹前后相同，Host/Guest 隔离复核通过，没有 WFP 写入或网络探测。

历史阶段记录：A.7.50O3、O31、O321 均已实际完成；O31 将原始哈希差异定位到会话元数据与采集时间，O321 进一步证明六类策略对象内容多重集一致。O322 随后生成可复用聚合摘要；当前下一步为 P0G1 只读 GUID 冲突预检及 P0 范围/schema 审查。授权仍 `NOT_GRANTED`，生产 NO-GO。

---

历史故障记录：原 A.7.50O 因多根 XML 解析失败，原目录已保留；A.7.50O2 随后生成两份快照并通过最终隔离复核。O3/O31 完成差异分析，O32 的嵌套集合计数故障已由 O321 修正并实测通过。O322 此后已实际通过；最新操作入口见顶部 P0G1 计划，不重跑旧脚本、不运行 writer，生产继续 NO-GO。

---
## 历史记录：A.7.50O2 XML Fragment 修正版（已执行，旧计数逻辑导致整体验收中止）

原 A.7.50O 实际运行已通过宿主机预检，但 `XmlDocument.Load` 因 WFP 状态文件含多个根元素而失败；第二份快照和最终宿主机复核未完成。原 Guest 证据目录必须保留，不能重跑旧脚本。

A.7.50O2 已执行并保留两份快照；对象计数逻辑导致整体验收中止。后续 O3/O31、O321 和 O322 已完成实际分析；早期 [A.7.50O32](A750O32-POLICY-OBJECT-MULTISET-DIFF-PREPARED-2026-10-29.md) 故障已由后续记录闭环，不重跑 O2。授权仍 `NOT_GRANTED`，生产 NO-GO。
## 2026-10-29 A.7.50M 实测通过：两个合成程序的 WFP AppID 指纹不同

用户实际 PowerShell Direct 输出确认：目标 Probe AppID SHA-256 `B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802`（184 字节），独立非目标 Probe AppID SHA-256 `8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2`（196 字节），`A750M_TWO_WFP_APPID_HASHES_DISTINCT_VERIFIED=True`。Guest 物理网卡为 0，未执行 WFP 过滤器枚举、写入或网络探测，Host/Guest 隔离复核通过。

完整证据：[A.7.50M 实测记录](A750M-READONLY-DUAL-APPID-FINGERPRINT-PREPARED-2026-10-29.md)。AppID 区分通过仍不是 RuleActive 时的非目标放行证据；`authorization.state=NOT_GRANTED`，生产 NO-GO。

---

## A.7.50M 已实测 PASS：两个合成程序的 WFP AppID 指纹不同

实际只读 `FwpmGetAppIdFromFileName0` 核验已通过：目标 AppID SHA-256 `B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802`（184 字节）；非目标 AppID SHA-256 `8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2`（196 字节）。Guest 物理网卡=0，未执行 WFP filter 枚举/写入或网络探测，Host/Guest 隔离复核通过。

详情见 [A.7.50M 实测记录](A750M-READONLY-DUAL-APPID-FINGERPRINT-PREPARED-2026-10-29.md)。此项只证明两个合成路径对应不同 AppID，不代表 WFP 规则运行时有效。`authorization.state=NOT_GRANTED`，生产 NO-GO。

---
## 2026-10-29 A.7.50L 已实际执行：独立非目标合成程序 L1 基线 5/5 PASS

**用户实际 HOST 管理员 PowerShell 回传**表明 A.7.50L 在新建零网卡可丢弃 Guest 成功：独立非目标 C++ 程序 MSVC 编译退出码 `0`，`A750L_NO_WFP_IMPORTS_IN_NON_TARGET_BINARY=True`，程序 SHA-256 `E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE`（289792 字节），与原目标 Probe `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF` 分开。TCP4 7898/7899、UDP4 7898、TCP6 7898、UDP6 7898 五个 `127.0.0.1` / `::1` 固定案例均 `EXIT=0;SUCCESS=True`，脚本退出码 `0`，测试监听器结束且端口释放 `A750L_TEST_PORTS_STILL_BOUND=0`；Guest 物理网卡=0，HOST 后置 VM/原实验机/检查点隔离复核通过。

这是**没有新实验 WFP 规则的独立非目标 L1 baseline**，并非 WFP RuleActive 时非目标放行、filter/事件归因、故障恢复或生产防泄漏证据。完整证据见 [A.7.50L 实测记录](A750L-NONTARGET-LOOPBACK-L1-SCOPE-AND-EVIDENCE-2026-10-29.md)。本次授权范围只包括合成回环基线；`a732_wfp_guest_approval_manifest.json` 的 `authorization.state=NOT_GRANTED` 未变，WFP writer / `--lab-apply` 未执行，生产 **NO-GO**。后续保留的 A.7.50L `PREPARED_NOT_RUN` 文本只是历史准备记录。

---
## 2026-10-29 A.7.50L 新增范围：独立非目标程序本地回环 L1（脚本已准备，未运行）

用户已明确允许在新建零网卡 Guest 内执行**另一份独立非目标合成程序**的固定本机回环 TCP/UDP 基线，不允许 WFP writer、动态规则写入、真实 Claude/Clash/WSL 或 HOST 网络变更。已完成 [A.7.50L 实施卡及固定哈希入口](A750L-NONTARGET-LOOPBACK-L1-SCOPE-AND-EVIDENCE-2026-10-29.md)、独立源码和受限 HOST/GUEST 脚本的仓库静态审查；**截至目前只提交 GitHub，尚未编译或在 Windows Guest 运行 A.7.50L，5/5 结果仍未知**。此前 A.7.50H 目标 Probe 5/5 通过、A.7.50I/I2 只读 WFP 计数及隔离补验通过，不代表这次独立非目标程序已经通过。

本阶段不更改 A.7.32 授权清单。生产状态继续 NO-GO。

---
## A.7.50J 后续门禁审查（只读文档）

A.7.50I/I2 的 Guest 只读枚举与 Host/Guest 事后隔离验收已经 PASS；后续的 [A.7.50J 审查](A750J-WFP-READONLY-MILESTONE-AND-GATE-DESIGN-REVIEW-2026-10-29.md) 发现现有门禁要求把部分实验后证据放进实验前检查，并记录候选源码与审批对象标识的尚未解决差异。该项仅为仓库静态审查，没有新的 Guest 命令，也没有 WFP filter 写入许可；`authorization.state=NOT_GRANTED`，生产 NO-GO。

---
## 2026-10-29 A.7.50I2 最终闭环：零网卡 Guest WFP 只读盘点 + HOST 验收 PASS

**实际用户回传**：A.7.50I2 原有只读产物的补验已全部 PASS。`A750I2_HOST_INITIAL_GUARD_PASSED=True`、`A750I2_FINAL_HOST_AND_GUEST_ISOLATION_VERIFIED=True`、`A750I2_EXISTING_READONLY_BUILD_ARTIFACTS_VERIFIED=True`、`A750I2_ENUMERATOR_NOT_REEXECUTED=True`、`A750I2_WFP_WRITER_NOT_RUN=True`、`A750I2_PRODUCTION_NO_GO=True`。Guest Windows build `26300`、零物理网卡、原实验机 Off、原 checkpoint 和基线未改变；枚举程序已退出，进程残留数为 0。源文件 SHA-256 `1167E295A2731DDA7FF7419148571B94E6E2F249511829161F26EE8785ABB57B`，原编译的只读 EXE SHA-256 `2E66ED1522CDEB3D51932E6F9A06CFAD322CC5E2111C6B50962028FBA34E43DE`，284,160 字节，六个允许的 WFP 读/引擎生命周期导入验证通过，无 writer 编译标志。

这给先前 A.7.50I 的成功枚举补齐了**事后 Host/Guest 隔离核验**，没有重跑 WFP 枚举。可信的访问权限内 WFP ALE 统计为 V4 **50**（BLOCK 8 / PERMIT 40 / OTHER 2）、V6 **74**（BLOCK 8 / PERMIT 64 / OTHER 2）。它们只是当时可读过滤器的分类快照，**不是** WFP 阻断成功、Filter ID/事件归因、全局状态 before/after hash、真实代理防直连或生产防护证据。[完整 A.7.50I + I2 实测记录](A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md)。

**WFP writer / `--lab-apply` 继续 NOT_GRANTED / NOT_RUN；A.7.32 Gate 不修改授权字段，生产 NO-GO。** 此处后面的早期 `A750I2 POSTCHECK_PENDING` 文字为保留的历史现场，不代表当前状态。旧 A.7.50I 全量安装/编译/枚举命令不可重复运行。

---
## 2026-10-29 A.7.50I 最新实测：WFP 两层只读枚举 PASS，最终 HOST 复核待补

用户的实际 Host/Guest PowerShell Direct 输出证明：`A750I_COMPILE_EXIT_CODE=0`、`A750I_ONLY_SIX_WFP_READONLY_IMPORTS_VERIFIED=True`、`A750I_ENUM_EXIT_CODE=0`；只读枚举得到 `ALE_AUTH_CONNECT_V4` 可读过滤器 **50**（BLOCK 8 / PERMIT 40 / OTHER 2），`ALE_AUTH_CONNECT_V6` **74**（BLOCK 8 / PERMIT 64 / OTHER 2），合计跨两层 **124**。已生成的只读枚举程序 SHA256 为 `2E66ED1522CDEB3D51932E6F9A06CFAD322CC5E2111C6B50962028FBA34E43DE`，Guest 物理网卡数为零。

原 HOST 执行入口在读取 Guest 返回数据时把编译器输出的源码文件名与 PSCustomObject 合成了数组，`Set-StrictMode` 下访问 `$result.CompilerExitCode` 产生 `PropertyNotFoundStrict`；因此**最终 HOST 隔离后置检查没有执行，整阶段仍需补验**。已修正仓库中的数组处理，并另行准备 [A.7.50I2 现有产物与隔离只读补验](A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md)：它不重新编译、不运行枚举程序、不修改 WFP。**不要重新执行 A.7.50I**，因其 HOST/Guest 暂存目录已建立，先执行单独补验即可。

以上统计仅是当时账号有权读取的两层 WFP filter 的动作分类快照；**不是**真实过滤器阻断归因、变化前后全量 WFP 哈希、生产防直连证据或 WFP writer 授权。A.7.32 授权仍 `NOT_GRANTED`，生产仍 `NO-GO`。下文较早 `A750I NOT_RUN`/仅准备的文字属于历史状态。

---
## A.7.50I 下一步：仅 WFP 读取盘点（已准备，未执行）

在 **A.7.50H 五项仅回环 L1 真实测试 5/5 PASS** 之后，新增 [A.7.50I 只读 WFP ALE 层盘点前置包](A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md)。当前只在 GitHub 编写了固定哈希的 C++ read-only 过滤器枚举程序及 HOST PowerShell Direct 守卫，不曾在新 Guest 编译或运行。其预期只读取 `ALE_AUTH_CONNECT_V4/V6` 的可枚举 filter 数量及 BLOCK/PERMIT/OTHER 分类计数，**不打印 AppID、Filter ID、路径或网络数据，不调用任何 WFP 写入 API**。编译产物需先经 `dumpbin` 检查 6 个精确允许的只读 `Fwpm*` 导入，使用严格 VM UUID/零网卡/原实验机不变门禁。

**A.7.50I 仍是 NOT_RUN，必须由宿主机本地管理员执行特定审核命令才能取得结果；不等于 WFP filter 写入授权。** A.7.32 的 `authorization.state=NOT_GRANTED`、生产 `NO-GO` 均未改变。出现任何失败一律先诊断、不盲重试。

---
## 2026-10-29 最新进展：A.7.50H Guest 零网卡回环 L1 5/5 实测 PASS

**用户实际执行**固定 GitHub blob+SHA-256 的 A.7.50H HOST/Guest 脚本，准确新 Guest `CNG-A7-Disposable-Offline-20261028` 的只读身份、VM 网络与检查点预检通过。测试期间启动的合成服务仅绑定 `127.0.0.1` 与 `::1`，编译于 A.7.50F 的哈希固定 Probe 在五个预设案例均返回 `EXIT=0;SUCCESS=True`：IPv4 TCP 7898、IPv4 TCP 7899、IPv4 UDP 7898、IPv6 TCP 7898、IPv6 UDP 7898。Guest 脚本退出码 `0`，`A750H_TEST_SERVER_STOPPED=True`、`A750H_TEST_PORTS_STILL_BOUND=0`；Guest 物理网卡数 `0`，HOST 再次验证零网卡 VM、基线检查点和原实验机不变。运行与回滚证据见 [A.7.50H 真实验收结果](A750H-LOOPBACK-ONLY-L1-BASELINE-SCOPE-PREPARED-2026-10-29.md)。

**结论严格限定为 L1 回环基线通信和临时测试监听器清理成功**，不是 Filter ID/Layer ID、WFP classify/drop、真实代理上游、IPv6 非回环、DIRECT 防泄漏、故障恢复或生产防护的证据。测试脚本未调用 WFP writer；但这次没有独立的 WFP before/after 过滤器状态快照，不应将没有修改动作等同于全球 WFP 状态完整证明。完整 WFP writer、`--lab-apply` 和其他网络/宿主机变更仍然 **NOT APPROVED**；A.7.32 `authorization.state=NOT_GRANTED`，生产 **NO-GO**。

以下旧版内容保留历史原貌；凡其中记载 A.7.50H `NOT_RUN`、尚未 Windows 编译或还应运行旧 BUILD 脚本的语句，均已由本最新实测状态取代。

---
## 2026-10-29 A.7.50F 已验证状态（优先于下方历史文档）

已在**新建零网卡** Hyper-V Guest `CNG-A7-Disposable-Offline-20261028`（VM UUID `4fd64c9b-5e10-401a-a834-d3996200e315`）中，完成官方 MSVC 14.44.35207 / Windows SDK 10.0.26100.0 离线安装、编译器冒烟测试、GitHub 私有仓库中三个固定源码文件经 PowerShell Direct 的 SHA-256 校验传输，以及**默认只读** C++ 构建与 dry-run。实际回传标记：`A750_COMPILER_EXIT_CODE=0`、`A750_DEFAULT_DRYRUN_PASSED=True`、`A750_PROBE_HELP_ONLY_PASSED=True`、`A750F_BUILD_EXIT_CODE=0`、`A750F_PINNED_READONLY_BUILD_VERIFIED=True`。构建过程中没有定义 WFP 写入宏、没有生成 writer `.obj`，也未运行 `--lab-apply`；Guest 与宿主机验证的 VM 网络适配器均为 0，原 `CNG-WFP-Lab` 与基线检查点不变。

实际 Guest 产物 SHA-256：只读 `CNG-WfpLab-READONLY.exe` 为 `0521E54C01251C91BB7A77C1DE7582FFB448A5E004702DF4B6FCF3243B0A686A`；回环 `CNG-LabProbe.exe` 为 `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`。Probe 只运行了 `--help`，没有执行连接测试。**没有在这个新 Guest 中实际添加、读取、命中过或撤销 WFP filter；当前编译与 dry-run PASS 不构成真实拦截验证、生产许可或防直连证明。生产仍为 NO-GO。**

权威最新证据：[A.7.50 完整实测记录](A750-ZERO-NIC-MSVC-SMOKE-AND-READONLY-SOURCE-BUILD-2026-10-29.md)；新只读构建入口：[`A750-READONLY-COMPILE-DRYRUN-VM-ONLY.ps1`](wfp_lab/A750-READONLY-COMPILE-DRYRUN-VM-ONLY.ps1)。**禁止按下方历史命令直接运行 `BUILD-AND-DRYRUN-VM-ONLY.ps1`**：旧脚本包含未经本阶段批准的 WFP writer 对象编译分支，且与目前源码的双重编译标志不一致。下一项涉及任何 WFP filter 写入或 `--lab-apply` 时，必须另行完成 Scope/Rollback/Evidence 审查并取得本次明确授权；此记录不能自动授权。

---
# Claude Network Guard v3.1.4 — Windows 编译准备 / 严格离线审查版

**优先阅读**：`RELEASE_NOTES_v3.1.4.md`、`WINDOWS_VM_BUILD_CHECKLIST.md`。

本版源于 v3.1.2，专门解决“源码结构看似正确但实际过滤条件不符合设计”的离线测试盲区，并把可执行构建与 WFP 写入 API 验证分离。

- 默认编译的 `CNG-WfpLab.exe` **没有编译 WFP 写入路径**。即使传入 `--lab-apply` 也会返回 `APPLY_DISABLED_IN_BUILD`，不会打开 WFP 引擎。
- 只有加上 `CNG_ENABLE_LAB_APPLY` 的单独 **.obj 对象编译** 才包含 WFP 写入源码，仅用来验证将来与 Windows SDK/MSVC 的兼容性；**不会链接成可执行文件，也不会运行**。
- 新增严格的 C++ 替身 API 检查，验证每一条过滤器的 App ID、层、子层、匹配类型、地址、端口、协议和 BLOCK 动作。
- 新增 7 种有意写错的过滤条件（变异测试），要求模拟器拒绝规则并回滚事务。
- 整体 **97 项离线测试通过**（含新增硬阻止标志和临时目录一致性检查），仍然**没有** Windows SDK/MSVC 原生编译或 Windows WFP 拦截证据。

**本项目不是已部署的 Kill Switch，不是 Claude、Clash、Codex 的配置程序。** 不要在当前远控宿主机、现有 Windows11-Dev 或 Claude Code 终端执行测试二进制。Windows 编译验证只能在新建的隔离测试虚拟机内进行。本版还显式将过滤器 flags 设为 0，避免设置 `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` 使 BLOCK 变成可覆盖的 soft block；构建脚本使用与 C++ `GetTempPathW` 对应的系统临时目录 API，避免 `%TEMP%` 与 `%TMP%` 不一致导致目标路径错位。当前无需用户操作。

## 离线 Linux 测试（不需要网络）

```bash
python3 -m unittest discover -p 'test_*.py' -v
```

注意 `offline_wfp_mock/` 中的 `fwpmu.h`、`windows.h` 是**自编的极小替身**，并不是微软 SDK。GNU/Clang 通过只能验证模拟控制流程，不验证真实 Windows 头文件、ABI、编译或拦截。

## Windows 隔离实验室编译（未来任务，不要在宿主机执行）

独立隔离 Windows VM 中需 Visual Studio C++ Build Tools、Windows SDK 和 Developer PowerShell。包内 `wfp_lab/BUILD-AND-DRYRUN-VM-ONLY.ps1` 自动检查虚拟机身份后：

1. 编译只能 dry-run 的 `CNG-WfpLab.exe`；
2. 把 WFP 写入路径编译为 `CNG-WfpApi-CompileOnly.obj` **但不链接也不执行**；
3. 编译仅支持回环目标的 `CNG-LabProbe.exe`；
4. 仅执行默认 dry-run，记录哈希和 `BUILD_AND_DRYRUN_COMPLETE`。

该脚本不调用 `--lab-apply`、不修改 Windows 防火墙或 WFP 规则；编译失败时不得宣称成功。虚拟机身份检测不是隔离证明，实际 VM 还应与生产网络隔离。

---

## 旧版材料

以下保留历史说明以供审计，不代表当前安全状态。

# 历史版本：v3.1.2（仅离线审查与模拟）

请**先阅读 `RELEASE_NOTES_v3.1.2.md`**。新增 C++ Linux 模拟测试仅验证本地控制流程，绝不能当作 Windows 原生编译或 WFP 拦截已成功。**不要在现用宿主机、Claude Code 终端或 Windows11-Dev 中运行实验程序。**

---

# v3.1.1 离线源码审查与虚拟机构建准备版

**本压缩包包含 v3.1 的历史说明。最新修复与真实验证范围请先阅读 `REVIEW_v3.1.1.md`。**

# Claude Network Guard v3.1 — WFP 实验室原型源码

> **状态：Windows 原生源码原型 + 离线模型检查；不是成品，不可在现用宿主机执行。**

此包是 v3.0 离线设计的增量版本。内含 Windows WFP C++ 用户态实验代码，但**尚未在 Windows 编译或集成测试**。在当前 Linux 容器中运行的只是 Python 逻辑/静态断言，不能将结果描述为 WFP 真正拦截成功。

## 主要内容

- `DESIGN.md`：上一版架构/边界。
- `policy_sim.py`、`test_policy_sim.py`：上一版 21 项纯逻辑测试。
- `wfp_plan.py`、`test_wfp_plan.py`：v3.1 的四条 WFP 过滤器条件模型与源码安全检查。
- `wfp_lab/CNG-WfpLab.cpp`：**只有在显式启用实验模式时**才会调用 `FwpmEngineOpen0`、`FwpmGetAppIdFromFileName0`、`FwpmSubLayerAdd0`、`FwpmFilterAdd0`。
- `wfp_lab/CNG-LabProbe.cpp`：独立的 TCP 数字 IP 测试客户端，不访问 Claude 账号。
- `wfp_lab/BUILD-LAB-ONLY.ps1`：仅编译，不运行实验程序。
- `wfp_lab/VM_TEST_PLAN.md`：隔离虚拟机测试步骤、需要取得的证据和失败恢复策略。

## 四条拟测试的临时 Block 过滤器

1. `ALE_AUTH_CONNECT_V4`：测试 EXE + 目标 IPv4 != `127.0.0.1` → BLOCK。
2. `ALE_AUTH_CONNECT_V4`：测试 EXE + 目标端口 != `7898` → BLOCK。
3. `ALE_AUTH_CONNECT_V4`：测试 EXE + 协议 != TCP → BLOCK。
4. `ALE_AUTH_CONNECT_V6`：测试 EXE 全部 IPv6 → BLOCK。

以上都是**阻止规则**，没有另加 Allow 例外。其设计目标是在系统原有允许出站策略下，只为测试 EXE 留下 IPv4/TCP `127.0.0.1:7898` 这一种可能出口。原型使用独立动态会话及动态子层，没有创建任何持久化过滤器；进程结束或调用 `FwpmEngineClose0` 后由 BFE 删除此会话创建的对象。

**警告：** `NO_BLOCK_RULE_MATCH` 不等于“必然允许”；其他 WFP 子层、已有安全策略、旧连接和重授权情况仍可能改变实际结果。UDP、ICMP 等协议层条件的真实匹配行为、IPv4-mapped IPv6 和网络组件协作也尚须 Windows 实测。

## 安全保护

- **不接受任意程序路径。** 只允许 `%TEMP%\CNG-Lab\CNG-LabProbe.exe`，不加载 Claude.exe、Cowork、Codex、Git、WSL 等路径。
- 默认运行方式只打印 dry-run 计划。
- 即使提供实验参数，也会通过只读 SMBIOS 标识检查是否为常见虚拟机；未识别则拒绝。此外仍要求独立实验 VM 环境变量确认及人工输入确认短语。检测到虚拟机并不等于证明与宿主机完全隔离。
- 临时会话时长 25 秒，无内核驱动、无系统全局默认出站更改。
- 不读取 Anthropic 账号、Token、Claude 配置或代理节点凭证。
- **不要在你目前远程控制的 Windows 宿主机上运行 `--lab-apply`；不要在 Claude Code 内执行这些文件。**

## 目前的验收边界

本次完成：原有 21 项 Python 测试 + 新增 Python 规则模型及源代码静态检查。

本次未完成：Windows SDK/MSVC 实机编译、真正的 WFP 过滤器安装/删除、Windows 网络隔离集成验收、Claude 实际防直连验证、代理故障测试。真实编译和运行如报错，不要在生产环境修补，先在隔离 VM 中定位。

## 权威参考

- Microsoft WFP dynamic session: https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0
- Engine lifecycle: https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0
- App ID: https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0
- Filtering conditions: https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer
- Filter condition types: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filtering-condition-data-types
- Filter arbitration: https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration
