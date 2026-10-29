## Current status (2026-10-29): O321 and O322 actual PASS; P0 case-scope review in progress

O321 passed all six expected collection counts and content-multiset comparisons. O322 then produced equal canonical aggregate digests for the same existing snapshots: `5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473`. Full result: [O322 actual record](../A750O322-CANONICAL-POLICY-STATE-DIGEST-RESULT-2026-10-29.md). The digest covers six policy-object collections plus the current netevents option fingerprint, not all WFP runtime state. Guest physical NICs=0, original failure evidence preserved, no WFP writes/options writes or network probes, final HOST isolation guard passed. Next safe action is [P0G1 read-only baseline GUID collision preflight](A750P0G1-HOST-READONLY-GUID-COLLISION-PREFLIGHT.ps1), documented at [P0G1 plan](../A750P0G1-BASELINE-GUID-COLLISION-PREFLIGHT-2026-10-29.md). It verifies proposed stable object GUID strings against the two existing snapshots and rechecks target/non-target executable identities; it does not open WFP or change Guest files. Then finish the [P0 pre-write review packet](../A750P0-PREWRITE-REVIEW-PACKET-2026-10-29.md) and [case scope/object schema draft](../A750P0-CASE-SCOPE-AND-OBJECT-SCHEMA-DRAFT-2026-10-29.md). Authorization remains NOT_GRANTED; production NO-GO.

The P0G1 script was corrected before operator execution for a Windows PowerShell 5.1 JSON-array false negative. [Actual regression run 40851936205](https://github.com/KleeCat/claude-network-guard/actions/runs/40851936205) passed 101 checks on PS5.1, 99 on PS7 and 146 Python authorization/repository tests. Use only the updated [pinned plan and launcher](../A750P0G1-BASELINE-GUID-COLLISION-PREFLIGHT-2026-10-29.md). [CI evidence](../A750P0G1-PS51-REGRESSION-RESULT-2026-10-29.md) does not replace actual HOST/Guest preflight evidence.

The [FIX11 correction specification](../A750P0-FIX11-CORRECTION-SPEC-2026-10-29.md) and [evidence-phase review](../A750P0-EVIDENCE-PHASE-AND-CLAIM-REVIEW-2026-10-29.md) record repository-side design work. No writer source/build/run or authorization is implied. Historical next-step text below is superseded by this current section.

---

## 历史状态：A.7.50O31 实测完成；A.7.50O32 后来按预期计数门禁中止

实际 O31 输出已将原始哈希差异定位到 `wfpstate/sessions/item/processid`、`wfpstate/sessions/item/sessionkey`、`wfpstate/timestamp` 三条路径（各 2 个变化出现）。两份快照的结构哈希均为 `BCCE78889F7A88DF80747D432CBB0849D2E7BDCEFA3962C7E178B800019C7D10`，均含 37,201 个元素；filters 498、providers 13、providercontexts 335、layers 99、callouts 90、sublayers 22 的集合计数完全一致，属性值路径变化为 0。`netevents` 选项指纹不变，Guest 物理网卡为 0，原失败证据保留，最终 HOST guard 通过。

历史状态：原 A.7.50O32 因 filters/callouts 计数为零而中止；O321 修正版随后已实际通过六类计数与内容多重集检查，O322 也已生成并验证相同的规范化聚合摘要。当前下一步是 P0G1 只读 GUID 冲突预检，然后完成 P0 范围/schema 审查；A.7.32 授权仍 `NOT_GRANTED`，生产 NO-GO。

---
## 历史记录：A.7.50O2 快照采集完成及旧计数器错误

A.7.50O2 两份快照均为 1,782,883 字节，SHA-256 分别为 `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579` 与 `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`。哈希不同，XML Fragment 扫描成功，但原计数器按字面 `filter/provider/sublayer/callout` 元素计数，错误地全部返回 0。`netevents` 选项指纹保持不变，Host/Guest 最终隔离复核通过。原始 XML 仍在 Guest，不能重跑或删除旧证据。

O3/O31 已实际完成；差异仅定位于 `wfpstate/sessions/item/processid`、`wfpstate/sessions/item/sessionkey`、`wfpstate/timestamp` 三条路径。O32 因错误识别嵌套集合而中止，O321 修正版随后实际通过。当前转入 O322 聚合摘要与 P0 预写审查包，不运行 writer。A.7.32 授权仍 `NOT_GRANTED`，生产 NO-GO。

---

实际 A.7.50O 首次尝试在 XML 多根解析处中止，原目录 `%LOCALAPPDATA%\CNG-A750O-WfpStateStability` 保留。A.7.50O2 随后成功生成两份快照并通过最终隔离复核；详见 [恢复记录](../A750O2-READONLY-WFP-STATE-STABILITY-RECOVERY-2026-10-29.md)。A.7.50O3 已完成标签级差异分析，A.7.50O31 继续按祖先路径归因。授权仍 `NOT_GRANTED`，生产 NO-GO.

---
## 历史记录：A.7.50O2 XML Fragment 修正版（已执行，旧计数逻辑中止）

原 A.7.50O 在 HOST 预检后因 WFP 状态 XML 多根元素而中止，第二份快照和最终 HOST guard 未完成。保留 `%LOCALAPPDATA%\CNG-A750O-WfpStateStability`，不得重跑原脚本。

A.7.50O2 在独立目录中生成两份快照并通过最终 HOST 隔离复核，但旧计数逻辑导致整体验收中止。后续 O3/O31 完成现有快照差异分析，O321 已实际通过六类策略对象内容多重集比较。O322 此后已实际通过；当前入口见顶部 P0G1 修正版计划。完整历史见 [恢复记录](../A750O2-READONLY-WFP-STATE-STABILITY-RECOVERY-2026-10-29.md)。授权仍 `NOT_GRANTED`，生产 NO-GO。
## A.7.50M 实测通过：独立合成程序的 WFP AppID 身份已区分

实际 A.7.50M PowerShell Direct 只读结果：目标 AppID SHA256 `B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802`（184 字节）；非目标 AppID SHA256 `8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2`（196 字节）；两者不同。零 Guest 物理网卡，WFP filter writes / enum / network probes 均为 0，Host/Guest isolation pass。详见 [A.7.50M 实测记录](../A750M-READONLY-DUAL-APPID-FINGERPRINT-PREPARED-2026-10-29.md)。

这只证明两条合成路径有不同 WFP AppID 指纹，不代表任何 WFP 过滤器的运行时命中、非目标放行或回滚。A.7.32 authorization 仍 `NOT_GRANTED`。

---

## A.7.50M 已实测 PASS：独立合成程序的 WFP AppID 身份已区分

实际 PowerShell Direct 只读结果：目标 AppID SHA-256 `B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802`（184 字节）；非目标 AppID SHA-256 `8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2`（196 字节）。两者不同；Guest 物理网卡为 0，WFP filter writes/enum/network probes 均为 0，Host/Guest isolation pass。详见 [A.7.50M 实测记录](../A750M-READONLY-DUAL-APPID-FINGERPRINT-PREPARED-2026-10-29.md)。

此项只证明两份合成 EXE 对应不同 WFP AppID，不证明 active filter 下非目标放行或回滚。A.7.32 authorization 仍 `NOT_GRANTED`。

---
## 2026-10-29 A.7.50L 已实际执行：独立非目标合成程序 L1 基线 5/5 PASS

**用户实际 HOST 管理员 PowerShell 回传**表明 A.7.50L 在新建零网卡可丢弃 Guest 成功：独立非目标 C++ 程序 MSVC 编译退出码 `0`，`A750L_NO_WFP_IMPORTS_IN_NON_TARGET_BINARY=True`，程序 SHA-256 `E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE`（289792 字节），与原目标 Probe `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF` 分开。TCP4 7898/7899、UDP4 7898、TCP6 7898、UDP6 7898 五个 `127.0.0.1` / `::1` 固定案例均 `EXIT=0;SUCCESS=True`，脚本退出码 `0`，测试监听器结束且端口释放 `A750L_TEST_PORTS_STILL_BOUND=0`；Guest 物理网卡=0，HOST 后置 VM/原实验机/检查点隔离复核通过。

这是**没有新实验 WFP 规则的独立非目标 L1 baseline**，并非 WFP RuleActive 时非目标放行、filter/事件归因、故障恢复或生产防泄漏证据。完整证据见 [A.7.50L 实测记录](../A750L-NONTARGET-LOOPBACK-L1-SCOPE-AND-EVIDENCE-2026-10-29.md)。本次授权范围只包括合成回环基线；`a732_wfp_guest_approval_manifest.json` 的 `authorization.state=NOT_GRANTED` 未变，WFP writer / `--lab-apply` 未执行，生产 **NO-GO**。后续保留的 A.7.50L `PREPARED_NOT_RUN` 文本只是历史准备记录。

---
## A.7.50L：独立非目标程序的零网卡 L1 回环测试（已授权范围，脚本未执行）

用户明确同意 **仅针对 `127.0.0.1` / `::1` 的独立非目标合成测试程序 L1 TCP/UDP 回环基线**。已提交固定 GitHub blob + SHA-256 的 [A.7.50L 范围、实现与验收卡](../A750L-NONTARGET-LOOPBACK-L1-SCOPE-AND-EVIDENCE-2026-10-29.md)，包括独立 `.cpp`、Guest 编译/五场景测试/清理脚本、HOST 精确 VM UUID/零网卡守卫和 PowerShell Direct 传输入口。静态比较确认新非目标 C++ 程序的连接逻辑与 A.7.50H 已实测的 Probe 完全一致，区别仅为独立程序名、来源及输出标记；监听服务与 A.7.50H 代码一致（除类型名）。

**当前 A.7.50L 是 `PREPARED_NOT_RUN`，不能填 `PASS`、编译产物哈希或 WFP 非目标保护结论**。本次授权不涉及任何 WFP writer、`--lab-apply`、HOST/Guest 网络适配器、原实验机/检查点、真实 Claude/Clash/WSL。A.7.32 `authorization.state=NOT_GRANTED`，生产 NO-GO。

---
## A.7.50J 后续门禁审查（只读文档）

A.7.50I/I2 的 Guest 只读枚举与 Host/Guest 事后隔离验收已经 PASS；后续的 [A.7.50J 审查](../A750J-WFP-READONLY-MILESTONE-AND-GATE-DESIGN-REVIEW-2026-10-29.md) 发现现有门禁要求把部分实验后证据放进实验前检查，并记录候选源码与审批对象标识的尚未解决差异。该项仅为仓库静态审查，没有新的 Guest 命令，也没有 WFP filter 写入许可；`authorization.state=NOT_GRANTED`，生产 NO-GO。

---
## 2026-10-29 A.7.50I2 最终闭环：零网卡 Guest WFP 只读盘点 + HOST 验收 PASS

**实际用户回传**：A.7.50I2 原有只读产物的补验已全部 PASS。`A750I2_HOST_INITIAL_GUARD_PASSED=True`、`A750I2_FINAL_HOST_AND_GUEST_ISOLATION_VERIFIED=True`、`A750I2_EXISTING_READONLY_BUILD_ARTIFACTS_VERIFIED=True`、`A750I2_ENUMERATOR_NOT_REEXECUTED=True`、`A750I2_WFP_WRITER_NOT_RUN=True`、`A750I2_PRODUCTION_NO_GO=True`。Guest Windows build `26300`、零物理网卡、原实验机 Off、原 checkpoint 和基线未改变；枚举程序已退出，进程残留数为 0。源文件 SHA-256 `1167E295A2731DDA7FF7419148571B94E6E2F249511829161F26EE8785ABB57B`，原编译的只读 EXE SHA-256 `2E66ED1522CDEB3D51932E6F9A06CFAD322CC5E2111C6B50962028FBA34E43DE`，284,160 字节，六个允许的 WFP 读/引擎生命周期导入验证通过，无 writer 编译标志。

这给先前 A.7.50I 的成功枚举补齐了**事后 Host/Guest 隔离核验**，没有重跑 WFP 枚举。可信的访问权限内 WFP ALE 统计为 V4 **50**（BLOCK 8 / PERMIT 40 / OTHER 2）、V6 **74**（BLOCK 8 / PERMIT 64 / OTHER 2）。它们只是当时可读过滤器的分类快照，**不是** WFP 阻断成功、Filter ID/事件归因、全局状态 before/after hash、真实代理防直连或生产防护证据。[完整 A.7.50I + I2 实测记录](../A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md)。

**WFP writer / `--lab-apply` 继续 NOT_GRANTED / NOT_RUN；A.7.32 Gate 不修改授权字段，生产 NO-GO。** 此处后面的早期 `A750I2 POSTCHECK_PENDING` 文字为保留的历史现场，不代表当前状态。旧 A.7.50I 全量安装/编译/枚举命令不可重复运行。

---
## 2026-10-29 A.7.50I 最新实测：WFP 两层只读枚举 PASS，最终 HOST 复核待补

用户的实际 Host/Guest PowerShell Direct 输出证明：`A750I_COMPILE_EXIT_CODE=0`、`A750I_ONLY_SIX_WFP_READONLY_IMPORTS_VERIFIED=True`、`A750I_ENUM_EXIT_CODE=0`；只读枚举得到 `ALE_AUTH_CONNECT_V4` 可读过滤器 **50**（BLOCK 8 / PERMIT 40 / OTHER 2），`ALE_AUTH_CONNECT_V6` **74**（BLOCK 8 / PERMIT 64 / OTHER 2），合计跨两层 **124**。已生成的只读枚举程序 SHA256 为 `2E66ED1522CDEB3D51932E6F9A06CFAD322CC5E2111C6B50962028FBA34E43DE`，Guest 物理网卡数为零。

原 HOST 执行入口在读取 Guest 返回数据时把编译器输出的源码文件名与 PSCustomObject 合成了数组，`Set-StrictMode` 下访问 `$result.CompilerExitCode` 产生 `PropertyNotFoundStrict`；因此**最终 HOST 隔离后置检查没有执行，整阶段仍需补验**。已修正仓库中的数组处理，并另行准备 [A.7.50I2 现有产物与隔离只读补验](../A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md)：它不重新编译、不运行枚举程序、不修改 WFP。**不要重新执行 A.7.50I**，因其 HOST/Guest 暂存目录已建立，先执行单独补验即可。

以上统计仅是当时账号有权读取的两层 WFP filter 的动作分类快照；**不是**真实过滤器阻断归因、变化前后全量 WFP 哈希、生产防直连证据或 WFP writer 授权。A.7.32 授权仍 `NOT_GRANTED`，生产仍 `NO-GO`。下文较早 `A750I NOT_RUN`/仅准备的文字属于历史状态。

---
## A.7.50I 下一步：仅 WFP 读取盘点（已准备，未执行）

在 **A.7.50H 五项仅回环 L1 真实测试 5/5 PASS** 之后，新增 [A.7.50I 只读 WFP ALE 层盘点前置包](../A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md)。当前只在 GitHub 编写了固定哈希的 C++ read-only 过滤器枚举程序及 HOST PowerShell Direct 守卫，不曾在新 Guest 编译或运行。其预期只读取 `ALE_AUTH_CONNECT_V4/V6` 的可枚举 filter 数量及 BLOCK/PERMIT/OTHER 分类计数，**不打印 AppID、Filter ID、路径或网络数据，不调用任何 WFP 写入 API**。编译产物需先经 `dumpbin` 检查 6 个精确允许的只读 `Fwpm*` 导入，使用严格 VM UUID/零网卡/原实验机不变门禁。

**A.7.50I 仍是 NOT_RUN，必须由宿主机本地管理员执行特定审核命令才能取得结果；不等于 WFP filter 写入授权。** A.7.32 的 `authorization.state=NOT_GRANTED`、生产 `NO-GO` 均未改变。出现任何失败一律先诊断、不盲重试。

---
## 2026-10-29 最新进展：A.7.50H Guest 零网卡回环 L1 5/5 实测 PASS

**用户实际执行**固定 GitHub blob+SHA-256 的 A.7.50H HOST/Guest 脚本，准确新 Guest `CNG-A7-Disposable-Offline-20261028` 的只读身份、VM 网络与检查点预检通过。测试期间启动的合成服务仅绑定 `127.0.0.1` 与 `::1`，编译于 A.7.50F 的哈希固定 Probe 在五个预设案例均返回 `EXIT=0;SUCCESS=True`：IPv4 TCP 7898、IPv4 TCP 7899、IPv4 UDP 7898、IPv6 TCP 7898、IPv6 UDP 7898。Guest 脚本退出码 `0`，`A750H_TEST_SERVER_STOPPED=True`、`A750H_TEST_PORTS_STILL_BOUND=0`；Guest 物理网卡数 `0`，HOST 再次验证零网卡 VM、基线检查点和原实验机不变。运行与回滚证据见 [A.7.50H 真实验收结果](../A750H-LOOPBACK-ONLY-L1-BASELINE-SCOPE-PREPARED-2026-10-29.md)。

**结论严格限定为 L1 回环基线通信和临时测试监听器清理成功**，不是 Filter ID/Layer ID、WFP classify/drop、真实代理上游、IPv6 非回环、DIRECT 防泄漏、故障恢复或生产防护的证据。测试脚本未调用 WFP writer；但这次没有独立的 WFP before/after 过滤器状态快照，不应将没有修改动作等同于全球 WFP 状态完整证明。完整 WFP writer、`--lab-apply` 和其他网络/宿主机变更仍然 **NOT APPROVED**；A.7.32 `authorization.state=NOT_GRANTED`，生产 **NO-GO**。

以下旧版内容保留历史原貌；凡其中记载 A.7.50H `NOT_RUN`、尚未 Windows 编译或还应运行旧 BUILD 脚本的语句，均已由本最新实测状态取代。

---
## 2026-10-29 A.7.50F 已验证状态（优先于下方历史文档）

已在**新建零网卡** Hyper-V Guest `CNG-A7-Disposable-Offline-20261028`（VM UUID `4fd64c9b-5e10-401a-a834-d3996200e315`）中，完成官方 MSVC 14.44.35207 / Windows SDK 10.0.26100.0 离线安装、编译器冒烟测试、GitHub 私有仓库中三个固定源码文件经 PowerShell Direct 的 SHA-256 校验传输，以及**默认只读** C++ 构建与 dry-run。实际回传标记：`A750_COMPILER_EXIT_CODE=0`、`A750_DEFAULT_DRYRUN_PASSED=True`、`A750_PROBE_HELP_ONLY_PASSED=True`、`A750F_BUILD_EXIT_CODE=0`、`A750F_PINNED_READONLY_BUILD_VERIFIED=True`。构建过程中没有定义 WFP 写入宏、没有生成 writer `.obj`，也未运行 `--lab-apply`；Guest 与宿主机验证的 VM 网络适配器均为 0，原 `CNG-WFP-Lab` 与基线检查点不变。

实际 Guest 产物 SHA-256：只读 `CNG-WfpLab-READONLY.exe` 为 `0521E54C01251C91BB7A77C1DE7582FFB448A5E004702DF4B6FCF3243B0A686A`；回环 `CNG-LabProbe.exe` 为 `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`。Probe 只运行了 `--help`，没有执行连接测试。**没有在这个新 Guest 中实际添加、读取、命中过或撤销 WFP filter；当前编译与 dry-run PASS 不构成真实拦截验证、生产许可或防直连证明。生产仍为 NO-GO。**

权威最新证据：[A.7.50 完整实测记录](../A750-ZERO-NIC-MSVC-SMOKE-AND-READONLY-SOURCE-BUILD-2026-10-29.md)；新只读构建入口：[`A750-READONLY-COMPILE-DRYRUN-VM-ONLY.ps1`](A750-READONLY-COMPILE-DRYRUN-VM-ONLY.ps1)。**禁止按下方历史命令直接运行 `BUILD-AND-DRYRUN-VM-ONLY.ps1`**：旧脚本包含未经本阶段批准的 WFP writer 对象编译分支，且与目前源码的双重编译标志不一致。下一项涉及任何 WFP filter 写入或 `--lab-apply` 时，必须另行完成 Scope/Rollback/Evidence 审查并取得本次明确授权；此记录不能自动授权。

---
# 2026-10-29 — A.7.50 当前执行路线（优先于下文历史说明）

**A.7.49H 已在新建零网卡 Hyper-V Guest 完成微软官方 MSVC 14.44.35207 和 Windows SDK 10.0.26100.0 的离线安装，实测 `A749H_INSTALL_EXIT_CODE=0`、`ToolchainVerified=true`。WFP 未执行，生产仍 NO-GO。**

**不要直接运行旧版 `BUILD-AND-DRYRUN-VM-ONLY.ps1`。** 它假定 `cl.exe` 已在当前 PowerShell PATH，而且尝试以 `/DCNG_ENABLE_LAB_APPLY /c` 编译 WFP writer 对象；当前源码要求双重宏 `CNG_ACK_LAB_BUILD`，旧脚本会失败且构建范围不符合现阶段仅允许默认只读构建的约束。即使只是对象文件，也不纳入 A.7.50。

新准备的 **`A750-READONLY-COMPILE-DRYRUN-VM-ONLY.ps1`** 只供精确校验后的新 Guest 使用：确认机型、Build 26300、计算机名、零物理网卡以及两个源码文件的固定 SHA-256；通过 Guest 内 `VsDevCmd.bat` 设置编译环境；**不定义任何 WFP 写入宏、不编译 writer `.obj`、不运行 `--lab-apply`**；仅编译编译期剔除了 WFP writer 的默认只读程序和回环 Probe，并运行默认 dry-run / Probe `--help`；复核静态导入表不存在 WFP Engine 引用和零网卡状态。该新脚本目前 **仅提交/静态审查，未在 Guest 运行或证明通过**。在运行它之前，宿主机仍必须验证精确 VM UUID、零 Hyper-V 虚拟网卡、基线检查点和原实验机未改变，然后再把被固定 hash 的源码安全传入新 Guest。

下文 v3.1.1~v3.1.4 说明为历史计划，不应覆盖上述现行边界；动态 WFP 过滤器与生产防护均未获得许可。

---
# v3.1.4 优先说明

当前 Windows 构建脚本生成的 `CNG-WfpLab.exe` 是**编译期移除 WFP 写入路径的只读程序**；`--lab-apply` 将被拒绝。WFP 写入分支仅编译成独立 `.obj`，不链接、不执行。下文涉及动态会话实际拦截的内容只是长期实验设计草案，**不适用于当前 v3.1.4 构建产物**；不要按旧文档尝试启用实验规则。

# v3.1.2 注意事项

新增 `offline_wfp_mock/` 仅用于 Linux ELF 的 C++ 控制流程模拟，不能用它代替 Windows SDK 或作为真实 WFP 拦截证据。当前版本尚未完成 Windows MSVC 编译，下一阶段只考虑在新建的**专用隔离 Windows VM** 内执行默认编译与 dry-run。`--lab-apply` 仍不得在现用电脑上执行。

# v3.1.1 更新：请先使用 BUILD-AND-DRYRUN-VM-ONLY.ps1，编译检查不写入 WFP。
# 新版本 CNG-LabProbe.exe 强制只允许本机 127.0.0.0/8 与 ::1；对公网地址的测试应另在独立封闭仿真网络设计，不要使用该测试器直接请求真实公网。

# WFP v3.1 — 仅限隔离 Windows VM 的实验验证计划

## 不进入现用宿主机

实验对象是新建的隔离 Windows VM；使用非真实 Claude 的 `CNG-LabProbe.exe`。严禁把该原型作为现用宿主机的防火墙/代理安装包，避免干扰远控、ChatGPT、Codex、Clash、WSL 或 Hyper-V 网络。

## 预检查（不做真实账号连接）

1. VM 内提供 Windows SDK 和 MSVC C++ Build Tools，执行 `BUILD-AND-DRYRUN-VM-ONLY.ps1` **仅编译并运行默认 dry-run**；编译失败保存诊断输出，不能声称 WFP 测试通过。
2. VM 对外隔离并配置本地环回测试服务。实验的 `7898` 可以是**普通本地 TCP echo 测试服务**，不应登录或启动真实 Claude。
3. 运行 `CNG-WfpLab.exe` 默认模式，只确认 dry-run 输出，没有系统规则变化。
4. 检查构建文件的 SHA-256、签名（如有）、进程路径，以及 `CNG-LabProbe.exe` 在 `%TEMP%\CNG-Lab`。

## 动态会话（只有经实验管理人批准后才测试）

实验原型为非持久化动态会话，需管理员权限。进入隔离 VM 后，再人工决定是否测试 `--lab-apply`。必须设置 `CNG_VM_LAB=I_ACKNOWLEDGE_ISOLATED_VM` 并在程序提示时输入 `LAB ONLY - NO CLAUDE`；这些动作**绝不能在现用宿主机进行**。

在其 25 秒存续窗口内另开实验终端，使用测试客户端建立**新 TCP 连接**，对照如下预期：

| 目标 | 模型预期 | 运行证据 |
|---|---|---|
| 127.0.0.1:7898 TCP | 不匹配本实验 Block 规则 | 需验证是否有本地监听及实际握手 |
| 127.0.0.1:7897 TCP | Block | 抓 WFP 事件及连接失败 |
| 127.0.0.2:7898 TCP | Block | 必须区分无监听导致的连接失败 |
| 1.1.1.1:443 TCP | 在新版 Probe 中本地拒绝 | 如需真实网络层拦截实测，先另行设计隔离仿真网络及测试工具 |
| ::1:7898 TCP | Block | 需验证 IPv6 条件与协议栈行为 |
| 127.0.0.1:7898 UDP | Block | 当前 TCP Probe 不具备 UDP 测试能力，待补充专用 UDP 测试器 |

## 实际验收所需证据

- 编译输出/编译器版本，WFP API 返回码，过滤器的 layer/appId/subLayer/key 及生命周期。
- VM 中 WFP 过滤器实际枚举结果和阻止事件；仅凭连接失败不能证明是 WFP 阻断。
- 动态会话退出后对象自动消失，原网络连接恢复；同时测试异常崩溃清理。
- 未被注册的程序仍正常联网（只在 VM 中测）；明确记录原型不包含应用更新与子进程防护。
- Windows 重启、睡眠、非计划终止、其他安全产品共存与已建立长连接的行为另行测试。ALE_AUTH_CONNECT 的新连接测试不能证明既有 TCP 会话已被切断；需在隔离 VM 中建立一条长连接，在过滤器提交前后分别观察其行为，并记录是否需要额外的 flow/transport 层策略。

## 重要限制

这不是生产策略：非持久化动态过滤器不保证开机初期及管理程序崩溃期间的保护，因此不能用作用户最终想要的永久 Kill Switch。仅提供可审计的 WFP 原型和研究条件，距离适合真实 Claude 使用还有多个阶段。
