## A.7.50M 实测闭环：目标与非目标 WFP AppID 指纹不同

实际用户 PowerShell Direct 输出确认，目标 Probe AppID SHA-256 `B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802`（184 字节），非目标 Probe AppID SHA-256 `8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2`（196 字节），`A750M_TWO_WFP_APPID_HASHES_DISTINCT_VERIFIED=True`。Guest 物理网卡=0；本次没有 WFP filter writes、filter enumeration 或网络探测；Host/Guest 隔离复核通过。

这证明两份已固定哈希的合成 EXE 路径映射到不同的 WFP AppID 指纹，但不是 WFP RuleActive 下非目标放行证据。A.7.32 `authorization.state=NOT_GRANTED` 保持不变，WFP writer 与生产仍 NO-GO。完整记录见 [A.7.50M](A750M-READONLY-DUAL-APPID-FINGERPRINT-PREPARED-2026-10-29.md)。

---
## A.7.50O：只读 WFP 状态快照稳定性检查已准备（尚未运行）

已准备固定哈希的 [A.7.50O 只读 WFP 状态快照脚本](A750O-READONLY-WFP-STATE-STABILITY-PREPARED-2026-10-29.md)。它在新 Guest 内运行两次 `netsh wfp show state file=...`，仅向 HOST 返回状态 XML 的 SHA-256、字节数和 filter/provider/sublayer/callout 元素计数；原始 XML 留在 Guest 内，不上传、不输出。它还读取 `netsh wfp show options optionsfor=netevents` 前后指纹，不调用 `set options` 或 `capture`。此项只为未来可能的前后状态比较检查快照是否稳定，**尚未执行**，不修改 WFP。

此前 A.7.50L 的非目标回环 5/5 PASS 和 A.7.50M 两个 AppID 指纹不同均为真实实测；WFP writer / `--lab-apply` 仍未授权，生产 NO-GO。

---
## 2026-10-29 A.7.50L 已实际执行：独立非目标合成程序 L1 基线 5/5 PASS

**用户实际 HOST 管理员 PowerShell 回传**表明 A.7.50L 在新建零网卡可丢弃 Guest 成功：独立非目标 C++ 程序 MSVC 编译退出码 `0`，`A750L_NO_WFP_IMPORTS_IN_NON_TARGET_BINARY=True`，程序 SHA-256 `E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE`（289792 字节），与原目标 Probe `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF` 分开。TCP4 7898/7899、UDP4 7898、TCP6 7898、UDP6 7898 五个 `127.0.0.1` / `::1` 固定案例均 `EXIT=0;SUCCESS=True`，脚本退出码 `0`，测试监听器结束且端口释放 `A750L_TEST_PORTS_STILL_BOUND=0`；Guest 物理网卡=0，HOST 后置 VM/原实验机/检查点隔离复核通过。

这是**没有新实验 WFP 规则的独立非目标 L1 baseline**，并非 WFP RuleActive 时非目标放行、filter/事件归因、故障恢复或生产防泄漏证据。完整证据见 [A.7.50L 实测记录](A750L-NONTARGET-LOOPBACK-L1-SCOPE-AND-EVIDENCE-2026-10-29.md)。本次授权范围只包括合成回环基线；`a732_wfp_guest_approval_manifest.json` 的 `authorization.state=NOT_GRANTED` 未变，WFP writer / `--lab-apply` 未执行，生产 **NO-GO**。后续保留的 A.7.50L `PREPARED_NOT_RUN` 文本只是历史准备记录。

---
## A.7.50J 最新静态审查：审批前后证据分离

[A.7.50J 静态审查](A750J-WFP-READONLY-MILESTONE-AND-GATE-DESIGN-REVIEW-2026-10-29.md) 对照现有门禁和候选源码，记录 18 项未齐事实中至少 6 项属于实验后才能采集的证据，以及实验对象标识/样例程序哈希未匹配的事实。已完成的 A.7.50I 与 I2 仅是只读盘点和隔离补验，**不改变 WFP 实验授权状态**；生产继续 NO-GO。具体设计与批准须独立人工审查，当前门禁和授权字段未修改。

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
## 2026-10-29 最新进展：A.7.50H Guest 零网卡回环 L1 5/5 实测 PASS

**用户实际执行**固定 GitHub blob+SHA-256 的 A.7.50H HOST/Guest 脚本，准确新 Guest `CNG-A7-Disposable-Offline-20261028` 的只读身份、VM 网络与检查点预检通过。测试期间启动的合成服务仅绑定 `127.0.0.1` 与 `::1`，编译于 A.7.50F 的哈希固定 Probe 在五个预设案例均返回 `EXIT=0;SUCCESS=True`：IPv4 TCP 7898、IPv4 TCP 7899、IPv4 UDP 7898、IPv6 TCP 7898、IPv6 UDP 7898。Guest 脚本退出码 `0`，`A750H_TEST_SERVER_STOPPED=True`、`A750H_TEST_PORTS_STILL_BOUND=0`；Guest 物理网卡数 `0`，HOST 再次验证零网卡 VM、基线检查点和原实验机不变。运行与回滚证据见 [A.7.50H 真实验收结果](A750H-LOOPBACK-ONLY-L1-BASELINE-SCOPE-PREPARED-2026-10-29.md)。

**结论严格限定为 L1 回环基线通信和临时测试监听器清理成功**，不是 Filter ID/Layer ID、WFP classify/drop、真实代理上游、IPv6 非回环、DIRECT 防泄漏、故障恢复或生产防护的证据。测试脚本未调用 WFP writer；但这次没有独立的 WFP before/after 过滤器状态快照，不应将没有修改动作等同于全球 WFP 状态完整证明。完整 WFP writer、`--lab-apply` 和其他网络/宿主机变更仍然 **NOT APPROVED**；A.7.32 `authorization.state=NOT_GRANTED`，生产 **NO-GO**。

以下旧版内容保留历史原貌；凡其中记载 A.7.50H `NOT_RUN`、尚未 Windows 编译或还应运行旧 BUILD 脚本的语句，均已由本最新实测状态取代。

---
# A.7.32 — 独立 GUEST WFP 归因验收的 Scope / Rollback / Evidence 审批前置包

**2026-10-29 JST；Windows 11 Pro Guest 的干净 Standard checkpoint 与端到端标记文件恢复演练实测 PASS；WFP writer 仍 NOT APPROVED / NOT EXECUTED；PRODUCTION NO-GO。**

本材料将 [A.7 隔离验证总计划](A7-ISOLATED-VALIDATION-PLAN-2026-10-27.md) 的 Scope/Rollback/Evidence 三联单具体化为 **A7-01 仅回环、虚构 AppID 与 WFP filter-id 事件归因**的审批前置文件，补充此前 [A.7.7 A7-09/A7-11 失效审查卡](A77-ISOLATED-FAILURE-EXPERIMENT-CARDS-2026-10-28.md)。

**截至 2026-10-28 最新本机回传：新 VM 已创建、Windows 11 专业版离线安装和 OOBE 已完成；A.7.43 实际 PowerShell Direct 读回 Guest Windows `26300.9457`、客户机物理网卡 `0`，宿主新 VM 虚拟网卡 `0`、运行状态 Running、固定 4GiB、TPM True、唯一正确 VHDX，原 `CNG-WFP-Lab` Off/无连接交换机/原检查点保留。已由官方哈希校验的 ISO 完成引导与安装。但**干净 checkpoint 尚未创建，独立恢复演练及 WFP 事件归因仍缺失，具体 writer 未获授权，PRODUCTION NO-GO**。见 [A.7.43](A743-HOST-POWERSHELL-DIRECT-OFFLINE-GUEST-VERIFICATION-2026-10-28.md) 与 [A.7.44 准备](A744-CLEAN-OFFLINE-CHECKPOINT-PREPARATION-2026-10-28.md)。**

## 1. Scope Card

| 栏目 | 当前状态 | 实际隔离运行前必须证明 |
| --- | --- | --- |
| 案例 | A7-01 ONLY | 虚构自进程、独立回环 stub、一次一个 filter、协议/地址族和精准 AppID |
| GUEST | **WINDOWS11_PRO_26300_9457_INSTALLED / HOST_AND_GUEST_ZERO_NIC_PASS** | 已有真实 VM ID/ISO SHA/PowerShell Direct 客机身份；仍须核实干净 checkpoint ID、独立恢复证据、具体 Guest 账户作用域（不上传密码） |
| 原 CNG-WFP-Lab | 严禁使用 | 保持 Off、无 vSwitch、不修改 Before-WFP-Lab 检查点、不接入网络 |
| HOST/Claude/Clash/WSL/ChatGPT | 禁止介入 | 不改、不停、不更新真实应用或共享网络服务；任何 writer 只能存在于另行授权的 GUEST |
| GUEST 网络 | **HOST VM=0 NIC，GUEST physical=0 NIC（A.7.43 实测）** | A7-01 仍全离线，进一步验证独立恢复、Guest 边界与仅 loopback stub，非回环需新卡和单独审批 |
| 输入二进制 | NOT PROVIDED | 受审测试 stub 和完整 writer 的固定 SHA-256、完整启动参数、创建的 WFP 对象、逐项风险 |
| WFP 对象 | NOT PROVIDED | 目标 Provider/Sublayer/Filter 的 GUID、Layer、flags、AppID、conditions、action 与预期 Filter ID |
| 任何异常 | STOP | 预设身份或权限不符、Guest 网络外联、原 VM 被接触、真实 AppID、读回不一致、无事件归因，均立即停止 |

**现在明确禁止**创建/连接新 vSwitch、启用 HOST Hyper-V firewall、修改系统 WFP 诊断选项、修改代理/WSL/Claude、安装或运行完整 WFP writer、上传用户密钥或原始网络元数据。此审批材料并不授权这些动作。

## 2. Rollback Card

1. **独立离线救援**：Guest 网络、WFP、代理、BFE 全不可用仍可通过不同控制面直接访问本地控制台、关机、恢复。任何 writer 前先在全离线 Guest 上做无 writer 的一次快照恢复演练，保存独立证据。
2. **起点可核验**：记录 baseline 的 OS/build、快照 ID、准确 provider/sublayer/filter 身份、过滤器清单和完整 SHA。不能由测试人员凭猜测代填。
3. **只撤销自己创建的对象**：根据当次准确记录的 GUID/Filter ID 删除自己对象并独立读回；不得全局清空 WFP、重置 HOST firewall 或删除不属于此次试验的规则。
4. **失败即停**：任何创建、清理、会话、证据采集或控制台失效时禁止在残留规则上重试；只有已审核的独立 Guest 恢复路径能用于救援。
5. **非目标对照**：写入前和清理后用同一虚构无关 stub 检查对照行为。ExitCode 0 或对对象名称搜索 0 条均不足以证明恢复。
6. **恢复需要独立证据**：同时收集 Guest WFP ID 读回、session 结束、虚构业务回环请求、非目标对照以及快照恢复结果；缺项时为 RECOVERY_UNVERIFIED。

## 3. Evidence Card

每条尝试按同一实验请求保存：审批作用域版本、独立 Guest 和虚构程序哈希、单调时间与时区、期望对象元数据、输入、baseline/active/recovered 三阶段的程序结果和失败码、实际 WFP 对象读回、对应 Filter ID + Layer ID 的真实分类事件、非目标对照、最终清理/恢复的独立确认。

**证据分级**：Scope+基线 L1，WFP 对象精确读回 L2，实际 Filter ID 分类事件 L3。没有 L3，**不得声称过滤器级命中**。非回环真实路径还需独立出口证据 L4，本预备包不提供。

特别禁止四类错误推论：创建 WFP filter 成功不等于命中；WSA10013/超时不等于唯一 filter 导致；五条回环行为不等于 IPv6/Fake-IP/WSL/代理真实无泄漏；未采集到流量不等于全面阻断。netsh wfp capture start/stop 和 netsh wfp set options netevents 属于有状态诊断，不当成只读操作。证据发布前必须审查用户隐私和脱敏，绝不上传真实密钥或流量元数据。

## 4. 机读冻结清单与自动拒绝

[a732_wfp_guest_approval_manifest.json](a732_wfp_guest_approval_manifest.json) 固定 Schema CNG_A732_GUEST_REVIEW_V1、A7-01、未批准的 Guest/快照/回滚/捕获/权限字段，当前为 BLOCKED_PENDING_ENVIRONMENT_AND_EXPLICIT_APPROVAL。

拟议的 [a732_wfp_guest_approval_gate.py](a732_wfp_guest_approval_gate.py) 只负责读取此 JSON、返回缺失事实和人工审核要求；只要任何关键前置字段缺失，结果是 BLOCKED_PENDING_PREFLIGHT。**即便全部字段在未来补齐，也只能进入 MANUAL_REVIEW_REQUIRED，而不是自动执行授权。** JSON 自称获批准、测试标志为真或 CI PASS 不能替代当前会话针对具体范围的明确授权。

## 4.1 纯离线 CI 实际结果（绝非运行授权）

[GitHub Actions #40653912665](https://github.com/KleeCat/claude-network-guard/actions/runs/40653912665) 最终 **SUCCESS**：Ubuntu 共 **445/445 Python 源码/负面安全测试 OK**（新增 A7.32 36 项及前序回归）；未启动 Windows、VM、Hyper-V、网络程序或完整 WFP writer，**artifacts 0**。默认 JSON 清单实际产生 A732_SAFE_DEFAULT_STATUS=BLOCKED_PENDING_PREFLIGHT、A732_MISSING_PREFLIGHT_FACTS=27；即便模拟补齐所有事实，也只返回 MANUAL_REVIEW_REQUIRED，不构成自动执行许可。新增 CI 工作流已恢复 workflow_dispatch-only、contents:read、persist-credentials:false、无构建产物上传。此结论只属于离线审批门禁，不等于任何真实 WFP filter 命中或 Guest 隔离能力。

## 5. 实际需要用户干预的边界

**授权衔接更新（2026-10-28 JST）：用户已于 16:57 明确表示“我们可以继续创建新的vm啊”，因此独立离线 VM 的创建与准备已获许可，无需再次询问同一项许可。** [A.7.33](A733-NEW-OFFLINE-HYPERV-VM-PREPARATION-2026-10-28.md) 已提供固定来源、默认只预检、显式 `-Create` 的创建脚本和本机运行入口。创建输出已收到、已确认并在 [A.7.34](A734-HOST-VM-CREATED-DYNAMIC-MEMORY-DEVIATION-2026-10-28.md) 归档；不再需要用户重复创建。

虽然有已证实的 VM ID，目前仍没有可验证的 **Guest OS 身份**、已安装系统或离线救援演练证据。`D:\ISO` 的安装镜像已完成本机哈希并与微软官方基准一致，A.7.37 首次 HOST 操作因过严的非空 Key Protector 判据主动停止、未执行写入；A.7.38 用户只读诊断确认 `System.Byte[]` 长度 4、TPM False；随后用户已实际运行 [A.7.39 修正版](A739-VTPM-FOUR-BYTE-PLACEHOLDER-CORRECTION-2026-10-28.md)，返回 `A739_VTPM_VERIFIED=True`、本地 Key Protector 长度 5207 和旧实验机不变核验 PASS。用户 A.7.40 已在 HOST 实际挂载经哈希验证的 ISO 并读回 DVD 为首启动项、Off/零网卡、旧实验机不变（见 [A.7.40](A740-WIN11-ISO-OFFLINE-DVD-BOOT-PREPARATION-2026-10-28.md)）。用户已实际打开 [A.7.41 本地 VMConnect](A741-OFFLINE-WIN11-INSTALLER-BOOT-CONSOLE-2026-10-28.md) 并启动准确新 VM，但收到 UEFI `SCSI DVD (0,1): The boot loader failed`、空白硬盘无系统的屏幕截图。此历史启动失败后来已通过成功进入 Windows 安装器而解除；用户后续完成 Win11 Pro OOBE，并取得 [A.7.43 Guest 真实读回](A743-HOST-POWERSHELL-DIRECT-OFFLINE-GUEST-VERIFICATION-2026-10-28.md)。下一步准备 [A.7.44 只针对新 VM 的正常关机、弹出 ISO、干净 Standard checkpoint](A744-CLEAN-OFFLINE-CHECKPOINT-PREPARATION-2026-10-28.md)（未执行），然后再单独验证无害文件恢复；完整 writer 哈希、准确 WFP 对象、分类事件采集与可能副作用须单独审核，特定 A7-01 writer 的执行另需许可。**环境准备许可不等于 WFP 写入许可**；本材料仍不许可对真实 Claude/Clash/WSL 或 HOST 网络/防火墙的变更。不得将尚未发生的创建、安装或恢复事实填成已完成。

在此之前 A7-01 至 A7-13 的真实 WFP/联网验收保持 NOT_RUN / BLOCKED_NO_ENV，生产 NO-GO。

**本包没有 WFP 程序、没有 VM/网络命令、没有启动任何诊断采集，全部为离线审核材料。**

## 2026-10-29 最新实测状态纠偏

用户本机已完成 [A.7.44 干净离线检查点](A744-CLEAN-OFFLINE-CHECKPOINT-PREPARATION-2026-10-28.md) 与 [A.7.46 完整恢复演练](A746-CLEAN-CHECKPOINT-RESTORE-DRILL-2026-10-29.md)。基线 checkpoint `A7-Clean-Win11-Offline-Baseline` ID `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f`。恢复前建立的无害标记文件曾真实存在并记录 SHA-256；恢复 checkpoint 后同一路径读回 `MarkerExists=false`，Guest Windows 11 Pro build 26300、Guest physical adapters=0、Hyper-V VM adapters=0，checkpoint ID 未变，原 `CNG-WFP-Lab` 仍 Off、原 `Before-WFP-Lab` ID 未变。恢复演练 PASS。Guest BitLocker 读回仍为 FullyEncrypted/XtsAes128、Protection Off、Unlocked、100%、无已报告的 key protectors；本工作流没有修改 BitLocker。当前新 VM 在最终核验后处于 Running，零网卡。

这只证明新 Guest 的 Standard checkpoint 恢复路径和基本隔离状态，不代表 WFP 过滤效果已验收。A7-01/A7-13 的真实 WFP writer、filter ID/event attribution、故障清理与回滚仍需单独 scope/approval，尚未执行；不得变更宿主机网络/防火墙、Claude/Clash/WSL 或原实验机。生产状态保持 NO-GO。

## 2026-10-29 A.7.50F 后的审批状态（新 Guest 只读构建 PASS，WFP 许可仍未授予）

用户实测 [A.7.50F](A750-ZERO-NIC-MSVC-SMOKE-AND-READONLY-SOURCE-BUILD-2026-10-29.md) 已在严格零网卡的新 Guest 中成功完成私有仓库固定哈希源码传输、MSVC 只读编译（退出码 0）、默认无参数 dry-run 及回环 Probe `--help`，并复核无 WFP writer `.obj`、无 WFP Engine API 导入、原实验机和快照不变。两个实际 EXE SHA-256 分别为 `0521E54C01251C91BB7A77C1DE7582FFB448A5E004702DF4B6FCF3243B0A686A` 和 `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`。

这仅解除**原生编译与默认 dry-run**缺口，不构成 A7-01 WFP 测试、Filter ID 分类归因、Baseline→RuleActive→Recovered、崩溃恢复或生产保护的通过。当前 `a732_wfp_guest_approval_manifest.json` 仍 `authorization.state=NOT_GRANTED`；直接对现有清单与门禁要求作静态对照，仍有 **18 项必需事实/计划证据缺失**，包括测试 stub/候选 writer 的核验身份、精确对象 GUID、按场景证据、基线与恢复状态等。**未经用户针对具体 WFP 写入范围明确授权，绝不修改该授权字段，也不得使用 A.7.50F PASS 代替授权。**

后续静态审查发现不同候选 `CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp` 固定旧 Probe SHA256 `CC4EEAFACCE5BAF68C19EE40F30CF79F256F033E08C7F5EBB9136244350F061E`，与 A.7.50F 新 Probe 文件哈希不一致，且两者预期 Probe 所在路径不同；**不得直接复用新二进制运行 FIX11，更不可绕过哈希检查。** 见 [A.7.50G 审查](A750G-POSTBUILD-SAFETY-GATE-REVIEW-2026-10-29.md)。

仅回环无 WFP 的 L1 baseline 可以另行提出明确范围与测试/清理计划，但目前在新 Guest 仍 **NOT_RUN**。完整 writer / `--lab-apply` 仍 **NOT_APPROVED**；真实 Claude/Clash/WSL 与宿主机网络仍不改动，生产 **NO-GO**。
