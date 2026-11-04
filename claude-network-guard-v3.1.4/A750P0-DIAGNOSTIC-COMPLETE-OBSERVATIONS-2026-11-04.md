# 独立完整观察模式与严格判定

[第四次 V4](A750P0-DIAGNOSTIC-V4-FOURTH-EXECUTION-RESULT-2026-11-04.md)已经取得 UDP connect=0、send=16、recv=-1/10060 以及一致的原始 classify-drop 元数据，但原流程首次不符即停止，非目标 UDP、Active IPv6 和 recovered 均没有调用证据。新增独立 RunThreePhaseObservations，用原固定计划收集这些缺失观察；严格 oracle 和失败结果保留。

## 完成观察不等于行为通过

PhaseExecution 新增 observations_complete，只有十项固定调用及每次后置检查全部完成后才能置 true。completed 仍只在全部严格 verdict 都 matched 时为 true。协议完整、执行与清理都有效，且 EvaluateProbeRecord 唯一最终原因为 EXPECTED_BEHAVIOR_MISMATCH 的行可以继续余下项；首个行为错误会保留，后续安全停止的具体原因另行保存。

协议拒绝、捕获不全、截断、退出码不符、进程超时、主错、cleanup 错、身份或时序非法，以及监听、零网卡、父进程和预算检查失败都立即停止。每个固定项只执行一次，没有新增数据包、重试或补写缺失调用。

PhaseObservationComplete 独立重新验证十项连续 invocation、VerifiedDelivery、进程停止、Job 为空、每行严格 verdict 或完整行为不符、记录时序与精确 PID＋创建时间身份。Active 还必须有四个非零互异 filter ID，不能有 transaction abort 或清理错。观察完成标志、严格完成标志、错误 label 和实际逐项结果必须一致；单独修改一个 bool 不足以放行。

旧 RunThreePhases 和 PhaseTraceMatches 保持原样。行为不符阶段即使十项观察齐全，completed 仍为 false，因此旧 ActiveEventWindow 和完整四项相关器仍拒绝；原始事件读取走 validated partial window 的 count=10 分支。10060 不因此计作严格阻断成功，PID 归因、完整覆盖和生产授权仍为 false。

## 恢复阶段的独立前置条件

Baseline 必须严格通过，才安装 Active 规则。Active 严格不符可以留为首错，但只有完整观察和以下各项全部通过，才执行 recovered 的固定十项：

- Active 进程及 Job 已停止，无执行、监督或清理错误。
- 显式动态会话关闭已完成，返回错误为 0。
- 独立最终六键观察具备 VerifiedDelivery，且六键全部缺席。
- ActiveElapsedMs 查询成功，准确样本小于 60000 ms。
- 监听进程身份及其端点归属核验通过。

recovery_admissible 与首错字段分开计算，不能用“首错仍为 Active”推导安全门通过。独立 observation_safety_flags 保留证据、关闭、缺席、时钟、期限和监听失败；active_elapsed_verified 区分真实 0 ms 与查询失败后未赋值的 0。Recovered 仅有完整行为不符时也可收集余下固定项，严格整体仍失败。

每 Probe 最多八秒、worker 执行五十秒加十秒清理、Active 六十秒、listener/Guest 一百八十秒等现有预算保持。同步 API 的三秒配置不证明硬上界；预算不足时保留部分证据并清理，不能为了凑齐三十项延长预算。最终监听停止和独立 ALL-state 快照保持，TIME_WAIT 仍使 endpoints_released=false 和最终 exit 2。

## 审核与实际结果的区分

独立只读源码审查未发现恢复门绕过或旧相关器被放宽；审查发现的“先有行为首错、后有安全异常时具体文本丢失”另行补充有界停止原因。编译栈审核改为准确绑定 RunThreePhaseObservations 的实际 COFF 符号，旧 strict pipeline 或两个歧义候选不能代替它；原固定帧预算和余量不变。

此文描述源码行为和验收边界。准确源码身份、本地检查、独立 Guest 构建、实际原文与调用数均须在完成后分别记录；准备模式不能代替真实三十次观察，也不能代替严格三十项通过。生产继续 NO_GO。

本地最终验证完成：严格 GCC C++17 的 `-Wall -Wextra -Wpedantic -Werror -O2` 和 ASan＋UBSan 各 31580 checks，旧事件相关器 117 cases，六个相关 Python 模块 151 tests，Windows PowerShell 5.1 V4 Guest 纯检查 191 项，全部通过。原 RunThreePhases、PhaseTraceMatches 函数与上一修订逐字一致；独立源码复核及 `git diff --check` 通过。计数包含重复完整性断言和不同层的重叠，不能当作独立场景总数，构造测试不执行网络或 WFP。

| 当前源码或绑定 | 字节 | SHA-256 |
|---|---:|---|
| a750p0_diagnostic_experiment.hpp | 23776 | 5E878F58CC387F60835E049FFFCCE16B1297889A8AD6B9F862A06B1202C857CE |
| a750p0_diagnostic_experiment_test.cpp | 52770 | D1E9946E669476FABE1011711017989CEC40D6DFE7AA9C4A0BED091606903707 |
| wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp | 100764 | DEAFB587493F36F2BEB01D8E21BFF2CDF47324652989F2546ABE0BC13D70B0DD |
| 12 文件 source manifest | — | 7C017A3D45869EC1D3247B9F61726A00B93154DCD7E06AB2759F08A923D2F9EB |
| Guest driver | — | 78796B643CB87C47D72A9E5C4063B54890366CC40965B19EA2B2654B1DA51D04 |

三工具继续使用准确构建 4ec180273cbd475c941a2d8c36026d93，Probe 文件及 AppID 不变；新 V4 build nonce 为 a535b2cb424c412b904d8071e6dcbbfa，16 文件包另建，request SHA-256 为 FC79142A15828419948BC01C952AF5780AA273FE1097838B009FFBD430917F54。action021 仅用于构建，后续准确制品审核和单独执行必须另行记录。
