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
# A.7.50G — Post-build static audit, L1 readiness, and WFP approval gate (no execution)

**Date: 2026-10-29 JST. Outcome: repository-side review completed; no new HOST or Guest command executed.** Current VM-only A.7.50F compile/dry-run passed. Actual WFP writer is **NOT APPROVED**, production **NO-GO**.

## Grounded latest Guest evidence

- Correct new VM UUID `4fd64c9b-5e10-401a-a834-d3996200e315`; ZERO Hyper-V NIC and ZERO Guest physical NIC. Original `CNG-WFP-Lab` Off, previous checkpoint ID unchanged; new baseline checkpoint `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f` unchanged.
- A.7.49H MSVC x64 14.44.35207, Windows 11 SDK 10.0.26100.0 install PASS; A.7.50E C++ smoke program execution PASS.
- A.7.50F GitHub blob+SHA256 pinned three files, transferred via HOST PowerShell Direct to Guest. Two C++ binaries compiled with writer flags absent: `A750_COMPILER_EXIT_CODE=0`, default dry-run PASS, probe `--help` PASS, `A750F_BUILD_EXIT_CODE=0`.
- Read-only EXE `CNG-WfpLab-READONLY.exe` SHA256 `0521E54C01251C91BB7A77C1DE7582FFB448A5E004702DF4B6FCF3243B0A686A`; loopback Probe EXE SHA256 `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`.
- Reported `dumpbin /imports` rejected WFP engine API imports, writer object absent and Guest adapter count zero. **No loopback network test, no WFP rule write, no filter readback/event or rollback test was performed in the new Guest.**

## A.7.50G static source review (repository read only)

1. `wfp_lab/CNG-WfpLab.cpp` (git blob `ce5b860d5c8a09ec6a0520bde1470d58c9bdf1ea`) puts the WFP write API branch behind `#if defined(CNG_ENABLE_LAB_APPLY)`, demands a separate `CNG_ACK_LAB_BUILD` macro if enabled, and the default binary refuses any apply argument. The binary actually built in A.7.50F had no WFP engine imports.
2. `wfp_lab/A750-READONLY-COMPILE-DRYRUN-VM-ONLY.ps1` (git blob `bcf12cee4710dca9c1418cdbed07fa330c75fbf2`) explicitly clears `CL` and `_CL_`, never passes the two opt-in macros, compiles default program and loopback Probe, executes only no-argument dry-run and Probe `--help`. It also avoids the earlier `Start-Process -Wait` process-tree wait by directly calling Guest-local cmd. The script **was executed in A.7.50F and passed**, superseding its original `NOT EXECUTED` header comment.
3. The **later separate candidate** `wfp_lab/CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp` (git blob `d555ac96a2cd4238267ff9ebbc0f75210f44a167`) pins probe SHA256 `CC4EEAFACCE5BAF68C19EE40F30CF79F256F033E08C7F5EBB9136244350F061E`, which **does not match** the freshly compiled A750F Probe `9503769F...`. Its precondition would fail with this artifact. **Do not silently change that pin or run/compile the FIX11 writer; this is a different unapproved candidate** requiring separate source/fixture review.
4. FIX11 writer source assumes `%TEMP%\CNG-Lab\CNG-LabProbe.exe`, whereas the A750F probe currently lives under Guest `%LOCALAPPDATA%\CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe`. The only execution so far was Probe `--help`; this binary/path is **not** an approved FIX11 fixture.
5. `CNG-LabEchoServer.ps1` source binds only IPv4 `127.0.0.1` and IPv6 `::1` on expected loopback test ports; `CNG-LabRunCases.ps1` defines five baseline cases and invokes only `CNG-LabProbe.exe`. **This is static source inspection, not permission to launch the echo server or run network probes.** Both scripts predate new Guest identity pinning and are not yet hash-staged into it.

## A.7.32 approval gate remains blocked

Read-only comparison of the currently committed `a732_wfp_guest_approval_manifest.json` with `a732_wfp_guest_approval_gate.py` finds **18 required missing facts**: exact filter schema review; 2 non-target baseline/recovered witnesses; clock/timezone; 5 test/active/readback/attribution evidence fields; expected filter/layer IDs; 2 SHA256 fields for tested stub and reviewed candidate writer; 2 SHA256 fields for baseline/recovery Guest WFP state; 2 named GUIDs; virtual test AppID list; exact object manifest. This is a **static field check**, not a fresh actual Python gate execution.

`authorization.state` remains `NOT_GRANTED` and the manifest state is `BLOCKED_PENDING_ENVIRONMENT_AND_EXPLICIT_APPROVAL`. Even if factual fields were populated, this approval gate is designed to return `MANUAL_REVIEW_REQUIRED`, never permission to run WFP. Some missing fields (active filter IDs, classification events, recovered case) inherently require post-execution evidence, so they must **not** be manufactured or supplied from dry-run output. Initial permission requires a separate scoped human decision with a pre-execution plan; this existing gate is not an automated dispatcher.

## Next eligible actions

**Without user host action or additional permissions:** publish actual build evidence, correct outdated README/test-plan claims, statically review separated FIX11 candidate and approval cards, outline a safe *proposed* L1 baseline-only loopback test (unexecuted), and maintain NO-GO.

**Potential next HOST/Guest phase, only after operator scope review:** in the same zero-NIC new Guest, stage only independently hash-verified loopback echo server, runner and pinned Probe. Consider baseline-only five `127.0.0.1`/`::1` scenarios with no WFP filter writes and with guaranteed bounded cleanup; do not run old `RuleActive` instructions, real Claude/Clash/WSL, any `--lab-apply`, or the unreviewed FIX11 candidate. No new network adapter or vSwitch. All results must be reported as L1 baseline, not WFP proof.

**A7-01 WFP writer gate:** remain strictly BLOCKED until separately defined exact writer/fixture IDs, filter schema, recovery and rollback/cleanup, readback-event evidence plan, privacy review, and case-by-case user authorization. Do not treat A750F as that authorization.

**Status:** `A750F_DEFAULT_READONLY_BUILD=PASS`; `A750G_STATIC_REVIEW=COMPLETE`; `A7_01_WRITER=NOT_GRANTED`; `A7_01_LOOPBACK_BASELINE=NOT_RUN_IN_NEW_GUEST`; `PRODUCTION=NO_GO`.
