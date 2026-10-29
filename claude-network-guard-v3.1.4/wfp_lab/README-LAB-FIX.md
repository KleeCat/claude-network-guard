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
# Claude Network Guard v3.1.4 — WFP isolated lab FIX1

**SOURCE ONLY. Not Windows-compiled or WFP-runtime-validated in this package.**
This is an **isolated Hyper-V guest experiment**, NOT a production Claude/CC/CD protection tool.
Do not run the WFP writer on a host, a connected VM or any production machine.

## 1. Source review and changes

- Preserves four original **hard BLOCK** filters (`FWP_ACTION_BLOCK`, `filter.flags = 0`). Microsoft WFP arbitration says ordinary block filters default to hard block. Do **not** add `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` to "fix" this.
- Preserves `FWPM_SESSION_FLAG_DYNAMIC` plus an explicit begin/commit/abort transaction. Adds post-commit read-back of all four filter IDs/metadata using `FwpmFilterGetById0`; a read-back failure causes session cleanup.
- Restricts the optional writer at **compile time** with TWO opt-in flags: `CNG_ENABLE_LAB_APPLY` and `CNG_ACK_LAB_BUILD`. The regular `CNG-WfpLab.exe` has **no WFP write path** and always refuses `--lab-apply`.
- In the writer variant, checks Hyper-V guest identity (`Microsoft Corporation` / `Virtual Machine`), exact operator token, exact `%TEMP%\CNG-Lab\CNG-LabProbe.exe` path, and absence of a reparse point on the lab directory and executable. No path may be supplied on the command line.
- Rejects any operationally **Up** non-loopback adapter using `GetAdaptersAddresses`; checks before WFP writes and periodically while policy is active. This is *not* proof the VM has no connected Hyper-V switch; that must be checked from the HOST with `CNG-HostPreflight.ps1`.
- Four app-specific rules are bounded by a 120-second window, and the dynamic session is closed afterwards. A C++ exception also closes the session via RAII. Does not create persistent rules, alter host firewall profiles, target Claude or use global blocking.
- Probe supports `--tcp` / `--udp`, exact IPv4 `127.0.0.1` or IPv6 `::1` only; UDP success requires receipt of an ACK. A PowerShell echo server provides local TCP and UDP endpoints; three-stage case runner records outcomes and probe SHA-256.
- The lab build source now includes `Iphlpapi.lib` for adapter checks. The standalone new GitHub Actions workflow pins all source SHA-256 values and **only builds** three EXEs. It never executes either EXE or adds WFP filters.

## 2. What has and has not been validated

| Item | Status at package creation |
|---|---|
| Source inspection, 7 structural Python tests | Passed on non-Windows development environment |
| ZIP assembly and SHA-256 source checks | Performed locally; hashes are in the package manifest |
| Microsoft Learn API/flag documentation comparison | Completed |
| Windows MSVC/Windows SDK compilation of this FIX1 | **NOT performed** |
| Windows guest baseline test (no WFP filters) | **NOT performed** |
| WFP block/read-back/run-time attribution | **NOT performed** |
| Abnormal termination / recovery in guest | **NOT performed** |
| Claude Code / Claude Desktop forced proxy protection | **NOT established** |

### Important limits

- `127.0.0.1:7898` here is an **isolated test echo port**, not Clash Verge in the guest; the guest must remain disconnected from virtual switches.
- The probe deliberately refuses all non-loopback targets. Thus the non-loopback IPv4 rule is **not** end-to-end tested by these five probe cases. Separate carefully isolated coverage would be required.
- Matching an expected failed connect does NOT by itself prove which WFP filter blocked it. Read-back of filters establishes their existence, not per-flow classification or wins over other policies. Compare Baseline → RuleActive → Recovered and investigate errors independently.
- Guest manufacturer, environment token, link state and interactive confirmation are defense in depth, not a cryptographic or hypervisor-guaranteed isolation proof. Host-side switch inspection is essential.
- The dynamically created filter is path-based App ID, not a cryptographic identity binding. The executable and its path must be stable and verified in the guest before the WFP test.
- Old GitHub Action artifacts and old v3.1.4 SHA-256 manifest do not apply to FIX1. Do not run old `CNG-WfpLab.exe --lab-apply`.

## 3. Package files

- `CNG-WfpLab.cpp` — the fixed WFP source, **read-only by default**.
- `CNG-LabProbe.cpp` — dual-stack TCP/UDP loopback test client source.
- `CNG-LabEchoServer.ps1` — loopback-only test service for isolated guest.
- `CNG-LabRunCases.ps1` — Baseline / RuleActive / Recovered tests (never writes WFP).
- `CNG-HostPreflight.ps1` — HOST read-only Hyper-V switch and snapshot check.
- `.github/workflows/cng-v314-lab-fix1-build.yml` — optional NEW workflow for the private repo (compile/build-only, no execution).
- `test_source_policy.py` — structural tests; *not* a Windows WFP integration test.
- `SHA256SUMS.txt` — hashes of these packaged files except itself.

## 4. Proposed repository update / build sequence (NO WFP execution yet)

1. Back up your current private GitHub files. Copy `CNG-WfpLab.cpp`, `CNG-LabProbe.cpp`, `CNG-LabEchoServer.ps1`, `CNG-LabRunCases.ps1`, `CNG-HostPreflight.ps1`, `README-LAB-FIX.md` to `claude-network-guard-v3.1.4/wfp_lab/` in the repository. Do **not** edit or delete the previous workflows.
2. Copy `.github/workflows/cng-v314-lab-fix1-build.yml` to the same `.github/workflows/` path in the repository; commit these files together to `main`. The new workflow checks their exact SHA-256 values before compilation. Change **none** of the files after pin generation unless you intentionally regenerate the hashes.
3. Manually invoke `CNG v3.1.4 LAB FIX1 Windows build (NEVER RUN)` in GitHub Actions. The job compiles:
   - `CNG-WfpLab.exe`: no WFP write code at all, intended for dry-run.
   - `CNG-WfpLab-LabEnabled.exe`: **WFP writer**, guarded by mandatory VM-only preconditions; do not run until Windows build review, host preflight, guest preflight and baseline pass.
   - `CNG-LabProbe.exe`: non-public test probe.
4. Workflow packages the EXEs and test scripts, prints their SHA-256 hashes, and attaches a private one-day artifact. It **never executes an EXE**, starts a guest VM, or applies WFP policy.
5. First inspect the workflow output and artifact hashes. Only then plan an offline file transfer into the disconnected `CNG-WFP-Lab` VM. No SDK or compiler needs to be installed in the VM.

## 5. Planned staged experiment (NOT authorised by package creation)

**Do not start this procedure until the fixed Windows build is verified.** The exact execution order, all within the isolated VM except the first line, is:

0. On the **HOST (Administrator PowerShell)**: run `CNG-HostPreflight.ps1` as a **read-only** Hyper-V check, with `CNG-WFP-Lab` running, no SwitchName, and `Before-WFP-Lab` checkpoint present. VM must stay offline; do not touch `Windows11-Dev`, `VM-Gateway`, Clash, 7898 or existing host firewall rules.
1. Inside the **GUEST**: verify the Windows identity again (`Microsoft Corporation` / `Virtual Machine`); check all network adapters are `Disconnected`, not `Up`. Copy the freshly built `CNG-LabProbe.exe` to exactly `$env:TEMP\CNG-Lab\CNG-LabProbe.exe`. Do not use the old probe or writer binaries.
2. Guest PowerShell window A: start `CNG-LabEchoServer.ps1` and confirm `CNG_LOOPBACK_SERVER_READY` (5 loopback-only listeners). Keep it open.
3. Guest PowerShell window B: run `CNG-LabRunCases.ps1 -Stage Baseline`. **Every case must succeed**. If not, stop; do not apply WFP filters.
4. Only when source review, guest state, host switch check, fixed Windows compilation and baseline have passed: in a separate **guest administrator PowerShell** start `CNG-WfpLab-LabEnabled.exe --lab-apply` with the required `CNG_VM_LAB` environment token and exact interactive phrase. This process must remain open. Verify that output contains `LAB_FILTERS_COMMITTED_AND_READBACK=4`, and note the runtime IDs; no writes should occur before all gates.
5. During the 120-second writer lifetime, guest window B: run `CNG-LabRunCases.ps1 -Stage RuleActive`. Expected (NOT guaranteed): TCP4 127.0.0.1:7898 succeeds; TCP4 :7899, UDP4 :7898, TCP6 ::1:7898, UDP6 ::1:7898 fail.
6. After the writer prints `LAB_DYNAMIC_SESSION_CLOSED`, guest window B: run `CNG-LabRunCases.ps1 -Stage Recovered`. All five should succeed again.
7. Later, separately test terminating the WFP writer process and verify cleanup. The dynamic session lifetime should cause deletion, but this needs actual confirmation on Windows. Inspect WFP events/filters before attributing failures.

Never run any writer on the Windows host. Never connect the lab VM to a virtual switch for these tests. No production deployment is authorized by this experimental package.

## 6. Microsoft references

- Hard/soft block arbitration: https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration
- Object lifetime, dynamic sessions, transactions: https://learn.microsoft.com/en-us/windows/win32/fwp/object-management
- Conditions and App ID: https://learn.microsoft.com/en-us/windows/win32/fwp/populating-filter-conditions
- ALE layers: https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-
- GetAdaptersAddresses: https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses
- Read filter back by ID: https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfiltergetbyid0
