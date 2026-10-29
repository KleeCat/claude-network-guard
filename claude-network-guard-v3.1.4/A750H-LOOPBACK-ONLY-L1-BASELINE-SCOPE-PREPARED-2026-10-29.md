## A.7.50I 下一步：仅 WFP 读取盘点（已准备，未执行）

在 **A.7.50H 五项仅回环 L1 真实测试 5/5 PASS** 之后，新增 [A.7.50I 只读 WFP ALE 层盘点前置包](A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md)。当前只在 GitHub 编写了固定哈希的 C++ read-only 过滤器枚举程序及 HOST PowerShell Direct 守卫，不曾在新 Guest 编译或运行。其预期只读取 `ALE_AUTH_CONNECT_V4/V6` 的可枚举 filter 数量及 BLOCK/PERMIT/OTHER 分类计数，**不打印 AppID、Filter ID、路径或网络数据，不调用任何 WFP 写入 API**。编译产物需先经 `dumpbin` 检查 6 个精确允许的只读 `Fwpm*` 导入，使用严格 VM UUID/零网卡/原实验机不变门禁。

**A.7.50I 仍是 NOT_RUN，必须由宿主机本地管理员执行特定审核命令才能取得结果；不等于 WFP filter 写入授权。** A.7.32 的 `authorization.state=NOT_GRANTED`、生产 `NO-GO` 均未改变。出现任何失败一律先诊断、不盲重试。

---
# A.7.50H — Disposable Guest loopback-only L1 baseline: ACTUAL PASS 5/5

**Latest result 2026-10-29 JST: user executed pinned Host/Guest scripts; all five loopback scenarios PASS, service cleanup PASS, zero-NIC isolation PASS. WFP writer still NOT APPROVED / NOT EXECUTED; production NO-GO. The historical proposal below is retained for audit; see final `ACTUAL EXECUTION RESULT` section.**

## What is already complete

- A.7.49H: zero-NIC Guest has Windows 11 Pro Build 26300, official MSVC 14.44.35207 and Windows SDK 10.0.26100.0.
- A.7.50E: plain C++/SDK smoke program compiled and executed: exit 0, expected stdout, no compiler processes.
- A.7.50F: 3 pinned GitHub files transferred to Guest and default read-only CNG + loopback Probe compiled; only default no-arg dry-run and Probe `--help` ran. Read-only executable SHA-256 `0521E54C01251C91BB7A77C1DE7582FFB448A5E004702DF4B6FCF3243B0A686A`; Probe `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`. WFP writer object absent.
- A.7.50G static audit: new Probe hash mismatches latest FIX11 candidate's hard-coded expected hash; do not run FIX11 or disable its check.

## Proposed strictly bounded L1 test (separate Guest action; not yet authorized/executed)

Same NEW disposable VM only: Hyper-V UUID `4fd64c9b-5e10-401a-a834-d3996200e315`, zero VM network adapters and zero Guest physical adapters. Original VM `CNG-WFP-Lab` must stay Off; baseline checkpoint `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f` preserved. No network switch, NIC, host firewall or proxy change.

**Inputs:** independently pin the SHA-256/GitHub blobs of only the local-loopback `wfp_lab/CNG-LabEchoServer.ps1` and `wfp_lab/CNG-LabRunCases.ps1`; use the already-built SHA256-pinned loopback `CNG-LabProbe.exe`, not a downloaded executable. Never stage or invoke a writer binary or WFP fixture. Existing historical scripts need to be reviewed/wrapped to enforce a maximum test duration and deterministic cleanup because the echo server script otherwise waits until Ctrl+C.

**Five baseline expectations**, derived from existing `CNG-LabRunCases.ps1 -Stage Baseline`, while no WFP test filters are installed:

| Test | Only destination | Expected result |
|---|---|---|
| TCP4 port 7898 | `127.0.0.1:7898` | success |
| TCP4 port 7899 | `127.0.0.1:7899` | success |
| UDP4 port 7898 | `127.0.0.1:7898` | echo ACK success |
| TCP6 port 7898 | `[::1]:7898` | success |
| UDP6 port 7898 | `[::1]:7898` | echo ACK success |

Preflight must check ports are not already bound and no unexpected network interfaces exist. Bind **only** exact loopback addresses. Use a short, deterministic overall run deadline, no ambient network calls, and cleanup in `finally`: terminate the test-only server process/thread, close its sockets, verify tested ports no longer listen and no test-owned child processes remain. Record exception paths as failed/inconclusive. Avoid `Start-Process -Wait` for Guest PowerShell Direct because earlier smoke compilation's wait never returned despite successful artifacts.

**Evidence to capture:** Guest OS/build, UTC/timezone, exact Probe SHA, server script and runner SHA, Host zero NIC, process identity, five case stdout/exit statuses, listener pre/post snapshots (only test-owned ports), bounded cleanup status, after-run Guest zero physical NIC, Host baseline checkpoint and original VM unchanged. Store only redacted technical data; never account tokens, real Claude/Clash traffic or credentials.

**L1-only interpretation:** passing these five cases proves that the *local test echo listeners and loopback Probe* function in the zero-NIC Guest at the observed time. It **does not** establish WFP filter installation, successful BLOCK action, Filter ID/event attribution, recovery from WFP changes, or production protection. Any RuleActive/Recovered WFP test, `--lab-apply`, netevents capture, adapter/network changes or later FIX11 experimental writer remains separate **NOT APPROVED**.

## Human intervention boundary

Before executing any new socket-based baseline beyond the previously authorized compile/dry-run, provide the exact bounded Guest-only test command and scope for operator review. Operator execution of that specifically reviewed command is the next HOST action. Do not auto-run or imply approval from A.7.50F. On any exception fail closed; inspect existing files/processes read-only, never blindly rerun.

**State:** `SCOPE_PREPARED=True`; `LOOPBACK_BASELINE_NOT_RUN=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.

## Prepared bounded L1 implementation — still not run

Two separately reviewed, version-pinned **prepared-only** scripts have been added:

- Guest test script: [`wfp_lab/A750H-GUEST-L1-LOOPBACK-BASELINE-ONLY-PREPARED.ps1`](wfp_lab/A750H-GUEST-L1-LOOPBACK-BASELINE-ONLY-PREPARED.ps1), Git blob `d622bf74305c0931fdd0f8da31e2249d9aa6a8e2`, SHA256 `625DF830B297D147196121DED667B2D66A50A75FB52A1EDFA26B07107650CB66`.
- Host orchestration script: [`wfp_lab/A750H-HOST-GATE-AND-LOOPBACK-L1-PREPARED.ps1`](wfp_lab/A750H-HOST-GATE-AND-LOOPBACK-L1-PREPARED.ps1), current Git blob `102cd2653b870d9bb854e004f203c9a192a81ec2`, source SHA256 `CDCDD01BA7D24ED574343350C1F06D980A96EFEFA6D6F10600291B6C31618AA6`.

The Host script requires the precise VM disk/checkpoint/original-VM isolation, authenticates to the existing private repository through `gh`, checks exact Guest script Git blob **and SHA256**, copies that one file via PowerShell Direct, verifies Guest bytes, then delegates to the Guest only. The Guest code requires exact OS/build/computer/zero physical NIC plus A750F Probe executable SHA256. In a single bounded process it creates five test listeners on `127.0.0.1` and `::1` (TCP 7898, TCP 7899, UDP 7898 for IPv4; TCP/UDP 7898 for IPv6), exercises exactly five child Probe cases with per-case ~7s process deadline and overall ~50s limit, stops its own sockets/threads in `finally`, and refuses PASS if the ports remain bound or any case fails. It does not call WFP, launch any writer, or touch real proxy/network settings. The Host then rechecks the original VM isolation.

**Static code review only.** These two prepared scripts have **not** been run inside Windows Guest, so the status is not PASS and runtime/API compatibility is not yet established. In case of failure or a non-returning Guest session, do not blindly retry; inspect exact processes and local loopback ports first, leaving original VM, root store, network and checkpoint unchanged.

**Human review boundary:** the currently completed authorized work was compile/dry-run only; this prepared L1 stage would introduce intentional *local loopback* socket operations. No external interface is permitted. Operator must choose to execute this specific additional scope. No L1 result has been obtained yet and no WFP permission follows from any L1 PASS.

## A.7.50H ACTUAL EXECUTION RESULT — PASS 5/5 (2026-10-29 JST)

**This section supersedes the historical PREPARED / NOT RUN statements above.** The user executed the previously pinned HOST launcher in administrator Windows PowerShell. The actual output independently establishes successful host/Guest preflight, hashed script transport, five fixed loopback results, cleanup and final isolation checks. Script SHA-256 and GitHub blob pinned match the prepared versions. No WFP-writer execution was authorized or performed by this workflow.

```text
A750H_VERIFIED_HOST_LAUNCHER=True
A750H_HOST_PREFLIGHT_PASSED=True
A750H_GITHUB_BLOB_PINNED_SCRIPT_VERIFIED=True
A750H_SCRIPT_SHA256=625DF830B297D147196121DED667B2D66A50A75FB52A1EDFA26B07107650CB66
A750H_GUEST_PREFLIGHT_PASSED=True
A750H_GUEST_SCRIPT_TRANSFER_VERIFIED=True
A750H_GUEST_LOOPBACK_BASELINE_STARTED=True
A750H_GUEST_AND_PROBE_PREFLIGHT_PASSED=True
A750H_LOOPBACK_ONLY_SERVER_READY=True
A750H_CASE=TCP4-7898;EXIT=0;SUCCESS=True
A750H_CASE=TCP4-7899;EXIT=0;SUCCESS=True
A750H_CASE=UDP4-7898;EXIT=0;SUCCESS=True
A750H_CASE=TCP6-7898;EXIT=0;SUCCESS=True
A750H_CASE=UDP6-7898;EXIT=0;SUCCESS=True
A750H_TEST_SERVER_STOPPED=True
A750H_TEST_PORTS_STILL_BOUND=0
A750H_L1_FIVE_LOOPBACK_BASELINE_CASES_PASSED=True
A750H_NO_WFP_WRITER_OR_FILTER_ACTIONS=True
A750H_GUEST_ZERO_PHYSICAL_NETWORK_ADAPTERS=True
A750H_PRODUCTION_NO_GO=True
A750H_GUEST_SCRIPT_EXIT_CODE=0
A750H_L1_RESULT_BEGIN
{"ProgramExitCode":0,"Cases":["A750H_CASE=TCP4-7898;EXIT=0;SUCCESS=True","A750H_CASE=TCP4-7899;EXIT=0;SUCCESS=True","A750H_CASE=UDP4-7898;EXIT=0;SUCCESS=True","A750H_CASE=TCP6-7898;EXIT=0;SUCCESS=True","A750H_CASE=UDP6-7898;EXIT=0;SUCCESS=True"],"GuestPhysicalNICs":0,"ServerClosed":true,"NoWfpAction":true}
A750H_L1_RESULT_END
A750H_FIVE_BASELINE_CASES_VERIFIED=True
A750H_HOST_GUEST_VM_ISOLATION_UNCHANGED=True
A750H_WFP_WRITER_NOT_RUN=True
A750H_WFP_FILTERS_NOT_MODIFIED=True
A750H_PRODUCTION_NO_GO=True
```

**Evidence classification L1 ONLY:** Probe version compiled and SHA256-verified during A.7.50F (`9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`) successfully contacted temporary synthetic loopback listeners via TCP IPv4 ports 7898 and 7899, UDP IPv4 port 7898, TCP IPv6 port 7898, UDP IPv6 port 7898. Script reported server cleanup successful and no remaining tested bound ports. Guest NICs=0; HOST exact VM, baseline checkpoint and original Off laboratory unchanged. Actual WFP filter-state before/after snapshot and filter ID/classify events were **not gathered**; the `NO_WFP_FILTERS_NOT_MODIFIED` marker is a safe-workflow assertion, not independent WFP-state inventory.

**Explicit non-claims:** L1 loopback connectivity is NOT WFP rule effectiveness, not proof of drop attribution, not IPv4/IPv6 non-loopback egress integrity, not fail-closed persistence, not proxy DIRECT prevention, and not real Claude/Clash/WSL protection. This PASS does **not** authorize writer builds, WFP filter insertion, `--lab-apply`, or changing network adapters. The A.7.32 manual authorization remains `NOT_GRANTED`, production `NO-GO`.

**Current state:** `A750H_L1_BASELINE_PASS=True`, `A750H_5_OF_5=True`, `A750H_SERVER_CLEANUP_PASS=True`, `A750H_ZERO_NIC_PASS=True`, `A7_01_WFP_WRITER_NOT_GRANTED=True`, `PRODUCTION_NO_GO=True`.
