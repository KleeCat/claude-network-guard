# A.7.50H — Next scoped L1 baseline: disposable Guest loopback only (PROPOSAL / NOT RUN)

**2026-10-29 JST. NO test execution, NO network listener created, NO WFP writer authorization, production NO-GO.**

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
