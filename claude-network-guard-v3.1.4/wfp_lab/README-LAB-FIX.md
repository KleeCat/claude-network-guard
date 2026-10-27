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
