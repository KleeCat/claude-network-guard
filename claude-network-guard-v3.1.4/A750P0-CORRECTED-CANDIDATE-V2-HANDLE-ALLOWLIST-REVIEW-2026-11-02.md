# A750 P0 — V2 candidate handle-inheritance allowlist review

**2026-11-02 JST. SOURCE-ONLY REVIEW. WRITER NOT COMPILED OR RUN. A732 AUTHORIZATION NOT GRANTED. PRODUCTION NO-GO.**

## 1. Finding against the V1 candidate

The retained V1 source is:

- Path: wfp_lab/CNG-WfpLab-A750P0-CorrectedCandidate-NotReady.cpp
- SHA-256: 375F6EFFF5352F1C0DC7F1307221E29A673B3184C9A955D20C896F0C30888288
- Git blob SHA-1: ce6486fed9bd09ae54a593f97eb52cd10ce33fbf

V1 starts the pinned probe with CreateProcessW and bInheritHandles=TRUE, but uses STARTUPINFOW and does not set PROC_THREAD_ATTRIBUTE_HANDLE_LIST. The child therefore does not have an explicit allowlist restricting inheritance to the standard handles intended by this call site.

This is not a hypothetical API concern. A.7.30 performed four WFP-free Windows inheritance cases on a disposable GitHub Windows runner:

- bInheritHandles=FALSE: 0/2 Event handles available to the child.
- bInheritHandles=TRUE without a list: 2/2 inheritable Event handles available.
- bInheritHandles=TRUE with PROC_THREAD_ATTRIBUTE_HANDLE_LIST: only the intended 1/2 Event handles available.
- Clearing HANDLE_FLAG_INHERIT on one handle: only the other 1/2 available.

Evidence: [A.7.30 Windows handle inheritance review](A730-WIN32-HANDLE-INHERITANCE-EXPLICIT-ALLOWLIST-2026-10-28.md), [GitHub Actions #40652334432](https://github.com/KleeCat/claude-network-guard/actions/runs/40652334432).

## 2. V2 source identity and bounded correction

New source:

- Path: wfp_lab/CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V2.cpp
- Git blob SHA-1: e3508ee10c84fe502dae4c86189d484e185a301f
- SHA-256: C252B6726A15A3485F1EEA56CC2985A3ADE2B629760AC296FE88B87D7C41942C
- Size: 57,358 bytes
- V1 is retained byte-for-byte and is not overwritten.

The V2 RunPinnedProbe child creation path now:

1. Uses STARTUPINFOEXW and EXTENDED_STARTUPINFO_PRESENT.
2. Calls InitializeProcThreadAttributeList and UpdateProcThreadAttribute with PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
3. Supplies exactly two inheritable handles: nullInput.handle for stdin and writer.handle for stdout/stderr (the latter is shared by both standard output streams).
4. Reads back HANDLE_FLAG_INHERIT on the reader, writer and NUL stdin handles; the pipe reader must be non-inheritable while the two allowlisted handles must be inheritable.
5. Deletes the initialized process attribute list through scoped cleanup.
6. Keeps CREATE_SUSPENDED and the existing private Job assignment-before-resume ordering.

The explicit handle list prevents unrelated inheritable handles in the parent process from being passed to this child through this CreateProcessW call. It does not prove the absence of other handle duplication paths elsewhere in the process or operating system.

## 3. Validation status

**GitHub Actions #74: SUCCESS** — [run 41452260851](https://github.com/KleeCat/claude-network-guard/actions/runs/41452260851), completed 2026-11-02 13:22:33 UTC.

- Ubuntu: **299 Python tests passed**, including the V2 source identity pin, exact handle-list membership, setup ordering, Job assignment-before-resume, the compile-barrier placement, active-matrix gap and sequential deadline-budget checks.
- Windows: P0G4 synthetic watchdog 9/9; P0G3 PowerShell 5.1 and PowerShell 7 synthetic behavior checks passed; PowerShell launcher parsing passed.
- MSVC: default read-only configurations for both V1 and V2 compiled as object files only. The Windows runner independently reported V2 SHA-256 C252B6726A15A3485F1EEA56CC2985A3ADE2B629760AC296FE88B87D7C41942C and 57,358 bytes.
- No writer macro was defined; V2 writer branch was **not compiled, linked or run**. The read-only P0G2 observer was linked/import-audited under the existing workflow; no WFP write or network probe occurred. The workflow was restored to workflow_dispatch-only.

**Failure history retained:** [Actions #73](https://github.com/KleeCat/claude-network-guard/actions/runs/41452152710) failed in the Ubuntu source-contract job with one test error: a new test searched for an escaped literal newline rather than the actual newline boundary. The Windows job was skipped. The test anchor was corrected; #74 is the subsequent full successful run. The failure is not counted as a pass.


- The new Python source contract checks the exact handle list, handle flags, STARTUPINFOEX usage, attribute-list lifecycle, CreateProcess flags, unchanged V1 hash, and unchanged A732 authorization state.
- The existing A.7.30 Windows evidence validates the underlying Win32 inheritance mechanism, but it is not execution of this V2 candidate.
- A default read-only compile-only check may validate the V2 file's non-writer branch. It cannot compile or validate the writer branch because the branch remains behind the deliberate compile barrier.
- No WFP engine was opened by this source review; no filter/provider/sublayer was added or removed; no VM, network, audit policy, Claude, Clash/Mihomo, WSL or HOST configuration was changed.

## 4. Remaining blockers — V2 is still NOT READY

This correction closes only the explicit child-handle inheritance gap identified above. It does not resolve:

1. The complete 30-invocation BASELINE / ACTIVE / RECOVERED target/non-target matrix (0 actual invocations).
2. The independent hard 60,000 ms supervisor and a defensible wall-clock bound.
3. Unified failure-path abort, dynamic-session close, primary/secondary error preservation and independent six-key absence verification.
4. Independent WFP event attribution; P0G2/P0G3 passive event sources had no usable records.
5. O322 digest schema semantics; the historical digest is not a full WFP runtime-state hash.
6. Exact case-specific Scope/Rollback/Evidence approval.

The source-level #error CNG_A750P0_WRITER_NOT_READY barrier remains unchanged. No writer-enabled build, link, execution or Guest experiment is authorized.

## 5. Authorization and production boundary

a732_wfp_guest_approval_manifest.json remains authorization.state=NOT_GRANTED, explicit_case_by_case_permission=false and automatic_execution_allowed=false. The 30-case plan remains NOT_RUN. Production remains NO-GO.

**V2 is a narrowly corrected source-only candidate, not a WFP writer release, not a production protection mechanism and not authorization to run an active Guest experiment.**


## 6. CI #71 result — source contract and default configuration only

GitHub Actions [#71](https://github.com/KleeCat/claude-network-guard/actions/runs/41451108112) completed **SUCCESS** on 2026-11-02. Ubuntu ran **294 Python tests**, including the V2 handle-allowlist source contract and the separate sequential deadline arithmetic contract. Windows completed the existing P0G4 synthetic watchdog checks, P0G3 PowerShell checks, and the default read-only compile-only job. The V2 file identity recorded by Windows was SHA-256 `C252B6726A15A3485F1EEA56CC2985A3ADE2B629760AC296FE88B87D7C41942C`, 57,358 bytes.

**Important limitation:** the V2 `RunPinnedProbe` implementation is inside the `CNG_ENABLE_LAB_APPLY` conditional branch. The deliberate top-level `#error CNG_A750P0_WRITER_NOT_READY` prevents that branch from being compiled. Therefore the V2 default-configuration compile does **not** syntax-check or execute the new `STARTUPINFOEXW` / `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` path. CI #71 proves the static source contract and default branch compile only; the existing A.7.30 Windows fixture is separate evidence for the underlying handle-list API, not execution of this V2 call path.

The writer barrier and A732 authorization remain unchanged. No WFP writer was compiled, linked or run; the 30 planned calls remain NOT_RUN; production remains NO-GO.
