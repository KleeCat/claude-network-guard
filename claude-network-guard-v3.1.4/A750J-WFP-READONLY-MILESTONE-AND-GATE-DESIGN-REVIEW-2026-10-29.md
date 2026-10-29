## A.7.50M actual PASS — target and non-target WFP AppIDs are distinct

Actual operator output confirms `FwpmGetAppIdFromFileName0` returned two different WFP AppID fingerprints: target `B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802` (184 bytes), non-target `8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2` (196 bytes). This is metadata-only identity proof with no WFP filter enumeration or writes, no network probe, and final Host/Guest isolation PASS. It does **not** resolve the approval gate's post-execution evidence gaps or prove non-target pass-through under active filters. `authorization.state=NOT_GRANTED`, production NO-GO. See [A.7.50M actual record](A750M-READONLY-DUAL-APPID-FINGERPRINT-PREPARED-2026-10-29.md).

---

## 2026-10-29 A.7.50L 已实际执行：独立非目标合成程序 L1 基线 5/5 PASS

**用户实际 HOST 管理员 PowerShell 回传**表明 A.7.50L 在新建零网卡可丢弃 Guest 成功：独立非目标 C++ 程序 MSVC 编译退出码 `0`，`A750L_NO_WFP_IMPORTS_IN_NON_TARGET_BINARY=True`，程序 SHA-256 `E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE`（289792 字节），与原目标 Probe `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF` 分开。TCP4 7898/7899、UDP4 7898、TCP6 7898、UDP6 7898 五个 `127.0.0.1` / `::1` 固定案例均 `EXIT=0;SUCCESS=True`，脚本退出码 `0`，测试监听器结束且端口释放 `A750L_TEST_PORTS_STILL_BOUND=0`；Guest 物理网卡=0，HOST 后置 VM/原实验机/检查点隔离复核通过。

这是**没有新实验 WFP 规则的独立非目标 L1 baseline**，并非 WFP RuleActive 时非目标放行、filter/事件归因、故障恢复或生产防泄漏证据。完整证据见 [A.7.50L 实测记录](A750L-NONTARGET-LOOPBACK-L1-SCOPE-AND-EVIDENCE-2026-10-29.md)。本次授权范围只包括合成回环基线；`a732_wfp_guest_approval_manifest.json` 的 `authorization.state=NOT_GRANTED` 未变，WFP writer / `--lab-apply` 未执行，生产 **NO-GO**。后续保留的 A.7.50L `PREPARED_NOT_RUN` 文本只是历史准备记录。

---
# A.7.50J — Completed read-only milestone; WFP candidate and manual-approval gate design review

**2026-10-29 JST. Repository-only static analysis, no additional HOST/Guest command, no filter-write binary, no WFP mutation or approval. PRODUCTION NO-GO.**

## 1. Actual evidence now closed

- New disposable offline Hyper-V Guest `CNG-A7-Disposable-Offline-20261028`, exact VM ID `4fd64c9b-5e10-401a-a834-d3996200e315`, has 0 virtual NICs and 0 physical NICs. Existing clean baseline checkpoint `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f` unchanged. Original `CNG-WFP-Lab` stays Off with original checkpoint intact.
- A.7.49H Guest official MSVC 14.44.35207 and Windows SDK 10.0.26100.0 installed offline; A.7.50E C++ smoke compiled and executed; A.7.50F pinned repo sources compiled as **writer-free** default CNG executable and synthetic Probe. Default dry-run & Probe `--help` passed.
- [A.7.50H Guest local-only L1 baseline](A750H-LOOPBACK-ONLY-L1-BASELINE-SCOPE-PREPARED-2026-10-29.md): five TCP/UDP IPv4/IPv6 connections under fixed `127.0.0.1` and `::1` passed, with synthetic listeners stopped and ports no longer bound; no WFP writer ran.
- [A.7.50I + I2 actual closed evidence](A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md): six imported WFP enumerator/lifetime APIs; native enumeration returned `0`, V4 50 readable filters (8 BLOCK / 40 PERMIT / 2 OTHER), V6 74 (8 BLOCK / 64 PERMIT / 2 OTHER). Original HOST launcher had result-shape error; separate A.7.50I2 read-only artifact/Host isolation postcheck **passed**. No enumerator rerun. Native read-only binary SHA256 `2E66ED1522CDEB3D51932E6F9A06CFAD322CC5E2111C6B50962028FBA34E43DE` (284160 bytes). These are a *readable subset snapshot*, not a before/after WFP filter-state hash.

## 2. A.7.32 authorization gate: category error between preflight and post-experiment

Read-only inspection of exact current `a732_wfp_guest_approval_manifest.json` (git blob `177720f9a90addf2fb973d5d5367cced16152df7`) and `a732_wfp_guest_approval_gate.py` (git blob `da8e7887c4ee7e1a99ec1a42e79fd169be49f4c3`) found **18 currently missing required facts**, of which **at least six belong to after-execution evidence**:

| Required field | Why it cannot honestly be produced as pre-write evidence |
|---|---|
| `evidence.active_filter_readback_evidence` | Requires the lab filter to have been installed and read back |
| `evidence.independently_correlated_filter_event_evidence` | Requires an actual classify/filter event to have occurred |
| `evidence.recovered_case_evidence` | Requires a completed RuleActive→Recovered experiment |
| `rollback.non_target_stub_recovered_evidence` | Requires post-session non-target synthetic app retest |
| `rollback.recovery_guest_wfp_state_hash` | Requires a post-session state snapshot, not yet performed |
| `evidence.filter_id_expected` | Native WFP `filterId` is issued by BFE when the filter is added; the present writer does not assign a fixed `filterKey` either |

The remaining 12 missing fields are plans, artifact identities and pre-run controls: exact filter schema review, non-target synthetic baseline, Guest current time/timezone, specific baseline case evidence, expected layer, fixed tested stub hash, reviewed WFP fixture hash, before state hash, named test provider/sublayer GUIDs, test AppIDs and planned exact object manifest. Some observations have partial supporting evidence (A.7.50F/H/I), but they must be reconciled against a *specific immutable candidate* and cannot be auto-copied into the approval manifest.

The gate intentionally **never returns GO**: even a completely populated manifest resolves only to `MANUAL_REVIEW_REQUIRED`. `structural_findings` also demands `authorization.state=NOT_GRANTED` and `automatic_execution_allowed=False`; keep those invariants. **Do not fabricate post-experiment fields or treat the post-experiment completeness gate as approval to begin the experiment.** The honest remedy is two separate *review procedures*: (P1) pre-write artifact/identity/isolation/scope/rollback plan plus an external case-specific human permission; (P2) post-write evidence and recovery audit. Neither procedure should automatically invoke writers.

## 3. FIX11 candidate concrete static blockers

`wfp_lab/CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp` (git blob `d555ac96a2cd4238267ff9ebbc0f75210f44a167`) was inspected **as repository source only**, not compiled or run. In its opt-in writer branch (`#if defined(CNG_ENABLE_LAB_APPLY)` plus `CNG_ACK_LAB_BUILD`):

1. The candidate hard-pins probe SHA256 `CC4EEAFACCE5BAF68C19EE40F30CF79F256F033E08C7F5EBB9136244350F061E`; the actual Guest A.7.50F/H executable is `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`, at a different path. **Fail closed; no automatic hash substitution or bypass.**
2. The candidate expects `%TEMP%\CNG-Lab\CNG-LabProbe.exe`; the verified A.7.50F/H executable is under Guest `%LOCALAPPDATA%\CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe`. A copy/location approval and byte-for-byte verification have NOT occurred.
3. Its `UuidCreate(&sublayerKey)` generates the sublayer GUID at runtime. Four `FWPM_FILTER0` locals are zero-initialized and do not supply `filterKey`, so Windows BFE may generate the filter GUIDs when added (per Microsoft `FWPM_FILTER0` docs). **The current code cannot truthfully provide the pre-declared exact filter GUID list required by the approval manifest** without a separately reviewed design change or explicitly designed post-execution field distinction.
4. The candidate calls `FwpmSubLayerAdd0` plus four `FwpmFilterAdd0` operations in a WFP transaction, but **does not create a FWPM_PROVIDER0** or call `FwpmProviderAdd0`; its sublayer `providerKey` is not populated. The gate's rollback object manifest explicitly requires `provider`, `sublayer` and `filter` categories, making the current source and gate taxonomy inconsistent. Do not invent a provider object in the manifest.
5. Its VM identity function only checks generic Hyper-V manufacturer/product and says old `CNG-WFP-Lab` in console text; it does not independently attest the exact new VM UUID. HOST-side exact VM identity plus zero virtual NICs must always remain an independent guard; the Guest's IP-up adapter scan is not proof of a disconnected Hyper-V switch.
6. `FWPM_SESSION_FLAG_DYNAMIC` and a transaction are present, which are reasonable cleanup design choices, but are **not evidence of a successful real rollback or independent BFE before/after equality**. No session writer has been tested in the new Guest.
7. The four conceptual proposed rules are: three IPv4 hard BLOCK rules each AND-ed with synthetic Probe AppID and one of remote address != `127.0.0.1`, remote port != `7898`, or protocol != TCP; one IPv6 hard BLOCK rule matched to the Probe AppID. This is a *source design review*, not verified filter behavior or permission to install filters.

Official references: [WFP filter enum uses a snapshot](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilterenum0), [WFP access rights](https://learn.microsoft.com/en-us/windows/win32/fwp/access-control), [FWPM_FILTER0 filterKey generation](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0), [dynamic-session lifetime](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0), [WFP Best Practices](https://learn.microsoft.com/en-us/windows/win32/fwp/best-practices).

## 4. Proposed next decisions and evidence discipline

| Order | Action | Current classification |
|---|---|---|
| Completed | Offline VM + toolchain + writer-free compiler/smoke + 5-case synthetic L1 baseline + WFP ALE readable-count snapshot + independent final HOST postcheck | **Actual PASS for narrowly defined scope** |
| Now, no HOST action | Preserve actual hashes/markers in project docs; inspect FIX11 and authorization architecture; do not mutate the approval manifest or its authorization section | **Repository static review only** |
| Before considering any WFP write | Select and freeze a particular candidate writer and synthetic test stub, resolve hash/path and source-vs-gate mismatch, define exact filter schema/keys and cleanup plan; design a consistent preauthorization review independent of post-test evidence; prepare privacy-minimal event attribution procedure | **Not completed / no approval** |
| If a human explicitly authorizes a later specific stage | New zero-NIC Guest only, independent host identity and rollback guard, scoped case list, bounded lifetime, independent observer/evidence; no real Claude/Clash/WSL | **No authorization yet; DO NOT RUN** |
| After a permitted experiment | Collect actual filter ID/GUID, WFP readback/classify evidence, non-target controls, exit/cleanup and recovery state; run post-experiment audit; do not retroactively infer earlier permission | **Post-execution evidence unavailable** |

**No current approval/implementation action:** This file does **not** create a new WFP authorization path, does not alter `a732_wfp_guest_approval_gate.py` or manifest, does not fill `authorization`, and does not invite a user to run the present FIX11 writer. The existing gate remains blocked by 18 facts and explicit human permission.

**Stage status:** `A750I_PLUS_I2_READONLY_PASS=True`; `A750J_STATIC_REVIEW_COMPLETE=True`; `FIX11_WRITER_NOT_COMPILED_OR_RUN=True`; `A7_01_MANUAL_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
