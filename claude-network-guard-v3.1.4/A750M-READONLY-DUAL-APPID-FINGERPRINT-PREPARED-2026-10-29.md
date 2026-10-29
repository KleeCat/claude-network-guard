**Actual operator transcript received 2026-10-29 JST.** This section supersedes the earlier prepared/not-run status below.

```text
A750M_VERIFIED_HOST_LAUNCHER=True
A750M_HOST_PREFLIGHT_PASSED=True
A750M_GUEST_TWO_EXE_HASHES_VERIFIED=True
A750M_READONLY_APPID_API_QUERIES_COMPLETED=True
A750M_READONLY_APPID_READBACK_BEGIN
{
  "TargetExeSHA256":"9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF",
  "NonTargetExeSHA256":"E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE",
  "TargetAppIdSHA256":"B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802",
  "NonTargetAppIdSHA256":"8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2",
  "TargetAppIdBytes":184,
  "NonTargetAppIdBytes":196,
  "WfpAppIdHashesDistinct":true,
  "GuestPhysicalNICs":0,
  "WfpFilterWrites":0,
  "WfpFilterEnumerationCalls":0,
  "NetworkProbeExecutions":0
}
A750M_READONLY_APPID_READBACK_END
A750M_TWO_WFP_APPID_HASHES_DISTINCT_VERIFIED=True
A750M_HOST_GUEST_VM_ISOLATION_UNCHANGED=True
A750M_WFP_WRITER_NOT_BUILT_OR_RUN=True
A750M_NO_FILTER_WRITES_OR_NETWORK_PROBES=True
A750M_PRODUCTION_NO_GO=True
```

### Interpretation

The WFP AppID byte blobs were independently read for the two pinned executable paths and hashed without printing raw blob/path data. AppID SHA-256 fingerprints differ (`B16C…C802` vs `8583…79A2`); blob lengths are 184 and 196 bytes. Thus A.7.50L's independent executable/path identity is confirmed at the WFP AppID layer too. This is **read-only identity evidence**, not evidence of a WFP filter being installed, winning arbitration, or sparing a non-target process during a RuleActive test.

The exact Host VM guard passed before and after; Guest Build 26300, physical NIC count 0. This stage made no WFP filter writes, no WFP filter enumeration calls, and no network probes. Original `CNG-WFP-Lab` and its checkpoint remain protected.

**Actual final status:** `A750M_READONLY_APPID_QUERIES_PASS=True`; `A750M_TARGET_NON_TARGET_APPID_DISTINCT=True`; `A750M_HOST_GUEST_ISOLATION_PASS=True`; `A750M_WFP_FILTERS_NOT_ENUMERATED_OR_CHANGED=True`; `A750M_WRITER_NOT_RUN=True`; `PRODUCTION_NO_GO=True`.

---

# A.7.50M — Read-only WFP AppID fingerprint of two separate synthetic Guest EXEs

**2026-10-29 JST ACTUAL PASS: the operator ran the pinned read-only AppID fingerprint script. Both WFP AppID queries and final Host/Guest isolation guard passed. WFP writer authorization remains NOT_GRANTED; production NO-GO.** The original plan below is retained as history.

## Verified prerequisites — actual evidence already recorded

- [A.7.50L actual operator output](A750L-NONTARGET-LOOPBACK-L1-SCOPE-AND-EVIDENCE-2026-10-29.md): independently compiled synthetic non-target probe under `%LOCALAPPDATA%\CNG-A750L-NonTarget-L1\CNG-NonTargetProbe.exe`, 289792 bytes, SHA256 `E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE`. Its five `127.0.0.1` / `::1` TCP/UDP baseline cases succeeded; temporary listener/ports closed; zero Guest physical and Hyper-V VM NICs; HOST final exact VM isolation passed.
- [A.7.50F/H target synthetic probe evidence](A750-ZERO-NIC-MSVC-SMOKE-AND-READONLY-SOURCE-BUILD-2026-10-29.md): target probe `%LOCALAPPDATA%\CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe`, SHA256 `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`. Verified unchanged during A.7.50L HOST postcheck.
- [A.7.50I/I2](A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md): WFP ALE_AUTH_CONNECT V4/V6 read-only counts and final isolation postcheck PASS, with NO filter writer.

## Why this is a separate useful read-only step

A.7.50L established distinct **exe bytes and paths** for the two synthetic applications. But an AppID-based future WFP filter is keyed to the WFP application's AppID byte blob (derived from its executable path), not to SHA256 of the executable contents. Claiming two AppIDs are distinct requires an actual `FwpmGetAppIdFromFileName0` readback. This stage checks their **SHA256 fingerprints and byte lengths only**; it will not print raw NT paths, user directories, raw WFP blob data, Filter ID, application secrets or network metadata.

Microsoft Win32 API references: [`FwpmGetAppIdFromFileName0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0) retrieves a WFP application ID from a filename; [`FwpmFreeMemory0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfreememory0) releases the returned blob. Both are used without `FwpmEngineOpen0`, filter enumeration, any `FwpmFilterAdd`, session creation, or WFP transactions.

## Prepared single HOST PowerShell Direct script (immutable pin)

- [`wfp_lab/A750M-HOST-READONLY-DUAL-APPID-FINGERPRINT.ps1`](wfp_lab/A750M-HOST-READONLY-DUAL-APPID-FINGERPRINT.ps1), Git blob SHA-1 `0c9436ea9fa2d6c2c7a7a6ecbf2f44c5a9c11c27`, SHA256 `442E41614DB481C369F78CD3863A84756243EBD96AA89B9E07465E8DB4D8C717` (8354 bytes).
- Host guards **exact** new VM UUID `4fd64c9b-5e10-401a-a834-d3996200e315`, active differencing AVHDX, zero attached VM NICs, sole clean checkpoint name+ID `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f`, empty DVD, original `CNG-WFP-Lab` Off with checkpoint ID `ab477f2d-9128-49e1-925b-4986a78e5d5b`, before and after. HOST does **not** modify VM config.
- Guest PowerShell Direct checks Win11 Build 26300 and computer name `DESKTOP-PKUS0NG`, zero physical NIC, both exact on-disk EXE SHA256 pins and absence of running test probes. It uses an in-session C# P/Invoke wrapper exposing ONLY `FwpmGetAppIdFromFileName0` and `FwpmFreeMemory0`, copies each short bounded AppID blob into ephemeral managed memory, SHA256-hashes, frees WFP-allocated memory in `finally`, compares the hashes and yields one structured summary. No raw blob exported.
- No native C++ compilation, networking or filter mutation is performed. PowerShell `Add-Type` may create an ephemeral C# interop assembly in Guest; that is not a native writer build and does not modify WFP policy. Neither target nor non-target EXE is executed.

## Expected output markers (hypothetical; NOT yet observed)

```text
A750M_HOST_PREFLIGHT_PASSED=True
A750M_GUEST_TWO_EXE_HASHES_VERIFIED=True
A750M_READONLY_APPID_API_QUERIES_COMPLETED=True
A750M_READONLY_APPID_READBACK_BEGIN
{
  "WfpAppIdHashesDistinct": true,
  "GuestPhysicalNICs": 0,
  "WfpFilterWrites": 0,
  "WfpFilterEnumerationCalls": 0,
  "NetworkProbeExecutions": 0
}
A750M_READONLY_APPID_READBACK_END
A750M_TWO_WFP_APPID_HASHES_DISTINCT_VERIFIED=True
A750M_HOST_GUEST_VM_ISOLATION_UNCHANGED=True
A750M_NO_FILTER_WRITES_OR_NETWORK_PROBES=True
A750M_PRODUCTION_NO_GO=True
```

**Actual result:** see section added above. The AppID SHA values are now observed; the old `NOT_RUN` text is historical preparation state only. A.7.32 `authorization.state=NOT_GRANTED` remains unchanged; WFP writer and `--lab-apply` are not authorized.

**State:** `A750L_NONTARGET_L1_PASS_5_OF_5=True`; `A750M_READONLY_APPID_QUERIES_PASS=True`; `A750M_APPID_HASHES_DISTINCT=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.
