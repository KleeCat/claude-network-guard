# A7-06 read-only Windows AppID fixture

Actual metadata result: [2026-11-07 report](../../A750P0-A7-06-READONLY-APPID-RESULT-2026-11-07.md).
This does not install WFP policy or validate signature trust, firewall inheritance,
real Claude helpers, or production protection.

The C# probe calls only two WFP APIs: `FwpmGetAppIdFromFileName0` and
`FwpmFreeMemory0`. The supervisor controls its own unnamed Job and reads the exact
owned process image using a retained process handle before sending GO. GUI PE
subsystem avoids Windows console-host descendants; one/two total Job processes
remain mandatory. The two fresh fictional executable paths are fixed by nonce.

`Run-ReadOnlyAppId.ps1` requires a nonce and SHA-256 of all three runtime source
files. Use Windows PowerShell 5.1 x64. `Preflight-CompileOnly.ps1` parses the runner
and compiles the sources without executing a probe. The outer Python controller
and `Outer-Host-Snapshot.ps1` collect selected Windows/WSL network configuration
before and after execution; no elevation, VM or network change is requested.
Read `READONLY-APPID-SCOPE.md` before executing. `prepare_package.py` creates a
fresh pinned Windows source package and writes `execution-package.json` consumed
by `launch_readonly.py`; paths default to `C:\CDKTemp` and the script directory.

Replay recorded evidence without Windows, network access or subprocesses:

```text
python3 review_appid.py --evidence EVIDENCE_ROOT/evidence
A706_COMPLETE_EVIDENCE=EVIDENCE_ROOT/evidence python3 -m unittest -v test_review_appid
```

The seven tests include the real seven-execution/nine-query capture and fourteen
tamper cases. Native tests deliberately skip without the complete external
evidence; a passing source-only run is not native validation. Nine static source
contracts are separate controls and do not establish runtime behavior.

The archived outer/raw input has 30 files. Use the companion SHA-256 manifest to
verify the archive, preserving `evidence/` and the seven outer files together.
The full external bundle also retains rejected samples and the diagnostic that
identified the extra `conhost.exe`; those samples do not become valid by changing
the replay's source pins. Replaying the final fixture is limited to this frozen
recorded matrix, rather than a verifier for arbitrary Windows programs.
