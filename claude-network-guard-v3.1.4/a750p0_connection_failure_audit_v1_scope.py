"""Read-only source gate for the separately authorized isolated Guest audit lease.

A pass checks reviewed bytes and structural constraints only. It neither imports
PowerShell nor changes audit, WFP, VM, HOST networking, proxy or log state. It is
not evidence of an actual restore rehearsal, traffic, event delivery, process
identity, production approval or a hard deadline.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
from typing import Mapping

ROOT = Path(__file__).resolve().parent
PREFIX = "wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-"
NATIVE = PREFIX + "NATIVE.ps1"
WATCHDOG = PREFIX + "WATCHDOG.ps1"
GUEST = PREFIX + "GUEST.ps1"
RUNNER = PREFIX + "RUNNER.ps1"
HOST = PREFIX + "HOST.ps1"
NEW_SCRIPTS = (NATIVE, WATCHDOG, GUEST, RUNNER, HOST)
CONNECTION_GUID = "0CCE9226-69AE-11D9-BED3-505054503030"
PACKET_DROP_GUID = "0CCE9225-69AE-11D9-BED3-505054503030"
GUEST_ID = "4fd64c9b-5e10-401a-a834-d3996200e315"

# These are the pre-existing V4 source closure, strict oracles, read-only event
# reader/correlator and historical authorization records. New permission never
# rewrites an old NOT_GRANTED document. Do not import a mutable manifest as the
# authority for its own integrity.
FROZEN_SHA256 = {
    'wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp': 'D0A3E4522C8212E863B2F9A75386BBD09A8A81D9C160DDCC83DF1A7569E75DAA',
    'a750p0_diagnostic_experiment.hpp': '3D1F94A7C1E519638F2866B6C64A1D52F84E21F914DE667B4AA4209F7535C82B',
    'a750p0_endpoint_drain.hpp': '0D8C3020DAA8A939C11DF138050B5CE7BB816780A664FE28480D3681C5DD798E',
    'a750p0_matrix.hpp': '4FC07B9D4039A1250E2123D85B9BAE027C320643A0A49CD9D2F5D1E739786D32',
    'a750p0_probe_diagnostics_v2.hpp': 'B68B8F4D1116C41F76404C3DB85572C03DC4A72D4947FDC16665FA28030701FB',
    'a750p0_sixkey_recovery.hpp': 'A9508D0D72AA0D1BB89FCC32D5D5692A606A8F7A896A543F9F92D2C199C8AE6A',
    'a750p0_endpoint_snapshot_v1_windows.hpp': '63BD42E4ACF2175C83CC94CD2222C2978984CF27754FA0C3F4C74C3982FC3B75',
    'a750p0_endpoint_snapshot_v1.hpp': 'CDE21C7860107ED97DC2969EE71E83426EA254FF212FE7A0763A572A2E48E19B',
    'a750p0_sixkey_recovery_windows.hpp': '64F613B49200C3BA747C62C4D955871038F69C8C4F32698A780E224CA21C5C83',
    'a750p0_supervised_worker_windows.hpp': 'D7D474DE74A512DAFDCB7498AB2556723FED1428E8442F92504730C608A1C475',
    'a750p0_owned_listener_windows.hpp': '8B949E7E174DBBAB6F3E5EDD69F799AEA80C9408DCC0774024CAB4E2DD1F0DB2',
    'a750p0_event_attribution_windows.hpp': '8C2E0E6A833B06FAEF394341269C1B5F42706EDD86FECC0B20EC5281A2075483',
    'a750p0_event_attribution.hpp': 'EDD3440ACB7D5A11044F86BAAAD0077FE5511889A75FAD63E02C61776F3945C5',
    'wfp_lab/A750P0-DIAGNOSTIC-V4-GUEST.ps1': 'D3C0CC9C4844EE6A52D9AB89EEA50991276E809CB983D3019808F46C3263F643',
    'wfp_lab/A750P0-DIAGNOSTIC-GUEST-BUILD.ps1': '41B50D685BCBA64CB2B039140D9395E940EA34D1308BA518CEFDE8C706B86568',
    'wfp_lab/A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1': 'CE39C36D19855F9D85665CCBA215C6E04EBA1DBD3AC876F7C6891532E32DF79C',
    'a750p0_security5157_correlation.py': 'BE6C00C9E49185E6ABDB141322EF407DC552742212DA62B78C0F3BE455DF2FE7',
    'a750p0g4_proposed_audit_change_scope.json': 'C23345B3B8708B371F83ADD54490CFE2285AE3246B134F8FCCEE56B3D3694BEB',
    'a732_wfp_guest_approval_manifest.json': '2A870581C44C2C86ACE1318EFF9B5E72CBC7F8147097719A1CADA1DCEA28ED34',
    'a750p0_source_only_probe_output_oracle.py': 'F010ECFE33246EBAE33AFC79536BA9A37BBFF61B264CE2FAC60E08853A203FD6',
    'a750p0_source_only_listener_health_oracle.py': '2E87DD4ED42A1DDDDC6FF63170557887AF346DA70185BCBA2A75CF3AF3BF3573',
    'a750p0_diagnostic_source_review.json': '8EC9A7578CB9645FEE57FCC45E9C94A87F807B087C097D437E7823CBE58D1223',
    'a750p0_diagnostic_v4_compile_review.py': 'D8C4BFC6EDBA1869413AD5D2D7869774E4D0D4F83B7A9730FB3453DD5B969B6A',
    'a750p0_shared_core_manifest.json': '8B009503F8346547BC8B563B5F8D7B1419FEA3A0925E7D4F783EA23363281F79',
}

# Final source bytes reviewed before actual Guest use. Structural checks below
# also produce specific mutation findings.
REVIEWED_SCRIPT_SHA256 = {
    'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1': 'F98AE1786C4563023DD26CB4959DD1525363ACA535A421B3CCFE22273B696D97',
    'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-WATCHDOG.ps1': 'E9605F353F6E154E774026A550A0EEE9868C613D4479AF150FE8C20E7BB2699E',
    'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-GUEST.ps1': '1EE3FCFFB8F5BFE3FD75253D06CB839DF8A18A598F6428A8C3929A977E96BDF3',
    'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1': '7834BC182E2FDF162566F8223466DC436C7E5B73A9DA2E411D522A9090B3BEF5',
    'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-HOST.ps1': 'A668660D770C906EE8AB09125D12565E7F9BE8F69D636430BB0EECE8C67A634D',
}

FORBIDDEN = {
    "GLOBAL_OR_ALTERNATE_AUDIT_WRITE": re.compile(
        r"\bauditpol(?:\.exe)?\b|AuditSetPerUserPolicy|AuditSetGlobalSacl|"
        r"AuditSetSecurity|LsaSetInformationPolicy|secedit(?:\.exe)?", re.I),
    "SECURITY_LOG_CLEAR": re.compile(
        r"Clear-EventLog|EvtClearLog|(?:wevtutil(?:\.exe)?\s+(?:cl|clear-log))|"
        r"\.ClearLog\s*\(", re.I),
    "NETWORK_OR_PROXY_MUTATION": re.compile(
        r"(?:Set|New|Remove|Enable|Disable)-(?:NetAdapter|NetIPAddress|NetRoute|"
        r"NetFirewall\w*|NetIPInterface|DnsClientServerAddress)|"
        r"(?:Add|Remove|Connect|Disconnect|Set)-VMNetworkAdapter|"
        r"(?:New|Set|Remove)-VMSwitch|netsh\s+(?:advfirewall|interface|winhttp)|"
        r"(?:Restart|Stop|Start)-Service[^\r\n]*(?:clash|mihomo)|"
        r"(?:Set|New|Remove)-ItemProperty[^\r\n]*(?:Internet Settings|ProxyServer|ProxyEnable)|"
        r"(?:Set|Add|Clear)-Content[^\r\n]*(?:clash|mihomo|verge)|"
        r"(?:WriteAllText|WriteAllBytes)\s*\([^\r\n]*(?:clash|mihomo|verge)", re.I),
    "RAW_SECURITY_LOG_EXPORT": re.compile(
        r"wevtutil(?:\.exe)?\s+(?:epl|export-log)\s+[\"']?Security|"
        r"EvtExportLog", re.I),
    "DYNAMIC_COMMAND_EVALUATION": re.compile(r"\b(?:Invoke-Expression|iex)\b", re.I),
}
FALSE_CLAIMS = (
    "ProductionAuthorized", "MainMergeAuthorized", "StrictVerdictChanged",
    "ProcessIdentityProved", "HardDeadlineProved", "OsHardDeadlineProved",
    "UniversalWatchdogSurvivalProved", "UniversalProcessSurvivalProven",
    "OsHardDeadlineProven", "ProductionReady", "HostAuditChanged",
    "HostNetworkChanged", "ClashChanged", "OriginalVmChanged",
)


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest().upper()


def executable_text(source: str) -> str:
    """Remove comments, retaining strings and embedded native declarations.

    This is a conservative text gate, not a PowerShell/C# parser. Pins bind the
    reviewed exact bytes; independent behavioral tests exercise real functions.
    """
    source = re.sub(r"(?s)<#.*?#>", "", source)
    return "\n".join(line for line in source.splitlines()
                     if not re.match(r"^\s*(?:#|//)", line))


def function_source(source: str, name: str) -> str:
    """Select a named PowerShell function through the next function boundary."""
    entries = list(re.finditer(r"(?im)^function\s+([\w-]+)\b", source))
    for index, entry in enumerate(entries):
        if entry.group(1).lower() == name.lower():
            end = entries[index + 1].start() if index + 1 < len(entries) else len(source)
            return source[entry.start():end]
    return ""


def _require(findings: list[str], source: str, patterns: tuple[str, ...], label: str) -> None:
    if any(re.search(pattern, source, re.I | re.S) is None for pattern in patterns):
        findings.append(label)


def _ordered(source: str, *patterns: str) -> bool:
    cursor = 0
    for pattern in patterns:
        match = re.search(pattern, source[cursor:], re.I | re.S)
        if match is None:
            return False
        cursor += match.end()
    return True


def audit_frozen(sources: Mapping[str, bytes]) -> tuple[str, ...]:
    findings = []
    for name, expected in FROZEN_SHA256.items():
        raw = sources.get(name)
        if raw is None:
            findings.append("FROZEN_SOURCE_MISSING:" + name)
        elif not isinstance(raw, bytes) or digest(raw) != expected:
            findings.append("FROZEN_SOURCE_CHANGED:" + name)
    return tuple(findings)


def audit_scripts(sources: Mapping[str, bytes]) -> tuple[str, ...]:
    findings: list[str] = []
    decoded = {}
    for name in NEW_SCRIPTS:
        raw = sources.get(name)
        if raw is None:
            findings.append("SOURCE_MISSING:" + name)
            continue
        if not isinstance(raw, bytes):
            findings.append("SOURCE_NOT_BYTES:" + name)
            continue
        try:
            source = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            findings.append("SOURCE_NOT_UTF8:" + name)
            continue
        if name in REVIEWED_SCRIPT_SHA256 and digest(raw) != REVIEWED_SCRIPT_SHA256[name]:
            findings.append("REVIEWED_SCRIPT_CHANGED:" + name)
        source = executable_text(source)
        decoded[name] = source
        for finding, pattern in FORBIDDEN.items():
            if pattern.search(source):
                findings.append(finding + ":" + name)
        for claim in FALSE_CLAIMS:
            spelling = "_?".join(re.findall(r"[A-Z][a-z]*", claim))
            if re.search(r"\b" + spelling + r"\s*=\s*(?:\$?true|1)\b", source, re.I):
                findings.append("BROAD_CLAIM_TRUE:" + claim + ":" + name)
        if name != NATIVE and re.search(r"AuditSetSystemPolicy\s*\(", source):
            findings.append("POLICY_WRITE_OUTSIDE_NATIVE:" + name)
        if name in (GUEST, RUNNER, HOST) and re.search(r"\bSet-CFA1ConnectionPolicy\b", source):
            findings.append("DIRECT_SET_OUTSIDE_WATCHDOG:" + name)
    native = decoded.get(NATIVE, "")
    setter = re.search(r"public static void SetConnection\(int semantic\).*?(?=public static HeldProcess)", native, re.S)
    setter = setter.group(0) if setter else ""
    calls = [line for line in native.splitlines()
             if re.search(r"\bAuditSetSystemPolicy\s*\(", line)
             and not re.search(r"\bextern\b", line)]
    if len(calls) != 1 or not re.search(r"AuditSetSystemPolicy\(ref policy,\s*1\)", calls[0]):
        findings.append("NARROW_SET_COUNT1_REQUIRED")
    _require(findings, setter, (
        r"Subcategory\s*=\s*Connection\b",
        r"Options\s*=\s*semantic\s*==\s*0\s*\?\s*4u\s*:\s*\(uint\)semantic",
        r"\(current\s*&\s*1\)\s*!=\s*\(\(uint\)semantic\s*&\s*1\)",
        r"semantic\s*<\s*0\s*\|\|\s*semantic\s*>\s*3",
    ), "FIXED_CONNECTION_SUCCESS_AND_NONE4_REQUIRED")
    if re.search(r"Subcategory\s*=\s*(?!Connection\b)\w+", setter):
        findings.append("SET_GUID_WIDENED")
    _require(findings, native, (
        r'Guid Connection\s*=\s*new Guid\("' + CONNECTION_GUID + r'"\)',
        r'Guid PacketDrop\s*=\s*new Guid\("' + PACKET_DROP_GUID + r'"\)',
        r"row\.Subcategory\s*!=\s*id",
        r"AuditComputeEffectivePolicyByToken\(token,\s*ref id,\s*1,\s*out buffer\)",
        r"AuditQuerySystemPolicy\(ref id,\s*1,\s*out buffer\)",
        r"Query\(PacketDrop,\s*token,\s*false\)",
        r"Query\(Connection,\s*token,\s*true\)",
        r"ActualToken\(\)", r"ACTUAL_TOKEN_SID_MISMATCH",
        r"Validate\(uint raw\).*?raw\s*>\s*4.*?throw",
        r"Semantic\(uint raw\).*?Validate\(raw\)\s*==\s*4\s*\?\s*0\s*:\s*raw",
    ), "NATIVE_SNAPSHOT_AND_EFFECTIVE_SCOPE_REQUIRED")
    public_setter = function_source(native, "Set-CFA1ConnectionPolicy")
    if not public_setter or re.search(r"\$(?:Guid|Subcategory|Count|Policies|PolicyArray)\b", public_setter, re.I):
        findings.append("PUBLIC_SETTER_SCOPE_WIDENED")
    _require(findings, function_source(native, "Get-CFA1LeaseSemantic"),
             (r"Snapshot\.ConnectionSemantic\s*-bor\s*2",), "LEASE_MUST_PRESERVE_SUCCESS")
    _require(findings, function_source(native, "Get-CFA1RestoreDecision"), (
        r"CurrentSemantic\s*-eq\s*\$OriginalSemantic.*?return\s*'AlreadyOriginal'",
        r"CurrentSemantic\s*-eq\s*\$LeaseSemantic.*?return\s*'RestoreLease'",
        r"return\s*'ExternalDrift'",
        r"LeaseSemantic\s*-ne\s*\(\$OriginalSemantic\s*-bor\s*2\)",
    ), "CONDITIONAL_RESTORE_REQUIRED")
    restore = function_source(native, "Restore-CFA1ConnectionPolicy")
    _require(findings, restore, (
        r"Get-CFA1RestoreDecision", r"ExternalDrift.*?throw",
        r"decision\s*-ceq\s*'RestoreLease'.*?&\s*\$Set\s*\(\[int\]\$Before.ConnectionSemantic\)",
        r"if\s*\(-not\s*\$AllowSet\)\s*\{\s*throw\s*'CFA1_RESTORE_LEASE_NOT_OWNED'",
        r"setResult\s*-is\s*\[bool\].*?-not\s*\$setResult.*?throw",
        r"\$final\s*=\s*&\s*\$Query",
        r"final\.ConnectionSemantic\s*-eq\s*\$Before.ConnectionSemantic",
        r"final\.EffectiveSemantic\s*-eq\s*\$Before.EffectiveSemantic",
        r"final\.PacketDropRaw\s*-eq\s*\$Before.PacketDropRaw",
        r"CleanupErrors\s*=", r"PrimaryError\s*=", r"FinalSnapshot\s*=",
        r"Success\s*=\s*\(\$restored\s*-and\s*\$errors.Count\s*-eq\s*0",
    ), "RESTORE_INDEPENDENT_CONFIRM_AND_ERRORS_REQUIRED")

    watchdog = decoded.get(WATCHDOG, "")
    _require(findings, function_source(watchdog, "Assert-CFA1Operation"), (
        r"Assert-CFA1Properties.*?'Schema','Nonce','Mode','ParentPid','ParentCreatedFileTime'",
        r"Operation.Nonce\s*-cne\s*\$Nonce", r"OperationSha256\s*-cnotmatch",
        r"C:\\Users\\Kleecat\\AppData\\Local\\CNG-Connection-Failure-Audit-V1-",
        r"NativeLibrarySha256.*?WatchdogSha256.*?GuestScriptSha256.*?RunnerSha256",
        r"expectedMs=240000\b.*?Mode\s*-ceq\s*'Rehearsal'.*?expectedMs=5000\b",
        r"Operation.LeaseSemantic.*?-ne\s*\(Get-CFA1LeaseSemantic\s+\$Operation.Before\)",
    ), "WATCHDOG_OPERATION_SCOPE_AND_LEASE_REQUIRED")
    _require(findings, function_source(watchdog, "Assert-CFA1Control"), (
        r"Assert-CFA1Properties", r"Value.Nonce\s*-cne\s*\$Operation.Nonce",
        r"Value.OperationSha256\s*-cne\s*\$OperationSha256",
        r"NativeCompletion\s*-cne\s*'Verified'", r"NativeCompletionEvidenceHash",
    ), "WATCHDOG_STRICT_CONTROL_IDENTITY_REQUIRED")
    core = function_source(watchdog, "Invoke-CFA1WatchdogCore")
    if len(re.findall(r"&\s*\$Backend.Set\b", core)) != 1:
        findings.append("WATCHDOG_SOLE_ENABLE_SET_REQUIRED")
    if not _ordered(core, r"&\s*\$Backend.GuestGuard", r"&\s*\$Backend.PinCheck",
                    r"&\s*\$Backend.OpenParent", r"&\s*\$Backend.RestoreCapability",
                    r"Assert-CFA1SameBaseline", r"&\s*\$Backend.WriteReceipt\s*'prepared'",
                    r"&\s*\$Backend.ReadControl\s*'enable'", r"Assert-CFA1Control\s+\$enable",
                    r"&\s*\$Backend.WriteReceipt\s*'mutation'", r"\$mutationMayHaveHappened=\$true",
                    r"&\s*\$Backend.Set", r"\$readback=&\s*\$Backend.Query",
                    r"&\s*\$Backend.WriteReceipt\s*'enabled'"):
        findings.append("WATCHDOG_PREPARE_AND_PERSIST_BEFORE_SET_REQUIRED")
    _require(findings, core, (
        r"CFA1_CONTROL_BEFORE_PREPARED", r"CFA1_ENABLE_SET_RETURNED_FALSE",
        r"readback.ConnectionSemantic\s*-ne\s*\$Operation.LeaseSemantic",
        r"\(\$readback.EffectiveSemantic\s*-band\s*2\)\s*-ne\s*2",
        r"readback.PacketDropRaw\s*-ne\s*\$Operation.Before.PacketDropRaw",
        r"changeNeeded=\(\$Operation.LeaseSemantic\s*-ne\s*\$Operation.Before.ConnectionSemantic\)",
        r"\$changed=\$null", r"\$changed=\$changeNeeded",
        r"IsParentAlive", r"LeaseExpired", r"Assert-CFA1NativeCompletion",
        r"PrimaryError=\$primary", r"CleanupErrors=@\(\$cleanup.ToArray\(\)\)",
        r"success=\(\$reason\s*-ceq\s*'NormalStop'.*?completion\s*-ceq\s*'Verified'.*?cleanup.Count\s*-eq\s*0.*?policyRestored",
    ), "WATCHDOG_READBACK_AND_FAIL_CLOSED_REQUIRED")
    finally_block = core[core.find("finally {"):]
    if not _ordered(finally_block, r"&\s*\$Backend.WriteReceipt\s*'cancel'", r"Restore-CFA1ConnectionPolicy"):
        findings.append("WATCHDOG_CANCEL_BEFORE_RESTORE_REQUIRED")
    _require(findings, finally_block, (r"Restore-CFA1ConnectionPolicy[^\r\n]*-AllowSet:\$mutationMayHaveHappened",),
             "WATCHDOG_UNOWNED_PREPARE_FAILURE_MUST_NOT_SET")
    _require(findings, function_source(watchdog, "Invoke-CFA1WatchdogEntry"), (
        r"PSScriptRoot\s*-cne\s*\$stage", r"CFA1_OPERATION_HASH", r"CFA1_WATCHDOG_SOURCE_HASH",
        r"FileShare\]::Read", r"CFA1_SOURCE_PIN_CHANGED", r"watchdog-mutation.json",
        r"native-completion.json", r"CFA1_NATIVE_COMPLETION_HASH",
        r"Query=\{Get-CFA1PolicySnapshot\}", r"RestoreCapability=\{Test-CFA1RestoreCapability\}",
    ), "WATCHDOG_ENTRY_SOURCE_PINNING_REQUIRED")

    guest = decoded.get(GUEST, "")
    _require(findings, function_source(guest, "Assert-CFA1GuestRequest"), (
        r"Assert-CFA1GuestProperties", r"CNG_CFA1_GUEST_REQUEST_V1",
        r"Request.Nonce\s*-cne\s*\$Nonce", r"ExpectedBefore.UserSid\s*-cne\s*\$Request.ExpectedGuestSid",
        r"CNG-A750P0-Diagnostic-V4-Package-769cc1466dc44723b3f12b690139240e",
        FROZEN_SHA256["wfp_lab/A750P0-DIAGNOSTIC-V4-GUEST.ps1"],
        FROZEN_SHA256["wfp_lab/A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1"],
        r"D15B4C64A36FA0AA02D78C3416471A88C37A34178750D37323C561310E72751C",
    ), "GUEST_TYPED_REQUEST_AND_FROZEN_PINS_REQUIRED")
    _require(findings, function_source(guest, "Test-CFA1FrozenV4Preflight"), (
        r"CFA1_FROZEN_BUILD_NONCE", r"CFA1_FROZEN_BUILD_RECEIPT", r"CFA1_FROZEN_EXE_RECEIPT",
        r"Assert-V4Pe", r"Assert-V4Inputs", r"Initialize-CFA1NativeRunner",
    ), "GUEST_NATIVE_COMPILE_AND_FROZEN_PREFLIGHT_REQUIRED")
    _require(findings, function_source(guest, "New-CFA1GuestBackend"), (
        r"Preflight=.*?Test-CFA1FrozenV4Preflight", r"RunNative=.*?CFA1_FROZEN_V4_ONCE_ONLY",
        r"Invoke-DiagnosticV4Guest\s+'Execute'", r"\[Environment\]::Exit\(73\)",
        r"Invoke-ExistingSecurity5157Read\s+\$Window.StartFileTime\s+\$Window.EndFileTime",
    ), "GUEST_REAL_BACKEND_ONCE_ONLY_AND_BOUNDED_READER_REQUIRED")
    coordinator = function_source(guest, "Invoke-CFA1CoordinatorCore")
    if not _ordered(coordinator, r"&\s*\$Backend.Preflight", r"Assert-CFA1SameGuestBefore",
                    r"&\s*\$Backend.StartWatchdog", r"&\s*\$Backend.WaitReceipt\s*'PREPARED'",
                    r"armed=\$true", r"&\s*\$Backend.WriteControl\s*'ENABLE'",
                    r"&\s*\$Backend.WaitReceipt\s*'ENABLED'", r"Assert-CFA1LeaseReadback",
                    r"EnabledSnapshot=&\s*\$Backend.Query", r"Assert-CFA1LeaseReadback\s+\$result.EnabledSnapshot",
                    r"&\s*\$Backend.RunNative"):
        findings.append("GUEST_PREPARE_READBACK_BEFORE_NATIVE_REQUIRED")
    if not _ordered(coordinator, r"&\s*\$Backend.RunNative", r"&\s*\$Backend.StopNative",
                    r"&\s*\$Backend.WriteControl\s*'STOP'", r"&\s*\$Backend.WaitReceipt\s*'FINISHED'",
                    r"Assert-CFA1GuestRestoredSnapshot", r"Get-CFA1NativeActiveWindow",
                    r"&\s*\$Backend.DeliveryWait", r"&\s*\$Backend.ReadSecurity"):
        findings.append("GUEST_STOP_RESTORE_BEFORE_BOUNDED_EVENT_READ_REQUIRED")
    if not _ordered(coordinator, r"Mode\s*-ceq\s*'RestoreRehearsal'", r"&\s*\$Backend.AbruptExit",
                    r"throw\s*'CFA1_REHEARSAL_ABRUPT_EXIT_RETURNED'", r"&\s*\$Backend.RunNative"):
        findings.append("REHEARSAL_MUST_EXIT_BEFORE_TRAFFIC")
    _require(findings, coordinator, (
        r"AuditPolicyChangedByLease=\$false", r"AuditPolicyChangedByLease=\(\$enabled.Changed\s*-eq\s*\$true\)",
        r"NativeCompletion='Unverified'", r"WatchdogOutsideJobBeforeResume", r"WatchdogOutsideJobAfterEmpty",
        r"WatchdogIdentityHeld", r"CFA1_NATIVE_COMPLETION_UNVERIFIED", r"CFA1_WATCHDOG_RESTORE_UNVERIFIED",
        r"CFA1_FALLBACK_RESTORE_UNVERIFIED", r"-not \$cleanup.Count.*?null\s*-eq\s*\$result.PrimaryError",
        r"AutomaticRetryCount=0",
    ), "GUEST_FAIL_CLOSED_AND_SEPARATE_POLICY_DELTA_REQUIRED")
    guest_finally = coordinator[coordinator.find("}finally{"):]
    if not _ordered(guest_finally, r"&\s*\$Backend.WriteControl\s*'CANCEL'",
                    r"&\s*\$Backend.StopNative", r"&\s*\$Backend.Restore", r"&\s*\$Backend.Query"):
        findings.append("GUEST_CANCEL_STOP_BEFORE_FALLBACK_RESTORE_REQUIRED")

    if not _ordered(guest_finally, r"allowSet=\$false", r"&\s*\$Backend.ReadMutationIntent",
                    r"Assert-CFA1GuestMutationIntent", r"allowSet=\$true", r"&\s*\$Backend.Restore[^\r\n]*\$allowSet"):
        findings.append("GUEST_OWN_MUTATION_INTENT_BEFORE_RESTORE_WRITE_REQUIRED")
    _require(findings, function_source(guest, "New-CFA1GuestBackend"), (
        r"Restore=.*?\[bool\]\$AllowSet.*?-AllowSet:\$AllowSet",
    ), "GUEST_EXPLICIT_RESTORE_OWNERSHIP_REQUIRED")
    _require(findings, guest_finally, (
        r"WatchdogCompletionVerified=\$true", r"&\s*\$Backend.WatchdogAlive",
        r"PolicyObservedOriginal=\$true", r"CFA1_WATCHDOG_MAY_STILL_WRITE",
    ), "GUEST_SETTLED_WATCHDOG_BEFORE_RESTORED_REQUIRED")

    runner = decoded.get(RUNNER, "")
    _require(findings, runner, (
        r"timeoutMs\s*!=\s*180000\b", r"CFA1_WATCHDOG_LOST", r"CFA1_CANCELLATION_OBSERVED",
        r"IsProcessInJob\(held,\s*job,\s*out inside\)",
        r"if\(inside\)\s*throw", r"actual\s*!=\s*created", r"watchdogImageHash",
        r"operationHash", r"FileShare.Read", r"TerminateJobObject\(job,124\)",
        r"ContainmentVerified\s*=\s*Drain\(job\)",
        r"PrimaryError", r"CleanupErrors", r"WatchdogOutsideJobAfterEmpty",
        r'WatchdogOutsideJobBeforeResume=true;\s*if\(System.IO.File.Exists\(cancelPath\)\)\s*\{r.Cancelled=true;throw new InvalidOperationException\("CFA1_CANCELLATION_OBSERVED"\);\}',
    ), "RUNNER_WATCHDOG_CANCEL_AND_CONTAINMENT_REQUIRED")
    if not _ordered(runner, r"CreateProcessW\(cmd,", r"AssignProcessToJobObject\(job,pi.Process\)",
                    r"Watchdog\(heldWatchdog,watchdogCreated,watchdogImage,job\)",
                    r"WatchdogOutsideJobBeforeResume=true", r"ResumeThread\(pi.Thread\)"):
        findings.append("RUNNER_ASSIGN_AND_WATCHDOG_BEFORE_RESUME_REQUIRED")
    if not re.search(r"if\(Active\(job\)!=0\)\s*throw[^\n]*;\s*"
                     r"r.ContainmentVerified=true;\s*"
                     r"Watchdog\(heldWatchdog,watchdogCreated,watchdogImage,job\);\s*"
                     r"r.WatchdogOutsideJobAfterEmpty=true;", runner):
        findings.append("RUNNER_WATCHDOG_AFTER_EMPTY_REQUIRED")

    host = decoded.get(HOST, "")
    _require(findings, function_source(host, "Assert-CFA1HostExactVm"), (
        re.escape(GUEST_ID), r"Get-VM\s+-Id\s+\$vmId",
        r"adapters.Count\s*-ne\s*0", r"old.State\s*-cne\s*'Off'",
    ), "HOST_EXACT_OFFLINE_VM_REQUIRED")
    host_restore = function_source(host, "Invoke-CFA1HostRecoveryBeforeOff")
    # Select actual action invocations, not the earlier action-name allowlist.
    if not _ordered(host_restore, r"&\s*\$Actions.CancelNativeAndWait", r"&\s*\$Actions.RestoreGuestPolicy",
                    r"&\s*\$Actions.QueryGuestPolicy", r"&\s*\$Actions.PersistRecovery",
                    r"&\s*\$Actions.StopVm"):
        findings.append("HOST_RECOVER_AND_QUERY_BEFORE_VM_OFF_REQUIRED")
    _require(findings, host_restore, (
        r"PolicyRestored=\$false", r"BeforeExported", r"CFA1_HOST_NATIVE_COMPLETION_UNKNOWN",
        r"CFA1_HOST_GUEST_RESTORE_UNVERIFIED", r"CFA1_HOST_FINAL_POLICY_DIFFERS",
        r"PrimaryError=\$State.PrimaryError", r"CleanupErrors", r"-not \$State.MutationPossible -or \$record.PolicyRestored",
    ), "HOST_UNKNOWN_RESTORE_MUST_FAIL")
    # Any import of the native library is allowed only within the function that
    # RETURNS the Guest ScriptBlock, never in HOST recovery/identity functions.
    guest_policy = function_source(host, "Get-CFA1HostGuestPolicyScript")
    host_without_guest = host.replace(guest_policy, "") if guest_policy else host
    if re.search(r"(?:Initialize-CFA1Native|Set-CFA1ConnectionPolicy|Restore-CFA1ConnectionPolicy|Add-Type|\.\s+\$path)", host_without_guest):
        findings.append("HOST_NATIVE_POLICY_IMPORT_OR_WRITE")
    _require(findings, guest_policy, (
        r"return\s*\{", r"CFA1_GUEST_RECOVERY_NATIVE_HASH", r"CFA1_GUEST_RECOVERY_OPERATION_HASH",
        r"CFA1_GUEST_RECOVERY_BEFORE_BINDING", r"ReparsePoint", r"Assert-CFA1GuestGuard",
        r"operationPath=Join-Path\s+\$StageRoot\s+'request.json'", r"ExpectedRequestSha256",
        r"allowSet=\$false", r"CFA1_GUEST_RECOVERY_MUTATION_BINDING", r"CFA1_GUEST_RECOVERY_MUTATION_BEFORE",
        r"mutation.OperationSha256\s*-cne\s*\$opHash",
        r"wdOperation.WatchdogSha256\s*-cne\s*\$operation.WatchdogSha256",
        r"wdOperation.GuestScriptSha256\s*-cne\s*\$operation.GuestScriptSha256",
        r"wdOperation.RunnerSha256\s*-cne\s*\$operation.RunnerSha256",
        r"wdOperation.ExpectedGuestSid\s*-cne\s*\$ExpectedGuestSid",
        r"wdOperation.LeaseSemantic\s*-ne\s*\$lease",
        r"Restore-CFA1ConnectionPolicy\s+-Before\s+\$before\s+-LeaseSemantic\s+\$lease\s+-AllowSet:\$allowSet",
    ), "HOST_GUEST_RECOVERY_PINNING_REQUIRED")
    host_action = function_source(host, "Invoke-CFA1HostAction")
    if not _ordered(host_action, r"CFA1_HOST_OPERATION_HASH", r"CFA1_HOST_PAYLOAD_HASH",
                    r"CFA1_HOST_REHEARSAL_NOT_ACCEPTED", r"Assert-CFA1HostExactVm\s+'Off'",
                    r"VmStartAttempted=\$true", r"Start-VM\s+-VM", r"New-PSSession\s+-VMId",
                    r"BeforeExported=\$true", r"\$tag\+'-request.json'", r"MutationPossible=\$true",
                    r"NativeRequested=\(\$operation.Mode\s*-ceq\s*'Execute'\)", r"CoordinatorLaunchAttempted=\$true", r"\$launch=Invoke-CFA1HostBoundedCommand"):
        findings.append("HOST_PIN_EXPORT_AND_TRACK_BEFORE_GUEST_LAUNCH_REQUIRED")
    host_admission = function_source(host, "Assert-CFA1HostExperimentEvidence")
    _require(findings, host_action + host_admission, (
        re.escape(GUEST_ID), r"AutomaticRetry\s*-ne\s*\$false", r"ProductionAuthorized\s*-ne\s*\$false",
        r"CFA1_HOST_INPUT_REPARSE", r"CFA1_HOST_FROZEN_RECEIPT_HASH", r"CFA1_HOST_REHEARSAL_PREREQUISITE_HASH",
        r"CFA1_HOST_WATCHDOG_POLICY_CLAIMS", r"CFA1_HOST_REHEARSAL_NOT_ESTABLISHED",
        r"CoordinatorExitCode\s*-ne\s*73", r"Reason\s*-cne\s*'ParentExited'",
        r"CFA1_HOST_GUEST_RESULT_BINDING", r"CFA1_HOST_GUEST_RESULT_REQUIRES_REVIEW",
        r"Invoke-CFA1HostRecoveryBeforeOff\s+\$state\s+\$actions",
        r"CFA1_HOST_OPERATION_REQUIRES_REVIEW", r"AutomaticRetry=\$false",
    ), "HOST_ACTION_STRICT_ADMISSION_AND_RECOVERY_REQUIRED")
    _require(findings, host_restore, (
        r"CoordinatorLaunchAttempted", r"CoordinatorCompletionVerified", r"WatchdogCompletionVerified",
        r"CFA1_HOST_COORDINATOR_COMPLETION_UNKNOWN", r"CFA1_HOST_WATCHDOG_COMPLETION_UNKNOWN",
        r"PolicyObservedOriginal=Test-CFA1HostPolicyRestored",
        r"CFA1_HOST_COORDINATOR_OR_WATCHDOG_MAY_STILL_ARM",
    ), "HOST_SETTLED_WRITERS_BEFORE_RESTORED_REQUIRED")
    _require(findings, function_source(host, "Invoke-CFA1HostBoundedCommand"), (
        r"Invoke-Command[^\r\n]*-AsJob", r"Wait-Job[^\r\n]*-Timeout\s+\$TimeoutSeconds",
        r"CFA1_HOST_REMOTE_SOFTWARE_WAIT_TIMEOUT", r"Receive-Job", r"REMOTE_JOB_RELEASE",
    ), "HOST_BOUNDED_REMOTE_WAIT_REQUIRED")
    _require(findings, host_admission, (
        r"CFA1_HOST_COORDINATOR_EXIT_TYPE", r"CoordinatorExitCode\s*-ne\s*73", r"CoordinatorExitCode\s*-ne\s*0",
        r"CFA1_HOST_NATIVE_COMPLETION_BINDING", r"CFA1_HOST_GUEST_RESULT_DISPOSITION",
        r"CFA1_HOST_RUNNER_ERROR", r"CFA1_HOST_GUEST_BROAD_CLAIM",
    ), "HOST_STRICT_EXECUTE_AND_REHEARSAL_RECEIPTS_REQUIRED")
    return tuple(findings)


def audit_sources(sources: Mapping[str, bytes]) -> tuple[str, ...]:
    return audit_frozen(sources) + audit_scripts(sources)


def read_sources(root: Path = ROOT) -> dict[str, bytes]:
    sources = {}
    for name in (*FROZEN_SHA256, *NEW_SCRIPTS):
        path = root / name
        if path.is_file() and not path.is_symlink():
            sources[name] = path.read_bytes()
    return sources


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    findings = audit_sources(read_sources(args.root))
    print(json.dumps({
        "schema": "CNG_CONNECTION_FAILURE_AUDIT_V1_STATIC_SCOPE_V1",
        "passed": not findings, "findings": list(findings),
        "scope": "SOURCE_BYTES_AND_STRUCTURAL_CONTRACTS_ONLY",
        "policy_write_scope": "GUEST_CONNECTION_FAILURE_PRESERVE_SUCCESS_COUNT1",
        "packet_drop_write_allowed": False, "host_audit_write_allowed": False,
        "host_network_or_clash_mutation_allowed": False,
        "actual_restore_rehearsal_proved": False, "actual_traffic_proved": False,
        "independent_5157_attribution_proved": False,
        "process_identity_proved": False, "strict_verdict_changed": False,
        "os_hard_deadline_proved": False, "production_authorized": False,
        "main_merge_authorized": False,
    }, sort_keys=True))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
