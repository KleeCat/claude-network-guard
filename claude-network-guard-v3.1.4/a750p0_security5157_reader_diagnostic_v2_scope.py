"""File-only source gate for the independent fixed-window Security5157 V2 reader.

This gate binds reviewed bytes and selected structural contracts. It never
imports PowerShell, queries events or a VM, handles credentials, changes policy,
or dispatches an operation. A pass supplies no historical event, recovery,
identity, no-block, native deadline, or production proof.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import stat
from typing import Mapping

ROOT = Path(__file__).absolute().parent
GUEST = "wfp_lab/A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-GUEST.ps1"
HOST = "wfp_lab/A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-HOST.ps1"
EVIDENCE = "a750p0_security5157_reader_diagnostic_v2_evidence.py"
SCOPE = "a750p0_security5157_reader_diagnostic_v2_scope.py"
TEST_SCOPE = "test_a750p0_security5157_reader_diagnostic_v2_scope.py"
TEST_GUEST = "test_a750p0_security5157_reader_diagnostic_v2_guest.ps1"
TEST_HOST = "test_a750p0_security5157_reader_diagnostic_v2_host.ps1"
TEST_HOST_ACTION = "test_a750p0_security5157_reader_diagnostic_v2_host_action.ps1"
TEST_EVIDENCE = "test_a750p0_security5157_reader_diagnostic_v2_evidence.py"

# Literal pins bind the previous runtime and source-gate closure without
# importing its modules or allowing their dictionaries to redefine authority.
FROZEN_SHA256 = {'a732_wfp_guest_approval_manifest.json': '2A870581C44C2C86ACE1318EFF9B5E72CBC7F8147097719A1CADA1DCEA28ED34',
 'a750p0_connection_failure_audit_v1_scope.py': '7381966DAE56F7966C37B8F45B58611D3B353FDA9BA6909F1B729F861A3D6BC7',
 'a750p0_diagnostic_experiment.hpp': '3D1F94A7C1E519638F2866B6C64A1D52F84E21F914DE667B4AA4209F7535C82B',
 'a750p0_diagnostic_source_review.json': '8EC9A7578CB9645FEE57FCC45E9C94A87F807B087C097D437E7823CBE58D1223',
 'a750p0_diagnostic_v4_compile_review.py': 'D8C4BFC6EDBA1869413AD5D2D7869774E4D0D4F83B7A9730FB3453DD5B969B6A',
 'a750p0_endpoint_drain.hpp': '0D8C3020DAA8A939C11DF138050B5CE7BB816780A664FE28480D3681C5DD798E',
 'a750p0_endpoint_snapshot_v1.hpp': 'CDE21C7860107ED97DC2969EE71E83426EA254FF212FE7A0763A572A2E48E19B',
 'a750p0_endpoint_snapshot_v1_windows.hpp': '63BD42E4ACF2175C83CC94CD2222C2978984CF27754FA0C3F4C74C3982FC3B75',
 'a750p0_event_attribution.hpp': 'EDD3440ACB7D5A11044F86BAAAD0077FE5511889A75FAD63E02C61776F3945C5',
 'a750p0_event_attribution_windows.hpp': '8C2E0E6A833B06FAEF394341269C1B5F42706EDD86FECC0B20EC5281A2075483',
 'a750p0_matrix.hpp': '4FC07B9D4039A1250E2123D85B9BAE027C320643A0A49CD9D2F5D1E739786D32',
 'a750p0_owned_listener_windows.hpp': '8B949E7E174DBBAB6F3E5EDD69F799AEA80C9408DCC0774024CAB4E2DD1F0DB2',
 'a750p0_probe_diagnostics_v2.hpp': 'B68B8F4D1116C41F76404C3DB85572C03DC4A72D4947FDC16665FA28030701FB',
 'a750p0_security5157_correlation.py': 'BE6C00C9E49185E6ABDB141322EF407DC552742212DA62B78C0F3BE455DF2FE7',
 'a750p0_shared_core_manifest.json': '8B009503F8346547BC8B563B5F8D7B1419FEA3A0925E7D4F783EA23363281F79',
 'a750p0_sixkey_recovery.hpp': 'A9508D0D72AA0D1BB89FCC32D5D5692A606A8F7A896A543F9F92D2C199C8AE6A',
 'a750p0_sixkey_recovery_windows.hpp': '64F613B49200C3BA747C62C4D955871038F69C8C4F32698A780E224CA21C5C83',
 'a750p0_source_only_listener_health_oracle.py': '2E87DD4ED42A1DDDDC6FF63170557887AF346DA70185BCBA2A75CF3AF3BF3573',
 'a750p0_source_only_probe_output_oracle.py': 'F010ECFE33246EBAE33AFC79536BA9A37BBFF61B264CE2FAC60E08853A203FD6',
 'a750p0_supervised_worker_windows.hpp': 'D7D474DE74A512DAFDCB7498AB2556723FED1428E8442F92504730C608A1C475',
 'a750p0_tcp_tuple_audit_v1_scope.py': '985E77C5090660EB3DC0482C0F62ECA0ED204CCA1C84E167AA7BA6E686E79795',
 'a750p0g4_proposed_audit_change_scope.json': 'C23345B3B8708B371F83ADD54490CFE2285AE3246B134F8FCCEE56B3D3694BEB',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-GUEST.ps1': '1EE3FCFFB8F5BFE3FD75253D06CB839DF8A18A598F6428A8C3929A977E96BDF3',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-HOST.ps1': 'A668660D770C906EE8AB09125D12565E7F9BE8F69D636430BB0EECE8C67A634D',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1': 'F98AE1786C4563023DD26CB4959DD1525363ACA535A421B3CCFE22273B696D97',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1': '7834BC182E2FDF162566F8223466DC436C7E5B73A9DA2E411D522A9090B3BEF5',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-WATCHDOG.ps1': 'E9605F353F6E154E774026A550A0EEE9868C613D4479AF150FE8C20E7BB2699E',
 'wfp_lab/A750P0-DIAGNOSTIC-GUEST-BUILD.ps1': '41B50D685BCBA64CB2B039140D9395E940EA34D1308BA518CEFDE8C706B86568',
 'wfp_lab/A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1': 'CE39C36D19855F9D85665CCBA215C6E04EBA1DBD3AC876F7C6891532E32DF79C',
 'wfp_lab/A750P0-DIAGNOSTIC-V4-GUEST.ps1': 'D3C0CC9C4844EE6A52D9AB89EEA50991276E809CB983D3019808F46C3263F643',
 'wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-GUEST.ps1': '3C0D8B3806738BF80EF61EA868275024E230B7DD55518458DD5B2EF1C541E175',
 'wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-HOST.ps1': 'E6E1B186D66E92CFBC106C8C015405F7BA97EE8C4A750851C98395DEBE4860AE',
 'wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-WATCHDOG.ps1': '1B7B3BD04237663113E39CB7C08FC02890B438C4F9A6EAFEC9ED2A8DF6568D6F',
 'wfp_lab/A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1': '848EEDDE13FD1EF6ADC26AA5A64FDC9E0D3A36BBC576CD5BEA3724D8308F7131',
 'wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp': 'D0A3E4522C8212E863B2F9A75386BBD09A8A81D9C160DDCC83DF1A7569E75DAA'}
REVIEWED_SOURCE_SHA256 = {
    GUEST: "8589DC80DA007F625C46B5EAD9FFB8F5C85601A80FBA7777191D86B51EA2AD9E",
    HOST: "E0377C7ABB02C9DB51C4E59D0ADD13BA37D462F4942F37F7961A35D3EC28385A",
    EVIDENCE: "FD6CF44ADF75741EEC67866A2B087595EF6CC74DFF61D7EFABCCD79D5F29E3CB",
}
REVIEWED_TEST_SHA256 = {
    TEST_GUEST: "5DDAFA2F86C3C3AC3644CA292D64ECB910243E74B4827C7164DBA483CF0A1C5D",
    TEST_HOST: "9214D43E66AB99EB5481C8089FDF4D810CB55B49B0D01A198A707C396E875B8E",
    TEST_HOST_ACTION: "8D5D44E440922CB9DD7D400E9780F6AD1115B37B3BB15BCF1739A2204458953A",
    TEST_EVIDENCE: "9FA3A21F561945777CCC9A0B62A4C970F7B7E56359E16AC9EFDBC927CBF95754",
}
REVIEWED_SCRIPT_SHA256 = {name: REVIEWED_SOURCE_SHA256[name] for name in (GUEST, HOST)}
SOURCE_NAMES = tuple(sorted({*FROZEN_SHA256, *REVIEWED_SOURCE_SHA256,
                            *REVIEWED_TEST_SHA256, SCOPE, TEST_SCOPE}))
MAX_SOURCE_BYTES = 2 * 1024 * 1024
FALSE_CLAIMS = (
    "IndependentGuestIdentityProved", "ProcessIdentityProved", "NoBlockProved",
    "ProductionAuthorized", "HardDeadline", "HardDeadlineProved",
    "OsHardDeadlineProved", "StrictVerdictChanged", "MainMergeAuthorized",
    "UniversalProcessSurvivalProven", "ProductionReady", "HostAuditChanged",
    "HostNetworkChanged", "HostClashChanged", "ClashChanged",
)
FORBIDDEN = {
    "AUDIT_POLICY_WRITE": re.compile(
        r"\bauditpol(?:\.exe)?\b|AuditSetPerUserPolicy|AuditSetGlobalSacl|"
        r"AuditSetSecurity|LsaSetInformationPolicy|secedit(?:\.exe)?", re.I),
    "SECURITY_LOG_CLEAR": re.compile(
        r"Clear-EventLog|EvtClearLog|wevtutil(?:\.exe)?\s+(?:cl|clear-log)|\.ClearLog\s*\(", re.I),
    "NETWORK_OR_PROXY_MUTATION": re.compile(
        r"(?:Set|New|Remove|Enable|Disable)-(?:NetAdapter|NetIPAddress|NetRoute|NetFirewall\w*|NetIPInterface|DnsClientServerAddress)|"
        r"(?:Add|Remove|Connect|Disconnect|Set)-VMNetworkAdapter|(?:New|Set|Remove)-VMSwitch|"
        r"netsh\s+(?:advfirewall|interface|winhttp)|(?:Restart|Stop|Start)-Service[^\r\n]*(?:clash|mihomo)|"
        r"(?:Set|New|Remove)-ItemProperty[^\r\n]*(?:Internet Settings|ProxyServer|ProxyEnable)|"
        r"(?:Set|Add|Clear)-Content[^\r\n]*(?:clash|mihomo|verge)|"
        r"(?:WriteAllText|WriteAllBytes)\s*\([^\r\n]*(?:clash|mihomo|verge)", re.I),
    "RAW_SECURITY_LOG_EXPORT": re.compile(
        r"wevtutil(?:\.exe)?\s+(?:epl|export-log)\s+[\"']?Security|EvtExportLog", re.I),
    "DYNAMIC_COMMAND_EVALUATION": re.compile(r"\b(?:Invoke-Expression|iex)\b", re.I),
    "AUDIT_OR_WFP_WRITE": re.compile(
        r"AuditSet\w*\s*\(|\bSet-CFA1ConnectionPolicy\b|\bRestore-CFA1ConnectionPolicy\b|"
        r"\bFwpm\w*\s*\(|--lab-apply\b", re.I),
    "LEGACY_READER_OR_CORRELATOR": re.compile(
        r"CNG_A750P0_EXISTING_SECURITY5157_V1|\bInvoke-ExistingSecurity5157Read\b|"
        r"\ba750p0_security5157_correlation\b|\bInvoke-DiagnosticV4Guest\b", re.I),
    "REQUEST_COMMAND_DISPATCH": re.compile(
        r"&\s*\$(?:Request|Operation)\.(?:Command|Script|EntryPoint)\b|"
        r"ScriptBlock\]::Create\s*\(\s*\$(?:Request|Operation)\.(?:Command|Script)\b", re.I),
}


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def _executable_text(source):
    """Conservative text selection; exact pins bind independently read bytes."""
    source = re.sub(r"(?s)<#.*?#>", "", source)
    return "\n".join(line for line in source.splitlines()
                     if not re.match(r"^\s*(?:#|//)", line))


def _function_source(source, name):
    entries = list(re.finditer(r"(?im)^function\s+([\w-]+)\b", source))
    for index, entry in enumerate(entries):
        if entry.group(1).lower() == name.lower():
            end = entries[index + 1].start() if index + 1 < len(entries) else len(source)
            return source[entry.start():end]
    return ""


def _ordered(source, *patterns):
    cursor = 0
    for pattern in patterns:
        match = re.search(pattern, source[cursor:], re.I | re.S)
        if match is None:
            return False
        cursor += match.end()
    return True


def _require(findings, source, patterns, label):
    if any(re.search(pattern, source, re.S) is None for pattern in patterns):
        findings.append(label)


def _python_function(tree, name):
    return next((node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name), None)


def _audit_python(raw, findings):
    try:
        source = raw.decode("utf-8")
        tree = ast.parse(source)
    except (SyntaxError, UnicodeError):
        findings.append("EVIDENCE_PYTHON_SYNTAX")
        return
    forbidden_imports = {"subprocess", "socket", "ctypes", "win32evtlog", "win32com",
                         "urllib", "http", "requests", "a750p0_security5157_correlation"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            modules = [node.module or ""]
        else:
            modules = []
        if any(module.split(".")[0] in forbidden_imports for module in modules):
            findings.append("EVIDENCE_LIVE_API_OR_V1_IMPORT")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {
                "eval", "exec", "compile", "__import__"}:
            findings.append("EVIDENCE_DYNAMIC_EVALUATION")
    diag = _python_function(tree, "_diagnostic")
    diag_text = ast.get_source_segment(source, diag) if diag is not None else ""
    _require(findings, diag_text, (
        r'attempts == len\(d\["Records"\]\) \+ 1',
        r'if complete:', r'phase_names == expected',
        r'\["Read", "ToXml", "Capture", "Save", "DisposeRecord"\] \* len\(d\["Records"\]\)',
        r'expected \+= \["Read", "DisposeReader"\]',
        r'exact\(d\["Complete"\], complete,',
    ), "EVIDENCE_COMPLETE_TRACE_RECORD_BINDING")
    validate = _python_function(tree, "validate_export")
    validate_text = ast.get_source_segment(source, validate) if validate is not None else ""
    _require(findings, validate_text, (
        r'fixed_object\(metadata\["Window"\], WINDOW,',
        r'fixed_object\(metadata\["Provenance"\], PROVENANCE,',
        r'core_complete = metadata\["Diagnostic"\]\["Complete"\] and post_guard and source_unchanged',
        r'complete = core_complete and final_elapsed < 3000',
        r'exact\(final\["ReaderCompleteAfterExport"\], complete,',
        r'Availability="Available" if complete else "Unavailable"',
        r'"LATER_WINDOW_EXHAUSTED_EMPTY" if not events else "LATER_WINDOW_COMPLETE"',
    ), "EVIDENCE_FINALIZATION_AND_INCOMPLETE_BOUNDARY")
    materialize = _python_function(tree, "materialize_export")
    materialize_text = ast.get_source_segment(source, materialize) if materialize is not None else ""
    if not _ordered(materialize_text, r"result = validate_export", r"_no_reparse\(destination\)",
                        r"destination.mkdir", r"os.O_EXCL", r"stream.flush", r"os.fsync", r"path.read_bytes"):
        findings.append("EVIDENCE_VALIDATE_BEFORE_CREATE_AND_READBACK")
    _require(findings, source, (
        r'object_pairs_hook=_pairs', r'parse_constant=_reject_constant',
        r'ProcessIdSource="EventData.ProcessID"', r'SystemExecutionProcessID=system_pid',
        r'"XML DTD/entity prohibited"', r'"record byte descriptor"', r'"noncanonical Base64"',
    ), "EVIDENCE_STRICT_BYTES_XML_AND_PID_SEPARATION")


def _audit_guest(source, findings):
    entry = _function_source(source, "Invoke-CngS5157V2Operation")
    core = _function_source(source, "Invoke-CngS5157V2Core")
    backend = _function_source(source, "New-CngS5157V2WindowsBackend")
    envelope = _function_source(source, "New-CngS5157V2Envelope")
    if re.search(r"\bSet-ExecutionPolicy\b|PSExecutionPolicyPreference\s*=", source, re.I):
        findings.append("GUEST_EXECUTION_POLICY_WRITE")
    if not _ordered(entry, r"ConvertFrom-CngS5157V2Request", r"ScriptBlock.File",
                        r"V2_SOURCE_HASH", r"Get-CngS5157V2GuestFacts", r"Assert-CngS5157V2GuestFacts",
                        r"CreateDirectory", r"New-CngS5157V2WindowsBackend", r"Invoke-CngS5157V2Core",
                        r"V2_SOURCE_CHANGED", r"New-CngS5157V2Envelope"):
        findings.append("GUEST_FIXED_ENTRY_SOURCE_GUARD_ORDER")
    if len(re.findall(r"New-Object\s+Diagnostics.Eventing.Reader.EventLogReader\s*\(", backend)) != 1:
        findings.append("GUEST_SINGLE_READER_CONSTRUCTION")
    if len(re.findall(r"\.ReadEvent\s*\(", backend)) != 1 or re.search(r"\$Reader\.BatchSize\s*=(?!=)", backend, re.I):
        findings.append("GUEST_READ_OR_BATCH_SCOPE_CHANGED")
    _require(findings, backend, (
        r"Get-PSCallStack", r"Invoke-CngS5157V2Operation", r"ReverseDirection=\$false",
        r"TolerateQueryErrors=\$false", r"ReadEvent\(\[TimeSpan\]::FromMilliseconds\(\$TimeoutMs\)\)",
    ), "GUEST_FIXED_WINDOWS_BACKEND")
    _require(findings, core, (
        r"PerCallMaxMs=2000;TotalBudgetMs=3000", r"MaxAttempts=64;MaxRecords=64",
        r"\[Math\]::Min\(2000,\$remaining\)", r"\$r.ReadAttempts\+\+",
        r"if\(\$null -eq \$record\)\{if\(-not \$r.TotalBudgetExceeded\)\{\$r.Exhausted=\$true\};break\}",
        r"\$r.ReadExceptionObserved=\$true", r"DisposeRecord", r"DisposeReader",
        r"\$r.Complete=.*?\$r.Exhausted.*?-not \$r.TotalBudgetExceeded.*?\$cleanup.Count -eq 0",
    ), "GUEST_SOFT_BUDGET_ERROR_AND_COMPLETION_CONTRACT")
    if not _ordered(envelope, r"metadata.json", r"V2_EXPORT_READBACK", r"ToBase64String",
                        r"\$body=", r"\$now=& \$Backend.Now", r"ObservedElapsedMs", r"Finalization"):
        findings.append("GUEST_SAVED_BYTES_FINALIZATION_ORDER")
    _require(findings, source, (
        r"134383241287479678", r"134383241289915855",
        r"2026-11-05T03:48:48.7479678Z", r"2026-11-05T03:48:48.9915855Z",
        r"CNG_SECURITY5157_READER_REQUEST_V2", r"READ_EXACT_037_WINDOW_ONCE",
        r"CNG_SECURITY5157_READER_DIAGNOSTIC_V2", r"CNG_SECURITY5157_READER_EXPORT_V2",
        r"FileMode\]::CreateNew", r"V2_DISK_READBACK", r"V2_REQUEST_DUPLICATE",
        r"InvocationName -cne '\.'", r"if\(\$ExecuteFixedOperation\)\{Invoke-CngS5157V2Operation",
    ), "GUEST_CLOSED_REQUEST_EXPORT_AND_INERT_ENTRY")


def _audit_host(source, findings):
    entry = _function_source(source, "Invoke-CngS5157V2Host")
    backend = _function_source(source, "New-CngS5157V2HostWindowsBackend")
    manifests = _function_source(source, "Open-CngS5157V2HostManifests")
    operation = _function_source(source, "Assert-CngS5157V2HostOperation")
    memory = _function_source(source, "Assert-CngS5157V2HostMemory")
    exact_vm = _function_source(source, "Assert-CngS5157V2HostExactVm")
    policy = _function_source(source, "Invoke-CngS5157V2HostPolicyTransaction")
    wrapper = _function_source(source, "Get-CngS5157V2HostGuestDispatchScript")
    metadata = _function_source(source, "Assert-CngS5157V2HostMetadata")
    envelope = _function_source(source, "Read-CngS5157V2HostEnvelope")
    pin = _function_source(source, "Open-CngS5157V2HostPin")
    descriptor = _function_source(source, "Assert-CngS5157V2HostDescriptor")
    if not _ordered(entry, r"if\(-not \$ExecuteFixedOperation\)\{return\}",
                        r"Open-CngS5157V2HostPin \$opDescriptor", r"Assert-CngS5157V2HostOperation",
                        r"Open-CngS5157V2HostPin \$operation\[\$key\]", r"Open-CngS5157V2HostManifests",
                        r"Assert-CngS5157V2HostRequest", r"Assert-CngS5157V2HostPins",
                        r"New-CngS5157V2HostWindowsBackend", r"\$Backend.Guard 'Off'",
                        r"Assert-CngS5157V2HostMemory \$before", r"\$Backend.FreeKiB",
                        r"\$Backend.SetStartup 2147483648L", r"Assert-CngS5157V2HostMemory \$during 2147483648L",
                        r"Assert-CngS5157V2HostPins", r"\$Backend.Start", r"\$Backend.Dispatch"):
        findings.append("HOST_PIN_AND_GUARD_BEFORE_OS_ACTION")
    _require(findings, operation, (
        r"ScriptBlock.File", r"S5157_HOST_SOURCE_PATH_BINDING", r"S5157_HOST_OPERATION_DUPLICATE_PATH",
        r"AutomaticRetry \$false", r"NoProduction \$true", r"NoHostAuditNetworkClashChange \$true",
    ), "HOST_CLOSED_OPERATION_SOURCE_BINDING")
    _require(findings, pin, (
        r"Assert-CngS5157V2HostNoReparse \$Descriptor.Path",
        r"FileMode\]::Open,\[IO.FileAccess\]::Read,\[IO.FileShare\]::Read\b",
        r"S5157_HOST_PIN_LENGTH", r"S5157_HOST_PIN_HASH",
    ), "HOST_READ_ONLY_SOURCE_PINS")
    if ("$minimum=if($AllowEmpty){0}else{1}" not in descriptor or
            manifests.count("-AllowEmpty:($kind -ceq 'HistoryManifest')") != 2 or
            "S5157_HOST_SOURCE_MANIFEST_BINDING" not in manifests):
        findings.append("HOST_EMPTY_HISTORY_ONLY_AND_MANIFEST_BINDING")
    _require(findings, exact_vm, (
        r"4fd64c9b-5e10-401a-a834-d3996200e315", r"842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx",
        r"b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f", r"ab477f2d-9128-49e1-925b-4986a78e5d5b",
        r"\$adapters.Count -ne 0", r"\$oldConnected.Count -ne 0", r"\$old.State -cne 'Off'",
        r"\$dvd.Count -ne 1", r"\$snapshots.Count -ne 1",
    ), "HOST_EXACT_VM_ISOLATION")
    _require(findings, memory, (
        r"Startup=4294967296L", r"Minimum=536870912L", r"Maximum=1099511627776L",
        r"Buffer=20;Priority=50", r"DynamicMemoryEnabled \$false", r"Test-CngS5157V2HostInteger",
    ), "HOST_STRICT_SIX_FIELD_MEMORY")
    if not _ordered(entry, r"S5157_HOST_MEMORY_REQUIRES_CONFIRMED_OFF", r"\$Backend.Guard 'Off'",
                        r"\$Backend.SetStartup \(\[long\]\$before.Startup\)",
                        r"Assert-CngS5157V2HostMemory \$after", r"Startup','Minimum','Maximum','DynamicMemoryEnabled','Buffer','Priority'",
                        r"\$memoryRestored=\$true"):
        findings.append("HOST_OFF_BEFORE_SIX_FIELD_MEMORY_RESTORE")
    if (len(re.findall(r"\bInvoke-Command\b", backend)) != 1 or
            re.search(r"\bNew-PSSession\b|Start-Sleep", backend, re.I) or
            not re.search(r"Invoke-Command -VMId .*? -Credential \$Credential -AsJob", backend) or
            not _ordered(backend, r"Start-VM", r"Wait-VM .*?-For Heartbeat -Timeout 60",
                         r"Wait-Job -Job \$job -Timeout 30", r"\$job.State -cne 'Completed'",
                         r"Receive-Job", r"EXPECTED_ONE_DISPATCH_JSON_STRING", r"return \$dispatch")):
        findings.append("HOST_SINGLE_DISPATCH_AND_SOFTWARE_WAITS")
    for name, timeout in (("NormalOff", 45), ("EmergencyOff", 15)):
        callback = re.search(r"(?ms)^\s*" + name + r"=\{(.*?)\}\s*\.GetNewClosure\(\)", backend)
        body = callback.group(1) if callback else ""
        if not _ordered(body, r"Stop-VM", r"Wait-Job -Job \$job -Timeout " + str(timeout),
                            r"\$job.State -cne 'Completed'", r"\$job.JobStateInfo.Reason",
                            r"JOB_REASON_UNAVAILABLE", r"NONCOMPLETED", r"Receive-Job", r"Remove-Job"):
            findings.append("HOST_SHUTDOWN_TERMINAL_STATE_AND_REASON:" + name)
    outside_wrapper = source.replace(wrapper, "", 1)
    if (re.search(r"\bSet-ExecutionPolicy\b|SetEnvironmentVariable\('PSExecutionPolicyPreference'", outside_wrapper, re.I) or
            not re.search(r"Set-ExecutionPolicy -Scope Process -ExecutionPolicy \$Value", wrapper) or
            re.search(r"Set-ExecutionPolicy[^\r\n]*(?:MachinePolicy|UserPolicy|CurrentUser|LocalMachine)", wrapper)):
        findings.append("HOST_POLICY_WRITE_RESTRICTED_TO_GUEST_PROCESS")
    if not _ordered(policy, r"\$Backend.Observe", r"GUEST_MANAGED_EXECUTION_POLICY_REQUIRES_REVIEW",
                        r"\$Backend.SetProcess 'Bypass'", r"\$Backend.Execute", r"finally",
                        r"\$Backend.SetProcess \$before.Process", r"\$Backend.SetEnvironment \$before.Environment",
                        r"\$Backend.Observe", r"MachinePolicy','UserPolicy','CurrentUser','LocalMachine'",
                        r"GUEST_PERSISTENT_POLICY_CHANGED"):
        findings.append("HOST_GUEST_POLICY_TRANSACTION_RESTORE")
    if not _ordered(wrapper, r"S5157_GUEST_DISPATCH_TOKEN", r"S5157_GUEST_DISPATCH_FACTS",
                        r"S5157_GUEST_UPLOAD_BYTES", r"Write-DispatchBytes \$sourcePath",
                        r"\$sourcePin=", r"\$requestPin=", r"& \$sourcePath -ExecuteFixedOperation",
                        r"ScriptBlock\]::Create\(\$PolicyFunctionText\)", r"S5157_GUEST_SOURCE_CHANGED", r"finally"):
        findings.append("HOST_ORIGINAL_GUEST_ENTRY_SOURCE_AND_POLICY_BINDING")
    if not _ordered(entry, r"\$Backend.Dispatch", r"-raw-dispatch-returned.json", r"\$dispatchRaw",
                        r"ConvertFrom-CngS5157V2HostJson \$dispatchRaw", r"-raw-returned.json",
                        r"Write-CngS5157V2HostNewBytes \$rawPath \$raw", r"\$policy=",
                        r"Assert-CngS5157V2HostPolicy", r"Read-CngS5157V2HostEnvelope",
                        r"FileMode\]::CreateNew", r"CreateDirectory\(\$destination\)"):
        findings.append("HOST_RAW_TRANSPORT_BEFORE_PARSE_AND_MATERIALIZE")
    _require(findings, metadata, (
        r"\$d.ReadAttempts -ne \$d.Records.Count\+1", r"\$Files.Count -ne \$d.Records.Count\+1",
        r"\$trace=@\('Create','BatchSize'\)", r"\$trace\+=@\('Read','ToXml','Capture','Save','DisposeRecord'\)",
        r"\$trace\+=@\('Read','DisposeReader'\)", r"\$d.Phases\[\$n\].Phase -cne \$trace\[\$n\]",
        r"\[Math\]::Min\(2000,\(3000-\$phase.BeforeMs\)\)",
    ), "HOST_COMPLETE_TRACE_SAVED_RECORD_BINDING")
    _require(findings, envelope, (
        r"FromBase64String", r"ToBase64String\(\$bytes\) -cne \$file.Base64",
        r"FINALIZATION_BUDGET", r"\$metadata.Diagnostic.Complete -and \$final.ObservedElapsedMs -lt 3000",
        r"FINALIZATION_HARD_DEADLINE",
    ), "HOST_SAVED_BYTES_AND_EXPORT_BUDGET_BINDING")
    if not _ordered(entry, r"NORMAL_VM_OFF", r"EMERGENCY_VM_OFF", r"MEMORY_RESTORE:", r"JOB_CLEANUP:",
                        r"Assert-CngS5157V2HostPins", r"\$pin.Stream.Dispose", r"\$recorded=", r"\$complete=", r"-finished.json"):
        findings.append("HOST_RECOVERY_AND_PIN_RELEASE_BEFORE_ACCEPTANCE")
    _require(findings, entry, (
        r"\$recorded=\(\$null -eq \$primary -and \$cleanup.Count -eq 0 -and \$offConfirmed -and \$memoryRestored -and \$closureUnchanged",
        r"\$export.PostGuestGuardPassed -and \$export.GuestSourceUnchanged -and -not \$emergency",
        r"\$complete=\(\$recorded -and \$export.GuestReaderComplete -and \$export.Finalization.ReaderCompleteAfterExport",
        r"\$availability=if\(\$complete\)\{'Available'\}else\{'Unavailable'\}",
    ), "HOST_CLEANUP_SOURCE_GUARD_AND_FINALIZATION_OVERRIDE")


def audit(sources: Mapping[str, bytes]) -> tuple[str, ...]:
    findings = []
    for name in SOURCE_NAMES:
        if type(sources.get(name)) is not bytes:
            findings.append("SOURCE_MISSING:" + name)
        elif not 1 <= len(sources[name]) <= MAX_SOURCE_BYTES:
            findings.append("SOURCE_SIZE:" + name)
    for name, expected in FROZEN_SHA256.items():
        if type(sources.get(name)) is not bytes or digest(sources[name]) != expected:
            findings.append("FROZEN_SOURCE_CHANGED:" + name)
    for name, expected in {**REVIEWED_SOURCE_SHA256, **REVIEWED_TEST_SHA256}.items():
        if type(sources.get(name)) is not bytes or digest(sources[name]) != expected:
            findings.append("UNREVIEWED_SOURCE_BYTES:" + name)
    text = {}
    for name in REVIEWED_SOURCE_SHA256:
        raw = sources.get(name)
        if type(raw) is not bytes:
            continue
        try:
            text[name] = _executable_text(raw.decode("utf-8-sig"))
        except UnicodeError:
            findings.append("SOURCE_ENCODING:" + name)
            continue
        for label, pattern in FORBIDDEN.items():
            if pattern.search(text[name]):
                findings.append(label + ":" + name)
        for claim in FALSE_CLAIMS:
            if re.search(r"\b" + claim + r"[\"\']?\s*[:=]\s*(?:\$?true|1)\b", text[name], re.I):
                findings.append("BROAD_CLAIM_TRUE:" + claim + ":" + name)
    if GUEST in text:
        _audit_guest(text[GUEST], findings)
    if HOST in text:
        _audit_host(text[HOST], findings)
    if type(sources.get(EVIDENCE)) is bytes:
        _audit_python(sources[EVIDENCE], findings)
    return tuple(dict.fromkeys(findings))


def load(root=ROOT):
    root = Path(root).absolute()
    result = {}
    for name in SOURCE_NAMES:
        path = root / name
        try:
            for item in (path, *path.parents):
                info = item.lstat()
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                    raise ValueError("reparse source")
            if path.is_file() and path.stat().st_size <= MAX_SOURCE_BYTES:
                result[name] = path.read_bytes()
        except (FileNotFoundError, ValueError):
            continue
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-source", action="store_true")
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    findings = audit(load(args.root)) if args.check_source else ()
    print(json.dumps({
        "schema": "CNG_SECURITY5157_READER_V2_SOURCE_SCOPE_V1",
        "checked": args.check_source, "passed": args.check_source and not findings,
        "findings": findings, "scope": "SOURCE_BYTES_AND_SELECTED_STRUCTURAL_CONTRACTS_ONLY",
        "actual_historical_read_proved": False, "actual_guest_export_proved": False,
        "actual_host_recovery_proved": False, "independent_guest_identity_proved": False,
        "process_identity_proved": False, "no_block_proved": False,
        "os_hard_deadline_proved": False, "production_authorized": False,
        "strict_verdict_changed": False, "main_merge_authorized": False,
    }, sort_keys=True))
    return int(bool(findings))


if __name__ == "__main__":
    raise SystemExit(main())
