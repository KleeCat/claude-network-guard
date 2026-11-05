"""Read-only closed source gate for the additive TCP tuple audit adapter.

No VM, policy, process, network, credential or event API is called. Passing this
source gate supplies no actual restoration, traffic, attribution or production
proof. The old CFA1/V4 files and every historical verdict remain frozen.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
from typing import Mapping
import a750p0_connection_failure_audit_v1_scope as cfa

ROOT = Path(__file__).resolve().parent
PREFIX = 'wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-'
WATCHDOG, GUEST, HOST = (PREFIX + x + '.ps1' for x in ('WATCHDOG', 'GUEST', 'HOST'))
DRIVER = 'wfp_lab/A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1'
NEW_SCRIPTS = (WATCHDOG, GUEST, HOST, DRIVER)
FROZEN_SHA256 = {**cfa.FROZEN_SHA256, **cfa.REVIEWED_SCRIPT_SHA256}
REVIEWED_SCRIPT_SHA256 = {'wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-WATCHDOG.ps1': '1B7B3BD04237663113E39CB7C08FC02890B438C4F9A6EAFEC9ED2A8DF6568D6F', 'wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-GUEST.ps1': '3C0D8B3806738BF80EF61EA868275024E230B7DD55518458DD5B2EF1C541E175', 'wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-HOST.ps1': 'E6E1B186D66E92CFBC106C8C015405F7BA97EE8C4A750851C98395DEBE4860AE', 'wfp_lab/A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1': '848EEDDE13FD1EF6ADC26AA5A64FDC9E0D3A36BBC576CD5BEA3724D8308F7131'}


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def legacy_entry_transform(source: str) -> str:
    source = source.replace('CNG-Connection-Failure-Audit-V1-', 'CNG-TcpTuple-Audit-V1-')
    for kind in ('WATCHDOG', 'GUEST', 'HOST'):
        source = source.replace('A750P0-CONNECTION-FAILURE-AUDIT-V1-' + kind + '.ps1',
                                'A750P0-TCP-TUPLE-AUDIT-V1-' + kind + '.ps1')
    return source


def audit(sources: Mapping[str, bytes]) -> tuple[str, ...]:
    findings: list[str] = []
    for name, expected in FROZEN_SHA256.items():
        raw = sources.get(name)
        if type(raw) is not bytes or digest(raw) != expected:
            findings.append('FROZEN_SOURCE_CHANGED:' + name)
    text = {}
    for name in NEW_SCRIPTS:
        raw = sources.get(name)
        if type(raw) is not bytes:
            findings.append('SOURCE_MISSING:' + name)
            continue
        try:
            text[name] = raw.decode('utf-8-sig')
        except UnicodeError:
            findings.append('SOURCE_ENCODING:' + name)
            continue
        if digest(raw) != REVIEWED_SCRIPT_SHA256.get(name):
            findings.append('UNREVIEWED_SOURCE_BYTES:' + name)
        for label, pattern in cfa.FORBIDDEN.items():
            if pattern.search(cfa.executable_text(text[name])):
                findings.append(label + ':' + name)
    if set(text) != set(NEW_SCRIPTS):
        return tuple(findings)
    old_wd = sources.get(cfa.WATCHDOG, b'').decode('utf-8-sig')
    expected_wd = '# Versioned TCP tuple audit entry; policy/restore core is byte-identical CFA1.\n' + legacy_entry_transform(old_wd)
    if text[WATCHDOG] != expected_wd:
        findings.append('WATCHDOG_VERSIONED_ENTRY_DELTA')
    # New entry paths do not change the before/enable/restore state machine.
    for name in ('Invoke-CFA1WatchdogCore', 'Assert-CFA1Control', 'Assert-CFA1NativeCompletion'):
        if cfa.function_source(text[WATCHDOG], name) != cfa.function_source(old_wd, name):
            findings.append('WATCHDOG_CORE_CHANGED:' + name)
    old_guest = sources.get(cfa.GUEST, b'').decode('utf-8-sig')
    expected = cfa.function_source(old_guest, 'Invoke-CFA1CoordinatorCore').replace(
        'CNG_CFA1_GUEST_RESULT_V1', 'CNG_TCP_TUPLE_AUDIT_GUEST_RESULT_V1').replace(
        'CFA1_FROZEN_NATIVE_CONTAINMENT_UNVERIFIED', 'TCP_TUPLE_NATIVE_CONTAINMENT_UNVERIFIED')
    if cfa.function_source(text[GUEST], 'Invoke-CFA1CoordinatorCore') != expected:
        findings.append('COORDINATOR_POLICY_LIFECYCLE_CHANGED')
    old_host = sources.get(cfa.HOST, b'').decode('utf-8-sig')
    for name in ('Invoke-CFA1HostRecoveryBeforeOff', 'Assert-CFA1HostSnapshot', 'Test-CFA1HostPolicyRestored',
                 'Assert-CFA1HostExactVm', 'Save-CFA1HostEvidenceEnvelope', 'Invoke-CFA1HostBoundedCommand'):
        if cfa.executable_text(cfa.function_source(text[HOST], name)) != cfa.executable_text(cfa.function_source(old_host, name)):
            findings.append('HOST_CORE_CHANGED:' + name)
    # Shared descriptor code is independently executed by the pure PS tests.
    for name in ('Assert-CFA1TcpTupleProperties', 'Test-CFA1TcpTupleInteger', 'Assert-CFA1TcpTupleDescriptor',
                 'Assert-CFA1TcpTupleRowsEqual', 'Assert-CFA1TcpTupleStaticReceipt'):
        if cfa.function_source(text[HOST], name).strip() != cfa.function_source(text[GUEST], name).strip():
            findings.append('HOST_GUEST_DESCRIPTOR_DRIFT:' + name)
    guest = cfa.executable_text(text[GUEST])
    host = cfa.executable_text(text[HOST])
    for marker in ('TcpTupleV1', 'Assert-CFA1TcpTupleDescriptor', 'Assert-CFA1TcpTupleStaticReceipt',
                   'Assert-TcpTuplePriorBuild', 'Assert-TcpTupleInputs', 'Assert-TcpTupleToolPreparation',
                   'Assert-TcpTupleToolAppIds', 'A750P0_TCP_TUPLE_DIAGNOSTIC_V1_EVENT_OBSERVATION',
                   'Invoke-TcpTupleDiagnosticGuest', '-RenameTcpTupleImport', 'Invoke-CFA1TcpTupleNativeRunner', 'Assert-CFA1TcpTupleNativePlan'):
        if marker not in guest:
            findings.append('GUEST_CONTRACT_MISSING:' + marker)
    if not cfa._ordered(guest, r'function Test-CFA1TcpTuplePreflight', r'Assert-CFA1TcpTupleDescriptor',
                        r'Assert-TcpTuplePriorBuild', r'Assert-TcpTupleInputs', r'Assert-CFA1TcpTupleStaticReceipt',
                        r'Assert-TcpTupleToolAppIds', r'Initialize-CFA1NativeRunner'):
        findings.append('GUEST_PRE_ARM_BUILD_GATE_ORDER')
    for marker in ('SourceBinding', 'TCP_TUPLE_REHEARSAL_SOURCE_MISMATCH', 'HostModuleSha256',
                   'TCP_TUPLE_REHEARSAL_IDENTITY', 'CNG_TCP_TUPLE_AUDIT_HOST_OPERATION_V1',
                   'CNG_TCP_TUPLE_AUDIT_HOST_FINISHED_V1', 'Assert-CFA1TcpTupleStaticReceipt'):
        if marker not in host:
            findings.append('HOST_CONTRACT_MISSING:' + marker)
    if re.search(r'Invoke-DiagnosticV4Guest|FrozenV4|v4-static-receipt', guest + host):
        findings.append('LEGACY_EXPERIMENT_DISPATCH_PRESENT')
    if 'BuildNonce' not in guest or 'ToolBindings' not in guest:
        findings.append('BUILD_TOOL_IDENTITY_UNBOUND')
    return tuple(findings)


def load(root=ROOT):
    root = Path(root)
    return {name: (root / name).read_bytes() for name in {*FROZEN_SHA256, *NEW_SCRIPTS}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    args = parser.parse_args()
    findings = audit(load(args.root))
    print(json.dumps({'schema': 'CNG_TCP_TUPLE_AUDIT_V1_SOURCE_REVIEW_V1', 'findings': findings,
                      'passed': not findings, 'actual_rehearsal_proved': False,
                      'actual_traffic_proved': False, 'process_identity_proved': False,
                      'hard_deadline_proved': False, 'production_authorized': False}, sort_keys=True))
    raise SystemExit(bool(findings))

if __name__ == '__main__':
    main()
