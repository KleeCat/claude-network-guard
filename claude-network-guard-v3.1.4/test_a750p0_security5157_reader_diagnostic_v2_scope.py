"""File-only mutations of the independent Security5157 V2 source boundary."""
import ast
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import a750p0_security5157_reader_diagnostic_v2_scope as scope


class SourceScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = scope.load()

    def changed(self, name, before, after):
        self.assertIn(before, self.source[name])
        result = dict(self.source)
        result[name] = result[name].replace(before, after, 1)
        return result

    def test_exact_reviewed_source(self):
        self.assertEqual(scope.audit(self.source), ())

    def test_all_old_runtime_and_scope_dependencies_are_frozen(self):
        for name in scope.FROZEN_SHA256:
            with self.subTest(name=name):
                changed = dict(self.source)
                changed[name] += b'\n'
                self.assertIn('FROZEN_SOURCE_CHANGED:' + name, scope.audit(changed))

    def test_each_reviewed_runtime_and_pure_test_requires_exact_bytes(self):
        for name in {*scope.REVIEWED_SOURCE_SHA256, *scope.REVIEWED_TEST_SHA256}:
            with self.subTest(name=name):
                changed = dict(self.source)
                changed[name] += b'\n'
                self.assertIn('UNREVIEWED_SOURCE_BYTES:' + name, scope.audit(changed))

    def test_source_manifest_requires_the_whole_static_closure(self):
        self.assertEqual(len(scope.SOURCE_NAMES), len(set(scope.SOURCE_NAMES)))
        self.assertIn(scope.SCOPE, scope.SOURCE_NAMES)
        self.assertIn(scope.TEST_SCOPE, scope.SOURCE_NAMES)
        for name in scope.SOURCE_NAMES:
            with self.subTest(name=name):
                self.assertFalse(Path(name).is_absolute())
                self.assertNotIn('..', Path(name).parts)
                changed = dict(self.source)
                changed.pop(name)
                self.assertIn('SOURCE_MISSING:' + name, scope.audit(changed))

    def test_actual_api_imports_are_absent_from_the_gate(self):
        tree = ast.parse(self.source[scope.SCOPE])
        modules = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.extend(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                modules.append((node.module or '').split('.')[0])
        self.assertLessEqual(set(modules), {'__future__', 'argparse', 'ast', 'hashlib', 'json',
                                           'pathlib', 're', 'stat', 'typing'})

    def test_default_cli_does_not_read_or_claim_a_check(self):
        output = io.StringIO()
        with mock.patch.object(scope, 'load', side_effect=AssertionError('must stay inert')):
            with redirect_stdout(output):
                self.assertEqual(scope.main([]), 0)
        result = json.loads(output.getvalue())
        self.assertFalse(result['checked'])
        self.assertFalse(result['passed'])

    def test_checked_cli_retains_all_proof_limits(self):
        output = io.StringIO()
        with mock.patch.object(scope, 'load', return_value=self.source):
            with redirect_stdout(output):
                self.assertEqual(scope.main(['--check-source']), 0)
        result = json.loads(output.getvalue())
        self.assertTrue(result['checked'])
        self.assertTrue(result['passed'])
        for key in ('actual_historical_read_proved', 'actual_guest_export_proved', 'actual_host_recovery_proved',
                    'independent_guest_identity_proved', 'process_identity_proved', 'no_block_proved',
                    'os_hard_deadline_proved', 'production_authorized', 'strict_verdict_changed', 'main_merge_authorized'):
            self.assertIs(result[key], False, key)

    def test_loader_rejects_symlink_source_and_parent(self):
        with tempfile.TemporaryDirectory(prefix='security5157-v2-source-scope-review-load-') as temp:
            root = Path(temp)
            target = root / 'held.py'
            target.write_bytes(self.source[scope.EVIDENCE])
            (root / scope.EVIDENCE).symlink_to(target)
            self.assertNotIn(scope.EVIDENCE, scope.load(root))
            real = root / 'real'
            real.mkdir()
            (real / scope.EVIDENCE).write_bytes(self.source[scope.EVIDENCE])
            link = root / 'link'
            link.symlink_to(real, target_is_directory=True)
            self.assertNotIn(scope.EVIDENCE, scope.load(link))

    def test_audit_security_network_and_dynamic_dispatch_mutations_are_rejected(self):
        cases = (
            (b'\nauditpol /set /category:* /failure:enable\n', 'AUDIT_POLICY_WRITE'),
            (b'\nClear-EventLog Security\n', 'SECURITY_LOG_CLEAR'),
            (b'\nSet-NetFirewallProfile -Enabled False\n', 'NETWORK_OR_PROXY_MUTATION'),
            (b'\nAdd-VMNetworkAdapter -VMName x\n', 'NETWORK_OR_PROXY_MUTATION'),
            (b'\nRestart-Service mihomo\n', 'NETWORK_OR_PROXY_MUTATION'),
            (b'\nwevtutil epl Security x.evtx\n', 'RAW_SECURITY_LOG_EXPORT'),
            (b'\nInvoke-Expression $Request.Command\n', 'DYNAMIC_COMMAND_EVALUATION'),
            (b'\n& $Operation.EntryPoint\n', 'REQUEST_COMMAND_DISPATCH'),
            (b'\n[scriptblock]::Create($Request.Script)\n', 'REQUEST_COMMAND_DISPATCH'),
            (b'\nFwpmFilterAdd0($engine)\n', 'AUDIT_OR_WFP_WRITE'),
            (b'\nSet-CFA1ConnectionPolicy 2\n', 'AUDIT_OR_WFP_WRITE'),
        )
        for line, label in cases:
            with self.subTest(label=label, line=line):
                changed = dict(self.source)
                changed[scope.HOST] += line
                self.assertIn(label + ':' + scope.HOST, scope.audit(changed))

    def test_old_reader_schema_or_correlator_cannot_be_projected(self):
        for line in (b'\nCNG_A750P0_EXISTING_SECURITY5157_V1\n',
                     b'\nInvoke-ExistingSecurity5157Read $start $end\n',
                     b'\nimport a750p0_security5157_correlation\n',
                     b'\nInvoke-DiagnosticV4Guest Execute\n'):
            with self.subTest(line=line):
                changed = dict(self.source)
                changed[scope.EVIDENCE] += line
                self.assertIn('LEGACY_READER_OR_CORRELATOR:' + scope.EVIDENCE, scope.audit(changed))

    def test_broad_proof_or_host_change_flags_cannot_be_true(self):
        for claim in scope.FALSE_CLAIMS:
            with self.subTest(claim=claim):
                changed = dict(self.source)
                changed[scope.HOST] += ('\n$flags=@{' + claim + '=$true}\n').encode()
                self.assertIn('BROAD_CLAIM_TRUE:' + claim + ':' + scope.HOST, scope.audit(changed))
        changed = dict(self.source)
        changed[scope.EVIDENCE] += b'\nflags={"ProductionAuthorized": True}\n'
        self.assertIn('BROAD_CLAIM_TRUE:ProductionAuthorized:' + scope.EVIDENCE, scope.audit(changed))

    def test_guest_cannot_write_execution_policy(self):
        changed = dict(self.source)
        changed[scope.GUEST] += b'\nSet-ExecutionPolicy Bypass -Scope Process\n'
        self.assertIn('GUEST_EXECUTION_POLICY_WRITE', scope.audit(changed))

    def test_guest_single_reader_and_batch_observation_are_fixed(self):
        changed = self.changed(scope.GUEST, b'return $Reader.BatchSize', b'$Reader.BatchSize=1;return $Reader.BatchSize')
        self.assertIn('GUEST_READ_OR_BATCH_SCOPE_CHANGED', scope.audit(changed))
        changed = self.changed(scope.GUEST, b'New-Object Diagnostics.Eventing.Reader.EventLogReader($query)',
                               b'New-Object Diagnostics.Eventing.Reader.EventLogReader($query);New-Object Diagnostics.Eventing.Reader.EventLogReader($query)')
        self.assertIn('GUEST_SINGLE_READER_CONSTRUCTION', scope.audit(changed))

    def test_guest_request_guard_precedes_os_reader(self):
        changed = self.changed(scope.GUEST, b'Assert-CngS5157V2GuestFacts $before', b'$ignored=$before')
        self.assertIn('GUEST_FIXED_ENTRY_SOURCE_GUARD_ORDER', scope.audit(changed))
        changed = self.changed(scope.GUEST, b'V2_SOURCE_HASH', b'SOURCE_HASH_REMOVED')
        self.assertIn('GUEST_FIXED_ENTRY_SOURCE_GUARD_ORDER', scope.audit(changed))

    def test_guest_soft_budget_and_saved_byte_order_cannot_drift(self):
        changed = self.changed(scope.GUEST, b'[Math]::Min(2000,$remaining)', b'[Math]::Min(250,$remaining)')
        self.assertIn('GUEST_SOFT_BUDGET_ERROR_AND_COMPLETION_CONTRACT', scope.audit(changed))
        changed = self.changed(scope.GUEST, b'V2_EXPORT_READBACK', b'READBACK_REMOVED')
        self.assertIn('GUEST_SAVED_BYTES_FINALIZATION_ORDER', scope.audit(changed))
        changed = self.changed(scope.GUEST, b'if($ExecuteFixedOperation){Invoke-CngS5157V2Operation',
                               b'if($true){Invoke-CngS5157V2Operation')
        self.assertIn('GUEST_CLOSED_REQUEST_EXPORT_AND_INERT_ENTRY', scope.audit(changed))

    def test_python_live_api_import_or_eval_is_rejected(self):
        for line, label in ((b'\nimport subprocess\n', 'EVIDENCE_LIVE_API_OR_V1_IMPORT'),
                            (b'\nimport ctypes\n', 'EVIDENCE_LIVE_API_OR_V1_IMPORT'),
                            (b'\nfrom socket import socket\n', 'EVIDENCE_LIVE_API_OR_V1_IMPORT'),
                            (b'\neval("1")\n', 'EVIDENCE_DYNAMIC_EVALUATION')):
            with self.subTest(line=line):
                changed = dict(self.source)
                changed[scope.EVIDENCE] += line
                self.assertIn(label, scope.audit(changed))

    def test_python_cannot_relax_complete_trace_or_record_relation(self):
        for before, after in (
                (b'attempts == len(d["Records"]) + 1', b'len(d["Records"]) < attempts'),
                (b'phase_names == expected', b'len(phase_names) >= 1')):
            with self.subTest(before=before):
                changed = self.changed(scope.EVIDENCE, before, after)
                self.assertIn('EVIDENCE_COMPLETE_TRACE_RECORD_BINDING', scope.audit(changed))

    def test_python_finalization_and_guest_guard_override_cannot_drift(self):
        changed = self.changed(scope.EVIDENCE, b'complete = core_complete and final_elapsed < 3000',
                               b'complete = core_complete')
        self.assertIn('EVIDENCE_FINALIZATION_AND_INCOMPLETE_BOUNDARY', scope.audit(changed))
        changed = self.changed(scope.EVIDENCE, b'and post_guard and source_unchanged', b'and post_guard')
        self.assertIn('EVIDENCE_FINALIZATION_AND_INCOMPLETE_BOUNDARY', scope.audit(changed))

    def test_python_validation_must_precede_materialization(self):
        changed = self.changed(
            scope.EVIDENCE, b'result = validate_export(envelope_bytes, nonce=nonce, source_sha256=source_sha256)',
            b'result = {"ReaderComplete": True}')
        self.assertIn('EVIDENCE_VALIDATE_BEFORE_CREATE_AND_READBACK', scope.audit(changed))

    def test_host_cannot_remove_source_admission_before_vm_backend(self):
        changed = self.changed(
            scope.HOST, b'Assert-CngS5157V2HostPins $pins\n        Write-CngS5157V2HostNewJson',
            b'$admissionSkipped=$true\n        Write-CngS5157V2HostNewJson')
        self.assertIn('HOST_PIN_AND_GUARD_BEFORE_OS_ACTION', scope.audit(changed))
        changed = self.changed(scope.HOST, b'if(-not $ExecuteFixedOperation){return}', b'if($false){return}')
        self.assertIn('HOST_PIN_AND_GUARD_BEFORE_OS_ACTION', scope.audit(changed))

    def test_host_history_empty_exception_cannot_extend_to_source(self):
        changed = self.changed(scope.HOST, b"-AllowEmpty:($kind -ceq 'HistoryManifest')", b'-AllowEmpty:$true')
        self.assertIn('HOST_EMPTY_HISTORY_ONLY_AND_MANIFEST_BINDING', scope.audit(changed))
        changed = self.changed(scope.HOST, b'$minimum=if($AllowEmpty){0}else{1}', b'$minimum=0')
        self.assertIn('HOST_EMPTY_HISTORY_ONLY_AND_MANIFEST_BINDING', scope.audit(changed))

    def test_host_source_pins_cannot_allow_write_sharing(self):
        changed = self.changed(
            scope.HOST, b'FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read',
            b'FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite')
        self.assertIn('HOST_READ_ONLY_SOURCE_PINS', scope.audit(changed))

    def test_host_exact_vm_and_old_vm_isolation_cannot_drift(self):
        for before, after in ((b'$adapters.Count -ne 0', b'$adapters.Count -gt 1'),
                              (b"$old.State -cne 'Off'", b"$old.State -cne 'Running'")):
            with self.subTest(before=before):
                changed = self.changed(scope.HOST, before, after)
                self.assertIn('HOST_EXACT_VM_ISOLATION', scope.audit(changed))

    def test_host_memory_must_be_strict_and_restore_only_after_off(self):
        changed = self.changed(scope.HOST, b'DynamicMemoryEnabled $false', b'DynamicMemoryEnabled $true')
        self.assertIn('HOST_STRICT_SIX_FIELD_MEMORY', scope.audit(changed))
        changed = self.changed(scope.HOST, b'S5157_HOST_MEMORY_REQUIRES_CONFIRMED_OFF', b'OFF_GUARD_REMOVED')
        self.assertIn('HOST_OFF_BEFORE_SIX_FIELD_MEMORY_RESTORE', scope.audit(changed))

    def test_host_one_dispatch_cannot_be_duplicated_or_unbounded(self):
        changed = self.changed(scope.HOST, b'$job=Invoke-Command -VMId', b'$extra=Invoke-Command; $job=Invoke-Command -VMId')
        self.assertIn('HOST_SINGLE_DISPATCH_AND_SOFTWARE_WAITS', scope.audit(changed))
        changed = self.changed(scope.HOST, b'Wait-Job -Job $job -Timeout 30', b'Wait-Job -Job $job')
        self.assertIn('HOST_SINGLE_DISPATCH_AND_SOFTWARE_WAITS', scope.audit(changed))

    def test_host_shutdown_state_and_public_reason_cannot_be_removed(self):
        for name, indent in (('NormalOff', 16), ('EmergencyOff', 20)):
            before = ("if([string]$job.State -cne 'Completed'){\n" + ' ' * indent + '$reason=$job.JobStateInfo.Reason').encode()
            after = ("if($false){\n" + ' ' * indent + '$reason=$job.JobStateInfo.Reason').encode()
            with self.subTest(callback=name):
                changed = self.changed(scope.HOST, before, after)
                self.assertIn('HOST_SHUTDOWN_TERMINAL_STATE_AND_REASON:' + name, scope.audit(changed))
            before = (' ' * indent + '$reason=$job.JobStateInfo.Reason').encode()
            after = (' ' * indent + '$reason=$null').encode()
            with self.subTest(callback=name, reason=False):
                changed = self.changed(scope.HOST, before, after)
                self.assertIn('HOST_SHUTDOWN_TERMINAL_STATE_AND_REASON:' + name, scope.audit(changed))

    def test_host_execution_policy_cannot_escape_guest_process(self):
        changed = self.changed(scope.HOST, b'Set-ExecutionPolicy -Scope Process -ExecutionPolicy $Value',
                               b'Set-ExecutionPolicy -Scope LocalMachine -ExecutionPolicy $Value')
        self.assertIn('HOST_POLICY_WRITE_RESTRICTED_TO_GUEST_PROCESS', scope.audit(changed))
        changed = self.changed(scope.HOST, b'$Backend.SetProcess $before.Process', b'$Backend.SetProcess "Bypass"')
        self.assertIn('HOST_GUEST_POLICY_TRANSACTION_RESTORE', scope.audit(changed))

    def test_host_guest_dispatch_requires_original_file_entry(self):
        changed = self.changed(scope.HOST, b'& $sourcePath -ExecuteFixedOperation',
                               b'& ([scriptblock]::Create($SourceText)) -ExecuteFixedOperation')
        self.assertIn('HOST_ORIGINAL_GUEST_ENTRY_SOURCE_AND_POLICY_BINDING', scope.audit(changed))

    def test_host_raw_dispatch_and_guest_envelope_must_be_retained(self):
        for before, after in ((b'-raw-dispatch-returned.json', b'-lost-dispatch.json'),
                              (b'Write-CngS5157V2HostNewBytes $rawPath $raw', b'$rawSavedWithoutWrite=$true')):
            with self.subTest(before=before):
                changed = self.changed(scope.HOST, before, after)
                self.assertIn('HOST_RAW_TRANSPORT_BEFORE_PARSE_AND_MATERIALIZE', scope.audit(changed))

    def test_host_complete_trace_cannot_erase_record_relation(self):
        changed = self.changed(scope.HOST, b'$d.ReadAttempts -ne $d.Records.Count+1', b'$d.ReadAttempts -lt 1')
        self.assertIn('HOST_COMPLETE_TRACE_SAVED_RECORD_BINDING', scope.audit(changed))
        changed = self.changed(scope.HOST, b"$trace+=@('Read','ToXml','Capture','Save','DisposeRecord')",
                               b"$trace+=@('Read','ToXml')")
        self.assertIn('HOST_COMPLETE_TRACE_SAVED_RECORD_BINDING', scope.audit(changed))

    def test_host_cleanup_source_and_export_budget_override_acceptance(self):
        cases = (
            (b'$cleanup.Count -eq 0 -and $offConfirmed', b'$offConfirmed'),
            (b'$export.PostGuestGuardPassed -and $export.GuestSourceUnchanged -and -not $emergency', b'-not $emergency'),
            (b'$recorded -and $export.GuestReaderComplete -and $export.Finalization.ReaderCompleteAfterExport',
             b'$recorded -and $export.GuestReaderComplete'),
        )
        for before, after in cases:
            with self.subTest(before=before):
                changed = self.changed(scope.HOST, before, after)
                self.assertIn('HOST_CLEANUP_SOURCE_GUARD_AND_FINALIZATION_OVERRIDE', scope.audit(changed))


if __name__ == '__main__':
    unittest.main(verbosity=2)
