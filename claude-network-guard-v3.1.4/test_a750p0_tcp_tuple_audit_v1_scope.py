"""File-only mutations of the separately scoped TCP tuple lease adapter."""
import unittest
import a750p0_tcp_tuple_audit_v1_scope as scope

class SourceScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = scope.load()

    def test_exact_reviewed_source(self):
        self.assertEqual(scope.audit(self.source), ())

    def test_every_original_frozen_file_stays_exact(self):
        for name in scope.FROZEN_SHA256:
            with self.subTest(name=name):
                changed = dict(self.source); changed[name] += b'\n'
                self.assertIn('FROZEN_SOURCE_CHANGED:' + name, scope.audit(changed))

    def test_every_new_script_requires_reviewed_bytes(self):
        for name in scope.NEW_SCRIPTS:
            with self.subTest(name=name):
                changed = dict(self.source); changed[name] += b'\n'
                self.assertIn('UNREVIEWED_SOURCE_BYTES:' + name, scope.audit(changed))

    def test_watchdog_core_cannot_extend_lease_or_change_restore(self):
        for old, new in [(b'240000', b'480000'), (b'5000', b'5001'),
                         (b'AllowSet $mutationMayHaveHappened', b'AllowSet $true')]:
            if old not in self.source[scope.WATCHDOG]:
                continue
            changed = dict(self.source); changed[scope.WATCHDOG] = changed[scope.WATCHDOG].replace(old, new)
            self.assertIn('WATCHDOG_VERSIONED_ENTRY_DELTA', scope.audit(changed))

    def test_arbitrary_command_dispatch_is_rejected(self):
        changed = dict(self.source)
        changed[scope.GUEST] += b'\nInvoke-Expression $Request.Command\n'
        self.assertTrue(any(x.startswith('DYNAMIC_COMMAND_EVALUATION:') for x in scope.audit(changed)))

    def test_policy_and_network_escalation_are_rejected(self):
        for operation, finding in [(b'\nauditpol /set /category:* /success:enable\n','GLOBAL_OR_ALTERNATE_AUDIT_WRITE:'),
                                   (b'\nClear-EventLog Security\n','SECURITY_LOG_CLEAR:'),
                                   (b'\nSet-NetFirewallProfile -Enabled False\n','NETWORK_OR_PROXY_MUTATION:')]:
            changed = dict(self.source); changed[scope.HOST] += operation
            self.assertTrue(any(x.startswith(finding) for x in scope.audit(changed)))

    def test_old_writer_dispatch_cannot_be_reintroduced(self):
        changed = dict(self.source)
        changed[scope.GUEST] = changed[scope.GUEST].replace(b'Invoke-TcpTupleDiagnosticGuest', b'Invoke-DiagnosticV4Guest')
        self.assertIn('LEGACY_EXPERIMENT_DISPATCH_PRESENT', scope.audit(changed))

    def test_independent_host_recovery_keeps_original_semantics(self):
        changed = dict(self.source)
        old = b'function Invoke-CFA1HostRecoveryBeforeOff {'
        self.assertIn(old, changed[scope.HOST])
        changed[scope.HOST] = changed[scope.HOST].replace(old, old + b'\n$State.PolicyRestored=$true', 1)
        self.assertIn('HOST_CORE_CHANGED:Invoke-CFA1HostRecoveryBeforeOff', scope.audit(changed))

    def test_guest_descriptor_and_host_descriptor_cannot_drift(self):
        changed = dict(self.source)
        changed[scope.GUEST] = changed[scope.GUEST].replace(b"$Value.ToolBindings).Count -ne 2", b"$Value.ToolBindings).Count -ne 3",1)
        self.assertIn('HOST_GUEST_DESCRIPTOR_DRIFT:Assert-CFA1TcpTupleDescriptor',scope.audit(changed))

    def test_rehearsal_source_binding_is_required(self):
        changed=dict(self.source)
        changed[scope.HOST]=changed[scope.HOST].replace(b'TCP_TUPLE_REHEARSAL_SOURCE_MISMATCH',b'REMOVED')
        self.assertIn('HOST_CONTRACT_MISSING:TCP_TUPLE_REHEARSAL_SOURCE_MISMATCH',scope.audit(changed))

if __name__=='__main__':
    unittest.main()
