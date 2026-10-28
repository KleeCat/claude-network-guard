"""Offline provenance checks; actual error propagation is tested on Windows."""
import unittest
import a717_fix10_cleanup_status_audit as audit


class CleanupCandidateScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = audit.BASE.read_bytes()
        cls.candidate = audit.CANDIDATE.read_bytes()
        cls.old = cls.base.decode('utf-8')
        cls.new = cls.candidate.decode('utf-8')

    def test_both_immutable_source_pins_and_scope_pass(self):
        self.assertGreater(audit.audit(self.base, self.candidate), 1000)

    def test_fix9_is_a_separate_unchanged_source(self):
        self.assertNotEqual(audit.BASE, audit.CANDIDATE)
        self.assertEqual(audit.digest(audit.BASE.read_bytes()), audit.FIX9_SHA256)

    def test_changed_old_source_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'FIX9_PIN_CHANGED'):
            audit.audit(self.base + b'\n', self.candidate)

    def test_cleanup_return_gate_cannot_be_removed_under_pin(self):
        changed = self.candidate.replace(b'if (PinnedCleanupHasErrors(stopOnlyThisProbe, scopedJob))',
                                         b'if (false)', 1)
        self.assertNotEqual(changed, self.candidate)
        with self.assertRaisesRegex(ValueError, 'FIX10_PIN_CHANGED'):
            audit.audit(self.base, changed)

    def test_close_retry_cannot_be_added_under_pin(self):
        changed = self.candidate.replace(b'if (finalized) return;', b'if (false) return;', 1)
        self.assertNotEqual(changed, self.candidate)
        with self.assertRaisesRegex(ValueError, 'FIX10_PIN_CHANGED'):
            audit.audit(self.base, changed)

    def test_wfp_conditions_outside_scope_cannot_change(self):
        changed = self.new.replace('FWP_ACTION_BLOCK', 'FWP_ACTION_PERMIT', 1)
        with self.assertRaisesRegex(ValueError, 'NON_LIFECYCLE_CODE_CHANGED'):
            audit.verify_scope(self.old, changed)

    def test_real_probe_identity_outside_scope_cannot_change(self):
        changed = self.new.replace('CC4EEAFACCE5BAF68C19EE40F30CF79F256F033E08C7F5EBB9136244350F061E', '0' * 64, 1)
        with self.assertRaisesRegex(ValueError, 'NON_LIFECYCLE_CODE_CHANGED'):
            audit.verify_scope(self.old, changed)

    def test_lab_gate_outside_scope_cannot_change(self):
        changed = self.new.replace('LAB ONLY - NO CLAUDE', 'BYPASSED', 1)
        with self.assertRaisesRegex(ValueError, 'NON_LIFECYCLE_CODE_CHANGED'):
            audit.verify_scope(self.old, changed)

    def test_timeout_constant_outside_scope_cannot_change(self):
        changed = self.new.replace('kProbeTimeoutMs = 8000', 'kProbeTimeoutMs = 1', 1)
        with self.assertRaisesRegex(ValueError, 'NON_LIFECYCLE_CODE_CHANGED'):
            audit.verify_scope(self.old, changed)

    def test_ambiguous_boundary_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'BOUNDARY_NOT_UNIQUE'):
            audit.sections(self.new + '\n' + audit.START)

    def test_api_scope_cannot_expand_into_new_wfp_or_tree_kill(self):
        for symbol in ('FwpmFilterAdd0', 'TerminateJobObject', 'CREATE_BREAKAWAY_FROM_JOB'):
            with self.subTest(symbol=symbol):
                changed = self.new.replace(audit.END, '\n' + symbol + audit.END, 1)
                with self.assertRaisesRegex(ValueError, 'LIFECYCLE_SCOPE_EXPANDED'):
                    audit.verify_scope(self.old, changed)

    def test_only_exception_include_and_version_change_outside_lifecycle(self):
        old = self.old.replace('FIX9', 'FIX10').replace(
            '#include <iostream>', '#include <exception>\n#include <iostream>', 1)
        before, _, after = audit.sections(old)
        new_before, _, new_after = audit.sections(self.new)
        self.assertEqual((before, after), (new_before, new_after))


if __name__ == '__main__':
    unittest.main()
