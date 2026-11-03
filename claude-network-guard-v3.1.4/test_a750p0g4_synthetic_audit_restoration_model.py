"""Mock-only audit exact-two-GUID restoration state machine tests."""
import ast
import json
from pathlib import Path
import unittest
from a750p0g4_synthetic_audit_restoration_model import (
    CONNECTION, DROP, EXACT_GUIDS, FAILURES, simulate_two_guid_review_trial,
)

ROOT = Path(__file__).resolve().parent
PROPOSAL = ROOT / "a750p0g4_proposed_audit_change_scope.json"
MANIFEST = ROOT / "a732_wfp_guest_approval_manifest.json"
MODEL = ROOT / "a750p0g4_synthetic_audit_restoration_model.py"


class SyntheticAuditTwoGuidRestorationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scope = json.loads(PROPOSAL.read_text(encoding="utf-8"))
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def before(self):
        return {CONNECTION: "NONE", DROP: "NONE"}

    def no_real_claim(self, result):
        self.assertFalse(result.actual_audit_policy_changed)
        self.assertFalse(result.actual_audit_policy_restored)
        self.assertFalse(result.actual_independent_supervisor_ready)
        self.assertFalse(result.actual_guest_executed)
        self.assertFalse(result.actual_wfp_attribution)
        self.assertFalse(result.production_authorized)

    def test_missing_actual_authorization_aborts_without_simulated_write(self):
        for fail in FAILURES:
            r = simulate_two_guid_review_trial(self.scope, self.before(), fail_at=fail)
            self.assertEqual(r.code, "SIM_NO_APPROVAL_NO_WRITE")
            self.assertEqual(r.simulated_change_count, 0)
            self.assertEqual(r.simulated_current, self.before())
            self.no_real_claim(r)

    def test_simulated_approval_never_becomes_real_authorization(self):
        r = simulate_two_guid_review_trial(
            self.scope, self.before(), simulated_approval=True)
        self.assertEqual(r.code, "SIMULATED_STATE_RESTORED_UNVERIFIED_IN_GUEST")
        self.assertTrue(r.simulated_exact_prestate_restored)
        self.assertEqual(r.simulated_change_count, 2)
        self.assertEqual(r.simulated_current, self.before())
        self.no_real_claim(r)
        self.assertEqual(self.manifest["authorization"]["state"], "NOT_GRANTED")

    def test_any_new_external_state_change_blocks_before_mutation(self):
        for key in EXACT_GUIDS:
            fresh = self.before()
            fresh[key] = "SUCCESS"
            r = simulate_two_guid_review_trial(
                self.scope, fresh, simulated_approval=True)
            self.assertEqual(r.code, "SIM_FRESH_STATE_CHANGED_ABORT")
            self.assertEqual(r.simulated_change_count, 0)
            self.assertEqual(r.simulated_current, fresh)
            self.no_real_claim(r)

    def test_partial_failure_restores_only_changed_guids(self):
        for kind, expected in (("FIRST_SET_FAILED", 0), ("SECOND_SET_FAILED", 1),
                               ("READBACK_MISMATCH", 2)):
            r = simulate_two_guid_review_trial(
                self.scope, self.before(), simulated_approval=True, fail_at=kind)
            self.assertEqual(r.simulated_change_count, expected)
            self.assertEqual(r.simulated_current, self.before())
            self.assertTrue(r.simulated_exact_prestate_restored)
            self.assertNotEqual(r.primary_error, "NONE")
            self.no_real_claim(r)

    def test_first_or_second_restore_error_fails_closed(self):
        for fail, residual in (
            ("RESTORE_CONNECTION_FAILED", CONNECTION),
            ("RESTORE_PACKET_DROP_FAILED", DROP),
        ):
            r = simulate_two_guid_review_trial(
                self.scope, self.before(), simulated_approval=True, fail_at=fail)
            self.assertEqual(r.code, "SIM_RECOVERY_UNVERIFIED")
            self.assertFalse(r.simulated_exact_prestate_restored)
            self.assertNotEqual(r.simulated_current[residual], "NONE")
            self.assertNotEqual(r.cleanup_error, "NONE")
            self.no_real_claim(r)

    def test_lost_supervisor_leaves_simulated_state_unverified(self):
        r = simulate_two_guid_review_trial(
            self.scope, self.before(), simulated_approval=True,
            fail_at="SIM_SUPERVISOR_LOST")
        self.assertEqual(r.code, "SIM_RECOVERY_UNVERIFIED")
        self.assertFalse(r.simulated_restore_attempted)
        self.assertEqual(r.simulated_change_count, 2)
        self.assertFalse(r.simulated_exact_prestate_restored)
        self.no_real_claim(r)

    def test_primary_failure_survives_both_independent_cleanup_failures(self):
        r = simulate_two_guid_review_trial(
            self.scope, self.before(), simulated_approval=True,
            fail_at="READBACK_MISMATCH",
            restore_failures=("RESTORE_CONNECTION_FAILED", "RESTORE_PACKET_DROP_FAILED"))
        self.assertEqual(r.primary_error, "SIM_NEW_SETTING_READBACK_MISMATCH")
        self.assertEqual(r.cleanup_errors, (
            "SIM_PACKET_DROP_RESTORE_FAILED", "SIM_CONNECTION_RESTORE_FAILED"))
        self.assertEqual(r.cleanup_error, r.cleanup_errors[0])
        self.assertEqual(r.simulated_restore_order, (DROP, CONNECTION))
        self.assertEqual(r.code, "SIM_RECOVERY_UNVERIFIED")
        self.assertFalse(r.simulated_exact_prestate_restored)
        self.no_real_claim(r)

    def test_partial_apply_failure_preserves_original_and_cleanup_errors(self):
        r = simulate_two_guid_review_trial(
            self.scope, self.before(), simulated_approval=True,
            fail_at="SECOND_SET_FAILED",
            restore_failures=("RESTORE_CONNECTION_FAILED",))
        self.assertEqual(r.primary_error, "SIM_SECOND_SET_FAILED")
        self.assertEqual(r.cleanup_errors, ("SIM_CONNECTION_RESTORE_FAILED",))
        self.assertEqual(r.simulated_restore_order, (CONNECTION,))
        self.assertEqual(r.simulated_current[DROP], "NONE")
        self.assertEqual(r.simulated_current[CONNECTION], "SUCCESS_AND_FAILURE")
        self.no_real_claim(r)

    def test_external_change_is_preserved_while_other_owned_setting_is_restored(self):
        observed = {CONNECTION: "SUCCESS_AND_FAILURE", DROP: "SUCCESS"}
        r = simulate_two_guid_review_trial(
            self.scope, self.before(), simulated_approval=True,
            observed_before_restore=observed)
        self.assertEqual(r.cleanup_errors, ("SIM_PACKET_DROP_RESTORE_CONFLICT",))
        self.assertEqual(r.simulated_restore_order, (CONNECTION,))
        self.assertEqual(r.simulated_current, {CONNECTION: "NONE", DROP: "SUCCESS"})
        self.assertEqual(r.code, "SIM_RECOVERY_UNVERIFIED")
        self.assertEqual(observed[CONNECTION], "SUCCESS_AND_FAILURE")
        self.no_real_claim(r)

    def test_never_restore_a_guid_not_changed_by_this_trial(self):
        r = simulate_two_guid_review_trial(
            self.scope, self.before(), simulated_approval=True,
            fail_at="SECOND_SET_FAILED",
            observed_before_restore={CONNECTION: "SUCCESS_AND_FAILURE", DROP: "FAILURE"})
        self.assertEqual(r.primary_error, "SIM_SECOND_SET_FAILED")
        self.assertEqual(r.simulated_current[DROP], "FAILURE")
        self.assertEqual(r.simulated_restore_order, (CONNECTION,))
        self.assertEqual(r.cleanup_errors, ("SIM_PACKET_DROP_RESTORE_CONFLICT",))
        self.no_real_claim(r)

    def test_already_restored_values_do_not_trigger_another_write(self):
        r = simulate_two_guid_review_trial(
            self.scope, self.before(), simulated_approval=True,
            observed_before_restore=self.before(),
            restore_failures=("RESTORE_CONNECTION_FAILED", "RESTORE_PACKET_DROP_FAILED"))
        self.assertEqual(r.simulated_restore_order, ())
        self.assertEqual(r.cleanup_errors, ())
        self.assertTrue(r.simulated_exact_prestate_restored)
        self.no_real_claim(r)

    def test_cleanup_failure_does_not_skip_remaining_owned_guid(self):
        r = simulate_two_guid_review_trial(
            self.scope, self.before(), simulated_approval=True,
            restore_failures=("RESTORE_PACKET_DROP_FAILED",))
        self.assertEqual(r.simulated_restore_order, (DROP, CONNECTION))
        self.assertEqual(r.simulated_current, {CONNECTION: "NONE", DROP: "FAILURE"})
        self.assertEqual(r.code, "SIM_RECOVERY_UNVERIFIED")
        self.no_real_claim(r)

    def test_reject_ambiguous_cleanup_injection_and_readback(self):
        for failures in ("RESTORE_CONNECTION_FAILED", ("OTHER",),
                         ("RESTORE_CONNECTION_FAILED",) * 2, ([],)):
            with self.subTest(failures=failures), self.assertRaises(ValueError):
                simulate_two_guid_review_trial(
                    self.scope, self.before(), restore_failures=failures)
        for observed in ({CONNECTION: "NONE"},
                         {**self.before(), "OTHER": "NONE"},
                         {CONNECTION: "NONE", DROP: []}):
            with self.subTest(observed=observed), self.assertRaises(ValueError):
                simulate_two_guid_review_trial(
                    self.scope, self.before(), observed_before_restore=observed)

    def test_reject_out_of_scope_guid_or_mode_or_bad_control(self):
        scope = json.loads(PROPOSAL.read_text(encoding="utf-8"))
        for changed in (
            {CONNECTION: "NONE"},
            {CONNECTION: "NONE", DROP: "NONE", "UNRELATED": "NONE"},
            {CONNECTION: "NONE", DROP: "NONSTANDARD"},
        ):
            with self.assertRaises(ValueError):
                simulate_two_guid_review_trial(scope, changed)
        with self.assertRaises(ValueError):
            simulate_two_guid_review_trial(scope, self.before(), fail_at="AUDITPOL_SET_REAL")
        with self.assertRaises(ValueError):
            simulate_two_guid_review_trial(scope, self.before(), simulated_approval=1)
        scope["active_change_allowed"] = True
        with self.assertRaises(ValueError):
            simulate_two_guid_review_trial(scope, self.before())

    def test_no_io_imports_and_no_new_approval(self):
        tree = ast.parse(MODEL.read_text(encoding="utf-8"))
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
        self.assertEqual(imports, {"dataclasses"})
        self.assertFalse(self.scope["active_change_allowed"])
        self.assertFalse(self.scope["safety"]["rollback_ready"])
        self.assertFalse(self.manifest["authorization"]["automatic_execution_allowed"])


if __name__ == "__main__":
    unittest.main()
