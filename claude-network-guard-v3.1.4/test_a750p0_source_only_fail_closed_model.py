"""Offline, deterministic tests: synthetic evidence must never grant WFP approval."""
import ast
from itertools import product
import json
from pathlib import Path
import unittest

from a750p0_source_only_fail_closed_model import (
    SIX_ROLES, evaluate_synthetic_failure,
)

HERE = Path(__file__).resolve().parent
SPEC = HERE / "a750p0_source_only_failure_injection_contract.json"
APPROVAL = HERE / "a732_wfp_guest_approval_manifest.json"
ORACLE = HERE / "a750p0_source_only_fail_closed_model.py"


class SyntheticFailClosedModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = json.loads(SPEC.read_text(encoding="utf-8"))
        cls.rows = cls.spec["scenarios"]
        cls.manifest = json.loads(APPROVAL.read_text(encoding="utf-8"))

    def assert_no_real_claim(self, r):
        self.assertTrue(r.is_source_only_simulation)
        self.assertFalse(r.actual_guest_executed)
        self.assertFalse(r.independent_absence_proved)
        self.assertFalse(r.hard_wallclock_proved)
        self.assertFalse(r.independent_event_attribution_proved)
        self.assertFalse(r.production_authorized)
        self.assertTrue(r.stop_new_probes)
        self.assertNotIn(r.terminal_claim, {"PASS", "PRODUCTION_GO", "ABSENCE_VERIFIED"})

    def test_all_twenty_six_cases_fail_closed(self):
        self.assertEqual(len(self.rows), 26)
        for row in self.rows:
            with self.subTest(row["id"]):
                result = evaluate_synthetic_failure(row)
                self.assertEqual(result.primary_error_id, row["id"])
                self.assertEqual(result.terminal_claim, row["terminal_claim"])
                self.assert_no_real_claim(result)

    def test_all_owned_object_scenarios_require_independent_six_role_checks(self):
        for row in self.rows:
            if not row["possible_wfp_objects"]:
                continue
            with self.subTest(row["id"]):
                all_absent = {role: "ABSENT" for role in SIX_ROLES}
                r = evaluate_synthetic_failure(
                    row, simulated_close="SUCCESS",
                    simulated_key_states=all_absent,
                )
                self.assertTrue(r.simulated_six_keys_absent)
                self.assertEqual(r.terminal_claim, "RECOVERY_UNVERIFIED")
                self.assert_no_real_claim(r)
                self.assertEqual(r.cleanup_error_codes, ())

    def test_all_4096_six_role_combinations_retain_no_proof(self):
        row = next(x for x in self.rows if x["id"] == "ACTIVE_TARGET_CASE_MISMATCH")
        statuses = ("ABSENT", "PRESENT", "QUERY_FAILED", "UNKNOWN")
        counter = 0
        for vals in product(statuses, repeat=6):
            r = evaluate_synthetic_failure(
                row, simulated_close="SUCCESS",
                simulated_key_states=dict(zip(SIX_ROLES, vals)),
            )
            self.assertEqual(r.simulated_six_keys_absent, vals == ("ABSENT",) * 6)
            self.assert_no_real_claim(r)
            counter += 1
        self.assertEqual(counter, 4096)

    def test_close_success_without_all_six_absent_remains_unverified(self):
        row = next(x for x in self.rows if x["id"] == "DYNAMIC_SESSION_CLOSE_FAILED")
        for label in SIX_ROLES:
            with self.subTest(label):
                states = {name: "ABSENT" for name in SIX_ROLES}
                states[label] = "PRESENT"
                r = evaluate_synthetic_failure(
                    row, simulated_close="SUCCESS", simulated_key_states=states
                )
                self.assertFalse(r.simulated_six_keys_absent)
                self.assertIn("SIMULATED_RESIDUAL_OWNED_KEY", r.cleanup_error_codes)
                self.assert_no_real_claim(r)

    def test_primary_and_cleanup_errors_remain_separate(self):
        row = next(x for x in self.rows if x["id"] == "ACTIVE_LISTENER_DIED")
        states = {name: "ABSENT" for name in SIX_ROLES}
        states["FILTER_V6"] = "QUERY_FAILED"
        r = evaluate_synthetic_failure(
            row, simulated_close="FAILED", simulated_key_states=states
        )
        self.assertEqual(r.primary_error_id, "ACTIVE_LISTENER_DIED")
        self.assertIn("SIMULATED_SESSION_CLOSE_FAILED", r.cleanup_error_codes)
        self.assertIn("SIMULATED_SIX_KEY_QUERY_FAILED", r.cleanup_error_codes)
        self.assert_no_real_claim(r)

    def test_process_exit_is_not_an_input_or_proof(self):
        import inspect
        parameters = set(inspect.signature(evaluate_synthetic_failure).parameters)
        self.assertNotIn("process_exit_code", parameters)
        self.assertNotIn("process_terminated", parameters)
        self.assertNotIn("wfp_engine", parameters)
        self.assertNotIn("live_guest", parameters)

    def test_synthetic_deadline_threshold_is_not_real_wallclock_proof(self):
        row = next(x for x in self.rows if x["id"] == "INDEPENDENT_SUPERVISOR_TIMEOUT")
        for elapsed, exceeded in ((0, False), (59999, False), (60000, True), (95000, True)):
            with self.subTest(elapsed):
                r = evaluate_synthetic_failure(row, simulated_elapsed_ms=elapsed)
                self.assertEqual(r.simulated_budget_exceeded, exceeded)
                self.assert_no_real_claim(r)

    def test_prewrite_and_postrecovery_failures_cannot_forge_object_proof(self):
        states = {name: "ABSENT" for name in SIX_ROLES}
        for row in self.rows:
            if row["possible_wfp_objects"]:
                continue
            with self.subTest(row["id"]):
                r = evaluate_synthetic_failure(
                    row, simulated_close="SUCCESS", simulated_key_states=states
                )
                self.assertFalse(r.simulated_six_keys_absent)
                self.assert_no_real_claim(r)

    def test_exact_six_roles_reject_missing_extra_or_invalid_state(self):
        row = next(x for x in self.rows if x["id"] == "FILTER_READBACK_MISMATCH")
        valid = {name: "ABSENT" for name in SIX_ROLES}
        for wrong in ({}, {**valid, "UNRELATED_FILTER": "ABSENT"},
                      {name: "ABSENT" for name in SIX_ROLES[:-1]},
                      {**valid, "FILTER_V6": "GUESSED"}):
            with self.subTest(wrong):
                with self.assertRaises(ValueError):
                    evaluate_synthetic_failure(row, simulated_key_states=wrong)

    def test_malformed_scenario_cannot_request_a_go_claim(self):
        row = dict(self.rows[0])
        for invalid in ("PRODUCTION_GO", "ABSENCE_VERIFIED", "PASS"):
            with self.subTest(invalid):
                row["terminal_claim"] = invalid
                with self.assertRaises(ValueError):
                    evaluate_synthetic_failure(row)
        row["terminal_claim"] = "RECOVERY_UNVERIFIED"
        with self.assertRaises(ValueError):
            evaluate_synthetic_failure(row)

    def test_invalid_clock_and_close_states_are_rejected(self):
        row = self.rows[0]
        for clock in (-1, 0.5, True):
            with self.subTest(clock):
                with self.assertRaises(ValueError):
                    evaluate_synthetic_failure(row, simulated_elapsed_ms=clock)
        with self.assertRaises(ValueError):
            evaluate_synthetic_failure(row, simulated_close="TERMINATED_OK")

    def test_no_unsafe_imports_and_approval_remains_not_granted(self):
        tree = ast.parse(ORACLE.read_text(encoding="utf-8"))
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
        self.assertEqual(imports, {"dataclasses", "typing"})
        self.assertEqual(self.manifest["authorization"]["state"], "NOT_GRANTED")
        self.assertFalse(self.manifest["authorization"]["explicit_case_by_case_permission"])


if __name__ == "__main__":
    unittest.main()
