"""Behavioral tests with fabricated clocks and evidence; never run a Guest."""
from dataclasses import FrozenInstanceError, replace
import json
from pathlib import Path
import unittest

from a750p0_source_only_supervisor_model import (
    ACTIVE_BUDGET_MS, OWNED_KEYS, PHASES, PROBE_TIMEOUT_MS,
    Ownership, ProcessIdentity, SyntheticSupervisor, planned_calls,
)

HERE = Path(__file__).resolve().parent


class SyntheticSupervisorTests(unittest.TestCase):
    def setUp(self):
        self.owner = Ownership(
            "synthetic-run", ProcessIdentity(100, "worker-creation-1"),
            ProcessIdentity(101, "supervisor-creation-1"), "synthetic-job-instance",
            "synthetic-writer-engine", "synthetic-readonly-engine",
        )
        self.model = SyntheticSupervisor(self.owner, cleanup_reserve_ms=1000)
        self.now = 0

    def send(self, kind, *, at=None, owner=None, **data):
        self.now = self.now + 1 if at is None else at
        return self.model.step(kind, self.now, self.owner if owner is None else owner,
                               **data)

    def phase(self, phase):
        for invocation, outcome in planned_calls(phase):
            self.send("begin_probe", invocation_id=invocation)
            self.send("probe_result", invocation_id=invocation, outcome=outcome)

    def active(self):
        self.phase("BASELINE")
        self.assertEqual(self.model.snapshot().state, "READY")
        self.send("begin_write")
        self.started = self.now
        self.send("readback_ok")

    def closed(self, status="SUCCESS"):
        self.active()
        self.phase("ACTIVE")
        self.send("close_result", status=status)
        self.send("worker_stopped", worker_exited=True, job_empty=True)

    def absence(self, **overrides):
        data = dict(observer=self.owner.supervisor,
                    engine_id=self.owner.readonly_engine_id, readonly=True,
                    rows=[(role, key, "ABSENT") for role, key in OWNED_KEYS])
        data.update(overrides)
        return self.send("absence_result", **data)

    def assert_no_real_claim(self, result):
        self.assertTrue(result.source_only)
        for name in ("actual_guest_executed", "independent_supervisor_implemented",
                     "independent_absence_proved", "hard_wallclock_proved",
                     "independent_event_attribution_proved", "production_authorized",
                     "active_probe_only_worst_case_fits_budget"):
            self.assertIs(getattr(result, name), False, name)
        self.assertEqual(result.active_probe_only_worst_case_ms, 80000)

    def test_exact_existing_thirty_cell_plan_is_preserved(self):
        plan = json.loads((HERE / "a750p0_source_only_30_case_plan.json").read_text())
        actual = [(invocation, expected + "_EXPECTED")
                  for phase in PHASES for invocation, expected in planned_calls(phase)]
        expected = [(row["invocation_id"], row["expected_outcome"])
                    for row in plan["planned_invocations"]]
        self.assertEqual(actual, expected)
        self.assertEqual(len(set(item[0] for item in actual)), 30)
        self.assertEqual(ACTIVE_BUDGET_MS, plan["bounds"]["max_active_ms_requested"])
        self.assertEqual(PROBE_TIMEOUT_MS, plan["bounds"]["per_probe_timeout_ms_source"])

    def test_complete_synthetic_matrix_still_has_no_real_proof(self):
        self.closed()
        result = self.absence()
        self.assertEqual(result.state, "RECOVERED")
        self.phase("RECOVERED")
        result = self.model.snapshot()
        self.assertEqual(result.state, "COMPLETE")
        self.assertEqual(result.completed_per_phase,
                         (("BASELINE", 10), ("ACTIVE", 10), ("RECOVERED", 10)))
        self.assertEqual(result.terminal_claim,
                         "SIMULATED_MATRIX_COMPLETE_ATTRIBUTION_UNPROVEN")
        self.assert_no_real_claim(result)

    def test_ownership_is_frozen_and_has_distinct_supervisor_and_engine(self):
        with self.assertRaises(FrozenInstanceError):
            self.owner.worker.pid = 102
        with self.assertRaises(AttributeError):
            self.model.ownership = replace(self.owner, job_id="other-job")
        for wrong in (dict(supervisor=self.owner.worker),
                      dict(readonly_engine_id=self.owner.writer_engine_id)):
            with self.subTest(wrong):
                with self.assertRaises(ValueError):
                    replace(self.owner, **wrong)

    def test_pid_reuse_job_change_run_replay_and_engine_change_abort(self):
        for change in (
            dict(worker=replace(self.owner.worker, creation_id="reused-pid")),
            dict(worker=replace(self.owner.worker, pid=200)),
            dict(supervisor=replace(self.owner.supervisor, creation_id="reused-supervisor-pid")),
            dict(job_id="different-job"), dict(run_id="old-run"),
            dict(writer_engine_id="different-writer-engine"),
            dict(readonly_engine_id="different-readonly-engine"),
        ):
            with self.subTest(change):
                self.model = SyntheticSupervisor(self.owner, cleanup_reserve_ms=1000)
                result = self.send("tick", owner=replace(self.owner, **change))
                self.assertEqual(result.primary_error, "OWNERSHIP_MISMATCH")
                self.assertTrue(result.stop_new_probes)
                self.assert_no_real_claim(result)

    def test_baseline_must_complete_before_timer_and_write(self):
        result = self.send("begin_write")
        self.assertEqual(result.primary_error, "WRITE_BEFORE_COMPLETE_BASELINE")
        self.assertEqual(result.terminal_claim, "ABORT_BEFORE_WRITE")

    def test_active_probe_requires_readback(self):
        self.phase("BASELINE")
        self.send("begin_write")
        result = self.send("begin_probe", invocation_id=planned_calls("ACTIVE")[0][0])
        self.assertEqual(result.primary_error, "PROBE_OUT_OF_ORDER")

    def test_result_without_started_probe_and_duplicate_start_abort(self):
        invocation, outcome = planned_calls("BASELINE")[0]
        result = self.send("probe_result", invocation_id=invocation, outcome=outcome)
        self.assertEqual(result.primary_error, "PROBE_RESULT_WITHOUT_START")
        self.setUp()
        self.send("begin_probe", invocation_id=invocation)
        result = self.send("begin_probe", invocation_id=invocation)
        self.assertEqual(result.primary_error, "OVERLAPPING_PROBE")

    def test_skipped_identity_duplicate_result_and_wrong_phase_abort(self):
        for invocation in (planned_calls("BASELINE")[1][0],
                           planned_calls("ACTIVE")[0][0], "UNKNOWN"):
            with self.subTest(invocation):
                self.setUp()
                result = self.send("begin_probe", invocation_id=invocation)
                self.assertEqual(result.primary_error, "PROBE_ID_MISMATCH")
        self.setUp()
        invocation, outcome = planned_calls("BASELINE")[0]
        self.send("begin_probe", invocation_id=invocation)
        self.send("probe_result", invocation_id=invocation, outcome=outcome)
        result = self.send("probe_result", invocation_id=invocation, outcome=outcome)
        self.assertEqual(result.primary_error, "PROBE_ID_MISMATCH")

    def test_first_failure_permanently_stops_new_probes(self):
        self.active()
        invocation = planned_calls("ACTIVE")[0][0]
        self.send("begin_probe", invocation_id=invocation)
        result = self.send("probe_result", invocation_id=invocation, outcome="BLOCK")
        self.assertEqual(result.primary_error, "PROBE_OUTCOME_MISMATCH")
        self.send("failure", error="SECOND_ERROR")
        self.send("begin_probe", invocation_id=invocation)
        self.send("probe_result", invocation_id=invocation, outcome="PASS")
        result = self.model.snapshot()
        self.assertEqual(result.primary_error, "PROBE_OUTCOME_MISMATCH")
        self.assertEqual(dict(result.completed_per_phase)["ACTIVE"], 0)
        self.assertTrue(result.stop_new_probes)

    def test_each_failure_contract_error_is_latched_without_runtime_claim(self):
        contract = json.loads((HERE / "a750p0_source_only_failure_injection_contract.json").read_text())
        for scenario in contract["scenarios"]:
            with self.subTest(scenario["id"]):
                self.setUp()
                self.active()
                result = self.send("failure", error=scenario["id"])
                self.assertEqual(result.primary_error, scenario["id"])
                self.assertTrue(result.stop_new_probes)
                self.assert_no_real_claim(result)

    def test_probe_timeout_is_checked_on_result_and_independent_tick(self):
        for event in ("tick", "probe_result"):
            with self.subTest(event):
                self.setUp()
                self.active()
                invocation, outcome = planned_calls("ACTIVE")[0]
                self.send("begin_probe", invocation_id=invocation)
                data = {} if event == "tick" else dict(invocation_id=invocation, outcome=outcome)
                result = self.send(event, at=self.now + 8000, **data)
                self.assertEqual(result.primary_error, "PROBE_TIMEOUT")

    def test_admission_leaves_cleanup_reserve_and_does_not_relax_deadline(self):
        self.active()
        invocation = planned_calls("ACTIVE")[0][0]
        result = self.send("begin_probe", at=self.started + 51000, invocation_id=invocation)
        self.assertEqual(result.primary_error, "INSUFFICIENT_ACTIVE_BUDGET")
        self.assertEqual(dict(result.completed_per_phase)["ACTIVE"], 0)
        self.assert_no_real_claim(result)

    def test_long_calls_cannot_complete_the_ten_case_active_matrix(self):
        self.active()
        for invocation, outcome in planned_calls("ACTIVE"):
            result = self.send("begin_probe", invocation_id=invocation)
            if result.primary_error:
                break
            self.send("probe_result", at=self.now + 7999,
                      invocation_id=invocation, outcome=outcome)
        result = self.model.snapshot()
        self.assertEqual(result.primary_error, "INSUFFICIENT_ACTIVE_BUDGET")
        self.assertLess(dict(result.completed_per_phase)["ACTIVE"], 10)
        self.assert_no_real_claim(result)

    def test_deadline_includes_close_and_independent_absence(self):
        self.closed()
        self.now = self.started + 60000 - 1
        result = self.absence()  # Exactly 60,000 ms is already expired.
        self.assertEqual(result.primary_error, "ACTIVE_DEADLINE_EXCEEDED")
        self.assertTrue(result.simulated_six_keys_absent)
        self.assertEqual(result.state, "HALTED")
        self.assertTrue(result.stop_new_probes)
        self.assert_no_real_claim(result)

    def test_clock_reversal_invalid_type_and_invalid_message_fail_closed(self):
        for clock, expected in ((-1, "INVALID_CLOCK"), (True, "INVALID_CLOCK"),
                                (0.1, "INVALID_CLOCK"), (0, "CLOCK_REVERSED")):
            with self.subTest(clock):
                self.setUp()
                self.send("tick", at=1)
                result = self.send("tick", at=clock)
                self.assertEqual(result.primary_error, expected)
        for kind, data in (("grant_approval", {}), ("tick", {"ignore_deadline": True}),
                           ("failure", {})):
            with self.subTest(kind):
                self.setUp()
                result = self.send(kind, **data)
                self.assertEqual(result.primary_error, "INVALID_MESSAGE")
                self.assertTrue(result.stop_new_probes)

    def test_worker_exit_and_close_alone_do_not_prove_absence(self):
        self.closed()
        result = self.model.snapshot()
        self.assertFalse(result.simulated_six_keys_absent)
        self.assertTrue(result.stop_new_probes)
        self.assertEqual(result.terminal_claim, "RECOVERY_UNVERIFIED")

    def test_early_worker_exit_prevents_later_probe_start(self):
        self.active()
        result = self.send("worker_stopped", worker_exited=True, job_empty=True)
        self.assertEqual(result.primary_error, "WORKER_STOP_BEFORE_ACTIVE_COMPLETION")
        self.send("begin_probe", invocation_id=planned_calls("ACTIVE")[0][0])
        self.assertEqual(dict(self.model.snapshot().completed_per_phase)["ACTIVE"], 0)

    def test_absence_before_closure_or_worker_stop_is_never_accepted(self):
        for close_first in (False, True):
            with self.subTest(close_first):
                self.setUp()
                self.active()
                self.phase("ACTIVE")
                if close_first:
                    self.send("close_result", status="SUCCESS")
                result = self.absence()
                self.assertFalse(result.simulated_six_keys_absent)
                self.assertIn("ABSENCE_BEFORE_WORKER_AND_SESSION_CLOSURE", result.cleanup_errors)

    def test_close_failure_does_not_disappear_when_six_keys_are_absent(self):
        self.closed(status="FAILED")
        result = self.absence()
        self.assertTrue(result.simulated_six_keys_absent)
        self.assertIn("SESSION_CLOSE_FAILED", result.cleanup_errors)
        self.assertEqual(result.state, "HALTED")
        self.assertEqual(result.terminal_claim, "RECOVERY_UNVERIFIED")
        self.assertTrue(result.stop_new_probes)

    def test_primary_cleanup_and_absence_failures_are_retained_separately(self):
        self.active()
        self.send("failure", error="ACTIVE_LISTENER_DIED")
        self.send("close_result", status="FAILED")
        self.send("worker_stopped", worker_exited=True, job_empty=True)
        rows = [(role, key, "QUERY_FAILED") for role, key in OWNED_KEYS]
        result = self.absence(rows=rows)
        self.assertEqual(result.primary_error, "ACTIVE_LISTENER_DIED")
        self.assertEqual(result.cleanup_errors,
                         ("SESSION_CLOSE_FAILED", "OWNED_KEY_PRESENT_OR_UNREADABLE"))

    def test_absence_requires_frozen_independent_observer_and_readonly_engine(self):
        for wrong in (dict(observer=self.owner.worker),
                      dict(observer=replace(self.owner.supervisor, creation_id="pid-reused")),
                      dict(engine_id=self.owner.writer_engine_id), dict(readonly=False),
                      dict(readonly=1)):
            with self.subTest(wrong):
                self.setUp()
                self.closed()
                result = self.absence(**wrong)
                self.assertIn("ABSENCE_OBSERVER_NOT_INDEPENDENT", result.cleanup_errors)
                self.assertFalse(result.simulated_six_keys_absent)

    def test_six_keys_must_be_complete_unique_and_exact(self):
        valid = [(role, key, "ABSENT") for role, key in OWNED_KEYS]
        wrong_rows = (valid[:-1], valid + [valid[0]], valid[:-1] + [valid[0]],
                      [("UNKNOWN", valid[0][1], "ABSENT")] + valid[1:],
                      [(valid[0][0], "wrong-guid", "ABSENT")] + valid[1:],
                      [(None, None, "ABSENT")] + valid[1:],
                      [None] + valid[1:], None)
        for rows in wrong_rows:
            with self.subTest(rows):
                self.setUp()
                self.closed()
                result = self.absence(rows=rows)
                self.assertIn("ABSENCE_SCOPE_MISMATCH", result.cleanup_errors)
                self.assertFalse(result.simulated_six_keys_absent)
        self.setUp()
        self.closed()
        self.assertEqual(self.absence(rows=list(reversed(valid))).state, "RECOVERED")

    def test_each_residual_or_unreadable_key_blocks_recovery(self):
        for index in range(6):
            for status in ("PRESENT", "QUERY_FAILED", "UNKNOWN"):
                with self.subTest(index=index, status=status):
                    self.setUp()
                    self.closed()
                    rows = [(role, key, "ABSENT") for role, key in OWNED_KEYS]
                    rows[index] = (*rows[index][:2], status)
                    result = self.absence(rows=rows)
                    self.assertFalse(result.simulated_six_keys_absent)
                    self.assertEqual(result.state, "HALTED")
                    self.assertTrue(result.stop_new_probes)

    def test_cleanup_replay_cannot_clear_failure_or_restart_recovered_phase(self):
        self.closed()
        self.absence()
        invocation, outcome = planned_calls("RECOVERED")[0]
        self.send("begin_probe", invocation_id=invocation)
        self.send("probe_result", invocation_id=invocation, outcome=outcome)
        result = self.absence()
        self.assertIn("DUPLICATE_ABSENCE_RESULT", result.cleanup_errors)
        self.assertEqual(result.terminal_claim, "RECOVERY_UNVERIFIED")
        self.assertTrue(result.stop_new_probes)
        self.assertEqual(dict(result.completed_per_phase)["RECOVERED"], 1)

    def test_successful_cleanup_after_first_failure_never_restarts_probes(self):
        self.active()
        self.send("failure", error="GUARD_LOST")
        self.send("close_result", status="SUCCESS")
        self.send("worker_stopped", worker_exited=True, job_empty=True)
        result = self.absence()
        self.assertTrue(result.simulated_six_keys_absent)
        self.assertEqual(result.primary_error, "GUARD_LOST")
        self.assertEqual(result.state, "HALTED")
        self.assertEqual(result.terminal_claim, "RECOVERED_BEHAVIOR_UNVERIFIED")
        self.send("begin_probe", invocation_id=planned_calls("RECOVERED")[0][0])
        self.assertEqual(dict(self.model.snapshot().completed_per_phase)["RECOVERED"], 0)

    def test_nonempty_job_and_nonboolean_exit_do_not_authorize_recovery(self):
        for exited, empty in ((True, False), (False, True), (1, True), (True, 1)):
            with self.subTest(exited=exited, empty=empty):
                self.setUp()
                self.active()
                self.phase("ACTIVE")
                self.send("close_result", status="SUCCESS")
                self.send("worker_stopped", worker_exited=exited, job_empty=empty)
                result = self.absence()
                self.assertIn("WORKER_OR_JOB_NOT_STOPPED", result.cleanup_errors)
                self.assertFalse(result.simulated_six_keys_absent)
                self.assertTrue(result.stop_new_probes)

    def test_replayed_close_or_stop_is_rejected_without_overwriting_evidence(self):
        for kind, data, error in (
            ("close_result", dict(status="FAILED"), "DUPLICATE_CLOSE_RESULT"),
            ("worker_stopped", dict(worker_exited=True, job_empty=True), "DUPLICATE_WORKER_STOP"),
        ):
            with self.subTest(kind):
                self.setUp()
                self.closed()
                self.send(kind, **data)
                result = self.absence()
                self.assertIn(error, result.cleanup_errors)
                self.assertEqual(result.state, "HALTED")
                self.assertEqual(result.terminal_claim, "RECOVERY_UNVERIFIED")
                self.assertTrue(result.stop_new_probes)

    def test_cleanup_without_a_modeled_write_is_invalid(self):
        result = self.send("close_result", status="SUCCESS")
        self.assertEqual(result.primary_error, "CLEANUP_BEFORE_WRITE")
        self.assertEqual(result.terminal_claim, "ABORT_BEFORE_WRITE")

    def test_recovered_probe_failure_and_postcompletion_message_cannot_claim_complete(self):
        self.closed()
        self.absence()
        invocation = planned_calls("RECOVERED")[0][0]
        self.send("begin_probe", invocation_id=invocation)
        result = self.send("probe_result", invocation_id=invocation, outcome="BLOCK")
        self.assertEqual(result.primary_error, "PROBE_OUTCOME_MISMATCH")
        self.assertEqual(result.terminal_claim, "RECOVERED_BEHAVIOR_UNVERIFIED")
        self.setUp()
        self.closed()
        self.absence()
        self.phase("RECOVERED")
        result = self.send("tick")
        self.assertEqual(result.primary_error, "MESSAGE_AFTER_COMPLETION")
        self.assertNotEqual(result.terminal_claim, "SIMULATED_MATRIX_COMPLETE_ATTRIBUTION_UNPROVEN")

    def test_invalid_configuration_cannot_relax_limits(self):
        for reserve in (0, -1, True, 1.5, 60000, 80000):
            with self.subTest(reserve):
                with self.assertRaises(ValueError):
                    SyntheticSupervisor(self.owner, cleanup_reserve_ms=reserve)
        with self.assertRaises(ValueError):
            ProcessIdentity(True, "not-a-pid")


if __name__ == "__main__":
    unittest.main()
