"""Pure source-only safety contracts; no WFP, network, VM, audit or writer execution.

These are *proposed* failure-injection cases. Every outcome remains NOT_RUN.
"""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = ROOT / "a750p0_source_only_failure_injection_contract.json"
MATRIX = ROOT / "a750p0_source_only_30_case_plan.json"
CANDIDATE = ROOT / "wfp_lab" / "CNG-WfpLab-A750P0-CorrectedCandidate-NotReady.cpp"
MANIFEST = ROOT / "a732_wfp_guest_approval_manifest.json"

STAGES = (
    "PREFLIGHT", "BASELINE", "PRECOMMIT", "TRANSACTION",
    "ACTIVE_READBACK", "ACTIVE_PROBES", "CLOSE", "ABSENCE",
    "RECOVERED", "EVIDENCE",
)
PREWRITE = {"PREFLIGHT", "BASELINE", "PRECOMMIT"}
MAYBE_OWNED = {
    "TRANSACTION", "ACTIVE_READBACK", "ACTIVE_PROBES", "CLOSE", "ABSENCE",
}
EXPECTED_IDS = (
    "HOST_GUARD_FAILURE",
    "GUEST_ISOLATION_FAILURE",
    "TARGET_EXE_IDENTITY_MISMATCH",
    "NONTARGET_APPID_IDENTITY_MISMATCH",
    "LISTENER_NOT_READY",
    "BASELINE_TARGET_MISMATCH",
    "BASELINE_NONTARGET_MISMATCH",
    "GUID_COLLISION_PRECOMMIT",
    "GUEST_GUARD_LOST_BEFORE_COMMIT",
    "TRANSACTION_ADD_REJECTED",
    "TRANSACTION_COMMIT_FAILED",
    "FILTER_READBACK_MISMATCH",
    "BFE_FILTER_ID_DUPLICATE",
    "ACTIVE_TARGET_CASE_MISMATCH",
    "ACTIVE_NONTARGET_CASE_MISMATCH",
    "ACTIVE_LISTENER_DIED",
    "ACTIVE_EXACT_CHILD_JOB_CLEANUP_FAILURE",
    "ACTIVE_GUEST_ISOLATION_LOST",
    "ACTIVE_COOPERATIVE_DEADLINE_OVER",
    "INDEPENDENT_SUPERVISOR_TIMEOUT",
    "DYNAMIC_SESSION_CLOSE_FAILED",
    "SIX_KEY_ABSENCE_QUERY_FAILED",
    "SIX_KEY_RESIDUAL_OBJECT_FOUND",
    "RECOVERED_TARGET_CASE_MISMATCH",
    "RECOVERED_NONTARGET_CASE_MISMATCH",
    "INDEPENDENT_EVENT_EVIDENCE_MISSING",
)
SIX = (
    "PROVIDER", "SUBLAYER", "FILTER_V4_ADDRESS",
    "FILTER_V4_PORT", "FILTER_V4_PROTOCOL", "FILTER_V6",
)


def git_blob_sha1(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") +
                        b"\0" + data).hexdigest()


class SourceOnlyFailureContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = json.loads(SPEC.read_text(encoding="utf-8"))
        cls.matrix = json.loads(MATRIX.read_text(encoding="utf-8"))
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        cls.source = CANDIDATE.read_text(encoding="utf-8")

    def test_proposal_only_and_no_approval(self):
        c = self.c
        self.assertEqual(c["schema"], "CNG_A750P0_SOURCE_ONLY_FAILURE_INJECTION_CONTRACT_V1")
        self.assertEqual(c["document_type"], "UNEXECUTED_REVIEW_SPEC_NOT_AUTHORIZATION")
        self.assertEqual(c["authorization_state"], "NOT_GRANTED")
        self.assertEqual(c["production_state"], "NO_GO")
        self.assertEqual(c["writer_state"], "NOT_READY_NOT_BUILT_NOT_RUN")
        self.assertTrue(c["source_only"])
        self.assertEqual(self.manifest["authorization"]["state"], "NOT_GRANTED")
        self.assertFalse(self.manifest["authorization"]["automatic_execution_allowed"])
        self.assertFalse(self.manifest["authorization"]["explicit_case_by_case_permission"])

    def test_exact_version_pins_and_compile_barrier(self):
        c = self.c
        self.assertEqual(git_blob_sha1(MATRIX.read_bytes()), c["source_plan_git_blob_sha1"])
        self.assertEqual(git_blob_sha1(CANDIDATE.read_bytes()), c["candidate_source_git_blob_sha1"])
        self.assertEqual(git_blob_sha1(MANIFEST.read_bytes()), c["approval_manifest_git_blob_sha1"])
        self.assertIn("#error CNG_A750P0_WRITER_NOT_READY", self.source)
        self.assertIn("hard_deadline=UNVERIFIED", self.source)

    def test_failure_scenario_ids_are_complete_and_unique(self):
        rows = self.c["scenarios"]
        self.assertEqual(len(rows), 26)
        self.assertEqual(tuple(x["id"] for x in rows), EXPECTED_IDS)
        self.assertEqual(len({x["id"] for x in rows}), len(rows))
        self.assertEqual({x["stage"] for x in rows}, set(STAGES))

    def test_all_failure_injections_are_unexecuted(self):
        for s in self.c["scenarios"]:
            with self.subTest(s["id"]):
                self.assertFalse(s["approved_to_execute"])
                self.assertEqual(s["actual_test_result"], "NOT_RUN")
                self.assertFalse(s["launch_further_probes_after_first_failure"])
                self.assertFalse(s["hard_deadline_proved"])
                self.assertFalse(s["independent_attribution_proved"])
                self.assertTrue(s["preserve_primary_error"])
                self.assertTrue(s["preserve_secondary_cleanup_error_separately"])

    def test_fail_closed_terminal_claims_never_mark_success(self):
        allowed = {
            "ABORT_BEFORE_WRITE", "RECOVERY_UNVERIFIED",
            "RECOVERED_BEHAVIOR_UNVERIFIED", "ATTRIBUTION_UNPROVEN",
        }
        self.assertEqual({s["terminal_claim"] for s in self.c["scenarios"]}, allowed)
        for s in self.c["scenarios"]:
            self.assertIn(s["terminal_claim"], allowed)
            self.assertNotIn(s["terminal_claim"], {"PASS", "PRODUCTION_GO", "ABSENCE_VERIFIED"})

    def test_prewrite_failures_have_no_objects_and_no_cleanup(self):
        for s in self.c["scenarios"]:
            if s["stage"] in PREWRITE:
                with self.subTest(s["id"]):
                    self.assertFalse(s["possible_wfp_objects"])
                    self.assertEqual(s["required_response"], "NONE")
                    self.assertEqual(s["terminal_claim"], "ABORT_BEFORE_WRITE")

    def test_possible_objects_require_conservative_cleanup_and_no_proof(self):
        for s in self.c["scenarios"]:
            if s["stage"] in MAYBE_OWNED:
                with self.subTest(s["id"]):
                    self.assertTrue(s["possible_wfp_objects"])
                    self.assertNotEqual(s["required_response"], "NONE")
                    self.assertEqual(s["terminal_claim"], "RECOVERY_UNVERIFIED")
                    self.assertTrue(
                        any(x in s["required_response"]
                            for x in ("SIX_KEY", "RESIDUAL", "ABSENCE"))
                    )

    def test_recovered_phase_failure_does_not_claim_recovery(self):
        for s in self.c["scenarios"]:
            if s["stage"] == "RECOVERED":
                self.assertFalse(s["possible_wfp_objects"])
                self.assertEqual(s["terminal_claim"], "RECOVERED_BEHAVIOR_UNVERIFIED")

    def test_event_missing_keeps_attribution_unproven(self):
        matching = [s for s in self.c["scenarios"] if s["stage"] == "EVIDENCE"]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["terminal_claim"], "ATTRIBUTION_UNPROVEN")
        req = self.c["unverified_runtime_requirements"]
        self.assertEqual(req["audit_connection_state"], "NONE")
        self.assertEqual(req["audit_packet_drop_state"], "NONE")
        self.assertEqual(req["p0g3_security_target_events_last_1800_seconds"], 0)
        self.assertFalse(req["passive_wfp_event_attribution_verified"])

    def test_sixty_second_cooperative_limit_is_not_hard_deadline_proof(self):
        req = self.c["unverified_runtime_requirements"]
        self.assertEqual(req["source_cooperative_budget_ms"], 60000)
        self.assertEqual(req["source_single_probe_timeout_ms"], 8000)
        for key in (
            "independent_hard_60000_ms_cutoff_proved",
            "independent_supervisor_implemented",
            "all_six_object_absence_verified", "recovered_matrix_verified",
        ):
            self.assertFalse(req[key])

    def test_exact_six_objects_and_no_broad_cleanup(self):
        self.assertEqual(tuple(self.c["six_owned_objects"]), SIX)
        invariants = set(self.c["failure_handling_invariants"])
        self.assertIn("INDEPENDENT_READ_ONLY_ENGINE_CHECK_OF_EXACT_SIX_KEYS_REQUIRED", invariants)
        self.assertIn("NEVER_DELETE_UNRELATED_WFP_OBJECTS", invariants)
        self.assertIn("DO_NOT_AUTO_RESTORE_CHECKPOINT", invariants)
        self.assertIn("NEVER_INFER_SIX_OBJECT_ABSENCE_FROM_PROCESS_EXIT", invariants)
        self.assertIn("KEEP_PRIMARY_AND_CLEANUP_ERRORS_SEPARATE", invariants)

    def test_matrix_is_frozen_and_not_run(self):
        p = self.c["frozen_matrix"]
        self.assertEqual(p["planned_invocations"], 30)
        self.assertEqual(p["actual_invocations"], 0)
        self.assertEqual(p["phases"], ["BASELINE", "ACTIVE", "RECOVERED"])
        self.assertEqual(p["identities"], ["TARGET", "NONTARGET"])
        self.assertEqual(p["cases_per_identity_per_phase"], 5)
        self.assertEqual(len(self.matrix["planned_invocations"]), 30)
        self.assertEqual(
            {x["run_state"] for x in self.matrix["planned_invocations"]},
            {"NOT_RUN"},
        )

    def test_scope_is_explicitly_no_io_no_policy_change(self):
        self.assertEqual(
            set(self.c["scope"]),
            {
                "SOURCE_CONTRACT_ONLY", "NO_NETWORK", "NO_VM_ACCESS",
                "NO_WRITER_COMPILE", "NO_AUDITPOL_SET",
                "NO_WFP_OPTION_MUTATION", "NO_WFP_OBJECT_MUTATION",
            },
        )


if __name__ == "__main__":
    unittest.main()
