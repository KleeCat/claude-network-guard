"""Safety-only P0G4 audit-change proposal contract; this cannot modify audit policy."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent
PROPOSAL = ROOT / "a750p0g4_proposed_audit_change_scope.json"
MANIFEST = ROOT / "a732_wfp_guest_approval_manifest.json"
P0G3 = ROOT / "wfp_lab" / "A750P0G3-READONLY-SECURITY-WFP-AUDIT-AVAILABILITY.ps1"

class ProposedAuditChangeScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = json.loads(PROPOSAL.read_text(encoding="utf-8"))
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        cls.g3 = P0G3.read_text(encoding="utf-8")

    def test_document_only_no_grant(self):
        p = self.p
        self.assertEqual(p["schema"], "CNG_A750P0G4_AUDIT_CHANGE_REVIEW_SCOPE_V1")
        self.assertEqual(p["source_type"], "SOURCE_ONLY_UNEXECUTED_APPROVAL_PROPOSAL")
        self.assertEqual(p["authorization_state"], "NOT_GRANTED")
        self.assertFalse(p["active_change_allowed"])
        self.assertEqual(p["production"], "NO_GO")
        self.assertEqual(self.manifest["authorization"]["state"], "NOT_GRANTED")
        self.assertFalse(self.manifest["authorization"]["explicit_case_by_case_permission"])
        self.assertFalse(self.manifest["authorization"]["automatic_execution_allowed"])

    def test_scope_is_exactly_disposable_isolated_guest(self):
        guest = self.p["guest"]
        self.assertEqual(guest["id"], self.manifest["scope"]["guest_id"])
        self.assertEqual(guest["type"], "EXISTING_DISPOSABLE_OFFLINE_GUEST_ONLY")
        self.assertEqual(guest["host_vm_network_adapters_required"], 0)
        self.assertEqual(guest["guest_physical_nics_required"], 0)
        self.assertFalse(guest["external_network_egress_allowed"])
        self.assertFalse(guest["original_vm_or_checkpoint_mutation_allowed"])

    def test_exact_two_subcategory_guids_and_restoration(self):
        p = self.p
        a, b = p["proposed_subcategories"]
        self.assertEqual(len(p["proposed_subcategories"]), 2)
        self.assertEqual(
            (a["guid"], b["guid"]),
            ("{0CCE9226-69AE-11D9-BED3-505054503030}",
             "{0CCE9225-69AE-11D9-BED3-505054503030}")
        )
        self.assertEqual(a["proposed_temp_mode"], "SUCCESS_AND_FAILURE")
        self.assertEqual(b["proposed_temp_mode"], "FAILURE")
        for item in (a,b):
            self.assertIn(item["guid"], self.g3)
            self.assertEqual(item["observed_p0g3"], "NONE")
            self.assertEqual(item["restore_to"], "EXACT_SAVED_FRESH_PRECHANGE_STATE")

    def test_real_observation_is_bounded_not_approval(self):
        o = self.p["actual_readonly_evidence"]
        self.assertEqual(o["run_tag"], "20261030T090746Z")
        self.assertEqual(o["connection_audit"], "NONE")
        self.assertEqual(o["packet_drop_audit"], "NONE")
        self.assertTrue(o["security_log_enabled"])
        self.assertEqual(o["security_log_record_count_total"], 3206)
        self.assertEqual(o["security_event_ids"], [5152,5153,5156,5157])
        self.assertEqual(o["bounded_seconds"], 1800)
        self.assertEqual(o["matching_events"], 0)
        self.assertTrue(o["query_completed"])
        self.assertFalse(o["independent_filter_attribution"])

    def test_no_execution_until_rollback_and_approval(self):
        p = self.p
        self.assertEqual(p["proposed_window_seconds"], 180)
        pre = set(p["preconditions"])
        self.assertIn("EXPLICIT_CASE_SPECIFIC_HUMAN_APPROVAL_FOR_AUDIT_POLICY_CHANGE", pre)
        self.assertIn("INDEPENDENT_ROLLBACK_SUPERVISOR_IMPLEMENTED_AND_TESTED", pre)
        self.assertIn("ABORT_IF_FRESH_BEFORE_STATE_DIFFERS_FROM_REVIEWED_NONE", pre)
        self.assertIn("RECORD_EXACT_TWO_PRECHANGE_SETTINGS_BEFORE_MUTATION", pre)
        self.assertIn("NO_ACTIVE_WRITER_OR_SYNTHETIC_TRAFFIC_WITH_AUDIT_ONLY_PERMISSION", pre)
        self.assertFalse(p["safety"]["rollback_ready"])
        self.assertFalse(p["safety"]["independent_rollback_supervisor_implemented"])

    def test_no_mutating_rights_are_implicitly_enabled(self):
        safe = self.p["safety"]
        for name in (
            "auditpol_set_allowed_now", "wfp_writer_build_allowed",
            "wfp_writer_execution_allowed", "wfp_object_writes_allowed",
            "wfp_option_writes_allowed", "vm_network_changes_allowed",
            "network_probes_allowed", "checkpoint_auto_restore_allowed",
            "raw_security_log_export_allowed", "actual_audit_change_performed",
            "actual_rollback_performed", "independent_attribution_proved",
            "hard_timing_guarantee_proved"
        ):
            with self.subTest(name):
                self.assertFalse(safe[name])
        self.assertTrue(safe["success_events_could_increase_security_log_volume"])

    def test_never_conflate_setting_change_with_event_attribution(self):
        p = self.p
        self.assertIn(
            "AUDIT_ONLY_ENABLEMENT_CANNOT_RETROACTIVELY_CREATE_EVENTS",
            p["claim_boundaries"],
        )
        self.assertIn(
            "NO_NEW_FILTER_ATTRIBUTION_WITHOUT_APPROVED_ACTIVE_CASE_AND_MATCHING_INDEPENDENT_EVENT",
            p["claim_boundaries"],
        )
        self.assertIn("NO_PRODUCTION_GO", p["claim_boundaries"])

    def test_independent_restoration_is_mandatory(self):
        steps = self.p["proposed_sequence"]
        self.assertEqual(len(steps), 8)
        self.assertIn(
            "RESTORE_TWO_EXACT_PRECHANGE_SETTINGS_IN_FINALLY_OR_SEPARATE_WATCHDOG",
            steps,
        )
        self.assertIn(
            "INDEPENDENTLY_VERIFY_RESTORED_SETTINGS_AND_HOST_GUEST_GUARDS",
            steps,
        )
        self.assertIn(
            "FAIL_CLOSED_WITH_PRIMARY_AND_CLEANUP_ERRORS_SEPARATE", steps
        )


if __name__ == "__main__":
    unittest.main()
