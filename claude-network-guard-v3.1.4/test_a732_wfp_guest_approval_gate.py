"""A.7.32 only-stdlib refusal tests for independent disposable WFP GUEST plans.

No test calls WFP, a VM, network, subprocess, service or host utility.
Everything is a self-contained dict and a read-only local JSON file.
"""
from __future__ import annotations
import ast
import copy
import hashlib
import unittest
from pathlib import Path
import a732_wfp_guest_approval_gate as gate

HERE = Path(__file__).parent
PIN_GATE_SHA256 = "DD99593FD8953C30962A20D44015D28CFAADD7B6A7BD5E8742F124577327DF04"
# Pin the observed A746 VM/restore evidence revision (Git blob 177720f9...),
# whose authorization fields still remain NOT_GRANTED. This updates only the
# regression fixture pin; the manifest and approval evaluator are unchanged.
PIN_MANIFEST_SHA256 = "2A870581C44C2C86ACE1318EFF9B5E72CBC7F8147097719A1CADA1DCEA28ED34"


class A732NoAutoApprovalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.draft = gate.load_read_only()

    def record(self):
        return copy.deepcopy(self.draft)

    def assert_blocked_by(self, record, expected):
        state, reasons = gate.evaluate(record)
        self.assertEqual(state, gate.BLOCKED)
        self.assertIn(expected, reasons)

    def synthetic_complete(self):
        """Only synthetic complete FACTS. Approval is always NOT_GRANTED."""
        data = self.record()
        for section, field in gate.REQUIRED_TEXT:
            data[section][field] = "CNG-TEST-SYNTHETIC-" + section + "-" + field
        for section, field in gate.REQUIRED_SHA:
            data[section][field] = "A" * 64
        for section, field in gate.REQUIRED_GUID:
            data[section][field] = "00000000-1111-2222-3333-444444444444"
        for section, field in gate.REQUIRED_TRUE:
            data[section][field] = True
        data["scope"]["expected_test_appids"] = ["CNG-TEST-APPID-DUMMY"]
        data["rollback"]["planned_exact_object_manifest"] = [
            {"type":"provider","guid":"00000000-1111-2222-3333-444444444441"},
            {"type":"sublayer","guid":"00000000-1111-2222-3333-444444444442"},
            {"type":"filter","guid":"00000000-1111-2222-3333-444444444443"},
        ]
        return data

    def test_gate_file_sha_pinned(self):
        body = (HERE/"a732_wfp_guest_approval_gate.py").read_bytes()
        self.assertEqual(hashlib.sha256(body).hexdigest().upper(), PIN_GATE_SHA256)

    def test_manifest_file_sha_pinned(self):
        body = (HERE/"a732_wfp_guest_approval_manifest.json").read_bytes()
        self.assertEqual(hashlib.sha256(body).hexdigest().upper(), PIN_MANIFEST_SHA256)

    def test_draft_schema_valid_but_blocked(self):
        self.assertEqual(gate.structural_findings(self.draft), [])
        state, errors = gate.evaluate(self.draft)
        self.assertEqual(state, gate.BLOCKED)
        self.assertGreater(len(errors), 15)

    def test_even_complete_fact_sheet_requires_separate_human_review(self):
        manifest = self.synthetic_complete()
        self.assertEqual(gate.structural_findings(manifest), [])
        state, reasons = gate.evaluate(manifest)
        self.assertEqual(state, gate.REVIEW)
        self.assertEqual(reasons, ["EXTERNAL_HUMAN_APPROVAL_REQUIRED_AND_NOT_SUPPLIED"])

    def test_manifest_not_dict_rejected(self):
        self.assert_blocked_by([], "NOT_AN_OBJECT")

    def test_unknown_schema_rejected(self):
        r = self.record()
        r["schema"] = "forged"
        self.assert_blocked_by(r, "SCHEMA_CHANGED")

    def test_out_of_scope_case_rejected(self):
        r = self.record()
        r["stage"] = "A7-02"
        self.assert_blocked_by(r, "CASE_OUTSIDE_A7_01")

    def test_fake_approved_state_rejected(self):
        r = self.record()
        r["state"] = "APPROVED_TO_RUN"
        self.assert_blocked_by(r, "MANIFEST_MUST_REMAIN_UNAPPROVED")

    def test_fake_approval_token_rejected(self):
        r = self.record()
        r["authorization"]["decision_token"] = "I approve"
        self.assert_blocked_by(r, "FORGED_OR_STALE_AUTOMATIC_APPROVAL")

    def test_forged_explicit_permission_rejected(self):
        r = self.record()
        r["authorization"]["explicit_case_by_case_permission"] = True
        self.assert_blocked_by(r, "FORGED_OR_STALE_AUTOMATIC_APPROVAL")

    def test_auto_executable_flag_rejected(self):
        r = self.record()
        r["authorization"]["automatic_execution_allowed"] = True
        self.assert_blocked_by(r, "FORGED_OR_STALE_AUTOMATIC_APPROVAL")

    def test_original_cng_vm_cannot_be_used(self):
        r = self.record()
        r["scope"]["original_cng_wfp_lab_used"] = True
        self.assert_blocked_by(r, "UNSAFE_TRUE_scope_original_cng_wfp_lab_used")

    def test_original_vm_name_as_guest_id_rejected(self):
        r = self.record()
        r["scope"]["guest_id"] = "CNG-WFP-Lab"
        self.assert_blocked_by(r, "ORIGINAL_VM_OR_HOST_CANNOT_BE_TEST_GUEST")

    def test_host_mutation_rejected(self):
        r = self.record()
        r["scope"]["host_or_current_vm_mutation"] = True
        self.assert_blocked_by(r, "UNSAFE_TRUE_scope_host_or_current_vm_mutation")

    def test_real_claude_clash_wsl_context_rejected(self):
        r = self.record()
        r["scope"]["real_claude_clash_wsl_or_chatgpt_involved"] = True
        self.assert_blocked_by(r, "UNSAFE_TRUE_scope_real_claude_clash_wsl_or_chatgpt_involved")

    def test_external_egress_rejected(self):
        r = self.record()
        r["scope"]["any_external_egress"] = True
        self.assert_blocked_by(r, "UNSAFE_TRUE_scope_any_external_egress")

    def test_rollback_relying_on_guest_network_rejected(self):
        r = self.record()
        r["rollback"]["rollback_requires_guest_network"] = True
        self.assert_blocked_by(r, "UNSAFE_TRUE_rollback_rollback_requires_guest_network")

    def test_capturing_real_user_network_metadata_rejected(self):
        r = self.record()
        r["evidence"]["real_user_network_metadata_in_artifacts"] = True
        self.assert_blocked_by(r, "UNSAFE_TRUE_evidence_real_user_network_metadata_in_artifacts")

    def test_raw_credentials_in_artifacts_rejected(self):
        r = self.record()
        r["evidence"]["raw_credentials_in_artifacts"] = True
        self.assert_blocked_by(r, "UNSAFE_TRUE_evidence_raw_credentials_in_artifacts")

    def test_wfp_netevents_option_changes_rejected(self):
        r = self.record()
        r["evidence"]["netevents_or_capture_option_changes_allowed"] = True
        self.assert_blocked_by(r, "UNSAFE_TRUE_evidence_netevents_or_capture_option_changes_allowed")

    def test_synthetic_traffic_required(self):
        r = self.record()
        r["evidence"]["generated_traffic_synthetic"] = False
        self.assert_blocked_by(r, "REQUIRED_SAFETY_FLAG_OFF_evidence_generated_traffic_synthetic")

    def test_manual_redaction_review_required(self):
        r = self.record()
        r["evidence"]["export_requires_manual_redaction_review"] = False
        self.assert_blocked_by(r, "REQUIRED_SAFETY_FLAG_OFF_evidence_export_requires_manual_redaction_review")

    def test_unassigned_guest_prevents_preflight(self):
        r = self.synthetic_complete()
        r["scope"]["guest_id"] = None
        self.assert_blocked_by(r, "MISSING_scope_guest_id")

    def test_unverified_independent_console_prevents_preflight(self):
        r = self.synthetic_complete()
        r["rollback"]["rescue_console_is_independent"] = False
        self.assert_blocked_by(r, "NOT_VERIFIED_rollback_rescue_console_is_independent")

    def test_snapshot_restore_proof_required(self):
        r = self.synthetic_complete()
        r["rollback"]["offline_restore_rehearsal_evidence"] = None
        self.assert_blocked_by(r, "MISSING_rollback_offline_restore_rehearsal_evidence")

    def test_invalid_guest_sha_rejected(self):
        r = self.synthetic_complete()
        r["scope"]["guest_image_sha256"] = "bad"
        self.assert_blocked_by(r, "MISSING_SHA256_scope_guest_image_sha256")

    def test_missing_writer_digest_rejected_even_for_manual_review(self):
        r = self.synthetic_complete()
        r["scope"]["reviewed_wfp_fixture_sha256"] = None
        self.assert_blocked_by(r, "MISSING_SHA256_scope_reviewed_wfp_fixture_sha256")

    def test_missing_filter_event_evidence_prevents_claim(self):
        r = self.synthetic_complete()
        r["evidence"]["independently_correlated_filter_event_evidence"] = None
        self.assert_blocked_by(r, "MISSING_evidence_independently_correlated_filter_event_evidence")

    def test_unknown_appids_rejected(self):
        r = self.synthetic_complete()
        r["scope"]["expected_test_appids"] = ["Claude.exe"]
        self.assert_blocked_by(r, "TEST_ONLY_APPIDS_NOT_SPECIFIED")

    def test_exact_object_list_is_mandatory(self):
        r = self.synthetic_complete()
        r["rollback"]["planned_exact_object_manifest"] = []
        self.assert_blocked_by(r, "EXACT_WFP_OBJECT_MANIFEST_NOT_COMPLETE")

    def test_malformed_object_type_is_rejected(self):
        r = self.synthetic_complete()
        r["rollback"]["planned_exact_object_manifest"][1]["type"] = "all-system-filters"
        self.assert_blocked_by(r, "EXACT_WFP_OBJECT_MANIFEST_NOT_COMPLETE")

    def test_unknown_section_field_rejected(self):
        r = self.record()
        r["scope"]["test_whole_host"] = True
        self.assert_blocked_by(r, "SCHEMA_FIELDS_CHANGED_scope")

    def test_no_unknown_top_level_permission(self):
        r = self.record()
        r["execute_writer"] = True
        self.assert_blocked_by(r, "TOP_LEVEL_KEYS_CHANGED")

    def test_only_pure_stdlib_imports_without_execution_tools(self):
        source = (HERE/"a732_wfp_guest_approval_gate.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name.split(".", 1)[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imports.add((node.module or "").split(".", 1)[0])
        self.assertEqual(imports, {"__future__", "json", "re", "pathlib", "typing"})
        for name in ("subprocess", "ctypes", "socket", "winreg", "requests"):
            self.assertNotIn(name, imports)

    def test_status_literals_do_not_offer_execution(self):
        self.assertEqual(gate.REVIEW, "MANUAL_REVIEW_REQUIRED")
        self.assertEqual(gate.BLOCKED, "BLOCKED_PENDING_PREFLIGHT")
        self.assertNotIn("AUTHORIZED", gate.REVIEW)

    def test_in_memory_complete_facts_never_change_default_file(self):
        r = self.synthetic_complete()
        self.assertEqual(gate.evaluate(r)[0], gate.REVIEW)
        self.assertEqual(gate.load_read_only(), self.draft)


if __name__ == "__main__":
    unittest.main()
