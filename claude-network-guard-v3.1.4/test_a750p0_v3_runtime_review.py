"""Adversarial local-file tests; no VM, Windows, WFP or network execution."""
import contextlib
import copy
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import a750p0_v3_runtime_review as review


class RuntimeReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proposal = review.load_json(review.ROOT / review.REVIEW)

    def assert_rejected(self, mutate):
        altered = copy.deepcopy(self.proposal)
        mutate(altered)
        with self.assertRaises(ValueError):
            review.validate_review(altered)

    def test_current_proposal_checks_sources_without_authorizing_or_mutating(self):
        a732 = review.ROOT / "a732_wfp_guest_approval_manifest.json"
        before = a732.read_bytes()
        proposal_before = (review.ROOT / review.REVIEW).read_bytes()
        result = review.validate_review(self.proposal)
        self.assertEqual(result["state"], "PREPARED_REQUIRES_EXPLICIT_RUNTIME_APPROVAL")
        self.assertEqual(result["verified_source_inputs"], 17)
        self.assertEqual(result["actual_wfp_calls"], 0)
        self.assertIs(result["runtime_authorized"], False)
        self.assertEqual(result["production_state"], "NO_GO")
        self.assertRegex(result["scope_sha256"], r"^[0-9A-F]{64}$")
        self.assertEqual(before, a732.read_bytes())
        self.assertEqual(proposal_before, (review.ROOT / review.REVIEW).read_bytes())

    def test_runtime_permission_or_decision_cannot_be_smuggled_into_proposal(self):
        for key, value in (("state", "GRANTED"), ("decision_token", "approved"),
                           ("authorizing_human", "operator"), ("approved_scope_digest", "A" * 64),
                           ("automatic_execution_allowed", True)):
            with self.subTest(key=key):
                self.assert_rejected(lambda doc: doc["authorization"].__setitem__(key, value))

    def test_future_evidence_is_not_a_preflight_requirement_or_fabricated_result(self):
        for section, fields in (("environment", review.FRESH_ENVIRONMENT_FIELDS),
                                ("wfp", review.UNOBSERVED_WFP_FIELDS),
                                ("evidence", review.UNOBSERVED_EVIDENCE)):
            for field in fields:
                with self.subTest(section=section, field=field):
                    self.assert_rejected(lambda doc: doc[section].__setitem__(field, "PASS"))

    def test_missing_unknown_field_is_not_equivalent_to_explicit_unobserved(self):
        for section, field in (("environment", "fresh_guest_clock_utc"),
                               ("wfp", "numeric_filter_ids"),
                               ("evidence", "postrun_evidence"),
                               ("readiness", "operation_package_binding")):
            with self.subTest(section=section, field=field):
                self.assert_rejected(lambda doc: doc[section].pop(field))

    def test_historical_digest_cannot_be_promoted_to_a_fresh_or_global_hash(self):
        for field in ("fresh_for_this_run", "full_wfp_state_hash"):
            with self.subTest(field=field):
                self.assert_rejected(lambda doc: doc["evidence"]["historical_policy_digest"].__setitem__(field, True))
        self.assert_rejected(lambda doc: doc["evidence"].__setitem__(
            "fresh_policy_digest_before", doc["evidence"]["historical_policy_digest"]["sha256"]))

    def test_bool_and_number_types_are_distinct_in_scope_fields(self):
        changes = (("inputs", "input_count", True),
                   ("traffic", "actual_call_count", False),
                   ("environment", "expected_guest_build", 26300.0),
                   ("timing", "hard_deadline_proved", 0))
        for section, field, value in changes:
            with self.subTest(section=section, field=field):
                self.assert_rejected(lambda doc: doc[section].__setitem__(field, value))
        self.assert_rejected(lambda doc: doc["wfp"]["filters"][0].__setitem__("flags", False))

    def test_an_additional_loopback_address_is_an_unreviewed_scope_change(self):
        self.assert_rejected(lambda doc: doc["traffic"]["fixed_endpoints"][0].__setitem__("address", "127.0.0.2"))
        self.assert_rejected(lambda doc: doc["traffic"]["fixed_endpoints"].append(
            {"id": "EXTRA", "transport": "TCP", "address": "127.0.0.2", "port": 7898,
             "expected_active_target": "BLOCK_EXPECTED"}))
        self.assert_rejected(lambda doc: doc["traffic"].__setitem__("external_egress_allowed", True))

    def test_exact_plan_preserves_endpoint_interleaving_and_active_nontarget_passes(self):
        rows = self.proposal["traffic"]["planned_invocations"]
        self.assertEqual(len(rows), 30)
        self.assertEqual(len({row["invocation_id"] for row in rows}), 30)
        self.assertEqual(sum(row["expected_outcome"] == "BLOCK_EXPECTED" for row in rows), 4)
        for first, second in zip(rows[::2], rows[1::2]):
            self.assertEqual(first["identity"], "TARGET")
            self.assertEqual(second["identity"], "NONTARGET")
            self.assertEqual(first["case_id"], second["case_id"])
            self.assertEqual(second["expected_outcome"], "PASS_EXPECTED")
        self.assert_rejected(lambda doc: doc["traffic"]["planned_invocations"].reverse())
        self.assert_rejected(lambda doc: doc["traffic"]["planned_invocations"][13].__setitem__("expected_outcome", "BLOCK_EXPECTED"))
        self.assert_rejected(lambda doc: doc["traffic"]["planned_invocations"][0].__setitem__("evidence_state", "OBSERVED"))

    def test_filter_schema_cannot_add_a_permit_or_persistent_object(self):
        self.assert_rejected(lambda doc: doc["wfp"]["filters"][0].__setitem__("action", "FWP_ACTION_PERMIT"))
        self.assert_rejected(lambda doc: doc["wfp"].__setitem__("persistent_objects", True))
        self.assert_rejected(lambda doc: doc["wfp"]["filters"][3].__setitem__("layer", "FWPM_LAYER_ALE_AUTH_CONNECT_V4"))
        self.assert_rejected(lambda doc: doc["wfp"]["filters"][1]["conditions"][1].__setitem__("value", 7899))

    def test_bounds_cannot_be_extended_or_reported_as_proved(self):
        for field, value in (("worker_execution_ms", 60000), ("cleanup_reserve_ms", 0),
                             ("requested_active_to_absence_bound_ms", 70000),
                             ("per_probe_maximum_ms", 9000), ("hard_deadline_proved", True),
                             ("ten_maximum_probe_budgets_fit", True)):
            with self.subTest(field=field):
                self.assert_rejected(lambda doc: doc["timing"].__setitem__(field, value))

    def test_evidence_limits_and_automatic_recovery_are_not_runtime_claims(self):
        for field in ("event_collection_or_audit_changes_allowed", "independent_pid_attribution_proved",
                      "address_mismatch_rule_covered"):
            with self.subTest(field=field):
                self.assert_rejected(lambda doc: doc["evidence"].__setitem__(field, True))
        for field in ("automatic_snapshot_restore_allowed", "unrelated_process_termination_allowed",
                      "cloud_writer_artifact_reuse_allowed", "additional_failure_injection_allowed"):
            with self.subTest(field=field):
                self.assert_rejected(lambda doc: doc["operation_protocol"].__setitem__(field, True))
        self.assert_rejected(lambda doc: doc["evidence"].__setitem__("production_state", "GO"))

    def test_execution_policy_scope_and_restoration_cannot_be_widened(self):
        for field, value in (("scope", "LocalMachine"), ("scope", "CurrentUser"),
                             ("temporary_policy", "Unrestricted"),
                             ("applies_to", "ALL_GUEST_SESSIONS"),
                             ("managed_policy_action", "BYPASS"),
                             ("restore_previous_process_policy", False),
                             ("verify_effective_policy_after_restore", False),
                             ("persistent_policy_changes_allowed", True),
                             ("driver_invocation_limit", 2)):
            with self.subTest(field=field, value=value):
                self.assert_rejected(lambda doc: doc["operation_protocol"][
                    "guest_script_execution_policy"].__setitem__(field, value))
        self.assert_rejected(lambda doc: doc["operation_protocol"].pop("guest_script_execution_policy"))

    def test_inline_raw_evidence_scope_cannot_expand_or_claim_missing_complete(self):
        for field, value in (("files", ["arbitrary.txt"]),
                             ("per_file_max_bytes", 2097152), ("total_max_bytes", 8388608),
                             ("encoding", "REENCODED_STRING"), ("hash_scope", "UNCAPTURED_FULL_FILE"),
                             ("oversize_capture", "SILENT_TRUNCATION"), ("missing_is_complete", True),
                             ("persist_before_emergency_poweroff", False)):
            with self.subTest(field=field):
                self.assert_rejected(lambda doc: doc["operation_protocol"]["inline_text_evidence"].__setitem__(field, value))

    def test_vm_checkpoint_and_probe_pins_are_case_specific(self):
        self.assert_rejected(lambda doc: doc["environment"].__setitem__("vm_name", "CNG-WFP-Lab"))
        self.assert_rejected(lambda doc: doc["environment"].__setitem__("baseline_checkpoint_id", "00000000-0000-0000-0000-000000000000"))
        self.assert_rejected(lambda doc: doc["identities"][0].__setitem__("exe_sha256", "0" * 64))
        self.assert_rejected(lambda doc: doc["identities"][0].__setitem__("guest_path_template", "C:\\temp\\other.exe"))
        self.assert_rejected(lambda doc: doc["identities"][1].__setitem__("appid_bytes", 184))

    def test_unknown_fields_are_rejected_including_nested_scope(self):
        self.assert_rejected(lambda doc: doc.__setitem__("execute", True))
        self.assert_rejected(lambda doc: doc["operation_protocol"].__setitem__("command", "run"))
        self.assert_rejected(lambda doc: doc["traffic"]["fixed_endpoints"][0].__setitem__("extra_address", "127.0.0.2"))

    def test_canonical_digest_is_format_independent_but_scope_sensitive(self):
        reordered = json.loads(json.dumps(self.proposal, sort_keys=True, indent=4))
        self.assertEqual(review.scope_digest(self.proposal), review.scope_digest(reordered))
        changed = copy.deepcopy(self.proposal)
        changed["traffic"]["fixed_endpoints"][0]["port"] = 7899
        self.assertNotEqual(review.scope_digest(self.proposal), review.scope_digest(changed))

    def test_duplicate_json_keys_nonfinite_values_and_symlinks_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "review.json"
            for data in ('{"authorization":{"state":"NOT_GRANTED","state":"GRANTED"}}',
                         '{"x":NaN}', '{"x":Infinity}'):
                with self.subTest(data=data):
                    path.write_text(data)
                    with self.assertRaises(ValueError):
                        review.load_json(path)
            path.write_text("{}")
            link = Path(directory) / "link.json"
            try:
                link.symlink_to(path)
            except OSError:
                # Windows runners may deny unprivileged symlink creation.
                pass
            else:
                with self.assertRaises(ValueError):
                    review.load_json(link)

    def test_source_tamper_and_manifest_scope_change_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = review.load_json(review.ROOT / review.source_review.MANIFEST)
            paths = list(manifest["sources"]) + [review.source_review.CANDIDATE,
                    review.source_review.MANIFEST, "a732_wfp_guest_approval_manifest.json"]
            for relative in paths:
                dest = root / relative
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(review.ROOT / relative, dest)
            review.validate_review(self.proposal, root)
            victim = root / review.source_review.CANDIDATE
            original = victim.read_bytes()
            victim.write_bytes(original + b"\n// unreviewed delta\n")
            with self.assertRaisesRegex(ValueError, "SOURCE_IDENTITY_MISMATCH"):
                review.validate_review(self.proposal, root)
            victim.write_bytes(original)
            a732_path = root / "a732_wfp_guest_approval_manifest.json"
            a732_original = a732_path.read_bytes()
            a732 = json.loads(a732_original)
            a732["authorization"]["state"] = "GRANTED"
            a732_path.write_text(json.dumps(a732))
            with self.assertRaisesRegex(ValueError, "A732_AUTHORIZATION"):
                review.validate_review(self.proposal, root)
            a732_path.write_bytes(a732_original)
            manifest_path = root / review.source_review.MANIFEST
            manifest_path.write_bytes(manifest_path.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "MANIFEST_DIGEST_MISMATCH"):
                review.validate_review(self.proposal, root)

    def test_static_cli_has_no_execution_operation(self):
        with patch("sys.argv", ["review", "--run"]), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as result:
                review.main()
        self.assertEqual(result.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
