"""A5 offline readiness and no-host-mutation contract tests."""
import unittest
from dataclasses import replace

from a5_control_plane_design import (
    ChangeAdvice, Component, Evidence, ProposedChange, ReviewState,
    advise_change, evaluate, sample_from_2026_10_27_observations,
)


class A5ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.full_windows = Evidence(
            component=Component.CLAUDE_DESKTOP,
            intent_explicitly_registered=True,
            executable_signature_valid=True,
            exact_executable_path_current=True,
            ale_app_id_validated_in_isolation=True,
            helper_process_coverage_mapped=True,
            local_proxy_owner_verified=True,
            proxy_upstream_non_direct_verified=True,
            route_complete_for_all_protected_flows=True,
            direct_candidate_exists=True,
            direct_candidate_escape_guard_tested=True,
            ipv4_ipv6_udp_dns_coverage_tested=True,
            existing_flow_behavior_tested=True,
            boot_and_crash_behavior_tested=True,
            object_ownership_and_rollback_tested=True,
            emergency_recovery_independent_tested=True,
        )
        self.full_wsl = Evidence(
            component=Component.SHARED_WSL,
            shared_wsl_user_informed_and_consented=True,
            shared_wsl_workload_attribution_tested=True,
            shared_wsl_enforcement_tested_in_isolation=True,
            emergency_recovery_independent_tested=True,
            object_ownership_and_rollback_tested=True,
        )

    def assertNoProductionClaims(self, result):
        self.assertFalse(result.production_allowed)
        self.assertFalse(result.host_mutation_authorized)
        self.assertFalse(result.real_network_protection_proven)

    def test_default_claude_holds_evidence(self):
        result = evaluate(Evidence(Component.CLAUDE_DESKTOP))
        self.assertEqual(result.state, ReviewState.HOLD_FOR_EVIDENCE)
        self.assertIn("EXPLICIT_APP_ENROLLMENT_MISSING", result.gaps)
        self.assertNoProductionClaims(result)

    def test_default_code_holds_evidence(self):
        result = evaluate(Evidence(Component.CLAUDE_CODE))
        self.assertIn("ALE_APP_ID_NOT_VALIDATED_FOR_TARGET", result.gaps)
        self.assertNoProductionClaims(result)

    def test_default_cowork_holds_evidence(self):
        result = evaluate(Evidence(Component.COWORK_SERVICE))
        self.assertIn("STARTUP_AND_CRASH_BEHAVIOR_UNKNOWN", result.gaps)
        self.assertNoProductionClaims(result)

    def test_default_windows_helper_not_inherited(self):
        result = evaluate(Evidence(Component.WINDOWS_HELPER))
        self.assertIn("EXPLICIT_APP_ENROLLMENT_MISSING", result.gaps)
        self.assertIn("HELPER_AND_CHILD_NETWORK_SCOPE_UNKNOWN", result.gaps)
        self.assertNoProductionClaims(result)

    def test_default_shared_wsl_requires_consent(self):
        result = evaluate(Evidence(Component.SHARED_WSL))
        self.assertIn("SHARED_WSL_EXPLICIT_IMPACT_CONSENT_REQUIRED", result.gaps)
        self.assertNoProductionClaims(result)

    def test_default_non_target_is_not_targeted(self):
        result = evaluate(Evidence(Component.NON_TARGET))
        self.assertEqual(result.state, ReviewState.NOT_TARGETED)
        self.assertEqual(result.gaps, ("DO_NOT_EXPAND_SCOPE",))
        self.assertNoProductionClaims(result)

    def test_observed_2026_snapshot_stays_no_go(self):
        snapshots = sample_from_2026_10_27_observations()
        self.assertEqual(len(snapshots), 5)
        for scope, result in snapshots.items():
            with self.subTest(scope=scope):
                self.assertNoProductionClaims(result)
                if scope != Component.NON_TARGET:
                    self.assertEqual(result.state, ReviewState.HOLD_FOR_EVIDENCE)

    def test_snapshot_recognizes_candidate_direct_risk(self):
        snapshot = sample_from_2026_10_27_observations()
        self.assertIn("DIRECT_CANDIDATE_ESCAPE_NOT_EXCLUDED",
                      snapshot[Component.CLAUDE_DESKTOP].gaps)

    def test_snapshot_proxy_name_is_not_verified_identity(self):
        snapshot = sample_from_2026_10_27_observations()
        self.assertIn("PROXY_OWNER_NOT_VERIFIED",
                      snapshot[Component.CLAUDE_DESKTOP].gaps)

    def test_hypothetically_complete_windows_is_review_only(self):
        result = evaluate(self.full_windows)
        self.assertEqual(result.state, ReviewState.ELIGIBLE_FOR_ISOLATED_DESIGN_REVIEW)
        self.assertEqual(result.gaps, ())
        self.assertNoProductionClaims(result)

    def test_hypothetically_complete_code_is_review_only(self):
        result = evaluate(replace(self.full_windows, component=Component.CLAUDE_CODE))
        self.assertEqual(result.state, ReviewState.ELIGIBLE_FOR_ISOLATED_DESIGN_REVIEW)
        self.assertNoProductionClaims(result)

    def test_hypothetically_complete_cowork_is_review_only(self):
        result = evaluate(replace(self.full_windows, component=Component.COWORK_SERVICE))
        self.assertEqual(result.state, ReviewState.ELIGIBLE_FOR_ISOLATED_DESIGN_REVIEW)
        self.assertNoProductionClaims(result)

    def test_hypothetically_complete_helper_is_review_only(self):
        result = evaluate(replace(self.full_windows, component=Component.WINDOWS_HELPER))
        self.assertEqual(result.state, ReviewState.ELIGIBLE_FOR_ISOLATED_DESIGN_REVIEW)
        self.assertNoProductionClaims(result)

    def test_hypothetically_complete_wsl_is_still_isolated_review_only(self):
        result = evaluate(self.full_wsl)
        self.assertEqual(result.state, ReviewState.ELIGIBLE_FOR_ISOLATED_DESIGN_REVIEW)
        self.assertEqual(result.gaps, ())
        self.assertNoProductionClaims(result)

    def test_every_windows_requirement_is_individually_required(self):
        checks = {
            "intent_explicitly_registered": "EXPLICIT_APP_ENROLLMENT_MISSING",
            "executable_signature_valid": "EXE_SIGNER_NOT_VERIFIED",
            "exact_executable_path_current": "EXE_PATH_NOT_VERIFIED",
            "ale_app_id_validated_in_isolation": "ALE_APP_ID_NOT_VALIDATED_FOR_TARGET",
            "helper_process_coverage_mapped": "HELPER_AND_CHILD_NETWORK_SCOPE_UNKNOWN",
            "local_proxy_owner_verified": "PROXY_OWNER_NOT_VERIFIED",
            "proxy_upstream_non_direct_verified": "UPSTREAM_NON_DIRECT_NOT_PROVEN",
            "route_complete_for_all_protected_flows": "PROXY_ROUTE_COVERAGE_INCOMPLETE",
            "direct_candidate_escape_guard_tested": "DIRECT_CANDIDATE_ESCAPE_NOT_EXCLUDED",
            "ipv4_ipv6_udp_dns_coverage_tested": "ADDRESS_FAMILY_OR_PROTOCOL_COVERAGE_UNKNOWN",
            "existing_flow_behavior_tested": "EXISTING_FLOW_REAUTH_UNKNOWN",
            "boot_and_crash_behavior_tested": "STARTUP_AND_CRASH_BEHAVIOR_UNKNOWN",
            "object_ownership_and_rollback_tested": "OWNED_OBJECT_ROLLBACK_UNVERIFIED",
            "emergency_recovery_independent_tested": "INDEPENDENT_RECOVERY_UNVERIFIED",
        }
        for field, code in checks.items():
            with self.subTest(field=field):
                result = evaluate(replace(self.full_windows, **{field: False}))
                self.assertEqual(result.state, ReviewState.HOLD_FOR_EVIDENCE)
                self.assertIn(code, result.gaps)
                self.assertNoProductionClaims(result)

    def test_detected_path_update_is_stale_even_if_was_valid(self):
        result = evaluate(replace(self.full_windows, path_change_detected=True))
        self.assertIn("APP_UPDATE_PATH_STALE", result.gaps)
        self.assertNoProductionClaims(result)

    def test_direct_candidate_requires_extra_coverage(self):
        result = evaluate(replace(self.full_windows,
                                  direct_candidate_escape_guard_tested=False))
        self.assertIn("DIRECT_CANDIDATE_ESCAPE_NOT_EXCLUDED", result.gaps)
        self.assertNoProductionClaims(result)

    def test_direct_candidate_guard_not_needed_without_candidates(self):
        result = evaluate(replace(self.full_windows, direct_candidate_exists=False,
                                  direct_candidate_escape_guard_tested=False))
        self.assertEqual(result.state, ReviewState.ELIGIBLE_FOR_ISOLATED_DESIGN_REVIEW)
        self.assertNoProductionClaims(result)

    def test_unsigned_exe_cannot_be_declared_covered(self):
        result = evaluate(replace(self.full_windows, executable_signature_valid=False))
        self.assertIn("EXE_SIGNER_NOT_VERIFIED", result.gaps)
        self.assertNoProductionClaims(result)

    def test_signer_only_is_insufficient(self):
        result = evaluate(Evidence(Component.CLAUDE_CODE, executable_signature_valid=True))
        self.assertIn("EXE_PATH_NOT_VERIFIED", result.gaps)
        self.assertIn("ALE_APP_ID_NOT_VALIDATED_FOR_TARGET", result.gaps)
        self.assertNoProductionClaims(result)

    def test_proxy_listener_only_is_insufficient(self):
        result = evaluate(replace(self.full_windows,
                                  proxy_upstream_non_direct_verified=False))
        self.assertIn("UPSTREAM_NON_DIRECT_NOT_PROVEN", result.gaps)
        self.assertNoProductionClaims(result)

    def test_route_set_selector_not_global_coverage(self):
        result = evaluate(replace(self.full_windows,
                                  route_complete_for_all_protected_flows=False))
        self.assertIn("PROXY_ROUTE_COVERAGE_INCOMPLETE", result.gaps)
        self.assertNoProductionClaims(result)

    def test_upstream_non_direct_does_not_prove_old_flows(self):
        result = evaluate(replace(self.full_windows, existing_flow_behavior_tested=False))
        self.assertIn("EXISTING_FLOW_REAUTH_UNKNOWN", result.gaps)
        self.assertNoProductionClaims(result)

    def test_boot_gap_requires_separate_evidence(self):
        result = evaluate(replace(self.full_windows, boot_and_crash_behavior_tested=False))
        self.assertIn("STARTUP_AND_CRASH_BEHAVIOR_UNKNOWN", result.gaps)
        self.assertNoProductionClaims(result)

    def test_rollback_requirements_are_independent(self):
        result = evaluate(replace(self.full_windows,
                                  object_ownership_and_rollback_tested=False))
        self.assertIn("OWNED_OBJECT_ROLLBACK_UNVERIFIED", result.gaps)
        self.assertNoProductionClaims(result)

    def test_rescue_channel_requires_separate_evidence(self):
        result = evaluate(replace(self.full_windows,
                                  emergency_recovery_independent_tested=False))
        self.assertIn("INDEPENDENT_RECOVERY_UNVERIFIED", result.gaps)
        self.assertNoProductionClaims(result)

    def test_each_wsl_gate_is_individually_required(self):
        checks = {
            "shared_wsl_user_informed_and_consented":
                "SHARED_WSL_EXPLICIT_IMPACT_CONSENT_REQUIRED",
            "shared_wsl_workload_attribution_tested":
                "WSL_LINUX_FLOW_ATTRIBUTION_UNKNOWN",
            "shared_wsl_enforcement_tested_in_isolation":
                "WSL_ENFORCEMENT_UNTESTED",
            "emergency_recovery_independent_tested":
                "WSL_INDEPENDENT_RECOVERY_UNTESTED",
            "object_ownership_and_rollback_tested":
                "WSL_ROLLBACK_UNTESTED",
        }
        for field, code in checks.items():
            with self.subTest(field=field):
                result = evaluate(replace(self.full_wsl, **{field: False}))
                self.assertEqual(result.state, ReviewState.HOLD_FOR_EVIDENCE)
                self.assertIn(code, result.gaps)
                self.assertNoProductionClaims(result)

    def test_readonly_review_requires_no_claude_shutdown(self):
        advice = advise_change(ProposedChange.READ_ONLY_REVIEW)
        self.assertTrue(advice.review_only)
        self.assertFalse(advice.must_close_claude_and_confirm)
        self.assertFalse(advice.action_executed)
        self.assertFalse(advice.host_mutation_authorized)

    def test_claude_modification_requires_manual_close_confirmation(self):
        advice = advise_change(ProposedChange.MODIFY_CLAUDE)
        self.assertTrue(advice.must_close_claude_and_confirm)
        self.assertFalse(advice.host_mutation_authorized)
        self.assertFalse(advice.action_executed)

    def test_wfp_modification_always_no_execution(self):
        advice = advise_change(ProposedChange.MODIFY_HOST_WFP)
        self.assertFalse(advice.host_mutation_authorized)
        self.assertFalse(advice.action_executed)

    def test_shared_wsl_change_requires_impact_consent(self):
        advice = advise_change(ProposedChange.MODIFY_SHARED_WSL)
        self.assertTrue(advice.explicit_shared_impact_consent_required)
        self.assertFalse(advice.host_mutation_authorized)

    def test_clash_modification_requires_impact_consent(self):
        advice = advise_change(ProposedChange.MODIFY_CLASH)
        self.assertTrue(advice.explicit_shared_impact_consent_required)
        self.assertFalse(advice.host_mutation_authorized)

    def test_every_planned_change_is_never_executed(self):
        for change in ProposedChange:
            with self.subTest(change=change):
                advice = advise_change(change)
                self.assertFalse(advice.action_executed)
                self.assertFalse(advice.host_mutation_authorized)
                self.assertTrue(advice.review_only)


if __name__ == "__main__":
    unittest.main()
