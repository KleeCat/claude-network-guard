"""A7.5 offline-only path-chain evidence tests. All cases are synthetic."""
import unittest
from dataclasses import replace

from a75_offline_egress_evidence import (
    Assessment, Case, Egress, PeerBucket, Rule, Verdict, Workload,
    a61_observed_categories, assess, synthetic_proxy_example,
)


class A75EgressEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.proxy = synthetic_proxy_example()
        # A WFP deny may precede ESTABLISHED socket creation and has no
        # upstream egress or TUN/Mihomo boundary evidence.
        self.drop = replace(
            self.proxy,
            socket_count=0,
            route_selected=Rule.REJECT,
            egress_observed=Egress.DENIED_WITH_FILTER_EVENT,
            captured_peer_to_boundary=False,
            independent_egress_witness=False,
            proxy_ingress_owner_verified=False,
            connection_attempt_observed=True,
            independent_drop_event_witness=True,
            wfp_drop_event_filter_attributed=True,
        )

    def checkSafety(self, result: Assessment):
        self.assertFalse(result.host_mutation_authorized)
        self.assertFalse(result.real_world_protection_verified)
        self.assertFalse(result.global_no_leak_proven)
        self.assertFalse(result.real_world_direct_leak_proven)
        self.assertIn("A75_SYNTHETIC_EVIDENCE_ONLY", result.reasons)

    def assessIs(self, case: Case, target: Verdict):
        result = assess(case)
        self.assertEqual(result.verdict, target)
        self.checkSafety(result)
        return result

    def test_positive_proxy_chain_is_only_synthetic(self):
        result = self.assessIs(self.proxy, Verdict.SYNTHETIC_PROXY_PATH_CONSISTENT)
        self.assertIn("ONE_SIMULATED_FLOW_ONLY", result.reasons)

    def test_a61_observation_has_only_three_aggregate_categories(self):
        self.assertEqual(len(a61_observed_categories()), 3)

    def test_a61_desktop_ipv6_does_not_prove_direct_leak(self):
        row = dict(a61_observed_categories())["A61_CLAUDE_DESKTOP_V6_2"]
        self.assertEqual(row.verdict, Verdict.INCONCLUSIVE)
        self.checkSafety(row)

    def test_a61_code_fakeip_does_not_prove_direct_leak(self):
        row = dict(a61_observed_categories())["A61_CLAUDE_CODE_FAKEIP_3"]
        self.assertEqual(row.verdict, Verdict.INCONCLUSIVE)
        self.checkSafety(row)

    def test_a61_cowork_not_observed_is_not_blocked(self):
        row = dict(a61_observed_categories())["A61_COWORK_TCP_0"]
        self.assertEqual(row.verdict, Verdict.NOT_OBSERVED)
        self.assertIn("SOCKET_NOT_OBSERVED_IS_NOT_BLOCKED", row.reasons)
        self.checkSafety(row)

    def test_no_socket_does_not_claim_denied(self):
        self.assessIs(replace(self.proxy, socket_count=0), Verdict.NOT_OBSERVED)

    def test_negative_socket_count_is_invalid_not_zero(self):
        result = self.assessIs(replace(self.proxy, socket_count=-1), Verdict.INCONCLUSIVE)
        self.assertIn("INVALID_NEGATIVE_SOCKET_COUNT", result.reasons)

    def test_no_appid_attribution_is_inconclusive(self):
        result = self.assessIs(replace(self.proxy, app_identity_attributed=False),
                               Verdict.INCONCLUSIVE)
        self.assertIn("WINDOWS_EXE_APPID_NOT_ATTRIBUTED", result.reasons)

    def test_windows_helper_parent_name_does_not_prove_appid(self):
        helper = replace(self.proxy, workload=Workload.WINDOWS_HELPER,
                         app_identity_attributed=False)
        self.assessIs(helper, Verdict.INCONCLUSIVE)

    def test_wsl_windows_wrapper_cannot_attribute_linux_actor(self):
        wsl = replace(self.proxy, workload=Workload.SHARED_WSL,
                      linux_actor_attributed=False)
        result = self.assessIs(wsl, Verdict.OUT_OF_SCOPE)
        self.assertIn("WSL_WRAPPER_NOT_LINUX_FLOW_IDENTITY", result.reasons)

    def test_wsl_linux_attribution_does_not_use_windows_appid(self):
        wsl = replace(self.proxy, workload=Workload.SHARED_WSL,
                      app_identity_attributed=False,
                      linux_actor_attributed=True)
        self.assessIs(wsl, Verdict.SYNTHETIC_PROXY_PATH_CONSISTENT)

    def test_wsl_wrapper_without_windows_appid_still_out_of_scope(self):
        wsl = replace(self.proxy, workload=Workload.SHARED_WSL,
                      app_identity_attributed=False,
                      linux_actor_attributed=False)
        result = self.assessIs(wsl, Verdict.OUT_OF_SCOPE)
        self.assertIn("WSL_WRAPPER_NOT_LINUX_FLOW_IDENTITY", result.reasons)

    def test_wsl_hypothetical_actor_does_not_prove_production(self):
        wsl = replace(self.proxy, workload=Workload.SHARED_WSL,
                      linux_actor_attributed=True)
        self.assessIs(wsl, Verdict.SYNTHETIC_PROXY_PATH_CONSISTENT)

    def test_cowork_service_identity_not_child_coverage(self):
        cowork = replace(self.proxy, workload=Workload.COWORK,
                         cowork_network_actor_attributed=False)
        result = self.assessIs(cowork, Verdict.OUT_OF_SCOPE)
        self.assertIn("COWORK_SERVICE_NOT_CHILD_FLOW_IDENTITY", result.reasons)

    def test_cowork_hypothetical_child_attribution_not_real(self):
        cowork = replace(self.proxy, workload=Workload.COWORK,
                         cowork_network_actor_attributed=True)
        self.assessIs(cowork, Verdict.SYNTHETIC_PROXY_PATH_CONSISTENT)

    def test_fakeip_candidate_alone_insufficient(self):
        fake = replace(self.proxy, workload=Workload.CLAUDE_CODE,
                       peer=PeerBucket.V4_FAKEIP_CANDIDATE)
        result = self.assessIs(fake, Verdict.INCONCLUSIVE)
        self.assertIn("FAKEIP_CANDIDATE_MAPPING_NOT_CORRELATED", result.reasons)

    def test_fakeip_mapping_plus_independent_chain_can_be_simulated(self):
        fake = replace(self.proxy, workload=Workload.CLAUDE_CODE,
                       peer=PeerBucket.V4_FAKEIP_CANDIDATE,
                       fakeip_mapping_correlated=True)
        self.assessIs(fake, Verdict.SYNTHETIC_PROXY_PATH_CONSISTENT)

    def test_fakeip_mapping_without_boundary_trace_still_insufficient(self):
        fake = replace(self.proxy, peer=PeerBucket.V4_FAKEIP_CANDIDATE,
                       fakeip_mapping_correlated=True,
                       captured_peer_to_boundary=False)
        self.assessIs(fake, Verdict.INCONCLUSIVE)

    def test_ipv6_socket_without_tun_or_proxy_boundary_is_inconclusive(self):
        result = self.assessIs(replace(self.proxy, captured_peer_to_boundary=False),
                               Verdict.INCONCLUSIVE)
        self.assertIn("SOCKET_TO_TUN_OR_PROXY_BOUNDARY_NOT_EVIDENCED", result.reasons)

    def test_ipv4_loopback_socket_alone_not_proof(self):
        local = replace(self.proxy, peer=PeerBucket.V4_LOOPBACK,
                        captured_peer_to_boundary=False)
        self.assessIs(local, Verdict.INCONCLUSIVE)

    def test_missing_independent_egress_witness(self):
        result = self.assessIs(replace(self.proxy, independent_egress_witness=False),
                               Verdict.INCONCLUSIVE)
        self.assertIn("INDEPENDENT_NETWORK_EGRESS_WITNESS_MISSING", result.reasons)

    def test_gui_rule_without_same_flow_correlation(self):
        result = self.assessIs(replace(self.proxy, same_flow_correlated=False),
                               Verdict.INCONCLUSIVE)
        self.assertIn("EGRESS_AND_SOCKET_NOT_SAME_FLOW", result.reasons)

    def test_timestamp_mismatch_fails_correlation(self):
        result = self.assessIs(replace(self.proxy, synchronized_time_window=False),
                               Verdict.INCONCLUSIVE)
        self.assertIn("EGRESS_AND_SOCKET_TIME_WINDOW_NOT_ALIGNED", result.reasons)

    def test_known_proxy_upstream_without_route_selected_is_insufficient(self):
        probe = replace(self.proxy, route_selected=Rule.UNKNOWN)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("PROXY_RULE_CHAIN_NOT_OBSERVED", result.reasons)

    def test_unauthenticated_local_7898_listener_is_insufficient(self):
        probe = replace(self.proxy, proxy_ingress_owner_verified=False)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("PROXY_INGRESS_OWNER_NOT_VERIFIED", result.reasons)

    def test_rule_select_proxy_but_no_egress_is_not_proof(self):
        probe = replace(self.proxy, egress_observed=Egress.UNKNOWN)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("PROXY_RULE_ONLY_NOT_EGRESS_PROOF", result.reasons)

    def test_direct_selector_without_actual_egress_not_leak_proof(self):
        probe = replace(self.proxy, route_selected=Rule.DIRECT,
                        egress_observed=Egress.UNKNOWN)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("DIRECT_RULE_ONLY_NOT_EGRESS_PROOF", result.reasons)

    def test_actual_direct_exit_must_be_independently_correlated(self):
        probe = replace(self.proxy, route_selected=Rule.DIRECT,
                        egress_observed=Egress.CLIENT_DIRECT)
        self.assessIs(probe, Verdict.SYNTHETIC_DIRECT_PATH_CONSISTENT)

    def test_unknown_rule_with_independent_direct_egress_is_case_only(self):
        probe = replace(self.proxy, route_selected=Rule.UNKNOWN,
                        egress_observed=Egress.CLIENT_DIRECT)
        self.assessIs(probe, Verdict.SYNTHETIC_DIRECT_PATH_CONSISTENT)

    def test_direct_rule_with_proxy_upstream_is_conflict(self):
        probe = replace(self.proxy, route_selected=Rule.DIRECT)
        self.assessIs(probe, Verdict.ROUTE_EGRESS_CONFLICT)

    def test_proxy_rule_with_client_direct_egress_is_conflict(self):
        probe = replace(self.proxy, egress_observed=Egress.CLIENT_DIRECT)
        result = self.assessIs(probe, Verdict.ROUTE_EGRESS_CONFLICT)
        self.assertIn("EXPECTED_PROXY_OR_REJECT_BUT_WITNESSED_DIRECT", result.reasons)

    def test_reject_rule_with_client_direct_egress_is_conflict(self):
        probe = replace(self.proxy, route_selected=Rule.REJECT,
                        egress_observed=Egress.CLIENT_DIRECT)
        self.assessIs(probe, Verdict.ROUTE_EGRESS_CONFLICT)

    def test_reject_rule_without_wfp_event_not_proven(self):
        probe = replace(self.drop, wfp_drop_event_filter_attributed=False)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("REJECT_FILTER_ID_EVENT_UNATTRIBUTED", result.reasons)

    def test_reject_wfp_event_with_id_can_only_prove_synthetic_case(self):
        self.assessIs(self.drop, Verdict.SYNTHETIC_REJECT_PATH_CONSISTENT)

    def test_unknown_rule_with_wfp_drop_event_is_case_only(self):
        probe = replace(self.drop, route_selected=Rule.UNKNOWN)
        self.assessIs(probe, Verdict.SYNTHETIC_REJECT_PATH_CONSISTENT)

    def test_reject_rule_without_drop_event_not_proof(self):
        probe = replace(self.proxy, route_selected=Rule.REJECT,
                        egress_observed=Egress.UNKNOWN)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("REJECT_RULE_ONLY_NOT_FILTER_DROP_PROOF", result.reasons)

    def test_reject_route_but_upstream_proxy_is_conflict(self):
        probe = replace(self.proxy, route_selected=Rule.REJECT,
                        egress_observed=Egress.PROXY_UPSTREAM)
        result = self.assessIs(probe, Verdict.ROUTE_EGRESS_CONFLICT)
        self.assertIn("RULE_REJECT_BUT_EGRESS_PROXY", result.reasons)

    def test_unknown_route_and_egress_is_inconclusive(self):
        probe = replace(self.proxy, route_selected=Rule.UNKNOWN,
                        egress_observed=Egress.UNKNOWN)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("ROUTING_AND_EGRESS_UNKNOWN", result.reasons)

    def test_other_peer_category_can_be_consistent_if_full_trace(self):
        probe = replace(self.proxy, peer=PeerBucket.OTHER)
        self.assessIs(probe, Verdict.SYNTHETIC_PROXY_PATH_CONSISTENT)

    def test_unrelated_application_not_targeted(self):
        probe = replace(self.proxy, workload=Workload.NON_TARGET)
        self.assessIs(probe, Verdict.OUT_OF_SCOPE)

    def test_non_target_never_advertises_global_protection(self):
        probe = replace(self.proxy, workload=Workload.NON_TARGET,
                        route_selected=Rule.DIRECT,
                        egress_observed=Egress.CLIENT_DIRECT)
        result = self.assessIs(probe, Verdict.OUT_OF_SCOPE)
        self.assertFalse(result.global_no_leak_proven)

    # A7.5.1: isolate WFP denial from actual external egress.
    def test_preconnect_wfp_drop_does_not_require_established_socket(self):
        result = self.assessIs(
            self.drop, Verdict.SYNTHETIC_REJECT_PATH_CONSISTENT
        )
        self.assertIn("ONE_SIMULATED_WFP_DENIAL_ONLY", result.reasons)

    def test_preconnect_wfp_drop_does_not_require_proxy_upstream(self):
        self.assertEqual(self.drop.socket_count, 0)
        self.assertFalse(self.drop.independent_egress_witness)
        self.assertFalse(self.drop.captured_peer_to_boundary)
        self.assertFalse(self.drop.proxy_ingress_owner_verified)
        self.assessIs(self.drop, Verdict.SYNTHETIC_REJECT_PATH_CONSISTENT)

    def test_unobserved_connect_attempt_with_zero_socket_not_a_drop(self):
        probe = replace(self.drop, connection_attempt_observed=False)
        self.assessIs(probe, Verdict.NOT_OBSERVED)

    def test_unobserved_attempt_with_stale_socket_is_inconclusive(self):
        probe = replace(self.drop, socket_count=1,
                        connection_attempt_observed=False)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("WFP_DENIED_ATTEMPT_NOT_OBSERVED", result.reasons)

    def test_denied_attempt_requires_independent_event_witness(self):
        probe = replace(self.drop, independent_drop_event_witness=False)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("INDEPENDENT_WFP_DROP_EVENT_MISSING", result.reasons)

    def test_denied_attempt_requires_filter_id_attribution(self):
        probe = replace(self.drop, wfp_drop_event_filter_attributed=False)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("REJECT_FILTER_ID_EVENT_UNATTRIBUTED", result.reasons)

    def test_wfp_drop_event_must_match_same_attempt(self):
        probe = replace(self.drop, same_flow_correlated=False)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("DROP_EVENT_NOT_SAME_CONNECTION_ATTEMPT", result.reasons)

    def test_wfp_drop_event_window_must_match_attempt(self):
        probe = replace(self.drop, synchronized_time_window=False)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("DROP_EVENT_AND_ATTEMPT_TIME_WINDOW_NOT_ALIGNED",
                      result.reasons)

    def test_wfp_block_without_fakeip_mapping_can_be_correlated(self):
        probe = replace(self.drop, peer=PeerBucket.V4_FAKEIP_CANDIDATE,
                        fakeip_mapping_correlated=False)
        self.assessIs(probe, Verdict.SYNTHETIC_REJECT_PATH_CONSISTENT)

    def test_preconnect_drop_with_proxy_rule_is_conflicting_evidence(self):
        probe = replace(self.drop, route_selected=Rule.PROXY_NODE)
        result = self.assessIs(probe, Verdict.ROUTE_EGRESS_CONFLICT)
        self.assertIn("ROUTE_SELECTED_BUT_FILTER_DENIED_SAME_ATTEMPT",
                      result.reasons)

    def test_preconnect_drop_with_direct_rule_is_conflicting_evidence(self):
        probe = replace(self.drop, route_selected=Rule.DIRECT)
        self.assessIs(probe, Verdict.ROUTE_EGRESS_CONFLICT)

    def test_aggregate_socket_bucket_cannot_claim_proxy_single_flow(self):
        probe = replace(self.proxy, socket_count=2)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("AGGREGATE_SOCKETS_NOT_INDIVIDUAL_FLOW_EVIDENCE",
                      result.reasons)

    def test_aggregate_socket_bucket_cannot_claim_direct_single_flow(self):
        probe = replace(self.proxy, socket_count=3,
                        route_selected=Rule.DIRECT,
                        egress_observed=Egress.CLIENT_DIRECT)
        self.assessIs(probe, Verdict.INCONCLUSIVE)

    def test_aggregate_socket_bucket_cannot_claim_wfp_drop_single_flow(self):
        probe = replace(self.drop, socket_count=2)
        self.assessIs(probe, Verdict.INCONCLUSIVE)

    def test_positive_socket_count_zero_with_attempt_is_not_egress(self):
        probe = replace(self.proxy, socket_count=0,
                        connection_attempt_observed=True)
        self.assessIs(probe, Verdict.NOT_OBSERVED)

    def test_wfp_drop_without_windows_appid_is_not_attributed(self):
        probe = replace(self.drop, app_identity_attributed=False)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("WINDOWS_EXE_APPID_NOT_ATTRIBUTED", result.reasons)

    def test_wfp_drop_negative_socket_count_is_invalid(self):
        probe = replace(self.drop, socket_count=-1)
        result = self.assessIs(probe, Verdict.INCONCLUSIVE)
        self.assertIn("INVALID_NEGATIVE_SOCKET_COUNT", result.reasons)

    def test_all_verdicts_are_non_authorizing(self):
        candidates = [
            self.proxy,
            replace(self.proxy, egress_observed=Egress.UNKNOWN),
            replace(self.proxy, route_selected=Rule.DIRECT),
            replace(self.proxy, route_selected=Rule.DIRECT,
                    egress_observed=Egress.CLIENT_DIRECT),
            self.drop,
            replace(self.proxy, workload=Workload.NON_TARGET),
            replace(self.proxy, socket_count=0),
        ]
        for c in candidates:
            with self.subTest(verdict=assess(c).verdict.value):
                self.checkSafety(assess(c))


if __name__ == "__main__":
    unittest.main()
