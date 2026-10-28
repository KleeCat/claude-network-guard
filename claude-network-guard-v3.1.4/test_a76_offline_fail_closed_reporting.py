"""A7.6 lifecycle safety tests. No WFP, network, OS or HOST calls."""
import unittest
from dataclasses import replace
from itertools import product

from a76_offline_fail_closed_reporting import (
    Actor, Assessment, Monitor, Observation, Phase, Route, Status, Upstream,
    assess_step, synthetic_healthy,
)


class A76ReportingTests(unittest.TestCase):
    def setUp(self):
        self.healthy = synthetic_healthy()
        self.base = assess_step(Monitor(), self.healthy)

    def assertNonAuthorizing(self, result: Assessment):
        self.assertFalse(result.host_mutation_authorized)
        self.assertFalse(result.actual_fail_closed_enforced)
        self.assertFalse(result.global_no_leak_proven)
        self.assertFalse(result.real_world_protection_verified)

    def check(self, observation, expected, prev=None):
        result = assess_step(Monitor() if prev is None else prev, observation)
        self.assertEqual(result.status, expected)
        self.assertNonAuthorizing(result)
        return result

    def failAfterGood(self, **changes):
        o = replace(synthetic_healthy(tick=2), **changes)
        return self.check(o, Status.DEGRADED, self.base.state)

    def test_synthetic_complete_is_never_a_real_protection_verdict(self):
        result = self.check(self.healthy, Status.SYNTHETIC_PATH_CONSISTENT)
        self.assertEqual(result.gaps, ())
        self.assertEqual(result.state.latched_faults, ())

    def test_default_unconfigured_windows_is_not_claimed_safe(self):
        o = Observation(Actor.CLAUDE_DESKTOP, tick=1, policy_generation=1)
        result = self.check(o, Status.DEGRADED)
        self.assertIn("DYNAMIC_WFP_SESSION_NOT_ALIVE", result.gaps)
        self.assertIn("INDEPENDENT_PROXY_UPSTREAM_UNKNOWN", result.gaps)

    def test_windows_helper_needs_own_identity(self):
        o = replace(self.healthy, actor=Actor.WINDOWS_HELPER,
                    windows_exe_identity_current=False)
        self.check(o, Status.DEGRADED)

    def test_code_is_independently_scoped(self):
        o = replace(self.healthy, actor=Actor.CLAUDE_CODE)
        self.check(o, Status.SYNTHETIC_PATH_CONSISTENT)

    def test_cowork_system_service_not_sufficient_network_actor(self):
        o = replace(self.healthy, actor=Actor.COWORK,
                    cowork_network_actor_identified=False)
        result = self.check(o, Status.UNVERIFIED)
        self.assertIn("COWORK_ACTOR_NOT_ATTRIBUTED", result.gaps)

    def test_cowork_hypothetically_attributed_still_not_real(self):
        o = replace(self.healthy, actor=Actor.COWORK,
                    cowork_network_actor_identified=True)
        self.check(o, Status.SYNTHETIC_PATH_CONSISTENT)

    def test_shared_wsl_is_not_inherited_from_wsl_exe(self):
        o = replace(self.healthy, actor=Actor.SHARED_WSL)
        result = self.check(o, Status.OUT_OF_SCOPE)
        self.assertIn("WSL_LINUX_ACTOR_NOT_ATTRIBUTED", result.gaps)
        self.assertIn("SHARED_WSL_IMPACT_CONSENT_MISSING", result.gaps)

    def test_shared_wsl_hypothetical_consent_does_not_install_policy(self):
        o = replace(self.healthy, actor=Actor.SHARED_WSL,
                    shared_wsl_impact_consent=True,
                    linux_network_actor_identified=True)
        result = self.check(o, Status.OUT_OF_SCOPE)
        self.assertEqual(result.gaps, ("SHARED_WSL_SEPARATE_ENFORCEMENT_REQUIRED",))

    def test_non_target_is_not_monitored_or_changed(self):
        o = replace(self.healthy, actor=Actor.NON_TARGET,
                    policy_session_alive=False, proxy_owner_verified=False,
                    upstream=Upstream.DIRECT, route=Route.DIRECT)
        result = self.check(o, Status.OUT_OF_SCOPE)
        self.assertEqual(result.gaps, ("DO_NOT_CHANGE_NON_TARGET",))
        self.assertFalse(result.state.latched_faults)

    def test_proxy_listener_name_without_owner_is_degraded(self):
        result = self.failAfterGood(proxy_owner_verified=False)
        self.assertIn("PROXY_INGRESS_OWNER_UNTRUSTED", result.state.latched_faults)

    def test_local_ingress_down_degrades_without_direct_claim(self):
        result = self.failAfterGood(local_proxy_ingress_healthy=False)
        self.assertIn("PROXY_INGRESS_UNAVAILABLE", result.state.latched_faults)
        self.assertNotIn("UPSTREAM_DIRECT_EGRESS_RISK", result.gaps)

    def test_proxy_node_unavailable_degrades_without_direct_claim(self):
        result = self.failAfterGood(upstream=Upstream.UNAVAILABLE)
        self.assertIn("UPSTREAM_NODE_UNAVAILABLE", result.gaps)
        self.assertNotIn("UPSTREAM_DIRECT_EGRESS_RISK", result.gaps)

    def test_direct_selected_even_with_live_wfp_session_is_degraded(self):
        result = self.failAfterGood(route=Route.DIRECT)
        self.assertIn("UPSTREAM_DIRECT_SELECTOR_RISK", result.gaps)
        self.assertTrue(synthetic_healthy(tick=2).policy_session_alive)
        self.assertFalse(result.actual_fail_closed_enforced)

    def test_proxy_group_direct_fallback_is_degraded(self):
        result = self.failAfterGood(upstream=Upstream.DIRECT)
        self.assertIn("UPSTREAM_DIRECT_EGRESS_RISK", result.gaps)

    def test_reject_rule_does_not_claim_proxied(self):
        o = replace(self.healthy, route=Route.REJECT)
        result = self.check(o, Status.UNVERIFIED)
        self.assertIn("PROXY_ROUTE_NOT_VERIFIED", result.gaps)

    def test_unknown_route_does_not_claim_proxied(self):
        o = replace(self.healthy, route=Route.UNKNOWN)
        self.check(o, Status.UNVERIFIED)

    def test_unknown_upstream_does_not_claim_proxied(self):
        o = replace(self.healthy, upstream=Upstream.UNKNOWN)
        self.check(o, Status.UNVERIFIED)

    def test_proxy_upstream_without_independent_witness_is_not_verified(self):
        o = replace(self.healthy, upstream_witness_independent=False)
        self.check(o, Status.UNVERIFIED)

    def test_upstream_from_unrelated_flow_is_not_verified(self):
        o = replace(self.healthy, single_flow_correlation=False)
        result = self.check(o, Status.UNVERIFIED)
        self.assertIn("ROUTE_AND_EGRESS_NOT_SAME_FLOW", result.gaps)

    def test_stale_path_evidence_cannot_promote(self):
        o = replace(self.healthy, evidence_fresh=False)
        result = self.check(o, Status.UNVERIFIED)
        self.assertIn("OBSERVATION_NOT_FRESH", result.gaps)

    def test_unsigned_or_changed_identity_degrades(self):
        result = self.failAfterGood(windows_exe_identity_current=False)
        self.assertIn("EXE_IDENTITY_STALE", result.state.latched_faults)

    def test_missing_explicit_app_enrollment_not_safe(self):
        o = replace(self.healthy, enrolled=False)
        self.check(o, Status.UNVERIFIED)

    def test_wfp_appid_unverified_not_safe(self):
        o = replace(self.healthy, appid_isolation_validated=False)
        self.check(o, Status.UNVERIFIED)

    def test_wfp_filter_readback_unverified_not_safe(self):
        o = replace(self.healthy, filter_conditions_readback=False)
        self.check(o, Status.UNVERIFIED)

    def test_aggregate_scope_coverage_unverified_not_safe(self):
        o = replace(self.healthy, scope_and_protocol_coverage=False)
        result = self.check(o, Status.UNVERIFIED)
        self.assertIn("HELPER_IPV4_IPV6_UDP_DNS_SCOPE_UNVERIFIED", result.gaps)

    def test_existing_tcp_connection_reauth_unverified_not_safe(self):
        o = replace(self.healthy,
                    existing_flows_reauthorization_evidenced=False)
        self.check(o, Status.UNVERIFIED)

    def test_dynamic_session_close_is_not_persistent_kill_switch(self):
        result = self.failAfterGood(policy_session_alive=False)
        self.assertIn("DYNAMIC_WFP_SESSION_NOT_ALIVE", result.state.latched_faults)
        self.assertFalse(result.actual_fail_closed_enforced)

    def test_closed_dynamic_session_requires_new_generation_to_recover(self):
        lost = self.failAfterGood(policy_session_alive=False)
        same_gen = replace(synthetic_healthy(tick=3),
                           recovery_witness_independent=True, recovery_serial=1)
        result = self.check(same_gen, Status.RECOVERY_REQUIRED, lost.state)
        self.assertIn("WFP_SESSION_RESTART_GENERATION_NOT_PROVEN", result.gaps)
        self.assertEqual(result.state.minimum_recovery_generation, 1)

    def test_lost_dynamic_session_can_be_recovered_only_after_new_epoch(self):
        lost = self.failAfterGood(policy_session_alive=False)
        changed = self.check(
            synthetic_healthy(tick=3, generation=2),
            Status.DEGRADED, lost.state,
        )
        recovered = self.check(
            replace(synthetic_healthy(tick=4, generation=2),
                    recovery_witness_independent=True, recovery_serial=1),
            Status.SYNTHETIC_PATH_CONSISTENT, changed.state,
        )
        self.assertEqual(recovered.state.minimum_recovery_generation, -1)
        self.assertEqual(recovered.state.latched_faults, ())
        self.assertFalse(recovered.actual_fail_closed_enforced)

    def test_recovery_serial_from_dead_session_is_not_reusable(self):
        lost = self.failAfterGood(policy_session_alive=False)
        invalid = self.check(
            replace(synthetic_healthy(tick=3),
                    recovery_witness_independent=True, recovery_serial=1),
            Status.RECOVERY_REQUIRED, lost.state,
        )
        changed = self.check(
            synthetic_healthy(tick=4, generation=2),
            Status.DEGRADED, invalid.state,
        )
        reused = self.check(
            replace(synthetic_healthy(tick=5, generation=2),
                    recovery_witness_independent=True, recovery_serial=1),
            Status.RECOVERY_REQUIRED, changed.state,
        )
        self.assertTrue(reused.state.latched_faults)

    def test_startup_window_is_not_protected(self):
        result = self.failAfterGood(phase=Phase.STARTUP)
        self.assertIn("RUNTIME_NOT_ACTIVE", result.gaps)

    def test_guard_crash_window_is_not_protected(self):
        result = self.failAfterGood(phase=Phase.CRASHED)
        self.assertIn("RUNTIME_NOT_ACTIVE", result.state.latched_faults)

    def test_shutdown_must_not_claim_continuing_protection(self):
        self.failAfterGood(phase=Phase.SHUTDOWN)

    def test_recovering_process_is_not_healthy_until_active(self):
        self.failAfterGood(phase=Phase.RECOVERY)

    def test_policy_generation_change_requires_fresh_revalidation(self):
        result = self.check(synthetic_healthy(tick=2, generation=2),
                            Status.DEGRADED, self.base.state)
        self.assertIn("WFP_GENERATION_CHANGED_REVALIDATION_REQUIRED", result.gaps)

    def test_a_good_snapshot_after_direct_risk_does_not_clear_latch(self):
        fault = self.failAfterGood(route=Route.DIRECT)
        later = self.check(synthetic_healthy(tick=3),
                           Status.RECOVERY_REQUIRED, fault.state)
        self.assertIn("LATCHED_FAULTS_AWAIT_INDEPENDENT_RECOVERY", later.gaps)

    def test_recovery_requires_independent_witness(self):
        fault = self.failAfterGood(route=Route.DIRECT)
        o = replace(synthetic_healthy(tick=3), recovery_serial=1)
        result = self.check(o, Status.RECOVERY_REQUIRED, fault.state)
        self.assertTrue(result.state.latched_faults)

    def test_recovery_requires_new_one_time_serial(self):
        fault = self.failAfterGood(route=Route.DIRECT)
        o = replace(synthetic_healthy(tick=3),
                    recovery_witness_independent=True)
        self.check(o, Status.RECOVERY_REQUIRED, fault.state)

    def test_verified_synthetic_recovery_releases_latch(self):
        fault = self.failAfterGood(route=Route.DIRECT)
        o = replace(synthetic_healthy(tick=3),
                    recovery_witness_independent=True, recovery_serial=1)
        result = self.check(o, Status.SYNTHETIC_PATH_CONSISTENT, fault.state)
        self.assertEqual(result.state.latched_faults, ())
        self.assertFalse(result.real_world_protection_verified)

    def test_crash_then_green_without_recovery_is_still_latched(self):
        crash = self.failAfterGood(phase=Phase.CRASHED)
        healthy = self.check(synthetic_healthy(tick=3),
                             Status.RECOVERY_REQUIRED, crash.state)
        self.assertIn("RUNTIME_NOT_ACTIVE", healthy.state.latched_faults)

    def test_crash_then_independent_recovery_issues_new_serial(self):
        crash = self.failAfterGood(phase=Phase.CRASHED)
        o = replace(synthetic_healthy(tick=3),
                    recovery_witness_independent=True, recovery_serial=5)
        self.check(o, Status.SYNTHETIC_PATH_CONSISTENT, crash.state)

    def test_policy_generation_change_cannot_be_inherited_immediately(self):
        changed = self.check(synthetic_healthy(tick=2, generation=2),
                             Status.DEGRADED, self.base.state)
        next_o = replace(synthetic_healthy(tick=3, generation=2),
                         recovery_witness_independent=True, recovery_serial=1)
        restored = self.check(next_o, Status.SYNTHETIC_PATH_CONSISTENT,
                              changed.state)
        self.assertEqual(restored.state.last_generation, 2)

    def test_reused_recovery_serial_cannot_clear_new_fault(self):
        first = self.failAfterGood(route=Route.DIRECT)
        good = replace(synthetic_healthy(tick=3),
                       recovery_witness_independent=True, recovery_serial=1)
        restored = self.check(good, Status.SYNTHETIC_PATH_CONSISTENT,
                              first.state)
        fault2 = self.check(replace(synthetic_healthy(tick=4),
                                    local_proxy_ingress_healthy=False),
                            Status.DEGRADED, restored.state)
        replay = replace(synthetic_healthy(tick=5),
                         recovery_witness_independent=True, recovery_serial=1)
        self.check(replay, Status.RECOVERY_REQUIRED, fault2.state)

    def test_witness_serial_consumed_during_still_unhealthy_state(self):
        fault = self.failAfterGood(route=Route.DIRECT)
        bad = self.check(replace(synthetic_healthy(tick=3),
                                 route=Route.DIRECT,
                                 recovery_witness_independent=True,
                                 recovery_serial=1),
                         Status.DEGRADED, fault.state)
        replay = replace(synthetic_healthy(tick=4),
                         recovery_witness_independent=True, recovery_serial=1)
        self.check(replay, Status.RECOVERY_REQUIRED, bad.state)

    def test_recovery_witness_cannot_hide_current_proxy_hijack(self):
        fault = self.failAfterGood(route=Route.DIRECT)
        bad = replace(synthetic_healthy(tick=3),
                      proxy_owner_verified=False,
                      recovery_witness_independent=True, recovery_serial=1)
        result = self.check(bad, Status.DEGRADED, fault.state)
        self.assertIn("PROXY_INGRESS_OWNER_UNTRUSTED", result.state.latched_faults)

    def test_recovery_witness_cannot_hide_wfp_session_loss(self):
        fault = self.failAfterGood(route=Route.DIRECT)
        bad = replace(synthetic_healthy(tick=3),
                      policy_session_alive=False,
                      recovery_witness_independent=True, recovery_serial=1)
        self.check(bad, Status.DEGRADED, fault.state)

    def test_multiple_faults_are_not_masked_by_first_error(self):
        result = self.failAfterGood(
            phase=Phase.CRASHED, policy_session_alive=False,
            proxy_owner_verified=False, local_proxy_ingress_healthy=False,
            route=Route.DIRECT, upstream=Upstream.DIRECT,
        )
        for code in ("RUNTIME_NOT_ACTIVE", "DYNAMIC_WFP_SESSION_NOT_ALIVE",
                     "PROXY_INGRESS_OWNER_UNTRUSTED", "PROXY_INGRESS_UNAVAILABLE",
                     "UPSTREAM_DIRECT_SELECTOR_RISK", "UPSTREAM_DIRECT_EGRESS_RISK"):
            self.assertIn(code, result.gaps)
            self.assertIn(code, result.state.latched_faults)

    def test_tick_replay_cannot_clear_latch(self):
        fault = self.failAfterGood(route=Route.DIRECT)
        replay = replace(synthetic_healthy(tick=2),
                         recovery_witness_independent=True, recovery_serial=2)
        result = self.check(replay, Status.UNVERIFIED, fault.state)
        self.assertEqual(result.state, fault.state)
        self.assertIn("STALE_OR_REPLAYED_OBSERVATION", result.gaps)

    def test_out_of_order_tick_cannot_claim_safety(self):
        result = self.check(synthetic_healthy(tick=0),
                            Status.UNVERIFIED, self.base.state)
        self.assertEqual(result.state, self.base.state)

    def test_generation_rollback_rejected(self):
        base = self.check(synthetic_healthy(tick=7, generation=4),
                          Status.SYNTHETIC_PATH_CONSISTENT)
        result = self.check(synthetic_healthy(tick=8, generation=3),
                            Status.UNVERIFIED, base.state)
        self.assertIn("POLICY_GENERATION_ROLLBACK", result.gaps)
        self.assertEqual(result.state, base.state)

    def test_negative_tick_rejected(self):
        self.check(synthetic_healthy(tick=-1), Status.UNVERIFIED)

    def test_negative_policy_generation_rejected(self):
        self.check(synthetic_healthy(generation=-1), Status.UNVERIFIED)

    def test_negative_recovery_serial_rejected(self):
        o = replace(self.healthy, recovery_serial=-1)
        self.check(o, Status.UNVERIFIED)

    def test_monitor_is_per_actor_no_cross_actor_inheritance(self):
        other = replace(synthetic_healthy(tick=2), actor=Actor.CLAUDE_CODE)
        result = self.check(other, Status.UNVERIFIED, self.base.state)
        self.assertEqual(result.state, self.base.state)
        self.assertIn("ACTOR_SCOPE_CHANGED_MONITOR_REUSE_DENIED", result.gaps)

    def test_switching_to_non_target_does_not_clear_prior_faults(self):
        fault = self.failAfterGood(route=Route.DIRECT)
        o = replace(synthetic_healthy(tick=3), actor=Actor.NON_TARGET)
        result = self.check(o, Status.UNVERIFIED, fault.state)
        self.assertEqual(result.state.latched_faults, fault.state.latched_faults)

    def test_new_observation_after_recovery_can_have_fresh_latch(self):
        fault = self.failAfterGood(route=Route.DIRECT)
        restored = self.check(replace(synthetic_healthy(tick=3),
                                      recovery_witness_independent=True,
                                      recovery_serial=1),
                              Status.SYNTHETIC_PATH_CONSISTENT, fault.state)
        next_fail = self.check(replace(synthetic_healthy(tick=4),
                                       upstream=Upstream.DIRECT),
                               Status.DEGRADED, restored.state)
        self.assertIn("UPSTREAM_DIRECT_EGRESS_RISK", next_fail.state.latched_faults)

    def test_no_recovery_after_one_proxy_owner_loss(self):
        fault = self.failAfterGood(proxy_owner_verified=False)
        repeated_good = self.check(synthetic_healthy(tick=3),
                                   Status.RECOVERY_REQUIRED, fault.state)
        even_later = self.check(synthetic_healthy(tick=4),
                                Status.RECOVERY_REQUIRED, repeated_good.state)
        self.assertEqual(repeated_good.state.latched_faults,
                         even_later.state.latched_faults)

    def test_all_individual_signal_gate_losses_prevent_positive_status(self):
        flags = (
            "enrolled", "windows_exe_identity_current",
            "appid_isolation_validated", "scope_and_protocol_coverage",
            "existing_flows_reauthorization_evidenced",
            "policy_session_alive", "filter_conditions_readback",
            "proxy_owner_verified", "local_proxy_ingress_healthy",
            "upstream_witness_independent", "single_flow_correlation",
            "evidence_fresh",
        )
        for flag in flags:
            with self.subTest(flag=flag):
                result = assess_step(Monitor(), replace(self.healthy, **{flag: False}))
                self.assertNotEqual(result.status, Status.SYNTHETIC_PATH_CONSISTENT)
                self.assertTrue(result.gaps)
                self.assertNonAuthorizing(result)

    def test_exhaustive_independent_witness_route_owner_combinations(self):
        flags = (
            "policy_session_alive", "proxy_owner_verified",
            "local_proxy_ingress_healthy", "filter_conditions_readback",
            "upstream_witness_independent", "single_flow_correlation",
            "evidence_fresh",
        )
        seen_healthy = 0
        for values in product((False, True), repeat=len(flags)):
            sample = replace(self.healthy, **dict(zip(flags, values)))
            result = assess_step(Monitor(), sample)
            if result.status == Status.SYNTHETIC_PATH_CONSISTENT:
                seen_healthy += 1
                self.assertTrue(all(values))
            self.assertNonAuthorizing(result)
        self.assertEqual(seen_healthy, 1)

    def test_route_modes_other_than_proxy_never_report_healthy(self):
        for route in (Route.DIRECT, Route.REJECT, Route.UNKNOWN):
            with self.subTest(route=route):
                result = assess_step(Monitor(), replace(self.healthy, route=route))
                self.assertNotEqual(result.status, Status.SYNTHETIC_PATH_CONSISTENT)

    def test_upstream_modes_other_than_proxy_never_report_healthy(self):
        for upstream in (Upstream.DIRECT, Upstream.UNAVAILABLE, Upstream.UNKNOWN):
            with self.subTest(upstream=upstream):
                result = assess_step(Monitor(), replace(self.healthy, upstream=upstream))
                self.assertNotEqual(result.status, Status.SYNTHETIC_PATH_CONSISTENT)


if __name__ == "__main__":
    unittest.main()
