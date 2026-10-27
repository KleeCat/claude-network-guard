"""Unit tests for A4 offline defensive-design intent; no Windows/WFP APIs."""
import unittest
from dataclasses import replace

from a4_safety_policy_model import (
    Assessment, DesignIntent, ProxyUpstream, Scenario, Subject, Transport,
    assess, production_gate,
)


class A4DesignOnlyTests(unittest.TestCase):
    def setUp(self):
        self.enrolled = Scenario(
            subject=Subject.WINDOWS_CLAUDE,
            explicitly_registered=True,
            executable_identity_verified=True,
            trusted_proxy_owner_verified=True,
            proxy_upstream=ProxyUpstream.VERIFIED_NON_DIRECT,
            wsl_hv_firewall_enabled=False,
            wsl_default_outbound="Allow",
        )

    def assertNeverClaimsProtection(self, result: Assessment):
        self.assertFalse(result.host_mutation_authorized)
        self.assertFalse(result.real_protection_verified)
        self.assertIn("A4_SIMULATION_ONLY", result.reasons)

    def test_exact_trusted_proxy_is_only_hypothetical_allow(self):
        result = assess(self.enrolled)
        self.assertEqual(result.intent, DesignIntent.PROPOSE_ALLOW_PROXY)
        self.assertNeverClaimsProtection(result)

    def test_unregistered_claude_has_no_protection_claim(self):
        result = assess(replace(self.enrolled, explicitly_registered=False))
        self.assertEqual(result.intent, DesignIntent.HOLD_UNREGISTERED_IDENTITY)
        self.assertNeverClaimsProtection(result)

    def test_stale_identity_cannot_reuse_rule(self):
        result = assess(replace(self.enrolled, executable_identity_verified=False))
        self.assertEqual(result.intent, DesignIntent.HOLD_UNREGISTERED_IDENTITY)
        self.assertNeverClaimsProtection(result)

    def test_unregistered_windows_helper_not_auto_protected(self):
        helper = replace(self.enrolled, subject=Subject.WINDOWS_HELPER,
                         explicitly_registered=False)
        result = assess(helper)
        self.assertEqual(result.intent, DesignIntent.HOLD_UNREGISTERED_IDENTITY)
        self.assertIn("CHILDREN_DO_NOT_INHERIT_APP_ID", result.reasons)
        self.assertNeverClaimsProtection(result)

    def test_enrolled_helper_still_only_hypothetical(self):
        result = assess(replace(self.enrolled, subject=Subject.WINDOWS_HELPER))
        self.assertEqual(result.intent, DesignIntent.PROPOSE_ALLOW_PROXY)
        self.assertNeverClaimsProtection(result)

    def test_other_ipv4_host_is_design_denied(self):
        result = assess(replace(self.enrolled, destination="203.0.113.8", port=443))
        self.assertEqual(result.intent, DesignIntent.PROPOSE_DENY_NON_PROXY)
        self.assertNeverClaimsProtection(result)

    def test_different_local_port_is_design_denied(self):
        result = assess(replace(self.enrolled, port=7899))
        self.assertEqual(result.intent, DesignIntent.PROPOSE_DENY_NON_PROXY)
        self.assertNeverClaimsProtection(result)

    def test_other_loopback_address_is_design_denied(self):
        result = assess(replace(self.enrolled, destination="127.0.0.2"))
        self.assertEqual(result.intent, DesignIntent.PROPOSE_DENY_NON_PROXY)
        self.assertNeverClaimsProtection(result)

    def test_ipv6_is_design_denied(self):
        result = assess(replace(self.enrolled, destination="::1"))
        self.assertEqual(result.intent, DesignIntent.PROPOSE_DENY_NON_PROXY)
        self.assertNeverClaimsProtection(result)

    def test_udp_is_design_denied(self):
        result = assess(replace(self.enrolled, transport=Transport.UDP))
        self.assertEqual(result.intent, DesignIntent.PROPOSE_DENY_NON_PROXY)
        self.assertNeverClaimsProtection(result)

    def test_direct_proxy_upstream_blocks_allow_intent(self):
        result = assess(replace(self.enrolled, proxy_upstream=ProxyUpstream.DIRECT))
        self.assertEqual(result.intent, DesignIntent.HOLD_UNVERIFIED_PROXY)
        self.assertIn("PROXY_UPSTREAM_NOT_VERIFIED_NON_DIRECT", result.reasons)
        self.assertNeverClaimsProtection(result)

    def test_proxy_upstream_unknown_cannot_allow(self):
        result = assess(replace(self.enrolled, proxy_upstream=ProxyUpstream.UNKNOWN))
        self.assertEqual(result.intent, DesignIntent.HOLD_UNVERIFIED_PROXY)
        self.assertNeverClaimsProtection(result)

    def test_proxy_unavailable_cannot_allow(self):
        result = assess(replace(self.enrolled, proxy_upstream=ProxyUpstream.UNAVAILABLE))
        self.assertEqual(result.intent, DesignIntent.HOLD_UNVERIFIED_PROXY)
        self.assertNeverClaimsProtection(result)

    def test_proxy_owner_unknown_cannot_allow(self):
        result = assess(replace(self.enrolled, trusted_proxy_owner_verified=False))
        self.assertEqual(result.intent, DesignIntent.HOLD_UNVERIFIED_PROXY)
        self.assertNeverClaimsProtection(result)

    def test_shared_wsl_disabled_firewall_and_allow_is_risk_not_mutation(self):
        s = replace(self.enrolled, subject=Subject.SHARED_WSL)
        result = assess(s)
        self.assertEqual(result.intent, DesignIntent.HOLD_SHARED_WSL_IMPACT)
        self.assertIn("WSL_HV_FIREWALL_ENABLED_FALSE", result.reasons)
        self.assertIn("WSL_DEFAULT_OUTBOUND_ALLOW", result.reasons)
        self.assertNeverClaimsProtection(result)

    def test_shared_wsl_approval_without_recovery_still_holds(self):
        s = replace(self.enrolled, subject=Subject.SHARED_WSL,
                    shared_wsl_impact_consent=True)
        result = assess(s)
        self.assertEqual(result.intent, DesignIntent.HOLD_SHARED_WSL_IMPACT)
        self.assertNeverClaimsProtection(result)

    def test_shared_wsl_recovery_without_approval_still_holds(self):
        s = replace(self.enrolled, subject=Subject.SHARED_WSL,
                    shared_wsl_recovery_validated=True)
        result = assess(s)
        self.assertEqual(result.intent, DesignIntent.HOLD_SHARED_WSL_IMPACT)
        self.assertNeverClaimsProtection(result)

    def test_shared_wsl_approved_and_recovery_still_isolation_only(self):
        s = replace(self.enrolled, subject=Subject.SHARED_WSL,
                    shared_wsl_impact_consent=True,
                    shared_wsl_recovery_validated=True)
        result = assess(s)
        self.assertEqual(result.intent, DesignIntent.REVIEW_SHARED_WSL_IN_ISOLATION)
        self.assertNeverClaimsProtection(result)

    def test_unrelated_apps_untouched_even_during_wsl_risk(self):
        result = assess(replace(self.enrolled, subject=Subject.UNRELATED))
        self.assertEqual(result.intent, DesignIntent.LEAVE_OTHER_APPLICATIONS_UNCHANGED)
        self.assertNeverClaimsProtection(result)

    def test_production_gate_always_no_go_for_any_simulation(self):
        for s in (
            self.enrolled,
            replace(self.enrolled, subject=Subject.SHARED_WSL),
            replace(self.enrolled, subject=Subject.UNRELATED),
            replace(self.enrolled, proxy_upstream=ProxyUpstream.DIRECT),
        ):
            with self.subTest(subject=s.subject, upstream=s.proxy_upstream):
                result = production_gate(s)
                self.assertIn("PRODUCTION_NO_GO", result.reasons)
                self.assertNeverClaimsProtection(result)


if __name__ == "__main__":
    unittest.main()
