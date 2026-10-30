"""Source-only, no-network contract for A750P0's *proposed* 30-call matrix.

No guest access, WFP API, subprocess, sockets, actual traffic or authorization.
Every expected outcome is unobserved; compiler writer guard remains intact.
"""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent
PLAN = ROOT / "a750p0_source_only_30_case_plan.json"
SOURCE = ROOT / "wfp_lab" / "CNG-WfpLab-A750P0-CorrectedCandidate-NotReady.cpp"
MANIFEST = ROOT / "a732_wfp_guest_approval_manifest.json"

EXPECTED_CASES = (
    ("TCP4_PROXY_7898", "TCP", "127.0.0.1", 7898, "PASS_EXPECTED"),
    ("TCP4_OTHERPORT_7899", "TCP", "127.0.0.1", 7899, "BLOCK_EXPECTED"),
    ("UDP4_7898", "UDP", "127.0.0.1", 7898, "BLOCK_EXPECTED"),
    ("TCP6_7898", "TCP", "::1", 7898, "BLOCK_EXPECTED"),
    ("UDP6_7898", "UDP", "::1", 7898, "BLOCK_EXPECTED"),
)
PHASES = ("BASELINE", "ACTIVE", "RECOVERED")
IDENTITIES = ("TARGET", "NONTARGET")


class A750P0SourceOnlyThirtyCasePlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = json.loads(PLAN.read_text(encoding="utf-8"))
        cls.source = SOURCE.read_text(encoding="utf-8")
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def test_no_approval_or_active_exec_is_implied(self):
        p = self.plan
        self.assertEqual(p["schema"], "CNG_A750P0_SOURCE_ONLY_30_CASE_PLAN_V1")
        self.assertEqual(p["document_type"], "PROPOSAL_ONLY_NOT_AUTHORIZATION")
        self.assertEqual(p["authorization_state"], "NOT_GRANTED")
        self.assertEqual(p["execution_state"], "NOT_RUN")
        self.assertEqual(p["writer_state"], "COMPILE_BLOCKED_NOT_BUILT_NOT_RUN")
        self.assertEqual(p["production_state"], "NO_GO")
        self.assertTrue(p["source_only"])
        self.assertEqual(p["approved_traffic_scope"], "NONE_NO_TRAFFIC_AUTHORIZED")
        self.assertEqual(self.manifest["authorization"]["state"], "NOT_GRANTED")
        self.assertFalse(self.manifest["authorization"]["automatic_execution_allowed"])

    def test_immutable_candidate_and_compile_barrier_remain(self):
        sha = hashlib.sha256(SOURCE.read_bytes()).hexdigest().upper()
        self.assertEqual(sha, self.plan["candidate_source_sha256"])
        self.assertIn("#error CNG_A750P0_WRITER_NOT_READY", self.source)
        self.assertIn("RunPinnedProbe(path, test.arguments)", self.source)
        self.assertNotIn("RunPinnedProbe(nonTargetPath, test.arguments)", self.source)

    def test_exact_two_pinned_distinct_identities(self):
        p = self.plan
        self.assertEqual([x["id"] for x in p["identities"]], list(IDENTITIES))
        self.assertEqual(
            [x["exe_sha256"] for x in p["identities"]],
            [
                "9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF",
                "E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE",
            ],
        )
        self.assertEqual(
            [x["appid_bytes"] for x in p["identities"]], [184, 196]
        )
        self.assertNotEqual(
            p["identities"][0]["appid_sha256"],
            p["identities"][1]["appid_sha256"],
        )

    def test_only_five_reviewed_loopback_cases(self):
        p = self.plan
        self.assertEqual(
            [
                (c["id"], c["transport"], c["address"], c["port"],
                 c["expected_active_target"])
                for c in p["fixed_cases"]
            ],
            list(EXPECTED_CASES),
        )
        self.assertEqual(
            p["phase_order"], list(PHASES)
        )
        for c in p["fixed_cases"]:
            self.assertIn(c["address"], {"127.0.0.1", "::1"})
            self.assertNotEqual(c["address"], "127.0.0.2")
            self.assertIn(c["port"], {7898, 7899})

    def test_exact_thirty_ordered_unique_planned_invocations(self):
        p = self.plan
        actual = p["planned_invocations"]
        expected = []
        for phase in PHASES:
            for c in EXPECTED_CASES:
                for identity in IDENTITIES:
                    expected.append({
                        "invocation_id": f"{phase}_{identity}_{c[0]}",
                        "phase": phase,
                        "identity": identity,
                        "case_id": c[0],
                        "expected_outcome": (
                            c[4] if phase == "ACTIVE" and identity == "TARGET"
                            else "PASS_EXPECTED"
                        ),
                        "run_state": "NOT_RUN",
                        "evidence_state": "NOT_OBSERVED",
                    })
        self.assertEqual(len(actual), 30)
        self.assertEqual(actual, expected)
        self.assertEqual(
            len({x["invocation_id"] for x in actual}), 30
        )
        for item in actual:
            self.assertNotIn("observed_outcome", item)
            self.assertNotIn("actual_exit_code", item)
            self.assertNotIn("filter_id", item)

    def test_listeners_and_attribution_are_unverified(self):
        p = self.plan
        self.assertEqual(p["listener_requirements"]["status"], "DESIGN_ONLY_NOT_CREATED")
        self.assertEqual(p["listener_requirements"]["ownership"], "INDEPENDENT_SCOPED_GUEST_LOCAL_ONLY")
        self.assertEqual(len(p["listener_requirements"]["unique_endpoints"]), 5)
        self.assertTrue(p["attribution"]["no_attribution_claim"])
        self.assertEqual(p["attribution"]["p0g3_connection_audit"], "NONE")
        self.assertEqual(p["attribution"]["p0g3_packet_drop_audit"], "NONE")
        self.assertEqual(p["attribution"]["independent_wfp_event_evidence"], "UNSATISFIED")

    def test_deadline_and_mutation_guards_remain_no_go(self):
        p = self.plan
        self.assertEqual(p["bounds"]["max_active_ms_requested"], 60000)
        self.assertEqual(p["bounds"]["per_probe_timeout_ms_source"], 8000)
        self.assertFalse(p["bounds"]["hard_wallclock_proved"])
        self.assertFalse(p["bounds"]["independent_supervisor_implemented"])
        self.assertEqual(
            set(p["restrictions"]),
            {
                "NO_WRITER_BUILD", "NO_WFP_WRITES", "NO_WFP_OPTION_WRITES",
                "NO_AUDIT_POLICY_CHANGES", "NO_NETWORK_PROBES",
                "NO_VM_MUTATION", "NO_REPORTING_EXPECTED_OUTCOME_AS_OBSERVED",
            },
        )


if __name__ == "__main__":
    unittest.main()
