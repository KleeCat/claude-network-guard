"""Static synthetic input validation for the unexecuted 30-case plan."""
import ast
import json
from pathlib import Path
import unittest

from a750p0_source_only_probe_output_oracle import (
    CASE_ENDPOINTS, inspect_synthetic_probe,
)

HERE = Path(__file__).resolve().parent
MATRIX = HERE / "a750p0_source_only_30_case_plan.json"
APPROVAL = HERE / "a732_wfp_guest_approval_manifest.json"
ORACLE = HERE / "a750p0_source_only_probe_output_oracle.py"
TARGET_SOURCE = HERE / "wfp_lab" / "CNG-LabProbe.cpp"
NONTARGET_SOURCE = HERE / "wfp_lab" / "A750L-NonTargetLoopbackProbe.cpp"


def synthetic_text(row, *, success=None, error_code=10013):
    proto, address, port = CASE_ENDPOINTS[row["case_id"]]
    if success is None:
        success = row["expected_outcome"] == "PASS_EXPECTED"
    prefix = (
        ["CNG_NON_TARGET_PROGRAM=V1"]
        if row["identity"] == "NONTARGET" else []
    )
    result_name = (
        "CNG_NON_TARGET_RESULT" if row["identity"] == "NONTARGET"
        else "CNG_LAB_RESULT"
    )
    detail = (
        "TCP_CONNECT_RESULT: " + ("CONNECTED" if success else "FAILED")
        if proto == "TCP"
        else "UDP_ACK_RESULT: " + ("RECEIVED" if success else "FAILED")
    )
    return "\n".join(prefix + [
        f"TRANSPORT={proto} TARGET={address}:{port}",
        f"{result_name}={'SUCCESS' if success else 'FAILED'} "
        f"WSA_ERROR={0 if success else error_code}",
        detail,
    ]) + "\n"


class SyntheticProbeOutputOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads(MATRIX.read_text(encoding="utf-8"))["planned_invocations"]
        cls.approval = json.loads(APPROVAL.read_text(encoding="utf-8"))

    def safe(self, result):
        self.assertFalse(result.actual_probe_executed)
        self.assertFalse(result.case_runtime_evidence_proved)
        self.assertFalse(result.independent_wfp_attribution_proved)
        self.assertFalse(result.production_authorized)

    def test_all_thirty_expected_synthetic_cases_consistent_but_not_observed(self):
        self.assertEqual(len(self.rows), 30)
        self.assertEqual(len(CASE_ENDPOINTS), 5)
        seen = []
        for row in self.rows:
            with self.subTest(row["invocation_id"]):
                is_success = row["expected_outcome"] == "PASS_EXPECTED"
                decision = inspect_synthetic_probe(
                    row, synthetic_text(row), 0 if is_success else 1,
                    simulated_listener_healthy=True,
                )
                self.assertTrue(decision.simulated_output_schema_valid)
                self.assertTrue(decision.simulated_expected_behavior_consistent)
                self.safe(decision)
                if not is_success:
                    self.assertEqual(
                        decision.result_code,
                        "SIMULATED_FAILURE_CONSISTENT_BUT_UNATTRIBUTED"
                    )
                seen.append(decision.invocation_id)
        self.assertEqual(len(set(seen)), 30)

    def test_pass_and_fail_mismatch_is_detected_in_every_row(self):
        for row in self.rows:
            with self.subTest(row["invocation_id"]):
                opposite = row["expected_outcome"] != "PASS_EXPECTED"
                decision = inspect_synthetic_probe(
                    row, synthetic_text(row, success=opposite),
                    0 if opposite else 1, simulated_listener_healthy=True,
                )
                self.assertFalse(decision.simulated_expected_behavior_consistent)
                self.assertEqual(decision.result_code, "EXPECTED_BEHAVIOR_MISMATCH")
                self.safe(decision)

    def test_listener_failure_invalidates_apparent_block(self):
        row = next(r for r in self.rows
                   if r["expected_outcome"] == "BLOCK_EXPECTED")
        result = inspect_synthetic_probe(
            row, synthetic_text(row), 1,
            simulated_listener_healthy=False,
        )
        self.assertTrue(result.simulated_output_schema_valid)
        self.assertFalse(result.simulated_expected_behavior_consistent)
        self.assertEqual(result.result_code, "LISTENER_HEALTH_NOT_VERIFIED")
        self.safe(result)

    def test_non_target_requires_pinned_identity_marker(self):
        row = next(x for x in self.rows if x["identity"] == "NONTARGET")
        good = synthetic_text(row)
        bad = good.replace("CNG_NON_TARGET_PROGRAM=V1\n", "")
        result = inspect_synthetic_probe(
            row, bad, 0, simulated_listener_healthy=True
        )
        self.assertFalse(result.simulated_output_schema_valid)
        self.assertEqual(result.result_code, "IDENTITY_MARKER_MISMATCH")
        self.safe(result)

    def test_wrong_address_port_transport_are_rejected(self):
        row = next(x for x in self.rows if x["case_id"] == "TCP4_PROXY_7898"
                   and x["identity"] == "TARGET")
        good = synthetic_text(row)
        for changed in (
            good.replace("127.0.0.1", "127.0.0.2"),
            good.replace(":7898", ":7899"),
            good.replace("TRANSPORT=TCP", "TRANSPORT=UDP"),
            good.replace("127.0.0.1", "8.8.8.8"),
        ):
            with self.subTest(changed):
                r = inspect_synthetic_probe(
                    row, changed, 0, simulated_listener_healthy=True
                )
                self.assertFalse(r.simulated_output_schema_valid)
                self.safe(r)

    def test_untrusted_extra_output_is_rejected(self):
        row = self.rows[0]
        good = synthetic_text(row)
        for changed in (
            good + "WFP_FILTER_ID=12345\n",
            good + "RAW_EVENT=anything\n",
            good + "SUCCESS\n",
            "SECRET=password\n" + good,
        ):
            r = inspect_synthetic_probe(
                row, changed, 0, simulated_listener_healthy=True
            )
            self.assertFalse(r.simulated_output_schema_valid)
            self.safe(r)

    def test_exit_wsa_or_transport_result_inconsistency_is_rejected(self):
        row = next(x for x in self.rows
                   if x["case_id"] == "TCP4_OTHERPORT_7899"
                   and x["identity"] == "TARGET" and x["phase"] == "ACTIVE")
        original = synthetic_text(row)
        for changed, exit_code in (
            (original, 0),
            (original.replace("WSA_ERROR=10013", "WSA_ERROR=0"), 1),
            (original.replace("TCP_CONNECT_RESULT: FAILED",
                              "TCP_CONNECT_RESULT: CONNECTED"), 1),
        ):
            with self.subTest(changed, exit_code=exit_code):
                result = inspect_synthetic_probe(
                    row, changed, exit_code, simulated_listener_healthy=True
                )
                self.assertFalse(result.simulated_expected_behavior_consistent)
                self.safe(result)

    def test_non_ascii_oversized_and_invalid_exit_fail_closed(self):
        row = self.rows[0]
        for s, code in (
            ("\x00", 0), ("报文", 0), ("A" * 1025, 0),
            (synthetic_text(row), -1), (synthetic_text(row), True),
        ):
            with self.subTest(code, textlen=len(s)):
                with self.assertRaises(ValueError):
                    inspect_synthetic_probe(
                        row, s, code, simulated_listener_healthy=True,
                    )

    def test_source_pins_match_real_unexecuted_probe_output_markers(self):
        source_target = TARGET_SOURCE.read_text(encoding="utf-8")
        source_non = NONTARGET_SOURCE.read_text(encoding="utf-8")
        self.assertIn("CNG_LAB_RESULT=", source_target)
        self.assertIn("CNG_NON_TARGET_RESULT=", source_non)
        self.assertIn("CNG_NON_TARGET_PROGRAM=V1", source_non)
        for source in (source_target, source_non):
            self.assertIn("TRANSPORT=", source)
            self.assertIn("WSA_ERROR=", source)
            self.assertIn("TCP_CONNECT_RESULT:", source)
            self.assertIn("UDP_ACK_RESULT:", source)
            self.assertIn("Only EXACT 127.0.0.1 and ::1", source)

    def test_oracle_uses_only_pure_standard_library(self):
        tree = ast.parse(ORACLE.read_text(encoding="utf-8"))
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(i.name.split(".")[0] for i in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
        self.assertEqual(imports, {"dataclasses", "re"})
        self.assertEqual(self.approval["authorization"]["state"], "NOT_GRANTED")


if __name__ == "__main__":
    unittest.main()
