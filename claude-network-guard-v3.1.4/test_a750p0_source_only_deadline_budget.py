"""Source-only arithmetic guard for the proposed 60-second A750 P0 active phase.

No WFP, process, socket, VM, audit-policy or network API is used. The plan is
proposal-only and every active invocation remains NOT_RUN.
"""
import ast
import json
import re
from pathlib import Path
import unittest

from a750p0_source_only_deadline_budget import evaluate_sequential_budget

ROOT = Path(__file__).resolve().parent
PLAN = ROOT / "a750p0_source_only_30_case_plan.json"
SOURCE = ROOT / "wfp_lab" / "CNG-WfpLab-A750P0-CorrectedCandidate-NotReady.cpp"
V2_SOURCE = ROOT / "wfp_lab" / "CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V2.cpp"
V2_SHA256 = "C252B6726A15A3485F1EEA56CC2985A3ADE2B629760AC296FE88B87D7C41942C"
V2_BYTES = 57358
MODEL = ROOT / "a750p0_source_only_deadline_budget.py"
MANIFEST = ROOT / "a732_wfp_guest_approval_manifest.json"


class A750P0SequentialDeadlineBudgetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = json.loads(PLAN.read_text(encoding="utf-8"))
        cls.source = SOURCE.read_text(encoding="utf-8")
        cls.v2_source = V2_SOURCE.read_text(encoding="utf-8")
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def active_rows(self):
        return [
            row for row in self.plan["planned_invocations"]
            if row["phase"] == "ACTIVE"
        ]

    def test_frozen_plan_has_ten_active_calls_and_all_remain_unrun(self):
        rows = self.active_rows()
        self.assertEqual(len(rows), 10)
        self.assertEqual(
            {identity: sum(row["identity"] == identity for row in rows)
             for identity in ("TARGET", "NONTARGET")},
            {"TARGET": 5, "NONTARGET": 5},
        )
        self.assertTrue(all(row["run_state"] == "NOT_RUN" for row in rows))
        self.assertTrue(all(row["evidence_state"] == "NOT_OBSERVED" for row in rows))
        self.assertEqual(self.plan["execution_state"], "NOT_RUN")
        self.assertEqual(self.plan["authorization_state"], "NOT_GRANTED")

    def test_budget_inputs_match_the_immutable_candidate_and_plan(self):
        bounds = self.plan["bounds"]
        timeout = int(re.search(
            r"constexpr DWORD kProbeTimeoutMs = (\d+);", self.source
        ).group(1))
        active_budget = int(re.search(
            r"constexpr ULONGLONG kMaxActiveMs = (\d+);", self.source
        ).group(1))
        self.assertEqual(timeout, bounds["per_probe_timeout_ms_source"])
        self.assertEqual(active_budget, bounds["max_active_ms_requested"])
        self.assertEqual((timeout, active_budget), (8000, 60000))

    def test_full_active_matrix_exceeds_budget_by_twenty_seconds(self):
        result = evaluate_sequential_budget(
            len(self.active_rows()),
            self.plan["bounds"]["per_probe_timeout_ms_source"],
            self.plan["bounds"]["max_active_ms_requested"],
        )
        self.assertEqual(result.probe_only_worst_case_ms, 80000)
        self.assertEqual(result.probe_only_shortfall_ms, 20000)
        self.assertEqual(result.probe_only_slack_ms, -20000)
        self.assertFalse(result.probe_only_fits)

    def test_six_seconds_per_probe_uses_entire_budget_before_any_overhead(self):
        result = evaluate_sequential_budget(10, 6000, 60000)
        self.assertEqual(result.max_per_probe_ms_if_zero_overhead, 6000)
        self.assertEqual(result.probe_only_worst_case_ms, 60000)
        self.assertEqual(result.probe_only_slack_ms, 0)
        self.assertTrue(result.probe_only_fits)
        # The arithmetic fit has no room for engine open, transaction,
        # readback, listener checks, session close or independent absence query.
        self.assertFalse(result.hard_wallclock_proved)

    def test_current_candidate_only_declares_five_target_cases(self):
        start = self.source.index("const ProbeCase cases[] = {")
        end = self.source.index("};", start)
        case_block = self.source[start:end]
        declared_cases = re.findall(r'^\s*\{L"', case_block, re.MULTILINE)
        self.assertEqual(len(declared_cases), 5)
        active_loop = self.source[start:self.source.index(
            "LAB_RULEACTIVE_FAILURE_ALONE", start
        )]
        self.assertIn("RunPinnedProbe(path, test.arguments)", active_loop)
        self.assertNotIn("RunPinnedProbe(nonTargetPath, test.arguments)", active_loop)

    def test_current_v2_still_has_only_five_target_active_cases(self):
        import hashlib
        self.assertEqual(hashlib.sha256(V2_SOURCE.read_bytes()).hexdigest().upper(), V2_SHA256)
        self.assertEqual(V2_SOURCE.stat().st_size, V2_BYTES)
        start = self.v2_source.index("const ProbeCase cases[] = {")
        end = self.v2_source.index("};", start)
        case_block = self.v2_source[start:end]
        self.assertEqual(
            len(re.findall(r'^\\s*\\{L"', case_block, re.MULTILINE)), 5
        )
        active_loop = self.v2_source[start:self.v2_source.index(
            "LAB_RULEACTIVE_FAILURE_ALONE", start
        )]
        self.assertIn("RunPinnedProbe(path, test.arguments)", active_loop)
        self.assertNotIn("RunPinnedProbe(nonTargetPath, test.arguments)", active_loop)

    def test_arithmetic_never_claims_supervisor_or_runtime_proof(self):
        result = evaluate_sequential_budget(10, 8000, 60000)
        self.assertFalse(result.actual_active_calls_executed)
        self.assertFalse(result.independent_supervisor_implemented)
        self.assertFalse(result.hard_wallclock_proved)
        self.assertFalse(result.production_authorized)
        self.assertEqual(self.manifest["authorization"]["state"], "NOT_GRANTED")
        self.assertFalse(self.manifest["authorization"]["automatic_execution_allowed"])

    def test_invalid_or_boolean_budget_inputs_are_rejected(self):
        for values in (
            (0, 8000, 60000),
            (10, 0, 60000),
            (10, 8000, -1),
            (True, 8000, 60000),
            (10, 8000.0, 60000),
        ):
            with self.subTest(values=values):
                with self.assertRaises(ValueError):
                    evaluate_sequential_budget(*values)

    def test_model_is_pure_and_has_no_runtime_side_effect_interfaces(self):
        tree = ast.parse(MODEL.read_text(encoding="utf-8"))
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
        self.assertEqual(imports, {"dataclasses"})


if __name__ == "__main__":
    unittest.main()
