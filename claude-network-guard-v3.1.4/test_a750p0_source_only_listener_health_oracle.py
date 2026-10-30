"""Pure synthetic listener health checks; no sockets, processes, or VM."""
import ast
import copy
import json
from pathlib import Path
import unittest
from a750p0_source_only_listener_health_oracle import (
    EXPECTED_KEYS, PHASES, UDP_PING, UDP_ACK,
    inspect_synthetic_listener_snapshot,
)

ROOT = Path(__file__).resolve().parent
PLAN = ROOT / "a750p0_source_only_30_case_plan.json"
TARGET = ROOT / "wfp_lab" / "CNG-LabProbe.cpp"
NON = ROOT / "wfp_lab" / "A750L-NonTargetLoopbackProbe.cpp"
ORACLE = ROOT / "a750p0_source_only_listener_health_oracle.py"
MANIFEST = ROOT / "a732_wfp_guest_approval_manifest.json"


def fake_snapshots():
    record = [
        {"transport": transport, "address": address, "port": port,
         "owner_id": "SYNTHETIC_OWNED_LISTENER_V1", "synthetic_healthy": True,
         "udp_ping": UDP_PING if transport == "UDP" else None,
         "udp_ack": UDP_ACK if transport == "UDP" else None}
        for transport, address, port in EXPECTED_KEYS
    ]
    return {phase: copy.deepcopy(record) for phase in PHASES}


class SyntheticListenerHealthTests(unittest.TestCase):
    def safe(self, v):
        self.assertFalse(v.actual_listener_created)
        self.assertFalse(v.actual_listener_health_proved)
        self.assertFalse(v.actual_case_executed)
        self.assertFalse(v.actual_wfp_attribution_proved)
        self.assertFalse(v.production_go)

    def test_all_five_per_phase_fixtures_match_without_proving_health(self):
        v = inspect_synthetic_listener_snapshot(fake_snapshots())
        self.assertTrue(v.simulated_contract_consistent)
        self.assertEqual(v.code, "SYNTHETIC_CONTRACT_MATCHED_NOT_OBSERVED")
        self.safe(v)

    def test_fixture_is_exactly_frozen_30_case_plan(self):
        p = json.loads(PLAN.read_text(encoding="utf-8"))
        endpoints = [
            (c["transport"], c["address"], c["port"])
            for c in p["listener_requirements"]["unique_endpoints"]
        ]
        self.assertEqual(tuple(endpoints), EXPECTED_KEYS)
        self.assertEqual(p["listener_requirements"]["status"], "DESIGN_ONLY_NOT_CREATED")
        self.assertEqual(len(p["planned_invocations"]), 30)
        self.assertEqual({c["run_state"] for c in p["planned_invocations"]}, {"NOT_RUN"})

    def test_missing_7899_listener_blocks_applicability(self):
        data = fake_snapshots()
        for phase in PHASES:
            data[phase][1]["synthetic_healthy"] = False
        v = inspect_synthetic_listener_snapshot(data)
        self.assertFalse(v.simulated_contract_consistent)
        self.assertEqual(len(v.missing_or_unhealthy), 3)
        self.safe(v)

    def test_wrong_udp_ack_blocks_applicability(self):
        data = fake_snapshots()
        data["ACTIVE"][2]["udp_ack"] = "WRONG_ACK"
        v = inspect_synthetic_listener_snapshot(data)
        self.assertFalse(v.simulated_contract_consistent)
        self.assertIn("ACTIVE:UDP_ACK_CONTRACT_MISMATCH", v.missing_or_unhealthy)
        self.safe(v)

    def test_duplicate_nonloopback_and_missing_are_invalid(self):
        for modification in ("duplicate", "nonloopback", "missing", "extra"):
            with self.subTest(modification):
                data = fake_snapshots()
                rec = data["BASELINE"]
                if modification == "duplicate":
                    rec[4] = copy.deepcopy(rec[0])
                elif modification == "nonloopback":
                    rec[0]["address"] = "127.0.0.2"
                elif modification == "missing":
                    rec.pop()
                else:
                    rec.append(copy.deepcopy(rec[0]))
                with self.assertRaises(ValueError):
                    inspect_synthetic_listener_snapshot(data)

    def test_owner_change_and_bad_health_types_rejected(self):
        for key, value in (
            ("owner_id", "UNEXPECTED_OWNER"),
            ("synthetic_healthy", 1),
            ("udp_ping", "NOT_A_PING"),
            ("port", 1),
        ):
            with self.subTest(key):
                data = fake_snapshots()
                data["RECOVERED"][2][key] = value
                if key == "udp_ping":
                    v = inspect_synthetic_listener_snapshot(data)
                    self.assertFalse(v.simulated_contract_consistent)
                    self.safe(v)
                else:
                    with self.assertRaises(ValueError):
                        inspect_synthetic_listener_snapshot(data)

    def test_exact_original_probe_ping_ack_constants(self):
        for path in (TARGET, NON):
            s = path.read_text(encoding="utf-8")
            self.assertIn('kUdpPing[] = "CNG_LAB_PING_001"', s)
            self.assertIn('kUdpAck[] = "CNG_LAB_ACK_001"', s)
            self.assertIn("Only EXACT 127.0.0.1 and ::1", s)

    def test_no_network_process_or_approval_capabilities(self):
        s = ORACLE.read_text(encoding="utf-8")
        tree = ast.parse(s)
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(i.name.split(".")[0] for i in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
        self.assertEqual(imports, {"dataclasses"})
        auth = json.loads(MANIFEST.read_text(encoding="utf-8"))["authorization"]
        self.assertEqual(auth["state"], "NOT_GRANTED")
        self.assertFalse(auth["automatic_execution_allowed"])


if __name__ == "__main__":
    unittest.main()
