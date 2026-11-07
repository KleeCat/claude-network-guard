"""Pure decoding and fixed-plan controls; optional complete-capture tampering."""

from __future__ import annotations
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile
import unittest
from review_run import EvidenceError, dns_plan, parse_dns, review, tcp_plan


def wire(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"


class FixedPlanTests(unittest.TestCase):
    def test_plan_has_bound_source_bypass_separate_from_rejection(self):
        plan = tcp_plan()
        self.assertEqual(len(plan), 31)
        self.assertEqual(plan["T30"]["route"], "BOUND_SOURCE_BYPASS")
        self.assertEqual(plan["T31"]["route"], "DIRECT")
        self.assertEqual(sum(x["route"] == "REJECT" for x in plan.values()), 5)
        self.assertEqual(
            sum(x["route"] in {"NODE_A", "NODE_B", "DIRECT"} for x in plan.values()), 22
        )
        self.assertEqual(len(dns_plan()), 25)

    def test_compressed_dns_answer_and_exact_question(self):
        q = wire("proxy.a705.test") + struct.pack("!HH", 1, 1)
        raw = (
            struct.pack("!6H", 42, 0x8180, 1, 1, 0, 0)
            + q
            + b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 60, 4)
            + bytes([198, 18, 0, 4])
        )
        parsed = parse_dns(raw)
        self.assertEqual(parsed["domain"], "proxy.a705.test")
        self.assertEqual(parsed["answers"], ["198.18.0.4"])
        self.assertTrue(parsed["response"])
        for bad in (
            raw[:-1],
            raw + b"\0",
            raw[:12] + b"\xc0\x0c",
            raw[:12] + b"\xff\xff",
        ):
            with self.subTest(raw=bad.hex()), self.assertRaises(EvidenceError):
                parse_dns(bad)

    def test_incomplete_capture_cannot_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises((ValueError, FileNotFoundError)):
                review(Path(tmp))


@unittest.skipUnless(
    os.environ.get("A705_COMPLETE_EVIDENCE"),
    "complete native evidence path not supplied",
)
class NativeTamperControls(unittest.TestCase):
    def test_actual_capture_replays_then_mutations_reject(self):
        source = Path(os.environ["A705_COMPLETE_EVIDENCE"]).resolve()
        self.assertTrue(review(source)["verified"])
        host_namespaces = json.loads((source / "outer-before.json").read_text())[
            "host_namespaces"
        ]
        variants = (
            ("tcp", "T02", "response", ""),
            ("tcp", "T02", "address", "198.18.255.254"),
            ("tcp", "T02", "local", ["198.18.0.1", 1]),
            ("tcp", "T02", "connection", None),
            ("tcp", "T30", "phase", "final_physical"),
            ("dns", "D03", "response", "00"),
            ("dns", "D21", "answers", ["198.51.100.2"]),
            ("setup", None, "namespaces", host_namespaces),
            ("setup", None, "uid_map", "0 0 1\n"),
        )
        for typ, ident, key, value in variants:
            with self.subTest(
                typ=typ, ident=ident, key=key
            ), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / "evidence"
                shutil.copytree(source, dest, copy_function=os.link)
                path = dest / "core-events.jsonl"
                rows = [json.loads(x) for x in path.read_text().splitlines()]
                row = next(x for x in rows if x["type"] == typ and x.get("id") == ident)
                row[key] = deepcopy(value)
                path.unlink()
                path.write_text("".join(json.dumps(x) + "\n" for x in rows))
                with self.assertRaises((ValueError, KeyError, TypeError)):
                    review(dest)


if __name__ == "__main__":
    unittest.main()
