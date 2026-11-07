"""Pure fixed-plan controls and optional immutable native-capture mutations."""

from collections import Counter
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import tempfile
import unittest

from review_bound import EvidenceError, check_guard, review, tcp_plan


def replace_json(path, value):
    path.unlink()
    path.write_text(json.dumps(value, indent=2) + "\n")


def rewrite_rows(directory, filename, transform):
    path = directory / filename
    rows = [json.loads(x) for x in path.read_text().splitlines()]
    transform(rows)
    path.unlink()
    path.write_text("".join(json.dumps(x) + "\n" for x in rows))


def fake_syn(directory):
    rows = [
        json.loads(x)
        for x in (directory / "core-events.jsonl").read_text().splitlines()
    ]
    row = next(x for x in rows if x.get("id") == "B15" and x["type"] == "tcp")
    tcp = struct.pack(
        "!HHIIBBHHH", row["local"][1], 9443, 123456789, 0, 0x50, 2, 8192, 0, 0
    )
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        42,
        0,
        64,
        6,
        0,
        socket.inet_aton(row["local"][0]),
        socket.inet_aton(row["address"]),
    )
    frame = b"\0" * 12 + b"\x08\x00" + ip + tcp
    path = directory / "core-physical.pcap"
    raw = path.read_bytes()
    endian = "<" if raw[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    timestamp = (row["start_ns"] + row["end_ns"]) // 2
    record = (
        struct.pack(
            endian + "IIII",
            timestamp // 10**9,
            timestamp % 10**9 // 1000,
            len(frame),
            len(frame),
        )
        + frame
    )
    path.unlink()
    path.write_bytes(raw + record)
    receipt = directory / "core-physical.capture.stderr"
    text = receipt.read_text()
    text = re.sub(
        r"(?m)^([0-9]+) packets captured$",
        lambda m: str(int(m[1]) + 1) + " packets captured",
        text,
    )
    receipt.unlink()
    receipt.write_text(text)


class PureControls(unittest.TestCase):
    def test_fixed_plan_counts_and_remaining_gap(self):
        plan = tcp_plan()
        self.assertEqual(len(plan), 21)
        self.assertEqual(
            Counter(x["route"] for x in plan.values()),
            {
                "NODE_A": 5,
                "NODE_B": 1,
                "DIRECT": 2,
                "PHYSICAL_DIRECT": 4,
                "REJECT": 3,
                "BYPASS": 4,
                "PROHIBIT": 2,
            },
        )
        self.assertEqual(plan["B11"]["selector"], "REJECT")
        self.assertEqual(plan["B11"]["route"], "PHYSICAL_DIRECT")
        self.assertTrue(plan["B15"]["guard"])
        self.assertEqual(plan["B18"]["route"], "BYPASS")

    def test_guard_requires_exact_prefix_priority_and_action(self):
        rules = [
            {"priority": 0, "src": "all", "table": "local"},
            {
                "priority": 9702,
                "src": "all",
                "dst": "198.18.0.0",
                "dstlen": 15,
                "table": "2705",
            },
            {
                "priority": 9703,
                "src": "all",
                "dst": "198.18.0.0",
                "dstlen": 15,
                "action": "prohibit",
            },
        ]
        check_guard(rules, True, "synthetic")
        for index, key, value in [
            (1, "dstlen", 24),
            (1, "table", "main"),
            (2, "action", "blackhole"),
            (2, "priority", 9704),
        ]:
            bad = deepcopy(rules)
            bad[index][key] = value
            with self.subTest(index=index, key=key), self.assertRaises(EvidenceError):
                check_guard(bad, True, "synthetic")
        with self.assertRaises(EvidenceError):
            check_guard(rules, False, "synthetic")

    def test_empty_directory_rejects(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                review(Path(tmp))


@unittest.skipUnless(
    os.environ.get("A705_BOUND_COMPLETE_EVIDENCE"),
    "complete native capture not supplied",
)
class NativeControls(unittest.TestCase):
    def test_complete_capture_and_twelve_mutations(self):
        source = Path(os.environ["A705_BOUND_COMPLETE_EVIDENCE"]).resolve()
        self.assertTrue(review(source)["verified"])

        def row_change(ident, key, value):
            return lambda dest: rewrite_rows(
                dest,
                "core-events.jsonl",
                lambda rows: next(
                    x for x in rows if x.get("id") == ident and x["type"] == "tcp"
                ).__setitem__(key, value),
            )

        def guard_change(key, value):
            def mutate(dest):
                def event(rows):
                    change = next(x for x in rows if x["type"] == "guard_change")
                    change["rules"][2][key] = value

                rewrite_rows(dest, "core-events.jsonl", event)
                path = dest / "guard-on-guard_active.json"
                state = json.loads(path.read_text())
                state["rules"][2][key] = value
                replace_json(path, state)

            return mutate

        def namespace(dest):
            def change(rows):
                row = next(x for x in rows if x["type"] == "setup")
                row["namespaces"] = json.loads(
                    (dest / "outer-before.json").read_text()
                )["host_namespaces"]

            rewrite_rows(dest, "core-events.jsonl", change)

        def late_delivery(dest):
            def change(rows):
                event = deepcopy(next(x for x in rows if x["type"] == "target_request"))
                event["case"] = "B15"
                event["wall_ns"], event["mono_ns"] = (
                    rows[-1]["wall_ns"],
                    rows[-1]["mono_ns"],
                )
                rows.append(event)

            rewrite_rows(dest, "peer-events.jsonl", change)

        def retained_route(dest):
            path = dest / "guard-retained-no-tun.json"
            state = json.loads(path.read_text())
            state["routes"].append(
                {"dst": "198.18.0.0/15", "table": "2705", "dev": "a705tun"}
            )
            replace_json(path, state)

        variants = [
            ("missing ACK", row_change("B04", "response", "")),
            ("physical bypass steals API", row_change("B11", "connection", {})),
            ("prohibit errno", row_change("B15", "errno", 111)),
            ("bound source", row_change("B15", "bound_source", None)),
            ("guard action", guard_change("action", "blackhole")),
            ("guard prefix", guard_change("dstlen", 24)),
            ("host namespace", namespace),
            ("late failed delivery", late_delivery),
            ("retained TUN route", retained_route),
            ("physical SYN despite prohibit", fake_syn),
            (
                "wrong final nonce",
                row_change("B21", "request", b'{"nonce":"wrong","case":"B21"}\n'.hex()),
            ),
            ("phase relabel", row_change("B18", "phase", "guard_reinstalled")),
        ]
        for label, mutate in variants:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / "evidence"
                shutil.copytree(source, dest, copy_function=os.link)
                mutate(dest)
                with self.assertRaises((ValueError, KeyError, TypeError)):
                    review(dest)


if __name__ == "__main__":
    unittest.main()
