"""Pure parser controls and optional real-capture mutation rejection.

The native section only reads a complete archived run and edits private copies.
It does not start the fixture, create sockets or alter network configuration.
"""

from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from review_owner import EvidenceError, parse_json, parse_stat, parse_tcp, plan, review


class PureControls(unittest.TestCase):
    def test_fixed_twenty_cases_distinguish_owner_from_ack(self):
        fixed = plan()
        self.assertEqual(list(fixed), [f"P{n:02d}" for n in range(1, 21)])
        self.assertEqual(sum(row["ack"] for row in fixed.values()), 15)
        self.assertTrue(fixed["P07"]["ack"])
        self.assertEqual(fixed["P07"]["status"], "PROXY_INGRESS_OWNER_UNTRUSTED")
        self.assertEqual(fixed["P09"]["status"], "RECOVERY_REQUIRED")
        self.assertEqual(fixed["P17"]["status"], "PENDING_CLIENT_CLOSED_ON_STOP")

    def test_proc_text_parsing_preserves_pid_start_and_socket_inode(self):
        raw = "51 (name ) with spaces) S " + " ".join(["0"] * 18 + ["789"])
        self.assertEqual(parse_stat(raw), (51, 789))
        header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        row = "0: 0100007F:1EDA 00000000:0000 0A 0:0 0:0 0 0 0 12345\n"
        parsed = parse_tcp(header + row)[0]
        self.assertEqual(parsed["local"], ["127.0.0.1", 7898])
        self.assertEqual((parsed["state"], parsed["inode"]), (10, 12345))
        for bad in ("", "1 (bad) S 0", "1 bad S " + "0 " * 30):
            with self.subTest(raw=bad), self.assertRaises((ValueError, IndexError)):
                parse_stat(bad)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaises(EvidenceError):
            parse_json('{"nonce":"first","nonce":"second"}')

    def test_missing_capture_does_not_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises((EvidenceError, FileNotFoundError)):
                review(Path(tmp))


@unittest.skipUnless(
    os.environ.get("A709_COMPLETE_EVIDENCE"), "complete native evidence not supplied"
)
class NativeMutationControls(unittest.TestCase):
    def test_native_replay_and_twelve_mutations(self):
        source = Path(os.environ["A709_COMPLETE_EVIDENCE"]).resolve()
        self.assertTrue(review(source)["verified"])
        original_rows = [
            json.loads(line)
            for line in (source / "core-events.jsonl").read_text().splitlines()
        ]
        original_token = next(
            row["identity_token"]
            for row in original_rows
            if row["type"] == "owner_started" and row["instance"] == "original-1"
        )

        def mutate_core(dest, label):
            path = dest / "core-events.jsonl"
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            if label == "stale_owner":
                next(
                    row for row in rows if row["type"] == "tcp" and row["id"] == "P07"
                )["owner_token"] = deepcopy(original_token)
            elif label == "missing_ack":
                next(
                    row for row in rows if row["type"] == "tcp" and row["id"] == "P02"
                )["response_hex"] = ""
            elif label == "wrong_listener_inode":
                item = next(
                    row
                    for row in rows
                    if row["type"] == "owner_readback" and row["label"] == "request-P07"
                )
                item["identity"]["listener"]["inode"] += 1
            elif label == "host_namespace":
                next(row for row in rows if row["type"] == "setup")["namespaces"] = (
                    json.loads((source / "outer-before.json").read_text())[
                        "host_namespaces"
                    ]
                )
            elif label == "upstream_not_disabled":
                item = next(
                    row
                    for row in rows
                    if row["type"] == "control"
                    and row["who"] == "peer"
                    and row["command"] == "target-off"
                )
                response = json.loads(bytes.fromhex(item["response_hex"]))
                response["target_enabled"] = True
                item["response_hex"] = (json.dumps(response) + "\n").encode().hex()
            elif label == "pending_not_eof":
                next(row for row in rows if row["type"] == "pending_stop")[
                    "response_hex"
                ] = "00"
            elif label == "old_trust_cleared":
                item = next(
                    row for row in rows if row["type"] == "tcp" and row["id"] == "P09"
                )
                item["trusted_token"] = deepcopy(item["owner_token"])
            elif label == "owner_claimed_healthy":
                next(
                    row for row in rows if row["type"] == "tcp" and row["id"] == "P07"
                )["declared_status"] = "SIMULATED_PATH_CONSISTENT"
            path.unlink()
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))

        labels = [
            "stale_owner",
            "missing_ack",
            "wrong_listener_inode",
            "host_namespace",
            "upstream_not_disabled",
            "pending_not_eof",
            "old_trust_cleared",
            "owner_claimed_healthy",
            "failed_case_late_delivery",
            "pcap_missing",
            "pcap_truncated",
            "peer_tasks_not_done",
        ]
        for label in labels:
            with self.subTest(mutation=label), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / "evidence"
                shutil.copytree(source, dest, copy_function=os.link)
                if label in labels[:8]:
                    mutate_core(dest, label)
                elif label == "failed_case_late_delivery":
                    path = dest / "peer-events.jsonl"
                    rows = [json.loads(line) for line in path.read_text().splitlines()]
                    item = deepcopy(
                        next(row for row in rows if row["type"] == "target_request")
                    )
                    item["case"] = "P11"
                    rows.insert(-1, item)
                    path.unlink()
                    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
                elif label in {"pcap_missing", "pcap_truncated"}:
                    path = dest / "core-loopback.pcap"
                    raw = path.read_bytes()
                    path.unlink()
                    if label == "pcap_truncated":
                        path.write_bytes(raw[:-1])
                elif label == "peer_tasks_not_done":
                    path = dest / "peer-stopped.json"
                    value = json.loads(path.read_text())
                    value["tasks_done"] = False
                    path.unlink()
                    path.write_text(json.dumps(value))
                with self.assertRaises(
                    (ValueError, KeyError, TypeError, FileNotFoundError)
                ):
                    review(dest)


if __name__ == "__main__":
    unittest.main()
