"""Synthetic replay controls. These fabricated rows do not establish live Windows behavior."""

from __future__ import annotations

from copy import deepcopy
import unittest

from review_a704 import EvidenceError, review

NONCE = "465c7bc30ba0452195d12ab9ece4d523"
PHASE = ("baseline", "original", "experimental", "recovered")
ROLE = ("Target", "Cowork", "Code", "NonTarget")
PORT = (7898, 7899, 17981, 17982, 17981, 17982)
ALL_LANES = set(range(6))
EXPECTED = {
    "baseline": (ALL_LANES,) * 4,
    "original": ({0}, {0}, {0}, ALL_LANES),
    "experimental": ({0}, {0, 2}, {0, 3}, ALL_LANES),
    "recovered": (ALL_LANES,) * 4,
}


def encode(rows):
    return "".join(f"A704 {tag} " + " ".join(f"{key}={value}" for key, value in row.items()) + "\r\n"
                   for tag, row in rows).encode("ascii")


def synthetic():
    rows = []

    def add(tag, **fields):
        rows.append((tag, fields))

    def absent(stage):
        add("ABSENT", stage=stage, sublayer=1, filters=18)

    add("START", nonce=NONCE, schema="A704_IPC_V1")
    apps = {}
    for role in ROLE:
        path = f"\\device\\harddiskvolume2\\cng-a704-lab\\{NONCE}\\cng-a704-{role.lower()}.exe\0"
        apps[role] = path.encode("utf-16-le").hex().upper()
        add("APP", role=role, hex=apps[role])
    absent("preflight")
    for lane, port in enumerate(PORT):
        v6 = lane >= 4
        add("LISTENER", lane=lane, family=6 if v6 else 4, address="::1" if v6 else "127.0.0.1", port=port)
    identifier = 60000
    for p, phase in enumerate(PHASE):
        by_slot = {}
        if phase in {"original", "experimental"}:
            for role in ROLE[:3]:
                slots = [("ipv4_address_ne", 0, 0), ("ip_protocol_ne", 0, 0), ("all_ipv6", 0, 0)]
                if phase == "original" or role == "Target":
                    slots.append(("tcp_proxy_port_ne", 7898, 7898))
                else:
                    selected = 17981 if role == "Cowork" else 17982
                    slots.extend(("ipv4_port_range", a, b) for a, b in
                                 ((0, 7897), (7899, selected - 1), (selected + 1, 65535)))
                for slot, (kind, low, high) in enumerate(slots):
                    identifier += 1
                    by_slot[(role, slot)] = identifier
                    add("FILTER", phase=phase, role=role, slot=slot, kind=kind, low=low, high=high,
                        id=identifier, layer=50 if slot == 2 else 48, conditions=1 if slot == 2 else 2)
        for r, role in enumerate(ROLE):
            for lane, remote in enumerate(PORT):
                number = 28 * p + 6 * r + lane
                start = 134_384_900_000_000_000 + 100_000 * number
                accepted = lane in EXPECTED[phase][r]
                family = 6 if lane >= 4 else 4
                slot = (2 if family == 6 else
                        3 if phase == "original" or role == "Target" else
                        5 if role == "Cowork" and remote == 17982 else 4)
                filter_id = 0 if accepted else by_slot[(role, slot)]
                layer = 0 if accepted else 50 if family == 6 else 48
                event_time = 0 if accepted else start + 20_000
                add("CASE", phase=phase, role=role, lane=lane, case=number, family=family,
                    local=50000 + number, remote=remote, pid=700 + number * 4, start=start, end=start + 40_000,
                    exit=0 if accepted else 13, native_error=0 if accepted else 10013,
                    server_accept=int(accepted), ack=int(accepted), filter=filter_id, layer=layer,
                    event=event_time, matches=int(not accepted))
                if not accepted:
                    add("EVENT", phase=phase, case=number, filter=filter_id, layer=layer, time=event_time,
                        type=3, flags=0x57F, direction=14593, loopback=1, family=family, protocol=6,
                        local=50000 + number, remote=remote, address="::1" if family == 6 else "127.0.0.1",
                        app=apps[role], reason=0)
        for i in range(4):
            number = 28 * p + 24 + i
            start = 134_384_900_000_000_000 + 100_000 * number
            wrong = bool(i % 2)
            add("PIPE", phase=phase, case=number, role=ROLE[1 + i // 2], mode="wrong_nonce" if wrong else "exact",
                pid=700 + number * 4, peer_pid=700 + number * 4, local_only=1, bytes=51, start=start,
                end=start + 40_000, exit=16 if wrong else 0, native_error=109 if wrong else 0, ack=int(not wrong))
        if phase in {"original", "experimental"}:
            absent(f"after_{phase}")
    absent("final")
    add("RESULT", tcp=96, pipe=16, filters=28, absent=1, production_authorized=0)
    return rows


class TestReviewA704(unittest.TestCase):
    def setUp(self):
        self.rows = synthetic()

    def test_complete_synthetic_run(self):
        report = review(encode(self.rows), b"", NONCE)
        self.assertEqual(report["counts"], {"tcp": 96, "tcp_ack": 68, "tcp_wfp_drop": 28,
                                          "named_pipe": 16, "filter_readbacks": 28, "absence_snapshots": 4})
        self.assertEqual([report["phase_counts"][phase]["tcp"].get("ack", 0) for phase in PHASE],
                         [24, 9, 11, 24])
        self.assertFalse(report["production_authorized"])
        self.assertEqual(len(set(report["fixture_app_id_sha256"].values())), 4)

    def test_rejects_case_event_filter_and_pipe_tampering(self):
        variants = (
            ("CASE", {"phase": "experimental", "role": "Cowork", "lane": 2}, {"ack": 0}),
            ("CASE", {"phase": "experimental", "role": "Code", "lane": 2}, {"filter": 60000}),
            ("CASE", {"phase": "original", "role": "Target", "lane": 0}, {"server_accept": 0}),
            ("CASE", {"phase": "original", "role": "Cowork", "lane": 0}, {"event": 123}),
            ("CASE", {"phase": "baseline", "role": "NonTarget", "lane": 4}, {"native_error": 10013}),
            ("CASE", {"phase": "recovered", "role": "Code", "lane": 1}, {"start": 1}),
            ("EVENT", {"case": 29}, {"flags": 0x13E}),
            ("EVENT", {"case": 29}, {"loopback": 0}),
            ("EVENT", {"case": 29}, {"protocol": 17}),
            ("EVENT", {"case": 29}, {"app": "AABB"}),
            ("EVENT", {"case": 29}, {"time": 123}),
            ("EVENT", {"case": 29}, {"local": 50030}),
            ("EVENT", {"case": 29}, {"remote": 7898}),
            ("EVENT", {"case": 29}, {"layer": 50}),
            ("EVENT", {"case": 29}, {"address": "::1"}),
            ("FILTER", {"phase": "experimental", "role": "Cowork", "slot": 4}, {"high": 17981}),
            ("FILTER", {"phase": "original", "role": "Code", "slot": 0}, {"conditions": 1}),
            ("PIPE", {"case": 26}, {"peer_pid": 700}),
            ("PIPE", {"case": 27}, {"ack": 1}),
            ("PIPE", {"case": 27}, {"native_error": 5}),
            ("PIPE", {"case": 27}, {"role": "Cowork"}),
            ("PIPE", {"case": 27}, {"local_only": 0}),
            ("ABSENT", {"stage": "after_original"}, {"filters": 17}),
            ("RESULT", {}, {"production_authorized": 1}),
        )
        for tag, match, changes in variants:
            with self.subTest(tag=tag, match=match, changes=changes):
                rows = deepcopy(self.rows)
                row = next(row for candidate, row in rows if candidate == tag and match.items() <= row.items())
                row.update(changes)
                with self.assertRaises(EvidenceError):
                    review(encode(rows), b"", NONCE)

    def test_rejects_missing_duplicate_and_moved_rows(self):
        for tag in ("APP", "ABSENT", "LISTENER", "FILTER", "CASE", "PIPE", "EVENT", "RESULT"):
            index = next(i for i, (candidate, _) in enumerate(self.rows) if candidate == tag)
            with self.subTest(tag=tag, mutation="missing"), self.assertRaises(EvidenceError):
                review(encode(self.rows[:index] + self.rows[index + 1:]), b"", NONCE)
            with self.subTest(tag=tag, mutation="duplicate"), self.assertRaises(EvidenceError):
                review(encode(self.rows[:index + 1] + self.rows[index:]), b"", NONCE)
        rows = list(self.rows)
        phase_boundary = next(i for i, (tag, row) in enumerate(rows)
                              if tag == "ABSENT" and row["stage"] == "after_original")
        rows.insert(phase_boundary, rows.pop(phase_boundary + 1))
        with self.assertRaises(EvidenceError):
            review(encode(rows), b"", NONCE)

    def test_rejects_wrong_nonce_native_stderr_or_incomplete_line(self):
        raw = encode(self.rows)
        for stdout, stderr, nonce in ((raw, b"", "0" * 32), (raw, b"native error\n", NONCE),
                                      (raw[:-1], b"", NONCE), (raw.replace(b"tcp=96", b"tcp=96 tcp=96"), b"", NONCE)):
            with self.subTest(nonce=nonce, stderr=stderr), self.assertRaises(EvidenceError):
                review(stdout, stderr, nonce)


if __name__ == "__main__":
    unittest.main()
