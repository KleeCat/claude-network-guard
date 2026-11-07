"""Real-capture mutations; a source-only run is explicitly not native proof."""

from copy import deepcopy
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from review_a706 import EvidenceError, lines, parse_line, plan, read_bounded, review_capture


def encode(rows):
    return "".join("A706 " + tag + " " + " ".join(key + "=" + value for key, value in row.items()) + "\r\n"
                   for tag, row in rows).encode("ascii")


def inputs():
    document = json.loads(Path(os.environ["A706_WFP_CAPTURE"]).read_text())
    return {key: Path(value) if key != "nonce" else value for key, value in document.items()}


def replay(document, raw=None, **replace):
    value = dict(document, **replace)
    return review_capture(read_bounded(value["stdout"]) if raw is None else raw,
                          read_bounded(value["stderr"]), value["nonce"], value["receipts"],
                          value["writer"], value["upgrade"], value["source"])


def zip_entries(path):
    with ZipFile(path) as archive:
        return [(item.filename, archive.read(item)) for item in archive.infolist()]


def write_zip(path, entries):
    with ZipFile(path, "w") as archive:
        for name, raw in entries:
            archive.writestr(name, raw)


TEXT_MUTATIONS = (
    ("missing_ack", "CASE", {"case": "1"}, {"ack": "0"}),
    ("forged_child_inheritance", "CASE", {"case": "9"}, {"exit": "13", "native_error": "10013", "ack": "0"}),
    ("wrong_child_version", "CASE", {"case": "14"}, {"version": "2"}),
    ("wrong_update_hash", "UPDATE", {}, {"after": "0" * 64}),
    ("changed_session", "SESSION", {"stage": "after_update"}, {"key": "0" * 32}),
    ("wrong_B_filter_event", "EVENT", {"case": "18"}, {"filter": "1"}),
    ("direction_unavailable", "EVENT", {"case": "5"}, {"direction": "0"}),
    ("non_loopback_drop", "EVENT", {"case": "10"}, {"loopback": "0"}),
    ("wrong_layer", "EVENT", {"case": "13"}, {"layer": "50"}),
    ("missing_event_flag", "EVENT", {"case": "17"}, {"flags": "318"}),
    ("timeout_is_not_classified_access_denied", "CASE", {"case": "5"}, {"native_error": "10060"}),
    ("stale_job_count", "ROOT", {"first": "13"}, {"job_total": "1"}),
    ("active_job", "ROOT", {"first": "17"}, {"job_active": "1"}),
    ("job_handle_not_closed", "ROOT", {"first": "3"}, {"job_closed": "0"}),
    ("wrong_parent_pid", "BRANCH", {"first": "8"}, {"parent_pid": "1"}),
    ("source_file_hash_substitution", "APP", {"stage": "updated"}, {"sha256": "0" * 64}),
    ("non_target_dropped", "CASE", {"case": "16"}, {"native_error": "10013", "ack": "0"}),
    ("enumeration_not_exhausted", "ENUM", {"phase": "ab_both"}, {"exhausted": "0"}),
    ("false_exhaustion_at_full_page", "ENUM", {"phase": "baseline"}, {"pages": "1", "examined": "32"}),
    ("false_second_page_without_first_full", "ENUM", {"phase": "ab_both"}, {"pages": "2", "examined": "3"}),
    ("stale_session_left", "ABSENT", {"stage": "after_close"}, {"session": "0"}),
    ("claim_production", "RESULT", {}, {"production_authorized": "1"}),
)


class PureControls(unittest.TestCase):
    def test_fixed_matrix_has_actual_parent_and_child_outcomes(self):
        fixed = plan()
        self.assertEqual([item.number for item in fixed if not item.allowed], [5, 8, 10, 13, 15, 17, 18])
        self.assertEqual(len([item for item in fixed if item.mode == "parent"]), 5)
        self.assertTrue(fixed[9].allowed)
        self.assertFalse(fixed[18].allowed)
        self.assertEqual((fixed[13].version, fixed[14].version), (2, 1))

    def test_malformed_or_duplicate_fields_reject(self):
        for raw in (b"A706 TEST one=1", b"A706 TEST one=1\x00\n", b"A706 TEST one=1  two=2\n"):
            with self.subTest(raw=raw), self.assertRaises(EvidenceError):
                for line in lines(raw):
                    parse_line(line)
        with self.assertRaises(EvidenceError):
            parse_line("A706 TEST one=1 one=2")


@unittest.skipUnless(os.environ.get("A706_WFP_CAPTURE"), "complete native capture not supplied")
class NativeControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = inputs()
        cls.raw = read_bounded(cls.document["stdout"])
        cls.rows = [parse_line(value) for value in lines(cls.raw)]

    def test_actual_capture(self):
        result = replay(self.document)
        self.assertTrue(result["verified"])
        self.assertEqual(result["counts"]["ack"], 17)
        self.assertEqual(result["counts"]["wfp_drop"], 7)

    def test_text_mutations_reject(self):
        for name, tag, selected, changes in TEXT_MUTATIONS:
            with self.subTest(name=name):
                rows = deepcopy(self.rows)
                row = next(row for candidate, row in rows if candidate == tag and selected.items() <= row.items())
                row.update(changes)
                with self.assertRaises((EvidenceError, KeyError)):
                    replay(self.document, encode(rows))

    def test_consistent_filter_replacement_rejects(self):
        rows = deepcopy(self.rows)
        old = next(row["id"] for tag, row in rows if tag == "FILTER" and row["role"] == "A")
        new = str(int(old) + 1234567)
        for tag, row in rows:
            if tag == "FILTER" and row["role"] == "A" and row["stage"] in ("after_update", "after_b_a"):
                row["id"] = new
            if tag == "UPDATE":
                row["a_filter"] = new
            if tag in ("CASE", "EVENT") and row.get("case") in ("10", "13", "17"):
                row["filter"] = new
        with self.assertRaisesRegex(EvidenceError, "filter was replaced"):
            replay(self.document, encode(rows))

    def test_coherent_appid_and_wrong_nonce_ack_reject(self):
        rows = deepcopy(self.rows)
        b = next(row["app"] for tag, row in rows if tag == "APP" and row["role"] == "B")
        c = next(row["app"] for tag, row in rows if tag == "APP" and row["role"] == "C")
        for _, row in rows:
            for key, value in tuple(row.items()):
                if value == b:
                    row[key] = c
        with self.subTest(name="coherent_wrong_appid_path"), self.assertRaises(EvidenceError):
            replay(self.document, encode(rows))
        rows = deepcopy(self.rows)
        row = next(row for tag, row in rows if tag == "CASE" and row["case"] == "9")
        ack = bytes.fromhex(row["response"]).decode("ascii")
        changed_nonce = ("1" if self.document["nonce"][0] != "1" else "2") + self.document["nonce"][1:]
        row["response"] = ack.replace(self.document["nonce"], changed_nonce).encode("ascii").hex().upper()
        with self.subTest(name="actual_ack_wrong_nonce"), self.assertRaises(EvidenceError):
            replay(self.document, encode(rows))

    def test_coherent_wrong_child_version_rejects(self):
        rows = deepcopy(self.rows)
        upgrade_hash = next(row["upgrade_hash"] for tag, row in rows if tag == "START")
        for tag, row in rows:
            if tag == "CASE" and row["case"] == "14":
                row.update(version="2", hash=upgrade_hash)
            if tag == "BRANCH" and row["first"] == "13":
                row.update(child_version="2", hash=upgrade_hash)
        entries = zip_entries(self.document["receipts"])
        amended = []
        for name, raw in entries:
            raw = bytearray(raw)
            if name == "case-14.bin":
                struct.pack_into("<I", raw, 16, 2)
                raw[64:96] = bytes.fromhex(upgrade_hash)
            if name == "branch-13.bin":
                struct.pack_into("<I", raw, 28, 2)
                raw[56:88] = bytes.fromhex(upgrade_hash)
            amended.append((name, bytes(raw)))
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "amended.zip"
            write_zip(archive, amended)
            with self.assertRaises(EvidenceError):
                replay(self.document, encode(rows), receipts=archive)

    def test_raw_binary_and_archive_mutations_reject(self):
        original = zip_entries(self.document["receipts"])
        for name, target, offset, value in (("wrong_result_parent", "case-9.bin", 12, 1),
                                            ("wrong_graph_child", "branch-13.bin", 16, 1),
                                            ("wrong_result_nonce", "case-1.bin", 96, 0)):
            entries = []
            for filename, raw in original:
                if filename == target:
                    raw = bytearray(raw)
                    struct.pack_into("<I", raw, offset, value)
                    raw = bytes(raw)
                entries.append((filename, raw))
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                archive = Path(tmp) / "amended.zip"
                write_zip(archive, entries)
                with self.assertRaises(EvidenceError):
                    replay(self.document, receipts=archive)
        for name, entries in (("truncated", [(n, b[:-1] if n == "case-10.bin" else b) for n, b in original]),
                              ("missing", original[:-1]), ("unexpected", original + [("case-24.bin", original[0][1])])):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                archive = Path(tmp) / "amended.zip"
                write_zip(archive, entries)
                with self.assertRaises(EvidenceError):
                    replay(self.document, receipts=archive)

    def test_missing_or_moved_native_rows_reject(self):
        for tag in ("APP", "SESSION", "FILTER", "ROOT", "BRANCH", "CASE", "EVENT", "ENUM", "UPDATE", "ABSENT"):
            index = next(i for i, (candidate, _) in enumerate(self.rows) if candidate == tag)
            with self.subTest(tag=tag), self.assertRaises(EvidenceError):
                replay(self.document, encode(self.rows[:index] + self.rows[index + 1:]))
        rows = deepcopy(self.rows)
        index = next(i for i, (tag, row) in enumerate(rows) if tag == "BRANCH" and row["first"] == "13")
        rows.insert(1, rows.pop(index))
        with self.assertRaises(EvidenceError):
            replay(self.document, encode(rows))

    def test_source_and_pe_substitution_reject(self):
        for selected in ("source", "writer", "upgrade"):
            with self.subTest(selected=selected), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "substitute"
                path.write_bytes(read_bounded(self.document[selected]) + b"tamper")
                with self.assertRaises(EvidenceError):
                    replay(self.document, **{selected: path})

    def test_replay_does_not_use_runtime_process_or_network(self):
        def forbidden(*args, **kwargs):
            raise AssertionError("offline replay attempted an external operation")
        with patch.object(socket, "socket", forbidden), patch.object(subprocess, "Popen", forbidden), patch.object(subprocess, "run", forbidden):
            self.assertTrue(replay(self.document)["verified"])


if __name__ == "__main__":
    unittest.main()
