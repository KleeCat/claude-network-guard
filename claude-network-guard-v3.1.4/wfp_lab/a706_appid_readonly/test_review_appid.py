"""Pure protocol controls and native-evidence tamper rejection for A7-06."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from review_appid import EvidenceError, parse, plan, review


def copy_evidence(source, dest):
    def link_or_copy(source_file, dest_file):
        try:
            return os.link(source_file, dest_file)
        except OSError:
            return shutil.copy2(source_file, dest_file)
    shutil.copytree(source, dest, copy_function=link_or_copy)
    for name in ("outer-host-before.json", "outer-host-after.json", "outer-host-comparison.json",
                 "outer-execution.json", "execution-package.json", "runner.stdout.txt", "runner.stderr.txt"):
        link_or_copy(source.parent / name, dest.parent / name)


def replace_file(path, raw):
    # Copies normally use hardlinks. Always detach the selected mutation file.
    path.unlink()
    path.write_bytes(raw)


class PureTests(unittest.TestCase):
    def test_fixed_plan_preserves_query_and_image_versions(self):
        fixed = plan()
        self.assertEqual(len(fixed), 7)
        self.assertEqual(sum(row["count"] for row in fixed.values()), 9)
        self.assertEqual(fixed["R06"]["own_version"], "V1")
        self.assertEqual(fixed["R06"]["target_version"], "V2")
        self.assertEqual(fixed["R07"]["child_version"], "V2")

    def test_duplicate_json_keys_reject(self):
        with self.assertRaises(EvidenceError):
            parse('{"pid":1,"pid":2}')

    def test_missing_evidence_rejects(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(EvidenceError):
                review(Path(tmp))


@unittest.skipUnless(os.environ.get("A706_COMPLETE_EVIDENCE"), "complete native evidence not supplied")
class NativeTests(unittest.TestCase):
    def test_real_capture_and_mutations_reject(self):
        original = Path(os.environ["A706_COMPLETE_EVIDENCE"]).resolve()
        self.assertTrue(review(original)["verified"])
        mutations = (
            ("execution", "R01", lambda x: x["Supervisor"].update(JobAssigned=False)),
            ("execution", "R02", lambda x: x["Supervisor"]["JobAtGo"][0].update(ReadError="readback failed")),
            ("execution", "R03", lambda x: x["Supervisor"]["JobAtGo"][0].update(Image="C:\\Windows\\System32\\unrelated.exe")),
            ("execution", "R04", lambda x: x["Supervisor"].update(TotalProcesses=1)),
            ("execution", "R07", lambda x: x["Supervisor"].update(ActiveProcesses=1)),
            ("execution", "R05", lambda x: x["After"].update(Sha256="0" * 64)),
            ("execution", "R06", lambda x: x.update(Arguments=["--self"])),
            ("child_output", "R07", lambda x: x["Row"].update(version="V1")),
            ("result", None, lambda x: x.update(RuntimeRemoved=False)),
            ("result", None, lambda x: x["Semantics"].update(SamePathAfterUpdate_AppIdEqual=not x["Semantics"]["SamePathAfterUpdate_AppIdEqual"])),
        )
        for kind, case, mutate in mutations:
            with self.subTest(kind=kind, case=case), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / "evidence"
                copy_evidence(original, dest)
                path = dest / "events.jsonl"
                rows = [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines()]
                selected = next(row["data"] for row in rows if row["type"] == kind and (case is None or row["data"].get("Case") == case))
                mutate(selected)
                replace_file(path, "".join(json.dumps(row) + "\n" for row in rows).encode())
                if kind == "result":
                    result_path = dest / "result.json"
                    replace_file(result_path, json.dumps(selected).encode())
                with self.assertRaises((ValueError, KeyError, TypeError)):
                    review(dest)

    def test_raw_source_and_binary_mutations_reject(self):
        original = Path(os.environ["A706_COMPLETE_EVIDENCE"]).resolve()
        for selected in ("artifacts/IdentityProbe.cs", "artifacts/identity-V2.exe"):
            with self.subTest(file=selected), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / "evidence"
                copy_evidence(original, dest)
                path = dest / selected
                replace_file(path, path.read_bytes() + b"tamper")
                with self.assertRaises((ValueError, KeyError, TypeError)):
                    review(dest)

    def test_consistent_raw_blob_wrong_target_rejects(self):
        original = Path(os.environ["A706_COMPLETE_EVIDENCE"]).resolve()
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "evidence"
            copy_evidence(original, dest)
            path = dest / "events.jsonl"
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines()]
            value = next(row["data"] for row in rows if row["type"] == "execution" and row["data"]["Case"] == "R06")
            raw_row = json.loads(value["Supervisor"]["Stdout"])
            decoded = raw_row["appid_utf16"]
            parts = decoded.rsplit("\\", 2)
            self.assertEqual(parts[-2].lower(), "b")
            parts[-2] = "a"
            decoded = "\\".join(parts)
            blob = decoded.encode("utf-16-le") + b"\0\0"
            raw_row.update(appid_utf16=decoded, appid_hex=blob.hex(), appid_bytes=len(blob), appid_sha256=hashlib.sha256(blob).hexdigest())
            stdout = (json.dumps(raw_row) + "\r\n").encode()
            value["Supervisor"]["Stdout"] = stdout.decode()
            value["StdoutSha256"] = hashlib.sha256(stdout).hexdigest()
            next(row["data"] for row in rows if row["type"] == "parsed_output" and row["data"]["Case"] == "R06")["Rows"] = [raw_row]
            replace_file(dest / "R06.stdout.txt", stdout)
            replace_file(path, "".join(json.dumps(row) + "\n" for row in rows).encode())
            with self.assertRaisesRegex(EvidenceError, "exact path"):
                review(dest)

    def test_outer_host_change_rejects_even_with_passing_summary(self):
        original = Path(os.environ["A706_COMPLETE_EVIDENCE"]).resolve()
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "evidence"
            copy_evidence(original, dest)
            path = dest.parent / "outer-host-after.json"
            value = json.loads(path.read_bytes())
            value["windows"]["HostsSha256"] = "0" * 64
            replace_file(path, json.dumps(value).encode())
            with self.assertRaisesRegex(EvidenceError, "selected configuration changed"):
                review(dest)


if __name__ == "__main__":
    unittest.main()
