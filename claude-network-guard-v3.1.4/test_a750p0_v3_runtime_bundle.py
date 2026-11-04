"""Source-package integrity tests. No build or operational script execution."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import a750p0_v3_runtime_bundle as bundle


class RuntimeBundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cng-runtime-source-bundle-")
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name).resolve()
        self.directory = self.parent / "proposal"
        self.result = bundle.build_bundle(self.directory)

    def reindex(self):
        index_path = self.directory / bundle.INDEX
        index = json.loads(index_path.read_text())
        for name in index["files"]:
            raw = (self.directory / name).read_bytes()
            index["files"][name] = {"sha256": bundle.digest(raw), "bytes": len(raw)}
        raw = (json.dumps(index, sort_keys=True, indent=2) + "\n").encode("ascii")
        index_path.write_bytes(raw)
        return bundle.digest(raw)

    def test_complete_package_contains_only_review_sources(self):
        self.assertEqual(self.result["source_file_count"], 21)
        self.assertFalse(self.result["runtime_authorized"])
        self.assertFalse(self.result["contains_executables"])
        self.assertEqual(bundle.verify_bundle(self.directory, self.result["package_sha256"]), self.result)
        for name in bundle.PAYLOAD_FILES:
            self.assertEqual((self.directory / name).read_bytes(), (bundle.ROOT / name).read_bytes())

    def test_existing_directory_is_preserved(self):
        foreign = self.parent / "foreign"
        foreign.mkdir()
        (foreign / "owner.txt").write_text("not ours")
        with self.assertRaises(FileExistsError):
            bundle.build_bundle(foreign)
        self.assertEqual((foreign / "owner.txt").read_text(), "not ours")
        self.assertEqual(len(list(foreign.iterdir())), 1)

    def test_changed_source_rejected_before_any_operation(self):
        path = self.directory / bundle.sources.CANDIDATE
        path.write_bytes(path.read_bytes() + b"\n// tampered\n")
        with self.assertRaisesRegex(ValueError, "INPUT_IDENTITY_MISMATCH"):
            bundle.verify_bundle(self.directory, self.result["package_sha256"])

    def test_rehashed_tampered_source_does_not_bypass_pinned_manifest(self):
        path = self.directory / bundle.sources.CANDIDATE
        path.write_bytes(path.read_bytes() + b"\n// tampered\n")
        with self.assertRaisesRegex(ValueError, "SOURCE_IDENTITY_MISMATCH"):
            bundle.verify_bundle(self.directory, self.reindex())

    def test_foreign_executable_or_hidden_file_is_rejected(self):
        for name in ("writer.exe", ".hidden"):
            extra = self.directory / name
            extra.write_bytes(b"not a permitted source")
            with self.assertRaisesRegex(ValueError, "UNEXPECTED_OR_MISSING_FILES"):
                bundle.verify_bundle(self.directory, self.result["package_sha256"])
            extra.unlink()

    def test_wrong_index_identity_or_missing_expected_digest_is_rejected(self):
        for sha in ("0" * 64, "", self.result["package_sha256"].lower()):
            with self.assertRaises(ValueError):
                bundle.verify_bundle(self.directory, sha)

    def test_symlinked_source_is_rejected_even_with_same_content(self):
        path = self.directory / bundle.HOST
        raw = path.read_bytes()
        target = self.parent / "outside.ps1"
        target.write_bytes(raw)
        path.unlink()
        path.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "SYMLINK|PATH_ESCAPE"):
            bundle.verify_bundle(self.directory, self.result["package_sha256"])

    def test_armed_script_cannot_be_labeled_unapproved_preparation(self):
        path = self.directory / bundle.GUEST
        path.write_bytes(path.read_bytes().replace(b"$RuntimeAuthorization = 'NOT_GRANTED'", b"$RuntimeAuthorization = 'GRANTED'", 1))
        with self.assertRaisesRegex(ValueError, "MUST_REMAIN_BLOCKED"):
            bundle.verify_bundle(self.directory, self.reindex())

    def test_contract_grant_and_future_evidence_cannot_be_rehashed_into_package(self):
        path = self.directory / bundle.review.REVIEW
        record = json.loads(path.read_text())
        record["authorization"]["state"] = "GRANTED"
        path.write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, "RUNTIME_REVIEW_SCOPE"):
            bundle.verify_bundle(self.directory, self.reindex())

    def test_duplicate_index_keys_are_rejected(self):
        path = self.directory / bundle.INDEX
        raw = path.read_bytes().replace(b'"schema":', b'"schema":"duplicate","schema":', 1)
        path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "DUPLICATE_JSON_KEY"):
            bundle.verify_bundle(self.directory, bundle.digest(raw))

    def test_unknown_relative_scope_and_wrong_identity_type_are_rejected(self):
        path = self.directory / bundle.INDEX
        original = path.read_bytes()
        for mode in ("path", "bytes"):
            record = json.loads(original)
            if mode == "path":
                record["files"]["../outside.cpp"] = record["files"].pop(bundle.sources.CANDIDATE)
            else:
                record["files"][bundle.sources.CANDIDATE]["bytes"] = True
            raw = json.dumps(record).encode("ascii")
            path.write_bytes(raw)
            with self.assertRaises(ValueError):
                bundle.verify_bundle(self.directory, bundle.digest(raw))
        path.write_bytes(original)

    def activate(self, **overrides):
        arguments = dict(proposal=self.directory, destination=self.parent / "active",
                         expected_proposal_sha256=self.result["package_sha256"],
                         approved_scope_sha256=self.result["scope_sha256"],
                         approval_reference="FABRICATED UNIT TEST ONLY; NO OPERATION")
        arguments.update(overrides)
        return bundle.stage_approved_bundle(**arguments)

    def test_activation_default_rejects_before_any_file_access(self):
        self.assertEqual(bundle.RUNTIME_PACKAGE_ACTIVATION_AUTHORIZATION, "NOT_GRANTED")
        with patch.object(bundle, "verify_bundle", side_effect=AssertionError("must not read")):
            with self.assertRaisesRegex(PermissionError, "ACTIVATION_NOT_GRANTED"):
                self.activate()
        self.assertFalse((self.parent / "active").exists())

    def test_fabricated_activation_changes_exactly_three_gates_without_execution(self):
        with patch.object(bundle, "RUNTIME_PACKAGE_ACTIVATION_AUTHORIZATION", "GRANTED"):
            result = self.activate()
        active = self.parent / "active"
        self.assertEqual(result["changed_gate_count"], 3)
        self.assertFalse(result["runtime_executed"])
        self.assertFalse(result["production_authorized"])
        self.assertNotEqual(result["package_sha256"], self.result["package_sha256"])
        index = json.loads((active / bundle.INDEX).read_text())
        self.assertTrue(index["runtime_authorized"])
        self.assertEqual(bundle.digest((active / bundle.INDEX).read_bytes()), result["package_sha256"])
        for name in bundle.PAYLOAD_FILES:
            original = (self.directory / name).read_bytes()
            transformed = (active / name).read_bytes()
            if name in (bundle.HOST, bundle.GUEST):
                transformed = transformed.replace(b"$RuntimeAuthorization = 'GRANTED'", b"$RuntimeAuthorization = 'NOT_GRANTED'", 1)
            if name == bundle.HOST:
                transformed = transformed.replace(b"$EmergencyPowerOffAuthorization = 'GRANTED'", b"$EmergencyPowerOffAuthorization = 'NOT_GRANTED'", 1)
            self.assertEqual(original, transformed, name)
            self.assertEqual(index["files"][name]["sha256"], bundle.digest((active / name).read_bytes()))
        bundle.verify_bundle(self.directory, self.result["package_sha256"])
        with self.assertRaises(ValueError):
            bundle.verify_bundle(active, result["package_sha256"])

    def test_activation_wrong_scope_or_missing_human_reference_preserves_destination(self):
        with patch.object(bundle, "RUNTIME_PACKAGE_ACTIVATION_AUTHORIZATION", "GRANTED"):
            for overrides in ({"approved_scope_sha256": "0" * 64}, {"approval_reference": ""}, {"approval_reference": "line\nbreak"}):
                with self.assertRaises(ValueError):
                    self.activate(**overrides)
                self.assertFalse((self.parent / "active").exists())

    def test_activation_never_overwrites_an_existing_directory(self):
        active = self.parent / "active"
        active.mkdir()
        (active / "foreign.txt").write_text("preserve")
        with patch.object(bundle, "RUNTIME_PACKAGE_ACTIVATION_AUTHORIZATION", "GRANTED"):
            with self.assertRaises(FileExistsError):
                self.activate()
        self.assertEqual((active / "foreign.txt").read_text(), "preserve")

    def test_activation_rejects_tampered_proposal_before_writing(self):
        path = self.directory / bundle.GUEST
        path.write_bytes(path.read_bytes() + b"\n# changed\n")
        with patch.object(bundle, "RUNTIME_PACKAGE_ACTIVATION_AUTHORIZATION", "GRANTED"):
            with self.assertRaises(ValueError):
                self.activate()
        self.assertFalse((self.parent / "active").exists())


if __name__ == "__main__":
    unittest.main()
