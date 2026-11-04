import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import a750p0_diagnostic_guest_artifact_review as review


class GuestArtifactTests(unittest.TestCase):
    nonce = "0123456789abcdef" * 2

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        files = []
        for name in sorted(review.FILES):
            data = ("fixture bytes " + name).encode()
            (self.root / name).write_bytes(data)
            files.append({"Name": name, "Bytes": len(data), "Sha256": review.source.digest(data),
                          "GuestPath": "C:\\Users\\Kleecat\\AppData\\Local\\CNG-A750P0-Diagnostic-Preparation-"
                          + self.nonce + "\\build\\" + name})
        self.manifest = {"Schema": "CNG_A750P0_DIAGNOSTIC_HOST_STATIC_EXPORT_V1", "RunNonce": self.nonce,
                         "TotalBytes": sum(row["Bytes"] for row in files), "Files": files,
                         "StaticReviewRequired": True, "ToolsExecuted": False, "WriterBinariesExported": False}
        self.save()

    def save(self):
        (self.root / "export-manifest.json").write_text(json.dumps(self.manifest), encoding="utf-8")

    def load(self):
        return review.load_bound_artifacts(self.root, self.nonce)

    def test_bound_ten_file_capture(self):
        manifest, content = self.load()
        self.assertEqual(set(content), review.FILES)
        self.assertEqual(manifest["TotalBytes"], sum(map(len, content.values())))

    def test_nonce_binding(self):
        self.manifest["RunNonce"] = "f" * 32
        self.save()
        with self.assertRaisesRegex(ValueError, "MANIFEST_BINDING"):
            self.load()

    def test_reject_bad_nonce(self):
        for nonce in ("", "A" * 32, "../", self.nonce + "0"):
            with self.subTest(nonce=nonce), self.assertRaisesRegex(ValueError, "NONCE"):
                review.load_bound_artifacts(self.root, nonce)

    def test_extra_or_missing_files(self):
        extra = self.root / "unexpected.exe"
        extra.write_bytes(b"unreviewed")
        with self.assertRaisesRegex(ValueError, "EXACT_FILE_SET"):
            self.load()
        extra.unlink()
        (self.root / "winsock-exports.txt").unlink()
        with self.assertRaisesRegex(ValueError, "EXACT_FILE_SET"):
            self.load()

    def test_changed_bytes(self):
        target = self.root / self.manifest["Files"][0]["Name"]
        raw = target.read_bytes()
        target.write_bytes(b"X" + raw[1:])
        with self.assertRaisesRegex(ValueError, "FILE_HASH"):
            self.load()

    def test_boolean_is_not_byte_count(self):
        self.manifest["Files"][0]["Bytes"] = True
        self.save()
        with self.assertRaisesRegex(ValueError, "FILE_IDENTITY"):
            self.load()

    def test_duplicate_name(self):
        self.manifest["Files"][1] = self.manifest["Files"][0]
        self.save()
        with self.assertRaisesRegex(ValueError, "FILE_NAME"):
            self.load()

    def test_duplicate_json_key(self):
        path = self.root / "export-manifest.json"
        raw = path.read_text()
        path.write_text('{"RunNonce":"wrong",' + raw[1:])
        with self.assertRaisesRegex(ValueError, "DUPLICATE_JSON_KEY"):
            self.load()

    def test_guest_path_is_nonce_owned_and_canonical(self):
        original = self.manifest["Files"][0]["GuestPath"]
        for bad in (original.replace(self.nonce, "f" * 32), original.replace("\\build\\", "\\old\\"),
                    original.replace("C:\\", "\\\\server\\share\\"), original + ":ads",
                    original.replace("\\build\\", "\\.\\build\\")):
            with self.subTest(path=bad):
                self.manifest["Files"][0]["GuestPath"] = bad
                self.save()
                with self.assertRaisesRegex(ValueError, "GUEST_PATH"):
                    self.load()

    def test_mixed_profile_roots(self):
        self.manifest["Files"][0]["GuestPath"] = self.manifest["Files"][0]["GuestPath"].replace("Kleecat", "Other")
        self.save()
        with self.assertRaisesRegex(ValueError, "MIXED_GUEST_ROOTS"):
            self.load()

    def test_total_and_claims_are_checked(self):
        for key, value in (("TotalBytes", True), ("TotalBytes", 1), ("ToolsExecuted", 0),
                           ("WriterBinariesExported", True), ("StaticReviewRequired", False)):
            with self.subTest(key=key, value=value):
                saved = self.manifest[key]
                self.manifest[key] = value
                self.save()
                with self.assertRaises(ValueError):
                    self.load()
                self.manifest[key] = saved

    def test_no_symlink_copy(self):
        path = self.root / "winsock-exports.txt"
        alternate = self.root / "alternate"
        path.rename(alternate)
        try:
            path.symlink_to(alternate)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        with self.assertRaises(ValueError):
            self.load()

    def test_import_header_alias_changes_only_exact_target(self):
        raw = b"Dump of file C:\\owned\\CNG-LabProbe-Diagnostic-V2-Target.exe\r\nSection contains the following imports:\r\n  kernel32.dll\r\n  ABC TerminateProcess\r\n"
        result = review.canonical_import_dump(raw, "CNG-LabProbe-Diagnostic-V2-Target.exe", "probe-target.exe")
        self.assertTrue(result.startswith("Dump of file probe-target.exe\n"))
        self.assertTrue(result.endswith("  ABC TerminateProcess\r\n"))
        for invalid in (raw.replace(b"-Target.exe", b"-Other.exe"), raw + raw):
            with self.assertRaisesRegex(ValueError, "IMPORT_TARGET"):
                review.canonical_import_dump(invalid, "CNG-LabProbe-Diagnostic-V2-Target.exe", "probe-target.exe")

    def test_all_objects_precede_any_image_or_import_review(self):
        manifest, content = self.load()
        events = []
        with patch.object(review, "load_bound_artifacts", return_value=(manifest, content)), \
                patch.object(review.coff, "verify_payload_object", side_effect=lambda raw: events.append("object") or {}), \
                patch.object(review.pe, "verify_pe", side_effect=lambda raw: events.append("image")), \
                patch.object(review, "canonical_import_dump", return_value="captured imports"), \
                patch.object(review.source, "verify_imports", side_effect=lambda *a, **k: events.append("imports")):
            result = review.verify(self.root, self.nonce)
        self.assertEqual(events, ["object"] * 3 + ["image", "imports"] * 3)
        self.assertEqual(result["pe_imports_passed"], 3)
        self.assertFalse(result["tools_executed"])


if __name__ == "__main__":
    unittest.main()
