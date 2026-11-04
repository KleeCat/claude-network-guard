"""Fabricated file/PE/import checks only. No compiler, linker or executable runs."""
import contextlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import a750p0_v3_link_review as review


def fabricated_pe() -> bytes:
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 240, 0x0022)
    struct.pack_into("<H", data, 0x98, 0x20B)
    struct.pack_into("<I", data, 0x98 + 16, 0x1000)
    struct.pack_into("<I", data, 0x98 + 56, 0x2000)
    struct.pack_into("<HH", data, 0x98 + 68, 3, 0x0140)
    section = 0x98 + 240
    data[section:section + 5] = b".text"
    struct.pack_into("<IIII", data, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    return bytes(data)


def fabricated_imports(extra=(), dll="KERNEL32.dll") -> str:
    names = sorted(review.REQUIRED_IMPORTS | set(extra))
    return ("Dump of file D:\\fabricated\\writer-review.exe\n\n"
            "  Section contains the following imports:\n\n"
            f"    {dll}\n"
            + "".join(f"             {index:X} {name}\n" for index, name in enumerate(names))
            + "\n  Summary\n         1000 .text\n")


def fabricated_exports(ordinal=731, name="WSAStartup") -> str:
    return ("Dump of file C:\\Windows\\System32\\ws2_32.dll\n\nFile Type: DLL\n"
            "  Section contains the following exports for WS2_32.dll\n\n"
            "    ordinal hint RVA      name\n"
            f"        {ordinal}   0 00001000 {name}\n")


def ordinal_imports(ordinal=731) -> str:
    output = fabricated_imports()
    output = "\n".join(line for line in output.splitlines() if not line.endswith(" WSAStartup")) + "\n"
    return output + f"\n    WS2_32.dll\n             Ordinal {ordinal}\n"


class WriterLinkReviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cng-link-review-files-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.destination = self.root / "staging"
        self.owner = {"GITHUB_RUN_ID": "100", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": review.JOB_NAME}
        self.inputs = {name: b"// fabricated content, no platform calls\n" for name in review.objects.SHARED_FILES}
        self.inputs[review.objects.CANDIDATE] = (
            b"#if defined(CNG_ENABLE_LAB_APPLY)\n" + review.objects.BARRIER + b"#endif\nint fabricated;\n")

    def stage(self):
        return review.stage_copy(self.destination, self.inputs, self.owner)

    def outputs(self):
        (self.destination / review.OBJECT_NAME).write_bytes(struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0, 0))
        (self.destination / review.EXECUTABLE_NAME).write_bytes(fabricated_pe())
        (self.destination / review.IMPORTS_NAME).write_text(fabricated_imports(), encoding="utf-8")
        (self.destination / review.WINSOCK_EXPORTS_NAME).write_text(fabricated_exports(), encoding="utf-8")

    def test_repository_inputs_still_match_existing_pinned_manifest(self):
        inputs = review.objects.verify_inputs()
        self.assertEqual(set(inputs), review.objects.SHARED_FILES | {review.objects.CANDIDATE})

    def test_revoked_cli_blocks_every_operation_before_paths_or_files(self):
        self.assertEqual(review.LINK_REVIEW_AUTHORIZATION, "GRANTED")
        for operation in ("prepare", "verify", "cleanup"):
            with self.subTest(operation=operation), patch("sys.argv", ["link-review", operation]), \
                    patch.object(review, "LINK_REVIEW_AUTHORIZATION", "NOT_GRANTED"), \
                    patch.object(review, "hosted_destination") as destination, \
                    self.assertRaisesRegex(ValueError, "NOT_GRANTED"):
                review.main()
            destination.assert_not_called()

    def test_authorization_requires_exact_grant(self):
        for value in ("", "true", "granted", "APPROVED", "NOT_GRANTED", None):
            with self.subTest(value=value), patch.object(review, "LINK_REVIEW_AUTHORIZATION", value), \
                    self.assertRaises(ValueError):
                review.require_authorization()
        with patch.object(review, "LINK_REVIEW_AUTHORIZATION", "GRANTED"):
            review.require_authorization()

    def test_fabricated_copy_has_separate_truthful_scope_and_exact_delta(self):
        original = dict(self.inputs)
        receipt = self.stage()
        self.assertEqual(original, self.inputs)
        self.assertEqual(receipt["authorization_state"], "GRANTED")
        self.assertTrue(receipt["link_only_authorized"])
        self.assertFalse(receipt["execution_authorized"])
        self.assertFalse(receipt["upload_authorized"])
        self.assertNotIn("object_only_authorized", receipt)
        expected = self.inputs[review.objects.CANDIDATE].replace(review.objects.BARRIER, b"", 1)
        self.assertEqual((self.destination / review.objects.CANDIDATE).read_bytes(), expected)
        review.verify_copy(self.destination, self.inputs, self.owner, require_linked=False)

    def test_existing_directory_is_not_overwritten_or_cleaned(self):
        self.destination.mkdir()
        sentinel = self.destination / "sentinel"
        sentinel.write_text("untouched")
        with self.assertRaises(FileExistsError):
            self.stage()
        with self.assertRaises(ValueError):
            review.cleanup_copy(self.destination, self.owner)
        self.assertEqual(sentinel.read_text(), "untouched")

    def test_scope_and_barrier_errors_are_rejected_before_directory_creation(self):
        bad_inputs = dict(self.inputs)
        bad_inputs["../escape"] = b"unexpected"
        with self.assertRaises(ValueError):
            review.stage_copy(self.destination, bad_inputs, self.owner)
        self.assertFalse(self.destination.exists())
        self.inputs[review.objects.CANDIDATE] = b"missing barrier"
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse(self.destination.exists())

    def test_verification_and_cleanup_require_current_run_attempt_and_job(self):
        self.stage()
        for key, value in (("GITHUB_RUN_ID", "101"), ("GITHUB_RUN_ATTEMPT", "2"), ("GITHUB_JOB", "other")):
            owner = {**self.owner, key: value}
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    review.verify_copy(self.destination, self.inputs, owner, require_linked=False)
                with self.assertRaises(ValueError):
                    review.cleanup_copy(self.destination, owner)
                self.assertTrue(self.destination.exists())
        (self.destination / review.EXECUTABLE_NAME).write_bytes(b"partial link output")
        review.cleanup_copy(self.destination, self.owner)
        self.assertFalse(self.destination.exists())

    def test_tampered_source_or_receipt_cannot_verify(self):
        self.stage()
        header = self.destination / "a750p0_matrix.hpp"
        header.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "SOURCE_CHANGED"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_linked=False)
        header.write_bytes(self.inputs["a750p0_matrix.hpp"])
        receipt_path = self.destination / "review.json"
        receipt = json.loads(receipt_path.read_text())
        receipt["execution_authorized"] = True
        receipt_path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "RECEIPT"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_linked=False)

    def test_expected_complete_outputs_verify_without_loading_them(self):
        self.stage()
        self.outputs()
        with contextlib.redirect_stdout(io.StringIO()) as output:
            review.verify_copy(self.destination, self.inputs, self.owner, require_linked=True)
        self.assertIn("LINK_REVIEW_EXE_SHA256=", output.getvalue())
        self.assertIn("LINK_REVIEW_OBJECT_SHA256=", output.getvalue())
        self.assertIn(fabricated_imports(), output.getvalue())

    def test_missing_link_output_or_extra_artifact_rejected(self):
        self.stage()
        with self.assertRaises(FileNotFoundError):
            review.verify_copy(self.destination, self.inputs, self.owner, require_linked=True)
        self.outputs()
        (self.destination / "writer-review.pdb").write_bytes(b"unexpected")
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "UNEXPECTED_OUTPUT"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_linked=True)

    def test_rejected_import_dump_is_retained_before_owned_cleanup(self):
        self.stage()
        self.outputs()
        imports = fabricated_imports().replace("WSAStartup", "UnrelatedFunction")
        (self.destination / review.IMPORTS_NAME).write_text(imports, encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaisesRegex(ValueError, "REQUIRED_IMPORT_MISSING"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_linked=True)
        self.assertIn(imports, output.getvalue())
        review.cleanup_copy(self.destination, self.owner)
        self.assertFalse(self.destination.exists())

    def test_pe_must_be_linked_amd64_console_not_coff_or_dll(self):
        review.verify_pe(fabricated_pe())
        for content in (b"", b"MZ", struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0, 0)):
            with self.subTest(content=content), self.assertRaises(ValueError):
                review.verify_pe(content)
        for offset, fmt, value in ((0x84, "H", 0x14C), (0x96, "H", 0x2022), (0x98, "H", 0x10B),
                                   (0x98 + 68, "H", 2), (0x98 + 70, "H", 0x100), (0x98 + 16, "I", 0)):
            content = bytearray(fabricated_pe())
            struct.pack_into("<" + fmt, content, offset, value)
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                review.verify_pe(bytes(content))

    def test_pe_rejects_truncated_signature_sections_and_outside_entry(self):
        original = fabricated_pe()
        changes = []
        for offset, value in ((0x3C, 0xFFFFFFF0), (0x98 + 240 + 20, 0xFFFFF0),
                              (0x98 + 16, 0x1800), (0x98 + 240 + 36, 0x40000040)):
            content = bytearray(original)
            struct.pack_into("<I", content, offset, value)
            changes.append(bytes(content))
        for content in (original[:100], original[:0x300], *changes):
            with self.subTest(size=len(content)), self.assertRaises(ValueError):
                review.verify_pe(content)

    def test_required_imports_and_expected_crt_loader_are_allowed(self):
        review.verify_imports(fabricated_imports(extra=("LoadLibraryExW", "RegGetValueW")))
        review.verify_imports(fabricated_imports(dll="api-ms-win-crt-runtime-l1-1-0.dll"))
        review.verify_imports(fabricated_imports(dll="KERNEL32.DLL"))

    def test_symlinked_staging_marker_or_input_rejected(self):
        self.stage()
        header = self.destination / "a750p0_matrix.hpp"
        outside = self.root / "outside"
        outside.write_bytes(self.inputs["a750p0_matrix.hpp"])
        header.unlink()
        try:
            header.symlink_to(outside)
        except OSError as error:
            self.skipTest("symlink creation unavailable: " + str(error))
        with self.assertRaisesRegex(ValueError, "SYMLINK"):
            review.verify_copy(self.destination, self.inputs, self.owner, require_linked=False)
        header.unlink()
        header.write_bytes(self.inputs["a750p0_matrix.hpp"])
        marker = self.destination / "owner.json"
        outside.write_text(marker.read_text())
        marker.unlink()
        marker.symlink_to(outside)
        with self.assertRaises(ValueError):
            review.cleanup_copy(self.destination, self.owner)
        self.assertTrue(self.destination.exists())

    def test_missing_required_import_wrong_dump_or_unexpected_dll_rejected(self):
        output = fabricated_imports()
        for content in (output.replace("FwpmFilterAdd0", "UnrelatedFunction"),
                        output.replace("writer-review.exe", "different.exe"),
                        output.replace("KERNEL32.dll", "WINHTTP.dll"),
                        output.replace("Section contains the following imports:", ""),
                        output + "Dump of file writer-review.exe\n"):
            with self.subTest(content=content[:80]), self.assertRaises(ValueError):
                review.verify_imports(content)

    def test_policy_collection_registry_service_and_external_network_imports_rejected(self):
        forbidden = ("FwpmEngineSetOption0", "FwpmNetEventSubscribe4", "AuditSetSystemPolicy", "RegSetValueExW",
                     "RegCreateKeyExW", "RegDeleteKeyW", "CreateServiceW", "StartServiceW", "ShellExecuteW",
                     "WinExec", "WinHttpOpen", "InternetOpenW", "URLDownloadToFileW")
        for name in forbidden:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT"):
                review.verify_imports(fabricated_imports(extra=(name,)))

    def test_malformed_dll_lines_are_rejected_even_with_other_valid_imports(self):
        output = fabricated_imports()
        for extra in ("    C:\\unreviewed\\outside.dll\n", "    strange name.dll\n", "unknown.dll\n"):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "MALFORMED_IMPORT_DLL"):
                review.verify_imports(output + extra)

    def test_winsock_ordinal_is_resolved_using_same_runner_export_evidence(self):
        for ordinal in (115, 731):
            with self.subTest(ordinal=ordinal), contextlib.redirect_stdout(io.StringIO()) as output:
                review.verify_imports(ordinal_imports(ordinal), fabricated_exports(ordinal))
            self.assertIn(f":{ordinal}:WSAStartup", output.getvalue())

    def test_missing_wrong_dll_unknown_ordinal_and_ambiguous_mapping_rejected(self):
        exports = fabricated_exports()
        for imports, evidence in ((ordinal_imports(), None),
                                  (ordinal_imports().replace("WS2_32.dll", "KERNEL32.dll"), exports),
                                  (ordinal_imports(732), exports),
                                  (ordinal_imports(), exports + "        731 1 00002000 OtherFunction\n"),
                                  (ordinal_imports(), fabricated_exports(name="OtherFunction"))):
            with self.subTest(imports=imports[-80:], evidence=evidence), \
                    contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
                review.verify_imports(imports, evidence)

    def test_wrong_or_malformed_export_dump_rejected(self):
        exports = fabricated_exports()
        for evidence in (exports.replace("ws2_32.dll", "unrelated.dll"),
                         exports.replace("File Type: DLL", "File Type: EXECUTABLE IMAGE"),
                         exports.replace("ordinal hint RVA      name", "missing header"),
                         exports.replace("731", "65536"),
                         exports + "        731 0 00001000 WSAStartup\n"):
            with self.subTest(evidence=evidence), self.assertRaises(ValueError):
                review.winsock_exports(evidence)

    def test_ordinal_resolution_still_rejects_forbidden_functions(self):
        imports = fabricated_imports() + "\n    WS2_32.dll\n             Ordinal 731\n"
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT"):
            review.verify_imports(imports, fabricated_exports(name="WinHttpOpen"))

    def test_missing_export_evidence_cannot_verify_even_with_named_imports(self):
        self.stage()
        self.outputs()
        (self.destination / review.WINSOCK_EXPORTS_NAME).unlink()
        with self.assertRaises(FileNotFoundError):
            review.verify_copy(self.destination, self.inputs, self.owner, require_linked=True)

    def test_host_context_and_exact_job_ownership_required(self):
        base = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Windows", "RUNNER_ENVIRONMENT": "github-hosted",
                "RUNNER_TEMP": str(self.root), **self.owner}
        self.assertEqual(review.hosted_destination(base, "nt"), self.root / review.STAGING_NAME)
        self.assertEqual(review.hosted_owner(base), self.owner)
        for changed, platform in ((base, "posix"), ({**base, "RUNNER_ENVIRONMENT": "self-hosted"}, "nt"),
                                  ({**base, "GITHUB_ACTIONS": "false"}, "nt")):
            with self.subTest(platform=platform), self.assertRaises(ValueError):
                review.hosted_destination(changed, platform)
        for changed in ({**base, "GITHUB_JOB": "windows-v3-writer-object-review"},
                        {**base, "GITHUB_RUN_ID": ""}, {**base, "GITHUB_RUN_ATTEMPT": "bad"}):
            with self.assertRaises(ValueError):
                review.hosted_owner(changed)


if __name__ == "__main__":
    unittest.main()
