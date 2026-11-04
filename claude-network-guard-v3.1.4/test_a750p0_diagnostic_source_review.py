"""File, scope and import checks; never execute a real diagnostic tool."""
from pathlib import Path
import json
import re
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import a750p0_diagnostic_source_review as review


class DiagnosticSourceReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "sources"
        self.root.mkdir()
        self.record = review.scope_fields()
        self.record["sources"] = {}
        for name in review.SOURCE_FILES:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            data = b"// fabricated source, never compiled\n"
            path.write_bytes(data)
            self.record["sources"][name] = {"bytes": len(data), "sha256": review.digest(data)}
        self.pin = self.write_manifest()

    def write_manifest(self):
        raw = (json.dumps(self.record, sort_keys=True, indent=2) + "\n").encode()
        (self.root / review.MANIFEST).write_bytes(raw)
        return review.digest(raw)

    def verify(self):
        with patch.object(review, "MANIFEST_SHA256", self.pin):
            return review.verify_sources(self.root)

    def imports(self, executable="probe-target.exe", dll="WS2_32.dll", names=None):
        names = ["WSAStartup", "connect", "send", "recv", "getsockname"] if names is None else names
        return ("Dump of file C:\\temp\\" + executable + "\n\nSection contains the following imports:\n\n    " +
                dll + "\n" + "".join("        1 " + name + "\n" for name in names))

    def test_current_repository_sources_and_closed_scope_are_pinned(self):
        sources = review.verify_sources()
        self.assertEqual(set(sources), review.PAYLOAD_FILES)
        self.assertEqual(len(review.SOURCE_FILES), 9)
        self.assertFalse(review.scope_fields()["claims"]["production_authorized"])

    def test_fabricated_exact_sources_validate(self):
        self.assertEqual(set(self.verify()), review.PAYLOAD_FILES)

    def test_manifest_tamper_is_rejected_before_source_reads(self):
        (self.root / review.MANIFEST).write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "MANIFEST_PIN_CHANGED"):
            self.verify()

    def test_guest_execution_or_retry_grants_are_not_scope_corrections(self):
        for key in review.scope_fields()["authorization"]:
            with self.subTest(key=key):
                original = self.record["authorization"][key]
                self.record["authorization"][key] = True if isinstance(original, bool) else "GRANTED"
                self.pin = self.write_manifest()
                with self.assertRaisesRegex(ValueError, "SCOPE_CHANGED"):
                    self.verify()
                self.record["authorization"][key] = original

    def test_boolean_numeric_scope_confusion_is_rejected(self):
        self.record["traffic_scope"]["actual_tool_calls"] = False
        self.pin = self.write_manifest()
        with self.assertRaisesRegex(ValueError, "SCOPE_CHANGED"):
            self.verify()

    def test_unknown_fields_or_sources_are_rejected(self):
        for area in (self.record, self.record["sources"]):
            area["unexpected"] = {}
            self.pin = self.write_manifest()
            with self.assertRaises(ValueError):
                self.verify()
            del area["unexpected"]

    def test_changed_source_and_missing_source_are_rejected(self):
        path = self.root / sorted(review.SOURCE_FILES)[0]
        path.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "SOURCE_IDENTITY_CHANGED"):
            self.verify()
        path.unlink()
        with self.assertRaisesRegex(ValueError, "LOCAL_FILE_REQUIRED"):
            self.verify()

    def test_source_length_cannot_be_boolean(self):
        name = sorted(review.SOURCE_FILES)[0]
        self.record["sources"][name]["bytes"] = True
        self.pin = self.write_manifest()
        with self.assertRaisesRegex(ValueError, "SOURCE_IDENTITY_CHANGED"):
            self.verify()

    def test_new_unpinned_local_include_is_rejected(self):
        name = sorted(review.SOURCE_FILES)[0]
        raw = b'#include "unreviewed.hpp"\n'
        (self.root / name).write_bytes(raw)
        self.record["sources"][name] = {"bytes": len(raw), "sha256": review.digest(raw)}
        self.pin = self.write_manifest()
        with self.assertRaisesRegex(ValueError, "INCLUDE_OUTSIDE_PINNED"):
            self.verify()

    def test_symlink_component_is_rejected(self):
        with patch.object(Path, "is_symlink", return_value=True):
            with self.assertRaisesRegex(ValueError, "SYMLINK_FORBIDDEN"):
                self.verify()

    def test_windows_reparse_attribute_is_rejected_without_a_symlink(self):
        path = SimpleNamespace(is_symlink=lambda: False,
                               lstat=lambda: SimpleNamespace(st_file_attributes=0x400))
        self.assertTrue(review.is_reparse(path))

    def test_owned_cleanup_refuses_foreign_receipt_and_preserves_other_directory(self):
        owner = {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": review.JOB_NAME}
        marker = self.root / 'owner.json'
        marker.write_text(json.dumps(owner))
        outside = Path(self.temp.name) / 'outside.txt'
        outside.write_text('preserve')
        with self.assertRaisesRegex(ValueError, 'NOT_OWNED'):
            review.hosted_cleanup(self.root, dict(owner, GITHUB_RUN_ID='124'))
        self.assertTrue(self.root.is_dir())
        review.hosted_cleanup(self.root, owner)
        self.assertFalse(self.root.exists())
        self.assertEqual(outside.read_text(), 'preserve')

    def test_bundle_roundtrip_remains_source_only(self):
        with patch.object(review, "MANIFEST_SHA256", self.pin):
            result = review.bundle(Path(self.temp.name) / "bundle", self.root)
        self.assertFalse(result["guest_authorized"])
        self.assertFalse(result["tools_executed"])
        self.assertFalse(result["production_authorized"])

    def test_bundle_will_not_replace_an_existing_directory(self):
        with patch.object(review, "MANIFEST_SHA256", self.pin):
            with self.assertRaises(FileExistsError):
                review.bundle(self.root, self.root)

    def test_bundle_extra_binary_and_wrong_index_are_rejected(self):
        directory = Path(self.temp.name) / "bundle"
        with patch.object(review, "MANIFEST_SHA256", self.pin):
            result = review.bundle(directory, self.root)
            with self.assertRaisesRegex(ValueError, "BUNDLE_PIN_CHANGED"):
                review.verify_bundle(directory, "0" * 64)
            (directory / "probe.exe").write_bytes(b"not a real PE")
            with self.assertRaisesRegex(ValueError, "EXTRA_OR_MISSING_FILE"):
                review.verify_bundle(directory, result["package_sha256"])

    def test_duplicate_nonfinite_and_oversize_json_are_rejected(self):
        for raw in (b'{"a":1,"a":2}', b'{"value":NaN}', b' ' * 65537):
            with self.assertRaises(ValueError):
                review.load_json(raw)

    def test_named_probe_stage_imports_and_endpoint_queries_validate(self):
        review.verify_imports(self.imports(), "probe-target.exe", "probe")
        review.verify_imports(self.imports("endpoint-snapshot.exe", "Iphlpapi.dll",
                                         ["GetExtendedTcpTable", "GetExtendedUdpTable"]), "endpoint-snapshot.exe", "endpoint")

    def test_misbound_or_missing_required_import_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "IMPORT_TARGET"):
            review.verify_imports(self.imports("wrong.exe"), "probe-target.exe", "probe")
        with self.assertRaisesRegex(ValueError, "REQUIRED_IMPORT_MISSING"):
            review.verify_imports(self.imports(names=["WSAStartup"]), "probe-target.exe", "probe")

    def test_wfp_process_control_registry_and_external_network_imports_are_rejected(self):
        for symbol in ("FwpmEngineOpen0", "CreateProcessW", "TerminateProcess", "RegSetValueExW", "WinHttpOpen"):
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT"):
                review.verify_imports(self.imports(names=["WSAStartup", "connect", "send", "recv", "getsockname", symbol]), "probe-target.exe", "probe")
        with self.assertRaisesRegex(ValueError, "UNEXPECTED_DLL"):
            review.verify_imports(self.imports(dll="fwpuclnt.dll"), "probe-target.exe", "probe")

    def test_portable_fixture_or_endpoint_cannot_import_winsock(self):
        for executable, kind in (("probe-core.exe", "fixture"), ("endpoint-snapshot.exe", "endpoint")):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "UNEXPECTED_DLL"):
                review.verify_imports(self.imports(executable), executable, kind)

    def test_forbidden_import_diagnostic_retains_exact_image_and_symbols(self):
        with self.assertRaisesRegex(ValueError,
                r"^DIAGNOSTIC_FORBIDDEN_IMPORT:probe-target\.exe:OpenProcess,RegSetValueExW$"):
            review.verify_imports(self.imports(names=["WSAStartup", "connect", "send", "recv",
                "getsockname", "RegSetValueExW", "OpenProcess"]), "probe-target.exe", "probe")

    def test_final_termination_import_requires_separate_payload_object_review(self):
        imports = self.imports() + "\n    KERNEL32.dll\n        1 TerminateProcess\n"
        with self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT"):
            review.verify_imports(imports, "probe-target.exe", "probe")
        with patch.object(review.coff_review, "verify_payload_object", return_value={}) as check:
            review.verify_imports(imports, "probe-target.exe", "probe", payload_object=b"bound object")
            check.assert_called_once_with(b"bound object")
        with patch.object(review.coff_review, "verify_payload_object", side_effect=ValueError("DIRECT_PAYLOAD_REFERENCE")):
            with self.assertRaisesRegex(ValueError, "DIRECT_PAYLOAD_REFERENCE"):
                review.verify_imports(imports, "probe-target.exe", "probe", payload_object=b"rejected object")

    def test_payload_review_cannot_except_other_imports_or_wrong_dll_termination(self):
        for imports in (
                self.imports() + "\n    KERNEL32.dll\n        1 TerminateProcess\n        2 OpenProcess\n",
                self.imports(names=["WSAStartup", "connect", "send", "recv", "getsockname", "TerminateProcess"])):
            with self.subTest(imports=imports), patch.object(review.coff_review, "verify_payload_object", return_value={}):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_IMPORT"):
                    review.verify_imports(imports, "probe-target.exe", "probe", payload_object=b"bound object")

    def test_required_probe_symbols_must_belong_to_winsock(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_IMPORT_DLL_MISMATCH"):
            review.verify_imports(self.imports(dll="KERNEL32.dll"), "probe-target.exe", "probe")

    def test_named_symbol_without_dll_is_rejected(self):
        imports = self.imports().replace("    WS2_32.dll\n", "")
        with self.assertRaisesRegex(ValueError, "IMPORT_WITHOUT_DLL"):
            review.verify_imports(imports, "probe-target.exe", "probe")

    def test_unresolved_ordinal_and_wrong_kind_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "UNRESOLVED_ORDINAL"):
            review.verify_imports(self.imports() + "        Ordinal 16\n", "probe-target.exe", "probe")
        with self.assertRaisesRegex(ValueError, "IMPORT_KIND"):
            review.verify_imports(self.imports(), "probe-target.exe", "endpoint")

    def test_hosted_operations_are_unavailable_on_local_wsl(self):
        with patch.dict(review.os.environ, {"GITHUB_ACTIONS": "false"}):
            with self.assertRaisesRegex(ValueError, "ONLY_HOSTED_WINDOWS"):
                review.hosted_context()

    def test_manual_diagnostic_job_runs_only_import_audited_fixtures(self):
        workflow = (review.ROOT.parent / '.github/workflows/cng-v314-a750p0-candidate-source-contract.yml').read_text()
        match = re.search(r'(?ms)^  windows-diagnostic-tools-compile-only:\n(.*?)(?=^  [\w-]+:\n|\Z)', workflow)
        self.assertIsNotNone(match)
        job = match.group(1)
        self.assertIn('needs: static-contracts-and-approval-guard', job)
        self.assertIn('a750p0_diagnostic_source_review.py verify', job)
        self.assertIn('if: always()', job)
        self.assertIn('a750p0_diagnostic_source_review.py cleanup', job)
        calls = re.findall(r"& \(Join-Path \$stage '([^']+)'\)", job)
        self.assertEqual(calls, ['probe-core.exe', 'endpoint-core.exe', 'endpoint-adapter-core.exe'])
        self.assertNotRegex(job, r'Invoke-Command|Start-VM|New-PSSession|upload-artifact')


if __name__ == "__main__":
    unittest.main()
