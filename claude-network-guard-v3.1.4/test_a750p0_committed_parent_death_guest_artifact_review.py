"""Fabricated bounded export data only; no compiler, native image or Guest."""
from __future__ import annotations

import base64
import contextlib
import copy
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import a750p0_committed_parent_death_guest_artifact_review as review
from test_a750p0_committed_parent_death_compile_review import committed_object, writer_imports, EDGES, NAMES
from test_a750p0_diagnostic_v4_compile_review import fabricated_pe
from test_a750p0_v3_link_review import fabricated_exports


def identity(path, data, role, kind="BuildArtifact"):
    return {"Path": path, "Bytes": len(data), "Sha256": review.compiled.digest(data), "Role": role, "Kind": kind}


def fabricated_bindings():
    root = review.GUEST_LOCAL + "\\CNG-A750P0-Diagnostic-Preparation-" + "a" * 32 + "\\build\\"
    rows = [
        {"Role": "Target", "Path": root + "CNG-LabProbe-Diagnostic-V2-Target.exe", "Bytes": 1234, "Sha256": "1" * 64, "AppIdBytes": 326, "AppIdSha256": "4" * 64},
        {"Role": "NonTarget", "Path": root + "CNG-LabProbe-Diagnostic-V2-NonTarget.exe", "Bytes": 1235, "Sha256": "2" * 64, "AppIdBytes": 332, "AppIdSha256": "5" * 64},
        {"Role": "Endpoint", "Path": root + "CNG-EndpointSnapshot-Diagnostic-V1.exe", "Bytes": 1236, "Sha256": "3" * 64},
    ]
    # The complete legacy generator grammar is intentional, without constructing
    # AppID bytes from a path or claiming these fabricated hashes came from APIs.
    lines = ["// Generated only from a successful exact-Guest API response and fresh static review.",
             "// AppID values are Guest API observations; no production authorization follows.",
             "#ifndef CNG_A750P0_DIAGNOSTIC_GUEST_BINDINGS_HPP", "#define CNG_A750P0_DIAGNOSTIC_GUEST_BINDINGS_HPP", "#include <cstdint>",
             "namespace cng { namespace p0 { namespace diagnostic_binding {",
             "// Build nonce: " + "a" * 32, "// AppID response SHA256: " + "6" * 64]
    for row in rows[:2]:
        prefix = "k" + row["Role"]
        lines.extend([f'constexpr wchar_t {prefix}Path[] = L"' + row["Path"].replace("\\", "\\\\") + '";',
                      f'constexpr char {prefix}Sha256[] = "{row["Sha256"]}";',
                      f'constexpr char {prefix}AppIdSha256[] = "{row["AppIdSha256"]}";',
                      f'constexpr std::uint32_t {prefix}AppIdBytes = {row["AppIdBytes"]}u;'])
    return rows, ("\n".join(lines + ["}}} // namespace cng::p0::diagnostic_binding", "#endif", ""])).encode("ascii")


class BuildFixture:
    def __init__(self, root):
        self.root, self.nonce = root, "b" * 32
        self.package, self.evidence = root / "package", root / "evidence"
        self.package.mkdir(); self.evidence.mkdir()
        self.operation_path, self.result_path = root / "operation.json", root / "result.json"
        self.request_path, self.receipt_path = self.package / "request.json", root / "receipt.json"
        inputs = review.compiled.verify_inputs()
        production = {name: data for name, data in inputs.items() if name not in review.compiled.FIXTURES.values()}
        sources = [{"Name": name, "Bytes": len(production[name]), "Sha256": review.compiled.digest(production[name])} for name in review.SOURCES]
        tools, header = fabricated_bindings()
        self.request = {"Schema": review.REQUEST_SCHEMA, "BuildNonce": self.nonce,
                        "ApprovalReference": "fabricated_test_only", "Sources": sources,
                        "Tools": tools, "Bindings": {"Bytes": len(header), "Sha256": review.compiled.digest(header)}}
        self.package_data = {**production, review.DRIVER: (review.ROOT / "wfp_lab" / review.DRIVER).read_bytes(),
                             "A750P0-DIAGNOSTIC-GUEST-BUILD.ps1": (review.ROOT / "wfp_lab/A750P0-DIAGNOSTIC-GUEST-BUILD.ps1").read_bytes(),
                             review.compiled.BINDINGS: header, "request.json": review.compiled.canonical(self.request)}
        for name, data in self.package_data.items():
            path = self.package / name
            path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(data)
        self.operation = {"schema": review.OPERATION_SCHEMA, "mode": "BuildOnly", "build_nonce": self.nonce,
                          "vm_id": "4fd64c9b-5e10-401a-a834-d3996200e315", "request_sha256": review.compiled.digest(self.package_data["request.json"]),
                          "input_root": "C:\\CDKTemp\\CNG-Diagnostic-Continuation-" + "c" * 32 + "\\committed-parent-death-v1-input-" + self.nonce,
                          "guest_request_root": review.GUEST_LOCAL + "\\CNG-A750P0-Committed-Parent-Death-V1-Package-" + self.nonce,
                          "guest_driver_sha256": review.compiled.digest(self.package_data[review.DRIVER]), "library_sha256": review.LIBRARY_SHA256,
                          "source_file_count": 18, "package_file_count": len(self.package_data),
                          "source_manifest_sha256": review.compiled.digest(review.compiled.canonical(review.compiled.manifest(production))),
                          "files": [{"name": name, "bytes": len(data), "sha256": review.compiled.digest(data)} for name, data in sorted(self.package_data.items())]}
        guest_root = review.GUEST_LOCAL + "\\CNG-A750P0-Committed-Parent-Death-V1-Build-" + self.nonce
        facts = {"Manufacturer": "Microsoft Corporation", "Model": "Virtual Machine", "ComputerName": "DESKTOP-PKUS0NG", "Build": "26300",
                 "Sid": review.SID, "TimeZone": "China Standard Time", "PhysicalNICs": 0, "IsAdministrator": True}
        self.result = {"Schema": review.RESULT_SCHEMA, "Mode": "BuildOnly", "BuildNonce": self.nonce,
                       "RequestSha256": self.operation["request_sha256"], "RequestRoot": self.operation["guest_request_root"],
                       "ApprovalReference": self.request["ApprovalReference"], "EvidenceDirectory": guest_root, "ExecutionNonce": "", "ExpectedSelfImageSha256": "",
                       "Classification": "BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW", "PostGuestGuardPassed": True, "BuildOnlyCompleted": True,
                       "RequiresExactVmEmergencyOff": False, "ExecutionRequested": False, "ExecutionCommandStarted": False,
                       "AuditPolicyChanged": False, "ProductionAuthorized": False, "WfpAttributionProved": False, "HardDeadlineProved": False,
                       "PersistentNetworkFailClosedProved": False, "ProcessIdentityProved": False, "NormalRunSuccessProved": False,
                       "PrimaryError": None, "CleanupErrors": [], "AutomaticRetryCount": 0, "Sources": sources,
                       "Bindings": self.request["Bindings"], "Tools": tools,
                       "Command": {"Started": True, "ContainmentVerified": True, "TimedOut": False, "ExitCode": 0, "PrimaryError": None,
                                   "CleanupErrors": [], "ResidualProcesses": None, "ProcessId": 123, "CreationFileTime": 134382706448920792},
                       "Before": facts, "After": copy.deepcopy(facts),
                       "WinsockBefore": identity(r"C:\Windows\System32\ws2_32.dll", b"fabricated_dll", "Winsock", "Dependency"),
                       "WinsockAfter": identity(r"C:\Windows\System32\ws2_32.dll", b"fabricated_dll", "Winsock", "Dependency"),
                       "ResultFileIdentity": identity(guest_root + "\\result.json", b"reported_guest_result_bytes", "PersistedResult", "Evidence")}
        payloads = {"Exe": fabricated_pe(), "Object": committed_object(),
                    "Imports": writer_imports(guest_root + "\\" + review.FILES["Exe"][1]).encode(),
                    "WinsockExports": fabricated_exports().encode()}
        artifacts, exported = [], []
        for role, (name, relative) in review.FILES.items():
            data = payloads[role]; (self.evidence / name).write_bytes(data)
            path = guest_root + "\\" + relative
            artifacts.append(identity(path, data, role))
            exported.append({"Role": role, "Name": name, "GuestPath": path, "Bytes": len(data), "Sha256": review.compiled.digest(data)})
        self.result["Artifacts"] = artifacts
        self.manifest = {"Schema": review.EXPORT_SCHEMA, "BuildNonce": self.nonce, "RequestSha256": self.operation["request_sha256"],
                         "Files": exported, "TotalBytes": sum(len(x) for x in payloads.values()),
                         "CandidateExecuted": False, "HostImagesExecuted": False, "StaticReviewRequired": True}
        (self.evidence / "build.stdout.txt").write_bytes(b"fabricated compilation\n")
        (self.evidence / "build.stderr.txt").write_bytes(b"")
        self.capture_raw(); self.flush()

    def capture_raw(self):
        rows = []
        for name in sorted(review.RAW_NAMES):
            raw = (self.evidence / name).read_bytes()
            rows.append({"Name": name, "State": "Captured", "ObservedBytes": len(raw), "ObservedBytesAfter": len(raw), "CapturedBytes": len(raw),
                         "CapturedSha256": review.compiled.digest(raw), "ContentBase64": base64.b64encode(raw).decode(), "Partial": False, "Truncated": False, "Error": None})
        self.result["RawTextEvidence"] = {"Schema": "CNG_A750P0_COMMITTED_PARENT_DEATH_V1_INLINE_TEXT_V1", "Complete": True,
                                          "RequestSha256": self.operation["request_sha256"], "OperationNonce": self.nonce,
                                          "PerFileLimitBytes": 262144, "TotalLimitBytes": 1048576,
                                          "TotalCapturedBytes": sum(row["CapturedBytes"] for row in rows), "Files": rows}

    def replace_artifact(self, role, data):
        exported = next(row for row in self.manifest["Files"] if row["Role"] == role)
        artifact = next(row for row in self.result["Artifacts"] if row["Role"] == role)
        (self.evidence / exported["Name"]).write_bytes(data)
        for row in (exported, artifact):
            row.update(Bytes=len(data), Sha256=review.compiled.digest(data))
        self.manifest["TotalBytes"] = sum(row["Bytes"] for row in self.manifest["Files"])
        self.capture_raw()

    def update_request(self):
        raw = review.compiled.canonical(self.request)
        self.request_path.write_bytes(raw)
        self.operation["request_sha256"] = self.result["RequestSha256"] = self.manifest["RequestSha256"] = review.compiled.digest(raw)
        self.result["RawTextEvidence"]["RequestSha256"] = review.compiled.digest(raw)
        for row in self.operation["files"]:
            if row["name"] == "request.json":
                row.update(bytes=len(raw), sha256=review.compiled.digest(raw))

    def flush(self):
        for path, value in ((self.operation_path, self.operation), (self.result_path, self.result), (self.evidence / "export-manifest.json", self.manifest)):
            path.write_bytes(review.compiled.canonical(value))

    def verify(self):
        return review.verify(self.operation_path, self.result_path, self.evidence, self.request_path)


class CommittedParentDeathGuestArtifactTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cng-committed-parent-death-guest-data-only-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.fixture = BuildFixture(self.root)

    def assert_rejected(self, pattern=None):
        self.fixture.flush()
        with self.assertRaisesRegex(ValueError, pattern) if pattern else self.assertRaises(ValueError):
            self.fixture.verify()

    def test_complete_review_has_exact_runtime_interface_and_conservative_scope(self):
        report = self.fixture.verify()
        self.assertEqual(report, self.fixture.verify())
        self.assertEqual(report["schema"], review.SCHEMA)
        self.assertEqual(report["mode"], "BuildOnly")
        for key in ("object_format_passed", "pe_protections_passed", "imports_passed", "fixed_stack_frames_passed"):
            self.assertIs(report[key], True)
        for key in ("host_executed_images", "candidate_executed", "production_authorized", "persisted_guest_result_bytes_read_by_reviewer", "guest_api_observations_independently_requeried"):
            self.assertIs(report[key], False)
        self.assertEqual(report["exact_build_result_sha256"], self.fixture.result["ResultFileIdentity"]["Sha256"])
        self.assertEqual(report["exact_exe_sha256"], self.fixture.result["Artifacts"][0]["Sha256"])
        self.assertEqual(report["fixed_stack_review"]["pe_stack_reserve_bytes"], 1048576)
        self.assertIs(report["fixed_stack_review"]["images_executed"], False)
        self.assertIs(report["retained_appid_metadata"]["metadata_only"], True)

    def test_parent_death_closure_package_driver_and_receipt_are_independent(self):
        production = review.compiled.SOURCE_FILES - set(review.compiled.FIXTURES.values())
        self.assertEqual(set(review.SOURCES), production)
        self.assertEqual(len(review.SOURCES), 18)
        self.assertEqual(len(set(review.SOURCES)), 18)
        self.assertEqual(self.fixture.operation["source_file_count"], 18)
        self.assertEqual(len(self.fixture.package_data), 22)
        self.assertEqual(self.fixture.operation["package_file_count"], 22)
        self.assertIn("a750p0_committed_parent_death_v1.hpp", review.SOURCES)
        self.assertIn("a750p0_committed_parent_death_v1_windows.hpp", review.SOURCES)
        self.assertIn("a750p0_committed_worker_exit_v1.hpp", review.SOURCES)
        self.assertIn("a750p0_committed_worker_exit_v1_windows.hpp", review.SOURCES)
        self.assertEqual(review.SOURCES[-1], review.compiled.CANDIDATE)
        self.assertNotIn("wfp_lab/CNG-WfpLab-A750P0-Committed-Worker-Exit-V1.cpp", review.SOURCES)
        self.assertNotIn("a750p0_committed_deadline_v1.hpp", review.SOURCES)
        self.assertNotIn("wfp_lab/CNG-WfpLab-A750P0-Committed-Deadline-V1.cpp", review.SOURCES)
        self.assertNotIn("a750p0_committed_supervisor_death_v1.hpp", review.SOURCES)
        self.assertNotIn("a750p0_committed_supervisor_death_v1_windows.hpp", review.SOURCES)
        self.assertNotIn("wfp_lab/CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.cpp", review.SOURCES)
        for row in self.fixture.request["Sources"]:
            self.assertEqual({"bytes": row["Bytes"], "sha256": row["Sha256"]},
                             review.compiled.SOURCE_MANIFEST[row["Name"]])
        driver = self.fixture.package_data[review.DRIVER].decode("utf-8-sig")
        for anchor in ("function Get-CPDV1SourcePins {", "function Invoke-CommittedParentDeathV1Guest {",
                       "A750 P0 COMMITTED PARENT DEATH V1 - ISOLATED VM ONLY",
                       'set "CNG_COMMITTED_EXIT_EXE_SHA256={0}"'):
            self.assertIn(anchor, driver)
        self.assertNotIn("function Invoke-CommittedExitV1Guest {", driver)
        self.assertEqual(review.compiled.__name__, "a750p0_committed_parent_death_compile_review")
        report = self.fixture.verify()
        self.assertEqual(report["schema"], "CNG_A750P0_COMMITTED_PARENT_DEATH_V1_GUEST_STATIC_REVIEW_V1")
        self.assertEqual(report["fixed_stack_review"]["schema"],
                         "CNG_A750P0_COMMITTED_PARENT_DEATH_COMPILED_STACK_REVIEW_V1")
        frames = report["fixed_stack_review"]["required_function_frames"]
        self.assertEqual({name: row["name"] for name, row in frames.items()}, NAMES)

    def test_legacy_schema_family_cannot_be_reviewed_as_parent_death(self):
        cases = ((self.fixture.operation, "schema"), (self.fixture.request, "Schema"),
                 (self.fixture.result, "Schema"), (self.fixture.result["RawTextEvidence"], "Schema"),
                 (self.fixture.manifest, "Schema"))
        for family in ("COMMITTED_WORKER_EXIT", "COMMITTED_DEADLINE", "COMMITTED_SUPERVISOR_DEATH"):
            for value, key in cases:
                original = value[key]
                value[key] = original.replace("COMMITTED_PARENT_DEATH", family)
                if value is self.fixture.request:
                    self.fixture.update_request()
                with self.subTest(schema=value[key]):
                    self.assert_rejected()
                value[key] = original
                if value is self.fixture.request:
                    self.fixture.update_request()

    def test_legacy_paths_and_artifact_basenames_cannot_be_rebound(self):
        for host_family, guest_family in (("committed-exit-v1", "Committed-Worker-Exit-V1"),
                                          ("committed-deadline-v1", "Committed-Deadline-V1"),
                                          ("committed-supervisor-death-v1", "Committed-Supervisor-Death-V1")):
            for value, key in ((self.fixture.operation, "input_root"),
                               (self.fixture.operation, "guest_request_root"),
                               (self.fixture.result, "EvidenceDirectory")):
                original = value[key]
                value[key] = original.replace("committed-parent-death-v1", host_family).replace(
                    "Committed-Parent-Death-V1", guest_family)
                with self.subTest(path=value[key]):
                    self.assert_rejected()
                value[key] = original
            for role in ("Exe", "Object"):
                artifact = next(row for row in self.fixture.result["Artifacts"] if row["Role"] == role)
                exported = next(row for row in self.fixture.manifest["Files"] if row["Role"] == role)
                original = artifact["Path"]
                legacy = original.replace("CNG-WfpLab-A750P0-Committed-Parent-Death-V1",
                                          "CNG-WfpLab-A750P0-" + guest_family)
                artifact["Path"] = exported["GuestPath"] = legacy
                with self.subTest(role=role, family=guest_family):
                    self.assert_rejected("FILE_IDENTITY_VALUE")
                artifact["Path"] = exported["GuestPath"] = original

    def test_duplicate_json_key_and_nonfinite_numbers_are_rejected(self):
        raw = self.fixture.operation_path.read_bytes()
        for changed in (b'{"schema":"x",' + raw[1:], raw.replace(b'"source_file_count":18', b'"source_file_count":NaN')):
            self.fixture.operation_path.write_bytes(changed)
            with self.subTest(changed=changed[:60]), self.assertRaises(ValueError):
                self.fixture.verify()

    def test_operation_unknown_keys_vm_mode_and_nonce_are_rejected(self):
        original = copy.deepcopy(self.fixture.operation)
        for key, value in (("unexpected", 1), ("vm_id", "other"), ("mode", "Execute"), ("build_nonce", "A" * 32)):
            self.fixture.operation = {**original, key: value}
            with self.subTest(key=key): self.assert_rejected()
        self.fixture.operation = original

    def test_operation_host_and_guest_roots_are_exact(self):
        original = copy.deepcopy(self.fixture.operation)
        for key, value in (("input_root", original["input_root"] + "\\.."), ("input_root", original["input_root"].replace("committed-parent-death-v1", "address-v1")), ("guest_request_root", original["guest_request_root"].replace("Kleecat", "Other"))):
            self.fixture.operation = {**original, key: value}
            with self.subTest(key=key, value=value): self.assert_rejected()

    def test_source_hash_and_driver_library_are_rechecked(self):
        for name in (review.SOURCES[0], "a750p0_committed_parent_death_v1.hpp",
                     "a750p0_committed_parent_death_v1_windows.hpp", review.compiled.CANDIDATE,
                     review.DRIVER, "A750P0-DIAGNOSTIC-GUEST-BUILD.ps1"):
            path = self.fixture.package / name; old = path.read_bytes(); path.write_bytes(old + b"//changed")
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "PACKAGE_BYTES"):
                self.fixture.verify()
            path.write_bytes(old)

    def test_driver_source_pins_cannot_diverge_from_compile_manifest_after_rehash(self):
        source_root = self.root / "source"
        for name, raw in review.compiled.verify_inputs().items():
            path = source_root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        library = "A750P0-DIAGNOSTIC-GUEST-BUILD.ps1"
        (source_root / "wfp_lab" / library).write_bytes(self.fixture.package_data[library])
        original = self.fixture.package_data[review.DRIVER]
        parent_death_pin = review.compiled.SOURCE_MANIFEST["a750p0_committed_parent_death_v1.hpp"]
        for changed in (
                original.replace(parent_death_pin["sha256"].encode(), b"0" * 64),
                original.replace(("Bytes=" + str(parent_death_pin["bytes"]) + "L").encode(),
                                 ("Bytes=" + str(parent_death_pin["bytes"] + 1) + "L").encode()),
                original.replace(b"function Get-CPDV1SourcePins {", b"function Get-CEV1SourcePins {"),
                original + b"\nfunction Get-CPDV1SourcePins {}\n"):
            self.assertNotEqual(changed, original)
            (source_root / "wfp_lab" / review.DRIVER).write_bytes(changed)
            (self.fixture.package / review.DRIVER).write_bytes(changed)
            self.fixture.operation["guest_driver_sha256"] = review.compiled.digest(changed)
            row = next(row for row in self.fixture.operation["files"] if row["name"] == review.DRIVER)
            row.update(bytes=len(changed), sha256=review.compiled.digest(changed))
            self.fixture.flush()
            with self.subTest(sha=review.compiled.digest(changed)), self.assertRaisesRegex(ValueError, "DRIVER_SOURCE_PINS"):
                review.verify(self.fixture.operation_path, self.fixture.result_path,
                              self.fixture.evidence, self.fixture.request_path, root=source_root)

    def test_source_manifest_counts_hash_and_package_rows_cannot_be_relaxed(self):
        original = copy.deepcopy(self.fixture.operation)
        for key, value in (("source_file_count", True), ("source_file_count", 17), ("source_file_count", 19),
                           ("package_file_count", True), ("package_file_count", 21), ("package_file_count", 23),
                           ("source_manifest_sha256", "0" * 64), ("files", original["files"] * 2),
                           ("guest_driver_sha256", "0" * 64), ("library_sha256", "0" * 64)):
            self.fixture.operation = {**original, key: value}
            with self.subTest(key=key): self.assert_rejected()

    def test_request_schema_approval_and_source_order_are_bound(self):
        original = copy.deepcopy(self.fixture.request)
        for key, value in (("Schema", "wrong"), ("ApprovalReference", "unsafe;command"),
                           ("Sources", list(reversed(original["Sources"]))),
                           ("Sources", original["Sources"][:-1]),
                           ("Sources", [row for row in original["Sources"] if row["Name"] != "a750p0_committed_parent_death_v1.hpp"]),
                           ("Bindings", {**original["Bindings"], "Bytes": True})):
            self.fixture.request = {**original, key: value}; self.fixture.update_request()
            with self.subTest(key=key): self.assert_rejected()

    def test_request_hash_and_missing_request_file_are_rejected(self):
        raw = self.fixture.request_path.read_bytes(); self.fixture.request_path.write_bytes(raw + b"\n")
        with self.assertRaisesRegex(ValueError, "REQUEST_BINDING"): self.fixture.verify()
        self.fixture.request_path.unlink()
        with self.assertRaises(ValueError): self.fixture.verify()

    def test_extra_package_file_or_directory_is_rejected(self):
        for path in (self.fixture.package / "extra.txt", self.fixture.package / "extra-dir" / "row"):
            path.parent.mkdir(exist_ok=True); path.write_bytes(b"x")
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "EXACT_PACKAGE_FILE_SET"): self.fixture.verify()
            path.unlink()

    def test_package_and_export_symlinks_are_rejected(self):
        for path in (self.fixture.package / review.SOURCES[0], self.fixture.evidence / "writer-pe.bin"):
            data = path.read_bytes(); target = self.root / "target"; target.write_bytes(data); path.unlink(); path.symlink_to(target)
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "REPARSE"): self.fixture.verify()
            path.unlink(); path.write_bytes(data); target.unlink()

    def test_tools_metadata_set_names_paths_roles_and_types_are_checked(self):
        rows, _ = fabricated_bindings()
        mutations = []
        for index, key, value in ((0, "Role", "NonTarget"), (2, "Path", rows[2]["Path"].replace("a" * 32, "b" * 32)), (0, "Bytes", True), (0, "AppIdBytes", 327), (0, "AppIdSha256", "5" * 64), (0, "Path", rows[0]["Path"] + ":stream")):
            changed = copy.deepcopy(rows); changed[index][key] = value; mutations.append(changed)
        mutations += [rows[:2], rows + [rows[0]], [rows[1], rows[0], rows[2]]]
        for changed in mutations:
            with self.subTest(changed=changed), self.assertRaises(ValueError): review.tool_bindings(changed)

    def test_complete_binding_header_metadata_and_grammar_are_required(self):
        rows, header = fabricated_bindings()
        for changed in (header + b"int injected;\n", header.replace(b"kTargetAppIdBytes = 326u", b"kTargetAppIdBytes = 328u"), header.replace(b"#include <cstdint>", b"#include <windows.h>"), header.replace(b"AppID response SHA256:", b"Changed response SHA256:"), header.replace(b"\n", b"\r\n"), b"\xff"):
            with self.subTest(changed=changed[:50]), self.assertRaises(ValueError): review.validate_binding_header(changed, rows)

    def test_changed_header_is_rejected_even_with_matching_request_hash(self):
        path = self.fixture.package / review.compiled.BINDINGS
        changed = path.read_bytes().replace(b"326u", b"328u"); path.write_bytes(changed)
        self.fixture.request["Bindings"] = {"Bytes": len(changed), "Sha256": review.compiled.digest(changed)}; self.fixture.update_request()
        self.assert_rejected("BINDING_HEADER_METADATA_OR_FORMAT")

    def test_result_mode_nonce_request_sources_and_tools_are_bound(self):
        original = copy.deepcopy(self.fixture.result)
        for key, value in (("Mode", "Execute"), ("BuildNonce", "d" * 32), ("RequestSha256", "0" * 64), ("RequestRoot", "C:\\different"), ("Sources", []), ("Tools", []), ("Bindings", None), ("ExpectedSelfImageSha256", "0" * 64), ("ExecutionNonce", "f" * 32)):
            self.fixture.result = {**original, key: value}
            with self.subTest(key=key): self.assert_rejected()

    def test_false_flags_require_boolean_false_and_true_flags_boolean_true(self):
        original = copy.deepcopy(self.fixture.result)
        true_flags = ("PostGuestGuardPassed", "BuildOnlyCompleted")
        false_flags = ("RequiresExactVmEmergencyOff", "ExecutionRequested", "ExecutionCommandStarted", "AuditPolicyChanged", "ProductionAuthorized", "WfpAttributionProved", "HardDeadlineProved", "PersistentNetworkFailClosedProved", "ProcessIdentityProved", "NormalRunSuccessProved")
        for key in true_flags + false_flags:
            for value in (0, 1, "false", None, not original[key]):
                self.fixture.result = {**original, key: value}
                with self.subTest(key=key, value=value): self.assert_rejected()

    def test_primary_cleanup_and_retry_failures_cannot_be_accepted(self):
        original = copy.deepcopy(self.fixture.result)
        for key, value in (("PrimaryError", "failed"), ("CleanupErrors", ["failed"]), ("CleanupErrors", None), ("AutomaticRetryCount", False), ("AutomaticRetryCount", 1)):
            self.fixture.result = {**original, key: value}
            with self.subTest(key=key): self.assert_rejected()

    def test_command_requires_containment_clean_exit_and_real_pid_metadata(self):
        original = copy.deepcopy(self.fixture.result["Command"])
        for key, value in (("Started", 1), ("ContainmentVerified", 1), ("TimedOut", 0), ("ExitCode", False), ("ExitCode", 29), ("PrimaryError", "failure"), ("CleanupErrors", ["error"]), ("ResidualProcesses", []), ("ProcessId", True), ("CreationFileTime", 0)):
            self.fixture.result["Command"] = {**original, key: value}
            with self.subTest(key=key): self.assert_rejected("COMMAND_CONTAINMENT")

    def test_both_guest_guards_require_exact_vm_admin_zero_nics_and_identity(self):
        for when in ("Before", "After"):
            original = copy.deepcopy(self.fixture.result[when])
            for key, value in (("PhysicalNICs", False), ("PhysicalNICs", 1), ("IsAdministrator", 1), ("ComputerName", "other"), ("Sid", "other"), ("Build", "26100"), ("TimeZone", "UTC"), ("Model", "Host")):
                self.fixture.result[when] = {**original, key: value}
                with self.subTest(when=when, key=key): self.assert_rejected("GUEST_GUARD")
            self.fixture.result[when] = original

    def test_winsock_dependency_before_after_and_persisted_result_identity_are_bound(self):
        original = copy.deepcopy(self.fixture.result)
        changes = [("WinsockAfter", {**original["WinsockAfter"], "Sha256": "0" * 64}), ("WinsockBefore", {**original["WinsockBefore"], "Path": "C:\\else.dll"}),
                   ("ResultFileIdentity", {**original["ResultFileIdentity"], "Path": "C:\\else.json"}), ("ResultFileIdentity", {**original["ResultFileIdentity"], "Bytes": True}), ("ResultFileIdentity", {**original["ResultFileIdentity"], "Sha256": "x"})]
        for key, value in changes:
            self.fixture.result = {**original, key: value}
            with self.subTest(key=key): self.assert_rejected()

    def test_raw_schema_nonce_limits_and_completeness_are_bound(self):
        original = copy.deepcopy(self.fixture.result["RawTextEvidence"])
        for key, value in (("Schema", "other"), ("Complete", 1), ("RequestSha256", "0" * 64), ("OperationNonce", "d" * 32), ("PerFileLimitBytes", True), ("TotalLimitBytes", 2097152), ("TotalCapturedBytes", True), ("Files", [])):
            self.fixture.result["RawTextEvidence"] = {**original, key: value}
            with self.subTest(key=key): self.assert_rejected()

    def test_raw_file_requires_exact_full_untruncated_content_and_hash(self):
        original = copy.deepcopy(self.fixture.result["RawTextEvidence"])
        for key, value in (("State", "Partial"), ("Partial", 0), ("Truncated", True), ("Error", "failed"), ("CapturedBytes", True), ("ObservedBytes", 999), ("ObservedBytesAfter", 999), ("CapturedSha256", "0" * 64), ("ContentBase64", "!"), ("Name", "unexpected.txt")):
            changed = copy.deepcopy(original); changed["Files"][0][key] = value; self.fixture.result["RawTextEvidence"] = changed
            with self.subTest(key=key): self.assert_rejected()

    def test_duplicate_raw_name_and_copied_raw_bytes_are_rejected(self):
        rows = self.fixture.result["RawTextEvidence"]["Files"]
        rows[1] = copy.deepcopy(rows[0]); self.assert_rejected("RAW_NAME_SET")
        self.fixture.capture_raw(); (self.fixture.evidence / "build.stdout.txt").write_bytes(b"changed")
        self.assert_rejected("RAW_CAPTURE_BYTES")

    def test_export_manifest_flags_binding_and_total_are_strict(self):
        original = copy.deepcopy(self.fixture.manifest)
        for key, value in (("Schema", "other"), ("BuildNonce", "e" * 32), ("RequestSha256", "0" * 64), ("CandidateExecuted", 0), ("HostImagesExecuted", True), ("StaticReviewRequired", 1), ("TotalBytes", True), ("TotalBytes", original["TotalBytes"] + 1)):
            self.fixture.manifest = {**original, key: value}
            with self.subTest(key=key): self.assert_rejected()

    def test_export_role_duplicates_extra_artifact_and_wrong_paths_are_rejected(self):
        original_manifest, original_result = copy.deepcopy(self.fixture.manifest), copy.deepcopy(self.fixture.result)
        self.fixture.manifest["Files"][1] = copy.deepcopy(self.fixture.manifest["Files"][0]); self.assert_rejected("EXPORT_ROLE_SET")
        self.fixture.manifest = copy.deepcopy(original_manifest)
        self.fixture.result["Artifacts"] += [self.fixture.result["Artifacts"][0]]; self.assert_rejected("ARTIFACT_COUNT")
        self.fixture.result = copy.deepcopy(original_result)
        self.fixture.manifest["Files"][0]["GuestPath"] += ".different"; self.assert_rejected("EXPORT_ARTIFACT_BINDING")

    def test_export_name_identity_bytes_and_hash_are_bound(self):
        original = copy.deepcopy(self.fixture.manifest)
        for key, value in (("Name", "other.bin"), ("Bytes", True), ("Bytes", original["Files"][0]["Bytes"] + 1), ("Sha256", "0" * 64)):
            self.fixture.manifest = copy.deepcopy(original); self.fixture.manifest["Files"][0][key] = value
            with self.subTest(key=key): self.assert_rejected()
        self.fixture.manifest = original
        (self.fixture.evidence / "writer-pe.bin").write_bytes(b"changed"); self.assert_rejected("EXPORTED_ARTIFACT_BYTES")

    def test_exact_export_set_forbids_extra_files_and_directories(self):
        for path in (self.fixture.evidence / "extra.txt", self.fixture.evidence / "extra-dir" / "row"):
            path.parent.mkdir(exist_ok=True); path.write_bytes(b"x")
            with self.subTest(path=path): self.assert_rejected("EXACT_EXPORT_FILE_SET")
            path.unlink()

    def test_object_is_checked_even_when_all_export_hashes_are_updated(self):
        for raw in (b"not COFF", b"\0" * 512):
            self.fixture.replace_artifact("Object", raw)
            with self.subTest(raw=raw): self.assert_rejected()

    def test_full_writer_coff_structure_is_checked_after_matching_export_rehash(self):
        original = committed_object()
        symbol_pointer, symbol_count = struct.unpack_from("<II", original, 8)
        section_count = struct.unpack_from("<H", original, 2)[0]
        self.assertGreater(symbol_count, 0)
        malformed = []
        raw = bytearray(original)
        raw[symbol_pointer + (symbol_count - 1) * 18 + 17] = 255
        malformed.append(("auxiliary_count_outside_table", bytes(raw)))
        raw = bytearray(original)
        struct.pack_into("<I", raw, symbol_pointer + symbol_count * 18, 3)
        malformed.append(("string_table_shorter_than_header", bytes(raw)))
        for index in range(section_count):
            offset = 20 + index * 40
            relocation_pointer = struct.unpack_from("<I", original, offset + 24)[0]
            relocation_count = struct.unpack_from("<H", original, offset + 32)[0]
            if relocation_count:
                raw = bytearray(original)
                struct.pack_into("<I", raw, relocation_pointer + 4, symbol_count + 1)
                malformed.append(("relocation_symbol_outside_table", bytes(raw)))
                break
        self.assertEqual(len(malformed), 3)
        for label, raw in malformed:
            self.fixture.replace_artifact("Object", raw)
            with self.subTest(label=label):
                self.assert_rejected()

    def test_pe_mitigations_and_fixed_reserve_are_checked_from_exported_bytes(self):
        original = (self.fixture.evidence / "writer-pe.bin").read_bytes()
        for mutate in ("mitigation", "reserve"):
            raw = bytearray(original); offset = struct.unpack_from("<I", raw, 60)[0] + 24
            if mutate == "mitigation": struct.pack_into("<H", raw, offset + 70, 0)
            else: struct.pack_into("<Q", raw, offset + 72, 2097152)
            self.fixture.replace_artifact("Exe", bytes(raw))
            with self.subTest(mutate=mutate): self.assert_rejected()

    def test_required_import_cannot_be_removed_moved_to_wrong_dll_or_ordinal(self):
        target = self.fixture.result["Artifacts"][0]["Path"]
        cases = [writer_imports(target, missing=("ExitProcess",)), writer_imports(target, wrong_origin=("ExitProcess", "advapi32.dll")), writer_imports(target) + "        Ordinal 7\n"]
        for text in cases:
            self.fixture.replace_artifact("Imports", text.encode())
            with self.subTest(text=text[-80:]): self.assert_rejected()

    def test_parent_death_sleep_must_be_retained_and_have_a_kernel_origin(self):
        target = self.fixture.result["Artifacts"][0]["Path"]
        self.assertIn("Sleep", review.compiled.REQUIRED_WRITER_IMPORTS)
        for text in (writer_imports(target, missing=("Sleep",)),
                     writer_imports(target, wrong_origin=("Sleep", "advapi32.dll"))):
            self.fixture.replace_artifact("Imports", text.encode())
            with self.subTest(text=text[-80:]):
                self.assert_rejected("WRITER_REQUIRED_IMPORT_(?:MISSING|WRONG_DLL):Sleep")

    def test_kill_and_sentinel_apis_must_be_present_with_kernel_origins(self):
        target = self.fixture.result["Artifacts"][0]["Path"]
        for name in ("DuplicateHandle", "TerminateProcess", "IsProcessInJob", "CreateEventW", "SetEvent",
                     "GetProcessId", "GetHandleInformation"):
            self.assertIn(name, review.compiled.REQUIRED_WRITER_IMPORTS)
            for text in (writer_imports(target, missing=(name,)),
                         writer_imports(target, wrong_origin=(name, "advapi32.dll"))):
                self.fixture.replace_artifact("Imports", text.encode())
                with self.subTest(name=name, text=text[-80:]):
                    self.assert_rejected("WRITER_REQUIRED_IMPORT_(?:MISSING|WRONG_DLL):" + name)

    def test_network_event_audit_registry_and_winsock_imports_are_forbidden(self):
        target = self.fixture.result["Artifacts"][0]["Path"]
        for name in ("connect", "FwpmNetEventEnum2", "AuditSetSystemPolicy", "RegSetValueExW", "FwpmFilterDeleteByKey0"):
            self.fixture.replace_artifact("Imports", writer_imports(target, extra=(name,)).encode())
            with self.subTest(name=name): self.assert_rejected()

    def test_export_rehash_cannot_admit_extra_link_added_writer_capabilities(self):
        target = self.fixture.result["Artifacts"][0]["Path"]
        for name in ("FwpmCalloutAdd0", "FwpmConnectionPolicyAdd0", "CreateRemoteThread", "OpenServiceW"):
            self.fixture.replace_artifact("Imports", writer_imports(target, extra=(name,)).encode())
            with self.subTest(name=name):
                self.assert_rejected("FORBIDDEN_SYMBOL:" + name)

    def test_import_target_and_exports_parse_are_checked(self):
        target = self.fixture.result["Artifacts"][0]["Path"]
        self.fixture.replace_artifact("Imports", writer_imports(target + ".different").encode()); self.assert_rejected()
        self.fixture.replace_artifact("Imports", writer_imports(target).encode())
        self.fixture.replace_artifact("WinsockExports", b"garbage"); self.assert_rejected()

    def test_stack_missing_nested_midpoint_path_and_excessive_frames_are_rejected(self):
        for obj in (committed_object(edges={**EDGES, "parent_run": ()}), committed_object(frames={"main": 930000})):
            self.fixture.replace_artifact("Object", obj)
            with self.subTest(sha=review.compiled.digest(obj)): self.assert_rejected()

    def test_all_separate_role_stack_roots_require_budget(self):
        for label in ("main", "outer_role", "parent_role", "worker", "sentinel_dispatch", "sentinel_spawn", "control_snapshot", "printer"):
            self.fixture.replace_artifact("Object", committed_object(frames={label: 930000}))
            with self.subTest(root=label):
                self.assert_rejected("COMMITTED_PARENT_DEATH_COMPILED_CHAIN_BUDGET_EXCEEDED")

    def test_sentinel_anchors_cannot_be_missing_or_disconnected_from_main(self):
        for label in ("sentinel_spawn", "sentinel_dispatch"):
            self.fixture.replace_artifact("Object", committed_object(names={**NAMES, label: "?Unrelated@Fake@@"}))
            with self.subTest(label=label, fault="missing"):
                self.assert_rejected("REQUIRED_COMMITTED_PARENT_DEATH_COMPILED_FRAME:" + label)
            edges = {node: tuple(name for name in targets if name != label) for node, targets in EDGES.items()}
            self.fixture.replace_artifact("Object", committed_object(edges=edges))
            with self.subTest(label=label, fault="disconnected"):
                self.assert_rejected("REQUIRED_COMMITTED_PARENT_DEATH_PATH_NOT_REACHABLE:" + label)

    def test_nested_role_and_reader_edges_are_required_despite_global_reachability(self):
        pairs = {(left, right) for path in review.compiled.NESTED_PATHS.values()
                 for left, right in zip(path, path[1:]) if left != "main"}
        for left, right in sorted(pairs):
            edges = {**EDGES, left: tuple(name for name in EDGES[left] if name != right),
                     "main": tuple(sorted(set(EDGES["main"]) | {right}))}
            self.fixture.replace_artifact("Object", committed_object(edges=edges))
            with self.subTest(left=left, right=right):
                self.assert_rejected("NESTED_COMPILED_PATH_NOT_REACHABLE|EXACT_NEW_ROLE_COMPILED_PATH_REQUIRED")

    def test_worker_stack_root_cannot_be_a_disconnected_compiled_copy(self):
        edges = {label: tuple(name for name in targets if name != "worker")
                 for label, targets in EDGES.items()}
        self.fixture.replace_artifact("Object", committed_object(edges=edges))
        self.assert_rejected("REQUIRED_COMMITTED_PARENT_DEATH_PATH_NOT_REACHABLE:worker")

    def test_parent_death_compiled_anchors_cannot_be_replaced_by_legacy_worker_exit(self):
        legacy = {
            "worker": "?CommittedWorker@Fake@@", "observe": "?ObserveCommitted@Fake@@",
            "reader_run": "??$RunObserved@UCommittedPayload@Fake@@UCommittedObserverHook@Fake@@",
        }
        for label, name in legacy.items():
            self.fixture.replace_artifact("Object", committed_object(names={**NAMES, label: name}))
            with self.subTest(label=label):
                self.assert_rejected("REQUIRED_COMMITTED_PARENT_DEATH_COMPILED_FRAME:" + label)

    def test_deadline_compiled_anchors_cannot_be_substituted_for_parent_death(self):
        legacy = {
            "worker": "?DeadlineWorker@Fake@@", "observe": "?ObserveDeadline@Fake@@",
            "reader_run": "??$RunObserved@UDeadlinePayload@Fake@@UDeadlineObserverHook@Fake@@",
        }
        for label, name in legacy.items():
            self.fixture.replace_artifact("Object", committed_object(names={**NAMES, label: name}))
            with self.subTest(label=label):
                self.assert_rejected("REQUIRED_COMMITTED_PARENT_DEATH_COMPILED_FRAME:" + label)

    def test_supervisor_death_anchors_cannot_substitute_for_parent_roles(self):
        legacy = {
            "worker": "?SupervisorDeathWorker@Fake@@",
            "observe": "?ObserveSupervisorDeath@Fake@@",
            "reader_run": "??$RunObserved@USupervisorDeathPayload@Fake@@USupervisorDeathObserverHook@Fake@@",
        }
        for label, name in legacy.items():
            self.fixture.replace_artifact("Object", committed_object(names={**NAMES, label: name}))
            with self.subTest(label=label):
                self.assert_rejected("REQUIRED_COMMITTED_PARENT_DEATH_COMPILED_FRAME:" + label)

    def test_json_and_file_bounds_and_base64_canonical_form_are_enforced(self):
        for raw in (b"", b"[]", b"x" * 4194305):
            with self.subTest(raw=raw[:10]), self.assertRaises(ValueError): review.load_json(raw)
        for value in ("YQ===", " YQ==", "YQ==\n", "AB=="):
            with self.subTest(value=value), self.assertRaises(ValueError): review.decoded_base64(value, 4)
        self.assertEqual(review.decoded_base64("", 0), b"")
        (self.fixture.evidence / "build.stdout.txt").write_bytes(b"x" * 262145); self.assert_rejected()

    def test_path_parser_rejects_escape_devices_streams_and_command_characters(self):
        for value in (r"D:\file", r"C:\x\..\file", "C:\\x\\file ", r"C:\x\file:stream", r"C:\x\file%PATH%", r"C:\x\file&cmd", "C:/file", r"\\server\share\file", "C:\\x\x00file"):
            with self.subTest(value=value), self.assertRaises(ValueError): review.windows_path(value)

    def test_main_writes_receipt_once_without_native_or_guest_tooling(self):
        argv = ["review", "--operation", str(self.fixture.operation_path), "--result", str(self.fixture.result_path), "--evidence", str(self.fixture.evidence), "--request", str(self.fixture.request_path), "--receipt", str(self.fixture.receipt_path)]
        with patch("sys.argv", argv), contextlib.redirect_stdout(io.StringIO()): review.main()
        written = review.load_json(self.fixture.receipt_path.read_bytes())
        self.assertEqual(written, self.fixture.verify())
        with patch("sys.argv", argv), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(FileExistsError): review.main()

    def test_main_and_reviewer_have_no_execution_or_vm_dependencies(self):
        text = (review.ROOT / "a750p0_committed_parent_death_guest_artifact_review.py").read_text()
        for token in ("subprocess", "os.system", "ctypes", "Start-VM", "Invoke-Command", "LoadLibrary"):
            self.assertNotIn(token, text)


if __name__ == "__main__":
    unittest.main()
