"""Temporary files and fabricated COFF/PE only; no native or Guest execution."""
from __future__ import annotations

import base64
import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import a750p0_tcp_tuple_guest_artifact_review as review
from test_a750p0_tcp_tuple_compile_review import compiled_fixture, imports
from test_a750p0_diagnostic_coff_review import coff
from test_a750p0_diagnostic_v4_compile_review import fabricated_pe
from test_a750p0_v3_link_review import fabricated_exports


def identity(path, data, role, kind="BuildArtifact"):
    return {"Path": path, "Bytes": len(data), "Sha256": review.compiled.digest(data), "Role": role, "Kind": kind}


class BuildFixture:
    def __init__(self, parent, mode="ToolsBuildOnly", tools=None):
        self.root = parent / ("tools" if mode == "ToolsBuildOnly" else "writer")
        self.root.mkdir()
        self.mode = mode
        self.nonce = ("1" if tools is None else "2") * 32
        self.package = self.root / "package"
        self.package.mkdir()
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.operation_path, self.result_path = self.root / "operation.json", self.root / "result.json"
        self.request_path = self.package / "request.json"
        self.receipt_path = self.root / "review.json"
        self.tools = tools
        inputs = review.compiled.verify_inputs()
        production = {name: data for name, data in inputs.items() if name not in review.compiled.FIXTURES.values()}
        sources = [{"Name": name, "Bytes": len(production[name]), "Sha256": review.compiled.digest(production[name])} for name in review.SOURCES]
        bindings = [] if tools is None else copy.deepcopy(tools.result["ToolBindings"])
        header = None if tools is None else review.binding_bytes(bindings)
        self.request = {"Schema": review.REQUEST_SCHEMA, "BuildNonce": self.nonce,
                        "ApprovalReference": "fabricated_test_only", "Sources": sources,
                        "Tools": bindings, "Bindings": None if header is None else {"Bytes": len(header), "Sha256": review.compiled.digest(header)}}
        request_raw = review.compiled.canonical(self.request)
        package = {**production,
                   "A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1": (review.ROOT / "wfp_lab/A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1").read_bytes(),
                   "A750P0-DIAGNOSTIC-GUEST-BUILD.ps1": (review.ROOT / "wfp_lab/A750P0-DIAGNOSTIC-GUEST-BUILD.ps1").read_bytes(), "request.json": request_raw}
        if header is not None:
            package[review.compiled.BINDINGS] = header
        for name, data in package.items():
            path = self.package / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.operation = {"schema": review.OPERATION_SCHEMA, "mode": mode, "build_nonce": self.nonce,
                          "vm_id": "4fd64c9b-5e10-401a-a834-d3996200e315", "request_sha256": review.compiled.digest(request_raw),
                          "input_root": "C:\\CDKTemp\\CNG-Diagnostic-Continuation-" + "a" * 32 + "\\tcp-tuple-v1-input-" + self.nonce,
                          "guest_request_root": review.GUEST_LOCAL + "\\CNG-A750P0-TcpTuple-Diagnostic-V1-Package-" + self.nonce,
                          "guest_driver_sha256": review.compiled.digest(package["A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1"]),
                          "library_sha256": review.LIBRARY_SHA256, "source_file_count": 19, "package_file_count": len(package),
                          "source_manifest_sha256": review.compiled.digest(review.compiled.canonical(review.compiled.manifest(production))),
                          "files": [{"name": name, "bytes": len(data), "sha256": review.compiled.digest(data)} for name, data in sorted(package.items())]}
        guest_root = review.GUEST_LOCAL + ("\\CNG-A750P0-Diagnostic-Preparation-" if tools is None else "\\CNG-A750P0-TcpTuple-Diagnostic-V1-Build-") + self.nonce
        facts = {"Manufacturer": "Microsoft Corporation", "Model": "Virtual Machine", "ComputerName": "DESKTOP-PKUS0NG", "Build": "26300",
                 "Sid": review.SID, "TimeZone": "China Standard Time", "PhysicalNICs": 0, "IsAdministrator": True,
                 "Utc": "2026-11-05T01:02:03.0000000Z", "LocalTime": "2026-11-05T09:02:03.0000000+08:00"}
        self.result = {"Schema": review.RESULT_SCHEMA, "Mode": mode, "BuildNonce": self.nonce,
                       "RequestSha256": self.operation["request_sha256"], "RequestRoot": self.operation["guest_request_root"],
                       "ApprovalReference": self.request["ApprovalReference"], "EvidenceDirectory": guest_root, "ExecutionNonce": "",
                       "Classification": "TOOLS_BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW" if tools is None else "BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW",
                       "PostGuestGuardPassed": True, "ToolsBuildOnlyCompleted": tools is None, "BuildOnlyCompleted": tools is not None,
                       "RequiresExactVmEmergencyOff": False, "ExecutionRequested": False, "ExecutionCommandStarted": False,
                       "AuditPolicyChanged": False, "ProductionAuthorized": False, "WfpAttributionProved": False, "HardDeadlineProved": False,
                       "PrimaryError": None, "CleanupErrors": [], "AutomaticRetryCount": 0, "ToolExecutionCount": 0, "Sources": sources,
                       "Command": {"Started": True, "ContainmentVerified": True, "TimedOut": False, "ExitCode": 0, "PrimaryError": None,
                                   "CleanupErrors": [], "ResidualProcesses": None, "ProcessId": 123, "CreationFileTime": 134382706448920792},
                       "Before": facts, "After": copy.deepcopy(facts),
                       "Utc": "2026-11-05T01:02:03.0000000Z", "Toolchain": [],
                       "WinsockBefore": identity(r"C:\Windows\System32\ws2_32.dll", b"fabricated_dll", "Winsock", "Dependency"),
                       "WinsockAfter": identity(r"C:\Windows\System32\ws2_32.dll", b"fabricated_dll", "Winsock", "Dependency"),
                       "ResultFileIdentity": identity(guest_root + "\\result.json", b"reported_guest_result_bytes", "PersistedResult", "Evidence"),
                       "ToolPreparationNonce": self.nonce if tools is None else tools.nonce,
                       "ToolPreparationResultIdentity": None if tools is None else {**tools.result["ResultFileIdentity"], "Role": "ToolPreparationResult"},
                       "ToolBindings": [], "GeneratedBindings": None}
        for role, path in review.TOOLCHAIN_PATHS.items():
            self.result["Toolchain"].append({**identity(path, b"fabricated toolchain", role, "Toolchain"), "FileVersion": "fabricated"})
        for role in review.SDK_ROLES:
            self.result["Toolchain"].append(identity(review.SDK_ROOT + "\\" + role, b"fabricated SDK", role, "WindowsSdk"))
        file_map = review.TOOL_FILES if tools is None else review.WRITER_FILES
        payloads = {"WinsockExports": fabricated_exports().encode()}
        self.queries = []
        if tools is None:
            tool_rows = []
            for i, role in enumerate(("Target", "NonTarget")):
                image = bytearray(fabricated_pe())
                image[-1] = i
                payloads[role + "Exe"], payloads[role + "Object"] = bytes(image), coff()
                guest_path = guest_root + "\\" + file_map[role + "Exe"][1]
                payloads[role + "Imports"] = imports(guest_path, "probe").encode()
                appid = ("\\device\\harddiskvolume3" + guest_path[2:].lower() + "\0").encode("utf-16-le")
                tool_rows.append({"Role": role, "Path": guest_path, "Bytes": len(image), "Sha256": review.compiled.digest(bytes(image)),
                                  "AppIdBytes": len(appid), "AppIdSha256": review.compiled.digest(appid)})
                self.queries.append({"Role": role, "ApiStatus": 0, "Bytes": len(appid), "Sha256": review.compiled.digest(appid),
                                     "Hex": appid.hex().upper(), "ContentBase64": base64.b64encode(appid).decode()})
            self.result["ToolBindings"] = tool_rows
            header = review.binding_bytes(tool_rows)
            self.result["GeneratedBindings"] = {"Path": guest_root + "\\" + review.compiled.BINDINGS, "Bytes": len(header),
                                                "Sha256": review.compiled.digest(header), "ContentBase64": base64.b64encode(header).decode()}
        else:
            payloads.update({"Exe": fabricated_pe(), "Object": compiled_fixture(),
                             "Imports": imports(guest_root + "\\" + file_map["Exe"][1], "writer").encode()})
            self.queries = copy.deepcopy(tools.result["AppIdQueries"])
        self.result["AppIdQueries"] = self.queries
        artifacts, exported = [], []
        for role, (name, relative) in file_map.items():
            data = payloads[role]
            (self.evidence / name).write_bytes(data)
            path = guest_root + "\\" + relative
            artifacts.append(identity(path, data, role))
            exported.append({"Role": role, "Name": name, "GuestPath": path, "Bytes": len(data), "Sha256": review.compiled.digest(data)})
        self.result["Artifacts"] = artifacts
        self.manifest = {"Schema": review.EXPORT_SCHEMA, "BuildNonce": self.nonce, "RequestSha256": self.operation["request_sha256"],
                         "Files": exported, "TotalBytes": sum(len(x) for x in payloads.values()),
                         "CandidateExecuted": False, "HostImagesExecuted": False, "StaticReviewRequired": True}
        for name, data in (("build.stdout.txt", b"fabricated compilation\n"), ("build.stderr.txt", b"")):
            (self.evidence / name).write_bytes(data)
        self.capture_raw()
        self.flush()

    def capture_raw(self):
        names = sorted(p.name for p in self.evidence.iterdir() if p.suffix == ".txt")
        rows = []
        for name in names:
            raw = (self.evidence / name).read_bytes()
            rows.append({"Name": name, "State": "Captured", "ObservedBytes": len(raw), "ObservedBytesAfter": len(raw),
                         "CapturedBytes": len(raw), "CapturedSha256": review.compiled.digest(raw), "ContentBase64": base64.b64encode(raw).decode(),
                         "Partial": False, "Truncated": False, "Error": None})
        self.result["RawTextEvidence"] = {"Schema": "CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_INLINE_TEXT_V1", "Complete": True,
                                          "RequestSha256": self.operation["request_sha256"], "OperationNonce": self.nonce,
                                          "PerFileLimitBytes": 262144, "TotalLimitBytes": len(names) * 262144,
                                          "TotalCapturedBytes": sum(row["CapturedBytes"] for row in rows), "Files": rows}

    def replace_artifact(self, role, data):
        exported = next(row for row in self.manifest["Files"] if row["Role"] == role)
        artifact = next(row for row in self.result["Artifacts"] if row["Role"] == role)
        (self.evidence / exported["Name"]).write_bytes(data)
        for row in (exported, artifact):
            row.update(Bytes=len(data), Sha256=review.compiled.digest(data))
        self.manifest["TotalBytes"] = sum(row["Bytes"] for row in self.manifest["Files"])
        self.capture_raw()

    def flush(self):
        for path, value in ((self.operation_path, self.operation), (self.result_path, self.result), (self.evidence / "export-manifest.json", self.manifest)):
            path.write_bytes(review.compiled.canonical(value))

    def verify(self):
        return review.verify(self.operation_path, self.result_path, self.evidence, self.request_path,
                             tools_receipt_path=None if self.tools is None else self.tools.receipt_path)

    def save_receipt(self):
        report = self.verify()
        self.receipt_path.write_bytes(review.compiled.canonical(report))
        return report


class TcpTupleGuestArtifactTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cng-tcp_tuple-guest-data-only-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.tools = BuildFixture(self.root)

    def writer(self):
        self.tools.save_receipt()
        return BuildFixture(self.root, "BuildOnly", self.tools)

    def test_tools_complete_review_is_deterministic_and_does_not_claim_execution(self):
        report = self.tools.verify()
        self.assertEqual(report, self.tools.verify())
        self.assertEqual(report["schema"], review.SCHEMA)
        self.assertEqual(len(report["images"]), 2)
        self.assertTrue(report["imports_passed"])
        self.assertFalse(report["fixed_stack_frames_passed"])
        self.assertFalse(report["persisted_guest_result_bytes_read_by_reviewer"])
        self.assertFalse(report["guest_api_observations_independently_requeried"])
        self.assertFalse(report["candidate_executed"])
        self.assertFalse(report["production_authorized"])
        self.assertEqual(report["exact_build_result_sha256"], self.tools.result["ResultFileIdentity"]["Sha256"])

    def test_writer_rechecks_tools_then_reviews_actual_new_stack(self):
        writer = self.writer()
        report = writer.verify()
        self.assertEqual(report["mode"], "BuildOnly")
        self.assertTrue(report["fixed_stack_frames_passed"])
        self.assertEqual(report["fixed_stack_review"]["pe_stack_reserve_bytes"], 1048576)
        self.assertFalse(report["fixed_stack_review"]["images_executed"])
        self.assertEqual(report["tool_preparation_nonce"], self.tools.nonce)
        self.assertEqual(report["exact_exe_sha256"], review.compiled.digest((writer.evidence / "writer-pe.bin").read_bytes()))

    def test_duplicate_json_key_is_rejected(self):
        raw = self.tools.operation_path.read_bytes()
        self.tools.operation_path.write_bytes(b'{"schema":"x",' + raw[1:])
        with self.assertRaisesRegex(ValueError, "DUPLICATE_JSON_KEY"):
            self.tools.verify()

    def test_unknown_operation_field_and_wrong_vm_are_rejected(self):
        for changed in ({**self.tools.operation, "unexpected": 1}, {**self.tools.operation, "vm_id": "another"}):
            self.tools.operation_path.write_bytes(review.compiled.canonical(changed))
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.tools.verify()

    def test_wrong_source_manifest_or_source_bytes_are_rejected(self):
        path = self.tools.package / review.SOURCES[0]
        path.write_bytes(path.read_bytes() + b"// edited\n")
        with self.assertRaisesRegex(ValueError, "PACKAGE_BYTES"):
            self.tools.verify()

    def test_request_hash_changed_is_rejected(self):
        self.tools.request_path.write_bytes(self.tools.request_path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "REQUEST_BINDING"):
            self.tools.verify()

    def test_extra_package_file_is_rejected(self):
        (self.tools.package / "extra.txt").write_bytes(b"x")
        with self.assertRaisesRegex(ValueError, "EXACT_PACKAGE_FILE_SET"):
            self.tools.verify()

    def test_source_manifest_digest_or_package_rows_cannot_be_substituted(self):
        for key, value in (("source_manifest_sha256", "0" * 64), ("files", self.tools.operation["files"] * 2), ("source_file_count", True)):
            original = self.tools.operation[key]
            self.tools.operation[key] = value
            self.tools.flush()
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.tools.verify()
            self.tools.operation[key] = original

    def test_wrong_result_mode_nonce_or_request_identity_is_rejected(self):
        for key, value in (("Mode", "Execute"), ("BuildNonce", "3" * 32), ("RequestSha256", "0" * 64), ("Sources", [])):
            original = self.tools.result[key]
            self.tools.result[key] = value
            self.tools.flush()
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.tools.verify()
            self.tools.result[key] = original

    def test_false_or_integer_containment_and_started_flags_are_rejected(self):
        for key, value in (("Started", False), ("ContainmentVerified", 1), ("TimedOut", True), ("ExitCode", True), ("CleanupErrors", ["error"])):
            command = self.tools.result["Command"]
            original = command[key]
            command[key] = value
            self.tools.flush()
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "COMMAND_CONTAINMENT"):
                self.tools.verify()
            command[key] = original

    def test_post_guard_or_error_or_execution_flag_is_rejected(self):
        for key, value in (("PostGuestGuardPassed", 1), ("PrimaryError", "error"), ("CleanupErrors", ["error"]),
                           ("ToolExecutionCount", True), ("ExecutionCommandStarted", True), ("AuditPolicyChanged", True)):
            original = self.tools.result[key]
            self.tools.result[key] = value
            self.tools.flush()
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.tools.verify()
            self.tools.result[key] = original

    def test_exact_guest_before_and_after_guards_are_required(self):
        for outer, key, value in (("Before", "PhysicalNICs", 1), ("After", "Sid", "other"), ("After", "IsAdministrator", 1)):
            original = self.tools.result[outer][key]
            self.tools.result[outer][key] = value
            self.tools.flush()
            with self.subTest(outer=outer, key=key), self.assertRaisesRegex(ValueError, "GUEST_GUARD"):
                self.tools.verify()
            self.tools.result[outer][key] = original

    def test_winsock_change_or_wrong_result_path_is_rejected(self):
        self.tools.result["WinsockAfter"]["Sha256"] = "0" * 64
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "WINSOCK_UNCHANGED"):
            self.tools.verify()

    def test_raw_duplicate_missing_and_truncated_capture_are_rejected(self):
        raw = self.tools.result["RawTextEvidence"]
        original = copy.deepcopy(raw)
        for change in (lambda r: r["Files"].__setitem__(1, r["Files"][0]),
                       lambda r: r["Files"].pop(), lambda r: r["Files"][0].update(Truncated=True),
                       lambda r: r["Files"][0].update(ObservedBytesAfter=99)):
            raw = copy.deepcopy(original)
            change(raw)
            self.tools.result["RawTextEvidence"] = raw
            self.tools.flush()
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.tools.verify()

    def test_raw_base64_must_equal_exact_exported_file(self):
        row = self.tools.result["RawTextEvidence"]["Files"][0]
        row["ContentBase64"] = base64.b64encode(b"other bytes").decode()
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "RAW_CAPTURE_BYTES"):
            self.tools.verify()

    def test_duplicate_artifact_or_export_roles_are_rejected(self):
        original = copy.deepcopy(self.tools.result["Artifacts"])
        self.tools.result["Artifacts"][1] = self.tools.result["Artifacts"][0]
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "ARTIFACT_ROLE_SET"):
            self.tools.verify()
        self.tools.result["Artifacts"] = original
        self.tools.manifest["Files"][1] = self.tools.manifest["Files"][0]
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "EXPORT_ROLE_SET"):
            self.tools.verify()

    def test_export_hash_path_total_and_extraneous_file_are_rejected(self):
        self.tools.manifest["Files"][0]["GuestPath"] += ".other"
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "EXPORT_ARTIFACT_BINDING"):
            self.tools.verify()

    def test_exact_export_file_set_rejects_unowned_extra(self):
        (self.tools.evidence / "unexpected.bin").write_bytes(b"x")
        with self.assertRaisesRegex(ValueError, "EXACT_EXPORT_FILE_SET"):
            self.tools.verify()

    def test_exported_binary_hash_change_is_rejected(self):
        (self.tools.evidence / "target-pe.bin").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "EXPORTED_ARTIFACT_BYTES"):
            self.tools.verify()

    def test_actual_probe_coff_forbidden_symbol_is_rejected_after_valid_hashes(self):
        self.tools.replace_artifact("TargetObject", coff([{"name": "__imp_FwpmEngineOpen0"}]))
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "FORBIDDEN_SYMBOL"):
            self.tools.verify()

    def test_actual_probe_import_forbidden_api_is_rejected_after_valid_hashes(self):
        row = next(row for row in self.tools.result["Artifacts"] if row["Role"] == "TargetExe")
        self.tools.replace_artifact("TargetImports", imports(row["Path"], "probe", extra=("CreateProcessW",)).encode())
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "FORBIDDEN"):
            self.tools.verify()

    def test_import_header_must_name_exact_guest_image(self):
        self.tools.replace_artifact("TargetImports", imports(r"C:\wrong\CNG-TcpTupleProbe-Diagnostic-V1-Target.exe", "probe").encode())
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "EXACT_OUTPUT_PATH"):
            self.tools.verify()

    def test_appid_api_status_hex_bytes_and_wrong_source_path_are_rejected(self):
        for key, value in (("ApiStatus", 5), ("Hex", "00"), ("ContentBase64", "AAA=")):
            query = self.tools.result["AppIdQueries"][0]
            original = query[key]
            query[key] = value
            self.tools.flush()
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.tools.verify()
            query[key] = original

    def test_binding_header_cannot_include_extra_cpp(self):
        generated = self.tools.result["GeneratedBindings"]
        raw = base64.b64decode(generated["ContentBase64"]) + b"#include <evil>\r\n"
        generated.update(Bytes=len(raw), Sha256=review.compiled.digest(raw), ContentBase64=base64.b64encode(raw).decode())
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "GENERATED_BINDING_BYTES"):
            self.tools.verify()

    def test_appid_wrong_image_path_is_rejected_even_after_rehashing_all_metadata(self):
        tool = self.tools.result["ToolBindings"][0]
        raw = ("\\device\\harddiskvolume3" + tool["Path"][2:].lower().replace("-target.exe", "-someoneelse.exe") + "\0").encode("utf-16-le")
        tool.update(AppIdBytes=len(raw), AppIdSha256=review.compiled.digest(raw))
        self.tools.result["AppIdQueries"][0].update(Bytes=len(raw), Sha256=review.compiled.digest(raw),
                                                  Hex=raw.hex().upper(), ContentBase64=base64.b64encode(raw).decode())
        header = review.binding_bytes(self.tools.result["ToolBindings"])
        self.tools.result["GeneratedBindings"].update(Bytes=len(header), Sha256=review.compiled.digest(header),
                                                      ContentBase64=base64.b64encode(header).decode())
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "APPID_PATH_CORRESPONDENCE"):
            self.tools.verify()

    def test_appid_embedded_nul_or_nonzero_status_never_becomes_a_binding(self):
        for text in ("\\device\\harddiskvolume3\\unrelated.exe\0", "\\device\\harddiskvolume3\0extra\0"):
            raw = text.encode("utf-16-le")
            tool = self.tools.result["ToolBindings"][0]
            query = self.tools.result["AppIdQueries"][0]
            tool.update(AppIdBytes=len(raw), AppIdSha256=review.compiled.digest(raw))
            query.update(Bytes=len(raw), Sha256=review.compiled.digest(raw), Hex=raw.hex().upper(), ContentBase64=base64.b64encode(raw).decode())
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "APPID_PATH_CORRESPONDENCE"):
                review.appids(self.tools.result["AppIdQueries"], self.tools.result["ToolBindings"])

    def test_persisted_result_claim_is_kept_separate_from_host_return_hash(self):
        report = self.tools.verify()
        self.assertNotEqual(report["host_return_sha256"], report["exact_build_result_sha256"])
        self.tools.result["ResultFileIdentity"]["Path"] += ".wrong"
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "FILE_IDENTITY_VALUE"):
            self.tools.verify()

    def test_writer_requires_tools_receipt(self):
        writer = self.writer()
        with self.assertRaisesRegex(ValueError, "TOOLS_RECEIPT_REQUIRED"):
            review.verify(writer.operation_path, writer.result_path, writer.evidence, writer.request_path)

    def test_writer_receipt_is_recomputed_instead_of_trusting_pass_fields(self):
        writer = self.writer()
        receipt = review.load_json(self.tools.receipt_path.read_bytes())
        receipt["imports_passed"] = False
        self.tools.receipt_path.write_bytes(review.compiled.canonical(receipt))
        with self.assertRaisesRegex(ValueError, "TOOLS_RECEIPT_RECOMPUTATION"):
            writer.verify()

    def test_writer_rechecks_original_tool_binary_even_with_old_pass_receipt(self):
        writer = self.writer()
        (self.tools.evidence / "target-object.bin").write_bytes(b"bad original")
        with self.assertRaisesRegex(ValueError, "EXPORTED_ARTIFACT_BYTES"):
            writer.verify()

    def test_writer_matches_exact_tool_preparation_result_identity(self):
        writer = self.writer()
        writer.result["ToolPreparationResultIdentity"]["Sha256"] = "0" * 64
        writer.flush()
        with self.assertRaisesRegex(ValueError, "TOOL_PREPARATION_RESULT_IDENTITY"):
            writer.verify()

    def test_writer_stack_overflow_is_rejected_after_unchanged_import_checks(self):
        writer = self.writer()
        writer.replace_artifact("Object", compiled_fixture(frames={"main": 800000, "pipeline": 200000}))
        writer.flush()
        with self.assertRaisesRegex(ValueError, "BUDGET_EXCEEDED"):
            writer.verify()

    def test_writer_cannot_present_legacy_v4_symbols_as_tcp_tuple_stack_evidence(self):
        from test_a750p0_diagnostic_v4_stack_review import fixture
        writer = self.writer()
        writer.replace_artifact("Object", fixture()[0])
        writer.flush()
        with self.assertRaisesRegex(ValueError, "REQUIRED_TCP_TUPLE_COMPILED_FRAME"):
            writer.verify()

    def test_symlink_in_package_or_evidence_is_rejected(self):
        path = self.tools.evidence / "target-object.bin"
        target = self.root / "external.bin"
        target.write_bytes(path.read_bytes())
        path.unlink()
        try:
            path.symlink_to(target)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaisesRegex(ValueError, "REPARSE"):
            self.tools.verify()
        self.assertTrue(target.exists())

    def test_windows_paths_reject_injection_escape_and_noncanonical_forms(self):
        for path in (r"C:\a\..\b", r"C:\a\b ", r"C:\a\evil.exe:stream", r"C:\a\bad%PATH%", r"C:\a\bad\"x", "C:/a/b", r"\\host\share\a"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                review.windows_path(path)

    def test_base64_and_json_bounds_reject_unbounded_input(self):
        for value in ("a" * 100, "AA==\n", "%%%="):
            with self.subTest(value=value), self.assertRaises(ValueError):
                review.decoded_base64(value, 3)
        with self.assertRaisesRegex(ValueError, "JSON_BOUND"):
            review.load_json(b" " * 33, 32)

    def test_cli_creates_receipt_once_and_never_overwrites_existing_file(self):
        destination = self.root / "receipt.json"
        arguments = ["tcp_tuple-review", "--operation", str(self.tools.operation_path), "--result", str(self.tools.result_path),
                     "--evidence", str(self.tools.evidence), "--request", str(self.tools.request_path), "--receipt", str(destination)]
        with patch("sys.argv", arguments), contextlib.redirect_stdout(io.StringIO()) as output:
            review.main()
        self.assertEqual(review.load_json(destination.read_bytes()), json.loads(output.getvalue()))
        previous = destination.read_bytes()
        with patch("sys.argv", arguments), self.assertRaises(FileExistsError):
            review.main()
        self.assertEqual(destination.read_bytes(), previous)

    def test_closed_result_command_raw_and_toolchain_reject_unknown_fields(self):
        for label, value in (("result", self.tools.result), ("command", self.tools.result["Command"]),
                             ("raw", self.tools.result["RawTextEvidence"]),
                             ("raw_file", self.tools.result["RawTextEvidence"]["Files"][0]),
                             ("toolchain", self.tools.result["Toolchain"][0])):
            value["UnreviewedSelector"] = "never invoke"
            self.tools.flush()
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "SHAPE"):
                self.tools.verify()
            del value["UnreviewedSelector"]

    def test_actual_probe_missing_bind_import_rejected_after_rehash(self):
        row = next(row for row in self.tools.result["Artifacts"] if row["Role"] == "TargetExe")
        data = imports(row["Path"], "probe").replace(" bind\n", " unrelated\n").encode()
        self.tools.replace_artifact("TargetImports", data); self.tools.flush()
        with self.assertRaisesRegex(ValueError, "PROBE_REQUIRED_IMPORT_MISSING:bind"):
            self.tools.verify()

    def test_actual_probe_malformed_object_rejected_after_rehash(self):
        for raw in (coff()[:-1], b"MZ" + coff(), b"\0\0\xff\xff" + coff()):
            self.tools.replace_artifact("TargetObject", raw); self.tools.flush()
            with self.subTest(raw=raw[:20]), self.assertRaises(ValueError):
                self.tools.verify()

    def test_legacy_frozen_dependency_and_generated_request_bindings_must_match_bytes(self):
        name = review.compiled.v4.CANDIDATE
        path = self.tools.package / name
        path.write_bytes(path.read_bytes() + b"// dependency mutation\n")
        with self.assertRaisesRegex(ValueError, "PACKAGE_BYTES"):
            self.tools.verify()

    def test_wrong_toolchain_path_dll_export_origin_and_nonfinite_json_reject(self):
        row = self.tools.result["Toolchain"][1]
        original = row["Path"]; row["Path"] = original.replace("14.44.35207", "14.44.00000")
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "FILE_IDENTITY_VALUE"):
            self.tools.verify()
        row["Path"] = original
        with self.assertRaisesRegex(ValueError, "NONFINITE_JSON"):
            review.load_json(b'{"x":NaN}')

    def test_actual_cmd_windows_spelling_passes_without_rewriting_result_bytes(self):
        row = next(row for row in self.tools.result["Toolchain"] if row["Role"] == "Cmd")
        row["Path"] = r"C:\WINDOWS\System32\cmd.exe"
        self.tools.flush()
        original_bytes = self.tools.result_path.read_bytes()
        original_result = copy.deepcopy(self.tools.result)
        report = self.tools.verify()
        self.assertTrue(report["imports_passed"])
        self.assertEqual(report["host_return_sha256"], review.compiled.digest(original_bytes))
        self.assertEqual(self.tools.result_path.read_bytes(), original_bytes)
        self.assertEqual(self.tools.result, original_result)
        self.assertEqual(review.load_json(original_bytes)["Toolchain"][4]["Path"], row["Path"])

    def test_only_fixed_cmd_path_accepts_canonical_ascii_case_variants(self):
        rows = self.tools.result["Toolchain"]
        row = next(row for row in rows if row["Role"] == "Cmd")
        for path in (r"C:\Windows\System32\cmd.exe", r"C:\WINDOWS\System32\cmd.exe",
                     r"C:\windows\system32\cmd.exe", r"C:\wInDoWs\SyStEm32\CmD.ExE"):
            row["Path"] = path
            previous = copy.deepcopy(rows)
            with self.subTest(path=path):
                review.toolchain(rows)
                self.assertEqual(rows, previous)

    def test_cmd_case_exception_rejects_other_locations_and_path_alias_forms(self):
        rows = self.tools.result["Toolchain"]
        row = next(row for row in rows if row["Role"] == "Cmd")
        for path in (r"D:\Windows\System32\cmd.exe", r"c:\Windows\System32\cmd.exe",
                     "cmd.exe", r"C:\Windows\SysWOW64\cmd.exe", r"C:\Windows\System32\cmd2.exe",
                     r"C:\Windows\System32\cmd.exe.bak", r"C:\WINNT\System32\cmd.exe",
                     r"C:\WINDOW~1\System32\cmd.exe", r"C:\Windows\System32\..\System32\cmd.exe",
                     r"C:\Windows\System32\.\cmd.exe", "C:/Windows/System32/cmd.exe",
                     r"\\host\share\Windows\System32\cmd.exe", r"\\?\C:\Windows\System32\cmd.exe",
                     r"C:\Windows\System32\cmd.exe:stream", r"C:\Windows\System32\cmd.exe ",
                     "C:\\W\u0130NDOWS\\System32\\cmd.exe", None, 1):
            row["Path"] = path
            with self.subTest(path=path), self.assertRaises(ValueError):
                review.toolchain(rows)

    def test_cmd_case_exception_retains_identity_shape_values_and_version_checks(self):
        original = self.tools.result["Toolchain"]
        for changes in ({"Role": "Compiler"}, {"Kind": "Dependency"}, {"Bytes": 0}, {"Bytes": True},
                        {"Bytes": 33554433}, {"Sha256": "a" * 64}, {"Sha256": "A" * 63},
                        {"Sha256": None}, {"FileVersion": True}, {"FileVersion": "x" * 257},
                        {"UnreviewedSelector": "ignored.exe"}):
            rows = copy.deepcopy(original)
            row = next(row for row in rows if row["Role"] == "Cmd")
            row.update({"Path": r"C:\WINDOWS\System32\cmd.exe", **changes})
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                review.toolchain(rows)

    def test_non_cmd_toolchain_and_sdk_paths_keep_exact_case(self):
        original = self.tools.result["Toolchain"]
        for index, row in enumerate(original):
            if row["Role"] == "Cmd":
                continue
            rows = copy.deepcopy(original)
            rows[index]["Path"] = row["Path"].replace("Program Files", "PROGRAM FILES")
            self.assertNotEqual(rows[index]["Path"], row["Path"])
            with self.subTest(role=row["Role"]), self.assertRaisesRegex(ValueError, "FILE_IDENTITY_VALUE"):
                review.toolchain(rows)

    def test_cmd_case_exception_keeps_toolchain_order_and_global_path_identity_strict(self):
        rows = copy.deepcopy(self.tools.result["Toolchain"])
        rows[3], rows[4] = rows[4], rows[3]
        with self.assertRaises(ValueError):
            review.toolchain(rows)
        row = identity(r"C:\WINDOWS\System32\cmd.exe", b"reported bytes", "Cmd", "Toolchain")
        with self.assertRaisesRegex(ValueError, "FILE_IDENTITY_VALUE"):
            review.file_identity(row, review.TOOLCHAIN_PATHS["Cmd"], role="Cmd", kind="Toolchain")

    def test_new_tool_paths_satisfy_unchanged_frozen_nonce_directory_contract(self):
        # The unchanged installer calls this exact old validator as well as the
        # new entry preconditions. Unique executable names carry the new identity;
        # the existing strict nonce directory remains part of their shared contract.
        frozen = (review.ROOT / review.compiled.v4.CANDIDATE).read_text()
        self.assertIn('constexpr wchar_t prefix[] = L"CNG-A750P0-Diagnostic-Preparation-";', frozen)
        for row in self.tools.result["ToolBindings"]:
            self.assertIn("\\CNG-A750P0-Diagnostic-Preparation-" + self.tools.nonce + "\\build\\", row["Path"])
        driver = (review.ROOT / "wfp_lab/A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1").read_text()
        self.assertIn("'CNG-A750P0-Diagnostic-Preparation-'+$request.BuildNonce", driver)


if __name__ == "__main__":
    unittest.main()
