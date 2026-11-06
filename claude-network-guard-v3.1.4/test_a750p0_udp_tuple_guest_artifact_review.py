"""Fabricated offline UDP Guest package checks. No image is loaded or executed."""
from __future__ import annotations

import base64
import copy
from pathlib import Path
import runpy
import struct
import tempfile
import unittest

import a750p0_udp_tuple_guest_artifact_review as review
from test_a750p0_diagnostic_v4_stack_review import fixture as stack_fixture
from test_a750p0_diagnostic_v4_compile_review import fabricated_pe
from test_a750p0_v3_link_review import fabricated_exports


def driver_source():
    lab = review.ROOT / "wfp_lab"
    renderer = runpy.run_path(lab / "render-udp-tuple-guest-v1.py")
    return renderer["render_driver"](lab / "A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1")


def add_undefined(raw, names):
    pointer, count = struct.unpack_from("<II", raw, 8)
    end = pointer + count * 18
    strings = bytearray(raw[end:])
    symbols = bytearray()
    for name in sorted(names):
        encoded = b"\0" * 4 + struct.pack("<I", len(strings))
        strings.extend(name.encode("ascii") + b"\0")
        symbols.extend(struct.pack("<8sIhHBB", encoded, 0, 0, 0, 2, 0))
    struct.pack_into("<I", strings, 0, len(strings))
    header = bytearray(raw[:end])
    struct.pack_into("<I", header, 12, count + len(names))
    return bytes(header + symbols + strings)


def image_fixture(kind, identity=0, bindings=()):
    gate = review.compiled
    names = {"main": "wmain"}
    groups = {"kernel32.dll": gate.PROBE_KERNEL, "ws2_32.dll": gate.PROBE_SOCKET}
    if kind == "writer":
        groups = {"kernel32.dll": gate.WRITER_KERNEL, "ws2_32.dll": gate.WRITER_SOCKET,
                  "fwpuclnt.dll": gate.WRITER_WFP, "advapi32.dll": gate.WRITER_ADVAPI,
                  "iphlpapi.dll": gate.WRITER_IPHELPER}
        names.update({label: pattern.removeprefix("^").replace(r"\?", "?").replace(r"\$", "$") + "Fixture@@"
                      for label, pattern in gate.WRITER_FRAMES.items()})
    labels = list(names)
    edges = {parent: (child,) for parent, child in zip(labels, labels[1:])}
    obj = stack_fixture({"main": 32 + identity * 8}, edges, names)[0]
    obj = add_undefined(obj, set.union(set(), *groups.values()))
    descriptors = bytearray(20 * (len(groups) + 1))
    section = bytearray(descriptors)
    virtual = 0x1000
    dump = "Dump of file DUMP_PATH\n  Section contains the following imports:\n"

    def add(data):
        rva = virtual + len(section)
        section.extend(data)
        return rva

    for index, (dll, names_in_module) in enumerate(groups.items()):
        dll_rva = add(dll.encode("ascii") + b"\0")
        slots = []
        dump += f"    {dll}\n"
        for hint, name in enumerate(sorted(names_in_module)):
            if dll == "ws2_32.dll" and name == "WSAStartup":
                slots.append((1 << 63) | 731)
                dump += "        Ordinal 731\n"
            else:
                slots.append(add(struct.pack("<H", hint) + name.encode("ascii") + b"\0"))
                dump += f"        {hint:X} {name}\n"
        thunk = add(struct.pack("<" + "Q" * (len(slots) + 1), *slots, 0))
        struct.pack_into("<IIIII", section, index * 20, thunk, 0, 0, dll_rva, thunk)
    for tool in bindings:
        add((tool["Path"] + "\0").encode("utf-16-le"))
        for key in ("Sha256", "AppIdSha256"):
            add((tool[key] + "\0").encode("ascii"))
    section.append(identity)
    image = bytearray(fabricated_pe()[:0x200]) + section
    optional = 0x98
    struct.pack_into("<H", image, optional + 70, 0x0160)
    struct.pack_into("<I", image, optional + 56, virtual + len(section))
    struct.pack_into("<I", image, optional + 108, 16)
    struct.pack_into("<II", image, optional + 120, virtual, len(descriptors))
    struct.pack_into("<IIII", image, optional + 240 + 8, len(section), virtual, len(section), 0x200)
    return bytes(image), obj, dump


def identity(path, data, role, kind="BuildArtifact"):
    return {"Path": path, "Bytes": len(data), "Sha256": review.digest(data), "Role": role, "Kind": kind}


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
        production = review.compiled.read_inputs(review.ROOT)
        sources = [{"Name": name, "Bytes": len(production[name]), "Sha256": review.digest(production[name])} for name in review.SOURCES]
        bindings = [] if tools is None else copy.deepcopy(tools.result["ToolBindings"])
        header = None if tools is None else review.binding_bytes(bindings)
        self.request = {"Schema": review.REQUEST_SCHEMA, "BuildNonce": self.nonce,
                        "ApprovalReference": "fabricated_test_only", "Sources": sources,
                        "Tools": bindings, "Bindings": None if header is None else {"Bytes": len(header), "Sha256": review.digest(header)}}
        request_raw = review.canonical(self.request)
        package = {**production,
                   review.DRIVER: driver_source(),
                   "A750P0-DIAGNOSTIC-GUEST-BUILD.ps1": (review.ROOT / "wfp_lab/A750P0-DIAGNOSTIC-GUEST-BUILD.ps1").read_bytes(), "request.json": request_raw}
        if header is not None:
            package[review.BINDINGS] = header
        for name, data in package.items():
            path = self.package / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.operation = {"schema": review.OPERATION_SCHEMA, "mode": mode, "build_nonce": self.nonce,
                          "vm_id": "4fd64c9b-5e10-401a-a834-d3996200e315", "request_sha256": review.digest(request_raw),
                          "input_root": "C:\\CDKTemp\\CNG-Diagnostic-Continuation-" + "a" * 32 + "\\udp-tuple-v1-input-" + self.nonce,
                          "guest_request_root": review.GUEST_LOCAL + "\\CNG-A750P0-UdpTuple-Diagnostic-V1-Package-" + self.nonce,
                          "guest_driver_sha256": review.digest(package[review.DRIVER]),
                          "library_sha256": review.LIBRARY_SHA256, "source_file_count": len(review.SOURCES), "package_file_count": len(package),
                          "source_manifest_sha256": review.digest(review.canonical(review.manifest(production))),
                          "files": [{"name": name, "bytes": len(data), "sha256": review.digest(data)} for name, data in sorted(package.items())]}
        guest_root = review.GUEST_LOCAL + ("\\CNG-A750P0-Diagnostic-Preparation-" if tools is None else "\\CNG-A750P0-UdpTuple-Diagnostic-V1-Build-") + self.nonce
        facts = {"Manufacturer": "Microsoft Corporation", "Model": "Virtual Machine", "ComputerName": "DESKTOP-PKUS0NG", "Build": "26300",
                 "Sid": review.shared.SID, "TimeZone": "China Standard Time", "PhysicalNICs": 0, "IsAdministrator": True,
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
        for role, path in review.shared.TOOLCHAIN_PATHS.items():
            self.result["Toolchain"].append({**identity(path, b"fabricated toolchain", role, "Toolchain"), "FileVersion": "fabricated"})
        for role in review.shared.SDK_ROLES:
            self.result["Toolchain"].append(identity(review.shared.SDK_ROOT + "\\" + role, b"fabricated SDK", role, "WindowsSdk"))
        file_map = review.TOOL_FILES if tools is None else review.WRITER_FILES
        payloads = {"WinsockExports": fabricated_exports().encode()}
        self.queries = []
        if tools is None:
            tool_rows = []
            for i, role in enumerate(("Target", "NonTarget")):
                image, obj, dump = image_fixture("probe", identity=i)
                payloads[role + "Exe"], payloads[role + "Object"] = image, obj
                guest_path = guest_root + "\\" + file_map[role + "Exe"][1]
                payloads[role + "Imports"] = dump.replace("DUMP_PATH", guest_path).encode()
                appid = ("\\device\\harddiskvolume3" + guest_path[2:].lower() + "\0").encode("utf-16-le")
                tool_rows.append({"Role": role, "Path": guest_path, "Bytes": len(image), "Sha256": review.digest(bytes(image)),
                                  "AppIdBytes": len(appid), "AppIdSha256": review.digest(appid)})
                self.queries.append({"Role": role, "ApiStatus": 0, "Bytes": len(appid), "Sha256": review.digest(appid),
                                     "Hex": appid.hex().upper(), "ContentBase64": base64.b64encode(appid).decode()})
            self.result["ToolBindings"] = tool_rows
            header = review.binding_bytes(tool_rows)
            self.result["GeneratedBindings"] = {"Path": guest_root + "\\" + review.BINDINGS, "Bytes": len(header),
                                                "Sha256": review.digest(header), "ContentBase64": base64.b64encode(header).decode()}
        else:
            image, obj, dump = image_fixture("writer", bindings=bindings)
            payloads.update({"Exe": image, "Object": obj, "Imports": dump.replace(
                "DUMP_PATH", guest_root + "\\" + file_map["Exe"][1]).encode()})
            self.queries = copy.deepcopy(tools.result["AppIdQueries"])
        self.result["AppIdQueries"] = self.queries
        artifacts, exported = [], []
        for role, (name, relative) in file_map.items():
            data = payloads[role]
            (self.evidence / name).write_bytes(data)
            path = guest_root + "\\" + relative
            artifacts.append(identity(path, data, role))
            exported.append({"Role": role, "Name": name, "GuestPath": path, "Bytes": len(data), "Sha256": review.digest(data)})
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
                         "CapturedBytes": len(raw), "CapturedSha256": review.digest(raw), "ContentBase64": base64.b64encode(raw).decode(),
                         "Partial": False, "Truncated": False, "Error": None})
        self.result["RawTextEvidence"] = {"Schema": "CNG_A750P0_UDP_TUPLE_DIAGNOSTIC_V1_INLINE_TEXT_V1", "Complete": True,
                                          "RequestSha256": self.operation["request_sha256"], "OperationNonce": self.nonce,
                                          "PerFileLimitBytes": 262144, "TotalLimitBytes": len(names) * 262144,
                                          "TotalCapturedBytes": sum(row["CapturedBytes"] for row in rows), "Files": rows}

    def replace_artifact(self, role, data):
        exported = next(row for row in self.manifest["Files"] if row["Role"] == role)
        artifact = next(row for row in self.result["Artifacts"] if row["Role"] == role)
        (self.evidence / exported["Name"]).write_bytes(data)
        for row in (exported, artifact):
            row.update(Bytes=len(data), Sha256=review.digest(data))
        self.manifest["TotalBytes"] = sum(row["Bytes"] for row in self.manifest["Files"])
        self.capture_raw()

    def flush(self):
        for path, value in ((self.operation_path, self.operation), (self.result_path, self.result), (self.evidence / "export-manifest.json", self.manifest)):
            path.write_bytes(review.canonical(value))

    def verify(self):
        return review.verify(self.operation_path, self.result_path, self.evidence, self.request_path,
                             tools_receipt_path=None if self.tools is None else self.tools.receipt_path)

    def save_receipt(self):
        report = self.verify()
        self.receipt_path.write_bytes(review.canonical(report))
        return report


class UdpTupleGuestArtifactTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cng-udp-guest-review-fixture-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.tools = BuildFixture(self.root)

    def test_complete_tools_and_writer_review(self):
        tools = self.tools.save_receipt()
        writer_fixture = BuildFixture(self.root, "BuildOnly", self.tools)
        writer = writer_fixture.save_receipt()
        for fixture, reviewed in ((self.tools, tools), (writer_fixture, writer)):
            self.assertEqual(reviewed, review.read_json(fixture.receipt_path)[0])
        for report, mode, count in ((tools, "ToolsBuildOnly", 2), (writer, "BuildOnly", 1)):
            self.assertEqual(report["schema"], review.SCHEMA)
            self.assertEqual(report["mode"], mode)
            self.assertEqual(len(report["images"]), count)
            self.assertEqual(len(report["sources"]), 24)
            for name in ("object_format_passed", "pe_protections_passed", "imports_passed"):
                self.assertIs(report[name], True)
            for name in ("host_executed_images", "candidate_executed", "guest_accessed_by_reviewer",
                         "persisted_guest_result_bytes_read_by_reviewer", "production_authorized"):
                self.assertIs(report[name], False)
        self.assertEqual(writer["tool_bindings"], tools["tool_bindings"])
        self.assertEqual(writer["fixed_stack_review"]["reserve_bytes"], 1048576)
        self.assertTrue(writer["fixed_stack_frames_passed"])

    def test_changed_package_driver_rejected_even_with_recomputed_operation_pin(self):
        driver = self.tools.package / review.DRIVER
        raw = driver.read_bytes() + b"\n"
        driver.write_bytes(raw)
        self.tools.operation["guest_driver_sha256"] = review.digest(raw)
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "DRIVER_LIBRARY_PINS"):
            self.tools.verify()

    def test_changed_source_copy_rejected(self):
        source = self.tools.package / review.SOURCES[0]
        source.write_bytes(source.read_bytes() + b"// edited")
        with self.assertRaisesRegex(ValueError, "PACKAGE_BYTES"):
            self.tools.verify()

    def test_wrong_raw_schema_rejected(self):
        self.tools.result["RawTextEvidence"]["Schema"] = "TCP"
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "RAW_SCHEMA"):
            self.tools.verify()

    def test_raw_capture_rejects_growing_stream(self):
        self.tools.result["RawTextEvidence"]["Files"][0]["ObservedBytesAfter"] += 1
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "RAW_CAPTURE_BYTES"):
            self.tools.verify()

    def test_missing_export_rejected(self):
        (self.tools.evidence / "target-pe.bin").unlink()
        with self.assertRaisesRegex(ValueError, "EXACT_EXPORT_FILE_SET"):
            self.tools.verify()

    def test_noncanonical_prior_tool_receipt_rejected(self):
        self.tools.save_receipt()
        writer = BuildFixture(self.root, "BuildOnly", self.tools)
        receipt = self.tools.receipt_path
        receipt.write_bytes(receipt.read_bytes() + b"  ")
        with self.assertRaisesRegex(ValueError, "TOOLS_RECEIPT_RECOMPUTATION"):
            writer.verify()

    def test_writer_requires_same_persisted_tool_result(self):
        self.tools.save_receipt()
        writer = BuildFixture(self.root, "BuildOnly", self.tools)
        writer.result["ToolPreparationResultIdentity"]["Sha256"] = "A" * 64
        writer.flush()
        with self.assertRaisesRegex(ValueError, "TOOL_PREPARATION_RESULT_IDENTITY"):
            writer.verify()

    def test_import_dump_extra_allowed_symbol_still_requires_actual_pe_import(self):
        dump = self.tools.evidence / "target-imports.txt"
        self.tools.replace_artifact("TargetImports", dump.read_bytes() + b"     77 htons\n")
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "PE_IMPORTS_AND_DUMP_DISAGREE"):
            self.tools.verify()

    def test_writer_pe_must_contain_baked_appid_hash(self):
        self.tools.save_receipt()
        writer = BuildFixture(self.root, "BuildOnly", self.tools)
        image = (writer.evidence / "writer-pe.bin").read_bytes()
        binding = writer.request["Tools"][0]["AppIdSha256"].encode("ascii")
        writer.replace_artifact("Exe", image.replace(binding, b"F" * 64))
        writer.flush()
        with self.assertRaisesRegex(ValueError, "PE_BINDING_HASH_MISSING"):
            writer.verify()

    def test_non_target_requires_distinct_application_object(self):
        obj = (self.tools.evidence / "target-object.bin").read_bytes()
        self.tools.replace_artifact("NonTargetObject", obj)
        self.tools.flush()
        with self.assertRaisesRegex(ValueError, "DISTINCT_IMAGE_ROLE_BYTES:object_sha256"):
            self.tools.verify()

    def test_import_ordinal_requires_unambiguous_winsock_export(self):
        image, _, _ = image_fixture("probe")
        with self.assertRaisesRegex(ValueError, "PE_IMPORT_ORDINAL"):
            review._pe_imports(image, {731: {"WSAStartup", "WSACleanup"}})


if __name__ == "__main__":
    unittest.main()
