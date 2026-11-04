"""Review committed held Supervisor death Guest exports as bounded data, never programs.

The copied application COFF, PE, import dump, and fixed stack frames are checked
independently. Tool AppID metadata is retained from the request and checked
against the exact binding header; this reviewer does not query any Guest API.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
from pathlib import Path, PureWindowsPath
import re

import a750p0_committed_supervisor_death_compile_review as compiled

ROOT = Path(__file__).resolve().parent
SCHEMA = "CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_V1_GUEST_STATIC_REVIEW_V1"
RESULT_SCHEMA = "CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_V1_GUEST_OPERATION_RESULT_V1"
REQUEST_SCHEMA = "CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_V1_GUEST_REQUEST_V1"
OPERATION_SCHEMA = "CNG_COMMITTED_SUPERVISOR_DEATH_V1_HOST_BUILD_OPERATION_V1"
EXPORT_SCHEMA = "CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_V1_GUEST_STATIC_EXPORT_V1"
SID = "S-1-5-21-3004590264-1843702673-2202981626-1001"
GUEST_LOCAL = r"C:\Users\Kleecat\AppData\Local"
LIBRARY_SHA256 = "41B50D685BCBA64CB2B039140D9395E940EA34D1308BA518CEFDE8C706B86568"
DRIVER = "A750P0-COMMITTED-SUPERVISOR-DEATH-V1-GUEST.ps1"
SOURCES = (
    "wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp",
    "a750p0_diagnostic_experiment.hpp", "a750p0_endpoint_drain.hpp", "a750p0_matrix.hpp",
    "a750p0_probe_diagnostics_v2.hpp", "a750p0_sixkey_recovery.hpp",
    "a750p0_endpoint_snapshot_v1_windows.hpp", "a750p0_endpoint_snapshot_v1.hpp",
    "a750p0_sixkey_recovery_windows.hpp", "a750p0_supervised_worker_windows.hpp",
    "a750p0_owned_listener_windows.hpp", "a750p0_event_attribution_windows.hpp",
    "a750p0_event_attribution.hpp", "a750p0_committed_worker_exit_v1.hpp",
    "a750p0_committed_worker_exit_v1_windows.hpp", "a750p0_committed_supervisor_death_v1.hpp",
    "a750p0_committed_supervisor_death_v1_windows.hpp",
    "wfp_lab/CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.cpp",
)
FILES = {
    "Exe": ("writer-pe.bin", r"build\CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.exe"),
    "Object": ("writer-object.bin", r"build\CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.obj"),
    "Imports": ("writer-imports.txt", "writer-imports.txt"),
    "WinsockExports": ("winsock-exports.txt", "winsock-exports.txt"),
}
RAW_NAMES = frozenset({"build.stdout.txt", "build.stderr.txt", "writer-imports.txt", "winsock-exports.txt"})


def fail(reason):
    raise ValueError("COMMITTED_SUPERVISOR_DEATH_GUEST_REVIEW_" + reason)


def require(condition, reason):
    if not condition:
        fail(reason)


def integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def hash_value(value):
    return type(value) is str and re.fullmatch(r"[A-F0-9]{64}", value) is not None


def same(actual, expected):
    """Type-sensitive recursive comparison, including bool versus int."""
    return compiled.canonical(actual) == compiled.canonical(expected)


def shape(value, names, label):
    require(type(value) is dict and set(value) == set(names), label + "_SHAPE")


def load_json(raw, maximum=4194304):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    require(type(raw) is bytes and 0 < len(raw) <= maximum, "JSON_BOUND")
    value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique,
                       parse_constant=lambda value: fail("NONFINITE_JSON_NUMBER"))
    require(type(value) is dict, "JSON_OBJECT")
    return value


def read(path, maximum):
    return compiled.v4.bounded_read(Path(path), maximum)


def read_json(path, maximum=4194304):
    raw = read(path, maximum)
    return load_json(raw, maximum), raw


def windows_path(value):
    require(type(value) is str and 3 < len(value) <= 1024 and value.isascii()
            and not re.search(r'[\x00-\x1f\x7f%!^&|<>"/]', value), "WINDOWS_PATH")
    path = PureWindowsPath(value)
    require(path.drive == "C:" and path.is_absolute() and str(path) == value
            and ":" not in value[2:] and all(part not in {".", ".."}
            and not part.endswith((".", " ")) for part in path.parts[1:]), "CANONICAL_WINDOWS_PATH")
    return path


def local_path(value):
    path = windows_path(value)
    return Path(str(path)) if os.name == "nt" else Path("/mnt/c", *path.parts[1:])


def decoded_base64(value, maximum):
    require(type(value) is str and len(value) <= ((maximum + 2) // 3) * 4, "BASE64_BOUND")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as error:
        fail("BASE64_ENCODING:" + str(error))
    require(len(raw) <= maximum and base64.b64encode(raw).decode("ascii") == value, "BASE64_CANONICAL")
    return raw


def file_identity(row, path, *, role=None, kind=None, minimum=1, maximum=4194304):
    shape(row, {"Role", "Kind", "Path", "Bytes", "Sha256"}, "FILE_IDENTITY")
    windows_path(row["Path"])
    require(row["Path"] == path and integer(row["Bytes"], minimum, maximum)
            and hash_value(row["Sha256"]), "FILE_IDENTITY_VALUE")
    if role is not None:
        require(row["Role"] == role, "FILE_IDENTITY_ROLE")
    if kind is not None:
        require(row["Kind"] == kind, "FILE_IDENTITY_KIND")


def tool_bindings(rows):
    require(type(rows) is list and len(rows) == 3, "TOOL_BINDINGS_SET")
    roots = set()
    names = ("CNG-LabProbe-Diagnostic-V2-Target.exe", "CNG-LabProbe-Diagnostic-V2-NonTarget.exe", "CNG-EndpointSnapshot-Diagnostic-V1.exe")
    for i, (row, role, name) in enumerate(zip(rows, ("Target", "NonTarget", "Endpoint"), names)):
        expected = {"Role", "Path", "Bytes", "Sha256"} | ({"AppIdBytes", "AppIdSha256"} if i < 2 else set())
        shape(row, expected, "TOOL_BINDING")
        path = windows_path(row["Path"])
        require(row["Role"] == role and integer(row["Bytes"], 1, 2097152) and hash_value(row["Sha256"]), "TOOL_BINDING_VALUE")
        require(len(path.parts) == 8 and str(path.parent.parent.parent) == GUEST_LOCAL
                and re.fullmatch(r"CNG-A750P0-Diagnostic-Preparation-[a-f0-9]{32}", path.parts[-3]) is not None
                and path.parts[-2:] == ("build", name), "TOOL_BINDING_PATH")
        roots.add(str(path.parent))
        if i < 2:
            require(integer(row["AppIdBytes"], 2, 8192) and row["AppIdBytes"] % 2 == 0
                    and hash_value(row["AppIdSha256"]), "TOOL_APPID_METADATA")
    require(len(roots) == 1 and rows[0]["Sha256"] != rows[1]["Sha256"]
            and rows[0]["AppIdSha256"] != rows[1]["AppIdSha256"], "DISTINCT_TOOL_IDENTITIES")


def validate_binding_header(header, rows):
    """Recognize the complete old generator format and exact retained metadata."""
    tool_bindings(rows)
    require(type(header) is bytes and 0 < len(header) <= 16384, "BINDING_HEADER_BOUND")
    try:
        text = header.decode("ascii")
    except UnicodeDecodeError:
        fail("BINDING_HEADER_ASCII")
    nonce = PureWindowsPath(rows[0]["Path"]).parts[-3].removeprefix("CNG-A750P0-Diagnostic-Preparation-")
    match = re.search(r"^// AppID response SHA256: ([A-F0-9]{64})$", text, re.MULTILINE)
    require(match is not None, "BINDING_RESPONSE_METADATA")
    lines = ["// Generated only from a successful exact-Guest API response and fresh static review.",
             "// AppID values are Guest API observations; no production authorization follows.",
             "#ifndef CNG_A750P0_DIAGNOSTIC_GUEST_BINDINGS_HPP", "#define CNG_A750P0_DIAGNOSTIC_GUEST_BINDINGS_HPP", "#include <cstdint>",
             "namespace cng { namespace p0 { namespace diagnostic_binding {",
             "// Build nonce: " + nonce, "// AppID response SHA256: " + match.group(1)]
    for row in rows[:2]:
        prefix = "k" + row["Role"]
        lines += [f'constexpr wchar_t {prefix}Path[] = L"' + row["Path"].replace("\\", "\\\\") + '";',
                  f'constexpr char {prefix}Sha256[] = "{row["Sha256"]}";',
                  f'constexpr char {prefix}AppIdSha256[] = "{row["AppIdSha256"]}";',
                  f'constexpr std::uint32_t {prefix}AppIdBytes = {row["AppIdBytes"]}u;']
    expected = "\n".join(lines + ["}}} // namespace cng::p0::diagnostic_binding", "#endif", ""]).encode("ascii")
    require(header == expected, "BINDING_HEADER_METADATA_OR_FORMAT")
    return {"build_nonce": nonce, "retained_response_sha256": match.group(1),
            "metadata_only": True, "guest_api_requeried": False}


def _source_package(operation, request_path, root):
    nonce = operation["build_nonce"]
    require(type(nonce) is str and re.fullmatch(r"[a-f0-9]{32}", nonce) is not None
            and operation["mode"] == "BuildOnly", "OPERATION_MODE_NONCE")
    windows_path(operation["input_root"])
    require(re.fullmatch(r"C:\\CDKTemp\\CNG-Diagnostic-Continuation-[a-f0-9]{32}\\committed-supervisor-death-v1-input-" + nonce,
                         operation["input_root"]) is not None, "OPERATION_INPUT_ROOT")
    require(operation["guest_request_root"] == GUEST_LOCAL + "\\CNG-A750P0-Committed-Supervisor-Death-V1-Package-" + nonce,
            "OPERATION_GUEST_REQUEST_ROOT")
    if request_path is None:
        request_path = local_path(operation["input_root"]) / "request.json"
    request_path = Path(request_path)
    require(request_path.name == "request.json", "REQUEST_FILENAME")
    request, raw = read_json(request_path, 32768)
    shape(request, {"Schema", "BuildNonce", "ApprovalReference", "Sources", "Bindings", "Tools"}, "REQUEST")
    require(request["Schema"] == REQUEST_SCHEMA and request["BuildNonce"] == nonce
            and compiled.digest(raw) == operation["request_sha256"]
            and type(request["ApprovalReference"]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._:/#-]{0,159}", request["ApprovalReference"]) is not None,
            "REQUEST_BINDING")
    inputs = compiled.verify_inputs(root)
    production = {name: value for name, value in inputs.items() if name not in compiled.FIXTURES.values()}
    require(set(production) == set(SOURCES), "PRODUCTION_SOURCE_SET")
    expected_sources = [{"Name": name, "Bytes": len(production[name]), "Sha256": compiled.digest(production[name])} for name in SOURCES]
    require(same(request["Sources"], expected_sources), "SOURCE_MANIFEST")
    require(operation["source_manifest_sha256"] == compiled.digest(compiled.canonical(compiled.manifest(production)))
            and type(operation["source_file_count"]) is int and operation["source_file_count"] == 18, "SOURCE_MANIFEST_DIGEST")
    driver = read(Path(root) / "wfp_lab" / DRIVER, 262144)
    library = read(Path(root) / "wfp_lab/A750P0-DIAGNOSTIC-GUEST-BUILD.ps1", 262144)
    require(operation["guest_driver_sha256"] == compiled.digest(driver)
            and operation["library_sha256"] == compiled.digest(library) == LIBRARY_SHA256, "DRIVER_LIBRARY_PINS")
    driver_text = driver.decode("utf-8-sig")
    pin_function = "function Get-CSDV1SourcePins {"
    require(driver_text.count(pin_function) == 1, "DRIVER_SOURCE_PINS_FUNCTION")
    pin_body = driver_text.split(pin_function, 1)[1].split("\nfunction ", 1)[0]
    pins = [{"Name": name, "Bytes": int(size), "Sha256": digest} for name, size, digest in re.findall(
        r"Name='([^'\r\n]+)'; Bytes=([0-9]+)L; Sha256='([A-F0-9]{64})'", pin_body)]
    require(same(pins, expected_sources), "DRIVER_SOURCE_PINS")
    header = read(request_path.parent / compiled.BINDINGS, 16384)
    binding_report = validate_binding_header(header, request["Tools"])
    require(same(request["Bindings"], {"Bytes": len(header), "Sha256": compiled.digest(header)}), "REQUEST_BINDING_HEADER")
    package = {**production, DRIVER: driver, "A750P0-DIAGNOSTIC-GUEST-BUILD.ps1": library,
               compiled.BINDINGS: header, "request.json": raw}
    expected_files = [{"name": name, "bytes": len(data), "sha256": compiled.digest(data)} for name, data in sorted(package.items())]
    require(same(operation["files"], expected_files) and type(operation["package_file_count"]) is int
            and operation["package_file_count"] == len(package) == 22, "OPERATION_PACKAGE_MANIFEST")
    actual_files, directories = compiled.v4.tree_entries(request_path.parent)
    require(actual_files == set(package) and directories == {"wfp_lab"}, "EXACT_PACKAGE_FILE_SET")
    for name, expected in package.items():
        require(read(request_path.parent / name, 524288) == expected, "PACKAGE_BYTES:" + name)
    return request, request_path, binding_report


def _result(result, operation, request):
    expected_root = GUEST_LOCAL + "\\CNG-A750P0-Committed-Supervisor-Death-V1-Build-" + operation["build_nonce"]
    expected = {"Schema": RESULT_SCHEMA, "Mode": "BuildOnly", "BuildNonce": operation["build_nonce"],
                "RequestSha256": operation["request_sha256"], "RequestRoot": operation["guest_request_root"],
                "ApprovalReference": request["ApprovalReference"], "EvidenceDirectory": expected_root,
                "ExecutionNonce": "", "ExpectedSelfImageSha256": "", "Classification": "BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW"}
    require(all(type(result.get(key)) is type(value) and result.get(key) == value for key, value in expected.items()), "RESULT_BINDING")
    for key in ("PostGuestGuardPassed", "BuildOnlyCompleted"):
        require(result.get(key) is True, "RESULT_TRUE_FLAG:" + key)
    for key in ("RequiresExactVmEmergencyOff", "ExecutionRequested", "ExecutionCommandStarted", "AuditPolicyChanged", "ProductionAuthorized", "WfpAttributionProved", "HardDeadlineProved", "PersistentNetworkFailClosedProved", "ProcessIdentityProved", "NormalRunSuccessProved"):
        require(result.get(key) is False, "RESULT_FALSE_FLAG:" + key)
    require(result.get("PrimaryError") is None and same(result.get("CleanupErrors"), [])
            and type(result.get("AutomaticRetryCount")) is int and result["AutomaticRetryCount"] == 0
            and same(result.get("Sources"), request["Sources"])
            and same(result.get("Tools"), request["Tools"])
            and same(result.get("Bindings"), request["Bindings"]), "RESULT_ERRORS_OR_INPUTS")
    command = result.get("Command")
    require(type(command) is dict and command.get("Started") is True and command.get("ContainmentVerified") is True
            and command.get("TimedOut") is False and type(command.get("ExitCode")) is int and command["ExitCode"] == 0
            and command.get("PrimaryError") is None and same(command.get("CleanupErrors"), [])
            and command.get("ResidualProcesses") is None and integer(command.get("ProcessId"), 1, 0xFFFFFFFF)
            and integer(command.get("CreationFileTime"), 1, 0x7FFFFFFFFFFFFFFF), "COMMAND_CONTAINMENT")
    facts_expected = {"Manufacturer": "Microsoft Corporation", "Model": "Virtual Machine", "ComputerName": "DESKTOP-PKUS0NG", "Build": "26300", "Sid": SID, "TimeZone": "China Standard Time"}
    for key in ("Before", "After"):
        facts = result.get(key)
        require(type(facts) is dict and all(type(facts.get(name)) is type(value) and facts.get(name) == value for name, value in facts_expected.items())
                and type(facts.get("PhysicalNICs")) is int and facts["PhysicalNICs"] == 0
                and facts.get("IsAdministrator") is True, "GUEST_GUARD:" + key)
    before = result.get("WinsockBefore")
    file_identity(before, before.get("Path") if type(before) is dict else None, role="Winsock", kind="Dependency", maximum=8388608)
    require(result["WinsockBefore"]["Path"].casefold() == r"c:\windows\system32\ws2_32.dll"
            and same(result.get("WinsockAfter"), result["WinsockBefore"]), "WINSOCK_UNCHANGED")
    file_identity(result.get("ResultFileIdentity"), expected_root + "\\result.json", role="PersistedResult", kind="Evidence")
    return expected_root


def _raw_evidence(result, operation, directory):
    raw = result.get("RawTextEvidence")
    shape(raw, {"Schema", "Complete", "RequestSha256", "OperationNonce", "PerFileLimitBytes", "TotalLimitBytes", "Files", "TotalCapturedBytes"}, "RAW")
    require(raw["Schema"] == "CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_V1_INLINE_TEXT_V1"
            and raw["Complete"] is True and raw["RequestSha256"] == operation["request_sha256"]
            and raw["OperationNonce"] == operation["build_nonce"]
            and type(raw["PerFileLimitBytes"]) is int and raw["PerFileLimitBytes"] == 262144
            and type(raw["TotalLimitBytes"]) is int and raw["TotalLimitBytes"] == 1048576
            and type(raw["Files"]) is list and len(raw["Files"]) == len(RAW_NAMES), "RAW_BINDING")
    seen, total = set(), 0
    for row in raw["Files"]:
        shape(row, {"Name", "State", "ObservedBytes", "ObservedBytesAfter", "CapturedBytes", "CapturedSha256", "ContentBase64", "Partial", "Truncated", "Error"}, "RAW_FILE")
        require(type(row["Name"]) is str and row["Name"] in RAW_NAMES and row["Name"] not in seen, "RAW_NAME_SET")
        seen.add(row["Name"])
        data = read(directory / row["Name"], 262144)
        require(row["State"] == "Captured" and row["Partial"] is False and row["Truncated"] is False
                and row["Error"] is None and all(type(row[k]) is int and row[k] == len(data)
                for k in ("CapturedBytes", "ObservedBytes", "ObservedBytesAfter"))
                and row["CapturedSha256"] == compiled.digest(data)
                and decoded_base64(row["ContentBase64"], 262144) == data, "RAW_CAPTURE_BYTES")
        total += len(data)
    require(seen == RAW_NAMES and type(raw["TotalCapturedBytes"]) is int and raw["TotalCapturedBytes"] == total, "RAW_TOTAL")


def _artifacts(result, operation, directory, guest_root):
    manifest, manifest_raw = read_json(directory / "export-manifest.json", 32768)
    shape(manifest, {"Schema", "BuildNonce", "RequestSha256", "Files", "TotalBytes", "CandidateExecuted", "HostImagesExecuted", "StaticReviewRequired"}, "EXPORT_MANIFEST")
    require(manifest["Schema"] == EXPORT_SCHEMA and manifest["BuildNonce"] == operation["build_nonce"]
            and manifest["RequestSha256"] == operation["request_sha256"] and manifest["CandidateExecuted"] is False
            and manifest["HostImagesExecuted"] is False and manifest["StaticReviewRequired"] is True, "EXPORT_BINDING")
    require(type(manifest["Files"]) is list and len(manifest["Files"]) == len(FILES)
            and type(result.get("Artifacts")) is list and len(result["Artifacts"]) == len(FILES), "ARTIFACT_COUNT")
    exported, artifacts = {}, {}
    for row in manifest["Files"]:
        shape(row, {"Role", "Name", "GuestPath", "Bytes", "Sha256"}, "EXPORT_FILE")
        require(type(row["Role"]) is str and row["Role"] in FILES and row["Role"] not in exported, "EXPORT_ROLE_SET")
        exported[row["Role"]] = row
    for row in result["Artifacts"]:
        require(type(row) is dict and type(row.get("Role")) is str and row["Role"] in FILES and row["Role"] not in artifacts, "ARTIFACT_ROLE_SET")
        artifacts[row["Role"]] = row
    content, total = {}, 0
    for role, (name, relative) in FILES.items():
        row, artifact = exported[role], artifacts[role]
        path = guest_root + "\\" + relative
        file_identity(artifact, path, role=role, kind="BuildArtifact")
        require(row["Name"] == name and row["GuestPath"] == path and type(row["Bytes"]) is int
                and row["Bytes"] == artifact["Bytes"] and row["Sha256"] == artifact["Sha256"], "EXPORT_ARTIFACT_BINDING")
        data = read(directory / name, 4194304)
        require(len(data) == row["Bytes"] and compiled.digest(data) == row["Sha256"], "EXPORTED_ARTIFACT_BYTES")
        total += len(data)
        content[role] = data
    require(type(manifest["TotalBytes"]) is int and total == manifest["TotalBytes"] and 0 < total <= 8388608, "EXPORT_TOTAL")
    return content, manifest_raw


def verify(operation_path, result_path, evidence_root, request_path=None, *, root=ROOT):
    """Return a deterministic receipt or reject without invoking any program."""
    operation_path, result_path, directory = Path(operation_path), Path(result_path), Path(evidence_root)
    operation, operation_raw = read_json(operation_path, 65536)
    shape(operation, {"schema", "mode", "build_nonce", "vm_id", "request_sha256", "input_root", "guest_request_root", "guest_driver_sha256", "library_sha256", "source_file_count", "package_file_count", "source_manifest_sha256", "files"}, "OPERATION")
    require(operation["schema"] == OPERATION_SCHEMA and operation["vm_id"] == "4fd64c9b-5e10-401a-a834-d3996200e315", "OPERATION_SCHEMA_VM")
    request, request_path, binding_report = _source_package(operation, request_path, Path(root))
    result, result_raw = read_json(result_path)
    guest_root = _result(result, operation, request)
    _raw_evidence(result, operation, directory)
    actual_files, directories = compiled.v4.tree_entries(directory)
    require(actual_files == {name for name, _ in FILES.values()} | RAW_NAMES | {"export-manifest.json"}
            and not directories, "EXACT_EXPORT_FILE_SET")
    content, manifest_raw = _artifacts(result, operation, directory, guest_root)
    exports = content["WinsockExports"].decode("utf-8-sig")
    compiled.linked.winsock_exports(exports)
    object_report = compiled.linked.objects.verify_object(content["Object"])
    pe_report = compiled.linked.verify_pe(content["Exe"])
    exe_path = guest_root + "\\" + FILES["Exe"][1]
    compiled.verify_imports(content["Imports"].decode("utf-8-sig"), exports, Path(exe_path), "writer", content["Object"])
    stack_review = compiled.audit_stack(content["Object"], content["Exe"])
    return {"schema": SCHEMA, "mode": "BuildOnly", "build_nonce": operation["build_nonce"],
            "request_sha256": operation["request_sha256"], "source_manifest_sha256": operation["source_manifest_sha256"],
            "sources": request["Sources"], "operation_sha256": compiled.digest(operation_raw),
            "export_manifest_sha256": compiled.digest(manifest_raw), "host_return_sha256": compiled.digest(result_raw),
            "guest_result_file_identity": result["ResultFileIdentity"],
            "exact_build_result_sha256": result["ResultFileIdentity"]["Sha256"],
            "exact_exe_sha256": compiled.digest(content["Exe"]), "exact_object_sha256": compiled.digest(content["Object"]),
            "guest_winsock_sha256": result["WinsockBefore"]["Sha256"],
            "object_format_passed": True, "pe_protections_passed": True, "imports_passed": True,
            "fixed_stack_frames_passed": True, "fixed_stack_review": stack_review,
            "object_review": object_report, "pe_review": pe_report,
            "tool_bindings": request["Tools"], "binding_header_identity": request["Bindings"],
            "retained_appid_metadata": binding_report,
            "input_files": {"operation": str(operation_path.absolute()), "result": str(result_path.absolute()),
                            "evidence": str(directory.absolute()), "request": str(request_path.absolute())},
            "scope": "DATA_ONLY_EXACT_COPIED_ARTIFACT_AND_REPORTED_GUEST_IDENTITY_REVIEW",
            "persisted_guest_result_bytes_read_by_reviewer": False,
            "guest_api_observations_independently_requeried": False,
            "host_executed_images": False, "candidate_executed": False, "guest_accessed_by_reviewer": False,
            "wfp_or_audit_changed_by_reviewer": False, "production_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--operation", required=True, type=Path)
    parser.add_argument("--result", required=True, type=Path)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--request", type=Path)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    report = verify(args.operation, args.result, args.evidence, args.request)
    if args.receipt is not None:
        compiled.v4.no_reparse(args.receipt)
        with args.receipt.open("xb") as handle:
            handle.write(compiled.canonical(report) + b"\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
