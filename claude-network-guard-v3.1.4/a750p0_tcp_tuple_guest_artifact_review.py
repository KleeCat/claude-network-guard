"""Review exact TCP tuple Guest build exports as bounded files, never as programs.

This does not connect to a VM, execute an image, call AppID/WFP APIs or alter
audit policy. AppID and persisted-result identities remain Guest observations;
the copied COFF, PE, imports and inline raw bytes are checked independently.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
from pathlib import Path, PureWindowsPath
import re

import a750p0_tcp_tuple_compile_review as compiled

ROOT = Path(__file__).resolve().parent
SCHEMA = "CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_GUEST_STATIC_REVIEW_V1"
RESULT_SCHEMA = "CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_GUEST_OPERATION_RESULT_V1"
REQUEST_SCHEMA = "CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_GUEST_REQUEST_V1"
OPERATION_SCHEMA = "CNG_TCP_TUPLE_DIAGNOSTIC_V1_HOST_BUILD_OPERATION_V1"
EXPORT_SCHEMA = "CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_GUEST_STATIC_EXPORT_V1"
SID = "S-1-5-21-3004590264-1843702673-2202981626-1001"
GUEST_LOCAL = r"C:\Users\Kleecat\AppData\Local"
LIBRARY_SHA256 = "41B50D685BCBA64CB2B039140D9395E940EA34D1308BA518CEFDE8C706B86568"
SOURCES = (
    "wfp_lab/CNG-WfpLab-A750P0-TcpTuple-Diagnostic-V1.cpp",
    "wfp_lab/CNG-TcpTupleProbe-Diagnostic-V1.cpp",
    "a750p0_tcp_tuple_probe_v1.hpp", "a750p0_tcp_tuple_experiment_v1.hpp",
    "a750p0_tcp_tuple_listener_v1.hpp", "a750p0_tcp_tuple_listener_windows_v1.hpp",
    "wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp",
    "a750p0_diagnostic_experiment.hpp", "a750p0_endpoint_drain.hpp", "a750p0_matrix.hpp",
    "a750p0_probe_diagnostics_v2.hpp", "a750p0_sixkey_recovery.hpp",
    "a750p0_endpoint_snapshot_v1_windows.hpp", "a750p0_endpoint_snapshot_v1.hpp",
    "a750p0_sixkey_recovery_windows.hpp", "a750p0_supervised_worker_windows.hpp",
    "a750p0_owned_listener_windows.hpp", "a750p0_event_attribution_windows.hpp",
    "a750p0_event_attribution.hpp",
)
TOOL_FILES = {
    "TargetExe": ("target-pe.bin", r"build\CNG-TcpTupleProbe-Diagnostic-V1-Target.exe"),
    "TargetObject": ("target-object.bin", r"build\CNG-TcpTupleProbe-Diagnostic-V1-Target.obj"),
    "TargetImports": ("target-imports.txt", "target-imports.txt"),
    "NonTargetExe": ("nontarget-pe.bin", r"build\CNG-TcpTupleProbe-Diagnostic-V1-NonTarget.exe"),
    "NonTargetObject": ("nontarget-object.bin", r"build\CNG-TcpTupleProbe-Diagnostic-V1-NonTarget.obj"),
    "NonTargetImports": ("nontarget-imports.txt", "nontarget-imports.txt"),
    "WinsockExports": ("winsock-exports.txt", "winsock-exports.txt"),
}
WRITER_FILES = {
    "Exe": ("writer-pe.bin", r"build\CNG-A750P0-TcpTuple-Diagnostic-V1.exe"),
    "Object": ("writer-object.bin", r"build\CNG-A750P0-TcpTuple-Diagnostic-V1.obj"),
    "Imports": ("writer-imports.txt", "writer-imports.txt"),
    "WinsockExports": ("winsock-exports.txt", "winsock-exports.txt"),
}


def fail(reason):
    raise ValueError("TCP_TUPLE_GUEST_REVIEW_" + reason)


def require(condition, reason):
    if not condition:
        fail(reason)


def integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def hash_value(value):
    return type(value) is str and re.fullmatch(r"[A-F0-9]{64}", value) is not None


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
                       parse_constant=lambda _: fail("NONFINITE_JSON"))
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
    """Resolve a caller-supplied Windows file path on this host, without I/O."""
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


def tool_bindings(rows, nonce):
    require(type(rows) is list and len(rows) == 2, "TOOL_BINDINGS_SET")
    for row, role in zip(rows, ("Target", "NonTarget")):
        shape(row, {"Role", "Path", "Bytes", "Sha256", "AppIdBytes", "AppIdSha256"}, "TOOL_BINDING")
        expected = GUEST_LOCAL + "\\CNG-A750P0-Diagnostic-Preparation-" + nonce + "\\build\\CNG-TcpTupleProbe-Diagnostic-V1-" + role + ".exe"
        windows_path(row["Path"])
        require(row["Role"] == role and row["Path"] == expected and integer(row["Bytes"], 512, 2097152)
                and hash_value(row["Sha256"]) and integer(row["AppIdBytes"], 2, 8192)
                and row["AppIdBytes"] % 2 == 0 and hash_value(row["AppIdSha256"]), "TOOL_BINDING_VALUE")
    require(rows[0]["Sha256"] != rows[1]["Sha256"]
            and rows[0]["AppIdSha256"] != rows[1]["AppIdSha256"], "DISTINCT_TOOL_IDENTITIES")


def binding_bytes(rows):
    require(type(rows) is list and len(rows) == 2 and type(rows[0]) is dict and "Path" in rows[0], "BINDING_TOOL_SET")
    path = windows_path(rows[0]["Path"])
    require(len(path.parts) >= 3, "BINDING_TOOL_PATH")
    match = re.fullmatch(r"CNG-A750P0-Diagnostic-Preparation-([a-f0-9]{32})", path.parts[-3])
    require(match is not None, "BINDING_TOOL_PATH")
    tool_bindings(rows, match.group(1))
    target, other = rows
    lines = ["#pragma once", "// Exact offline Guest TCP tuple diagnostic bindings.",
             "namespace cng::p0::diagnostic_binding {",
             'inline constexpr wchar_t kTargetPath[]=L"' + target["Path"].replace("\\", "\\\\") + '";',
             'inline constexpr wchar_t kNonTargetPath[]=L"' + other["Path"].replace("\\", "\\\\") + '";',
             'inline constexpr char kTargetSha256[]="' + target["Sha256"] + '";',
             'inline constexpr char kNonTargetSha256[]="' + other["Sha256"] + '";',
             'inline constexpr char kTargetAppIdSha256[]="' + target["AppIdSha256"] + '";',
             'inline constexpr char kNonTargetAppIdSha256[]="' + other["AppIdSha256"] + '";',
             'inline constexpr unsigned int kTargetAppIdBytes=' + str(target["AppIdBytes"]) + ';',
             'inline constexpr unsigned int kNonTargetAppIdBytes=' + str(other["AppIdBytes"]) + ';', "}"]
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def appids(rows, tools):
    require(type(rows) is list and len(rows) == 2, "APPID_QUERY_SET")
    results = []
    for row, tool in zip(rows, tools):
        shape(row, {"Role", "ApiStatus", "Bytes", "Sha256", "Hex", "ContentBase64"}, "APPID_QUERY")
        raw = decoded_base64(row["ContentBase64"], 8192)
        require(row["Role"] == tool["Role"] and type(row["ApiStatus"]) is int and row["ApiStatus"] == 0
                and type(row["Bytes"]) is int and row["Bytes"] == len(raw) == tool["AppIdBytes"]
                and row["Sha256"] == compiled.digest(raw) == tool["AppIdSha256"]
                and type(row["Hex"]) is str and row["Hex"] == raw.hex().upper(), "APPID_QUERY_BYTES")
        try:
            text = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            fail("APPID_UTF16")
        # The hash and bytes above are API observations, never synthesized from
        # DOS paths. This suffix check only rejects unrelated returned metadata.
        require(re.fullmatch(r"\\device\\harddiskvolume[1-9][0-9]*" + re.escape(tool["Path"][2:].lower()) + "\x00", text) is not None
                and text.isascii()
                and text == text.lower(), "APPID_PATH_CORRESPONDENCE")
        results.append({"role": row["Role"], "bytes": len(raw), "sha256": row["Sha256"],
                        "hex": row["Hex"], "api_status": 0, "guest_api_observation": True})
    return results


def _source_package(operation, request_path, root):
    nonce, mode = operation["build_nonce"], operation["mode"]
    require(type(nonce) is str and re.fullmatch(r"[a-f0-9]{32}", nonce) is not None
            and mode in {"ToolsBuildOnly", "BuildOnly"}, "OPERATION_MODE_NONCE")
    windows_path(operation["input_root"])
    require(re.fullmatch(r"C:\\CDKTemp\\CNG-Diagnostic-Continuation-[a-f0-9]{32}\\tcp-tuple-v1-input-" + nonce,
                         operation["input_root"]) is not None, "OPERATION_INPUT_ROOT")
    require(operation["guest_request_root"] == GUEST_LOCAL + "\\CNG-A750P0-TcpTuple-Diagnostic-V1-Package-" + nonce,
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
    require(request["Sources"] == expected_sources and all(type(row["Bytes"]) is int for row in request["Sources"]), "SOURCE_MANIFEST")
    require(operation["source_manifest_sha256"] == compiled.digest(compiled.canonical(compiled.manifest(production)))
            and type(operation["source_file_count"]) is int and operation["source_file_count"] == 19, "SOURCE_MANIFEST_DIGEST")
    driver = read(Path(root) / "wfp_lab/A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1", 262144)
    library = read(Path(root) / "wfp_lab/A750P0-DIAGNOSTIC-GUEST-BUILD.ps1", 262144)
    require(operation["guest_driver_sha256"] == compiled.digest(driver)
            and operation["library_sha256"] == compiled.digest(library) == LIBRARY_SHA256, "DRIVER_LIBRARY_PINS")
    package = {**production, "A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1": driver,
               "A750P0-DIAGNOSTIC-GUEST-BUILD.ps1": library, "request.json": raw}
    if mode == "ToolsBuildOnly":
        require(request["Bindings"] is None and request["Tools"] == [], "TOOLS_BUILD_WRITER_BINDINGS")
    else:
        require(type(request["Tools"]) is list and len(request["Tools"]) == 2
                and all(type(row) is dict and "Path" in row for row in request["Tools"]), "WRITER_TOOLS_SET")
        path = windows_path(request["Tools"][0]["Path"])
        require(len(path.parts) >= 3, "TOOL_NONCE_PATH")
        match = re.fullmatch(r"CNG-A750P0-Diagnostic-Preparation-([a-f0-9]{32})", path.parts[-3])
        require(match is not None, "TOOL_NONCE_PATH")
        tool_bindings(request["Tools"], match.group(1))
        header = binding_bytes(request["Tools"])
        require(request["Bindings"] == {"Bytes": len(header), "Sha256": compiled.digest(header)}
                and type(request["Bindings"]["Bytes"]) is int, "REQUEST_BINDING_HEADER")
        package[compiled.BINDINGS] = header
    expected_files = [{"name": name, "bytes": len(data), "sha256": compiled.digest(data)} for name, data in sorted(package.items())]
    require(operation["files"] == expected_files and all(type(row["bytes"]) is int for row in operation["files"])
            and type(operation["package_file_count"]) is int and operation["package_file_count"] == len(package), "OPERATION_PACKAGE_MANIFEST")
    actual_files, directories = compiled.v4.tree_entries(request_path.parent)
    require(actual_files == set(package) and directories == {"wfp_lab"}, "EXACT_PACKAGE_FILE_SET")
    for name, expected in package.items():
        require(read(request_path.parent / name, 524288) == expected, "PACKAGE_BYTES:" + name)
    return request, request_path, production


TOOLCHAIN_ROOT = r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"
SDK_ROOT = r"C:\Program Files (x86)\Windows Kits\10"
TOOLCHAIN_PATHS = {
    "VsDevCmd": TOOLCHAIN_ROOT + r"\Common7\Tools\VsDevCmd.bat",
    "Compiler": TOOLCHAIN_ROOT + r"\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\cl.exe",
    "Linker": TOOLCHAIN_ROOT + r"\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe",
    "Dumpbin": TOOLCHAIN_ROOT + r"\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\dumpbin.exe",
    "Cmd": r"C:\Windows\System32\cmd.exe",
}
SDK_ROLES = (r"Include\10.0.26100.0\um\Windows.h", r"Include\10.0.26100.0\um\winsock2.h",
             r"Include\10.0.26100.0\um\iphlpapi.h", r"Lib\10.0.26100.0\um\x64\Ws2_32.Lib",
             r"Lib\10.0.26100.0\um\x64\Iphlpapi.Lib", r"Lib\10.0.26100.0\ucrt\x64\ucrt.lib")


def toolchain(rows):
    require(type(rows) is list and len(rows) == len(TOOLCHAIN_PATHS) + len(SDK_ROLES), "TOOLCHAIN_SET")
    for row, (role, path) in zip(rows, TOOLCHAIN_PATHS.items()):
        shape(row, {"Role", "Kind", "Path", "Bytes", "Sha256", "FileVersion"}, "TOOLCHAIN_IDENTITY")
        base = {key: value for key, value in row.items() if key != "FileVersion"}
        if role == "Cmd":
            # Compare only the fixed ASCII command path without changing its
            # reported spelling. This is not a filesystem or alias query.
            windows_path(base["Path"])
            require(base["Path"].casefold() == path.casefold(), "CMD_TOOLCHAIN_PATH")
            path = base["Path"]
        file_identity(base, path, role=role, kind="Toolchain", maximum=33554432)
        require(row["FileVersion"] is None or type(row["FileVersion"]) is str and len(row["FileVersion"]) <= 256, "TOOLCHAIN_VERSION")
    for row, role in zip(rows[len(TOOLCHAIN_PATHS):], SDK_ROLES):
        file_identity(row, SDK_ROOT + "\\" + role, role=role, kind="WindowsSdk", maximum=33554432)


def _result(result, operation, request):
    shape(result, {"Schema", "Mode", "RequestSha256", "BuildNonce", "ExecutionNonce", "ApprovalReference", "RequestRoot",
                   "Before", "After", "PostGuestGuardPassed", "WinsockBefore", "WinsockAfter", "Utc", "PrimaryError",
                   "CleanupErrors", "Command", "RawTextEvidence", "EvidenceDirectory", "ResultFileIdentity",
                   "BuildOnlyCompleted", "ToolsBuildOnlyCompleted", "ExecutionRequested", "ExecutionCommandStarted",
                   "Classification", "RequiresExactVmEmergencyOff", "AutomaticRetryCount", "AuditPolicyChanged",
                   "ProductionAuthorized", "WfpAttributionProved", "HardDeadlineProved", "Artifacts", "Toolchain",
                   "ToolBindings", "AppIdQueries", "GeneratedBindings", "ToolExecutionCount", "Sources",
                   "ToolPreparationNonce", "ToolPreparationResultIdentity"}, "RESULT")
    require(type(result["Utc"]) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z", result["Utc"]) is not None,
            "RESULT_UTC")
    toolchain(result["Toolchain"])
    nonce, mode = operation["build_nonce"], operation["mode"]
    expected_root = GUEST_LOCAL + ("\\CNG-A750P0-Diagnostic-Preparation-" if mode == "ToolsBuildOnly" else "\\CNG-A750P0-TcpTuple-Diagnostic-V1-Build-") + nonce
    expected = {"Schema": RESULT_SCHEMA, "Mode": mode, "BuildNonce": nonce,
                "RequestSha256": operation["request_sha256"], "RequestRoot": operation["guest_request_root"],
                "ApprovalReference": request["ApprovalReference"], "EvidenceDirectory": expected_root,
                "ExecutionNonce": "", "Classification": "TOOLS_BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW" if mode == "ToolsBuildOnly" else "BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW"}
    require(all(result.get(key) == value for key, value in expected.items()), "RESULT_BINDING")
    for key in ("PostGuestGuardPassed", "ToolsBuildOnlyCompleted" if mode == "ToolsBuildOnly" else "BuildOnlyCompleted"):
        require(result.get(key) is True, "RESULT_TRUE_FLAG:" + key)
    for key in ("RequiresExactVmEmergencyOff", "ExecutionRequested", "ExecutionCommandStarted", "AuditPolicyChanged", "ProductionAuthorized", "WfpAttributionProved", "HardDeadlineProved", "BuildOnlyCompleted" if mode == "ToolsBuildOnly" else "ToolsBuildOnlyCompleted"):
        require(result.get(key) is False, "RESULT_FALSE_FLAG:" + key)
    require(result.get("PrimaryError") is None and result.get("CleanupErrors") == []
            and type(result.get("AutomaticRetryCount")) is int and result["AutomaticRetryCount"] == 0
            and type(result.get("ToolExecutionCount")) is int and result["ToolExecutionCount"] == 0
            and result.get("Sources") == request["Sources"], "RESULT_ERRORS_OR_SOURCES")
    command = result.get("Command")
    shape(command, {"Started", "ProcessId", "CreationFileTime", "ExitCode", "TimedOut", "ContainmentVerified",
                    "PrimaryError", "CleanupErrors", "ResidualProcesses"}, "COMMAND")
    require(type(command) is dict and command.get("Started") is True and command.get("ContainmentVerified") is True
            and command.get("TimedOut") is False and type(command.get("ExitCode")) is int and command["ExitCode"] == 0
            and command.get("PrimaryError") is None and command.get("CleanupErrors") == []
            and command.get("ResidualProcesses") is None and integer(command.get("ProcessId"), 1, 0xFFFFFFFF)
            and integer(command.get("CreationFileTime"), 1, 0x7FFFFFFFFFFFFFFF), "COMMAND_CONTAINMENT")
    facts_expected = {"Manufacturer": "Microsoft Corporation", "Model": "Virtual Machine", "ComputerName": "DESKTOP-PKUS0NG", "Build": "26300", "Sid": SID, "TimeZone": "China Standard Time"}
    for key in ("Before", "After"):
        facts = result.get(key)
        shape(facts, {*facts_expected, "PhysicalNICs", "IsAdministrator", "Utc", "LocalTime"}, "GUEST_FACTS")
        require(all(type(facts[name]) is str for name in ("Utc", "LocalTime")), "GUEST_GUARD_TIME")
        require(type(facts) is dict and all(facts.get(name) == value for name, value in facts_expected.items())
                and type(facts.get("PhysicalNICs")) is int and facts["PhysicalNICs"] == 0
                and facts.get("IsAdministrator") is True, "GUEST_GUARD:" + key)
    before = result.get("WinsockBefore")
    file_identity(before, before.get("Path") if type(before) is dict else None, role="Winsock", kind="Dependency", maximum=8388608)
    require(result["WinsockBefore"]["Path"].casefold() == r"c:\windows\system32\ws2_32.dll"
            and result.get("WinsockAfter") == result["WinsockBefore"], "WINSOCK_UNCHANGED")
    file_identity(result.get("ResultFileIdentity"), expected_root + "\\result.json", role="PersistedResult", kind="Evidence")
    return expected_root


def _raw_evidence(result, operation, directory, file_map):
    names = {name for name, _ in file_map.values() if name.endswith(".txt")} | {"build.stdout.txt", "build.stderr.txt"}
    raw = result.get("RawTextEvidence")
    shape(raw, {"Schema", "RequestSha256", "OperationNonce", "PerFileLimitBytes", "TotalLimitBytes", "TotalCapturedBytes", "Files", "Complete"}, "RAW")
    require(type(raw) is dict and raw.get("Schema") == "CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_INLINE_TEXT_V1"
            and raw.get("Complete") is True and raw.get("RequestSha256") == operation["request_sha256"]
            and raw.get("OperationNonce") == operation["build_nonce"]
            and type(raw.get("PerFileLimitBytes")) is int and raw["PerFileLimitBytes"] == 262144
            and type(raw.get("TotalLimitBytes")) is int and raw["TotalLimitBytes"] == len(names) * 262144
            and type(raw.get("Files")) is list and len(raw["Files"]) == len(names), "RAW_BINDING")
    seen, total = set(), 0
    for row in raw["Files"]:
        shape(row, {"Name", "State", "ObservedBytes", "ObservedBytesAfter", "CapturedBytes", "CapturedSha256",
                    "ContentBase64", "Partial", "Truncated", "Error"}, "RAW_FILE")
        require(type(row) is dict and type(row.get("Name")) is str and row["Name"] in names
                and row["Name"] not in seen, "RAW_NAME_SET")
        seen.add(row["Name"])
        data = read(directory / row["Name"], 262144)
        require(row.get("State") == "Captured" and row.get("Partial") is False and row.get("Truncated") is False
                and row.get("Error") is None and all(type(row.get(k)) is int and row[k] == len(data)
                for k in ("CapturedBytes", "ObservedBytes", "ObservedBytesAfter"))
                and row.get("CapturedSha256") == compiled.digest(data)
                and decoded_base64(row.get("ContentBase64"), 262144) == data, "RAW_CAPTURE_BYTES")
        total += len(data)
    require(seen == names and type(raw.get("TotalCapturedBytes")) is int and raw["TotalCapturedBytes"] == total, "RAW_TOTAL")
    return names


def _artifacts(result, operation, directory, guest_root, file_map):
    manifest, manifest_raw = read_json(directory / "export-manifest.json", 32768)
    shape(manifest, {"Schema", "BuildNonce", "RequestSha256", "Files", "TotalBytes", "CandidateExecuted", "HostImagesExecuted", "StaticReviewRequired"}, "EXPORT_MANIFEST")
    require(manifest["Schema"] == EXPORT_SCHEMA and manifest["BuildNonce"] == operation["build_nonce"]
            and manifest["RequestSha256"] == operation["request_sha256"] and manifest["CandidateExecuted"] is False
            and manifest["HostImagesExecuted"] is False and manifest["StaticReviewRequired"] is True,
            "EXPORT_BINDING")
    require(type(manifest["Files"]) is list and len(manifest["Files"]) == len(file_map)
            and type(result.get("Artifacts")) is list and len(result["Artifacts"]) == len(file_map), "ARTIFACT_COUNT")
    exported, artifacts = {}, {}
    for row in manifest["Files"]:
        shape(row, {"Role", "Name", "GuestPath", "Bytes", "Sha256"}, "EXPORT_FILE")
        require(type(row["Role"]) is str and row["Role"] in file_map and row["Role"] not in exported, "EXPORT_ROLE_SET")
        exported[row["Role"]] = row
    for row in result["Artifacts"]:
        require(type(row) is dict and type(row.get("Role")) is str and row["Role"] in file_map and row["Role"] not in artifacts, "ARTIFACT_ROLE_SET")
        artifacts[row["Role"]] = row
    content, total = {}, 0
    for role, (name, relative) in file_map.items():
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


def _prior_tools(receipt_path, request, result, root):
    prior, _ = read_json(receipt_path)
    require(prior.get("schema") == SCHEMA and prior.get("mode") == "ToolsBuildOnly"
            and type(prior.get("input_files")) is dict, "TOOLS_RECEIPT_SCHEMA")
    paths = prior["input_files"]
    shape(paths, {"operation", "result", "evidence", "request"}, "TOOLS_RECEIPT_INPUTS")
    require(all(type(value) is str and Path(value).is_absolute() for value in paths.values()), "TOOLS_RECEIPT_PATHS")
    checked = verify(Path(paths["operation"]), Path(paths["result"]), Path(paths["evidence"]), Path(paths["request"]), root=root)
    require(prior == checked, "TOOLS_RECEIPT_RECOMPUTATION")
    require(prior["sources"] == request["Sources"] and prior["tool_bindings"] == request["Tools"]
            and prior["generated_bindings_identity"]["Bytes"] == request["Bindings"]["Bytes"]
            and prior["generated_bindings_identity"]["Sha256"] == request["Bindings"]["Sha256"]
            and result.get("ToolPreparationNonce") == prior["build_nonce"], "TOOL_SOURCE_BINDING")
    actual = result.get("ToolPreparationResultIdentity")
    identity = prior["guest_result_file_identity"]
    file_identity(actual, identity["Path"], role="ToolPreparationResult", kind="Evidence")
    require(all(actual[key] == identity[key] for key in ("Path", "Bytes", "Sha256")), "TOOL_PREPARATION_RESULT_IDENTITY")
    return prior


def verify(operation_path, result_path, evidence_root, request_path=None, *, tools_receipt_path=None, root=ROOT):
    """Return a deterministic receipt or reject. No program or Guest is invoked."""
    operation_path, result_path, directory = Path(operation_path), Path(result_path), Path(evidence_root)
    operation, operation_raw = read_json(operation_path, 65536)
    shape(operation, {"schema", "mode", "build_nonce", "vm_id", "request_sha256", "input_root", "guest_request_root", "guest_driver_sha256", "library_sha256", "source_file_count", "package_file_count", "source_manifest_sha256", "files"}, "OPERATION")
    require(operation["schema"] == OPERATION_SCHEMA and operation["vm_id"] == "4fd64c9b-5e10-401a-a834-d3996200e315", "OPERATION_SCHEMA_VM")
    request, request_path, _ = _source_package(operation, request_path, Path(root))
    result, result_raw = read_json(result_path)
    guest_root = _result(result, operation, request)
    mode = operation["mode"]
    file_map = TOOL_FILES if mode == "ToolsBuildOnly" else WRITER_FILES
    raw_names = _raw_evidence(result, operation, directory, file_map)
    actual_files, directories = compiled.v4.tree_entries(directory)
    require(actual_files == {name for name, _ in file_map.values()} | raw_names | {"export-manifest.json"}
            and not directories, "EXACT_EXPORT_FILE_SET")
    content, manifest_raw = _artifacts(result, operation, directory, guest_root, file_map)
    exports = content["WinsockExports"].decode("utf-8-sig")
    compiled.linked.winsock_exports(exports)
    prior = None
    if mode == "ToolsBuildOnly":
        require(tools_receipt_path is None and result.get("ToolPreparationNonce") == operation["build_nonce"]
                and result.get("ToolPreparationResultIdentity") is None, "TOOLS_PREPARATION_IDENTITY")
        tools = result.get("ToolBindings")
        tool_bindings(tools, operation["build_nonce"])
        header = binding_bytes(tools)
        generated = result.get("GeneratedBindings")
        shape(generated, {"Path", "Bytes", "Sha256", "ContentBase64"}, "GENERATED_BINDINGS")
        require(generated["Path"] == guest_root + "\\" + compiled.BINDINGS
                and type(generated["Bytes"]) is int and generated["Bytes"] == len(header)
                and generated["Sha256"] == compiled.digest(header)
                and decoded_base64(generated["ContentBase64"], 16384) == header, "GENERATED_BINDING_BYTES")
        for tool in tools:
            role = tool["Role"]
            require(len(content[role + "Exe"]) == tool["Bytes"] and compiled.digest(content[role + "Exe"]) == tool["Sha256"], "TOOL_EXPORTED_IMAGE_BINDING")
        image_roles = (("TargetExe", "TargetObject", "TargetImports", "probe"), ("NonTargetExe", "NonTargetObject", "NonTargetImports", "probe"))
    else:
        require(tools_receipt_path is not None, "TOOLS_RECEIPT_REQUIRED")
        prior = _prior_tools(Path(tools_receipt_path), request, result, Path(root))
        require(result.get("ToolBindings") == [] and result.get("GeneratedBindings") is None, "WRITER_RESULT_TOOL_SHAPE")
        tools, generated = request["Tools"], None
        image_roles = (("Exe", "Object", "Imports", "writer"),)
    appid_report = appids(result.get("AppIdQueries"), tools)
    images, stack_review = [], None
    artifacts = {row["Role"]: row for row in result["Artifacts"]}
    for exe, obj, imports, kind in image_roles:
        compiled.linked.objects.verify_object(content[obj])
        object_report = compiled.verify_application_object(content[obj]) if kind == "probe" else None
        compiled.linked.verify_pe(content[exe])
        compiled.verify_imports(content[imports].decode("utf-8-sig"), exports, Path(artifacts[exe]["Path"]), kind, content[obj])
        if kind == "writer":
            stack_review = compiled.audit_stack(content[obj], content[exe])
        images.append({"role": exe, "image_kind": kind, "path": artifacts[exe]["Path"], "bytes": len(content[exe]),
                       "sha256": compiled.digest(content[exe]), "object_sha256": compiled.digest(content[obj]),
                       "application_object_review": object_report})
    return {"schema": SCHEMA, "mode": mode, "build_nonce": operation["build_nonce"],
            "request_sha256": operation["request_sha256"], "source_manifest_sha256": operation["source_manifest_sha256"],
            "sources": request["Sources"], "operation_sha256": compiled.digest(operation_raw),
            "export_manifest_sha256": compiled.digest(manifest_raw), "host_return_sha256": compiled.digest(result_raw),
            "guest_result_file_identity": result["ResultFileIdentity"],
            "exact_build_result_sha256": result["ResultFileIdentity"]["Sha256"],
            "exact_exe_sha256": artifacts["Exe"]["Sha256"] if mode == "BuildOnly" else None,
            "guest_winsock_sha256": result["WinsockBefore"]["Sha256"],
            "object_format_passed": True, "pe_protections_passed": True, "imports_passed": True,
            "fixed_stack_frames_passed": stack_review is not None, "fixed_stack_review": stack_review,
            "images": images, "tool_bindings": tools, "appid_observations": appid_report,
            "generated_bindings_identity": generated,
            "tool_preparation_nonce": result["ToolPreparationNonce"],
            "tool_preparation_result_identity": result["ToolPreparationResultIdentity"],
            "tool_receipt_sha256": compiled.digest(compiled.canonical(prior)) if prior is not None else None,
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
    parser.add_argument("--tools-receipt", type=Path)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    report = verify(args.operation, args.result, args.evidence, args.request, tools_receipt_path=args.tools_receipt)
    if args.receipt is not None:
        compiled.v4.no_reparse(args.receipt)
        with args.receipt.open("xb") as handle:
            handle.write(compiled.canonical(report) + b"\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
