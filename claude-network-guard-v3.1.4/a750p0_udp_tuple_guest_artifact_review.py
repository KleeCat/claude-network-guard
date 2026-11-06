"""Review exact UDP tuple Guest build exports as bounded files, never as programs.

This does not connect to a VM, execute an image, call AppID/WFP APIs or alter
audit policy. AppID and persisted-result identities remain Guest observations;
the copied COFF, PE, imports and inline raw bytes are checked independently.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import struct

import a750p0_tcp_tuple_guest_artifact_review as shared
from a750p0_tcp_tuple_guest_artifact_review import (
    appids, decoded_base64, file_identity, hash_value, integer, local_path, read,
    read_json, shape, windows_path,
)
import a750p0_udp_tuple_compile_review as compiled

canonical = compiled.v4.canonical
digest = compiled.v4.digest
manifest = compiled.tcp.manifest
BINDINGS = compiled.v4.BINDINGS

ROOT = compiled.ROOT
SCHEMA = "CNG_A750P0_UDP_TUPLE_DIAGNOSTIC_V1_GUEST_STATIC_REVIEW_V1"
RESULT_SCHEMA = "CNG_A750P0_UDP_TUPLE_DIAGNOSTIC_V1_GUEST_OPERATION_RESULT_V1"
REQUEST_SCHEMA = "CNG_A750P0_UDP_TUPLE_DIAGNOSTIC_V1_GUEST_REQUEST_V1"
OPERATION_SCHEMA = "CNG_UDP_TUPLE_DIAGNOSTIC_V1_HOST_BUILD_OPERATION_V1"
EXPORT_SCHEMA = "CNG_A750P0_UDP_TUPLE_DIAGNOSTIC_V1_GUEST_STATIC_EXPORT_V1"
GUEST_LOCAL = r"C:\Users\Kleecat\AppData\Local"
LIBRARY_SHA256 = "41B50D685BCBA64CB2B039140D9395E940EA34D1308BA518CEFDE8C706B86568"
DRIVER = "A750P0-UDP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1"
DRIVER_SHA256 = "3C4A61420B055EA9AB0A8BECDDCA0F70E00C2302CEAB850D5550D4BCE2797D05"
SOURCES = (
    "wfp_lab/CNG-WfpLab-A750P0-UdpTuple-Diagnostic-V1.cpp",
    "wfp_lab/CNG-UdpTupleProbe-Diagnostic-V1.cpp",
    "wfp_lab/a750p0_udp_tuple_writer_worker_v1.hpp",
    "a750p0_udp_tuple_evidence_v1.hpp",
    "a750p0_udp_tuple_listener_v1.hpp",
    "a750p0_udp_tuple_listener_windows_v1.hpp",
    "a750p0_udp_tuple_probe_v1.hpp",
    "a750p0_udp_tuple_receiver_session_v1_windows.hpp",
    "a750p0_udp_tuple_sequence_v1.hpp",
    "a750p0_udp_tuple_wfp_v1.hpp",
    "a750p0_udp_tuple_wire_v1.hpp",
    "wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp",
    "a750p0_diagnostic_experiment.hpp",
    "a750p0_endpoint_drain.hpp",
    "a750p0_matrix.hpp",
    "a750p0_probe_diagnostics_v2.hpp",
    "a750p0_sixkey_recovery.hpp",
    "a750p0_endpoint_snapshot_v1_windows.hpp",
    "a750p0_endpoint_snapshot_v1.hpp",
    "a750p0_sixkey_recovery_windows.hpp",
    "a750p0_supervised_worker_windows.hpp",
    "a750p0_owned_listener_windows.hpp",
    "a750p0_event_attribution_windows.hpp",
    "a750p0_event_attribution.hpp",
)
TOOL_FILES = {
    "TargetExe": ("target-pe.bin", r"build\CNG-UdpTupleProbe-Diagnostic-V1-Target.exe"),
    "TargetObject": ("target-object.bin", r"build\CNG-UdpTupleProbe-Diagnostic-V1-Target.obj"),
    "TargetImports": ("target-imports.txt", "target-imports.txt"),
    "NonTargetExe": ("nontarget-pe.bin", r"build\CNG-UdpTupleProbe-Diagnostic-V1-NonTarget.exe"),
    "NonTargetObject": ("nontarget-object.bin", r"build\CNG-UdpTupleProbe-Diagnostic-V1-NonTarget.obj"),
    "NonTargetImports": ("nontarget-imports.txt", "nontarget-imports.txt"),
    "WinsockExports": ("winsock-exports.txt", "winsock-exports.txt"),
}
WRITER_FILES = {
    "Exe": ("writer-pe.bin", r"build\CNG-A750P0-UdpTuple-Diagnostic-V1.exe"),
    "Object": ("writer-object.bin", r"build\CNG-A750P0-UdpTuple-Diagnostic-V1.obj"),
    "Imports": ("writer-imports.txt", "writer-imports.txt"),
    "WinsockExports": ("winsock-exports.txt", "winsock-exports.txt"),
}


def fail(reason):
    raise ValueError("UDP_TUPLE_GUEST_REVIEW_" + reason)


def require(condition, reason):
    if not condition:
        fail(reason)


def tool_bindings(rows, nonce):
    require(type(rows) is list and len(rows) == 2, "TOOL_BINDINGS_SET")
    for row, role in zip(rows, ("Target", "NonTarget")):
        shape(row, {"Role", "Path", "Bytes", "Sha256", "AppIdBytes", "AppIdSha256"}, "TOOL_BINDING")
        expected = GUEST_LOCAL + "\\CNG-A750P0-Diagnostic-Preparation-" + nonce + "\\build\\CNG-UdpTupleProbe-Diagnostic-V1-" + role + ".exe"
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
    lines = ["#pragma once", "// Exact offline Guest UDP tuple diagnostic bindings.",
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


def _source_package(operation, request_path, root):
    nonce, mode = operation["build_nonce"], operation["mode"]
    require(type(nonce) is str and re.fullmatch(r"[a-f0-9]{32}", nonce) is not None
            and mode in {"ToolsBuildOnly", "BuildOnly"}, "OPERATION_MODE_NONCE")
    windows_path(operation["input_root"])
    require(re.fullmatch(r"C:\\CDKTemp\\CNG-Diagnostic-Continuation-[a-f0-9]{32}\\udp-tuple-v1-input-" + nonce,
                         operation["input_root"]) is not None, "OPERATION_INPUT_ROOT")
    require(operation["guest_request_root"] == GUEST_LOCAL + "\\CNG-A750P0-UdpTuple-Diagnostic-V1-Package-" + nonce,
            "OPERATION_GUEST_REQUEST_ROOT")
    if request_path is None:
        request_path = local_path(operation["input_root"]) / "request.json"
    request_path = Path(request_path)
    require(request_path.name == "request.json", "REQUEST_FILENAME")
    request, raw = read_json(request_path, 32768)
    shape(request, {"Schema", "BuildNonce", "ApprovalReference", "Sources", "Bindings", "Tools"}, "REQUEST")
    require(request["Schema"] == REQUEST_SCHEMA and request["BuildNonce"] == nonce
            and digest(raw) == operation["request_sha256"]
            and type(request["ApprovalReference"]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._:/#-]{0,159}", request["ApprovalReference"]) is not None,
            "REQUEST_BINDING")
    production = compiled.read_inputs(root)
    source_pins = compiled.validate_inputs(production)
    require(set(production) == set(SOURCES), "PRODUCTION_SOURCE_SET")
    expected_sources = [{"Name": name, "Bytes": len(production[name]), "Sha256": digest(production[name])} for name in SOURCES]
    require(request["Sources"] == expected_sources and all(type(row["Bytes"]) is int for row in request["Sources"]), "SOURCE_MANIFEST")
    require(operation["source_manifest_sha256"] == digest(canonical(source_pins))
            and type(operation["source_file_count"]) is int and operation["source_file_count"] == len(SOURCES), "SOURCE_MANIFEST_DIGEST")
    driver = read(request_path.parent / DRIVER, 262144)
    library = read(Path(root) / "wfp_lab/A750P0-DIAGNOSTIC-GUEST-BUILD.ps1", 262144)
    require(operation["guest_driver_sha256"] == digest(driver) == DRIVER_SHA256
            and operation["library_sha256"] == digest(library) == LIBRARY_SHA256, "DRIVER_LIBRARY_PINS")
    package = {**production, DRIVER: driver,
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
        require(request["Bindings"] == {"Bytes": len(header), "Sha256": digest(header)}
                and type(request["Bindings"]["Bytes"]) is int, "REQUEST_BINDING_HEADER")
        package[BINDINGS] = header
    expected_files = [{"name": name, "bytes": len(data), "sha256": digest(data)} for name, data in sorted(package.items())]
    require(operation["files"] == expected_files and all(type(row["bytes"]) is int for row in operation["files"])
            and type(operation["package_file_count"]) is int and operation["package_file_count"] == len(package), "OPERATION_PACKAGE_MANIFEST")
    actual_files, directories = compiled.v4.tree_entries(request_path.parent)
    require(actual_files == set(package) and directories == {"wfp_lab"}, "EXACT_PACKAGE_FILE_SET")
    for name, expected in package.items():
        require(read(request_path.parent / name, 524288) == expected, "PACKAGE_BYTES:" + name)
    return request, request_path, production


def _result(result, operation, request):
    # The earlier reviewer owns the common build-result policy. Establish the
    # exact UDP-specific fields before adapting just those fields for its check.
    nonce, mode = operation["build_nonce"], operation["mode"]
    leaf = "Diagnostic-Preparation-" if mode == "ToolsBuildOnly" else "UdpTuple-Diagnostic-V1-Build-"
    guest_root = GUEST_LOCAL + "\\CNG-A750P0-" + leaf + nonce
    require(result.get("Schema") == RESULT_SCHEMA and result.get("EvidenceDirectory") == guest_root
            and result.get("RequestRoot") == operation["guest_request_root"], "RESULT_BINDING")
    identity = result.get("ResultFileIdentity")
    file_identity(identity, guest_root + "\\result.json", role="PersistedResult", kind="Evidence")
    shared_root = guest_root.replace("UdpTuple", "TcpTuple")
    common = {**result, "Schema": shared.RESULT_SCHEMA, "EvidenceDirectory": shared_root,
              "ResultFileIdentity": {**identity, "Path": shared_root + "\\result.json"}}
    shared._result(common, operation, request)
    return guest_root


def _raw_evidence(result, operation, directory, file_map):
    raw = result.get("RawTextEvidence")
    require(type(raw) is dict and raw.get("Schema") == "CNG_A750P0_UDP_TUPLE_DIAGNOSTIC_V1_INLINE_TEXT_V1",
            "RAW_SCHEMA")
    common = {**raw, "Schema": "CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_INLINE_TEXT_V1"}
    return shared._raw_evidence({**result, "RawTextEvidence": common}, operation, directory, file_map)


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
        require(len(data) == row["Bytes"] and digest(data) == row["Sha256"], "EXPORTED_ARTIFACT_BYTES")
        total += len(data)
        content[role] = data
    require(type(manifest["TotalBytes"]) is int and total == manifest["TotalBytes"] and 0 < total <= 8388608, "EXPORT_TOTAL")
    return content, manifest_raw


def _prior_tools(receipt_path, request, result, root):
    prior, prior_raw = read_json(receipt_path)
    require(prior.get("schema") == SCHEMA and prior.get("mode") == "ToolsBuildOnly"
            and type(prior.get("input_files")) is dict, "TOOLS_RECEIPT_SCHEMA")
    paths = prior["input_files"]
    shape(paths, {"operation", "result", "evidence", "request"}, "TOOLS_RECEIPT_INPUTS")
    require(all(type(value) is str and Path(value).is_absolute() for value in paths.values()), "TOOLS_RECEIPT_PATHS")
    checked = verify(Path(paths["operation"]), Path(paths["result"]), Path(paths["evidence"]), Path(paths["request"]), root=root)
    checked_bytes = canonical(checked)
    require(prior_raw in (checked_bytes, checked_bytes + b"\n"), "TOOLS_RECEIPT_RECOMPUTATION")
    require(prior["sources"] == request["Sources"] and prior["tool_bindings"] == request["Tools"]
            and prior["generated_bindings_identity"]["Bytes"] == request["Bindings"]["Bytes"]
            and prior["generated_bindings_identity"]["Sha256"] == request["Bindings"]["Sha256"]
            and result.get("ToolPreparationNonce") == prior["build_nonce"], "TOOL_SOURCE_BINDING")
    actual = result.get("ToolPreparationResultIdentity")
    identity = prior["guest_result_file_identity"]
    file_identity(actual, identity["Path"], role="ToolPreparationResult", kind="Evidence")
    require(all(actual[key] == identity[key] for key in ("Path", "Bytes", "Sha256")), "TOOL_PREPARATION_RESULT_IDENTITY")
    return prior


def _pe_imports(image, winsock):
    """Read the ordinary AMD64 import lookup table of an already vetted PE."""
    pe = struct.unpack_from("<I", image, 60)[0]
    section_count, = struct.unpack_from("<H", image, pe + 6)
    optional_size, = struct.unpack_from("<H", image, pe + 20)
    optional = pe + 24
    section_table = optional + optional_size
    directory_count, = struct.unpack_from("<I", image, optional + 108)
    require(directory_count >= 2 and optional_size >= 128, "PE_IMPORT_DIRECTORY_MISSING")
    directory_rva, directory_size = struct.unpack_from("<II", image, optional + 120)
    require(directory_rva != 0 and 40 <= directory_size <= 20 * 257, "PE_IMPORT_DIRECTORY_RANGE")
    sections = [
        struct.unpack_from("<IIII", image, section_table + 40 * index + 8)
        for index in range(section_count)
    ]

    def location(rva, width):
        matches = []
        for virtual_size, base, raw_size, offset in sections:
            length = min(virtual_size, raw_size)
            if rva >= base and rva - base + width <= length:
                matches.append((offset + rva - base, offset + length))
        require(len(matches) == 1, "PE_IMPORT_RVA_UNBACKED_OR_AMBIGUOUS")
        return matches[0]

    def string(rva, pattern):
        start, limit = location(rva, 1)
        end = image.find(b"\0", start, min(limit, start + 257))
        require(end > start and re.fullmatch(pattern, image[start:end]) is not None, "PE_IMPORT_STRING")
        return image[start:end].decode("ascii")

    base, _ = location(directory_rva, directory_size)
    modules, origins = set(), {}
    imported = 0
    for offset in range(base, base + directory_size - 19, 20):
        lookup, stamp, chain, module_rva, address = struct.unpack_from("<IIIII", image, offset)
        if not (lookup or stamp or chain or module_rva or address):
            require(bool(origins), "PE_IMPORT_EMPTY")
            return modules, set(origins), origins
        require(module_rva and address, "PE_IMPORT_DESCRIPTOR")
        module = string(module_rva, rb"[A-Za-z0-9_.-]+\.[Dd][Ll][Ll]").casefold()
        require(module not in modules, "PE_IMPORT_DUPLICATE_DLL")
        modules.add(module)
        start, limit = location(lookup or address, 8)
        symbols = set()
        for slot in range(start, limit - 7, 8):
            thunk, = struct.unpack_from("<Q", image, slot)
            if not thunk:
                break
            imported += 1
            require(imported <= 8192, "PE_IMPORT_SYMBOL_BOUND")
            if thunk & (1 << 63):
                ordinal = thunk & 0xFFFF
                names = winsock.get(ordinal, set())
                require(module == "ws2_32.dll" and thunk == (1 << 63) | ordinal and len(names) == 1,
                        "PE_IMPORT_ORDINAL")
                symbol = next(iter(names))
            else:
                require(0 < thunk <= 0xFFFFFFFD, "PE_IMPORT_NAME_RVA")
                location(thunk, 3)
                symbol = string(thunk + 2, rb"[A-Za-z_?][A-Za-z0-9_?@$]*")
            require(symbol not in symbols, "PE_IMPORT_DUPLICATE_SYMBOL")
            symbols.add(symbol)
            origins.setdefault(symbol, set()).add(module)
        else:
            fail("PE_IMPORT_THUNK_UNTERMINATED")
        require(bool(symbols), "PE_IMPORT_DLL_EMPTY")
    fail("PE_IMPORT_DIRECTORY_UNTERMINATED")


def _verify_image(image, object_raw, imports, exports, winsock, path, kind):
    compiled.linked.objects.verify_object(object_raw)
    compiled.verify_pe(image)
    frames = compiled.stack.CompiledFrames(object_raw)
    compiled.check_imports(Path(path), kind, imports, exports, object_raw, frames)
    dumped = compiled.tcp.parsed_imports(imports, exports, allow_winsock_ordinals=True)
    require(_pe_imports(image, winsock) == dumped, "PE_IMPORTS_AND_DUMP_DISAGREE")
    return compiled.audit_stack(frames, image, kind)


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
    winsock = compiled.linked.winsock_exports(exports)
    prior = None
    if mode == "ToolsBuildOnly":
        require(tools_receipt_path is None and result.get("ToolPreparationNonce") == operation["build_nonce"]
                and result.get("ToolPreparationResultIdentity") is None, "TOOLS_PREPARATION_IDENTITY")
        tools = result.get("ToolBindings")
        tool_bindings(tools, operation["build_nonce"])
        header = binding_bytes(tools)
        generated = result.get("GeneratedBindings")
        shape(generated, {"Path", "Bytes", "Sha256", "ContentBase64"}, "GENERATED_BINDINGS")
        require(generated["Path"] == guest_root + "\\" + BINDINGS
                and type(generated["Bytes"]) is int and generated["Bytes"] == len(header)
                and generated["Sha256"] == digest(header)
                and decoded_base64(generated["ContentBase64"], 16384) == header, "GENERATED_BINDING_BYTES")
        for tool in tools:
            role = tool["Role"]
            require(len(content[role + "Exe"]) == tool["Bytes"] and digest(content[role + "Exe"]) == tool["Sha256"], "TOOL_EXPORTED_IMAGE_BINDING")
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
        frame_review = _verify_image(content[exe], content[obj], content[imports].decode("utf-8-sig"),
                                     exports, winsock, artifacts[exe]["Path"], kind)
        if kind == "writer":
            stack_review = frame_review
            for tool in tools:
                require((tool["Path"] + "\0").encode("utf-16-le") in content[exe], "PE_BINDING_PATH_MISSING")
                for key in ("Sha256", "AppIdSha256"):
                    require((tool[key] + "\0").encode("ascii") in content[exe], "PE_BINDING_HASH_MISSING")
        images.append({"role": exe, "image_kind": kind, "path": artifacts[exe]["Path"], "bytes": len(content[exe]),
                       "sha256": digest(content[exe]), "object_sha256": digest(content[obj]),
                       "imports_sha256": digest(content[imports]), "fixed_stack_review": frame_review})
    for key in ("sha256", "object_sha256"):
        require(len({row[key] for row in images}) == len(images), "DISTINCT_IMAGE_ROLE_BYTES:" + key)
    return {"schema": SCHEMA, "mode": mode, "build_nonce": operation["build_nonce"],
            "request_sha256": operation["request_sha256"], "source_manifest_sha256": operation["source_manifest_sha256"],
            "sources": request["Sources"], "operation_sha256": digest(operation_raw),
            "export_manifest_sha256": digest(manifest_raw), "host_return_sha256": digest(result_raw),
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
            "tool_receipt_sha256": digest(canonical(prior)) if prior is not None else None,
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
    parser.add_argument("--source-root", type=Path, default=ROOT)
    args = parser.parse_args()
    report = verify(args.operation, args.result, args.evidence, args.request, tools_receipt_path=args.tools_receipt, root=args.source_root)
    if args.receipt is not None:
        compiled.v4.no_reparse(args.receipt)
        with args.receipt.open("xb") as handle:
            handle.write(canonical(report) + b"\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
