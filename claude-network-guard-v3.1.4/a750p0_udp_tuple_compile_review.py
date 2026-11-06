"""Stage and statically review only the four hosted Windows UDP tuple images.

The job uses fabricated bindings for compilation. No image is executed, loaded,
uploaded or deployed, and the reviewer never accesses a Guest or its network.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct

import a750p0_diagnostic_coff_review as coff
import a750p0_diagnostic_source_review as tools
import a750p0_diagnostic_v4_compile_review as v4
import a750p0_diagnostic_v4_stack_review as stack
import a750p0_tcp_tuple_compile_review as tcp
import a750p0_v3_link_review as linked

ROOT = Path(__file__).resolve().parent
JOB = "windows-udp-tuple-diagnostic-v1-compile-review"
STAGE = "cng-a750p0-udp-tuple-v1-compile-review"
WRITER_SOURCE = "wfp_lab/CNG-WfpLab-A750P0-UdpTuple-Diagnostic-V1.cpp"
PROBE_SOURCE = "wfp_lab/CNG-UdpTupleProbe-Diagnostic-V1.cpp"
SOURCES = frozenset(v4.SOURCE_MANIFEST) | {
    WRITER_SOURCE, PROBE_SOURCE, "wfp_lab/a750p0_udp_tuple_writer_worker_v1.hpp",
    "a750p0_udp_tuple_evidence_v1.hpp", "a750p0_udp_tuple_listener_v1.hpp",
    "a750p0_udp_tuple_listener_windows_v1.hpp", "a750p0_udp_tuple_probe_v1.hpp",
    "a750p0_udp_tuple_receiver_session_v1_windows.hpp", "a750p0_udp_tuple_sequence_v1.hpp",
    "a750p0_udp_tuple_wfp_v1.hpp", "a750p0_udp_tuple_wire_v1.hpp",
}
IMAGES = {
    "udp-tuple-readonly": "readonly",
    "CNG-A750P0-UdpTuple-Diagnostic-V1": "writer",
    "CNG-UdpTupleProbe-Diagnostic-V1-Target": "probe",
    "CNG-UdpTupleProbe-Diagnostic-V1-NonTarget": "probe",
}
EXPORTS = "winsock-exports.txt"
FIXTURE_BINDINGS = v4.FIXTURE_BINDINGS.replace(
    b"CNG-LabProbe-Diagnostic-V2-", b"CNG-UdpTupleProbe-Diagnostic-V1-")
OWNER_FILE = "owner.json"
OUTPUT_FILES = {name + ext for name in IMAGES for ext in (".obj", ".exe", "-imports.txt")} | {EXPORTS}


def fail(reason):
    raise ValueError("UDP_TUPLE_COMPILE_REVIEW_" + reason)


def validate_inputs(inputs):
    if set(inputs) != SOURCES or any(not isinstance(raw, bytes) or not 0 < len(raw) <= 524288 for raw in inputs.values()):
        fail("EXACT_BOUNDED_SOURCE_SET_REQUIRED")
    pins = tcp.manifest(inputs)
    for name, identity in v4.SOURCE_MANIFEST.items():
        if pins[name] != identity:
            fail("FROZEN_V4_SOURCE_CHANGED:" + name)
    visited, pending, bindings = set(), [WRITER_SOURCE, PROBE_SOURCE], 0
    while pending:
        name = pending.pop()
        if name in visited:
            continue
        if name not in inputs:
            fail("INCLUDE_OUTSIDE_CLOSED_SOURCE_SET:" + name)
        visited.add(name)
        for dependency in tcp.include_dependencies(name, inputs[name]):
            if dependency == v4.BINDINGS:
                bindings += 1
            else:
                pending.append(dependency)
    if visited != SOURCES or bindings != 1:
        fail("RECURSIVE_INCLUDE_CLOSURE_MISMATCH")
    return pins


def read_inputs(root):
    v4.no_reparse(root / v4.BINDINGS)
    if (root / v4.BINDINGS).exists():
        fail("CHECKOUT_BINDINGS_FORBIDDEN")
    return {name: v4.bounded_read(root / name, 524288) for name in SOURCES}


def hosted_context():
    if (os.name != "nt" or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_OS") != "Windows"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        fail("HOSTED_WINDOWS_REQUIRED")
    temporary = Path(os.environ.get("RUNNER_TEMP", ""))
    if not temporary.is_absolute():
        fail("ABSOLUTE_RUNNER_TEMP_REQUIRED")
    v4.no_reparse(temporary)
    destination = temporary.resolve(strict=True) / STAGE
    v4.validate_destination(destination)
    owner = {key: os.environ.get(key, "") for key in (
        "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB", "GITHUB_SHA")}
    if (owner["GITHUB_JOB"] != JOB or not re.fullmatch(r"[0-9a-f]{40}", owner["GITHUB_SHA"])
            or any(not re.fullmatch(r"[1-9][0-9]*", owner[key])
                   for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))):
        fail("EXACT_RUN_OWNER_REQUIRED")
    return destination, owner


def stage_sources(inputs):
    return {**{mode + "/" + name: raw for mode in ("readonly", "writer") for name, raw in inputs.items()},
            "writer/" + v4.BINDINGS: FIXTURE_BINDINGS}


def receipt_for(destination, owner, sources):
    pins = tcp.manifest(sources)
    return {
        "schema": "CNG_A750P0_UDP_TUPLE_COMPILE_REVIEW_V1",
        "path": str(destination), "owner": owner, "source_copies": pins,
        "source_copies_sha256": v4.digest(v4.canonical(pins)),
        "binding_kind": "FABRICATED_NOT_GUEST_IDENTITIES", "image_roles": IMAGES,
        "scope": "COMPILE_LINK_STATIC_REVIEW_DELETE_ONLY", "images_executed": False,
        "guest_accessed": False, "production_authorized": False,
        "runtime_activation_authorized": False, "binary_upload_authorized": False,
    }


def verify_tree(destination, receipt, sources, outputs):
    v4.validate_destination(destination)
    saved = tools.load_json(v4.bounded_read(destination / OWNER_FILE, 65536))
    if saved != receipt:
        fail("OWNER_OR_SOURCE_RECEIPT_CHANGED")
    files, directories = v4.tree_entries(destination)
    expected = set(sources) | {OWNER_FILE}
    allowed = expected | OUTPUT_FILES
    if outputs is None:
        if not files <= allowed or not directories <= v4.expected_directories(allowed):
            fail("CLEANUP_FILE_SET_OUTSIDE_OWNED_SCOPE")
        return
    if outputs:
        expected = allowed
    if files != expected or directories != v4.expected_directories(expected):
        fail("EXACT_STAGE_FILE_SET_REQUIRED")
    for name, raw in sources.items():
        if v4.bounded_read(destination / name, len(raw)) != raw:
            fail("STAGED_SOURCE_CHANGED:" + name)


def prepare(destination, receipt, sources):
    destination.mkdir(exist_ok=False)
    (destination / OWNER_FILE).write_bytes(v4.canonical(receipt))
    for name, raw in sources.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(raw)
    verify_tree(destination, receipt, sources, False)


KERNEL = frozenset({"kernel32.dll", "kernelbase.dll"})
PROBE_KERNEL = frozenset({"GetStdHandle", "GetFileType", "WriteFile", "GetTickCount64",
                         "GetSystemTimePreciseAsFileTime"})
WINSOCK_CONVERSIONS = frozenset({"htons", "ntohs"})
PROBE_SOCKET = frozenset({
    "WSAStartup", "WSACleanup", "WSASocketW", "WSAGetLastError",
    "bind", "connect", "send", "recv", "getsockopt", "getsockname", "setsockopt", "closesocket",
})
WRITER_SOCKET = frozenset({
    "WSAStartup", "WSACleanup", "WSASocketW", "WSAGetLastError", "__WSAFDIsSet",
    "bind", "getsockname", "setsockopt", "closesocket", "recvfrom", "sendto", "select", "ioctlsocket",
})
# The pinned V4 translation unit can still contribute its legacy TCP listener
# imports. Its renamed entry must stay unreachable from the new wmain.
LEGACY_LISTENER_SOCKET = frozenset({"listen", "accept", "htonl"})
WRITER_WFP = frozenset({
    "FwpmEngineOpen0", "FwpmEngineClose0", "FwpmEngineGetOption0", "FwpmFreeMemory0",
    "FwpmProviderAdd0", "FwpmSubLayerAdd0", "FwpmFilterAdd0",
    "FwpmProviderGetByKey0", "FwpmSubLayerGetByKey0", "FwpmFilterGetByKey0", "FwpmFilterGetById0",
    "FwpmTransactionBegin0", "FwpmTransactionAbort0", "FwpmTransactionCommit0",
    "FwpmGetAppIdFromFileName0", "FwpmLayerGetByKey0",
    "FwpmNetEventCreateEnumHandle0", "FwpmNetEventEnum2", "FwpmNetEventDestroyEnumHandle0",
})
WRITER_IPHELPER = frozenset({"GetAdaptersAddresses", "GetExtendedTcpTable", "GetExtendedUdpTable"})
WRITER_KERNEL = frozenset({
    "CreateProcessW", "CreateJobObjectW", "SetInformationJobObject", "QueryInformationJobObject",
    "UpdateProcThreadAttribute", "IsProcessInJob", "QueryFullProcessImageNameW",
    "CreateFileMappingW", "MapViewOfFile", "OpenProcess", "GetProcessTimes",
    "GetSystemTimePreciseAsFileTime",
})
WRITER_ADVAPI = frozenset({
    "CryptAcquireContextW", "CryptCreateHash", "CryptDestroyHash", "CryptGetHashParam",
    "CryptHashData", "CryptReleaseContext", "RegGetValueW",
})
NATIVE_OR_LOADER = re.compile(r"^(?:Nt[A-Z]|Zw[A-Z]|Ldr[A-Z]|LoadLibrary|GetProcAddress)")
PROBE_EXTRA_CAPABILITY = re.compile(
    r"^(?:CreateFile|ReadFile|DeleteFile|CopyFile|MoveFile|ReplaceFile|SetFile|"
    r"FlushFile|FindFirst|FindNext|CreateDirectory|RemoveDirectory|SetEnvironmentVariable|"
    r"CreateThread|CreateJobObject|MapViewOfFile|"
    r"SetStdHandle|CreateEvent|SetEvent|CreatePipe|CreateNamedPipe|GetNamedPipe|"
    r"GetExtended|GetAdapters|WaitFor|Sleep|DeviceIoControl|WSAIoctl|"
    r"CreateToolhelp32Snapshot|WinSock|WSAConnect|WSARecv|WSASend)", re.IGNORECASE)
WRITER_EXTRA_CAPABILITY = re.compile(
    r"^(?:CreateRemoteThread|OpenThread|CreateThread|GetThreadContext|SetThreadContext|"
    r"SetWindowsHook|QueueUserAPC|DeviceIoControl|WSAIoctl|Audit|Fwps|"
    r"RegSet|RegCreate|RegDelete|CreateNamedPipe|CreateService|OpenSCManager)", re.IGNORECASE)
CRT_API_DLL = re.compile(r"api-ms-win-crt-[a-z0-9-]+-l1-1-0\.dll")


def require_origins(origins, required, allowed, role):
    missing = required - origins.keys()
    if missing:
        fail(role + "_REQUIRED_IMPORT_MISSING:" + sorted(missing)[0])
    for name in sorted(required):
        if not origins[name] <= allowed:
            fail(role + "_IMPORT_WRONG_MODULE:" + name)


def check_module(origins, module, required, optional, role):
    require_origins(origins, required, {module}, role)
    for name in sorted(origins):
        modules = origins[name]
        if module in modules and (name not in required | optional or modules != {module}):
            fail(role + "_UNEXPECTED_MODULE_IMPORT:" + module + ":" + name)


def native_surface_forbidden(name):
    return (tcp.APPLICATION_INJECTION_FORBIDDEN.match(name) or NATIVE_OR_LOADER.match(name)
            or linked.FORBIDDEN_IMPORT.fullmatch(name))


def check_imports(target, kind, imports, exports, object_raw, compiled):
    v4.dump_target(imports, target)
    if kind == "readonly":
        v4.verify_imports(imports, exports, target, "readonly", payload_object=object_raw)
        # Also reject a native/loader path and any loaded networking DLL in
        # the dry image, even if a new import were not in the older denylist.
        dlls, symbols, _ = tcp.parsed_imports(imports, exports, allow_winsock_ordinals=False)
        if dlls & {"ws2_32.dll", "fwpuclnt.dll", "iphlpapi.dll"}:
            fail("READONLY_NETWORK_DLL")
        if any(native_surface_forbidden(coff._normalize(name)) for name in symbols):
            fail("READONLY_NATIVE_OR_LOADER_IMPORT")
        return

    # The Probe uses the stronger full ordinary COFF parser before any
    # linked-CRT exception is considered. The Writer intentionally owns WFP.
    if kind == "probe":
        coff.verify_payload_object(object_raw)
    undefined = set()
    for symbol, _, section, _, storage in compiled.symbols.values():
        name = coff._normalize(symbol)
        if section == 0 and storage == 2:
            undefined.add(name)
        if native_surface_forbidden(name):
            fail("APPLICATION_FORBIDDEN_SYMBOL:" + symbol)
        if kind == "probe" and PROBE_EXTRA_CAPABILITY.match(name):
            fail("PROBE_FORBIDDEN_APPLICATION_SYMBOL:" + symbol)
        if kind == "writer" and WRITER_EXTRA_CAPABILITY.match(name):
            fail("WRITER_FORBIDDEN_APPLICATION_SYMBOL:" + symbol)

    dlls, symbols, origins = tcp.parsed_imports(imports, exports, allow_winsock_ordinals=True)
    allowed = linked.ALLOWED_DLLS if kind == "writer" else tools.DLLS | {"ws2_32.dll"}
    for dll in sorted(dlls):
        if dll not in allowed and not CRT_API_DLL.fullmatch(dll):
            fail("UNEXPECTED_IMPORT_DLL:" + dll)
    if kind == "probe":
        required = PROBE_KERNEL | PROBE_SOCKET
        if required - undefined:
            fail("PROBE_REQUIRED_APPLICATION_SYMBOL:" + sorted(required - undefined)[0])
        require_origins(origins, PROBE_KERNEL, KERNEL, "PROBE_KERNEL")
        check_module(origins, "ws2_32.dll", PROBE_SOCKET, WINSOCK_CONVERSIONS, "PROBE_SOCKET")
    else:
        require_origins(origins, WRITER_KERNEL, KERNEL, "WRITER_KERNEL")
        check_module(origins, "fwpuclnt.dll", WRITER_WFP, set(), "WRITER_WFP")
        check_module(origins, "iphlpapi.dll", WRITER_IPHELPER, set(), "WRITER_IPHELPER")
        check_module(origins, "advapi32.dll", WRITER_ADVAPI, set(), "WRITER_ADVAPI")
        check_module(origins, "ws2_32.dll", WRITER_SOCKET,
                     WINSOCK_CONVERSIONS | LEGACY_LISTENER_SOCKET, "WRITER_SOCKET")
    for symbol in sorted(symbols):
        name = coff._normalize(symbol)
        modules = origins[symbol]
        # Same narrow MSVC CRT exceptions as the reviewed TCP Probe. No
        # corresponding forbidden reference can pass the application COFF gate.
        if kind == "probe" and (
                (symbol == "TerminateProcess" and modules <= KERNEL)
                or (symbol in tcp.LINK_ADDED_CRT_REGISTRATION_IMPORTS and modules == {tcp.CRT_REGISTRATION_DLL})):
            continue
        if native_surface_forbidden(name):
            fail("FORBIDDEN_IMPORT:" + symbol)
        if kind == "probe" and (tools.FORBIDDEN.match(name) or PROBE_EXTRA_CAPABILITY.match(name)):
            fail("PROBE_FORBIDDEN_IMPORT:" + symbol)
        if kind == "writer" and WRITER_EXTRA_CAPABILITY.match(name):
            fail("WRITER_FORBIDDEN_IMPORT:" + symbol)


# Distinct worker and receiver roots are conservatively charged even when their
# callbacks also appear in the parent's local COFF code-reference graph.
WRITER_FRAMES = {
    "preflight": r"^\?Preflight@UdpTupleBackend@",
    "phase_capture": r"^\?CapturePhase@UdpTupleBackend@",
    "recovery": r"^\?ObserveRecovery@UdpTupleBackend@",
    "endpoint": r"^\?ObserveEndpoint@UdpTupleBackend@",
    "events": r"^\?ObserveEvents@UdpTupleBackend@",
    "action": r"^\?RunUdpTupleAction@",
    "native_run": r"^\?\?\$Run@UUdpTuplePayload@",
    "worker": r"^\?UdpTupleWorker@",
    "worker_phase": r"^\?RunUdpTuplePhase@",
    "worker_matrix": r"^\?RunUdpTupleMatrix@",
    "worker_events": r"^\?RunUdpTupleEvents@",
    "listener_start": r"^\?Start@Session@udp_tuple_receiver_session_v1@p0@cng@@",
    "listener_stop": r"^\?Stop@Session@udp_tuple_receiver_session_v1@p0@cng@@",
    "listener": r"^\?Run@windows@udp_tuple_listener_v1@p0@cng@@",
}


def audit_stack(compiled, image_raw, kind):
    patterns = {"main": r"^wmain$"}
    if kind == "writer":
        patterns.update(WRITER_FRAMES)
    frames = {}
    for label, pattern in patterns.items():
        matches = [(name, key) for name, key in compiled.functions.items() if re.match(pattern, name)]
        if len(matches) != 1 or matches[0][1] not in compiled.frames:
            fail("REQUIRED_COMPILED_FRAME:" + label)
        frames[label] = matches[0]

    def reachable(root):
        visited, pending = set(), [root]
        while pending:
            key = pending.pop()
            if key not in visited:
                visited.add(key)
                pending.extend(compiled.graph[key])
        return visited

    reached = reachable(frames["main"][1])
    if any(key in reached for name, key in compiled.functions.items() if "CngUnusedLegacyV4Entry" in name):
        fail("LEGACY_WRITER_ENTRY_REACHABLE")
    for label, (_, key) in frames.items():
        if key not in reached:
            fail("REQUIRED_COMPILED_PATH_NOT_REACHABLE:" + label)

    reserve = stack.stack_reserve(image_raw)
    roots = ("main", "worker", "listener") if kind == "writer" else ("main",)
    # Keep the receipt structure identical before and after JSON replay.
    chains = {label: list(compiled.longest_chain(frames[label][1])) for label in roots}
    maximum = max(row[0] for row in chains.values())
    if maximum + stack.UNMODELED_HEADROOM > reserve:
        fail("COMPILED_STACK_BUDGET:" + str(maximum))
    return {
        "reserve_bytes": reserve, "unmodeled_headroom_bytes": stack.UNMODELED_HEADROOM,
        "maximum_compiled_bytes": maximum, "compiled_chains": chains,
        "required_frames": {label: {"symbol": name, "bytes": compiled.frames[key]}
                            for label, (name, key) in frames.items()},
        "runtime_stack_bound_proved": False,
    }


def verify_pe(image_raw):
    linked.verify_pe(image_raw)
    optional = struct.unpack_from("<I", image_raw, 60)[0] + 24
    # Require the flag requested explicitly on the x64 link and reject delay
    # imports, which would escape the ordinary role import table.
    if not struct.unpack_from("<H", image_raw, optional + 70)[0] & 0x20:
        fail("HIGH_ENTROPY_ASLR_REQUIRED")
    directories = struct.unpack_from("<I", image_raw, optional + 108)[0]
    if directories > 13:
        optional_bytes = struct.unpack_from("<H", image_raw, optional - 4)[0]
        if optional_bytes < 112 + 14 * 8 or any(
                struct.unpack_from("<II", image_raw, optional + 112 + 13 * 8)):
            fail("DELAY_IMPORTS_FORBIDDEN")


def verify_outputs(destination):
    exports = v4.bounded_read(destination / EXPORTS, v4.MAX_DUMP_BYTES).decode("utf-8-sig")
    linked.winsock_exports(exports)
    print("UDP_TUPLE_WINSOCK_EXPORTS_BEGIN")
    print(exports)
    print("UDP_TUPLE_WINSOCK_EXPORTS_END")
    identities = {}
    for name, kind in IMAGES.items():
        target = destination / (name + ".exe")
        object_raw = v4.bounded_read(destination / (name + ".obj"), v4.MAX_OBJECT_BYTES)
        image_raw = v4.bounded_read(target, v4.MAX_EXE_BYTES)
        dump = v4.bounded_read(destination / (name + "-imports.txt"), v4.MAX_DUMP_BYTES)
        imports = dump.decode("utf-8-sig")
        try:
            linked.objects.verify_object(object_raw)
            verify_pe(image_raw)
            compiled = stack.CompiledFrames(object_raw)
            check_imports(target, kind, imports, exports, object_raw, compiled)
            stack_report = audit_stack(compiled, image_raw, kind)
        finally:
            print("UDP_TUPLE_IMPORTS_BEGIN=" + target.name)
            print(imports)
            print("UDP_TUPLE_IMPORTS_END=" + target.name)
        identities[name] = {
            "kind": kind, "object_sha256": v4.digest(object_raw), "object_bytes": len(object_raw),
            "pe_sha256": v4.digest(image_raw), "pe_bytes": len(image_raw), "imports_sha256": v4.digest(dump),
        }
        print("UDP_TUPLE_COMPILED_IMAGE=" + json.dumps({
            "name": target.name, **identities[name], "stack": stack_report,
            "images_executed": False,
        }, sort_keys=True))
    for key in ("object_sha256", "pe_sha256"):
        if len({value[key] for value in identities.values()}) != len(IMAGES):
            fail("DISTINCT_IMAGE_ROLE_BYTES_REQUIRED:" + key)
    print("UDP_TUPLE_NATIVE_COMPILE_ONLY=True")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("check", "prepare", "verify", "cleanup"))
    operation = parser.parse_args().operation
    inputs = read_inputs(ROOT)
    pins = validate_inputs(inputs)
    if operation == "check":
        print(v4.canonical(pins).decode("utf-8"))
        return
    destination, owner = hosted_context()
    sources = stage_sources(inputs)
    receipt = receipt_for(destination, owner, sources)
    if operation == "prepare":
        prepare(destination, receipt, sources)
        print(v4.canonical(receipt).decode("utf-8"))
    elif operation == "verify":
        verify_tree(destination, receipt, sources, True)
        verify_outputs(destination)
    elif destination.exists():
        verify_tree(destination, receipt, sources, None)
        shutil.rmtree(destination)
    if operation == "cleanup":
        print("UDP_TUPLE_OWNED_COMPILE_TREE_REMOVED=True")


if __name__ == "__main__":
    main()
