"""Closed-source hosted Windows compile and static review for explicit TCP tuple diagnostics.

Only portable fabricated fixtures may run after their application COFF and PE
imports pass review. Writer and Probe images are compiled, inspected and deleted.
Nothing here starts a process, invokes a compiler, accesses a Guest or loads PE.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import shutil

import a750p0_diagnostic_coff_review as coff
import a750p0_diagnostic_source_review as tools
import a750p0_diagnostic_v4_compile_review as v4
import a750p0_diagnostic_v4_stack_review as stack
import a750p0_v3_link_review as linked

ROOT = Path(__file__).resolve().parent
JOB_NAME = "windows-tcp-tuple-diagnostic-v1-compile-review"
STAGING_NAME = "cng-a750p0-tcp-tuple-diagnostic-v1-compile-review"
CANDIDATE = "wfp_lab/CNG-WfpLab-A750P0-TcpTuple-Diagnostic-V1.cpp"
PROBE = "wfp_lab/CNG-TcpTupleProbe-Diagnostic-V1.cpp"
BINDINGS = "a750p0_diagnostic_guest_bindings.hpp"
FIXTURES = {
    "tcp-tuple-probe-fixture.exe": "a750p0_tcp_tuple_probe_v1_test.cpp",
    "tcp-tuple-listener-fixture.exe": "a750p0_tcp_tuple_listener_v1_test.cpp",
    "tcp-tuple-experiment-fixture.exe": "a750p0_tcp_tuple_experiment_v1_test.cpp",
    "tcp-tuple-evidence-fixture.exe": "a750p0_tcp_tuple_evidence_v1_test.cpp",
}
# Exact names form the scope boundary. Hashes are recorded when this immutable
# checkout is copied, and the copies must retain those exact bytes through review.
SOURCE_FILES = frozenset(v4.SOURCE_MANIFEST) | {
    CANDIDATE, PROBE, "a750p0_tcp_tuple_probe_v1.hpp",
    "a750p0_tcp_tuple_listener_v1.hpp", "a750p0_tcp_tuple_listener_windows_v1.hpp",
    "a750p0_tcp_tuple_experiment_v1.hpp",
    *FIXTURES.values(),
}
ROOTS = frozenset({CANDIDATE, PROBE, *FIXTURES.values()})
EXECUTABLES = {
    "tcp-tuple-readonly.exe": "readonly",
    "CNG-A750P0-TcpTuple-Diagnostic-V1.exe": "writer",
    "CNG-TcpTupleProbe-Diagnostic-V1-Target.exe": "probe",
    "CNG-TcpTupleProbe-Diagnostic-V1-NonTarget.exe": "probe",
    **{name: "fixture" for name in FIXTURES},
}
WINSOCK_EXPORTS = "tcp-tuple-winsock-exports.txt"
# This experiment observes only TCP4 and TCP6 endpoints. The unchanged V3/V4 policy also
# requires UDP-table collection, which is absent from this independent image.
REQUIRED_TCP_TUPLE_WRITER_IMPORTS = linked.REQUIRED_IMPORTS - {"GetExtendedUdpTable"}
FIXTURE_BINDINGS = v4.FIXTURE_BINDINGS.replace(
    b"CNG-LabProbe-Diagnostic-V2-", b"CNG-TcpTupleProbe-Diagnostic-V1-")
PURE_FORBIDDEN = re.compile(
    r"^(?:Fwpm|Fwps|Audit|Reg|WSA|socket$|bind$|listen$|accept$|connect$|send|recv|"
    r"getsock|setsock|ioctlsocket|select$|closesocket$|GetExtended|GetAdapters|"
    r"CreateProcess|CreateJobObject|AssignProcessToJobObject|OpenProcess|"
    r"UpdateProcThreadAttribute|QueryInformationJobObject|TerminateJobObject|"
    r"Sleep|WaitFor|CreateEvent|SetEvent|CreateFileMapping|MapViewOfFile)", re.IGNORECASE)
REQUIRED_FUNCTIONS = {
    "main": r"^wmain$",
    "pipeline": r"^\?\?\$RunThreePhases@VTcpTupleBackend@",
    "preflight": r"^\?Preflight@TcpTupleBackend@",
    "endpoint": r"^\?ObserveEndpoint@TcpTupleBackend@",
    "phase": r"^\?RunPhase@TcpTupleBackend@",
    "recovery": r"^\?ObserveRecovery@TcpTupleBackend@",
    "events": r"^\?ObserveEvents@TcpTupleBackend@",
    "worker": r"^\?TcpTupleWorker@",
    "native_run": r"^\?\?\$Run@UTcpTuplePayload@",
    "verify_image": r"^\?VerifyImage@native@p0@cng@@",
    "own_image": r"^\?OwnExe@native@p0@cng@@",
}


def fail(reason):
    raise ValueError("TCP_TUPLE_COMPILE_REVIEW_" + reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def manifest(inputs):
    return {name: {"sha256": digest(raw), "bytes": len(raw)} for name, raw in sorted(inputs.items())}


def include_dependencies(relative, raw):
    result = []
    for encoded in re.findall(rb'^\s*#\s*include\s+"([^"\r\n]+)"', raw, re.MULTILINE):
        try:
            name = encoded.decode("ascii")
        except UnicodeDecodeError:
            fail("NON_ASCII_LOCAL_INCLUDE")
        if "\\" in name or ":" in name or name.startswith("/"):
            fail("LOCAL_INCLUDE_ESCAPE")
        target = posixpath.normpath(posixpath.join(posixpath.dirname(relative), name))
        if target == ".." or target.startswith("../"):
            fail("LOCAL_INCLUDE_ESCAPE")
        if target == BINDINGS and relative != v4.CANDIDATE:
            fail("UNEXPECTED_BINDINGS_INCLUDE")
        result.append(target)
    return result


def validate_inputs(inputs):
    if set(inputs) != SOURCE_FILES or any(not isinstance(raw, bytes) or not 0 < len(raw) <= 524288 for raw in inputs.values()):
        fail("EXACT_BOUNDED_SOURCE_SET_REQUIRED")
    for name, identity in v4.SOURCE_MANIFEST.items():
        if identity != {"sha256": digest(inputs[name]), "bytes": len(inputs[name])}:
            fail("LEGACY_SOURCE_CHANGED:" + name)
    def closure(roots):
        pending, visited, bindings = list(roots), set(), 0
        while pending:
            name = pending.pop()
            if name in visited:
                continue
            if name not in inputs:
                fail("INCLUDE_OUTSIDE_CLOSED_SOURCE_SET:" + name)
            visited.add(name)
            for dependency in include_dependencies(name, inputs[name]):
                if dependency == BINDINGS:
                    bindings += 1
                else:
                    pending.append(dependency)
        return visited, bindings
    production = SOURCE_FILES - set(FIXTURES.values())
    visited, bindings = closure({CANDIDATE, PROBE})
    if visited != production or bindings != 1:
        fail("PRODUCTION_RECURSIVE_INCLUDE_CLOSURE_MISMATCH")
    visited, bindings = closure(ROOTS)
    if visited != set(inputs) or bindings != 1:
        fail("RECURSIVE_INCLUDE_CLOSURE_MISMATCH")


def verify_inputs(root=ROOT):
    v4.no_reparse(root)
    root = root.resolve(strict=True)
    if (root / BINDINGS).exists() or (root / BINDINGS).is_symlink():
        fail("CHECKOUT_BINDINGS_FORBIDDEN")
    inputs = {name: v4.bounded_read(root / name, 524288) for name in SOURCE_FILES}
    validate_inputs(inputs)
    return inputs


def validate_owner(owner):
    if (set(owner) != {"GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB"}
            or any(not isinstance(x, str) for x in owner.values())
            or not re.fullmatch(r"[1-9][0-9]*", owner["GITHUB_RUN_ID"])
            or not re.fullmatch(r"[1-9][0-9]*", owner["GITHUB_RUN_ATTEMPT"])
            or owner["GITHUB_JOB"] != JOB_NAME):
        fail("EXACT_RUN_OWNERSHIP_REQUIRED")


def hosted_context(environ=None, platform=None):
    env, platform = (os.environ if environ is None else environ), (os.name if platform is None else platform)
    if (platform != "nt" or env.get("GITHUB_ACTIONS") != "true" or env.get("RUNNER_OS") != "Windows"
            or env.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        fail("HOSTED_WINDOWS_ONLY")
    temporary = env.get("RUNNER_TEMP", "")
    if not temporary or not Path(temporary).is_absolute():
        fail("ABSOLUTE_RUNNER_TEMP_REQUIRED")
    v4.no_reparse(Path(temporary))
    destination = Path(temporary).resolve(strict=True) / STAGING_NAME
    v4.validate_destination(destination)
    owner = {key: env.get(key, "") for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB")}
    validate_owner(owner)
    return destination, owner


def output_names(executable):
    if executable not in EXECUTABLES:
        fail("FIXED_OUTPUT_NAME_REQUIRED")
    base = executable[:-4]
    return base + ".obj", executable, base + "-imports.txt"


def staged_sources(inputs):
    return {**{mode + "/" + name: raw for mode in ("readonly", "writer") for name, raw in inputs.items()},
            "writer/" + BINDINGS: FIXTURE_BINDINGS}


def receipt_for(destination, inputs, owner):
    validate_owner(owner)
    return {
        "schema": "CNG_A750P0_TCP_TUPLE_COMPILE_REVIEW_V1", "stage_path": str(destination), "owner": dict(owner),
        "scope": "COMPILE_LINK_STATIC_REVIEW_DELETE_AND_PORTABLE_FABRICATED_FIXTURES_ONLY",
        "writer_executed": False, "probe_executed": False, "guest_accessed": False, "source_transformations": 0,
        "production_authorized": False, "runtime_activation_authorized": False, "binary_upload_authorized": False,
        "sources": manifest(inputs), "source_manifest_sha256": digest(canonical(manifest(inputs))),
        "bindings_kind": "FABRICATED_NOT_GUEST_IDENTITIES", "bindings_sha256": digest(FIXTURE_BINDINGS),
        "readonly_binding_header_present": False,
    }


def require_owner(destination, inputs, owner):
    validate_owner(owner)
    v4.validate_destination(destination)
    try:
        actual_owner = tools.load_json(v4.bounded_read(destination / "owner.json", 4096))
        receipt = tools.load_json(v4.bounded_read(destination / "review.json", 65536))
    except (OSError, ValueError) as error:
        fail("OWNER_UNREADABLE:" + str(error))
    if actual_owner != owner or receipt != receipt_for(destination, inputs, owner):
        fail("OWNER_RECEIPT_OR_SOURCE_IDENTITY_MISMATCH")


def stage_copy(destination, inputs, owner):
    validate_inputs(inputs)
    validate_owner(owner)
    v4.validate_destination(destination)
    receipt = receipt_for(destination, inputs, owner)
    destination.mkdir(parents=False, exist_ok=False)
    (destination / "owner.json").write_bytes(canonical(owner))
    (destination / "review.json").write_bytes(canonical(receipt))
    for name, raw in staged_sources(inputs).items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    verify_copy(destination, inputs, owner, require_outputs=False)
    return receipt


APPLICATION_INJECTION_FORBIDDEN = re.compile(
    r"^(?:VirtualAllocEx|VirtualProtectEx|WriteProcessMemory|ReadProcessMemory|"
    r"SetThreadContext|GetThreadContext|QueueUserAPC|NtQueueApcThread|"
    r"NtMapViewOfSection|NtWriteVirtualMemory|NtAllocateVirtualMemory|NtProtectVirtualMemory)", re.IGNORECASE)
# The hosted /MD final link imports these exact CRT startup registrations. After
# normalization their names also match the deliberately broad Reg API ban. This
# final-image exception never changes that ban in the original application COFF.
LINK_ADDED_CRT_REGISTRATION_IMPORTS = frozenset({
    "_register_onexit_function", "_register_thread_local_exe_atexit_callback",
})
CRT_REGISTRATION_DLL = "api-ms-win-crt-runtime-l1-1-0.dll"


def verify_application_object(raw):
    report = coff.verify_payload_object(raw)
    parsed = stack.CompiledFrames(raw)
    for name, _, _, _, _ in parsed.symbols.values():
        if APPLICATION_INJECTION_FORBIDDEN.match(coff._normalize(name)):
            fail("APPLICATION_COFF_INJECTION_SYMBOL:" + name)
    return report


def verify_fixture_object(raw):
    report = verify_application_object(raw)
    # The strict ordinary-COFF parser above has validated every primary name.
    parsed = stack.CompiledFrames(raw)
    for name, _, _, _, _ in parsed.symbols.values():
        if PURE_FORBIDDEN.match(coff._normalize(name)):
            fail("FIXTURE_REAL_API_SYMBOL:" + name)
    return report


def verify_tcp_tuple_writer_imports(text, exports, target):
    v4.dump_target(text, target)
    if "Section contains the following imports:" not in text:
        fail("WRITER_IMPORT_DUMP_SHAPE")
    exported = linked.winsock_exports(exports)
    dlls, symbols, origins = set(), set(), {}
    current_dll = None
    for line in text.splitlines():
        if line.strip().casefold().endswith(".dll"):
            dll = re.fullmatch(r"\s+([A-Za-z0-9_.-]+\.dll)\s*", line, re.IGNORECASE)
            if not dll:
                fail("WRITER_MALFORMED_IMPORT_DLL_LINE")
            current_dll = dll.group(1).casefold()
            dlls.add(current_dll)
        symbol = re.fullmatch(r"\s+[0-9A-Fa-f]+\s+([A-Za-z_?][A-Za-z0-9_?@$]*)\s*", line)
        ordinal = re.fullmatch(r"\s+Ordinal\s+(\d+)\s*", line)
        name = symbol.group(1) if symbol else None
        if ordinal:
            if current_dll != "ws2_32.dll":
                fail("WRITER_UNRESOLVED_ORDINAL_IMPORT")
            names = exported.get(int(ordinal.group(1)), set())
            if len(names) != 1:
                fail("WRITER_MISSING_OR_AMBIGUOUS_ORDINAL_EXPORT")
            name = next(iter(names))
        elif line.strip().startswith("Ordinal"):
            fail("WRITER_MALFORMED_ORDINAL_IMPORT")
        if name:
            if current_dll is None:
                fail("WRITER_IMPORT_WITHOUT_DLL")
            symbols.add(name)
            origins.setdefault(name, set()).add(current_dll)
    if not dlls or not symbols:
        fail("WRITER_IMPORTS_MISSING")
    for dll in dlls:
        if dll not in linked.ALLOWED_DLLS and not re.fullmatch(r"api-ms-win-crt-[a-z0-9-]+-l1-1-0\.dll", dll):
            fail("WRITER_UNEXPECTED_IMPORT_DLL:" + dll)
    forbidden = sorted(name for name in symbols if linked.FORBIDDEN_IMPORT.fullmatch(name))
    if forbidden:
        fail("WRITER_FORBIDDEN_IMPORT:" + forbidden[0])
    missing = REQUIRED_TCP_TUPLE_WRITER_IMPORTS - symbols
    if missing:
        fail("WRITER_REQUIRED_IMPORT_MISSING:" + sorted(missing)[0])
    for name in REQUIRED_TCP_TUPLE_WRITER_IMPORTS:
        expected = ({"fwpuclnt.dll"} if name.startswith("Fwpm") else
                    {"ws2_32.dll"} if name.startswith("WSA") else
                    {"iphlpapi.dll"} if name == "GetExtendedTcpTable" else
                    {"kernel32.dll", "kernelbase.dll"})
        if not origins[name] <= expected:
            fail("WRITER_REQUIRED_IMPORT_WRONG_DLL:" + name)


REQUIRED_PROBE_IMPORTS = frozenset({
    "bind", "getsockname", "connect", "ioctlsocket", "select", "getsockopt",
    "send", "recv", "closesocket", "WSAStartup", "WSACleanup", "setsockopt",
})


def image_kind(target):
    # PureWindowsPath is deliberately unnecessary: this also accepts hosted
    # native Windows Paths and bounded fabricated POSIX fixture paths.
    name = str(target).replace("\\", "/").rsplit("/", 1)[-1]
    if name not in EXECUTABLES:
        fail("FIXED_IMAGE_NAME_REQUIRED")
    return EXECUTABLES[name]


def parsed_imports(text, exports, *, allow_winsock_ordinals):
    if "Section contains the following imports:" not in text:
        fail("IMPORT_DUMP_SHAPE")
    exported = linked.winsock_exports(exports)
    dlls, symbols, origins = set(), set(), {}
    current = None
    for line in text.splitlines():
        if line.strip().casefold().endswith(".dll"):
            entry = re.fullmatch(r"\s+([A-Za-z0-9_.-]+\.dll)\s*", line, re.IGNORECASE)
            if not entry:
                fail("MALFORMED_IMPORT_DLL_LINE")
            current = entry.group(1).casefold()
            dlls.add(current)
        named = re.fullmatch(r"\s+[0-9A-Fa-f]+\s+([A-Za-z_?][A-Za-z0-9_?@$]*)\s*", line)
        ordinal = re.fullmatch(r"\s+Ordinal\s+(\d+)\s*", line)
        name = named.group(1) if named else None
        if ordinal:
            if not allow_winsock_ordinals or current != "ws2_32.dll":
                fail("UNRESOLVED_ORDINAL_IMPORT")
            names = exported.get(int(ordinal.group(1)), set())
            if len(names) != 1:
                fail("MISSING_OR_AMBIGUOUS_ORDINAL_EXPORT")
            name = next(iter(names))
        elif line.strip().casefold().startswith("ordinal"):
            fail("MALFORMED_ORDINAL_IMPORT")
        if name:
            if current is None:
                fail("IMPORT_WITHOUT_DLL")
            symbols.add(name)
            origins.setdefault(name, set()).add(current)
    if not dlls or not symbols:
        fail("IMPORTS_MISSING")
    return dlls, symbols, origins


def verify_imports(text, exports, target, kind, object_raw):
    # Kind is bound to the exact fixed filename before any DLL/parser dispatch.
    # A Probe can never be relabeled Writer to bypass its application-COFF gate.
    if kind not in {"writer", "readonly", "probe", "fixture"} or image_kind(target) != kind:
        fail("IMPORT_IMAGE_KIND")
    v4.dump_target(text, target)
    linked.objects.verify_object(object_raw)
    if kind == "writer":
        verify_tcp_tuple_writer_imports(text, exports, target)
        return
    if kind == "readonly":
        v4.verify_imports(text, exports, target, kind, payload_object=object_raw)
        return
    # Always screen the original ordinary AMD64 application object before the
    # narrow final-link CRT exceptions may be considered.
    verify_application_object(object_raw)
    if kind == "fixture":
        verify_fixture_object(object_raw)
    dlls, symbols, origins = parsed_imports(text, exports, allow_winsock_ordinals=kind == "probe")
    allowed = tools.DLLS | ({"ws2_32.dll"} if kind == "probe" else set())
    for dll in dlls:
        if dll not in allowed and not re.fullmatch(r"api-ms-win-crt-[a-z0-9-]+-l1-1-0\.dll", dll):
            fail("UNEXPECTED_IMPORT_DLL:" + dll)
    for name in sorted(symbols):
        normalized = coff._normalize(name)
        if tools.FORBIDDEN.match(normalized) or coff.FORBIDDEN.match(normalized) or APPLICATION_INJECTION_FORBIDDEN.match(normalized):
            if name == "TerminateProcess" and origins[name] <= {"kernel32.dll", "kernelbase.dll"}:
                continue  # Already independently screened unchanged COFF above.
            if name in LINK_ADDED_CRT_REGISTRATION_IMPORTS and origins[name] == {CRT_REGISTRATION_DLL}:
                # The fixed image role/path and its original application object
                # have passed above. This establishes the PE's named CRT module,
                # not which linker input introduced the import or runtime safety.
                print("TCP_TUPLE_LINK_ADDED_CRT_IMPORT=" + json.dumps({
                    "kind": kind, "target": str(target), "dll": CRT_REGISTRATION_DLL,
                    "symbol": name, "application_object_sha256": digest(object_raw),
                }, sort_keys=True))
                continue
            fail("FORBIDDEN_IMPORT:" + name)
        if kind == "fixture" and PURE_FORBIDDEN.match(normalized):
            fail("FIXTURE_REAL_API_IMPORT:" + name)
    if kind == "probe":
        missing = REQUIRED_PROBE_IMPORTS - symbols
        if missing:
            fail("PROBE_REQUIRED_IMPORT_MISSING:" + sorted(missing)[0])
        if any(origins[name] != {"ws2_32.dll"} for name in REQUIRED_PROBE_IMPORTS):
            fail("PROBE_REQUIRED_IMPORT_WRONG_DLL")


def required_functions(compiled):
    required = {}
    for label, pattern in REQUIRED_FUNCTIONS.items():
        candidates = [(name, key) for name, key in compiled.functions.items() if re.match(pattern, name)]
        if len(candidates) != 1 or candidates[0][1] not in compiled.frames:
            fail("REQUIRED_TCP_TUPLE_COMPILED_FRAME:" + label)
        name, key = candidates[0]
        required[label] = {"name": name, "location": key, "frame_bytes": compiled.frames[key]}
    return required


def audit_stack(object_raw, pe_raw):
    reserve = stack.stack_reserve(pe_raw)
    compiled = stack.CompiledFrames(object_raw)
    required = required_functions(compiled)
    longest, chains = {}, {}
    # Worker and parent execute on distinct stacks; both roots are audited.
    for label in ("main", "worker"):
        longest[label], chains[label] = compiled.longest_chain(required[label]["location"])
    reachable, pending = set(), [required["main"]["location"]]
    while pending:
        key = pending.pop()
        if key not in reachable:
            reachable.add(key)
            pending.extend(compiled.graph[key])
    for label in REQUIRED_FUNCTIONS:
        if required[label]["location"] not in reachable:
            fail("REQUIRED_TCP_TUPLE_PATH_NOT_REACHABLE:" + label)
    paths = {
        "preflight_endpoint": ("main", "pipeline", "preflight", "endpoint", "native_run", "verify_image", "own_image"),
        "phase": ("main", "pipeline", "phase", "native_run", "verify_image", "own_image"),
        "recovery": ("main", "pipeline", "recovery", "native_run", "verify_image", "own_image"),
        "events": ("main", "events", "native_run", "verify_image", "own_image"),
        "endpoint_after": ("main", "endpoint", "native_run", "verify_image", "own_image"),
    }
    conservative = {label: sum(required[x]["frame_bytes"] + 8 for x in path) for label, path in paths.items()}
    maximum = max(*longest.values(), *conservative.values())
    if maximum + stack.UNMODELED_HEADROOM > reserve:
        fail("TCP_TUPLE_COMPILED_CHAIN_BUDGET_EXCEEDED:" + str(maximum) + "+" + str(stack.UNMODELED_HEADROOM) + ">" + str(reserve))
    return {"schema": "CNG_A750P0_TCP_TUPLE_COMPILED_STACK_REVIEW_V1", "pe_stack_reserve_bytes": reserve,
            "unmodeled_headroom_bytes": stack.UNMODELED_HEADROOM, "maximum_reviewed_compiled_bytes": maximum,
            "longest_compiled_chain_bytes": longest, "longest_compiled_chains": chains,
            "reviewed_conservative_path_bytes": conservative,
            "required_function_frames": {label: {"name": row["name"], "frame_bytes": row["frame_bytes"]} for label, row in required.items()},
            "object_sha256": digest(object_raw), "pe_sha256": digest(pe_raw),
            "scope": "COMPILED_FIXED_FRAMES_AND_CONSERVATIVE_LOCAL_CODE_REFERENCE_GRAPH",
            "runtime_stack_bound_proved": False, "images_executed": False}


def audit_fixture_stack(object_raw, pe_raw):
    reserve = stack.stack_reserve(pe_raw)
    compiled = stack.CompiledFrames(object_raw)
    candidates = [key for name, key in compiled.functions.items() if name == "main"]
    if len(candidates) != 1 or candidates[0] not in compiled.frames:
        fail("FIXTURE_MAIN_COMPILED_FRAME_REQUIRED")
    maximum, chain = compiled.longest_chain(candidates[0])
    if maximum + stack.UNMODELED_HEADROOM > reserve:
        fail("FIXTURE_COMPILED_CHAIN_BUDGET_EXCEEDED:" + str(maximum) + "+" + str(stack.UNMODELED_HEADROOM) + ">" + str(reserve))
    return {"schema": "CNG_A750P0_TCP_TUPLE_FIXTURE_COMPILED_STACK_REVIEW_V1",
            "maximum_reviewed_compiled_bytes": maximum, "longest_compiled_chain": chain,
            "pe_stack_reserve_bytes": reserve, "unmodeled_headroom_bytes": stack.UNMODELED_HEADROOM,
            "object_sha256": digest(object_raw), "pe_sha256": digest(pe_raw),
            "runtime_stack_bound_proved": False, "images_executed": False}


def verify_copy(destination, inputs, owner, *, require_outputs):
    validate_inputs(inputs)
    require_owner(destination, inputs, owner)
    sources = staged_sources(inputs)
    expected = set(sources) | {"owner.json", "review.json"}
    if require_outputs:
        expected |= {name for executable in EXECUTABLES for name in output_names(executable)} | {WINSOCK_EXPORTS}
    files, directories = v4.tree_entries(destination)
    if files != expected or directories != v4.expected_directories(expected):
        fail("EXACT_STAGING_FILE_SET_REQUIRED")
    for name, raw in sources.items():
        if v4.bounded_read(destination / name, len(raw)) != raw:
            fail("STAGED_SOURCE_CHANGED:" + name)
    if not require_outputs:
        return
    exports = v4.bounded_read(destination / WINSOCK_EXPORTS, v4.MAX_DUMP_BYTES).decode("utf-8-sig")
    linked.winsock_exports(exports)
    print("TCP_TUPLE_WINSOCK_EXPORT_DUMP_BEGIN")
    print(exports)
    print("TCP_TUPLE_WINSOCK_EXPORT_DUMP_END")
    for executable, kind in EXECUTABLES.items():
        object_name, _, import_name = output_names(executable)
        object_raw = v4.bounded_read(destination / object_name, v4.MAX_OBJECT_BYTES)
        pe_raw = v4.bounded_read(destination / executable, v4.MAX_EXE_BYTES)
        linked.objects.verify_object(object_raw)
        linked.verify_pe(pe_raw)
        if kind in {"probe", "fixture"}:
            verify_application_object(object_raw)
        if kind == "fixture":
            verify_fixture_object(object_raw)
            print("TCP_TUPLE_FIXTURE_COMPILED_STACK_REVIEW=" + json.dumps({"name": executable, **audit_fixture_stack(object_raw, pe_raw)}, sort_keys=True))
        if kind == "writer":
            print("TCP_TUPLE_COMPILED_STACK_REVIEW=" + json.dumps(audit_stack(object_raw, pe_raw), sort_keys=True))
        text = v4.bounded_read(destination / import_name, v4.MAX_DUMP_BYTES).decode("utf-8-sig")
        print("TCP_TUPLE_COMPILED_IDENTITY=" + json.dumps({"name": executable, "kind": kind, "object_sha256": digest(object_raw),
              "object_bytes": len(object_raw), "pe_sha256": digest(pe_raw), "pe_bytes": len(pe_raw)}, sort_keys=True))
        try:
            verify_imports(text, exports, destination / executable, kind, object_raw)
        finally:
            print("TCP_TUPLE_IMPORT_DUMP_BEGIN=" + executable)
            print(text)
            print("TCP_TUPLE_IMPORT_DUMP_END=" + executable)
    print("TCP_TUPLE_WRITER_AND_PROBES_EXECUTED=False")


def cleanup_copy(destination, inputs, owner):
    v4.validate_destination(destination)
    if destination.exists() or destination.is_symlink():
        require_owner(destination, inputs, owner)
        v4.tree_entries(destination)  # Reject every reparse target before traversal/removal.
        shutil.rmtree(destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("check", "prepare", "verify", "cleanup"))
    args = parser.parse_args()
    inputs = verify_inputs()
    if args.operation == "check":
        print(json.dumps({"sources": manifest(inputs), "source_manifest_sha256": digest(canonical(manifest(inputs)))}, sort_keys=True))
        return
    destination, owner = hosted_context()
    if args.operation == "prepare":
        print(json.dumps(stage_copy(destination, inputs, owner), sort_keys=True))
    elif args.operation == "verify":
        verify_copy(destination, inputs, owner, require_outputs=True)
    else:
        cleanup_copy(destination, inputs, owner)
        print("TCP_TUPLE_OWNED_COMPILE_TREE_REMOVED=True")


if __name__ == "__main__":
    main()
