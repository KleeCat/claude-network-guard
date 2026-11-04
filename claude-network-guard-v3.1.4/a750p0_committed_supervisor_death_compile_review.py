"""Closed-source hosted Windows compile and static review for committed held Supervisor death diagnostics.

Only portable fabricated fixtures may run after their application COFF, compiled
stack budget and PE imports pass review. Writer and readonly images are compiled,
inspected and deleted.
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
JOB_NAME = "windows-committed-supervisor-death-v1-compile-review"
STAGING_NAME = "cng-a750p0-committed-supervisor-death-v1-compile-review"
CANDIDATE = "wfp_lab/CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.cpp"
BINDINGS = v4.BINDINGS
FIXTURES = {"committed-supervisor-death-fixture.exe": "a750p0_committed_supervisor_death_v1_test.cpp"}
SOURCE_FILES = frozenset(v4.SOURCE_MANIFEST) | {
    CANDIDATE, "a750p0_committed_worker_exit_v1.hpp",
    "a750p0_committed_worker_exit_v1_windows.hpp", "a750p0_committed_supervisor_death_v1.hpp",
    "a750p0_committed_supervisor_death_v1_windows.hpp", *FIXTURES.values(),
}
SOURCE_MANIFEST = {
    **v4.SOURCE_MANIFEST,
    CANDIDATE: {"sha256": "0DB0CBB05922FEDBEB3F4D8AEE583A187CE1A0A0610A88750C9C8E7F9AF529F3", "bytes": 39482},
    "a750p0_committed_worker_exit_v1.hpp": {"sha256": "75A568504280E31D18172D6A8C5657C7A35F08A06C5FC8A5797BE11B410847AE", "bytes": 13115},
    "a750p0_committed_worker_exit_v1_windows.hpp": {"sha256": "BC12261CA764CFECAE46EE13FAD5FB147202908CC40CFB29F144555E8C88D27C", "bytes": 12039},
    "a750p0_committed_supervisor_death_v1.hpp": {"sha256": "10C74F0152662C6BA6181C72BB99043B8997BEE75DCB9133D18DB5E3AEF0923F", "bytes": 14579},
    "a750p0_committed_supervisor_death_v1_windows.hpp": {"sha256": "126AB7EAE8CE0A3A16570560DC78EE70D5FD43B90FBA3F243C12F3457D664CFA", "bytes": 20888},
    "a750p0_committed_supervisor_death_v1_test.cpp": {"sha256": "D1126517B688077B270809D2E14230A2A010B404CB8C55FC0CB2D115A803867D", "bytes": 35875},
}
ROOTS = frozenset({CANDIDATE, *FIXTURES.values()})
EXECUTABLES = {
    "committed-supervisor-death-readonly.exe": "readonly",
    "CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.exe": "writer",
    "committed-supervisor-death-fixture.exe": "fixture",
}
WINSOCK_EXPORTS = "committed-supervisor-death-winsock-exports.txt"
FIXTURE_BINDINGS = v4.FIXTURE_BINDINGS
REQUIRED_WRITER_IMPORTS = frozenset({
    "FwpmEngineOpen0", "FwpmEngineClose0", "FwpmGetAppIdFromFileName0", "FwpmFreeMemory0",
    "FwpmTransactionBegin0", "FwpmTransactionCommit0", "FwpmTransactionAbort0",
    "FwpmProviderAdd0", "FwpmSubLayerAdd0", "FwpmFilterAdd0",
    "FwpmProviderGetByKey0", "FwpmSubLayerGetByKey0", "FwpmFilterGetByKey0", "FwpmFilterGetById0",
    "CreateProcessW", "CreateJobObjectW", "SetInformationJobObject", "QueryInformationJobObject",
    "UpdateProcThreadAttribute", "OpenProcess", "GetProcessTimes", "QueryFullProcessImageNameW",
    "WaitForSingleObject", "WaitForMultipleObjects", "CreateFileMappingW", "MapViewOfFile", "Sleep",
    "TerminateJobObject", "TerminateProcess", "IsProcessInJob", "SetEvent", "CreateEventW",
    "GetProcessId", "GetHandleInformation", "ExitProcess", "GetAdaptersAddresses", "RegGetValueW",
    "CryptAcquireContextW", "CryptCreateHash", "CryptHashData", "CryptGetHashParam",
    "CryptDestroyHash", "CryptReleaseContext",
})
WRITER_EXTRA_FORBIDDEN = re.compile(
    r"^(?:Audit|Reg(?!GetValueW$)|FwpmNetEvent|Fwpm(?:Filter|Provider|SubLayer)Delete|"
    r"WSA|socket$|bind$|listen$|accept$|connect$|send|recv|getsock|setsock|ioctlsocket|"
    r"select$|closesocket$|GetExtendedTcpTable|GetExtendedUdpTable)", re.IGNORECASE)

PURE_FORBIDDEN = re.compile(
    r"^(?:Fwpm|Fwps|Audit|Reg|WSA|socket$|bind$|listen$|accept$|connect$|send|recv|"
    r"getsock|setsock|ioctlsocket|select$|closesocket$|GetExtended|GetAdapters|"
    r"CreateProcess|CreateJobObject|AssignProcessToJobObject|OpenProcess|"
    r"InitializeProcThreadAttributeList|DeleteProcThreadAttributeList|UpdateProcThreadAttribute|"
    r"QueryInformationJobObject|SetInformationJobObject|TerminateJobObject|TerminateProcess|ExitProcess|"
    r"IsProcessInJob|GetProcess|GetCurrentProcess|GetExitCodeProcess|QueryFullProcessImageName|"
    r"GetHandleInformation|SetHandleInformation|ResumeThread|"
    r"Sleep|WaitFor|CreateEvent|OpenEvent|SetEvent|ResetEvent|PulseEvent|"
    r"CreateFileMapping|OpenFileMapping|MapViewOfFile|UnmapViewOfFile)", re.IGNORECASE)
# Actual hosted MSVC /MD CRT startup and failure support adds these imports.
# They remain forbidden in every application COFF symbol and import thunk.
PURE_CRT_LINK_IMPORTS = frozenset({"TerminateProcess", "ExitProcess", "GetCurrentProcess", "GetCurrentProcessId"})
REQUIRED_FUNCTIONS = {
    "main": r"^wmain$",
    "worker": r"^\?SupervisorDeathWorker@",
    "observe": r"^\?ObserveSupervisorDeath@",
    "fault_hook": r"^\?\?RSupervisorDeathFaultHook@",
    "fault_run": r"^\?\?\$RunFault@USupervisorDeathPayload@(?=.*[UV]SupervisorDeathFaultHook@)(?=.*@windows@committed_supervisor_death_v1@p0@cng@@)",
    "reader_run": r"^\?\?\$RunObserved@USupervisorDeathPayload@(?=.*[UV]SupervisorDeathObserverHook@)(?=.*@windows@committed_worker_exit_v1@p0@cng@@)",
    "sentinel_spawn": r"^\?SpawnSentinel@Sentinel@windows@committed_supervisor_death_v1@p0@cng@@",
    "sentinel_dispatch": r"^\?DispatchSentinel@windows@committed_supervisor_death_v1@p0@cng@@",
    "verify_image": r"^\?VerifyImage@native@p0@cng@@",
    "own_image": r"^\?OwnExe@native@p0@cng@@",
}



def fail(reason):
    raise ValueError("COMMITTED_SUPERVISOR_DEATH_COMPILE_REVIEW_" + reason)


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
    if set(SOURCE_MANIFEST) != SOURCE_FILES:
        fail("SOURCE_MANIFEST_FILE_SET_MISMATCH")
    for name, identity in SOURCE_MANIFEST.items():
        if identity != {"sha256": digest(inputs[name]), "bytes": len(inputs[name])}:
            fail("PINNED_SOURCE_CHANGED:" + name)
    pending, visited, bindings = list(ROOTS), set(), 0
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


def validate_destination(destination):
    if destination.name != STAGING_NAME:
        fail("FIXED_STAGING_NAME_REQUIRED")
    v4.validate_destination(destination)


def hosted_context(environ=None, platform=None):
    env, platform = (os.environ if environ is None else environ), (os.name if platform is None else platform)
    if (platform != "nt" or env.get("GITHUB_ACTIONS") != "true" or env.get("RUNNER_OS") != "Windows"
            or env.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        fail("HOSTED_WINDOWS_ONLY")
    temporary = env.get("RUNNER_TEMP", "")
    if not temporary or not Path(temporary).is_absolute():
        fail("ABSOLUTE_RUNNER_TEMP_REQUIRED")
    v4.no_reparse(Path(temporary))
    parent = Path(temporary).resolve(strict=True)
    checkout = ROOT.parent.resolve(strict=True)
    if parent.is_relative_to(checkout) or checkout.is_relative_to(parent):
        fail("RUNNER_TEMP_OVERLAPS_CHECKOUT")
    destination = parent / STAGING_NAME
    validate_destination(destination)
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
        "schema": "CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_COMPILE_REVIEW_V1", "stage_path": str(destination), "owner": dict(owner),
        "scope": "COMPILE_LINK_STATIC_REVIEW_DELETE_AND_PORTABLE_FABRICATED_FIXTURES_ONLY",
        "writer_executed": False, "readonly_executed": False, "guest_accessed": False, "source_transformations": 0,
        "production_authorized": False, "runtime_activation_authorized": False, "binary_upload_authorized": False,
        "sources": manifest(inputs), "source_manifest_sha256": digest(canonical(manifest(inputs))),
        "bindings_kind": "FABRICATED_NOT_GUEST_IDENTITIES", "bindings_sha256": digest(FIXTURE_BINDINGS),
        "readonly_binding_header_present": False,
    }


def require_owner(destination, inputs, owner):
    validate_owner(owner)
    validate_destination(destination)
    try:
        actual_owner = tools.load_json(v4.bounded_read(destination / "owner.json", 4096))
        receipt = tools.load_json(v4.bounded_read(destination / "review.json", 65536))
    except (OSError, ValueError) as error:
        fail("OWNER_UNREADABLE:" + str(error))
    if (canonical(actual_owner) != canonical(owner)
            or canonical(receipt) != canonical(receipt_for(destination, inputs, owner))):
        fail("OWNER_RECEIPT_OR_SOURCE_IDENTITY_MISMATCH")


def stage_copy(destination, inputs, owner):
    validate_inputs(inputs)
    validate_owner(owner)
    validate_destination(destination)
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


def verify_fixture_object(raw):
    report = coff.verify_payload_object(raw)
    # The strict ordinary-COFF parser above has validated every primary name.
    parsed = stack.CompiledFrames(raw)
    for name, _, _, _, _ in parsed.symbols.values():
        if PURE_FORBIDDEN.match(coff._normalize(name)):
            fail("FIXTURE_REAL_API_SYMBOL:" + name)
    return report


def import_origin(name):
    if name.startswith("Fwpm"):
        return {"fwpuclnt.dll"}
    if name.startswith("Crypt") or name == "RegGetValueW":
        return {"advapi32.dll"}
    if name == "GetAdaptersAddresses":
        return {"iphlpapi.dll"}
    return {"kernel32.dll", "kernelbase.dll"}


def verify_writer_imports(text, target):
    v4.dump_target(text, target)
    if "Section contains the following imports:" not in text:
        fail("WRITER_IMPORT_DUMP_SHAPE")
    dlls, symbols, origins = set(), set(), {}
    current_dll = None
    for line in text.splitlines():
        if line.strip().casefold().endswith(".dll"):
            dll = re.fullmatch(r"\s+([A-Za-z0-9_.-]+\.dll)\s*", line, re.IGNORECASE)
            if not dll:
                fail("WRITER_MALFORMED_IMPORT_DLL_LINE")
            current_dll = dll.group(1).casefold()
            dlls.add(current_dll)
        if line.strip().startswith("Ordinal"):
            fail("WRITER_ORDINAL_IMPORT_FORBIDDEN")
        match = re.fullmatch(r"\s+[0-9A-Fa-f]+\s+([A-Za-z_?][A-Za-z0-9_?@$]*)\s*", line)
        if match:
            if current_dll is None:
                fail("WRITER_IMPORT_WITHOUT_DLL")
            name = match.group(1)
            symbols.add(name)
            origins.setdefault(name, set()).add(current_dll)
    if not dlls or not symbols:
        fail("WRITER_IMPORTS_MISSING")
    for dll in dlls:
        if dll not in linked.ALLOWED_DLLS - {"ws2_32.dll"} and not re.fullmatch(r"api-ms-win-crt-[a-z0-9-]+-l1-1-0\.dll", dll):
            fail("WRITER_UNEXPECTED_IMPORT_DLL:" + dll)
    for name in symbols:
        if linked.FORBIDDEN_IMPORT.fullmatch(name) or WRITER_EXTRA_FORBIDDEN.match(name):
            fail("WRITER_FORBIDDEN_IMPORT:" + name)
    missing = REQUIRED_WRITER_IMPORTS - symbols
    if missing:
        fail("WRITER_REQUIRED_IMPORT_MISSING:" + sorted(missing)[0])
    for name in REQUIRED_WRITER_IMPORTS:
        if not origins[name] <= import_origin(name):
            fail("WRITER_REQUIRED_IMPORT_WRONG_DLL:" + name)


def verify_imports(text, exports, target, kind, object_raw):
    v4.dump_target(text, target)
    if kind == "writer":
        verify_writer_imports(text, target)
    elif kind == "readonly":
        v4.verify_imports(text, exports, target, kind, payload_object=object_raw)
    elif kind == "fixture":
        verify_fixture_object(object_raw)
        alias = "probe-core.exe"
        adapted = re.sub(r"^Dump of file .+$", "Dump of file " + alias, text, count=1, flags=re.MULTILINE)
        tools.verify_imports(adapted, alias, kind, payload_object=object_raw)
        current_dll = None
        for line in text.splitlines():
            dll = re.fullmatch(r"\s+([A-Za-z0-9_.-]+\.dll)\s*", line, re.IGNORECASE)
            if dll:
                current_dll = dll.group(1).casefold()
            match = re.fullmatch(r"\s+[0-9A-Fa-f]+\s+([A-Za-z_?][A-Za-z0-9_?@$]*)\s*", line)
            if match and PURE_FORBIDDEN.match(match.group(1)):
                # Preserve only the observed CRT link-added self-process and
                # termination closure. Application COFF must remain API-free;
                # neither a defined function nor an import thunk is excepted.
                if match.group(1) in PURE_CRT_LINK_IMPORTS and current_dll in {"kernel32.dll", "kernelbase.dll"}:
                    continue
                fail("FIXTURE_REAL_API_IMPORT:" + match.group(1))
    else:
        fail("UNKNOWN_OUTPUT_KIND")


def required_functions(compiled):
    required = {}
    for label, pattern in REQUIRED_FUNCTIONS.items():
        candidates = [(name, key) for name, key in compiled.functions.items() if re.match(pattern, name)]
        if len(candidates) != 1 or candidates[0][1] not in compiled.frames:
            fail("REQUIRED_COMMITTED_SUPERVISOR_DEATH_COMPILED_FRAME:" + label)
        name, key = candidates[0]
        required[label] = {"name": name, "location": key, "frame_bytes": compiled.frames[key]}
    return required


def audit_stack(object_raw, pe_raw):
    reserve = stack.stack_reserve(pe_raw)
    compiled = stack.CompiledFrames(object_raw)
    required = required_functions(compiled)
    longest, chains = {}, {}
    # Parent, Worker and independent sentinel execute on separate stacks.
    for label in ("main", "worker", "sentinel_dispatch"):
        longest[label], chains[label] = compiled.longest_chain(required[label]["location"])
    reachable, pending = set(), [required["main"]["location"]]
    while pending:
        key = pending.pop()
        if key not in reachable:
            reachable.add(key)
            pending.extend(compiled.graph[key])
    for label in REQUIRED_FUNCTIONS:
        if required[label]["location"] not in reachable:
            fail("REQUIRED_COMMITTED_SUPERVISOR_DEATH_PATH_NOT_REACHABLE:" + label)
    # These edges are semantically nested on the PARENT stack. Requiring
    # actual relocation reachability prevents auditing a disconnected copy of
    # the reader while omitting the fault callback's nested observer.
    nested = ("fault_run", "fault_hook", "observe", "reader_run")
    for left, right in zip(nested, nested[1:]):
        seen, todo = set(), [required[left]["location"]]
        while todo:
            key = todo.pop()
            if key not in seen:
                seen.add(key)
                todo.extend(compiled.graph[key])
        if required[right]["location"] not in seen:
            fail("NESTED_MIDPOINT_PATH_NOT_REACHABLE:" + left + ":" + right)
    paths = {
        "nested_midpoint": ("main", "fault_run", "fault_hook", "observe", "reader_run", "verify_image", "own_image"),
        "initial_final_reader": ("main", "observe", "reader_run", "verify_image", "own_image"),
        "sentinel_creation": ("main", "sentinel_spawn", "verify_image", "own_image"),
        "sentinel_role": ("sentinel_dispatch", "own_image"),
    }
    conservative = {label: sum(required[x]["frame_bytes"] + 8 for x in path) for label, path in paths.items()}
    maximum = max(*longest.values(), *conservative.values())
    if maximum + stack.UNMODELED_HEADROOM > reserve:
        fail("COMMITTED_SUPERVISOR_DEATH_COMPILED_CHAIN_BUDGET_EXCEEDED:" + str(maximum) + "+" + str(stack.UNMODELED_HEADROOM) + ">" + str(reserve))
    return {"schema": "CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_COMPILED_STACK_REVIEW_V1", "pe_stack_reserve_bytes": reserve,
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
    return {"schema": "CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_FIXTURE_COMPILED_STACK_REVIEW_V1",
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
    print("COMMITTED_SUPERVISOR_DEATH_WINSOCK_EXPORT_DUMP_BEGIN")
    print(exports)
    print("COMMITTED_SUPERVISOR_DEATH_WINSOCK_EXPORT_DUMP_END")
    for executable, kind in EXECUTABLES.items():
        object_name, _, import_name = output_names(executable)
        object_raw = v4.bounded_read(destination / object_name, v4.MAX_OBJECT_BYTES)
        pe_raw = v4.bounded_read(destination / executable, v4.MAX_EXE_BYTES)
        linked.objects.verify_object(object_raw)
        linked.verify_pe(pe_raw)
        if kind == "fixture":
            verify_fixture_object(object_raw)
            print("COMMITTED_SUPERVISOR_DEATH_FIXTURE_COMPILED_STACK_REVIEW=" + json.dumps({"name": executable, **audit_fixture_stack(object_raw, pe_raw)}, sort_keys=True))
        if kind == "writer":
            print("COMMITTED_SUPERVISOR_DEATH_COMPILED_STACK_REVIEW=" + json.dumps(audit_stack(object_raw, pe_raw), sort_keys=True))
        text = v4.bounded_read(destination / import_name, v4.MAX_DUMP_BYTES).decode("utf-8-sig")
        print("COMMITTED_SUPERVISOR_DEATH_COMPILED_IDENTITY=" + json.dumps({"name": executable, "kind": kind, "object_sha256": digest(object_raw),
              "object_bytes": len(object_raw), "pe_sha256": digest(pe_raw), "pe_bytes": len(pe_raw)}, sort_keys=True))
        try:
            verify_imports(text, exports, destination / executable, kind, object_raw)
        finally:
            print("COMMITTED_SUPERVISOR_DEATH_IMPORT_DUMP_BEGIN=" + executable)
            print(text)
            print("COMMITTED_SUPERVISOR_DEATH_IMPORT_DUMP_END=" + executable)
    print("COMMITTED_SUPERVISOR_DEATH_WRITER_AND_READONLY_EXECUTED=False")


def cleanup_copy(destination, inputs, owner):
    validate_destination(destination)
    if destination.exists() or destination.is_symlink():
        require_owner(destination, inputs, owner)
        v4.tree_entries(destination)  # Reject every reparse target before traversal/removal.
        shutil.rmtree(destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("check", "prepare", "verify", "cleanup"))
    args = parser.parse_args()
    if args.operation == "check":
        inputs = verify_inputs()
        print(json.dumps({"sources": manifest(inputs), "source_manifest_sha256": digest(canonical(manifest(inputs)))}, sort_keys=True))
        return
    destination, owner = hosted_context()
    inputs = verify_inputs()
    if args.operation == "prepare":
        print(json.dumps(stage_copy(destination, inputs, owner), sort_keys=True))
    elif args.operation == "verify":
        verify_copy(destination, inputs, owner, require_outputs=True)
    else:
        cleanup_copy(destination, inputs, owner)
        print("COMMITTED_SUPERVISOR_DEATH_OWNED_COMPILE_TREE_REMOVED=True")


if __name__ == "__main__":
    main()
