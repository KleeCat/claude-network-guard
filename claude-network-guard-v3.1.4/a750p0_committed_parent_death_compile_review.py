"""Closed-source hosted Windows compile and static review for committed Parent death diagnostics.

Only portable fabricated fixtures may run after their application COFF, compiled
stack budget and PE imports pass review. Writer and readonly images are compiled,
inspected and deleted.
Nothing here starts a process, invokes a compiler, accesses a Guest or loads PE.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import struct

import a750p0_diagnostic_coff_review as coff
import a750p0_diagnostic_source_review as tools
import a750p0_diagnostic_v4_compile_review as v4
import a750p0_diagnostic_v4_stack_review as stack
import a750p0_v3_link_review as linked

ROOT = Path(__file__).resolve().parent
JOB_NAME = "windows-committed-parent-death-v1-compile-review"
STAGING_NAME = "cng-a750p0-committed-parent-death-v1-compile-review"
CANDIDATE = "wfp_lab/CNG-WfpLab-A750P0-Committed-Parent-Death-V1.cpp"
BINDINGS = v4.BINDINGS
FIXTURES = {"committed-parent-death-fixture.exe": "a750p0_committed_parent_death_v1_test.cpp"}
SOURCE_FILES = frozenset(v4.SOURCE_MANIFEST) | {
    CANDIDATE, "a750p0_committed_worker_exit_v1.hpp",
    "a750p0_committed_worker_exit_v1_windows.hpp", "a750p0_committed_parent_death_v1.hpp",
    "a750p0_committed_parent_death_v1_windows.hpp", *FIXTURES.values(),
}
SOURCE_MANIFEST = {
    **v4.SOURCE_MANIFEST,
    'a750p0_committed_parent_death_v1.hpp': {"sha256": "44524F7C7AA81C3639F87A0748602D03A49DD8BCF5E9610B97F2B0F3FFE1AC48", "bytes": 25387},
    'a750p0_committed_parent_death_v1_test.cpp': {"sha256": "B509FDB8E89E774865EB88A14BFC4D250A87B92E83D46323F978DBE9DCA74291", "bytes": 44711},
    'a750p0_committed_parent_death_v1_windows.hpp': {"sha256": "D8C4F8901919D4BA8141CC281CC9C9300FBE3C25738ECBDAE3BB2F495971BFE2", "bytes": 44554},
    CANDIDATE: {"sha256": "CE6F0EC0CB4BA9B4B9B34B44E054CF9535D012E465DB0D7FFFD2BB32D0E79245", "bytes": 48427},
    "a750p0_committed_worker_exit_v1.hpp": {"sha256": "75A568504280E31D18172D6A8C5657C7A35F08A06C5FC8A5797BE11B410847AE", "bytes": 13115},
    "a750p0_committed_worker_exit_v1_windows.hpp": {"sha256": "BC12261CA764CFECAE46EE13FAD5FB147202908CC40CFB29F144555E8C88D27C", "bytes": 12039},
}
ROOTS = frozenset({CANDIDATE, *FIXTURES.values()})
EXECUTABLES = {
    "committed-parent-death-readonly.exe": "readonly",
    "CNG-WfpLab-A750P0-Committed-Parent-Death-V1.exe": "writer",
    "committed-parent-death-fixture.exe": "fixture",
}
WINSOCK_EXPORTS = "committed-parent-death-winsock-exports.txt"
FIXTURE_BINDINGS = v4.FIXTURE_BINDINGS
REQUIRED_WRITER_IMPORTS = frozenset({
    "FwpmEngineOpen0", "FwpmEngineClose0", "FwpmGetAppIdFromFileName0", "FwpmFreeMemory0",
    "FwpmTransactionBegin0", "FwpmTransactionCommit0", "FwpmTransactionAbort0",
    "FwpmProviderAdd0", "FwpmSubLayerAdd0", "FwpmFilterAdd0",
    "FwpmProviderGetByKey0", "FwpmSubLayerGetByKey0", "FwpmFilterGetByKey0", "FwpmFilterGetById0",
    "CreateProcessW", "CreateJobObjectW", "SetInformationJobObject", "QueryInformationJobObject",
    "UpdateProcThreadAttribute", "OpenProcess", "GetProcessTimes", "QueryFullProcessImageNameW",
    "WaitForSingleObject", "WaitForMultipleObjects", "CreateFileMappingW", "MapViewOfFile", "Sleep",
    "TerminateJobObject", "TerminateProcess", "DuplicateHandle", "IsProcessInJob", "SetEvent", "CreateEventW",
    "GetProcessId", "GetHandleInformation", "ExitProcess", "GetAdaptersAddresses", "RegGetValueW",
    "CryptAcquireContextW", "CryptCreateHash", "CryptHashData", "CryptGetHashParam",
    "CryptDestroyHash", "CryptReleaseContext",
})
# These exact SDK GUID objects are referenced by the frozen install function.
# They are undefined external data in application COFF, never API grants or
# final-PE import exceptions.  Definitions, thunks and function types reject.
WRITER_GUID_DATA_SYMBOLS = frozenset({
    "FWPM_LAYER_ALE_AUTH_CONNECT_V4", "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
    "FWPM_CONDITION_IP_REMOTE_ADDRESS", "FWPM_CONDITION_IP_PROTOCOL",
    "FWPM_CONDITION_IP_REMOTE_PORT", "FWPM_CONDITION_ALE_APP_ID",
})
WRITER_EXTRA_FORBIDDEN = re.compile(
    r"^(?:Audit|Reg(?!GetValueW$)|FwpmNetEvent|Fwpm(?:Filter|Provider|SubLayer)Delete|"
    r"WSA|socket$|bind$|listen$|accept$|connect$|send|recv|getsock|setsock|ioctlsocket|"
    r"select$|closesocket$|GetExtendedTcpTable|GetExtendedUdpTable)", re.IGNORECASE)

PURE_FORBIDDEN = re.compile(
    r"^(?:Fwpm|Fwps|Audit|Reg|WSA|socket$|bind$|listen$|accept$|connect$|send|recv|"
    r"getsock|setsock|ioctlsocket|select$|closesocket$|GetExtended|GetAdapters|"
    r"CreateProcess|CreateJobObject|AssignProcessToJobObject|OpenProcess|DuplicateHandle|"
    r"InitializeProcThreadAttributeList|DeleteProcThreadAttributeList|UpdateProcThreadAttribute|"
    r"QueryInformationJobObject|SetInformationJobObject|TerminateJobObject|TerminateProcess|ExitProcess|"
    r"IsProcessInJob|GetProcess|GetCurrentProcess|GetExitCodeProcess|QueryFullProcessImageName|"
    r"GetHandleInformation|SetHandleInformation|ResumeThread|"
    r"Sleep|WaitFor|CreateEvent|OpenEvent|SetEvent|ResetEvent|PulseEvent|"
    r"CreateFileMapping|OpenFileMapping|MapViewOfFile|UnmapViewOfFile)", re.IGNORECASE)
# Actual hosted MSVC /MD CRT startup and failure support adds these imports.
# They remain forbidden in every application COFF symbol and import thunk.
PURE_CRT_LINK_IMPORTS = frozenset({"TerminateProcess", "ExitProcess", "GetCurrentProcess", "GetCurrentProcessId"})
# These CRT lifecycle names also match the conservative normalized Reg* policy.
# Their exact final-link origins are distinct from the four kernel exceptions;
# they remain forbidden in application COFF, including definitions and thunks.
CRT_REGISTRATION_LINK_IMPORTS = frozenset({
    "_register_thread_local_exe_atexit_callback", "_register_onexit_function",
})
CRT_REGISTRATION_DLL = "api-ms-win-crt-runtime-l1-1-0.dll"
WRITER_REJECTION_PREFIX = "COMMITTED_PARENT_DEATH_REJECTED_WRITER_CONTEXT="
WRITER_REJECTION_MAX_BYTES = 64 * 1024
# A default build must compile out the entire Parent/Outer/Sentinel experiment.
# Imports alone cannot establish that a disconnected local writer branch is gone.
READONLY_BRANCH_FORBIDDEN = re.compile(
    r"(?:ParentDeath|committed_parent_death_v1|Sentinel)", re.IGNORECASE)
# MSVC exposes the default dry-run message as a decorated string symbol.  Its
# namespace text is data, not a compiled experiment branch.  Admit only the
# observed exact name backed by these complete immutable bytes below.
READONLY_STATUS_LITERALS = {
    "??_C@_0HB@GPMNIEFP@CNG_COMMITTED_PARENT_DEATH_V1?5d@":
        b"CNG_COMMITTED_PARENT_DEATH_V1 dry_run=1 scenario=ParentDeathAfterReadback probe_invocations=0 listener_starts=0\n\0",
}
REQUIRED_FUNCTIONS = {
    "main": r"^wmain$",
    "worker": r"^\?ParentDeathWorker@",
    "outer_role": r"^\?ParentDeathOuterRole@",
    "outer_run": r"^\?\?\$RunOuter@UParentDeathPayload@(?=.*[UV]ParentDeathReaderCall@)(?=.*@windows@committed_parent_death_v1@p0@cng@@)",
    "parent_role": r"^\?ParentDeathParentRole@",
    "parent_dispatch": r"^\?\?\$DispatchParent@UParentDeathPayload@(?=.*[UV]ParentDeathReaderCall@)(?=.*@windows@committed_parent_death_v1@p0@cng@@)",
    "parent_run": r"^\?\?\$RunParent@UParentDeathPayload@(?=.*[UV]ParentDeathReaderCall@)(?=.*@windows@committed_parent_death_v1@p0@cng@@)",
    "reader_call": r"^\?\?RParentDeathReaderCall@",
    "observe": r"^\?ObserveParentDeath@",
    "reader_run": r"^\?\?\$RunObserved@UParentDeathPayload@(?=.*[UV]ParentDeathObserverHook@)(?=.*@windows@committed_worker_exit_v1@p0@cng@@)",
    "control_snapshot": r"^\?CopyParentDeathControl@windows@committed_parent_death_v1@p0@cng@@",
    "printer": r"^\?PrintParentDeath@",
    "sentinel_spawn": r"^\?SpawnSentinel@Sentinel@windows@committed_parent_death_v1@p0@cng@@",
    "sentinel_dispatch": r"^\?DispatchSentinel@windows@committed_parent_death_v1@p0@cng@@",
    "verify_image": r"^\?VerifyImage@native@p0@cng@@",
    "own_image": r"^\?OwnExe@native@p0@cng@@",
}
SPAWN_ROLE_FUNCTION = r"^\?\?\$SpawnNewRole@(?=.*@windows@committed_parent_death_v1@p0@cng@@)"
NESTED_PATHS = {
    "outer_final_reader": ("main", "outer_role", "outer_run", "reader_call", "observe", "reader_run", "verify_image", "own_image"),
    "parent_initial_midpoint_reader": ("main", "parent_role", "parent_dispatch", "parent_run", "reader_call", "observe", "reader_run", "verify_image", "own_image"),
    "outer_control_snapshot": ("main", "outer_role", "outer_run", "control_snapshot"),
    "parent_creation": ("main", "outer_role", "outer_run", "parent_spawn_role", "verify_image", "own_image"),
    "sentinel_creation": ("main", "outer_role", "outer_run", "sentinel_spawn", "sentinel_spawn_role", "verify_image", "own_image"),
    "sentinel_role": ("main", "sentinel_dispatch", "verify_image", "own_image"),
    "printer": ("main", "printer"),
}



def fail(reason):
    raise ValueError("COMMITTED_PARENT_DEATH_COMPILE_REVIEW_" + reason)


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
        "schema": "CNG_A750P0_COMMITTED_PARENT_DEATH_COMPILE_REVIEW_V1", "stage_path": str(destination), "owner": dict(owner),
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


def _writer_coff_fail(reason):
    fail("WRITER_COFF_" + reason)


def _writer_check_name(name):
    normalized = coff._normalize(name)
    if (linked.FORBIDDEN_IMPORT.fullmatch(normalized) or WRITER_EXTRA_FORBIDDEN.match(normalized)
            or (coff.FORBIDDEN.match(normalized) and normalized not in REQUIRED_WRITER_IMPORTS)):
        _writer_coff_fail("FORBIDDEN_SYMBOL:" + name)


def _writer_check_primary_name(name, value, section, symbol_type, storage, auxiliary):
    if name in WRITER_GUID_DATA_SYMBOLS:
        if (value, section, symbol_type, storage, auxiliary) != (0, 0, 0, 2, 0):
            _writer_coff_fail("GUID_DATA_SYMBOL_SHAPE:" + name)
        return
    _writer_check_name(name)


def verify_writer_object(raw: bytes) -> dict:
    """Strict bounded ordinary AMD64 COFF with the explicit writer API policy.

    This independent copy preserves the existing payload parser's structural
    contract, including overlap, auxiliary and relocation validation. Its
    reference policy permits only the required writer APIs from otherwise
    forbidden API families. It changes no shared parser or global policy.
    """
    if not isinstance(raw, bytes) or not 0 < len(raw) <= v4.MAX_OBJECT_BYTES:
        _writer_coff_fail("BYTES_REQUIRED")
    if raw.startswith((b"MZ", b"PE\0\0")):
        _writer_coff_fail("PE_NOT_OBJECT")
    if raw.startswith(b"\0\0\xff\xff"):
        _writer_coff_fail("BIGOBJ_OR_LTCG_UNSUPPORTED")
    if len(raw) < coff._HEADER.size:
        _writer_coff_fail("HEADER_TRUNCATED")
    machine, section_count, _, symbol_pointer, symbol_count, optional_size, flags = coff._HEADER.unpack_from(raw)
    if machine != 0x8664:
        _writer_coff_fail("AMD64_REQUIRED")
    if optional_size or flags & (0x0002 | 0x0008 | 0x2000):
        _writer_coff_fail("ORDINARY_UNSTRIPPED_OBJECT_REQUIRED")
    if not 0 < section_count < 0x8000:
        _writer_coff_fail("SECTION_COUNT")
    header_end = coff._HEADER.size + section_count * coff._SECTION.size
    if header_end > len(raw):
        _writer_coff_fail("SECTION_TABLE_TRUNCATED")
    if not symbol_count or not symbol_pointer:
        _writer_coff_fail("SYMBOL_TABLE_REQUIRED")
    symbol_end = symbol_pointer + symbol_count * coff._SYMBOL.size
    if symbol_pointer < header_end or symbol_end + 4 > len(raw):
        _writer_coff_fail("SYMBOL_TABLE_TRUNCATED")
    string_size = struct.unpack_from("<I", raw, symbol_end)[0]
    if string_size < 4 or symbol_end + string_size != len(raw):
        _writer_coff_fail("STRING_TABLE_BOUNDS")
    string_table = raw[symbol_end:]
    if string_size > 4 and string_table[-1] != 0:
        _writer_coff_fail("STRING_TABLE_UNTERMINATED")

    def text(data: bytes) -> str:
        if not data or any(byte < 33 or byte > 126 for byte in data):
            _writer_coff_fail("INVALID_NAME")
        return data.decode("ascii")

    def long_name(offset: int) -> str:
        if not 4 <= offset < string_size:
            _writer_coff_fail("LONG_NAME_BOUNDS")
        end = string_table.find(b"\0", offset)
        if end < 0:
            _writer_coff_fail("LONG_NAME_UNTERMINATED")
        return text(string_table[offset:end])

    def short_name(data: bytes) -> str:
        value, separator, padding = data.partition(b"\0")
        if separator and padding.strip(b"\0"):
            _writer_coff_fail("SHORT_NAME_PADDING")
        return text(value)

    def symbol_name(data: bytes) -> str:
        if data[:4] == b"\0" * 4:
            return long_name(struct.unpack_from("<I", data, 4)[0])
        return short_name(data)

    ranges = [(0, header_end, "HEADERS"), (symbol_pointer, len(raw), "SYMBOLS_AND_STRINGS")]

    def region(pointer: int, size: int, label: str) -> None:
        if not size or pointer < header_end or pointer + size > symbol_pointer:
            _writer_coff_fail(label + "_BOUNDS")
        ranges.append((pointer, pointer + size, label))

    sections = []
    for index in range(section_count):
        (name_bytes, virtual_size, virtual_address, data_size, data_pointer,
         reloc_pointer, line_pointer, reloc_count, line_count, characteristics) = coff._SECTION.unpack_from(
             raw, coff._HEADER.size + index * coff._SECTION.size)
        if name_bytes.startswith(b"/"):
            offset = short_name(name_bytes)[1:]
            if not re.fullmatch(r"[0-9]+", offset):
                _writer_coff_fail("SECTION_LONG_NAME")
            name = long_name(int(offset))
        else:
            name = short_name(name_bytes)
        if virtual_size or virtual_address:
            _writer_coff_fail("OBJECT_SECTION_VIRTUAL_ADDRESS")
        if data_pointer and data_size:
            region(data_pointer, data_size, "SECTION_DATA")
        elif data_pointer and not header_end <= data_pointer <= symbol_pointer:
            _writer_coff_fail("SECTION_DATA_BOUNDS")
        elif data_size and not characteristics & 0x00000080:
            _writer_coff_fail("SECTION_DATA_MISSING")
        relocation_total = reloc_count
        relocation_skip = 0
        if characteristics & 0x01000000:
            if reloc_count != 0xffff or reloc_pointer < header_end or reloc_pointer + 10 > symbol_pointer:
                _writer_coff_fail("RELOCATION_OVERFLOW_HEADER")
            relocation_total, sentinel_index, sentinel_type = coff._RELOCATION.unpack_from(raw, reloc_pointer)
            if relocation_total <= 0xffff or sentinel_index or sentinel_type:
                _writer_coff_fail("RELOCATION_OVERFLOW_HEADER")
            relocation_skip = 1
        if relocation_total:
            region(reloc_pointer, relocation_total * 10, "RELOCATION_TABLE")
        elif reloc_pointer:
            _writer_coff_fail("RELOCATION_POINTER_WITHOUT_RECORDS")
        if line_count:
            region(line_pointer, line_count * 6, "LINE_TABLE")
        elif line_pointer:
            _writer_coff_fail("LINE_POINTER_WITHOUT_RECORDS")
        sections.append({"name": name, "size": data_size, "relocCount": reloc_count,
                         "relocPointer": reloc_pointer, "relocTotal": relocation_total,
                         "relocSkip": relocation_skip, "linePointer": line_pointer, "lineCount": line_count})
    ranges.sort()
    for previous, current in zip(ranges, ranges[1:]):
        if current[0] < previous[1]:
            _writer_coff_fail("OVERLAPPING_TABLES")

    primary = {}
    references = []
    undefined = []
    auxiliary_count = 0
    index = 0
    while index < symbol_count:
        offset = symbol_pointer + index * coff._SYMBOL.size
        name_bytes, value, section, symbol_type, storage, auxiliary = coff._SYMBOL.unpack_from(raw, offset)
        name = symbol_name(name_bytes)
        _writer_check_primary_name(name, value, section, symbol_type, storage, auxiliary)
        if section < -2 or section > section_count or storage not in coff._STORAGE_CLASSES:
            _writer_coff_fail("SYMBOL_FIELDS")
        if index + auxiliary >= symbol_count:
            _writer_coff_fail("AUXILIARY_COUNT")
        primary[index] = (name, section, symbol_type, storage)
        if storage in {2, 105} and section == 0:
            undefined.append(name)
        aux_bytes = raw[offset + 18:offset + (auxiliary + 1) * 18]
        def auxiliary_failure(reason: str) -> None:
            detail = (name[:160] + ":section=" + str(section) + ":value=" + str(value) +
                      ":type=" + str(symbol_type) + ":storage=" + str(storage) +
                      ":aux=" + str(auxiliary) + ":raw=" + aux_bytes[:36].hex())
            _writer_coff_fail(reason + ":" + detail)
        # Reject a forbidden primary record hidden by a forged auxiliary count.
        for aux_offset in range(0, len(aux_bytes), 18):
            try:
                candidate = symbol_name(aux_bytes[aux_offset:aux_offset + 8])
            except ValueError:
                continue
            _writer_check_name(candidate)
        for run in re.findall(rb"[\x21-\x7e]+", aux_bytes):
            _writer_check_name(run.decode("ascii"))
        if storage == 103:
            if name != ".file" or section != -2 or value or symbol_type or not auxiliary:
                _writer_coff_fail("FILE_AUXILIARY_SHAPE")
            filename, separator, padding = aux_bytes.partition(b"\0")
            if not filename or (separator and padding.strip(b"\0")) or any(byte < 32 for byte in filename):
                _writer_coff_fail("FILE_AUXILIARY_SHAPE")
        elif storage == 105:
            # A weak external function retains the ordinary function type.
            if auxiliary != 1 or section or value or symbol_type not in {0, 0x20}:
                auxiliary_failure("WEAK_AUXILIARY_SHAPE")
            target, search = struct.unpack_from("<II", aux_bytes)
            if search not in {1, 2, 3, 4} or aux_bytes[8:] != b"\0" * 10:
                auxiliary_failure("WEAK_AUXILIARY_SHAPE")
            references.append(target)
        elif auxiliary:
            if auxiliary != 1:
                _writer_coff_fail("UNSUPPORTED_AUXILIARY_SHAPE")
            if storage == 3 and section > 0 and not value and not symbol_type:
                length, relocs, lines, _, associated, selection, reserved, high = struct.unpack("<IHHIHBBH", aux_bytes)
                target = sections[section - 1]
                if (name != target["name"] or length != target["size"] or relocs != target["relocCount"] or
                        lines != target["lineCount"] or selection > 7 or reserved or high or
                        associated > section_count or (selection == 5 and not associated)):
                    _writer_coff_fail("SECTION_AUXILIARY_SHAPE")
            elif storage == 2 and section > 0 and symbol_type & 0x30 == 0x20:
                tag, size, lines, following, unused = struct.unpack("<IIIIH", aux_bytes)
                if unused or value + size > sections[section - 1]["size"]:
                    _writer_coff_fail("FUNCTION_AUXILIARY_SHAPE")
                references.extend(ref for ref in (tag, following) if ref)
                target = sections[section - 1]
                if lines and not (target["linePointer"] <= lines < target["linePointer"] + target["lineCount"] * 6
                                  and (lines - target["linePointer"]) % 6 == 0):
                    _writer_coff_fail("FUNCTION_LINE_POINTER")
            elif storage == 101 and name in {".bf", ".ef"} and section > 0:
                if aux_bytes[:4] != b"\0" * 4 or aux_bytes[6:12] != b"\0" * 6 or aux_bytes[16:] != b"\0" * 2:
                    _writer_coff_fail("FUNCTION_MARKER_AUXILIARY_SHAPE")
                following = struct.unpack_from("<I", aux_bytes, 12)[0]
                if following:
                    references.append(following)
            else:
                _writer_coff_fail("UNSUPPORTED_AUXILIARY_SHAPE")
        auxiliary_count += auxiliary
        index += auxiliary + 1

    for target in references:
        if target not in primary:
            _writer_coff_fail("AUXILIARY_SYMBOL_REFERENCE")
    for section in sections:
        for index in range(section["relocSkip"], section["relocTotal"]):
            address, target, _ = coff._RELOCATION.unpack_from(raw, section["relocPointer"] + index * 10)
            if target not in primary or address >= section["size"]:
                _writer_coff_fail("RELOCATION_SYMBOL_REFERENCE")
        for index in range(section["lineCount"]):
            address, line = struct.unpack_from("<IH", raw, section["linePointer"] + index * 6)
            if line == 0 and address not in primary:
                _writer_coff_fail("LINE_SYMBOL_REFERENCE")
    return {
        "schema": "CNG_A750P0_COMMITTED_PARENT_DEATH_WRITER_COFF_REVIEW_V1",
        "objectSHA256": hashlib.sha256(raw).hexdigest().upper(), "bytes": len(raw),
        "machine": "AMD64", "machineCode": machine, "sectionCount": section_count,
        "symbolCount": symbol_count, "primarySymbolCount": len(primary),
        "auxiliarySymbolCount": auxiliary_count,
        "undefinedExternalSymbolCount": len(undefined),
        "undefinedExternalSymbols": sorted(undefined),
        "normalizedUndefinedExternalSymbols": sorted(coff._normalize(name) for name in undefined),
    }


def writer_rejection_diagnostic(raw, error):
    """Describe a rejected object; this parser supplies no acceptance evidence.

    The local code-reference graph omits indirect calls, data tables, linker
    directives, weak references and runtime dispatch.  In particular a missing
    graph edge never establishes that an API or function is unused.
    """
    parsed = stack.CompiledFrames(raw)
    symbol_pointer = coff._HEADER.unpack_from(raw)[3]
    clip = lambda text: text[:200]
    root = parsed.functions.get("wmain")
    reachable = reachable_functions(parsed, root) if root is not None else set()
    forbidden = []
    for index, symbol in parsed.symbols.items():
        try:
            _writer_check_primary_name(*symbol, raw[symbol_pointer + index * 18 + 17])
        except ValueError:
            forbidden.append((index, symbol))
    indices = {index for index, _ in forbidden}
    counts, samples = {}, {}
    starts = {}
    for section, value in parsed.aliases:
        starts.setdefault(section, []).append(value)
    for offsets in starts.values():
        offsets.sort()
    details_truncated = len(str(error)) > 512
    for section_id, section in enumerate(parsed.sections, 1):
        for address, (target, kind) in section["relocs"].items():
            if target not in indices:
                continue
            counts[target] = counts.get(target, 0) + 1
            rows = samples.setdefault(target, [])
            if len(rows) == 8:
                details_truncated = True
                continue
            details_truncated |= len(section["name"]) > 200
            offsets = starts.get(section_id, [])
            preceding = bisect.bisect_right(offsets, address) - 1
            source = (section_id, offsets[preceding]) if preceding >= 0 else None
            aliases = parsed.aliases.get(source, [])
            if len(aliases) > 3 or any(len(name) > 200 for name in aliases):
                details_truncated = True
            rows.append({"source_section": section_id, "source_section_name": clip(section["name"]),
                         "source_section_flags": section["flags"], "offset": address, "type": kind,
                         "nearest_defined_function_aliases": [clip(name) for name in aliases[:3]],
                         "nearest_defined_function_offset": None if source is None else source[1],
                         "source_in_wmain_local_code_graph": source in reachable if root is not None and source is not None else None})
    rows = []
    for index, (name, value, section_id, kind, storage) in forbidden[:64]:
        section = parsed.sections[section_id - 1] if section_id > 0 else None
        details_truncated |= len(name) > 200 or (section is not None and len(section["name"]) > 200)
        rows.append({"index": index, "name": clip(name), "value": value, "section": section_id,
                     "type": kind, "storage": storage,
                     "section_name": None if section is None else clip(section["name"]),
                     "section_flags": None if section is None else section["flags"],
                     "incoming_relocation_count": counts.get(index, 0),
                     "incoming_relocation_samples": samples.get(index, [])})
    weak, weak_count = [], 0
    for index, (name, _, _, _, storage) in parsed.symbols.items():
        offset = symbol_pointer + index * 18
        if storage != 105 or not raw[offset + 17]:
            continue
        target, search = struct.unpack_from("<II", raw, offset + 18)
        weak_count += 1
        if len(weak) == 32:
            details_truncated = True
            continue
        target_name = parsed.symbols.get(target, ("UNKNOWN_OR_AUXILIARY",))[0]
        details_truncated |= len(name) > 200 or len(target_name) > 200
        weak.append({"index": index, "name": clip(name), "target_index": target,
                     "target_name": clip(target_name), "search": search,
                     "target_is_forbidden_primary": target in indices})
    directives, directive_count = [], 0
    for index, section in enumerate(parsed.sections, 1):
        if section["name"] != ".drectve":
            continue
        directive_count += 1
        if len(directives) == 4:
            details_truncated = True
            continue
        text = section["data"][:2048].decode("ascii", "backslashreplace")
        details_truncated |= len(section["data"]) > 2048
        directives.append({"section": index, "bytes": len(section["data"]),
                           "sha256": digest(section["data"]), "text": text,
                           "text_truncated": len(section["data"]) > 2048})
    return {"schema": "CNG_A750P0_COMMITTED_PARENT_DEATH_REJECTED_WRITER_DIAGNOSTIC_V1",
            "diagnostic_only": True, "acceptance_policy_changed": False, "images_executed": False,
            "general_reachability_proved": False,
            "graph_scope": "LOCAL_CODE_REFERENCES_ONLY_EXCLUDES_INDIRECT_DATA_WEAK_DIRECTIVE_RUNTIME_DISPATCH",
            "original_rejection": str(error)[:512], "object_sha256": digest(raw), "object_bytes": len(raw),
            "wmain_local_graph_available": root is not None, "primary_symbol_count": len(parsed.symbols),
            "forbidden_primary_count": len(forbidden), "forbidden_symbols": rows,
            "relocation_scan_complete": True, "weak_reference_count": weak_count, "weak_references": weak,
            "linker_directive_count": directive_count, "linker_directives": directives,
            "details_truncated": bool(details_truncated or len(forbidden) > 64)}


def verify_writer_object_with_diagnostics(raw):
    """Keep the strict rejection and add at most 64 KiB of explanatory text."""
    try:
        return verify_writer_object(raw)
    except ValueError as error:
        # Even an unavailable diagnostic, broken stdout or formatting failure
        # must preserve the original exception and must never continue review.
        try:
            try:
                report = writer_rejection_diagnostic(raw, error)
            except Exception as diagnostic_error:
                report = {"schema": "CNG_A750P0_COMMITTED_PARENT_DEATH_REJECTED_WRITER_DIAGNOSTIC_V1",
                          "diagnostic_only": True, "acceptance_policy_changed": False,
                          "images_executed": False, "general_reachability_proved": False,
                          "original_rejection": str(error)[:512],
                          "diagnostic_error": str(diagnostic_error)[:512], "details_truncated": True}
            budget = WRITER_REJECTION_MAX_BYTES - len(WRITER_REJECTION_PREFIX) - 1
            encoded = canonical(report)
            while len(encoded) > budget:
                report["details_truncated"] = True
                for key in ("forbidden_symbols", "weak_references", "linker_directives"):
                    if report.get(key):
                        report[key].pop()
                        break
                else:
                    raise ValueError("DIAGNOSTIC_METADATA_BOUND")
                encoded = canonical(report)
            print(WRITER_REJECTION_PREFIX + encoded.decode("utf-8"))
        except Exception:
            pass
        raise


def verify_fixture_object(raw):
    report = coff.verify_payload_object(raw)
    # The strict ordinary-COFF parser above has validated every primary name.
    parsed = stack.CompiledFrames(raw)
    for name, _, _, _, _ in parsed.symbols.values():
        if PURE_FORBIDDEN.match(coff._normalize(name)):
            fail("FIXTURE_REAL_API_SYMBOL:" + name)
    return report


def verify_readonly_object(raw):
    report = verify_fixture_object(raw)
    parsed = stack.CompiledFrames(raw)
    for name, value, section, kind, storage in parsed.symbols.values():
        if READONLY_BRANCH_FORBIDDEN.search(name):
            literal = READONLY_STATUS_LITERALS.get(name)
            if literal is not None and section > 0 and kind == 0 and storage in {2, 3}:
                data = parsed.sections[section - 1]
                end = value + len(literal)
                if (data["name"] == ".rdata"
                        and data["flags"] & 0xE00000E0 == 0x40000040
                        and end <= len(data["data"])
                        and data["data"][value:end] == literal
                        and not data["relocs"]):
                    continue
            fail("READONLY_WRITER_BRANCH_SYMBOL:" + name)
    return report


def import_rows(text, target):
    """Return exact named imports; reject unparsed content in import blocks."""
    v4.dump_target(text, target)
    marker = "Section contains the following imports:"
    if text.count(marker) != 1:
        fail("EXACT_IMPORT_DUMP_SECTION_REQUIRED")
    active, summary, current_dll = False, False, None
    dlls, symbols, origins = set(), set(), {}
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == marker:
            active = True
            continue
        if not active or not stripped:
            continue
        if stripped == "Summary":
            summary = True
            continue
        if summary:
            if not re.fullmatch(r"\s+[0-9A-Fa-f]+\s+\.[A-Za-z0-9_.$]+\s*", line):
                fail("MALFORMED_IMPORT_DUMP_SUMMARY_ROW")
            continue
        if re.match(r"Ordinal\b", stripped, re.IGNORECASE):
            fail("ORDINAL_IMPORT_FORBIDDEN")
        dll = re.fullmatch(r"\s+([A-Za-z0-9_.-]+\.dll)\s*", line, re.IGNORECASE)
        if dll:
            current_dll = dll.group(1).casefold()
            dlls.add(current_dll)
            continue
        named = re.fullmatch(r"\s+[0-9A-Fa-f]+\s+([A-Za-z_?][A-Za-z0-9_?@$]*)\s*", line)
        if named:
            if current_dll is None:
                fail("IMPORT_WITHOUT_DLL")
            name = named.group(1)
            symbols.add(name)
            origins.setdefault(name, set()).add(current_dll)
            continue
        metadata = re.fullmatch(
            r"\s+[0-9A-Fa-f]+\s+(?:Import Address Table|Import Name Table|"
            r"time date stamp(?: .*)?|Index of first forwarder reference)\s*", line)
        if metadata and current_dll is not None:
            continue
        fail("MALFORMED_IMPORT_DUMP_ROW")
    if not dlls or not symbols:
        fail("NAMED_IMPORTS_AND_DLLS_REQUIRED")
    return dlls, symbols, origins


def activity_imports(text, target, kind):
    """Screen activity in final PE imports after the exact app object passed.

    Only the enumerated exact kernel/runtime imports may be introduced by the
    hosted CRT. None is allowed in an application-object primary symbol,
    including local definitions and decorated import thunks. A near name or
    another DLL never shares the grant.
    """
    _, symbols, origins = import_rows(text, target)
    for name in symbols:
        if PURE_FORBIDDEN.match(coff._normalize(name)):
            if name in CRT_REGISTRATION_LINK_IMPORTS and origins[name] == {CRT_REGISTRATION_DLL}:
                continue
            if name in PURE_CRT_LINK_IMPORTS and origins[name] <= {"kernel32.dll", "kernelbase.dll"}:
                continue
            fail(kind.upper() + "_REAL_API_IMPORT:" + name)


def import_origin(name):
    if name.startswith("Fwpm"):
        return {"fwpuclnt.dll"}
    if name.startswith("Crypt") or name == "RegGetValueW":
        return {"advapi32.dll"}
    if name == "GetAdaptersAddresses":
        return {"iphlpapi.dll"}
    return {"kernel32.dll", "kernelbase.dll"}


def verify_writer_imports(text, target):
    dlls, symbols, origins = import_rows(text, target)
    for dll in dlls:
        if dll not in linked.ALLOWED_DLLS - {"ws2_32.dll"} and not re.fullmatch(r"api-ms-win-crt-[a-z0-9-]+-l1-1-0\.dll", dll):
            fail("WRITER_UNEXPECTED_IMPORT_DLL:" + dll)
    for name in symbols:
        if linked.FORBIDDEN_IMPORT.fullmatch(name) or WRITER_EXTRA_FORBIDDEN.match(name):
            fail("WRITER_FORBIDDEN_IMPORT:" + name)
        if name in CRT_REGISTRATION_LINK_IMPORTS and origins[name] == {CRT_REGISTRATION_DLL}:
            continue
        # Linked dependencies must satisfy the same API policy as application
        # symbols; an absent direct reference does not admit an extra PE import.
        _writer_check_name(name)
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
        verify_readonly_object(object_raw)
        v4.verify_imports(text, exports, target, kind, payload_object=object_raw)
        activity_imports(text, target, kind)
    elif kind == "fixture":
        verify_fixture_object(object_raw)
        alias = "probe-core.exe"
        adapted = re.sub(r"^Dump of file .+$", "Dump of file " + alias, text, count=1, flags=re.MULTILINE)
        tools.verify_imports(adapted, alias, kind, payload_object=object_raw)
        activity_imports(text, target, kind)
    else:
        fail("UNKNOWN_OUTPUT_KIND")


def reachable_functions(compiled, root):
    seen, pending = set(), [root]
    while pending:
        key = pending.pop()
        if key not in seen:
            seen.add(key)
            pending.extend(compiled.graph[key])
    return seen


def required_functions(compiled):
    required = {}
    for label, pattern in REQUIRED_FUNCTIONS.items():
        candidates = [(name, key) for name, key in compiled.functions.items() if re.match(pattern, name)]
        if len(candidates) != 1 or candidates[0][1] not in compiled.frames:
            fail("REQUIRED_COMMITTED_PARENT_DEATH_COMPILED_FRAME:" + label)
        name, key = candidates[0]
        required[label] = {"name": name, "location": key, "frame_bytes": compiled.frames[key]}
    # The new-role helper has two real callback instantiations. Their lambda
    # decorations are compiler-generated; bind their roles by actual relocation
    # reachability from SpawnSentinel instead of accepting a fabricated label.
    helpers = [(name, key) for name, key in compiled.functions.items() if re.match(SPAWN_ROLE_FUNCTION, name)]
    if len(helpers) != 2 or any(key not in compiled.frames for _, key in helpers):
        fail("EXACT_TWO_COMPILED_SPAWN_NEW_ROLE_FRAMES_REQUIRED")
    sentinel = reachable_functions(compiled, required["sentinel_spawn"]["location"])
    groups = {"sentinel_spawn_role": [(name, key) for name, key in helpers if key in sentinel],
              "parent_spawn_role": [(name, key) for name, key in helpers if key not in sentinel]}
    for label, candidates in groups.items():
        if len(candidates) != 1:
            fail("EXACT_NEW_ROLE_COMPILED_PATH_REQUIRED:" + label)
        name, key = candidates[0]
        required[label] = {"name": name, "location": key, "frame_bytes": compiled.frames[key]}
    return required


def audit_stack(object_raw, pe_raw):
    verify_writer_object(object_raw)
    reserve = stack.stack_reserve(pe_raw)
    compiled = stack.CompiledFrames(object_raw)
    required = required_functions(compiled)
    longest, chains = {}, {}
    # Outer, Parent, Worker and Sentinel execute in separate process roles. The
    # main-root graph still conservatively charges local callback references.
    for label in ("main", "outer_role", "parent_role", "worker", "sentinel_dispatch",
                  "sentinel_spawn", "control_snapshot", "printer"):
        longest[label], chains[label] = compiled.longest_chain(required[label]["location"])
    reachable = reachable_functions(compiled, required["main"]["location"])
    for label in required:
        if required[label]["location"] not in reachable:
            fail("REQUIRED_COMMITTED_PARENT_DEATH_PATH_NOT_REACHABLE:" + label)
    # Every conservative sequence must also be backed by actual nested local
    # relocation reachability. Globally reachable but disconnected readers,
    # snapshot copies, printers or role helpers cannot substitute for a path.
    for path, nested in NESTED_PATHS.items():
        for left, right in zip(nested, nested[1:]):
            if required[right]["location"] not in reachable_functions(compiled, required[left]["location"]):
                fail("NESTED_COMPILED_PATH_NOT_REACHABLE:" + path + ":" + left + ":" + right)
    conservative = {label: sum(required[x]["frame_bytes"] + 8 for x in path) for label, path in NESTED_PATHS.items()}
    maximum = max(*longest.values(), *conservative.values())
    if maximum + stack.UNMODELED_HEADROOM > reserve:
        fail("COMMITTED_PARENT_DEATH_COMPILED_CHAIN_BUDGET_EXCEEDED:" + str(maximum) + "+" + str(stack.UNMODELED_HEADROOM) + ">" + str(reserve))
    return {"schema": "CNG_A750P0_COMMITTED_PARENT_DEATH_COMPILED_STACK_REVIEW_V1", "pe_stack_reserve_bytes": reserve,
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
    return {"schema": "CNG_A750P0_COMMITTED_PARENT_DEATH_FIXTURE_COMPILED_STACK_REVIEW_V1",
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
    print("COMMITTED_PARENT_DEATH_WINSOCK_EXPORT_DUMP_BEGIN")
    print(exports)
    print("COMMITTED_PARENT_DEATH_WINSOCK_EXPORT_DUMP_END")
    for executable, kind in EXECUTABLES.items():
        object_name, _, import_name = output_names(executable)
        object_raw = v4.bounded_read(destination / object_name, v4.MAX_OBJECT_BYTES)
        pe_raw = v4.bounded_read(destination / executable, v4.MAX_EXE_BYTES)
        linked.objects.verify_object(object_raw)
        linked.verify_pe(pe_raw)
        # No output may inflate /STACK to make an unsafe compiled chain pass.
        stack.stack_reserve(pe_raw)
        if kind == "fixture":
            verify_fixture_object(object_raw)
            print("COMMITTED_PARENT_DEATH_FIXTURE_COMPILED_STACK_REVIEW=" + json.dumps({"name": executable, **audit_fixture_stack(object_raw, pe_raw)}, sort_keys=True))
        if kind == "writer":
            verify_writer_object_with_diagnostics(object_raw)
            print("COMMITTED_PARENT_DEATH_COMPILED_STACK_REVIEW=" + json.dumps(audit_stack(object_raw, pe_raw), sort_keys=True))
        text = v4.bounded_read(destination / import_name, v4.MAX_DUMP_BYTES).decode("utf-8-sig")
        print("COMMITTED_PARENT_DEATH_COMPILED_IDENTITY=" + json.dumps({"name": executable, "kind": kind, "object_sha256": digest(object_raw),
              "object_bytes": len(object_raw), "pe_sha256": digest(pe_raw), "pe_bytes": len(pe_raw)}, sort_keys=True))
        try:
            verify_imports(text, exports, destination / executable, kind, object_raw)
        finally:
            print("COMMITTED_PARENT_DEATH_IMPORT_DUMP_BEGIN=" + executable)
            print(text)
            print("COMMITTED_PARENT_DEATH_IMPORT_DUMP_END=" + executable)
    print("COMMITTED_PARENT_DEATH_WRITER_AND_READONLY_EXECUTED=False")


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
        print("COMMITTED_PARENT_DEATH_OWNED_COMPILE_TREE_REMOVED=True")


if __name__ == "__main__":
    main()
