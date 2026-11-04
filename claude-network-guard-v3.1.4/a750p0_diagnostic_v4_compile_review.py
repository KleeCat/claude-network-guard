"""Prepare, inspect and delete an owned hosted-Windows V4 compile fixture.

No function invokes a compiler, executable, WFP API, network API or Guest.
The two temporary source trees are immutable copies of the pinned include
closure. Only the writer tree has fabricated bindings. Those bindings are
compile fixtures, never actual Guest identities or an activation grant.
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
import stat
import struct

import a750p0_diagnostic_coff_review as coff_review
import a750p0_v3_link_review as linked
import a750p0_diagnostic_v4_stack_review as stack_review

ROOT = Path(__file__).resolve().parent
COMPILE_REVIEW_AUTHORIZATION = "GRANTED"
JOB_NAME = "windows-diagnostic-v4-compile-review"
STAGING_NAME = "cng-a750p0-diagnostic-v4-compile-review"
CANDIDATE = "wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp"
BINDINGS = "a750p0_diagnostic_guest_bindings.hpp"
MODES = ("readonly", "writer")
WINSOCK_EXPORTS_NAME = "diagnostic-v4-winsock-exports.txt"
SOURCE_MANIFEST = {
    CANDIDATE: {"sha256": "D0A3E4522C8212E863B2F9A75386BBD09A8A81D9C160DDCC83DF1A7569E75DAA", "bytes": 123734},
    "a750p0_diagnostic_experiment.hpp": {"sha256": "3D1F94A7C1E519638F2866B6C64A1D52F84E21F914DE667B4AA4209F7535C82B", "bytes": 37283},
    "a750p0_endpoint_drain.hpp": {"sha256": "0D8C3020DAA8A939C11DF138050B5CE7BB816780A664FE28480D3681C5DD798E", "bytes": 9220},
    "a750p0_matrix.hpp": {"sha256": "4FC07B9D4039A1250E2123D85B9BAE027C320643A0A49CD9D2F5D1E739786D32", "bytes": 6779},
    "a750p0_probe_diagnostics_v2.hpp": {"sha256": "B68B8F4D1116C41F76404C3DB85572C03DC4A72D4947FDC16665FA28030701FB", "bytes": 21097},
    "a750p0_sixkey_recovery.hpp": {"sha256": "A9508D0D72AA0D1BB89FCC32D5D5692A606A8F7A896A543F9F92D2C199C8AE6A", "bytes": 5159},
    "a750p0_endpoint_snapshot_v1_windows.hpp": {"sha256": "63BD42E4ACF2175C83CC94CD2222C2978984CF27754FA0C3F4C74C3982FC3B75", "bytes": 5543},
    "a750p0_endpoint_snapshot_v1.hpp": {"sha256": "CDE21C7860107ED97DC2969EE71E83426EA254FF212FE7A0763A572A2E48E19B", "bytes": 11877},
    "a750p0_sixkey_recovery_windows.hpp": {"sha256": "64F613B49200C3BA747C62C4D955871038F69C8C4F32698A780E224CA21C5C83", "bytes": 2169},
    "a750p0_supervised_worker_windows.hpp": {"sha256": "D7D474DE74A512DAFDCB7498AB2556723FED1428E8442F92504730C608A1C475", "bytes": 20819},
    "a750p0_owned_listener_windows.hpp": {"sha256": "8B949E7E174DBBAB6F3E5EDD69F799AEA80C9408DCC0774024CAB4E2DD1F0DB2", "bytes": 22625},
    "a750p0_event_attribution_windows.hpp": {"sha256": "8C2E0E6A833B06FAEF394341269C1B5F42706EDD86FECC0B20EC5281A2075483", "bytes": 9169},
    "a750p0_event_attribution.hpp": {"sha256": "EDD3440ACB7D5A11044F86BAAAD0077FE5511889A75FAD63E02C61776F3945C5", "bytes": 7043},
}
FIXTURE_BINDINGS = br'''// FABRICATED COMPILE FIXTURE ONLY. NOT ACTUAL GUEST IDENTITIES.
// No runtime activation, deployment, upload or execution is authorized here.
#pragma once
#include <cstdint>
namespace cng::p0::diagnostic_binding {
inline constexpr wchar_t kTargetPath[] = L"C:\\CNG-Diagnostic-Compile-Fixture\\CNG-LabProbe-Diagnostic-V2-Target.exe";
inline constexpr wchar_t kNonTargetPath[] = L"C:\\CNG-Diagnostic-Compile-Fixture\\CNG-LabProbe-Diagnostic-V2-NonTarget.exe";
inline constexpr char kTargetSha256[] = "1111111111111111111111111111111111111111111111111111111111111111";
inline constexpr char kNonTargetSha256[] = "2222222222222222222222222222222222222222222222222222222222222222";
inline constexpr char kTargetAppIdSha256[] = "3333333333333333333333333333333333333333333333333333333333333333";
inline constexpr char kNonTargetAppIdSha256[] = "4444444444444444444444444444444444444444444444444444444444444444";
inline constexpr std::uint32_t kTargetAppIdBytes = 4;
inline constexpr std::uint32_t kNonTargetAppIdBytes = 4;
}
'''
MAX_DUMP_BYTES = 1024 * 1024
MAX_OBJECT_BYTES = 128 * 1024 * 1024
MAX_EXE_BYTES = 32 * 1024 * 1024
READONLY_FORBIDDEN = re.compile(
    r"^(?:Fwpm|Fwps|Audit|Reg|WSA|socket|bind$|listen$|accept$|connect$|send|recv|"
    r"GetExtendedTcpTable|GetExtendedUdpTable|GetAdaptersAddresses|"
    r"CreateProcess|CreateJobObject|AssignProcessToJobObject|TerminateProcess|"
    r"UpdateProcThreadAttribute|QueryInformationJobObject)", re.IGNORECASE)


def fail(reason: str) -> None:
    raise ValueError("DIAGNOSTIC_V4_COMPILE_REVIEW_" + reason)


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest().upper()


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def require_authorization() -> None:
    if COMPILE_REVIEW_AUTHORIZATION != "GRANTED":
        fail("NOT_GRANTED")


def no_reparse(path: Path) -> None:
    """Reject symlinks, Windows junctions and other reparse points, including ancestors."""
    for item in (path, *path.parents):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            fail("REPARSE_PATH:" + str(item))


def validate_destination(destination: Path) -> None:
    if not destination.is_absolute():
        fail("ABSOLUTE_STAGING_PATH_REQUIRED")
    no_reparse(destination)
    parent = destination.parent.resolve(strict=True)
    if destination.parent != parent or destination.resolve().parent != parent:
        fail("STAGING_PATH_ESCAPE")
    checkout = ROOT.parent.resolve(strict=True)
    resolved = destination.resolve()
    if resolved.is_relative_to(checkout) or checkout.is_relative_to(resolved):
        fail("STAGING_OVERLAPS_CHECKOUT")


def hosted_destination(environ=None, platform=None) -> Path:
    environ = os.environ if environ is None else environ
    platform = os.name if platform is None else platform
    if (platform != "nt" or environ.get("GITHUB_ACTIONS") != "true"
            or environ.get("RUNNER_OS") != "Windows"
            or environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        fail("ONLY_GITHUB_HOSTED_WINDOWS")
    temporary = environ.get("RUNNER_TEMP", "")
    if not temporary or not Path(temporary).is_absolute():
        fail("RUNNER_TEMP_REQUIRED")
    no_reparse(Path(temporary))
    parent = Path(temporary).resolve(strict=True)
    checkout = ROOT.parent.resolve(strict=True)
    if parent.is_relative_to(checkout) or checkout.is_relative_to(parent):
        fail("RUNNER_TEMP_OVERLAPS_CHECKOUT")
    destination = parent / STAGING_NAME
    validate_destination(destination)
    return destination


def validate_owner(owner: dict) -> None:
    if (set(owner) != {"GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB"}
            or not all(isinstance(value, str) for value in owner.values())
            or not re.fullmatch(r"[1-9][0-9]*", owner["GITHUB_RUN_ID"])
            or not re.fullmatch(r"[1-9][0-9]*", owner["GITHUB_RUN_ATTEMPT"])
            or owner["GITHUB_JOB"] != JOB_NAME):
        fail("RUN_OWNERSHIP_REQUIRED")


def hosted_owner(environ=None) -> dict:
    environ = os.environ if environ is None else environ
    owner = {key: environ.get(key, "")
             for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB")}
    validate_owner(owner)
    return owner


def include_dependencies(relative: str, content: bytes) -> list[str]:
    dependencies = []
    for name in re.findall(rb'^\s*#\s*include\s+"([^"\r\n]+)"', content, re.MULTILINE):
        try:
            include = name.decode("ascii")
        except UnicodeDecodeError:
            fail("NON_ASCII_LOCAL_INCLUDE")
        if "\\" in include or ":" in include or include.startswith("/"):
            fail("LOCAL_INCLUDE_PATH_ESCAPE")
        dependency = posixpath.normpath(posixpath.join(posixpath.dirname(relative), include))
        if dependency == ".." or dependency.startswith("../"):
            fail("LOCAL_INCLUDE_PATH_ESCAPE")
        if dependency == BINDINGS and relative != CANDIDATE:
            fail("FIXTURE_INCLUDE_OUTSIDE_CANDIDATE")
        dependencies.append(dependency)
    return dependencies


def validate_listener_role_flow(source: bytes) -> None:
    """The launched private role must reach its guarded dispatcher before CLI rejection."""
    compact = re.sub(rb"\s+", b"", source)
    declaration = b'constexprwchar_tkDiagnosticListenerRole[]=L"--p0-diagnostic-listener";'
    if compact.count(declaration) != 1 or b'L"--p0-listener"' in compact:
        fail("LISTENER_ROLE_FLOW_MISMATCH")
    try:
        listener = compact.split(b"classDiagnosticListenerSession{", 1)[1]
        start = listener.split(b"voidStart(){", 1)[1].split(b"voidVerify()const{", 1)[0]
        dispatch = listener.split(b"staticboolDispatch(", 1)[1].split(b"//Allchildroles", 1)[0]
        main = compact.split(b"intwmain(intargc,wchar_t**argv){", 1)[1]
    except IndexError:
        fail("LISTENER_ROLE_FLOW_MISMATCH")
    guarded = (b"if(argc>1&&wcscmp(argv[1],kDiagnosticListenerRole)==0){"
               b"RequireHyperVGuest();RequireNoLiveNetworkAdapters();"
               b"if(DiagnosticListenerSession::Dispatch(")
    if (b"command+=kDiagnosticListenerRole;" not in start
            or b"wcscmp(argv[1],kDiagnosticListenerRole)!=0" not in dispatch
            or guarded not in main):
        fail("LISTENER_ROLE_FLOW_MISMATCH")


def validate_inputs(inputs: dict[str, bytes]) -> None:
    if set(inputs) != set(SOURCE_MANIFEST):
        fail("SOURCE_FILE_SET_MISMATCH")
    for relative, content in inputs.items():
        if not isinstance(content, bytes) or SOURCE_MANIFEST[relative] != {"sha256": digest(content), "bytes": len(content)}:
            fail("SOURCE_IDENTITY_MISMATCH:" + relative)
    visited = set()
    pending = [CANDIDATE]
    while pending:
        relative = pending.pop()
        if relative in visited:
            continue
        if relative not in inputs:
            fail("LOCAL_INCLUDE_OUTSIDE_PINNED_CLOSURE:" + relative)
        visited.add(relative)
        for dependency in include_dependencies(relative, inputs[relative]):
            if dependency != BINDINGS:
                pending.append(dependency)
    if visited != set(inputs):
        fail("PINNED_SOURCES_OUTSIDE_INCLUDE_CLOSURE")
    if include_dependencies(CANDIDATE, inputs[CANDIDATE]).count(BINDINGS) != 1:
        fail("EXACT_SINGLE_FIXTURE_INCLUDE_REQUIRED")
    validate_listener_role_flow(inputs[CANDIDATE])


def bounded_read(path: Path, maximum: int) -> bytes:
    no_reparse(path)
    if not path.is_file() or not 0 <= path.stat().st_size <= maximum:
        fail("FILE_MISSING_OR_OVERSIZE:" + str(path))
    content = path.read_bytes()
    if len(content) > maximum:
        fail("FILE_OVERSIZE:" + str(path))
    return content


def verify_inputs(root: Path = ROOT) -> dict[str, bytes]:
    no_reparse(root)
    root = root.resolve(strict=True)
    fixture = root / BINDINGS
    if fixture.exists() or fixture.is_symlink():
        fail("REAL_OR_UNEXPECTED_BINDINGS_PRESENT_IN_CHECKOUT")
    inputs = {}
    for relative, identity in SOURCE_MANIFEST.items():
        path = root / relative
        no_reparse(path)
        if not path.resolve().is_relative_to(root):
            fail("SOURCE_PATH_ESCAPE")
        inputs[relative] = bounded_read(path, identity["bytes"])
    validate_inputs(inputs)
    return inputs


def output_names(mode: str) -> tuple[str, str, str]:
    if mode not in MODES:
        fail("UNKNOWN_BUILD_MODE")
    return tuple("diagnostic-v4-" + mode + suffix for suffix in (".obj", ".exe", "-imports.txt"))


def staged_sources(inputs: dict[str, bytes]) -> dict[str, bytes]:
    sources = {mode + "/" + relative: content for mode in MODES for relative, content in inputs.items()}
    sources["writer/" + BINDINGS] = FIXTURE_BINDINGS
    return sources


def receipt_for(destination: Path, owner: dict) -> dict:
    return {
        "schema": "CNG_A750P0_DIAGNOSTIC_V4_COMPILE_REVIEW_V1",
        "scope": "COMPILE_LINK_STATIC_INSPECTION_DELETE_ONLY",
        "authorization": COMPILE_REVIEW_AUTHORIZATION,
        "stage_path": str(destination), "owner": dict(owner),
        "execution_authorized": False, "upload_authorized": False,
        "guest_access_authorized": False, "wfp_operations_authorized": False,
        "runtime_activation_authorized": False,
        "source_manifest": SOURCE_MANIFEST,
        "source_manifest_sha256": digest(canonical(SOURCE_MANIFEST)),
        "source_transformations": 0,
        "readonly_binding_header_present": False,
        "writer_bindings": {
            "kind": "FABRICATED_COMPILE_FIXTURE_NOT_ACTUAL_GUEST_IDENTITIES",
            "path": str(destination / "writer" / BINDINGS),
            "sha256": digest(FIXTURE_BINDINGS), "bytes": len(FIXTURE_BINDINGS),
            "actual_guest_identities": False,
        },
        "build_defines": {"readonly": [], "writer": [
            "CNG_ENABLE_LAB_APPLY", "CNG_ACK_LAB_BUILD", "CNG_ACK_DIAGNOSTIC_V4_BINDINGS"]},
        "expected_outputs": [str(destination / name) for mode in MODES for name in output_names(mode)]
                            + [str(destination / WINSOCK_EXPORTS_NAME)],
    }


def require_owner(destination: Path, owner: dict) -> None:
    validate_owner(owner)
    validate_destination(destination)
    try:
        actual_owner = json.loads(bounded_read(destination / "owner.json", 4096))
        receipt = json.loads(bounded_read(destination / "review.json", 65536))
    except (OSError, ValueError) as error:
        fail("OWNERSHIP_OR_RECEIPT_UNREADABLE:" + str(error))
    if actual_owner != owner or receipt != receipt_for(destination, owner):
        fail("OWNER_OR_RECEIPT_PATH_IDENTITY_SCOPE_MISMATCH")


def tree_entries(destination: Path) -> tuple[set[str], set[str]]:
    files, directories = set(), set()
    for parent, subdirectories, filenames in os.walk(destination, followlinks=False):
        for name in subdirectories + filenames:
            path = Path(parent) / name
            no_reparse(path)
            relative = path.relative_to(destination).as_posix()
            if path.is_file():
                files.add(relative)
            elif path.is_dir():
                directories.add(relative)
            else:
                fail("NON_REGULAR_STAGING_ENTRY:" + relative)
    return files, directories


def expected_directories(files: set[str]) -> set[str]:
    return {parent.as_posix() for relative in files for parent in Path(relative).parents if parent != Path(".")}


def stage_copy(destination: Path, inputs: dict[str, bytes], owner: dict) -> dict:
    require_authorization()
    validate_owner(owner)
    validate_destination(destination)
    validate_inputs(inputs)
    receipt = receipt_for(destination, owner)
    destination.mkdir(parents=False, exist_ok=False)
    (destination / "owner.json").write_bytes(canonical(owner))
    # The receipt is established before copying sources so cleanup can safely
    # identify this run's directory even when a later source write fails.
    (destination / "review.json").write_bytes(canonical(receipt))
    for relative, content in staged_sources(inputs).items():
        path = destination / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    verify_copy(destination, inputs, owner, require_linked=False)
    return receipt


def dump_target(output: str, target: Path) -> str:
    """Bind the dump header to its exact fixed output path before parsing it."""
    if len(output.encode("utf-8")) > MAX_DUMP_BYTES:
        fail("DUMP_OVERSIZE")
    dumps = re.findall(r"^Dump of file (.+)$", output, re.MULTILINE)
    if (len(dumps) != 1 or dumps[0].strip().replace("\\", "/").casefold()
            != str(target).replace("\\", "/").casefold()):
        fail("DUMP_EXACT_OUTPUT_PATH_MISMATCH")
    return output


def verify_readonly_object(content: bytes) -> dict:
    """Screen all primary symbols in the already structurally validated COFF.

    The shared checker rejects direct termination and its decorated spellings.
    Its bounded ordinary-COFF contract also establishes every name and auxiliary
    boundary before the stricter readonly symbol policy is applied here.
    """
    report = coff_review.verify_payload_object(content)
    pointer, count = struct.unpack_from("<II", content, 8)
    strings = content[pointer + count * 18:]
    index = 0
    while index < count:
        record = pointer + index * 18
        name_bytes = content[record:record + 8]
        if name_bytes[:4] == b"\0" * 4:
            offset = struct.unpack_from("<I", name_bytes, 4)[0]
            name = strings[offset:strings.index(b"\0", offset)].decode("ascii")
        else:
            name = name_bytes.split(b"\0", 1)[0].decode("ascii")
        normalized = coff_review._normalize(name)
        if linked.FORBIDDEN_IMPORT.fullmatch(normalized) or READONLY_FORBIDDEN.match(normalized):
            fail("READONLY_FORBIDDEN_OBJECT_SYMBOL:" + name)
        index += 1 + content[record + 17]
    return report


def verify_imports(output: str, exports: str, target: Path, mode: str,
                   *, payload_object: bytes | None = None) -> None:
    output_names(mode)
    dump_target(output, target)
    if mode == "writer":
        # The reused V3 parser fixes its basename internally. Only the already
        # path-validated header is adapted; all DLL/symbol policy is unchanged.
        adapted = re.sub(r"^Dump of file .+$", "Dump of file " + linked.EXECUTABLE_NAME,
                         output, count=1, flags=re.MULTILINE)
        linked.verify_imports(adapted, exports)
        return
    if "Section contains the following imports:" not in output:
        fail("READONLY_IMPORT_DUMP_SHAPE")
    object_reviewed = payload_object is not None
    if object_reviewed:
        verify_readonly_object(payload_object)
    linked.winsock_exports(exports)
    dlls, symbols = set(), set()
    origins = {}
    current_dll = None
    for line in output.splitlines():
        if line.strip().casefold().endswith(".dll"):
            dll = re.fullmatch(r"\s+([A-Za-z0-9_.-]+\.dll)\s*", line, re.IGNORECASE)
            if not dll:
                fail("READONLY_MALFORMED_DLL_LINE")
            current_dll = dll.group(1).casefold()
            dlls.add(current_dll)
        symbol = re.fullmatch(r"\s+[0-9A-Fa-f]+\s+([A-Za-z_?][A-Za-z0-9_?@$]*)\s*", line)
        if symbol:
            if current_dll is None:
                fail("READONLY_IMPORT_WITHOUT_DLL")
            name = symbol.group(1)
            symbols.add(name)
            origins.setdefault(name, set()).add(current_dll)
        if re.fullmatch(r"\s+Ordinal\s+\d+\s*", line):
            fail("READONLY_ORDINAL_IMPORT")
    if not dlls or not symbols:
        fail("READONLY_IMPORTS_MISSING")
    for dll in dlls:
        if dll not in linked.ALLOWED_DLLS and not re.fullmatch(r"api-ms-win-crt-[a-z0-9-]+-l1-1-0\.dll", dll):
            fail("READONLY_UNEXPECTED_DLL:" + dll)
    for symbol in symbols:
        if (symbol == "TerminateProcess" and object_reviewed and
                origins[symbol] <= {"kernel32.dll", "kernelbase.dll"}):
            # Only this final-image dependency is excepted after the exact
            # application object passes the stricter readonly symbol screen.
            # The object proves no direct reference, not which linked library
            # introduced the import or whether the image has that capability.
            print("A750P0_DIAGNOSTIC_V4_READONLY_LINK_ADDED_IMPORT=" +
                  ",".join(sorted(origins[symbol])) + ":" + symbol)
            continue
        if linked.FORBIDDEN_IMPORT.fullmatch(symbol) or READONLY_FORBIDDEN.match(symbol):
            fail("READONLY_FORBIDDEN_IMPORT:" + symbol)


def verify_copy(destination: Path, inputs: dict[str, bytes], owner: dict, *, require_linked: bool) -> None:
    require_authorization()
    validate_inputs(inputs)
    require_owner(destination, owner)
    sources = staged_sources(inputs)
    expected = set(sources) | {"owner.json", "review.json"}
    if require_linked:
        expected |= {name for mode in MODES for name in output_names(mode)} | {WINSOCK_EXPORTS_NAME}
    actual, directories = tree_entries(destination)
    if actual != expected or directories != expected_directories(expected):
        fail("STAGING_FILE_OR_DIRECTORY_SET_MISMATCH")
    for relative, content in sources.items():
        if bounded_read(destination / relative, len(content)) != content:
            fail("STAGED_SOURCE_CHANGED:" + relative)
    if not require_linked:
        return
    exports = bounded_read(destination / WINSOCK_EXPORTS_NAME, MAX_DUMP_BYTES).decode("utf-8-sig")
    print("A750P0_DIAGNOSTIC_V4_WINSOCK_EXPORT_DUMP_BEGIN")
    print(exports, end="" if exports.endswith("\n") else "\n")
    print("A750P0_DIAGNOSTIC_V4_WINSOCK_EXPORT_DUMP_END")
    for mode in MODES:
        object_name, executable_name, imports_name = output_names(mode)
        object_content = bounded_read(destination / object_name, MAX_OBJECT_BYTES)
        executable = bounded_read(destination / executable_name, MAX_EXE_BYTES)
        linked.objects.verify_object(object_content)
        if mode == "readonly":
            object_report = verify_readonly_object(object_content)
            print("A750P0_DIAGNOSTIC_V4_READONLY_APPLICATION_COFF_REVIEW=" +
                  json.dumps(object_report, sort_keys=True))
        linked.verify_pe(executable)
        if mode == "writer":
            stack_report = stack_review.audit(object_content, executable)
            print("A750P0_DIAGNOSTIC_V4_COMPILED_STACK_REVIEW=" +
                  json.dumps(stack_report, sort_keys=True))
        imports = bounded_read(destination / imports_name, MAX_DUMP_BYTES).decode("utf-8-sig")
        try:
            verify_imports(imports, exports, destination / executable_name, mode,
                           payload_object=object_content if mode == "readonly" else None)
        finally:
            print("A750P0_DIAGNOSTIC_V4_" + mode.upper() + "_IMPORT_DUMP_BEGIN")
            print(imports, end="" if imports.endswith("\n") else "\n")
            print("A750P0_DIAGNOSTIC_V4_" + mode.upper() + "_IMPORT_DUMP_END")
        for label, content in (("OBJECT", object_content), ("EXE", executable)):
            print("A750P0_DIAGNOSTIC_V4_" + mode.upper() + "_" + label + "_SHA256=" + digest(content))
            print("A750P0_DIAGNOSTIC_V4_" + mode.upper() + "_" + label + "_BYTES=" + str(len(content)))
    print("A750P0_DIAGNOSTIC_V4_BINDINGS=FABRICATED_COMPILE_FIXTURE_NOT_ACTUAL_GUEST_IDENTITIES")


def cleanup_copy(destination: Path, owner: dict) -> None:
    require_authorization()
    validate_destination(destination)
    if destination.exists():
        require_owner(destination, owner)
        tree_entries(destination)  # Never traverse or delete any reparse target.
        shutil.rmtree(destination)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "verify", "cleanup"))
    args = parser.parse_args()
    require_authorization()
    owner = hosted_owner()
    destination = hosted_destination()
    if args.operation == "cleanup":
        try:
            verify_inputs()
        finally:
            cleanup_copy(destination, owner)
        print("A750P0_DIAGNOSTIC_V4_OWNED_COMPILE_FIXTURE_TREE_REMOVED=True")
        return 0
    inputs = verify_inputs()
    if args.operation == "prepare":
        print(json.dumps(stage_copy(destination, inputs, owner), sort_keys=True))
    else:
        verify_copy(destination, inputs, owner, require_linked=True)
        print("A750P0_DIAGNOSTIC_V4_COMPILED_LINKED_STATICALLY_INSPECTED_NOT_EXECUTED_OR_UPLOADED=True")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
