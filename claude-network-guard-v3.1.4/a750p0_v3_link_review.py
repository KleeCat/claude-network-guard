"""File preparation and static checks for the user's approved cloud link review.

No function invokes a compiler, linker, executable, WFP API or network API.
The CLI is restricted to the separately approved hosted Windows link-only job.
Pure helpers accept fabricated inputs so their failure paths can be tested now.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct

import a750p0_v3_compile_review as objects

# User explicitly approved the pinned cloud link-only request on 2026-11-04 JST.
# This grant never permits execution, upload, deployment or real WFP operations.
LINK_REVIEW_AUTHORIZATION = "GRANTED"
ROOT = objects.ROOT
STAGING_NAME = "cng-a750p0-v3-pending-link-review"
JOB_NAME = "windows-v3-writer-link-review"
OBJECT_NAME = "writer-review.obj"
EXECUTABLE_NAME = "writer-review.exe"
IMPORTS_NAME = "writer-imports.txt"
WINSOCK_EXPORTS_NAME = "writer-winsock-exports.txt"
REQUIRED_IMPORTS = frozenset({
    "FwpmEngineOpen0", "FwpmEngineClose0", "FwpmFilterAdd0", "FwpmProviderAdd0",
    "FwpmSubLayerAdd0", "FwpmTransactionCommit0", "FwpmNetEventEnum2",
    "CreateProcessW", "CreateJobObjectW", "UpdateProcThreadAttribute",
    "QueryInformationJobObject", "WSAStartup", "WSASocketW",
    "GetExtendedTcpTable", "GetExtendedUdpTable",
})
ALLOWED_DLLS = frozenset({
    "kernel32.dll", "kernelbase.dll", "advapi32.dll", "fwpuclnt.dll",
    "rpcrt4.dll", "iphlpapi.dll", "ws2_32.dll", "ucrtbase.dll",
    "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll",
})
FORBIDDEN_IMPORT = re.compile(
    r"^(?:FwpmEngineSetOption\d*|FwpmNetEventSubscribe\d*|AuditSetSystemPolicy|"
    r"Reg(?:Set|Create|Delete|Replace|Restore|Load|UnLoad|Save|Flush)\w*|"
    r"(?:OpenSCManager|CreateService|ChangeServiceConfig|StartService|ControlService|DeleteService)\w*|"
    r"ShellExecute\w*|WinExec|WinHttp\w*|Internet\w*|URLDownload\w*)$", re.IGNORECASE)


def require_authorization() -> None:
    if LINK_REVIEW_AUTHORIZATION != "GRANTED":
        raise ValueError("V3_LINK_REVIEW_NOT_GRANTED")


def hosted_destination(environ=None, platform=None) -> Path:
    environ = os.environ if environ is None else environ
    platform = os.name if platform is None else platform
    if (platform != "nt" or environ.get("GITHUB_ACTIONS") != "true"
            or environ.get("RUNNER_OS") != "Windows"
            or environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise ValueError("LINK_REVIEW_ONLY_HOSTED_WINDOWS")
    parent = Path(environ["RUNNER_TEMP"]).resolve(strict=True)
    if parent.is_relative_to(ROOT.parent) or ROOT.parent.is_relative_to(parent):
        raise ValueError("LINK_REVIEW_TEMP_OVERLAPS_CHECKOUT")
    destination = parent / STAGING_NAME
    if destination.is_symlink() or destination.resolve().parent != parent:
        raise ValueError("LINK_REVIEW_TEMPORARY_DIRECTORY_ESCAPE")
    return destination


def hosted_owner(environ=None) -> dict:
    environ = os.environ if environ is None else environ
    owner = {key: environ.get(key, "")
             for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB")}
    if (not owner["GITHUB_RUN_ID"].isdigit() or not owner["GITHUB_RUN_ATTEMPT"].isdigit()
            or owner["GITHUB_JOB"] != JOB_NAME):
        raise ValueError("LINK_REVIEW_RUN_OWNERSHIP_REQUIRED")
    return owner


def require_owner(destination: Path, owner: dict) -> None:
    marker = destination / "owner.json"
    if (destination.is_symlink() or marker.is_symlink() or not marker.is_file()
            or json.loads(marker.read_text(encoding="utf-8")) != owner):
        raise ValueError("LINK_REVIEW_DIRECTORY_NOT_OWNED_BY_THIS_RUN")


def receipt_for(inputs: dict[str, bytes]) -> dict:
    source = inputs[objects.CANDIDATE]
    return {
        "scope": "LINK_ONLY_NO_EXECUTION_OR_UPLOAD",
        "authorization_state": LINK_REVIEW_AUTHORIZATION,
        "link_only_authorized": LINK_REVIEW_AUTHORIZATION == "GRANTED",
        "execution_authorized": False,
        "upload_authorized": False,
        "manifest_sha256": objects.MANIFEST_SHA256,
        "source_sha256": objects.digest(source),
        "temporary_sha256": objects.digest(objects.remove_exact_barrier(source)),
        "removed_exact_directive_count": 1,
        "shared_files_copied_unchanged": len(objects.SHARED_FILES),
    }


def stage_copy(destination: Path, inputs: dict[str, bytes], owner: dict) -> dict:
    if set(inputs) != objects.SHARED_FILES | {objects.CANDIDATE}:
        raise ValueError("LINK_REVIEW_COPY_SCOPE_MISMATCH")
    receipt = receipt_for(inputs)  # Validate the barrier before creating anything.
    destination.mkdir(parents=False, exist_ok=False)
    (destination / "owner.json").write_text(json.dumps(owner, sort_keys=True), encoding="utf-8")
    for relative, original in inputs.items():
        path = destination / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(objects.remove_exact_barrier(original)
                         if relative == objects.CANDIDATE else original)
    (destination / "review.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    verify_copy(destination, inputs, owner, require_linked=False)
    return receipt


def verify_pe(content: bytes) -> None:
    """Check linked AMD64 PE32+ console shape without loading the image."""
    if len(content) < 64 or content[:2] != b"MZ":
        raise ValueError("LINK_REVIEW_EXPECTED_PE_IMAGE")
    pe = struct.unpack_from("<I", content, 0x3C)[0]
    if pe < 64 or pe + 24 > len(content) or content[pe:pe + 4] != b"PE\0\0":
        raise ValueError("LINK_REVIEW_INVALID_PE_SIGNATURE")
    machine, sections, _, _, _, optional_size, characteristics = struct.unpack_from("<HHIIIHH", content, pe + 4)
    optional = pe + 24
    section_table = optional + optional_size
    if (machine != 0x8664 or not 1 <= sections <= 96 or optional_size < 112
            or section_table + sections * 40 > len(content)
            or not characteristics & 0x0002 or characteristics & 0x2000):
        raise ValueError("LINK_REVIEW_EXPECTED_AMD64_EXECUTABLE_NOT_DLL")
    magic = struct.unpack_from("<H", content, optional)[0]
    entry = struct.unpack_from("<I", content, optional + 16)[0]
    image_size = struct.unpack_from("<I", content, optional + 56)[0]
    subsystem, dll_flags = struct.unpack_from("<HH", content, optional + 68)
    if (magic != 0x20B or subsystem != 3 or not entry or entry >= image_size
            or dll_flags & 0x0140 != 0x0140):
        raise ValueError("LINK_REVIEW_EXPECTED_PE32PLUS_CONSOLE_NX_ASLR")
    entry_in_code = False
    for index in range(sections):
        section = section_table + index * 40
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", content, section + 8)
        flags = struct.unpack_from("<I", content, section + 36)[0]
        if raw_size and (raw_pointer < section_table + sections * 40 or raw_pointer + raw_size > len(content)):
            raise ValueError("LINK_REVIEW_INVALID_SECTION_FILE_RANGE")
        if (flags & 0x20000000 and raw_size and virtual_address <= entry
                and entry - virtual_address < min(raw_size, virtual_size)):
            entry_in_code = True
    if not entry_in_code:
        raise ValueError("LINK_REVIEW_ENTRY_OUTSIDE_EXECUTABLE_SECTION")


def winsock_exports(output: str) -> dict[int, set[str]]:
    """Read the same runner's DLL export dump, never load that DLL."""
    if len(output) > 1024 * 1024 or not re.search(r"^\s+ordinal\s+hint\s+RVA\s+name\s*$", output, re.MULTILINE):
        raise ValueError("LINK_REVIEW_WINSOCK_EXPORT_DUMP_SHAPE")
    dumps = re.findall(r"^Dump of file (.+)$", output, re.MULTILINE)
    if (len(dumps) != 1 or Path(dumps[0].strip().replace("\\", "/")).name.casefold() != "ws2_32.dll"
            or "File Type: DLL" not in output
            or not re.search(r"exports for WS2_32\.dll", output, re.IGNORECASE)):
        raise ValueError("LINK_REVIEW_WINSOCK_EXPORT_DUMP_TARGET")
    result: dict[int, set[str]] = {}
    for line in output.splitlines():
        row = re.fullmatch(r"\s+(\d+)\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+"
                           r"([A-Za-z_?][A-Za-z0-9_?@$]*)(?:\s+=\s+\S+)?\s*", line)
        if row:
            ordinal = int(row.group(1))
            if not 1 <= ordinal <= 0xFFFF:
                raise ValueError("LINK_REVIEW_WINSOCK_EXPORT_ORDINAL_RANGE")
            names = result.setdefault(ordinal, set())
            if row.group(2) in names:
                raise ValueError("LINK_REVIEW_DUPLICATE_WINSOCK_EXPORT")
            names.add(row.group(2))
    if not result:
        raise ValueError("LINK_REVIEW_WINSOCK_EXPORT_NAMES_MISSING")
    return result


def verify_imports(output: str, exports_output: str | None = None) -> None:
    """Inspect dumpbin text; the workflow must dump the exact fixed output path."""
    if len(output) > 1024 * 1024 or "Section contains the following imports:" not in output:
        raise ValueError("LINK_REVIEW_IMPORT_DUMP_SHAPE")
    dumps = re.findall(r"^Dump of file (.+)$", output, re.MULTILINE)
    if len(dumps) != 1 or Path(dumps[0].strip().replace("\\", "/")).name.casefold() != EXECUTABLE_NAME:
        raise ValueError("LINK_REVIEW_IMPORT_DUMP_TARGET")
    dlls = set()
    for line in output.splitlines():
        if line.strip().casefold().endswith(".dll"):
            match = re.fullmatch(r"\s+([A-Za-z0-9_.-]+\.dll)\s*", line, re.IGNORECASE)
            if not match:
                raise ValueError("LINK_REVIEW_MALFORMED_IMPORT_DLL_LINE")
            dlls.add(match.group(1).casefold())
    if not dlls:
        raise ValueError("LINK_REVIEW_IMPORT_DLLS_MISSING")
    for name in dlls:
        if name not in ALLOWED_DLLS and not re.fullmatch(r"api-ms-win-crt-[a-z0-9-]+-l1-1-0\.dll", name):
            raise ValueError("LINK_REVIEW_UNEXPECTED_IMPORT_DLL:" + name)
    symbols = set(re.findall(r"^\s+[0-9A-Fa-f]+\s+([A-Za-z_?][A-Za-z0-9_?@$]*)\s*$", output, re.MULTILINE))
    exports = winsock_exports(exports_output) if exports_output is not None else None
    current_dll = None
    for line in output.splitlines():
        dll = re.fullmatch(r"\s+([A-Za-z0-9_.-]+\.dll)\s*", line, re.IGNORECASE)
        if dll:
            current_dll = dll.group(1).casefold()
        ordinal = re.fullmatch(r"\s+Ordinal\s+(\d+)\s*", line)
        if ordinal:
            if current_dll != "ws2_32.dll" or exports is None:
                raise ValueError("LINK_REVIEW_UNRESOLVED_ORDINAL_IMPORT")
            names = exports.get(int(ordinal.group(1)), set())
            if len(names) != 1:
                raise ValueError("LINK_REVIEW_MISSING_OR_AMBIGUOUS_ORDINAL_EXPORT")
            name = next(iter(names))
            symbols.add(name)
            print("A750P0_V3_LINK_REVIEW_RESOLVED_ORDINAL=" + current_dll + ":" + ordinal.group(1) + ":" + name)
    forbidden = sorted(name for name in symbols if FORBIDDEN_IMPORT.fullmatch(name))
    if forbidden:
        raise ValueError("LINK_REVIEW_FORBIDDEN_IMPORT:" + forbidden[0])
    missing = REQUIRED_IMPORTS - symbols
    if missing:
        raise ValueError("LINK_REVIEW_REQUIRED_IMPORT_MISSING:" + sorted(missing)[0])


def verify_copy(destination: Path, inputs: dict[str, bytes], owner: dict, *, require_linked: bool) -> None:
    require_owner(destination, owner)
    actual = set()
    for path in destination.rglob("*"):
        if path.is_symlink():
            raise ValueError("LINK_REVIEW_SYMLINK_IN_STAGING")
        if path.is_file():
            actual.add(path.relative_to(destination).as_posix())
    for relative, original in inputs.items():
        path = destination / relative
        expected = objects.remove_exact_barrier(original) if relative == objects.CANDIDATE else original
        if path.is_symlink() or path.read_bytes() != expected:
            raise ValueError("LINK_REVIEW_TEMPORARY_SOURCE_CHANGED:" + relative)
    if json.loads((destination / "review.json").read_text(encoding="utf-8")) != receipt_for(inputs):
        raise ValueError("LINK_REVIEW_RECEIPT_IDENTITY_OR_SCOPE_MISMATCH")
    permitted = set(inputs) | {"owner.json", "review.json"}
    if require_linked:
        permitted |= {OBJECT_NAME, EXECUTABLE_NAME, IMPORTS_NAME, WINSOCK_EXPORTS_NAME}
        object_content = (destination / OBJECT_NAME).read_bytes()
        objects.verify_object(object_content)
        executable = (destination / EXECUTABLE_NAME).read_bytes()
        verify_pe(executable)
        imports = (destination / IMPORTS_NAME).read_text(encoding="utf-8-sig")
        exports = (destination / WINSOCK_EXPORTS_NAME).read_text(encoding="utf-8-sig")
        try:
            verify_imports(imports, exports)
        finally:
            # Preserve bounded raw diagnostics before always-cleanup removes
            # the temporary dump, including a rejected import table.
            if len(imports) <= 1024 * 1024:
                print("A750P0_V3_LINK_REVIEW_IMPORT_DUMP_BEGIN")
                print(imports, end="" if imports.endswith("\n") else "\n")
                print("A750P0_V3_LINK_REVIEW_IMPORT_DUMP_END")
            if len(exports) <= 1024 * 1024:
                print("A750P0_V3_LINK_REVIEW_WINSOCK_EXPORT_DUMP_BEGIN")
                print(exports, end="" if exports.endswith("\n") else "\n")
                print("A750P0_V3_LINK_REVIEW_WINSOCK_EXPORT_DUMP_END")
    if actual != permitted:
        raise ValueError("LINK_REVIEW_UNEXPECTED_OUTPUT_FILES")
    if require_linked:
        print("A750P0_V3_LINK_REVIEW_OBJECT_SHA256=" + objects.digest(object_content))
        print("A750P0_V3_LINK_REVIEW_OBJECT_BYTES=" + str(len(object_content)))
        print("A750P0_V3_LINK_REVIEW_EXE_SHA256=" + objects.digest(executable))
        print("A750P0_V3_LINK_REVIEW_EXE_BYTES=" + str(len(executable)))


def cleanup_copy(destination: Path, owner: dict) -> None:
    if destination.exists() or destination.is_symlink():
        require_owner(destination, owner)
        shutil.rmtree(destination)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "verify", "cleanup"))
    args = parser.parse_args()
    require_authorization()  # No filesystem inspection or mutation before this gate.
    destination = hosted_destination()
    owner = hosted_owner()
    if args.operation == "cleanup":
        try:
            objects.verify_inputs()
        finally:
            cleanup_copy(destination, owner)
        print("A750P0_V3_LINK_REVIEW_TEMPORARY_TREE_REMOVED=True")
        return 0
    inputs = objects.verify_inputs()
    if args.operation == "prepare":
        print(json.dumps(stage_copy(destination, inputs, owner), sort_keys=True))
        print("A750P0_V3_LINK_REVIEW_ONLY_ONE_BARRIER_LINE_REMOVED=True")
    else:
        verify_copy(destination, inputs, owner, require_linked=True)
        print("A750P0_V3_WRITER_LINKED_NOT_EXECUTED_OR_UPLOADED=True")
        print("A750P0_V3_LINK_REVIEW_TRACKED_BARRIER_UNCHANGED=True")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
