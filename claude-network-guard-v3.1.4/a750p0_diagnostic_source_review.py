"""Pin and inspect independent diagnostic tools without running those tools.

The cloud job may compile/link/delete these WFP-free tools and run only their
portable fabricated-data fixtures. A source bundle is not Guest access, VM
start, tool-execution or WFP permission. There is no activation command here.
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

import a750p0_diagnostic_coff_review as coff_review
import a750p0_v3_link_review as pe_review

ROOT = Path(__file__).resolve().parent
MANIFEST = "a750p0_diagnostic_source_review.json"
MANIFEST_SHA256 = "E633AAC6F462FA2F9C1094317DCC5296E3253351996587C3F24BA7E676FB1921"
SOURCE_FILES = frozenset({
    "a750p0_probe_diagnostics_v2.hpp", "a750p0_probe_diagnostics_v2_test.cpp",
    "wfp_lab/CNG-LabProbe-Diagnostic-V2.cpp",
    "a750p0_endpoint_snapshot_v1.hpp", "a750p0_endpoint_snapshot_v1_test.cpp",
    "a750p0_endpoint_snapshot_v1_windows.hpp",
    "a750p0_endpoint_snapshot_v1_windows_compile.cpp",
    "a750p0_endpoint_snapshot_v1_windows_test.cpp",
    "wfp_lab/CNG-EndpointSnapshot-Diagnostic-V1.cpp",
})
PAYLOAD_FILES = SOURCE_FILES | {MANIFEST}
STAGING_NAME = "cng-a750p0-diagnostic-compile-review"
JOB_NAME = "windows-diagnostic-tools-compile-only"
EXECUTABLES = {
    "probe-target.exe": "probe", "probe-nontarget.exe": "probe",
    "endpoint-snapshot.exe": "endpoint", "probe-core.exe": "fixture",
    "endpoint-core.exe": "fixture", "endpoint-adapter-core.exe": "fixture",
}
OBJECTS = {name.replace(".exe", ".obj") for name in EXECUTABLES} | {"endpoint-adapter.obj"}
IMPORTS = {name.replace(".exe", "-imports.txt") for name in EXECUTABLES}
DLLS = frozenset({"kernel32.dll", "kernelbase.dll", "advapi32.dll", "ucrtbase.dll",
                  "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll"})
FORBIDDEN = re.compile(
    r"^(?:Fwpm|Fwps|Audit|Reg|WinHttp|Internet|URLDownload|ShellExecute|WinExec|"
    r"CreateProcess|CreateService|OpenSCManager|StartService|ControlService|DeleteService|"
    r"ChangeServiceConfig|TerminateProcess|OpenProcess|DuplicateHandle)", re.IGNORECASE)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def scope_fields() -> dict:
    return {
        "schema": "CNG_A750P0_DIAGNOSTIC_SOURCE_REVIEW_V1",
        "authorization": {"guest_build": "NOT_GRANTED", "vm_start": "NOT_GRANTED",
                          "diagnostic_tool_execution": "NOT_GRANTED", "wfp_runtime": "NOT_GRANTED",
                          "automatic_retry_allowed": False},
        "purpose": "PREPARE_VERSIONED_PROBE_AND_ENDPOINT_DIAGNOSTICS",
        "cloud_validation": "COMPILE_LINK_IMPORT_CHECK_DELETE_AND_FABRICATED_FIXTURES_ONLY",
        "guest_preparation": {"operation": "ONE_BUILD_ONLY_NO_TOOL_EXECUTION",
                              "vm_id": "4fd64c9b-5e10-401a-a834-d3996200e315",
                              "required_vm_adapters": 0, "msvc": "14.44.35207",
                              "windows_sdk": "10.0.26100.0",
                              "existing_probe_replacement_allowed": False,
                              "existing_candidate_modification_allowed": False,
                              "probe_execution_allowed": False, "endpoint_query_allowed": False,
                              "wfp_or_audit_changes_allowed": False,
                              "observed_binary_identities": None},
        "traffic_scope": {"addresses": ["127.0.0.1", "::1"],
                          "fixed_endpoints": ["TCP4:7898", "TCP4:7899", "UDP4:7898", "TCP6:7898", "UDP6:7898"],
                          "actual_tool_calls": 0, "new_probe_hashes_required": True,
                          "legacy_v3_oracle_compatibility": False},
        "claims": {"udp_failure_stage_observed": False, "endpoint_residue_observed": False,
                   "hard_deadline_proved": False, "production_authorized": False},
    }


def is_reparse(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        return bool(getattr(path.lstat(), "st_file_attributes", 0) & 0x400)
    except FileNotFoundError:
        return False


def regular_file(root: Path, relative: str) -> Path:
    root = root.absolute()
    path = root / relative
    for component in (path, *path.parents):
        if component == root.parent:
            break
        if is_reparse(component):
            raise ValueError("DIAGNOSTIC_SYMLINK_FORBIDDEN")
    if not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("DIAGNOSTIC_LOCAL_FILE_REQUIRED:" + relative)
    return path


def load_json(raw: bytes) -> dict:
    if len(raw) > 65536:
        raise ValueError("DIAGNOSTIC_JSON_SIZE")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("DIAGNOSTIC_DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("DIAGNOSTIC_NONFINITE_JSON")))


def verify_sources(root: Path = ROOT) -> dict[str, bytes]:
    raw_manifest = regular_file(root, MANIFEST).read_bytes()
    if digest(raw_manifest) != MANIFEST_SHA256:
        raise ValueError("DIAGNOSTIC_MANIFEST_PIN_CHANGED")
    manifest = load_json(raw_manifest)
    expected = scope_fields()
    if type(manifest) is not dict or set(manifest) != set(expected) | {"sources"}:
        raise ValueError("DIAGNOSTIC_MANIFEST_FIELDS")
    # Canonical JSON comparison keeps bools distinct from integers.
    actual_scope = {key: manifest[key] for key in expected}
    if json.dumps(actual_scope, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("DIAGNOSTIC_SCOPE_CHANGED")
    records = manifest["sources"]
    if type(records) is not dict or set(records) != SOURCE_FILES:
        raise ValueError("DIAGNOSTIC_SOURCE_SET_CHANGED")
    result = {MANIFEST: raw_manifest}
    for relative, identity in records.items():
        content = regular_file(root, relative).read_bytes()
        if (len(content) > 262144 or type(identity) is not dict or
                type(identity.get("bytes")) is not int or
                identity != {"sha256": digest(content), "bytes": len(content)}):
            raise ValueError("DIAGNOSTIC_SOURCE_IDENTITY_CHANGED:" + relative)
        result[relative] = content
    for relative in SOURCE_FILES:
        for include in re.findall(rb'^\s*#include\s+"([^"\r\n]+)"', result[relative], re.MULTILINE):
            target = posixpath.normpath(posixpath.join(posixpath.dirname(relative), include.decode("ascii")))
            if target not in SOURCE_FILES:
                raise ValueError("DIAGNOSTIC_INCLUDE_OUTSIDE_PINNED_SOURCES")
    return result


def bundle(destination: Path, root: Path = ROOT) -> dict:
    payload = verify_sources(root)
    index = {"schema": "CNG_A750P0_DIAGNOSTIC_SOURCE_BUNDLE_V1", "guest_authorized": False,
             "tool_execution_authorized": False, "contains_executables": False,
             "files": {name: {"bytes": len(raw), "sha256": digest(raw)} for name, raw in sorted(payload.items())}}
    index_raw = (json.dumps(index, sort_keys=True, indent=2) + "\n").encode("ascii")
    destination.mkdir(parents=False, exist_ok=False)
    for name, raw in payload.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    (destination / "package.json").write_bytes(index_raw)
    return verify_bundle(destination, digest(index_raw))


def verify_bundle(directory: Path, expected_sha256: str) -> dict:
    if not re.fullmatch(r"[A-F0-9]{64}", expected_sha256):
        raise ValueError("DIAGNOSTIC_EXPLICIT_BUNDLE_PIN_REQUIRED")
    raw = regular_file(directory, "package.json").read_bytes()
    if digest(raw) != expected_sha256:
        raise ValueError("DIAGNOSTIC_BUNDLE_PIN_CHANGED")
    expected_files = verify_sources(directory)
    expected = {"schema": "CNG_A750P0_DIAGNOSTIC_SOURCE_BUNDLE_V1", "guest_authorized": False,
                "tool_execution_authorized": False, "contains_executables": False,
                "files": {name: {"bytes": len(data), "sha256": digest(data)} for name, data in expected_files.items()}}
    if json.dumps(load_json(raw), sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("DIAGNOSTIC_BUNDLE_SCOPE_CHANGED")
    if tree_files(directory) != PAYLOAD_FILES | {"package.json"}:
        raise ValueError("DIAGNOSTIC_BUNDLE_EXTRA_OR_MISSING_FILE")
    return {"state": "DIAGNOSTIC_SOURCE_ONLY_NOT_AUTHORIZATION", "package_sha256": expected_sha256,
            "manifest_sha256": MANIFEST_SHA256, "source_count": len(SOURCE_FILES),
            "guest_authorized": False, "tools_executed": False, "production_authorized": False}


def tree_files(directory: Path) -> set[str]:
    result = set()
    for path in directory.rglob("*"):
        if is_reparse(path):
            raise ValueError("DIAGNOSTIC_SYMLINK_FORBIDDEN")
        if path.is_file():
            result.add(path.relative_to(directory).as_posix())
    return result


def verify_imports(output: str, executable: str, kind: str, exports_output: str | None = None,
                   *, payload_object: bytes | None = None) -> None:
    if kind not in {"probe", "endpoint", "fixture"} or executable not in EXECUTABLES or EXECUTABLES[executable] != kind:
        raise ValueError("DIAGNOSTIC_IMPORT_KIND")
    if len(output) > 1048576 or "Section contains the following imports:" not in output:
        raise ValueError("DIAGNOSTIC_IMPORT_DUMP_SHAPE")
    targets = re.findall(r"^Dump of file (.+)$", output, re.MULTILINE)
    if len(targets) != 1 or Path(targets[0].strip().replace("\\", "/")).name != executable:
        raise ValueError("DIAGNOSTIC_IMPORT_TARGET")
    dlls = set()
    symbols = set()
    origins = {}
    current = None
    exports = pe_review.winsock_exports(exports_output) if exports_output is not None else None
    allowed = DLLS | ({"ws2_32.dll"} if kind == "probe" else {"iphlpapi.dll"} if kind == "endpoint" else set())
    for line in output.splitlines():
        if line.strip().casefold().endswith(".dll"):
            entry = re.fullmatch(r"\s+([A-Za-z0-9_.-]+\.dll)\s*", line, re.IGNORECASE)
            if not entry:
                raise ValueError("DIAGNOSTIC_IMPORT_DLL_LINE")
            current = entry.group(1).casefold()
            if current not in allowed and not re.fullmatch(r"api-ms-win-crt-[a-z0-9-]+-l1-1-0\.dll", current):
                raise ValueError("DIAGNOSTIC_UNEXPECTED_DLL:" + current)
            dlls.add(current)
        ordinal = re.fullmatch(r"\s+Ordinal\s+(\d+)\s*", line)
        if ordinal:
            names = exports.get(int(ordinal.group(1)), set()) if exports is not None else set()
            if current != "ws2_32.dll" or kind != "probe" or len(names) != 1:
                raise ValueError("DIAGNOSTIC_UNRESOLVED_ORDINAL")
            symbols.update(names)
            for name in names:
                origins.setdefault(name, set()).add(current)
        named = re.fullmatch(r"\s+[0-9A-Fa-f]+\s+([A-Za-z_?][A-Za-z0-9_?@$]*)\s*", line)
        if named:
            if current is None:
                raise ValueError("DIAGNOSTIC_IMPORT_WITHOUT_DLL")
            symbol = named.group(1)
            symbols.add(symbol)
            origins.setdefault(symbol, set()).add(current)
    if not dlls:
        raise ValueError("DIAGNOSTIC_IMPORT_DLLS_MISSING")
    forbidden = sorted(symbol for symbol in symbols if FORBIDDEN.match(symbol))
    if ("TerminateProcess" in forbidden and payload_object is not None and
            origins["TerminateProcess"] <= {"kernel32.dll", "kernelbase.dll"}):
        # The pinned application object must not reference any forbidden API.
        # Only this final-image link-added dependency is excepted; direct payload
        # TerminateProcess references still fail the separate COFF review.
        coff_review.verify_payload_object(payload_object)
        forbidden.remove("TerminateProcess")
    if forbidden:
        detail = ",".join(forbidden)[:512]
        raise ValueError("DIAGNOSTIC_FORBIDDEN_IMPORT:" + executable + ":" + detail)
    required = ({"WSAStartup", "connect", "send", "recv", "getsockname"} if kind == "probe" else
                {"GetExtendedTcpTable", "GetExtendedUdpTable"} if kind == "endpoint" else set())
    if not required.issubset(symbols):
        raise ValueError("DIAGNOSTIC_REQUIRED_IMPORT_MISSING")
    expected_dll = "ws2_32.dll" if kind == "probe" else "iphlpapi.dll"
    if any(origins[symbol] != {expected_dll} for symbol in required):
        raise ValueError("DIAGNOSTIC_REQUIRED_IMPORT_DLL_MISMATCH")


def hosted_context() -> tuple[Path, dict]:
    if (os.name != "nt" or os.environ.get("GITHUB_ACTIONS") != "true" or
            os.environ.get("RUNNER_OS") != "Windows" or
            os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise ValueError("DIAGNOSTIC_COMPILE_ONLY_HOSTED_WINDOWS")
    parent = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    if parent.is_relative_to(ROOT.parent) or ROOT.parent.is_relative_to(parent):
        raise ValueError("DIAGNOSTIC_TEMP_OVERLAPS_CHECKOUT")
    owner = {key: os.environ.get(key, "") for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB")}
    if not owner["GITHUB_RUN_ID"].isdigit() or not owner["GITHUB_RUN_ATTEMPT"].isdigit() or owner["GITHUB_JOB"] != JOB_NAME:
        raise ValueError("DIAGNOSTIC_HOSTED_OWNERSHIP")
    return parent / STAGING_NAME, owner


def require_owner(directory: Path, owner: dict) -> None:
    if is_reparse(directory) or load_json(regular_file(directory, "owner.json").read_bytes()) != owner:
        raise ValueError("DIAGNOSTIC_NOT_OWNED")


def hosted_prepare(directory: Path, owner: dict) -> None:
    payload = verify_sources()
    directory.mkdir(parents=False, exist_ok=False)
    (directory / "owner.json").write_text(json.dumps(owner, sort_keys=True), encoding="utf-8")
    for name, raw in payload.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)


def hosted_cleanup(directory: Path, owner: dict) -> None:
    if directory.exists() or is_reparse(directory):
        require_owner(directory, owner)
        shutil.rmtree(directory)


def hosted_verify(directory: Path, owner: dict) -> None:
    require_owner(directory, owner)
    verify_sources(directory)
    if tree_files(directory) != PAYLOAD_FILES | {"owner.json", "winsock-exports.txt"} | set(EXECUTABLES) | OBJECTS | IMPORTS:
        raise ValueError("DIAGNOSTIC_UNEXPECTED_OUTPUT_SET")
    exports = (directory / "winsock-exports.txt").read_text(encoding="utf-8-sig")
    for name in sorted(OBJECTS):
        try:
            report = coff_review.verify_payload_object((directory / name).read_bytes())
        except ValueError as error:
            raise ValueError("DIAGNOSTIC_PAYLOAD_OBJECT:" + name + ":" + str(error)) from error
        summary = {key: value for key, value in report.items() if not isinstance(value, list)}
        print("DIAGNOSTIC_PAYLOAD_COFF_REVIEW=" + name + ":" + json.dumps(summary, sort_keys=True))
    print("DIAGNOSTIC_APPLICATION_OBJECTS_DENY_PROCESS_CONTROL=True")
    for executable, kind in EXECUTABLES.items():
        raw = (directory / executable).read_bytes()
        pe_review.verify_pe(raw)
        verify_imports((directory / executable.replace(".exe", "-imports.txt")).read_text(encoding="utf-8-sig"),
                       executable, kind, exports if kind == "probe" else None,
                       payload_object=(directory / executable.replace(".exe", ".obj")).read_bytes())
        print("DIAGNOSTIC_COMPILE_IDENTITY=" + executable + ":" + str(len(raw)) + ":" + digest(raw))
    print("DIAGNOSTIC_REAL_TOOLS_COMPILED_NOT_EXECUTED=True")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("check")
    create = commands.add_parser("bundle")
    create.add_argument("destination", type=Path)
    check = commands.add_parser("verify-bundle")
    check.add_argument("directory", type=Path)
    check.add_argument("--expected-sha256", required=True)
    for name in ("prepare", "verify", "cleanup"):
        commands.add_parser(name)
    args = parser.parse_args()
    if args.operation == "check":
        verify_sources()
        print(json.dumps({"source_count": len(SOURCE_FILES), "guest_authorized": False, "tools_executed": False}))
    elif args.operation == "bundle":
        print(json.dumps(bundle(args.destination), sort_keys=True))
    elif args.operation == "verify-bundle":
        print(json.dumps(verify_bundle(args.directory, args.expected_sha256), sort_keys=True))
    else:
        directory, owner = hosted_context()
        if args.operation == "prepare":
            hosted_prepare(directory, owner)
        elif args.operation == "verify":
            hosted_verify(directory, owner)
        else:
            hosted_cleanup(directory, owner)
            print("DIAGNOSTIC_OWNED_TEMPORARY_TREE_REMOVED=True")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
