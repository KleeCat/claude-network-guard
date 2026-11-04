"""Prepare/verify a pinned temporary copy for the user's approved MSVC /c review.

This module never invokes a compiler, linker, candidate, WFP API or network API.
The command-line mutation operations are restricted to a hosted Windows runner.
The repository source keeps its unconditional Writer barrier.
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
import struct

ROOT = Path(__file__).resolve().parent
MANIFEST = "a750p0_shared_core_manifest.json"
MANIFEST_SHA256 = "8B009503F8346547BC8B563B5F8D7B1419FEA3A0925E7D4F783EA23363281F79"
CANDIDATE = "wfp_lab/CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V3.cpp"
BARRIER = (b"#error CNG_A750P0_WRITER_NOT_READY: V3 integration is not writer-compiled, "
           b"runtime-reviewed, or authorized; hard deadline and attribution remain unproved.\n")
SHARED_FILES = frozenset({
    "a750p0_matrix.hpp", "a750p0_matrix_test.cpp", "a750p0_sixkey_recovery.hpp",
    "a750p0_sixkey_recovery_test.cpp", "a750p0_sixkey_recovery_windows.hpp",
    "a750p0_sixkey_recovery_windows_compile.cpp", "a750p0_supervised_worker_windows.hpp",
    "a750p0_supervised_worker_fixture.cpp", "a750p0_experiment.hpp", "a750p0_experiment_test.cpp",
    "a750p0_owned_listener_windows.hpp", "a750p0_owned_listener_windows_compile.cpp",
    "a750p0_event_attribution.hpp", "a750p0_event_attribution_test.cpp",
    "a750p0_event_attribution_windows.hpp", "a750p0_event_attribution_windows_compile.cpp",
})
STAGING_NAME = "cng-a750p0-v3-authorized-object-review"
OBJECT_NAME = "writer-review.obj"


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest().upper()


def remove_exact_barrier(source: bytes) -> bytes:
    lines = source.splitlines(keepends=True)
    if lines.count(BARRIER) != 1 or source.count(b"#error CNG_A750P0_WRITER_NOT_READY:") != 1:
        raise ValueError("EXACT_SINGLE_REVIEWED_BARRIER_REQUIRED")
    index = lines.index(BARRIER)
    if index == 0 or lines[index - 1] != b"#if defined(CNG_ENABLE_LAB_APPLY)\n":
        raise ValueError("UNCONDITIONAL_WRITER_BARRIER_CONTEXT_REQUIRED")
    reviewed = b"".join(lines[:index] + lines[index + 1:])
    if reviewed[:sum(map(len, lines[:index]))] + BARRIER + reviewed[sum(map(len, lines[:index])):] != source:
        raise ValueError("TEMPORARY_COPY_DELTA_NOT_EXACT")
    return reviewed


def verify_inputs(root: Path = ROOT) -> dict[str, bytes]:
    root = root.resolve()
    manifest_bytes = (root / MANIFEST).read_bytes()
    if digest(manifest_bytes) != MANIFEST_SHA256:
        raise ValueError("REVIEW_MANIFEST_DIGEST_MISMATCH")
    manifest = json.loads(manifest_bytes)
    if manifest["schema"] != "CNG_A750P0_SHARED_CORE_SOURCE_V1" or set(manifest["sources"]) != SHARED_FILES:
        raise ValueError("REVIEW_SHARED_FILE_SCOPE_CHANGED")
    records = dict(manifest["sources"])
    records[CANDIDATE] = manifest["v3_candidate"]
    inputs = {}
    for relative, identity in records.items():
        path = root / relative
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            raise ValueError("REVIEW_SOURCE_PATH_ESCAPE")
        content = path.read_bytes()
        if identity != {"sha256": digest(content), "bytes": len(content)}:
            raise ValueError("REVIEW_SOURCE_IDENTITY_MISMATCH:" + relative)
        inputs[relative] = content
    for relative, content in inputs.items():
        for include in re.findall(rb'^\s*#include\s+"([^"\r\n]+)"', content, re.MULTILINE):
            dependency = posixpath.normpath(posixpath.join(posixpath.dirname(relative), include.decode("ascii")))
            if dependency not in inputs:
                raise ValueError("REVIEW_INCLUDE_OUTSIDE_PINNED_COPY:" + dependency)
    remove_exact_barrier(inputs[CANDIDATE])
    return inputs


def stage_copy(destination: Path, inputs: dict[str, bytes], owner: dict) -> dict:
    if set(inputs) != SHARED_FILES | {CANDIDATE}:
        raise ValueError("REVIEW_COPY_SCOPE_MISMATCH")
    destination.mkdir(parents=False, exist_ok=False)
    # Establish ownership before any other staging write. An existing directory
    # is never ours merely because its fixed name matches.
    (destination / "owner.json").write_text(json.dumps(owner, sort_keys=True), encoding="utf-8")
    for relative, original in inputs.items():
        path = destination / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(remove_exact_barrier(original) if relative == CANDIDATE else original)
    receipt = {
        "manifest_sha256": MANIFEST_SHA256,
        "source_sha256": digest(inputs[CANDIDATE]),
        "temporary_sha256": digest((destination / CANDIDATE).read_bytes()),
        "removed_exact_directive_count": 1,
        "shared_files_copied_unchanged": len(SHARED_FILES),
        "object_only_authorized": True,
        "link_or_execution_authorized": False,
    }
    (destination / "review.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    verify_copy(destination, inputs, require_object=False)
    return receipt


def verify_object(content: bytes) -> None:
    # Ordinary AMD64 COFF object, not a linked PE image. No /bigobj is requested.
    if len(content) < 20 or content[:2] == b"MZ":
        raise ValueError("EXPECTED_COFF_OBJECT_NOT_EXECUTABLE")
    machine, sections, _, _, _, optional_size, characteristics = struct.unpack("<HHIIIHH", content[:20])
    if machine != 0x8664 or not sections or optional_size or characteristics & 0x0002:
        raise ValueError("EXPECTED_AMD64_RELOCATABLE_OBJECT")


def verify_copy(destination: Path, inputs: dict[str, bytes], *, require_object: bool) -> None:
    for relative, original in inputs.items():
        expected = remove_exact_barrier(original) if relative == CANDIDATE else original
        if (destination / relative).read_bytes() != expected:
            raise ValueError("REVIEW_TEMPORARY_SOURCE_CHANGED:" + relative)
    receipt = json.loads((destination / "review.json").read_text(encoding="utf-8"))
    if receipt["source_sha256"] != digest(inputs[CANDIDATE]) or receipt["temporary_sha256"] != digest((destination / CANDIDATE).read_bytes()):
        raise ValueError("REVIEW_RECEIPT_IDENTITY_MISMATCH")
    permitted = set(inputs) | {"review.json", "owner.json"}
    if require_object:
        permitted.add(OBJECT_NAME)
        content = (destination / OBJECT_NAME).read_bytes()
        verify_object(content)
        print("A750P0_V3_REVIEW_OBJECT_SHA256=" + digest(content))
        print("A750P0_V3_REVIEW_OBJECT_BYTES=" + str(len(content)))
    actual = {p.relative_to(destination).as_posix() for p in destination.rglob("*") if p.is_file()}
    if actual != permitted:
        raise ValueError("REVIEW_UNEXPECTED_OUTPUT_FILES")


def hosted_destination(environ=None, platform=None) -> Path:
    environ = os.environ if environ is None else environ
    platform = os.name if platform is None else platform
    if platform != "nt" or environ.get("GITHUB_ACTIONS") != "true" or environ.get("RUNNER_OS") != "Windows" or environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise ValueError("ONLY_AUTHORIZED_HOSTED_WINDOWS_RUNNER")
    parent = Path(environ["RUNNER_TEMP"]).resolve(strict=True)
    if parent.is_relative_to(ROOT.parent) or ROOT.parent.is_relative_to(parent):
        raise ValueError("RUNNER_TEMP_OVERLAPS_CHECKOUT")
    destination = parent / STAGING_NAME
    if destination.is_symlink() or destination.resolve().parent != parent:
        raise ValueError("REVIEW_TEMPORARY_DIRECTORY_ESCAPE")
    return destination


def hosted_owner() -> dict:
    owner = {key: os.environ.get(key, "") for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB")}
    if not owner["GITHUB_RUN_ID"].isdigit() or not owner["GITHUB_RUN_ATTEMPT"].isdigit() or owner["GITHUB_JOB"] != "windows-v3-writer-object-review":
        raise ValueError("REVIEW_RUN_OWNERSHIP_REQUIRED")
    return owner


def require_owner(destination: Path, owner: dict) -> None:
    marker = destination / "owner.json"
    if marker.is_symlink() or not marker.is_file() or json.loads(marker.read_text(encoding="utf-8")) != owner:
        raise ValueError("REVIEW_DIRECTORY_NOT_OWNED_BY_THIS_RUN")


def cleanup_copy(destination: Path, owner: dict) -> None:
    if destination.exists():
        require_owner(destination, owner)
        shutil.rmtree(destination)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "verify", "cleanup"))
    args = parser.parse_args()
    destination = hosted_destination()
    owner = hosted_owner()
    if args.operation == "cleanup":
        try:
            verify_inputs()
        finally:
            cleanup_copy(destination, owner)
        print("A750P0_V3_REVIEW_TEMPORARY_COPY_AND_OBJECT_REMOVED=True")
        return 0
    inputs = verify_inputs()
    if args.operation == "prepare":
        print(json.dumps(stage_copy(destination, inputs, owner), sort_keys=True))
        print("A750P0_V3_REVIEW_ONLY_ONE_BARRIER_LINE_REMOVED=True")
    else:
        require_owner(destination, owner)
        verify_copy(destination, inputs, require_object=True)
        print("A750P0_V3_WRITER_OBJECT_COMPILED_NOT_LINKED_OR_EXECUTED=True")
        print("A750P0_V3_TRACKED_WRITER_BARRIER_UNCHANGED=True")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
