"""Create/verify a source-only review package. No build, VM, network or execution.

The package includes the blocked operation scripts for human review. Its raw
package.json hash binds every input, including both scripts; it is not approval.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

import a750p0_v3_compile_review as sources
import a750p0_v3_runtime_review as review

ROOT = Path(__file__).resolve().parent
HOST = "wfp_lab/A750P0-V3-HOST-RUNTIME-REVIEW.ps1"
GUEST = "wfp_lab/A750P0-V3-GUEST-RUNTIME-REVIEW.ps1"
INDEX = "package.json"
SCHEMA = "CNG_A750P0_V3_RUNTIME_SOURCE_BUNDLE_V1"
PAYLOAD_FILES = sources.SHARED_FILES | {sources.CANDIDATE, sources.MANIFEST, review.REVIEW, HOST, GUEST}
RUNTIME_PACKAGE_ACTIVATION_AUTHORIZATION = "NOT_GRANTED"


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest().upper()


def regular_path(root: Path, relative: str) -> Path:
    root = root.absolute()
    parts = PurePosixPath(relative)
    if parts.is_absolute() or ".." in parts.parts or "\\" in relative or ":" in relative:
        raise ValueError("BUNDLE_PATH_ESCAPE")
    path = root / relative
    if not path.resolve(strict=True).is_relative_to(root.resolve(strict=True)):
        raise ValueError("BUNDLE_PATH_ESCAPE")
    for component in (path, *path.parents):
        if component == root.parent:
            break
        if component.is_symlink():
            raise ValueError("BUNDLE_SYMLINK_FORBIDDEN")
    if not path.is_file():
        raise ValueError("BUNDLE_REGULAR_FILE_REQUIRED")
    return path


def check_scripts(content: dict[str, bytes], scope: str) -> None:
    for name in (HOST, GUEST):
        script = content[name].decode("utf-8-sig")
        if re.findall(r"(?m)^\$RuntimeAuthorization = '([^']+)'\s*$", script) != ["NOT_GRANTED"]:
            raise ValueError("BUNDLE_RUNTIME_SCRIPT_MUST_REMAIN_BLOCKED:" + name)
        if "PLACEHOLDER_REQUIRED" in script or "PENDING_ROOT_" in script:
            raise ValueError("BUNDLE_OPERATION_PINS_NOT_FINAL:" + name)
        # The operation scripts must bind the exact final scope and source pins.
        for expected in (scope, sources.MANIFEST_SHA256, digest(content[review.REVIEW])):
            if expected not in script:
                raise ValueError("BUNDLE_SCRIPT_SCOPE_PIN_MISSING:" + name)


def payload(root: Path = ROOT) -> tuple[dict[str, bytes], str]:
    record = review.load_json(root / review.REVIEW)
    scope = review.validate_review(record, root)["scope_sha256"]
    content = {}
    for name in sorted(PAYLOAD_FILES):
        raw = regular_path(root, name).read_bytes()
        if len(raw) > 262144:
            raise ValueError("BUNDLE_INPUT_TOO_LARGE")
        content[name] = raw
    check_scripts(content, scope)
    return content, scope


def build_bundle(destination: Path, root: Path = ROOT) -> dict:
    content, scope = payload(root)
    index = {"schema": SCHEMA, "scope_digest": scope,
             "runtime_authorized": False, "contains_executables": False,
             "files": {name: {"sha256": digest(raw), "bytes": len(raw)} for name, raw in content.items()}}
    raw_index = (json.dumps(index, sort_keys=True, indent=2) + "\n").encode("ascii")
    # Refuse an existing destination. No delete/overwrite/automatic retry path.
    destination.mkdir(parents=False, exist_ok=False)
    for name, raw in content.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    (destination / INDEX).write_bytes(raw_index)
    return verify_bundle(destination, digest(raw_index))


def verify_bundle(directory: Path, expected_index_sha256: str) -> dict:
    if not re.fullmatch(r"[A-F0-9]{64}", expected_index_sha256):
        raise ValueError("BUNDLE_EXPLICIT_INDEX_SHA256_REQUIRED")
    index_path = regular_path(directory, INDEX)
    if digest(index_path.read_bytes()) != expected_index_sha256:
        raise ValueError("BUNDLE_INDEX_IDENTITY_MISMATCH")
    index = review.load_json(index_path)
    if set(index) != {"schema", "scope_digest", "runtime_authorized", "contains_executables", "files"} or index["schema"] != SCHEMA or index["runtime_authorized"] is not False or index["contains_executables"] is not False:
        raise ValueError("BUNDLE_INDEX_SCOPE_CHANGED")
    if type(index["files"]) is not dict or set(index["files"]) != PAYLOAD_FILES:
        raise ValueError("BUNDLE_FILE_SCOPE_CHANGED")
    actual = set()
    for path in directory.rglob("*"):
        if path.is_symlink():
            raise ValueError("BUNDLE_SYMLINK_FORBIDDEN")
        if path.is_file():
            actual.add(path.relative_to(directory).as_posix())
    if actual != PAYLOAD_FILES | {INDEX}:
        raise ValueError("BUNDLE_UNEXPECTED_OR_MISSING_FILES")
    for name, identity in index["files"].items():
        raw = regular_path(directory, name).read_bytes()
        if type(identity) is not dict or set(identity) != {"sha256", "bytes"} or type(identity["bytes"]) is not int or identity != {"sha256": digest(raw), "bytes": len(raw)}:
            raise ValueError("BUNDLE_INPUT_IDENTITY_MISMATCH:" + name)
    record = review.load_json(directory / review.REVIEW)
    review.validate_review(record)
    sources.verify_inputs(directory)
    if index["scope_digest"] != review.scope_digest(record):
        raise ValueError("BUNDLE_SCOPE_DIGEST_MISMATCH")
    check_scripts({name: (directory / name).read_bytes() for name in (HOST, GUEST, review.REVIEW)}, index["scope_digest"])
    return {"state": "SOURCE_PACKAGE_VERIFIED_NOT_AUTHORIZATION", "package_sha256": expected_index_sha256,
            "scope_sha256": index["scope_digest"], "source_file_count": len(index["files"]),
            "runtime_authorized": False, "contains_executables": False}


def activated_payload(content: dict[str, bytes]) -> dict[str, bytes]:
    """The complete reviewed activation delta; this pure transform runs no body."""
    result = dict(content)
    for name in (HOST, GUEST):
        before = b"$RuntimeAuthorization = 'NOT_GRANTED'"
        if result[name].count(before) != 1:
            raise ValueError("ACTIVATION_EXACT_RUNTIME_GATE_REQUIRED")
        result[name] = result[name].replace(before, b"$RuntimeAuthorization = 'GRANTED'", 1)
    before = b"$EmergencyPowerOffAuthorization = 'NOT_GRANTED'"
    if result[HOST].count(before) != 1:
        raise ValueError("ACTIVATION_EXACT_EMERGENCY_GATE_REQUIRED")
    result[HOST] = result[HOST].replace(before, b"$EmergencyPowerOffAuthorization = 'GRANTED'", 1)
    return result


def stage_approved_bundle(proposal: Path, destination: Path, expected_proposal_sha256: str,
                          approved_scope_sha256: str, approval_reference: str) -> dict:
    # Reject before any file access. Editing this literal is itself a separately
    # approved action; a caller-supplied boolean is never a substitute for consent.
    if RUNTIME_PACKAGE_ACTIVATION_AUTHORIZATION != "GRANTED":
        raise PermissionError("A750P0_V3_RUNTIME_PACKAGE_ACTIVATION_NOT_GRANTED")
    if not approval_reference.strip() or len(approval_reference) > 256 or any(c in approval_reference for c in "\r\n\x00"):
        raise ValueError("ACTIVATION_HUMAN_APPROVAL_REFERENCE_REQUIRED")
    verified = verify_bundle(proposal, expected_proposal_sha256)
    if approved_scope_sha256 != verified["scope_sha256"]:
        raise ValueError("ACTIVATION_APPROVED_SCOPE_MISMATCH")
    content = {name: regular_path(proposal, name).read_bytes() for name in sorted(PAYLOAD_FILES)}
    result = activated_payload(content)
    index = {"schema": SCHEMA, "scope_digest": approved_scope_sha256,
             "runtime_authorized": True, "contains_executables": False,
             "files": {name: {"sha256": digest(raw), "bytes": len(raw)} for name, raw in result.items()}}
    raw_index = (json.dumps(index, sort_keys=True, indent=2) + "\n").encode("ascii")
    destination.mkdir(parents=False, exist_ok=False)
    for name, raw in result.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    (destination / INDEX).write_bytes(raw_index)
    # Re-read all bytes and require exactly the three documented gate changes.
    actual = {path.relative_to(destination).as_posix() for path in destination.rglob("*") if path.is_file()}
    if actual != PAYLOAD_FILES | {INDEX} or any(regular_path(destination, name).read_bytes() != raw for name, raw in result.items()):
        raise ValueError("ACTIVATION_OUTPUT_IDENTITY_MISMATCH")
    if regular_path(destination, INDEX).read_bytes() != raw_index:
        raise ValueError("ACTIVATION_OUTPUT_INDEX_MISMATCH")
    verify_bundle(proposal, expected_proposal_sha256)
    return {"state": "EXPLICITLY_APPROVED_SOURCE_PACKAGE_STAGED_NOT_EXECUTED",
            "proposal_package_sha256": expected_proposal_sha256,
            "package_sha256": digest(raw_index), "scope_sha256": approved_scope_sha256,
            "approval_reference": approval_reference, "changed_gate_count": 3,
            "source_file_count": len(result), "contains_executables": False,
            "runtime_executed": False, "production_authorized": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    build = commands.add_parser("build", help="Write a new source-only package directory.")
    build.add_argument("destination", type=Path)
    verify = commands.add_parser("verify", help="Verify a package against a human-reviewed index hash.")
    verify.add_argument("directory", type=Path)
    verify.add_argument("--expected-sha256", required=True)
    activate = commands.add_parser("stage-approved", help="Closed until explicit approval; stage only the exact three gate changes.")
    activate.add_argument("proposal", type=Path)
    activate.add_argument("destination", type=Path)
    activate.add_argument("--expected-proposal-sha256", required=True)
    activate.add_argument("--approved-scope-sha256", required=True)
    activate.add_argument("--approval-reference", required=True)
    args = parser.parse_args()
    if args.operation == "build":
        result = build_bundle(args.destination)
    elif args.operation == "verify":
        result = verify_bundle(args.directory, args.expected_sha256)
    else:
        result = stage_approved_bundle(args.proposal, args.destination, args.expected_proposal_sha256,
                                       args.approved_scope_sha256, args.approval_reference)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
