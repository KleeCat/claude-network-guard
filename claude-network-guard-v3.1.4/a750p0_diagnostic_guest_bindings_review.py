"""Bind a fresh read-only Guest AppID result to independently reviewed tools.

AppID hashes come only from the Guest API response. No path-derived or cloud
identity is substituted, and no image is executed by this reviewer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re

import a750p0_diagnostic_guest_artifact_review as artifacts

REQUEST_SCHEMA = "CNG_A750P0_DIAGNOSTIC_APPID_REQUEST_V1"
RESPONSE_SCHEMA = "CNG_A750P0_DIAGNOSTIC_APPID_RESULT_V1"
ROLES = (
    ("Target", "CNG-LabProbe-Diagnostic-V2-Target.exe"),
    ("NonTarget", "CNG-LabProbe-Diagnostic-V2-NonTarget.exe"),
)
MAX_JSON_BYTES = 16384


def canonical_json(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def read_json(raw: bytes) -> dict:
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("APPID_DUPLICATE_JSON_KEY")
            value[key] = item
        return value
    if not raw or len(raw) > MAX_JSON_BYTES:
        raise ValueError("APPID_JSON_SIZE")
    value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if type(value) is not dict:
        raise ValueError("APPID_JSON_SHAPE")
    return value


def _hash(value: object) -> bool:
    return type(value) is str and re.fullmatch(r"[A-F0-9]{64}", value) is not None


def _probe_path(path: object, nonce: str, name: str) -> str:
    if type(path) is not str or len(path) > 1024 or re.search(r'[\x00-\x1f\x7f"%!^&|<>]', path):
        raise ValueError("APPID_GUEST_PATH")
    p = PureWindowsPath(path)
    if (p.drive != "C:" or not p.is_absolute() or str(p) != path or ":" in path[2:]
            or len(p.parts) != 8 or p.parts[1] != "Users" or not p.parts[2]
            or p.parts[3:5] != ("AppData", "Local")
            or p.parts[5] != "CNG-A750P0-Diagnostic-Preparation-" + nonce
            or p.parts[6:] != ("build", name)
            or any(part in (".", "..") or part.endswith((".", " ")) for part in p.parts)):
        raise ValueError("APPID_GUEST_PATH")
    return str(p.parent)


def validate_request(request: dict) -> None:
    keys = {"Schema", "RunNonce", "ExportManifestSha256", "StaticReviewSha256", "SourceReviewSha256", "Probes"}
    if (type(request) is not dict or set(request) != keys or request["Schema"] != REQUEST_SCHEMA
            or type(request["RunNonce"]) is not str or not re.fullmatch(r"[0-9a-f]{32}", request["RunNonce"])
            or not all(_hash(request[key]) for key in ("ExportManifestSha256", "StaticReviewSha256", "SourceReviewSha256"))
            or type(request["Probes"]) is not list or len(request["Probes"]) != 2):
        raise ValueError("APPID_REQUEST_BINDING")
    roots = set()
    for row, (role, name) in zip(request["Probes"], ROLES):
        if (type(row) is not dict or set(row) != {"Role", "Path", "Bytes", "Sha256"}
                or row["Role"] != role or type(row["Bytes"]) is not int
                or not 0 < row["Bytes"] <= 2097152 or not _hash(row["Sha256"])):
            raise ValueError("APPID_REQUEST_PROBE")
        roots.add(_probe_path(row["Path"], request["RunNonce"], name))
    if len(roots) != 1 or request["Probes"][0]["Sha256"] == request["Probes"][1]["Sha256"]:
        raise ValueError("APPID_REQUEST_DISTINCT_PROBES")


def make_request(directory: Path, nonce: str) -> dict:
    # Re-run the full object-before-image/import review. A user-written PASS JSON
    # cannot replace this check. Both APIs read the exact nonce-bound file set.
    review = artifacts.verify(directory, nonce)
    manifest, _ = artifacts.load_bound_artifacts(directory, nonce)
    expected_claims = {"schema": "CNG_A750P0_DIAGNOSTIC_GUEST_STATIC_REVIEW_V1", "run_nonce": nonce,
                       "application_objects_passed": 3, "pe_imports_passed": 3,
                       "tools_executed": False, "guest_accessed_by_reviewer": False,
                       "wfp_or_audit_changed_by_reviewer": False, "production_authorized": False}
    if any(type(review.get(key)) is not type(value) or review.get(key) != value for key, value in expected_claims.items()):
        raise ValueError("APPID_STATIC_REVIEW_REQUIRED")
    images = {image["name"]: image for image in review["images"]}
    files = {row["Name"]: row for row in manifest["Files"]}
    probes = []
    for role, name in ROLES:
        record, image = files[name], images[name]
        if image["sha256"] != record["Sha256"] or image["bytes"] != record["Bytes"]:
            raise ValueError("APPID_STATIC_IMAGE_MISMATCH")
        probes.append({"Role": role, "Path": record["GuestPath"], "Bytes": record["Bytes"], "Sha256": record["Sha256"]})
    request = {"Schema": REQUEST_SCHEMA, "RunNonce": nonce,
               "ExportManifestSha256": digest((directory / "export-manifest.json").read_bytes()),
               "StaticReviewSha256": digest(canonical_json(review)),
               "SourceReviewSha256": review["source_review_sha256"], "Probes": probes}
    validate_request(request)
    return request


def validate_response(request: dict, response: dict) -> list[dict]:
    validate_request(request)
    keys = {"Schema", "RunNonce", "ExportManifestSha256", "StaticReviewSha256", "SourceReviewSha256",
            "RequestSha256", "Success", "PrimaryError", "GuestGuardsPassed", "Probes",
            "ApplicationIdQueryCount", "WfpEngineOpenCount", "WfpChangeCount", "ToolExecutionCount", "ProductionAuthorized"}
    if (type(response) is not dict or set(response) != keys or response["Schema"] != RESPONSE_SCHEMA
            or response["RequestSha256"] != digest(canonical_json(request))
            or any(response[key] != request[key] for key in ("RunNonce", "ExportManifestSha256", "StaticReviewSha256", "SourceReviewSha256"))
            or response["Success"] is not True or response["GuestGuardsPassed"] is not True
            or response["PrimaryError"] is not None or response["ProductionAuthorized"] is not False
            or type(response["Probes"]) is not list or len(response["Probes"]) != 2):
        raise ValueError("APPID_RESPONSE_BINDING")
    for key, expected in (("ApplicationIdQueryCount", 2), ("WfpEngineOpenCount", 0), ("WfpChangeCount", 0), ("ToolExecutionCount", 0)):
        if type(response[key]) is not int or response[key] != expected:
            raise ValueError("APPID_RESPONSE_COUNTS")
    for actual, expected in zip(response["Probes"], request["Probes"]):
        if (type(actual) is not dict or set(actual) != set(expected) | {"AppIdBytes", "AppIdSha256", "ApiStatus"}
                or any(type(actual[key]) is not type(value) or actual[key] != value for key, value in expected.items())
                or type(actual["ApiStatus"]) is not int or actual["ApiStatus"] != 0
                or type(actual["AppIdBytes"]) is not int or not 2 <= actual["AppIdBytes"] <= 8192
                or actual["AppIdBytes"] % 2 or not _hash(actual["AppIdSha256"])):
            raise ValueError("APPID_RESPONSE_PROBE")
    if response["Probes"][0]["AppIdSha256"] == response["Probes"][1]["AppIdSha256"]:
        raise ValueError("APPID_RESPONSE_DISTINCT_IDENTITIES")
    return response["Probes"]


def cpp_wide(value: str) -> str:
    # Fixed-width Unicode escapes prevent hex/octal continuation surprises. All
    # accepted paths are local DOS names and become one wchar literal exactly.
    escaped = []
    for char in value:
        code = ord(char)
        if char == "\\": escaped.append("\\\\")
        elif char == '"': escaped.append('\\"')
        elif 32 <= code < 127: escaped.append(char)
        elif code <= 0xFFFF and not 0xD800 <= code <= 0xDFFF: escaped.append(f"\\u{code:04X}")
        elif code > 0xFFFF: escaped.append(f"\\U{code:08X}")
        else: raise ValueError("APPID_PATH_UNPAIRED_SURROGATE")
    return 'L"' + "".join(escaped) + '"'


def generate_header(request: dict, response: dict) -> str:
    probes = validate_response(request, response)
    lines = ["// Generated only from a successful exact-Guest API response and fresh static review.",
             "// AppID values are Guest API observations; no production authorization follows.",
             "#ifndef CNG_A750P0_DIAGNOSTIC_GUEST_BINDINGS_HPP", "#define CNG_A750P0_DIAGNOSTIC_GUEST_BINDINGS_HPP", "#include <cstdint>",
             "namespace cng { namespace p0 { namespace diagnostic_binding {",
             '// Build nonce: ' + request["RunNonce"], '// AppID response SHA256: ' + digest(canonical_json(response))]
    for row in probes:
        prefix = "k" + row["Role"]
        lines.extend([f"constexpr wchar_t {prefix}Path[] = {cpp_wide(row['Path'])};",
                      f'constexpr char {prefix}Sha256[] = "{row["Sha256"]}";',
                      f'constexpr char {prefix}AppIdSha256[] = "{row["AppIdSha256"]}";',
                      f'constexpr std::uint32_t {prefix}AppIdBytes = {row["AppIdBytes"]}u;'])
    return "\n".join(lines + ["}}} // namespace cng::p0::diagnostic_binding", "#endif", ""])


def write_new(path: Path, raw: bytes) -> None:
    artifacts._ordinary(path)
    with path.open("xb") as stream:
        stream.write(raw)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Complete nonce-bound static export, reviewed again here")
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--request-output", type=Path)
    parser.add_argument("--response", type=Path)
    parser.add_argument("--header-output", type=Path)
    args = parser.parse_args()
    if (args.response is None) != (args.header_output is None) or (args.response is None and args.request_output is None):
        parser.error("supply --request-output, or both --response and --header-output")
    request = make_request(args.directory, args.nonce)
    if args.request_output is not None:
        write_new(args.request_output, canonical_json(request))
    if args.response is not None:
        artifacts._ordinary(args.response)
        response = read_json(args.response.read_bytes())
        header = generate_header(request, response)
        write_new(args.header_output, header.encode("ascii"))
        print(json.dumps({"schema": "CNG_A750P0_DIAGNOSTIC_BINDINGS_REVIEW_V1", "run_nonce": args.nonce,
                          "request_sha256": digest(canonical_json(request)), "response_sha256": digest(canonical_json(response)),
                          "header_sha256": digest(header.encode("ascii")), "probe_bindings": 2,
                          "tools_executed": False, "wfp_changed": False, "production_authorized": False}, sort_keys=True))
    else:
        print(json.dumps({"request_sha256": digest(canonical_json(request)), "run_nonce": args.nonce}, sort_keys=True))


if __name__ == "__main__":
    main()
