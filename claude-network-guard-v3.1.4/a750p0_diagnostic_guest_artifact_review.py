"""Review nonce-bound Guest diagnostic copies as data; never execute an image."""
from __future__ import annotations

import argparse
import json
from pathlib import Path, PureWindowsPath
import re

import a750p0_diagnostic_coff_review as coff
import a750p0_diagnostic_source_review as source
import a750p0_v3_link_review as pe

TOOLS = (
    ("CNG-LabProbe-Diagnostic-V2-Target", "target-imports.txt", "probe-target.exe", "probe"),
    ("CNG-LabProbe-Diagnostic-V2-NonTarget", "nontarget-imports.txt", "probe-nontarget.exe", "probe"),
    ("CNG-EndpointSnapshot-Diagnostic-V1", "endpoint-imports.txt", "endpoint-snapshot.exe", "endpoint"),
)
FILES = frozenset({name + suffix for name, _, _, _ in TOOLS for suffix in (".exe", ".obj")}
                  | {imports for _, imports, _, _ in TOOLS} | {"winsock-exports.txt"})


def _ordinary(path: Path) -> None:
    for item in (path, *path.parents):
        if source.is_reparse(item):
            raise ValueError("GUEST_DIAGNOSTIC_REPARSE")


def _load_manifest(raw: bytes) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("GUEST_DIAGNOSTIC_DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    if not raw or len(raw) > 32768:
        raise ValueError("GUEST_DIAGNOSTIC_MANIFEST_SIZE")
    value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if type(value) is not dict:
        raise ValueError("GUEST_DIAGNOSTIC_MANIFEST_SHAPE")
    return value


def load_bound_artifacts(directory: Path, nonce: str) -> tuple[dict, dict[str, bytes]]:
    if not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise ValueError("GUEST_DIAGNOSTIC_NONCE")
    _ordinary(directory)
    entries = list(directory.iterdir())
    if {item.name for item in entries} != FILES | {"export-manifest.json"}:
        raise ValueError("GUEST_DIAGNOSTIC_EXACT_FILE_SET")
    for item in entries:
        _ordinary(item)
        if not item.is_file():
            raise ValueError("GUEST_DIAGNOSTIC_ORDINARY_FILES_REQUIRED")
    manifest = _load_manifest((directory / "export-manifest.json").read_bytes())
    keys = {"Schema", "RunNonce", "TotalBytes", "Files", "StaticReviewRequired", "ToolsExecuted", "WriterBinariesExported"}
    if (set(manifest) != keys or manifest["Schema"] != "CNG_A750P0_DIAGNOSTIC_HOST_STATIC_EXPORT_V1"
            or manifest["RunNonce"] != nonce or manifest["StaticReviewRequired"] is not True
            or manifest["ToolsExecuted"] is not False or manifest["WriterBinariesExported"] is not False
            or type(manifest["Files"]) is not list or len(manifest["Files"]) != len(FILES)):
        raise ValueError("GUEST_DIAGNOSTIC_MANIFEST_BINDING")
    records = {}
    guest_roots = set()
    for record in manifest["Files"]:
        if type(record) is not dict or set(record) != {"Name", "GuestPath", "Bytes", "Sha256"}:
            raise ValueError("GUEST_DIAGNOSTIC_FILE_RECORD")
        name = record["Name"]
        if type(name) is not str or name not in FILES or name in records:
            raise ValueError("GUEST_DIAGNOSTIC_FILE_NAME")
        if (type(record["Bytes"]) is not int or not 0 < record["Bytes"] <= 2097152
                or type(record["Sha256"]) is not str or not re.fullmatch(r"[A-F0-9]{64}", record["Sha256"])
                or type(record["GuestPath"]) is not str):
            raise ValueError("GUEST_DIAGNOSTIC_FILE_IDENTITY")
        path = PureWindowsPath(record["GuestPath"])
        if (path.drive.upper() != "C:" or not path.is_absolute() or ".." in path.parts
                or str(path) != record["GuestPath"] or ":" in record["GuestPath"][2:]
                or len(path.parts) != 8 or tuple(x.lower() for x in path.parts[1:2]) != ("users",)
                or tuple(x.lower() for x in path.parts[3:5]) != ("appdata", "local")
                or path.parts[5] != "CNG-A750P0-Diagnostic-Preparation-" + nonce
                or path.parts[6:] != ("build", name)):
            # The exact profile root is also checked by the HOST driver; this
            # independent check binds the copied bytes to its nonce/build path.
            raise ValueError("GUEST_DIAGNOSTIC_GUEST_PATH")
        guest_roots.add(str(path.parent))
        records[name] = record
    if len(guest_roots) != 1:
        raise ValueError("GUEST_DIAGNOSTIC_MIXED_GUEST_ROOTS")
    content = {}
    for name, record in records.items():
        path = directory / name
        if path.stat().st_size != record["Bytes"]:
            raise ValueError("GUEST_DIAGNOSTIC_FILE_LENGTH")
        raw = path.read_bytes()
        if len(raw) != record["Bytes"] or source.digest(raw) != record["Sha256"]:
            raise ValueError("GUEST_DIAGNOSTIC_FILE_HASH")
        content[name] = raw
    total = sum(map(len, content.values()))
    if type(manifest["TotalBytes"]) is not int or manifest["TotalBytes"] != total or total >= 8388608:
        raise ValueError("GUEST_DIAGNOSTIC_TOTAL_BYTES")
    return manifest, content


def canonical_import_dump(raw: bytes, guest_name: str, canonical_name: str) -> str:
    text = raw.decode("utf-8-sig")
    matches = list(re.finditer(r"^Dump of file (.+)$", text, re.MULTILINE))
    if len(matches) != 1 or PureWindowsPath(matches[0].group(1).strip()).name != guest_name:
        raise ValueError("GUEST_DIAGNOSTIC_IMPORT_TARGET")
    # Use the already audited cloud verifier with a fixed canonical alias. Only
    # the independently checked header name changes; every import byte remains.
    match = matches[0]
    return text[:match.start()] + "Dump of file " + canonical_name + text[match.end():]


def verify(directory: Path, nonce: str) -> dict:
    manifest, content = load_bound_artifacts(directory, nonce)
    objects = {}
    for name, _, _, _ in TOOLS:
        objects[name] = coff.verify_payload_object(content[name + ".obj"])
    exports = content["winsock-exports.txt"].decode("utf-8-sig")
    images = []
    for name, imports, canonical, kind in TOOLS:
        pe.verify_pe(content[name + ".exe"])
        source.verify_imports(canonical_import_dump(content[imports], name + ".exe", canonical),
                              canonical, kind, exports,
                              payload_object=content[name + ".obj"])
        images.append({"name": name + ".exe", "bytes": len(content[name + ".exe"]),
                       "sha256": source.digest(content[name + ".exe"]),
                       "object": objects[name]})
    return {"schema": "CNG_A750P0_DIAGNOSTIC_GUEST_STATIC_REVIEW_V1", "run_nonce": nonce,
            "source_review_sha256": source.MANIFEST_SHA256, "export_total_bytes": manifest["TotalBytes"],
            "application_objects_passed": len(objects), "pe_imports_passed": len(images),
            "images": images, "tools_executed": False, "guest_accessed_by_reviewer": False,
            "wfp_or_audit_changed_by_reviewer": False,
            "linked_termination_capability_absent_proved": False,
            "specific_crt_caller_proved": False, "production_authorized": False}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--nonce", required=True)
    args = parser.parse_args()
    print(json.dumps(verify(args.directory, args.nonce), sort_keys=True))


if __name__ == "__main__":
    main()
