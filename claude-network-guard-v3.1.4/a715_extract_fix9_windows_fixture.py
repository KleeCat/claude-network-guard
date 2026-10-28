"""Extract SHA-pinned FIX9 lifecycle helpers into a WFP-free Windows self-fixture.

The full FIX9 program is never built or executed here. Source slices are copied
verbatim, including the original 8000 ms deadline. Six test-only API wrappers
observe real Win32 calls and inject five specified setup failures. No wrapper
modifies the original source file. The reviewed fixture is independently pinned.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "wfp_lab" / "CNG-WfpLab-FIX9-ScopedJobTree-NotRun.cpp"
FIXTURE = ROOT / "a715_fix9_windows_fixture.cpp"
SOURCE_SHA256 = "E7F86FDDE7438BBC41D7CCC785F9EBEBF8990F43B4EB4C49B0999DBB534EC973"
FIXTURE_SHA256 = "C0D0078F97A8E4FAD545B5A75623599A90C354318660D64F9FD4CAB11D8BEC10"
MARKER = "// A715_INSERT_EXACT_FIX9_HELPERS"
SECTIONS = (
    ("constexpr DWORD kProbeTimeoutMs =", "\nconstexpr ULONGLONG kMaxActiveMs"),
    ("std::string WfpError(const char*", "\nstruct Session {"),
    ("struct ScopedHandle {", "\nstruct ScopedCrypto {"),
    ("struct ProbeResult {", "\nvoid PrintProbeOutput("),
)
FORBIDDEN = (
    "Fwpm", "FWPM_", "FWP_ACTION_", "FWP_CONDITION_", "fwpmu.h", "Fwpuclnt",
    "WinHttp", "WinInet", "winsock", "WSAStartup", "RegSetValue", "ShellExecute",
    "LoadLibrary", "GetProcAddress", "CreateRemoteThread", "system(", "taskkill",
    "CREATE_BREAKAWAY_FROM_JOB", "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
    "LabExePath(", "RequirePinnedProbeHash(",
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def extract_sections(text: str) -> tuple[str, ...]:
    parts: list[str] = []
    for start, end in SECTIONS:
        if text.count(start) != 1 or text.count(end) != 1:
            raise ValueError("A715_AMBIGUOUS_EXTRACTION_BOUNDARY")
        i = text.index(start)
        j = text.index(end, i + len(start))
        if j <= i or j - i > 12000:
            raise ValueError("A715_INVALID_EXTRACTION_SPAN")
        parts.append(text[i:j])
    return tuple(parts)


def generate(source: bytes, fixture: bytes) -> str:
    if sha256(source) != SOURCE_SHA256:
        raise ValueError("A715_FIX9_SOURCE_HASH_MISMATCH")
    if sha256(fixture) != FIXTURE_SHA256:
        raise ValueError("A715_REVIEWED_FIXTURE_HASH_MISMATCH")
    template = fixture.decode("utf-8")
    if template.count(MARKER) != 1:
        raise ValueError("A715_INSERTION_MARKER_NOT_UNIQUE")
    chunks = extract_sections(source.decode("utf-8"))
    helpers = "\n\n".join(chunks)
    result = template.replace(MARKER, helpers)
    for symbol in FORBIDDEN:
        if symbol in result:
            raise ValueError("A715_FORBIDDEN_API_OR_SCOPE_" + symbol)
    if result.count("CreateProcessW(") != 3:
        raise ValueError("A715_UNEXPECTED_PROCESS_LAUNCH_SITE")
    if result.count("DuplicateHandle(") != 1:
        raise ValueError("A715_UNREVIEWED_HANDLE_DUPLICATION")
    return result


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python -B a715_extract_fix9_windows_fixture.py FRESH_OUTPUT_CPP")
    output = Path(sys.argv[1])
    if output.suffix.lower() != ".cpp" or output.is_symlink():
        raise SystemExit("A715_FRESH_CPP_OUTPUT_REQUIRED")
    rendered = generate(SOURCE.read_bytes(), FIXTURE.read_bytes())
    # Exclusive creation also refuses pre-existing files and symlinks atomically.
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(rendered)
    print("A715_PINNED_FIX9_SOURCE_SHA256=" + SOURCE_SHA256)
    print("A715_REVIEWED_FIXTURE_SHA256=" + FIXTURE_SHA256)
    print("A715_GENERATED_SHA256=" + sha256(rendered.encode("utf-8")))
    print("A715_EXACT_HELPERS_ORIGINAL_8000MS_DEADLINE_ONLY")
    print("A715_NO_FULL_FIX9_PROGRAM_OR_NETWORK_APIS")
    print("A715_PRODUCTION_AUTHORIZED=False")


if __name__ == "__main__":
    main()
