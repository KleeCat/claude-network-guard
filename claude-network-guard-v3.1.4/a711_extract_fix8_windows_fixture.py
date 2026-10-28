"""CNG A7.11: produce a Windows-only synthetic process/pipe fixture.

FIX8 Windows WFP executable is NEVER run. Extract verbatim only:
  - WfpError() string helper
  - ScopedHandle handle wrapper
  - ProbeResult, ScopedPinnedProbeTerminator, RunPinnedProbe
The generated source MUST NOT include any Fwpm* or WFP filter API.
The compiled Windows EXE is a disposable fixture that spawns ONLY ITSELF
under hard-coded synthetic arguments in a GitHub-hosted ephemeral runner.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "wfp_lab" / "CNG-WfpLab-FIX8-BoundedProbeCleanup-NotRun.cpp"
HARNESS = ROOT / "a711_synthetic_windows_pipe_fixture.cpp"
EXPECTED_SHA256 = "0DFE5750CED1AEC2AFE8A4270102FC94398D6D0C854489F6875095212836344E"
MARKER = "// A711_INSERT_EXTRACTED_NON_WFP_PROBE_FUNCTIONS"
EXTRACTIONS = (
    ("std::string WfpError(const char*", "\nstruct Session {"),
    ("struct ScopedHandle {", "\nstruct ScopedCrypto {"),
    ("struct ProbeResult {", "\nvoid PrintProbeOutput("),
)
FORBIDDEN = (
    "Fwpm", "FWPM_", "FWP_ACTION_", "FWP_CONDITION_",
    "WinHttp", "RegSetValue", "ShellExecute",
    "LabExePath(", "RequirePinnedProbeHash(", "--lab-apply",
)


def extract_exact_sections(text: str) -> str:
    pieces = []
    for start, end in EXTRACTIONS:
        if text.count(start) != 1 or text.count(end) != 1:
            raise ValueError("A711_EXTRACTION_BOUNDARY_NOT_UNIQUE")
        i = text.index(start)
        j = text.index(end, i + len(start))
        if j <= i or j - i > 11500:
            raise ValueError("A711_INVALID_EXTRACTED_SPAN")
        pieces.append(text[i:j])
    code = "\n\n".join(pieces)
    for symbol in FORBIDDEN:
        if symbol in code:
            raise ValueError("A711_FORBIDDEN_WFP_OR_NETWORK_SYMBOL_" + symbol)
    for required in ("CreateProcessW(path.c_str()",
                     "ScopedPinnedProbeTerminator stopOnlyThisProbe",
                     "PeekNamedPipe(reader.handle",
                     "TerminateProcess(process, 0xEF)",
                     "GetTickCount64() - started >= kProbeTimeoutMs"):
        if required not in code:
            raise ValueError("A711_MISSING_VERIFIED_FIX8_CALL_" + required)
    return code


def generate(source: bytes, fixture: str) -> str:
    if hashlib.sha256(source).hexdigest().upper() != EXPECTED_SHA256:
        raise ValueError("A711_FIX8_SOURCE_PIN_CHANGED")
    if fixture.count(MARKER) != 1:
        raise ValueError("A711_FIXTURE_INSERTION_MARKER_COUNT")
    code = extract_exact_sections(source.decode("utf-8"))
    result = fixture.replace(MARKER, code)
    if any(symbol in result for symbol in FORBIDDEN):
        raise ValueError("A711_FIXTURE_HAS_FORBIDDEN_WFP_OR_NETWORK_CODE")
    if result.count("CreateProcessW(path.c_str()") != 1:
        raise ValueError("A711_FIXTURE_HAS_UNEXPECTED_CHILD_LAUNCH")
    return result


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Use: python -B a711_extract_fix8_windows_fixture.py OUTPUT_CPP")
    output = Path(sys.argv[1]).resolve()
    if output.suffix.lower() != ".cpp" or output.is_symlink():
        raise SystemExit("A711_OUTPUT_MUST_BE_FRESH_CPP")
    # Caller should use GitHub runner TEMP; script does not touch the user's HOST.
    if output.exists():
        raise SystemExit("A711_REFUSE_OVERWRITE_EXISTING_OUTPUT")
    raw = SOURCE.read_bytes()
    fixture = HARNESS.read_text(encoding="utf-8")
    assembled = generate(raw, fixture)
    output.write_text(assembled, encoding="utf-8")
    print("A711_PINNED_UNMODIFIED_FIX8_SOURCE=" + EXPECTED_SHA256)
    print("A711_EXTRACTED_ONLY_PROCESS_AND_PIPE_HELPERS")
    print("A711_GENERATED_CODE_SHA256=" +
          hashlib.sha256(assembled.encode("utf-8")).hexdigest().upper())
    print("A711_NO_WFP_WRITER_OR_REAL_USER_PROCESS_CODE")


if __name__ == "__main__":
    main()
