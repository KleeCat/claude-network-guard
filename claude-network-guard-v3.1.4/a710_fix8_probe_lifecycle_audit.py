"""CNG A7.10: offline-only provenance/escape-path audit of NOT-RUN FIX8.

The audit treats FIX7 as an unchanged, SHA-pinned baseline. It verifies
FIX8's only difference is the named version and the RunPinnedProbe region.
The extracted guard evidence is a static *design* check, NOT execution,
timing, cleanup success or proof of WFP isolation on any real system.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FIX7 = ROOT / "wfp_lab" / "CNG-WfpLab-FIX7-UniqueFieldReadback-NotRun.cpp"
FIX8 = ROOT / "wfp_lab" / "CNG-WfpLab-FIX8-BoundedProbeCleanup-NotRun.cpp"
PINNED_FIX7_SHA256 = "169F55141148031B90720D0779C019C46512649FD195722F495BFCE225D4EAB8"
ORIGINAL_START = "ProbeResult RunPinnedProbe(const std::wstring& path, const wchar_t* arguments) {"
CANDIDATE_START = "// The ONLY process this cleanup guard can touch"
END = "\nvoid PrintProbeOutput(const std::string& output) {"
REQUIRED = (
    "struct ScopedPinnedProbeTerminator",
    "ScopedPinnedProbeTerminator stopOnlyThisProbe(child.handle);",
    "~ScopedPinnedProbeTerminator()",
    "TerminateProcess(process, 0xEF)",
    "LAB_PINNED_PROBE_TERMINATION_UNCONFIRMED",
    "LAB_PINNED_PROBE_TERMINATION_CONFIRMED",
    "LAB_PINNED_PROBE_CLEANUP_TERMINATE_FAILED",
    "PeekNamedPipe(reader.handle",
    "if (err == ERROR_BROKEN_PIPE)",
    "if (GetTickCount64() - started >= kProbeTimeoutMs)",
    "if (!childExited || !pipeClosed)",
    "const DWORD ask = (std::min)(available, static_cast<DWORD>(sizeof(buffer)))",
    "if (result.output.size() + count > 16384)",
    "WaitForSingleObject(child.handle, 0)",
    "Sleep(10);",
    "if (!GetExitCodeProcess(child.handle, &result.exitCode))",
)
FORBIDDEN_OLD_PATTERNS = (
    "const DWORD wait = WaitForSingleObject(child.handle, kProbeTimeoutMs);",
    "WaitForSingleObject(child.handle, 5000)",
    "LAB_ONLY: pinned probe timed out and was terminated",
)

def sha256_upper(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest().upper()


def compare_versions(fix7: str, fix8: str) -> str:
    """Preserve the original writer and isolation gate outside one method."""
    expected = fix7.replace("FIX7", "FIX8")
    if expected.count(ORIGINAL_START) != 1 or expected.count(END) != 1:
        raise ValueError("A710_SOURCE_BOUNDARIES_NOT_UNIQUE")
    if fix8.count(CANDIDATE_START) != 1 or fix8.count(END) != 1:
        raise ValueError("A710_CANDIDATE_BOUNDARIES_NOT_UNIQUE")
    baseline_start = expected.index(ORIGINAL_START)
    baseline_end = expected.index(END, baseline_start)
    start = fix8.index(CANDIDATE_START)
    end = fix8.index(END, start)
    if fix8[:start] != expected[:baseline_start]:
        raise ValueError("A710_UNREVIEWED_CHANGE_BEFORE_PROBE")
    if fix8[end:] != expected[baseline_end:]:
        raise ValueError("A710_UNREVIEWED_CHANGE_AFTER_PROBE")
    fragment = fix8[start:end]
    for marker in REQUIRED:
        if marker not in fragment:
            raise ValueError("A710_REQUIRED_PROBE_SAFETY_STEP_MISSING_" + marker)
    for marker in FORBIDDEN_OLD_PATTERNS:
        if marker in fragment:
            raise ValueError("A710_OLD_UNBOUNDED_PIPE_PATTERN_REAPPEARED")
    expected_order = (
        "CreateProcessW(path.c_str()",
        "ScopedPinnedProbeTerminator stopOnlyThisProbe(child.handle);",
        "writer.reset();",
        "const ULONGLONG started = GetTickCount64();",
        "while (!childExited || !pipeClosed)",
        "if (GetTickCount64() - started >= kProbeTimeoutMs)",
        "PeekNamedPipe(reader.handle",
        "if (result.output.size() + count > 16384)",
        "WaitForSingleObject(child.handle, 0)",
        "Sleep(10);",
        "GetExitCodeProcess(child.handle",
    )
    positions = [fragment.find(marker) for marker in expected_order]
    if -1 in positions or positions != sorted(positions):
        raise ValueError("A710_PROBE_EXECUTION_ORDER_INVALID")
    # Check the three destructive/cleanup instructions stay inside only
    # the scoped pinned-child guard, not an unrelated global function.
    cleanup = fragment[fragment.index("~ScopedPinnedProbeTerminator()"):
                       fragment.index("ProbeResult RunPinnedProbe(")]
    for marker in (
        "WaitForSingleObject(process, 0)",
        "TerminateProcess(process, 0xEF)",
        "WaitForSingleObject(process, 5000)",
        "LAB_PINNED_PROBE_TERMINATION_UNCONFIRMED",
    ):
        if marker not in cleanup:
            raise ValueError("A710_CHILD_CLEANUP_GUARD_INCOMPLETE")
    # Not a general C++ parser: reject obvious additional Windows or WFP
    # entrypoints within this single allowed delta region.
    for marker in (
        "FwpmFilterAdd", "FwpmSubLayerAdd", "FwpmTransaction",
        "CreateService", "RegSetValue", "WinHttp", "Set-NetFirewall",
        "system(", "ShellExecute", "LoadLibrary",
    ):
        if marker in fragment:
            raise ValueError("A710_NEW_UNRELATED_SYSTEM_OPERATION")
    return fragment


def audit_repository() -> tuple[str, str, int]:
    old = FIX7.read_bytes()
    if sha256_upper(old) != PINNED_FIX7_SHA256:
        raise ValueError("A710_FIX7_BASELINE_SHA256_MISMATCH")
    new = FIX8.read_bytes()
    fragment = compare_versions(old.decode("utf-8"), new.decode("utf-8"))
    return sha256_upper(old), sha256_upper(new), len(fragment)


def main() -> None:
    original, candidate, fragment_len = audit_repository()
    print("A710_FIX7_UNCHANGED_SHA256=" + original)
    print("A710_FIX8_CANDIDATE_SHA256=" + candidate)
    print("A710_REVIEWED_ONLY_PROBE_CLEANUP_REGION_BYTES=" + str(fragment_len))
    print("A710_NO_UNREVIEWED_WFP_WRITER_CHANGE")
    print("A710_NO_REAL_PROCESS_OR_WFP_EXECUTION")
    print("A710_REAL_WORLD_CLEANUP_VERIFIED=False")
    print("A710_PRODUCTION_AUTHORIZED=False")


if __name__ == "__main__":
    main()
