"""A7.12 ephemeral GitHub Windows fixture. Real FIX8 source is SHA-pinned.

Runs a single synthetic inherited pipe writer descendant, all processes are
copies of the test EXE. Never runs or links the original FIX8 WFP executable.
"""
from __future__ import annotations
import hashlib
from pathlib import Path
import sys

import a711_extract_fix8_windows_fixture as base

ROOT = Path(__file__).resolve().parent
TEMPLATE = ROOT / "a712_inherited_pipe_writer_windows_fixture.cpp"
ALLOWED_CHILD_START = "CreateProcessW(self.c_str(), command.data()"
ALLOWED_PRIMARY_START = "CreateProcessW(path.c_str(), commandLine.data()"
EXPECTED_FIX8_HASH = base.EXPECTED_SHA256

def reviewed_source(source: bytes, fixture: str) -> str:
    text = base.generate(source, fixture)
    required = (
        'const std::wstring self = OwnExe();',
        ALLOWED_CHILD_START,
        ALLOWED_PRIMARY_START,
        '--fixture-spawn-inherited-writer',
        '--fixture-hold-inherited-writer',
        'startup.dwFlags = STARTF_USESTDHANDLES;',
        'startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);',
        'TRUE,',
        'Sleep(5500);',
        'const DWORD aliveAtDeadline = WaitForSingleObject(grandchild, 0);',
        'const DWORD naturalExit = WaitForSingleObject(grandchild, 4000);',
        'INHERITED_WRITER_MUST_NOT_REPORT_SUCCESS',
        'FIX8_CANNOT_CLEAN_A_DESCENDANT_WITH_DIRECT_CHILD_HANDLE',
    )
    for marker in required:
        if marker not in text:
            raise ValueError("A712_FIXTURE_SAFETY_CONTRACT_MISSING_" + marker)
    if text.count("CreateProcessW(") != 2:
        raise ValueError("A712_ONLY_OWN_FIXTURE_MAY_BE_SPAWNED")
    for forbidden in (
        "Fwpm", "FWPM_", "FWP_ACTION_", "FWP_CONDITION_", "WinHttp",
        "RegSetValue", "ShellExecute", "system(", "taskkill",
        "TerminateJobObject", "CREATE_BREAKAWAY_FROM_JOB",
    ):
        if forbidden in text:
            raise ValueError("A712_UNEXPECTED_SYSTEM_API_" + forbidden)
    return text

def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("A712_USAGE_EXPECTS_ONE_OUTPUT_CPP")
    output = Path(sys.argv[1]).resolve()
    if output.suffix.lower() != ".cpp" or output.is_symlink() or output.exists():
        raise SystemExit("A712_REFUSE_UNSAFE_OR_EXISTING_OUTPUT")
    rendered = reviewed_source(base.SOURCE.read_bytes(),
                               TEMPLATE.read_text(encoding="utf-8"))
    output.write_text(rendered, encoding="utf-8")
    print("A712_PINNED_UNMODIFIED_FIX8_HASH=" + EXPECTED_FIX8_HASH)
    print("A712_GENERATED_WINDOWS_ONLY_SELF_SPAWNING_NO_WFP_FIXTURE")
    print("A712_GENERATED_SHA256=" +
          hashlib.sha256(rendered.encode("utf-8")).hexdigest().upper())
    print("A712_ORIGINAL_FIX8_WFP_EXE_NEVER_LINKED_OR_RUN")

if __name__ == "__main__":
    main()
