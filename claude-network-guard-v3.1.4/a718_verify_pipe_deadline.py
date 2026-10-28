"""A7.18: source-pinned comparison of FIX10 and FIX11 at a late pipe return.

Only a reviewed WFP-free, self-process Windows fixture is generated. The one
delayed PeekNamedPipe is a TEST-SIDE injected delay (Sleep 8250), NOT evidence
of a real Windows PeekNamedPipe call blocking for that duration.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys

import a716_extract_cleanup_fixture as a716

ROOT = Path(__file__).resolve().parent
FIX11 = ROOT / "wfp_lab" / "CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp"
FIX11_SHA256 = "FC56C2F6D2D28B001615EAF2375ABD5C8A5395D31968D6EFE0C68789309E6596"
OLD_TITLE = "// Claude Network Guard v3.1.4 - FIX10 strict condition-value readback, COMPILE ONLY, NOT RUN."
NEW_TITLE = "// Claude Network Guard v3.1.4 - FIX11 post-I/O deadline success gate, COMPILE ONLY, NOT RUN."
EXIT_LINE = "        if (!GetExitCodeProcess(child.handle, &result.exitCode))"
POST_GATE = """        // FIX11: post-I/O completion gate; NOT an absolute wall-clock timeout.
        // A synchronous PeekNamedPipe/ReadFile may outlast the earlier loop check.
        // Refuse a late success after the pipe and child both became ready.
        if (GetTickCount64() - started >= kProbeTimeoutMs)
            throw std::runtime_error(
                "LAB_ONLY: pinned probe deadline exceeded after pipe I/O; scoped cleanup required");
"""
HOOK_PEEK = """BOOL WINAPI HookPeek(HANDLE pipe, LPVOID buffer, DWORD size,
                     LPDWORD read, LPDWORD available, LPDWORD left) {
    if (active && active->delayOnePeek && !active->onePeekWasDelayed) {
        active->onePeekWasDelayed = true;
        // Synthetic delay only; there is NO claim this API really blocked.
        Sleep(8250);
    }
    return ::PeekNamedPipe(pipe, buffer, size, read, available, left);
}
"""
LATE_CASE = """void PostIoLateCase() {
    Observation state;
    state.delayOnePeek = true;
    const ULONGLONG began = GetTickCount64();
    bool returned = false;
    bool rejected = false;
    try {
        const ProbeResult result = RunPinnedProbe(state.self, L"--a716-nonzero");
        returned = result.exitCode == 7 && result.output.empty();
    } catch (const std::exception& err) {
        rejected = std::string(err.what()).find(
            "pinned probe deadline exceeded after pipe I/O") != std::string::npos;
    }
    const ULONGLONG elapsed = GetTickCount64() - began;
    Require(state.onePeekWasDelayed && elapsed >= kProbeTimeoutMs,
            "A718_DELAY_INJECTION_NOT_OBSERVED");
    Require(kExpectPostIoGate ? (rejected && !returned) : (returned && !rejected),
            "A718_EXPECTED_POST_IO_RETURN_GATE_DIFFERENCE_ABSENT");
    ValidateLifecycle(state);
    std::cout << (kExpectPostIoGate ?
        "A718_FIX11_REFUSED_LATE_SUCCESS" :
        "A718_FIX10_RETURNED_SUCCESS_AFTER_8000MS") << "\\n" << std::flush;
    Passed(kExpectPostIoGate ? "FIX11_POST_IO_DEADLINE_REJECTED" :
                               "FIX10_POST_IO_DEADLINE_RETURN_COUNTEREXAMPLE");
}
"""


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def replace_one(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise ValueError("A718_EXTRACTION_OR_TEMPLATE_BOUNDARY_NOT_UNIQUE")
    return text.replace(old, new, 1)


def verify_sources(fix10: bytes, fix11: bytes) -> None:
    if digest(fix10) != a716.SOURCES["fix10"][1]:
        raise ValueError("A718_FIX10_SOURCE_HASH_CHANGED")
    if digest(fix11) != FIX11_SHA256:
        raise ValueError("A718_FIX11_SOURCE_HASH_CHANGED")
    expected = fix10.decode("utf-8")
    expected = replace_one(expected, OLD_TITLE, NEW_TITLE)
    expected = replace_one(expected, EXIT_LINE, POST_GATE + EXIT_LINE)
    if fix11.decode("utf-8") != expected:
        raise ValueError("A718_FIX11_BEYOND_POST_IO_GATE_SCOPE")
    if "constexpr DWORD kProbeTimeoutMs = 8000;" not in expected:
        raise ValueError("A718_ORIGINAL_TIMEOUT_CHANGED")


def generate(variant: str, fix10: bytes, fix11: bytes, template: bytes) -> str:
    if variant not in ("fix10", "fix11"):
        raise ValueError("A718_ONLY_FIX10_OR_FIX11")
    verify_sources(fix10, fix11)
    base = a716.generate("fix10", fix10, template)
    if variant == "fix11":
        previous = "\n\n".join(a716.extract_sections(fix10.decode("utf-8")))
        current = "\n\n".join(a716.extract_sections(fix11.decode("utf-8")))
        base = replace_one(base, previous, current)
    base = ("constexpr bool kExpectPostIoGate = " +
            ("true" if variant == "fix11" else "false") + ";\n" + base)
    base = replace_one(
        base, "    bool protectedJob = false;",
        "    bool protectedJob = false;\n    bool delayOnePeek = false;\n    bool onePeekWasDelayed = false;",
    )
    base = replace_one(base,
        "} // namespace fixture\n\n#define CreateJobObjectW",
        HOOK_PEEK + "} // namespace fixture\n\n#define CreateJobObjectW")
    base = replace_one(base,
        "#define TerminateProcess fixture::HookTerminate\n",
        "#define TerminateProcess fixture::HookTerminate\n"
        "#define PeekNamedPipe fixture::HookPeek\n")
    base = replace_one(base,
        "// A716_INSERT_EXACT_HELPERS\n#undef TerminateProcess",
        "// A716_INSERT_EXACT_HELPERS\n#undef PeekNamedPipe\n#undef TerminateProcess")
    base = replace_one(base, "void ParentTests() {", LATE_CASE + "void ParentTests() {")
    base = replace_one(base,
        '    Require(completed == 19, "EXPECTED_19_CASES");',
        '    PostIoLateCase();\n    Require(completed == 20, "EXPECTED_20_CASES");')
    base = replace_one(base,
        'std::cout << "A716_HELPER_VARIANT=" << (kExpectCleanupFix ? "FIX10" : "FIX9")',
        'std::cout << "A718_HELPER_VARIANT=" << (kExpectPostIoGate ? "FIX11" : "FIX10")')
    base = replace_one(base,
        '"A716_HELPER_CASES_PASSED=19\\n"',
        '"A718_HELPER_CASES_PASSED=20\\n"')
    base = replace_one(base,
        '"A716_PINNED_HELPERS_ONLY_FULL_PROGRAM_NOT_RUN\\n"',
        '"A718_PINNED_HELPERS_ONLY_FULL_PROGRAM_NOT_RUN\\n"')
    # All reviewed Win32 handle wrappers remain; Peek is the sole extra hook.
    if base.count("#define PeekNamedPipe fixture::HookPeek") != 1 or \
            base.count("#undef PeekNamedPipe") != 1 or \
            base.count("Sleep(8250)") != 1:
        raise ValueError("A718_PEEK_TEST_WRAPPER_SCOPE_CHANGED")
    for prohibited in a716.FORBIDDEN:
        if prohibited in base:
            raise ValueError("A718_FORBIDDEN_WFP_OR_NETWORK_SCOPE_" + prohibited)
    if base.count("DuplicateHandle(") != 2 or base.count("CreateProcessW(") != 3:
        raise ValueError("A718_UNREVIEWED_PROCESS_OR_HANDLE_SITE")
    if base.count("RunPinnedProbe(state.self, L\"--a716-nonzero\")") != 1:
        raise ValueError("A718_LATE_CASE_NOT_UNIQUE")
    return base


def main() -> None:
    if len(sys.argv) == 2 and sys.argv[1] == "--audit":
        fix10, fix11 = (a716.SOURCES["fix10"][0].read_bytes(), FIX11.read_bytes())
        verify_sources(fix10, fix11)
        for variant in ("fix10", "fix11"):
            generated = generate(variant, fix10, fix11, a716.FIXTURE.read_bytes())
            print("A718_" + variant.upper() + "_GENERATED_SHA256=" +
                  digest(generated.encode("utf-8")))
        print("A718_VERBATIM_HELPERS_PINNED_AND_POST_IO_DELTA_EXACT")
        print("A718_TEST_DELAY_INJECTION_NOT_REAL_PEEKNAMEDPIPE_BLOCK_PROOF")
        print("A718_PRODUCTION_AUTHORIZED=False")
        return
    if len(sys.argv) != 3 or sys.argv[1] not in ("fix10", "fix11"):
        raise SystemExit("Usage: a718_verify_pipe_deadline.py fix10|fix11 FRESH_OUTPUT_CPP")
    output = Path(sys.argv[2])
    if output.suffix.lower() != ".cpp" or output.is_symlink():
        raise SystemExit("A718_FRESH_CPP_OUTPUT_ONLY")
    generated = generate(
        sys.argv[1], a716.SOURCES["fix10"][0].read_bytes(),
        FIX11.read_bytes(), a716.FIXTURE.read_bytes())
    with output.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(generated)
    print("A718_VARIANT=" + sys.argv[1].upper())
    print("A718_GENERATED_SHA256=" + digest(generated.encode("utf-8")))
    print("A718_WFP_FREE_INJECTED_DELAY_ONLY")
    print("A718_PRODUCTION_AUTHORIZED=False")


if __name__ == "__main__":
    main()
