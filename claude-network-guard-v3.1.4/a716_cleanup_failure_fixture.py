"""A7.16: reproducible WFP-free cleanup-failure injection into exact FIX9 helpers.

This adds test-only Win32 API shims OUTSIDE the byte-exact copied FIX9 helpers.
The full FIX9 WFP writer is neither built nor run.
"""
from __future__ import annotations

from pathlib import Path
import hashlib
import sys
import a715_extract_fix9_windows_fixture as a715

ROOT = Path(__file__).resolve().parent
BASE_GENERATED_SHA256 = "D9224408F8A0E7EADB153327F7DCD2C46B2DB2BC37AE41571DF5DFB9F6FB3CF6"

TERMINATE_HOOK = r"""
BOOL WINAPI HookTerminate(HANDLE process, UINT code) noexcept {
    if (active && active->childPid &&
        (active->fault == Fault::TerminateChild ||
         active->fault == Fault::TerminateAndClose) &&
        GetProcessId(process) == active->childPid &&
        WaitForSingleObject(active->child, 0) == WAIT_TIMEOUT) {
        ++active->terminateInjected;
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE; // Simulated failure; no real call was attempted.
    }
    return ::TerminateProcess(process, code);
}
"""

ADDITIONAL_CASES = r"""
void A716ReclaimExactJob(Observation& state) {
    // Only the fresh, unnamed Job created by this one self-test; NEVER global.
    Require(state.job != nullptr, "A716_OWN_JOB_HANDLE_MISSING");
    Require(::CloseHandle(state.job) != FALSE, "A716_EMERGENCY_JOB_CLOSE_FAILED");
    state.job = nullptr;
}
void A716CloseJobFailure(bool heldPipe) {
    TemporaryDirectory directory;
    Observation state(Fault::CloseJob);
    state.unrelated = StartSelf(L"--a715-control", false);
    state.descendantMarker = testDirectory + L"\\descendant.pid";
    DeleteFileW(state.descendantMarker.c_str());
    const std::wstring command = std::wstring(
        heldPipe ? L"--a715-spawn-held \"" : L"--a715-spawn-detached \"") +
        state.descendantMarker + L"\"";
    bool expectedResult = false;
    try {
        const auto result = RunPinnedProbe(state.self, command.c_str());
        expectedResult = !heldPipe && result.exitCode == 0 && result.output.empty();
    } catch (const std::exception& e) {
        expectedResult = heldPipe &&
            std::string(e.what()).find("probe output pipe lingered after child exit") !=
            std::string::npos;
    }
    Require(expectedResult, "A716_PROBE_RESULT_NOT_AS_EXPECTED");
    Require(state.observationError == 0 && state.configured && state.assigned &&
            state.realResumes == 1 && state.resumeReturn == 1 &&
            state.jobsCreated == 1 && state.jobsClosed == 0 &&
            state.closeJobInjected == 1 && state.job != nullptr,
            "A716_CLOSE_JOB_INJECTION_NOT_EXACT");
    Require(state.child && WaitForSingleObject(state.child, 5000) == WAIT_OBJECT_0,
            "A716_DIRECT_CHILD_NOT_FINISHED");
    Require(state.descendantConfirmed && state.descendant &&
            WaitForSingleObject(state.descendant, 0) == WAIT_TIMEOUT,
            "A716_EXPECTED_LIVE_JOB_DESCENDANT_NOT_PRESENT");
    Require(state.unrelatedOutsideJob && state.unrelated &&
            WaitForSingleObject(state.unrelated, 0) == WAIT_TIMEOUT,
            "A716_UNRELATED_CONTROL_AFFECTED_BEFORE_RECOVERY");

    // Negative observation is complete. Independently recover the *same*
    // test-only Job before reporting a passing safety-controlled test.
    A716ReclaimExactJob(state);
    Require(WaitForSingleObject(state.descendant, 5000) == WAIT_OBJECT_0,
            "A716_JOB_RECOVERY_DID_NOT_TERMINATE_DESCENDANT");
    DWORD exited = 73;
    Require(GetExitCodeProcess(state.descendant, &exited) && exited != 73,
            "A716_DESCENDANT_NATURAL_EXIT_IS_NOT_JOB_RECOVERY");
    Require(WaitForSingleObject(state.unrelated, 0) == WAIT_TIMEOUT,
            "A716_UNRELATED_CONTROL_HARMED_BY_RECOVERY");
    StopOwnedProcess(state.unrelated);
    state.unrelated = nullptr;
    if (heldPipe) {
        std::cout << "A716_EXPECTED_NEGATIVE_ERROR_PATH_JOB_CLOSE_FAILED_DESCENDANT_SURVIVED\n";
    } else {
        std::cout << "A716_EXPECTED_NEGATIVE_SUCCESS_RETURN_JOB_CLOSE_FAILED_DESCENDANT_SURVIVED\n";
    }
    std::cout << "A716_EXACT_TEST_JOB_RECOVERED_CONTROL_PRESERVED\n";
}
void A716TerminationFailure(bool alsoFailJobClose) {
    Observation state(alsoFailJobClose ? Fault::TerminateAndClose : Fault::TerminateChild);
    bool rejected = false;
    try {
        (void)RunPinnedProbe(state.self, L"--a715-oversize");
    } catch (const std::exception& e) {
        rejected = std::string(e.what()).find("output exceeded safety cap") !=
            std::string::npos;
    }
    Require(rejected && state.observationError == 0 && state.assigned &&
            state.realResumes == 1 && state.child && state.jobsCreated == 1 &&
            state.terminateInjected == 1 &&
            state.closeJobInjected == (alsoFailJobClose ? 1 : 0) &&
            state.jobsClosed == (alsoFailJobClose ? 0 : 1),
            "A716_TERMINATE_FAILURE_INJECTION_NOT_EXACT");
    if (alsoFailJobClose) {
        Require(state.job != nullptr &&
                WaitForSingleObject(state.child, 0) == WAIT_TIMEOUT,
                "A716_DOUBLE_FAILURE_WAS_NOT_PRESERVED_FOR_NEGATIVE_ASSERTION");
        A716ReclaimExactJob(state);
        Require(WaitForSingleObject(state.child, 5000) == WAIT_OBJECT_0,
                "A716_DOUBLE_FAILURE_JOB_RECOVERY_FAILED");
        std::cout << "A716_EXPECTED_NEGATIVE_DOUBLE_FAILURE_LEFT_CHILD_RUNNING\n";
    } else {
        Require(state.job == nullptr &&
                WaitForSingleObject(state.child, 5000) == WAIT_OBJECT_0,
                "A716_JOB_CLOSE_DID_NOT_RECOVER_FAILED_TERMINATE");
        std::cout << "A716_TERMINATE_FAILURE_JOB_CLOSE_FALLBACK_CONFIRMED\n";
    }
}
void A716CleanupFailureCases() {
    A716CloseJobFailure(false);
    A716CloseJobFailure(true);
    A716TerminationFailure(false);
    A716TerminationFailure(true);
    std::cout << "A716_FOUR_INJECTION_CASES_VERIFIED=4\n";
    std::cout << "A716_TWO_JOB_CLOSE_NEGATIVE_PATHS_PLUS_DOUBLE_FAILURE_NOT_PRODUCTION_SAFE\n";
    std::cout << "A716_FULL_FIX9_WFP_PROGRAM_NOT_RUN\n";
    std::cout << "A716_PRODUCTION_AUTHORIZED=False\n";
}
"""

# Each match is an exact singleton *outside* the extracted source body.
PATCHES = (
    ('    Require(OwnExe().find(L"CNG-A715-") != std::wstring::npos, "UNIQUE_FIXTURE_NAME_REQUIRED");\n',
     '    Require(OwnExe().find(L"CNG-A716-") != std::wstring::npos, "UNIQUE_FIXTURE_NAME_REQUIRED");\n'),
    ("enum class Fault { None, CreateJob, ConfigureJob, CreateChild, AssignJob, Resume };",
     "enum class Fault { None, CreateJob, ConfigureJob, CreateChild, AssignJob, Resume, "
     "CloseJob, TerminateChild, TerminateAndClose };"),
    ("    int observationError = 0;\n",
     "    int observationError = 0;\n"
     "    int terminateInjected = 0;\n"
     "    int closeJobInjected = 0;\n"),
    ("BOOL WINAPI HookClose(HANDLE handle) noexcept {",
     TERMINATE_HOOK + "\nBOOL WINAPI HookClose(HANDLE handle) noexcept {"),
    ("    if (ownJob) ObserveBeforeJobClose(*active, handle);\n"
     "    const BOOL ok = ::CloseHandle(handle);",
     "    if (ownJob) ObserveBeforeJobClose(*active, handle);\n"
     "    if (ownJob && (active->fault == Fault::CloseJob ||\n"
     "                   active->fault == Fault::TerminateAndClose)) {\n"
     "        ++active->closeJobInjected;\n"
     "        SetLastError(ERROR_ACCESS_DENIED);\n"
     "        return FALSE; // Inject failure BEFORE the actual close.\n"
     "    }\n"
     "    const BOOL ok = ::CloseHandle(handle);"),
    ("#define CloseHandle fixture::HookClose\n",
     "#define CloseHandle fixture::HookClose\n"
     "#define TerminateProcess fixture::HookTerminate\n"),
    ("#undef CloseHandle\n",
     "#undef TerminateProcess\n#undef CloseHandle\n"),
    ("} // namespace fixture\n\nint wmain(int argc, wchar_t** argv) {",
     ADDITIONAL_CASES + "\n} // namespace fixture\n\nint wmain(int argc, wchar_t** argv) {"),
    ("        ParentTests();\n        return 0;\n",
     "        ParentTests();\n        A716CleanupFailureCases();\n        return 0;\n"),
)


def replace_once(text: str, before: str, after: str) -> str:
    if text.count(before) != 1:
        raise ValueError("A716_UNIQUE_PATCH_BOUNDARY_MISSING")
    return text.replace(before, after, 1)


def generate(source: bytes, fixture: bytes) -> str:
    base = a715.generate(source, fixture)
    if a715.sha256(base.encode("utf-8")) != BASE_GENERATED_SHA256:
        raise ValueError("A716_REVIEWED_BASE_HASH_MISMATCH")
    edited = base
    for before, after in PATCHES:
        edited = replace_once(edited, before, after)
    # Exact source helper bytes must remain a single unmodified contiguous slice.
    for piece in a715.extract_sections(source.decode("utf-8")):
        if edited.count(piece) != 1:
            raise ValueError("A716_EXACT_FIX9_HELPER_BYTES_WERE_CHANGED")
    if edited.count("#define TerminateProcess fixture::HookTerminate") != 1 or \
       edited.count("#undef TerminateProcess") != 1:
        raise ValueError("A716_TERMINATE_SHIM_SCOPE_CHANGED")
    if edited.count("int wmain(") != 1 or \
       edited.count("A716_FOUR_INJECTION_CASES_VERIFIED=4") != 1:
        raise ValueError("A716_UNEXPECTED_EXECUTABLE_SCOPE")
    for token in a715.FORBIDDEN:
        if token in edited:
            raise ValueError("A716_FORBIDDEN_WFP_OR_DYNAMIC_API_" + token)
    return edited


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python -B a716_cleanup_failure_fixture.py FRESH_CPP_OUTPUT")
    output = Path(sys.argv[1])
    if output.suffix.lower() != ".cpp" or output.is_symlink():
        raise SystemExit("A716_FRESH_CPP_OUTPUT_REQUIRED")
    rendered = generate(a715.SOURCE.read_bytes(), a715.FIXTURE.read_bytes())
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(rendered)
    print("A716_ORIGINAL_FIX9_SHA256=" + a715.SOURCE_SHA256)
    print("A716_PINNED_A715_GENERATED_SHA256=" + BASE_GENERATED_SHA256)
    print("A716_GENERATED_SHA256=" + hashlib.sha256(rendered.encode("utf-8")).hexdigest().upper())
    print("A716_EXACT_ORIGINAL_FIX9_HELPERS_UNMODIFIED_WITH_TEST_ONLY_WIN32_SHIMS")
    print("A716_PRODUCTION_AUTHORIZED=False")


if __name__ == "__main__":
    main()
