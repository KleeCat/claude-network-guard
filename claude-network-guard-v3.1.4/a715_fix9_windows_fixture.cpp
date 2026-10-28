// A7.15 disposable self-fixture: real Win32 lifecycle, no network or WFP APIs.
// Exact FIX9 helpers are inserted unchanged; wrappers observe/inject API returns.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <algorithm>
#include <cwchar>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fixture {
enum class Fault { None, CreateJob, ConfigureJob, CreateChild, AssignJob, Resume };
void Require(bool yes, const char* message) {
    if (!yes) throw std::runtime_error(message);
}
std::wstring OwnExe() {
    std::vector<wchar_t> buffer(32768, L'\0');
    const DWORD n = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    Require(n > 0 && n < buffer.size(), "SELF_EXE_PATH_UNAVAILABLE");
    return std::wstring(buffer.data(), n);
}
DWORD MarkerPid(const std::wstring& path) noexcept {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return 0;
    char buffer[16]{};
    DWORD read = 0;
    const BOOL ok = ReadFile(file, buffer, sizeof(buffer) - 1, &read, nullptr);
    CloseHandle(file);
    if (!ok || !read || read > 10) return 0;
    for (DWORD i = 0; i < read; ++i)
        if (buffer[i] < '0' || buffer[i] > '9') return 0;
    return static_cast<DWORD>(std::strtoul(buffer, nullptr, 10));
}
bool WriteMarker(const wchar_t* path) {
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const std::string pid = std::to_string(GetCurrentProcessId());
    DWORD written = 0;
    const BOOL ok = WriteFile(file, pid.data(), static_cast<DWORD>(pid.size()), &written, nullptr);
    const BOOL closed = CloseHandle(file);
    return ok && closed && written == pid.size();
}
void StopOwnedProcess(HANDLE process) noexcept {
    if (!process) return;
    if (WaitForSingleObject(process, 0) == WAIT_TIMEOUT) {
        // Only handles returned by this fixture's own CreateProcess calls.
        TerminateProcess(process, 0xED);
        WaitForSingleObject(process, 5000);
    }
    CloseHandle(process);
}
struct Observation;
Observation* active = nullptr;
struct Observation {
    Fault fault;
    std::wstring self;
    std::wstring descendantMarker;
    HANDLE job = nullptr;
    HANDLE child = nullptr; // Duplicate of the exact returned PROCESS handle, never Job.
    HANDLE descendant = nullptr; // Read-only handle acquired before Job close.
    HANDLE unrelated = nullptr;
    DWORD childPid = 0;
    DWORD resumeReturn = static_cast<DWORD>(-1);
    int createAttempts = 0;
    int childrenCreated = 0;
    int jobsCreated = 0;
    int jobsClosed = 0;
    int assignCalls = 0;
    int resumeCalls = 0;
    int realResumes = 0;
    int observationError = 0;
    bool configured = false;
    bool assigned = false;
    bool descendantConfirmed = false;
    bool unrelatedOutsideJob = false;
    bool sawSuspendedCreate = false;
    explicit Observation(Fault f = Fault::None) : fault(f), self(OwnExe()) {
        Require(active == nullptr, "OBSERVATION_OVERLAP");
        active = this;
    }
    ~Observation() {
        // Test assertions run BEFORE this independent emergency cleanup.
        active = nullptr;
        if (job) CloseHandle(job);
        StopOwnedProcess(child);
        if (descendant) CloseHandle(descendant);
        StopOwnedProcess(unrelated);
    }
};
void ObserveBeforeJobClose(Observation& state, HANDLE job) noexcept {
    if (state.unrelated) {
        BOOL member = TRUE;
        state.unrelatedOutsideJob = IsProcessInJob(state.unrelated, job, &member) &&
            !member && WaitForSingleObject(state.unrelated, 0) == WAIT_TIMEOUT;
    }
    if (state.descendantMarker.empty()) return;
    const DWORD pid = MarkerPid(state.descendantMarker);
    if (!pid || pid == GetCurrentProcessId() || pid == state.childPid) {
        state.observationError = 10;
        return;
    }
    HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) { state.observationError = 11; return; }
    wchar_t image[32768]{};
    DWORD size = static_cast<DWORD>(sizeof(image) / sizeof(image[0]));
    BOOL member = FALSE;
    const bool confirmed = QueryFullProcessImageNameW(process, 0, image, &size) &&
        _wcsicmp(image, state.self.c_str()) == 0 &&
        IsProcessInJob(process, job, &member) && member &&
        WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
    if (!confirmed) {
        state.observationError = 12;
        CloseHandle(process);
        return;
    }
    state.descendant = process;
    state.descendantConfirmed = true;
}
HANDLE WINAPI HookCreateJob(LPSECURITY_ATTRIBUTES attributes, LPCWSTR name) {
    if (!active || attributes || name) { SetLastError(ERROR_ACCESS_DENIED); return nullptr; }
    if (active->fault == Fault::CreateJob) { SetLastError(ERROR_ACCESS_DENIED); return nullptr; }
    HANDLE job = ::CreateJobObjectW(attributes, name);
    if (job) {
        active->job = job;
        ++active->jobsCreated;
        DWORD flags = 0;
        if (!GetHandleInformation(job, &flags) || (flags & HANDLE_FLAG_INHERIT))
            active->observationError = 20;
    }
    return job;
}
BOOL WINAPI HookConfigureJob(HANDLE job, JOBOBJECTINFOCLASS kind, LPVOID info, DWORD length) {
    if (active->fault == Fault::ConfigureJob) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
    const BOOL ok = ::SetInformationJobObject(job, kind, info, length);
    if (ok) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION actual{};
        active->configured = QueryInformationJobObject(job, JobObjectExtendedLimitInformation,
            &actual, sizeof(actual), nullptr) &&
            actual.BasicLimitInformation.LimitFlags == JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    }
    return ok;
}
BOOL WINAPI HookCreateChild(LPCWSTR image, LPWSTR command, LPSECURITY_ATTRIBUTES processAttributes,
    LPSECURITY_ATTRIBUTES threadAttributes, BOOL inherit, DWORD flags, LPVOID environment,
    LPCWSTR directory, LPSTARTUPINFOW startup, LPPROCESS_INFORMATION result) {
    ++active->createAttempts;
    if (!image || _wcsicmp(image, active->self.c_str()) != 0 ||
        flags != (CREATE_SUSPENDED | CREATE_NO_WINDOW)) {
        active->observationError = 21;
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    active->sawSuspendedCreate = true;
    if (active->fault == Fault::CreateChild) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
    const BOOL ok = ::CreateProcessW(image, command, processAttributes, threadAttributes,
        inherit, flags, environment, directory, startup, result);
    if (ok) {
        ++active->childrenCreated;
        active->childPid = result->dwProcessId;
        if (!DuplicateHandle(GetCurrentProcess(), result->hProcess, GetCurrentProcess(),
                             &active->child, 0, FALSE, DUPLICATE_SAME_ACCESS))
            active->observationError = 22;
    }
    return ok;
}
BOOL WINAPI HookAssign(HANDLE job, HANDLE process) {
    ++active->assignCalls;
    if (active->fault == Fault::AssignJob) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
    const BOOL ok = ::AssignProcessToJobObject(job, process);
    if (ok) {
        BOOL member = FALSE;
        active->assigned = IsProcessInJob(process, job, &member) && member;
    }
    return ok;
}
DWORD WINAPI HookResume(HANDLE thread) {
    ++active->resumeCalls;
    if (!active->assigned) active->observationError = 23;
    if (active->fault == Fault::Resume) { SetLastError(ERROR_ACCESS_DENIED); return static_cast<DWORD>(-1); }
    ++active->realResumes;
    active->resumeReturn = ::ResumeThread(thread);
    return active->resumeReturn;
}
BOOL WINAPI HookClose(HANDLE handle) noexcept {
    const bool ownJob = active && handle == active->job;
    // Must not throw from the candidate destructor or retain another Job handle.
    if (ownJob) ObserveBeforeJobClose(*active, handle);
    const BOOL ok = ::CloseHandle(handle);
    if (ownJob && ok) { ++active->jobsClosed; active->job = nullptr; }
    return ok;
}
} // namespace fixture

#define CreateJobObjectW fixture::HookCreateJob
#define SetInformationJobObject fixture::HookConfigureJob
#define CreateProcessW fixture::HookCreateChild
#define AssignProcessToJobObject fixture::HookAssign
#define ResumeThread fixture::HookResume
#define CloseHandle fixture::HookClose
// A715_INSERT_EXACT_FIX9_HELPERS
#undef CloseHandle
#undef ResumeThread
#undef AssignProcessToJobObject
#undef CreateProcessW
#undef SetInformationJobObject
#undef CreateJobObjectW

namespace fixture {
int completed = 0;
std::wstring testDirectory;
struct TemporaryDirectory {
    TemporaryDirectory() {
        wchar_t temp[MAX_PATH + 2]{};
        const DWORD n = GetTempPathW(MAX_PATH, temp);
        Require(n > 0 && n < MAX_PATH, "TEMP_PATH_UNAVAILABLE");
        testDirectory = std::wstring(temp) + L"CNG-A715-" + std::to_wstring(GetCurrentProcessId()) +
            L"-" + std::to_wstring(GetTickCount64());
        Require(CreateDirectoryW(testDirectory.c_str(), nullptr) != FALSE, "FRESH_TEST_DIRECTORY_REQUIRED");
    }
    ~TemporaryDirectory() {
        DeleteFileW((testDirectory + L"\\descendant.pid").c_str());
        DeleteFileW((testDirectory + L"\\entered.pid").c_str());
        RemoveDirectoryW(testDirectory.c_str());
    }
};
bool WriteStdout(const std::string& text) {
    DWORD written = 0;
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text.data(),
        static_cast<DWORD>(text.size()), &written, nullptr) && written == text.size();
}
HANDLE StartSelf(const std::wstring& arguments, bool inheritOutput) {
    const std::wstring self = OwnExe();
    std::wstring command = L"\"" + self + L"\" " + arguments;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    if (inheritOutput) {
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    }
    PROCESS_INFORMATION result{};
    Require(::CreateProcessW(self.c_str(), command.data(), nullptr, nullptr,
        inheritOutput ? TRUE : FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &result) != FALSE,
        "START_OWN_SYNTHETIC_PROCESS_FAILED");
    CloseHandle(result.hThread);
    return result.hProcess;
}
void Passed(const char* label) {
    ++completed;
    std::cout << "A715_CASE_PASSED " << label << "\n" << std::flush;
}
void ValidateLifecycle(const Observation& state) {
    Require(state.observationError == 0, "INDEPENDENT_OBSERVATION_FAILED");
    Require(state.jobsCreated == 1 && state.jobsClosed == 1 && !state.job, "JOB_NOT_CLOSED_BY_CANDIDATE");
    Require(state.configured && state.assigned && state.sawSuspendedCreate, "JOB_CONFIG_OR_MEMBERSHIP_NOT_CONFIRMED");
    Require(state.createAttempts == 1 && state.childrenCreated == 1, "EXACT_CHILD_NOT_CONFIRMED");
    Require(state.assignCalls == 1 && state.resumeCalls == 1 && state.realResumes == 1 &&
            state.resumeReturn == 1, "ASSIGN_THEN_REAL_RESUME_NOT_CONFIRMED");
    Require(state.child && WaitForSingleObject(state.child, 5000) == WAIT_OBJECT_0,
            "DIRECT_CHILD_NOT_TERMINATED");
}
void OutputCase(const wchar_t* mode, DWORD exitCode, const std::string& output, const char* label) {
    Observation state;
    const auto result = RunPinnedProbe(state.self, mode);
    Require(result.exitCode == exitCode && result.output == output, "OUTPUT_OR_EXIT_CODE_DIFFERS");
    ValidateLifecycle(state);
    Passed(label);
}
void ErrorCase(const wchar_t* mode, const char* error, const char* label) {
    Observation state;
    bool rejected = false;
    try { (void)RunPinnedProbe(state.self, mode); }
    catch (const std::exception& e) { rejected = std::string(e.what()).find(error) != std::string::npos; }
    Require(rejected, "EXPECTED_ERROR_NOT_REPORTED");
    ValidateLifecycle(state);
    Passed(label);
}
void DescendantCase(bool keepOutput) {
    Observation state;
    state.unrelated = StartSelf(L"--a715-control", false);
    state.descendantMarker = testDirectory + L"\\descendant.pid";
    DeleteFileW(state.descendantMarker.c_str());
    const std::wstring mode = std::wstring(keepOutput ? L"--a715-spawn-held \"" : L"--a715-spawn-detached \"") +
        state.descendantMarker + L"\"";
    bool expected = false;
    try {
        const auto result = RunPinnedProbe(state.self, mode.c_str());
        expected = !keepOutput && result.exitCode == 0 && result.output.empty();
    } catch (const std::exception& e) {
        expected = keepOutput && std::string(e.what()).find("probe output pipe lingered after child exit") != std::string::npos;
    }
    Require(expected, "DESCENDANT_CASE_RESULT_DIFFERS");
    ValidateLifecycle(state);
    Require(state.descendantConfirmed && state.descendant, "DESCENDANT_NOT_OBSERVED_ALIVE_IN_EXACT_JOB");
    Require(WaitForSingleObject(state.descendant, 5000) == WAIT_OBJECT_0, "JOB_DESCENDANT_DID_NOT_TERMINATE");
    DWORD exitCode = 73;
    Require(GetExitCodeProcess(state.descendant, &exitCode) && exitCode != 73, "DESCENDANT_EXITED_NATURALLY_NOT_BY_JOB");
    Require(state.unrelatedOutsideJob && WaitForSingleObject(state.unrelated, 0) == WAIT_TIMEOUT,
            "UNRELATED_CONTROL_WAS_AFFECTED");
    DeleteFileW(state.descendantMarker.c_str());
    // Stop this exact control only AFTER its preservation has been independently checked.
    Require(TerminateProcess(state.unrelated, 0xEC) != FALSE, "CONTROL_FINAL_TERMINATION_FAILED");
    Require(WaitForSingleObject(state.unrelated, 5000) == WAIT_OBJECT_0, "CONTROL_FINAL_EXIT_UNCONFIRMED");
    Require(CloseHandle(state.unrelated) != FALSE, "CONTROL_HANDLE_CLOSE_FAILED");
    state.unrelated = nullptr;
    Passed(keepOutput ? "PIPE_LINGER_DESCENDANT_KILLED_CONTROL_PRESERVED" :
                        "SUCCESS_RETURN_DESCENDANT_KILLED_CONTROL_PRESERVED");
}
void FailureCase(Fault fault, const char* error, const char* label) {
    Observation state(fault);
    const std::wstring marker = testDirectory + L"\\entered.pid";
    DeleteFileW(marker.c_str());
    const std::wstring mode = L"--a715-mark-entry \"" + marker + L"\"";
    bool rejected = false;
    try { (void)RunPinnedProbe(state.self, mode.c_str()); }
    catch (const std::exception& e) { rejected = std::string(e.what()).find(error) != std::string::npos; }
    Require(rejected && state.observationError == 0, "INJECTED_FAILURE_NOT_REJECTED");
    Require(state.realResumes == 0 && GetFileAttributesW(marker.c_str()) == INVALID_FILE_ATTRIBUTES &&
            GetLastError() == ERROR_FILE_NOT_FOUND, "FAILED_SETUP_RAN_CHILD_BODY");
    Require(state.job == nullptr && state.jobsClosed == state.jobsCreated, "FAILED_SETUP_LEFT_JOB_OPEN");
    if (fault == Fault::CreateJob || fault == Fault::ConfigureJob) {
        Require(state.createAttempts == 0 && !state.child, "EARLY_FAILURE_CREATED_CHILD");
    } else if (fault == Fault::CreateChild) {
        Require(state.createAttempts == 1 && state.childrenCreated == 0 && !state.child,
                "CREATE_FAILURE_PRODUCED_CHILD");
    } else {
        Require(state.sawSuspendedCreate && state.childrenCreated == 1 && state.child &&
                WaitForSingleObject(state.child, 5000) == WAIT_OBJECT_0,
                "FAILED_SETUP_LEFT_SUSPENDED_CHILD");
        Require(state.assignCalls == 1, "ASSIGN_PATH_NOT_REACHED");
        Require(state.resumeCalls == (fault == Fault::Resume ? 1 : 0), "UNEXPECTED_RESUME_ATTEMPT");
        Require(state.assigned == (fault == Fault::Resume), "FAILED_SETUP_JOB_MEMBERSHIP_DIFFERS");
    }
    Passed(label);
}
void ParentTests() {
    TemporaryDirectory directory;
    Require(OwnExe().find(L"CNG-A715-") != std::wstring::npos, "UNIQUE_FIXTURE_NAME_REQUIRED");
    Require(kProbeTimeoutMs == 8000, "ORIGINAL_FIX9_DEADLINE_CHANGED");
    OutputCase(L"--a715-normal", 0, "A715-OK\n", "NORMAL_OUTPUT");
    OutputCase(L"--a715-burst", 0, std::string(12000, 'B'), "BURST_OUTPUT_DRAINED");
    OutputCase(L"--a715-cap", 0, std::string(16384, 'C'), "EXACT_OUTPUT_CAP_ACCEPTED");
    OutputCase(L"--a715-nonzero", 7, "", "NONZERO_EXIT_PRESERVED");
    ErrorCase(L"--a715-oversize", "output exceeded safety cap", "OVERSIZE_REJECTED_CHILD_STOPPED");
    ErrorCase(L"--a715-hang", "deadline exceeded", "TIMEOUT_REJECTED_CHILD_STOPPED");
    DescendantCase(true);
    DescendantCase(false);
    FailureCase(Fault::CreateJob, "CreateJobObjectW pinned lab job failed", "CREATE_JOB_FAILURE_NO_CHILD");
    FailureCase(Fault::ConfigureJob, "SetInformationJobObject kill-on-close failed", "CONFIGURE_JOB_FAILURE_NO_CHILD");
    FailureCase(Fault::CreateChild, "CreateProcessW suspended pinned probe failed", "CREATE_CHILD_FAILURE_JOB_CLOSED");
    FailureCase(Fault::AssignJob, "AssignProcessToJobObject pinned probe failed", "ASSIGN_FAILURE_NEVER_RESUMED_CHILD_STOPPED");
    FailureCase(Fault::Resume, "ResumeThread pinned probe failed", "RESUME_FAILURE_NEVER_RAN_CHILD_STOPPED");
    Require(completed == 13, "EXPECTED_13_CASES");
    std::cout << "A715_REAL_FIX9_HELPER_CASES_PASSED=13\n";
    std::cout << "A715_SOURCE_FIX9_UNCHANGED_FULL_PROGRAM_NOT_RUN\n";
    std::cout << "A715_PRODUCTION_AUTHORIZED=False\n";
}
int SpawnDescendant(bool keepOutput, const wchar_t* marker) {
    const std::wstring arguments = std::wstring(keepOutput ? L"--a715-hold \"" : L"--a715-detach \"") + marker + L"\"";
    HANDLE child = StartSelf(arguments, keepOutput);
    const ULONGLONG started = GetTickCount64();
    while (!MarkerPid(marker) && GetTickCount64() - started < 3000) Sleep(10);
    const bool ready = MarkerPid(marker) != 0;
    if (!ready) { StopOwnedProcess(child); return 14; }
    CloseHandle(child);
    return 0;
}
} // namespace fixture

int wmain(int argc, wchar_t** argv) {
    using namespace fixture;
    try {
        if (argc == 2) {
            if (wcscmp(argv[1], L"--a715-normal") == 0) return WriteStdout("A715-OK\n") ? 0 : 5;
            if (wcscmp(argv[1], L"--a715-burst") == 0) return WriteStdout(std::string(12000, 'B')) ? 0 : 5;
            if (wcscmp(argv[1], L"--a715-cap") == 0) return WriteStdout(std::string(16384, 'C')) ? 0 : 5;
            if (wcscmp(argv[1], L"--a715-nonzero") == 0) return 7;
            if (wcscmp(argv[1], L"--a715-oversize") == 0) {
                (void)WriteStdout(std::string(32768, 'X')); Sleep(60000); return 73;
            }
            if (wcscmp(argv[1], L"--a715-hang") == 0 || wcscmp(argv[1], L"--a715-control") == 0) {
                Sleep(60000); return 73;
            }
        }
        if (argc == 3) {
            if (wcscmp(argv[1], L"--a715-spawn-held") == 0) return SpawnDescendant(true, argv[2]);
            if (wcscmp(argv[1], L"--a715-spawn-detached") == 0) return SpawnDescendant(false, argv[2]);
            if (wcscmp(argv[1], L"--a715-mark-entry") == 0) return WriteMarker(argv[2]) ? 0 : 5;
            if (wcscmp(argv[1], L"--a715-hold") == 0 || wcscmp(argv[1], L"--a715-detach") == 0) {
                if (!WriteMarker(argv[2])) return 5;
                Sleep(60000); return 73;
            }
        }
        Require(argc == 1, "UNRECOGNIZED_TEST_MODE");
        ParentTests();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "A715_TEST_FAILED " << e.what() << "\n";
        return 3;
    }
}
