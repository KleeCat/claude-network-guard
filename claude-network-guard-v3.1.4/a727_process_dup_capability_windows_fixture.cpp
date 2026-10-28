// CNG v3.1.4 A.7.27: WFP-FREE self-only Windows PROCESS_DUP_HANDLE rights.
 // Tests one OWN suspended test child inside an OWN kill-on-close Job.
 // No named pipe, no network, no WFP writer and no production authentication.
 // A non-dup process handle fails DuplicateHandle, but the exact child may
 // still be opened anew with PROCESS_DUP_HANDLE under its default process DACL.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <array>
#include <cwchar>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#pragma comment(lib, "Advapi32.lib")

namespace fixture {
constexpr DWORD kReducedProcess = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
constexpr DWORD kFullDupQuery = PROCESS_DUP_HANDLE |
    PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
constexpr DWORD kCleanupDeadlineMs = 5000;
constexpr DWORD kSourceEventAccess = SYNCHRONIZE;
void Require(bool good, const char* reason) {
    if (!good) throw std::runtime_error(reason);
}
struct Handle {
    HANDLE raw = nullptr;
    explicit Handle(HANDLE h = nullptr) noexcept : raw(h) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    bool Valid() const noexcept {
        return raw && raw != INVALID_HANDLE_VALUE;
    }
    HANDLE Get() const noexcept { return raw; }
    bool Close() noexcept {
        const bool good = !Valid() || CloseHandle(raw) != FALSE;
        raw = nullptr;
        return good;
    }
    void Reset(HANDLE h) noexcept { (void)Close(); raw = h; }
    ~Handle() noexcept { (void)Close(); }
};
std::wstring OnlyOwnExe() {
    std::array<wchar_t, 32768> buffer{};
    const DWORD count = GetModuleFileNameW(nullptr, buffer.data(),
                                            static_cast<DWORD>(buffer.size()));
    Require(count > 0 && count < buffer.size(),
            "A727_SELF_EXECUTABLE_NOT_FOUND");
    std::wstring exe(buffer.data(), count);
    const size_t nameAt = exe.find_last_of(L"\\/");
    const std::wstring leaf = exe.substr(
        nameAt == std::wstring::npos ? 0 : nameAt + 1);
    Require(leaf == L"CNG-A727-cap.exe",
            "A727_ONLY_PINNED_DISPOSABLE_SELF_EXE_ALLOWED");
    return exe;
}
TOKEN_STATISTICS TokenStats(HANDLE proc) {
    HANDLE raw = nullptr;
    Require(OpenProcessToken(proc, TOKEN_QUERY, &raw) != FALSE,
            "A727_OWN_TOKEN_QUERY_FAILED");
    Handle token(raw);
    DWORD length = 0;
    TOKEN_STATISTICS stats{};
    Require(GetTokenInformation(token.Get(), TokenStatistics, &stats,
                  sizeof(stats), &length) != FALSE && length == sizeof(stats),
            "A727_OWN_TOKEN_STATISTICS_FAILED");
    return stats;
}
void VerifySameLogon(HANDLE childProcess) {
    const TOKEN_STATISTICS self = TokenStats(GetCurrentProcess());
    const TOKEN_STATISTICS child = TokenStats(childProcess);
    Require(self.AuthenticationId.LowPart == child.AuthenticationId.LowPart &&
            self.AuthenticationId.HighPart == child.AuthenticationId.HighPart,
            "A727_EXACT_CHILD_DIFFERENT_LOGON");
}
struct OwnSuspendedChild {
    Handle job;
    Handle process;
    Handle thread;
    DWORD pid = 0;
    bool closed = false;
    bool exitConfirmed = false;
    explicit OwnSuspendedChild() {
        const std::wstring exe = OnlyOwnExe();
        job.Reset(CreateJobObjectW(nullptr, nullptr));
        Require(job.Valid(), "A727_OWN_PRIVATE_JOB_CREATE_FAILED");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
        limit.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        Require(SetInformationJobObject(job.Get(),
                  JobObjectExtendedLimitInformation,
                  &limit, sizeof(limit)) != FALSE,
                "A727_OWN_JOB_KILL_ON_CLOSE_CONFIG_FAILED");
        std::wstring cmd = L"\"" + exe + L"\" --a727-never-resumed";
        std::vector<wchar_t> mutableCommand(cmd.begin(), cmd.end());
        mutableCommand.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION pi{};
        Require(CreateProcessW(exe.c_str(), mutableCommand.data(),
                  nullptr, nullptr, FALSE,
                  CREATE_SUSPENDED | CREATE_NO_WINDOW,
                  nullptr, nullptr, &startup, &pi) != FALSE,
                "A727_ONLY_CREATE_OWN_SUSPENDED_CHILD_FAILED");
        process.Reset(pi.hProcess);
        thread.Reset(pi.hThread);
        pid = pi.dwProcessId;
        if (!AssignProcessToJobObject(job.Get(), process.Get())) {
            (void)TerminateProcess(process.Get(), 77); // only exact OWN suspended child
            (void)WaitForSingleObject(process.Get(), kCleanupDeadlineMs);
            throw std::runtime_error("A727_OWN_CHILD_NOT_ASSIGNED_JOB");
        }
        BOOL member = FALSE;
        Require(IsProcessInJob(process.Get(), job.Get(), &member) != FALSE &&
                member != FALSE, "A727_CHILD_NOT_IN_OWN_JOB");
        Require(GetProcessId(process.Get()) == pid && pid != 0,
                "A727_EXACT_CHILD_PID_MISMATCH");
        std::array<wchar_t, 32768> actual{};
        DWORD count = static_cast<DWORD>(actual.size());
        Require(QueryFullProcessImageNameW(process.Get(), 0,
                    actual.data(), &count) != FALSE &&
                _wcsicmp(exe.c_str(), actual.data()) == 0,
                "A727_CHILD_IMAGE_NOT_PINNED_SELF_EXE");
        VerifySameLogon(process.Get());
        Require(WaitForSingleObject(process.Get(), 0) == WAIT_TIMEOUT,
                "A727_SUSPENDED_CHILD_ALREADY_EXITED");
    }
    void Finish() noexcept {
        if (closed) return;
        closed = true;
        const bool jobClosed = job.Close();
        const bool processExited = process.Valid() &&
            WaitForSingleObject(process.Get(), kCleanupDeadlineMs) == WAIT_OBJECT_0;
        const bool threadClosed = thread.Close();
        exitConfirmed = jobClosed && processExited && threadClosed;
    }
    ~OwnSuspendedChild() noexcept { Finish(); }
};
void VerifyReducedProcessIdentity(HANDLE h, const OwnSuspendedChild& own) {
    Require(h && h != INVALID_HANDLE_VALUE, "A727_REDUCED_HANDLE_MISSING");
    Require(GetProcessId(h) == own.pid,
            "A727_REDUCED_HANDLE_NOT_EXACT_CHILD");
    BOOL member = FALSE;
    Require(IsProcessInJob(h, own.job.Get(), &member) != FALSE && member,
            "A727_REDUCED_HANDLE_NOT_SAME_JOB");
    Require(WaitForSingleObject(h, 0) == WAIT_TIMEOUT,
            "A727_REDUCED_HANDLE_CHILD_NOT_ALIVE");
}
void ExpectDenied(const char* label, bool returned, DWORD err,
                  HANDLE result, bool validInParent) {
    if (returned && validInParent && result) (void)CloseHandle(result);
    std::cout << label << "_ERROR=" << err << "\n";
    Require(!returned && err == ERROR_ACCESS_DENIED,
            "A727_REDUCED_PROCESS_HANDLE_UNEXPECTEDLY_ALLOWED_DUPLICATE");
}
void RunOnlySyntheticProcessCapabilityChecks() {
    const std::wstring exe = OnlyOwnExe();
    (void)exe;
    OwnSuspendedChild own;
    std::cout << "A727_CASE_PASSED EXACT_SUSPENDED_SELF_CHILD_AND_PRIVATE_JOB\n";

    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Require(event.Valid(), "A727_OWN_UNSIGNALED_EVENT_CREATE_FAILED");
    HANDLE remoteValue = nullptr;
    Require(DuplicateHandle(GetCurrentProcess(), event.Get(),
                own.process.Get(), &remoteValue, kSourceEventAccess,
                FALSE, 0) != FALSE &&
            remoteValue != nullptr && remoteValue != INVALID_HANDLE_VALUE,
            "A727_SEED_EXACT_CHILD_REMOTE_EVENT_HANDLE_FAILED");
    // remoteValue is a handle in the CHILD's table, never CloseHandle it here.
    Handle reduced;
    HANDLE lowRaw = nullptr;
    Require(DuplicateHandle(GetCurrentProcess(), own.process.Get(),
                GetCurrentProcess(), &lowRaw, kReducedProcess,
                FALSE, 0) != FALSE && lowRaw,
            "A727_REDUCED_PROCESS_HANDLE_CREATE_FAILED");
    reduced.Reset(lowRaw);
    VerifyReducedProcessIdentity(reduced.Get(), own);
    std::cout << "A727_CASE_PASSED REDUCED_HANDLE_RETAINS_QUERY_AND_WAIT\n";

    HANDLE sourceAttempt = nullptr;
    const BOOL fromReduced = DuplicateHandle(reduced.Get(), remoteValue,
                GetCurrentProcess(), &sourceAttempt, 0,
                FALSE, DUPLICATE_SAME_ACCESS);
    const DWORD sourceError = fromReduced ? ERROR_SUCCESS : GetLastError();
    ExpectDenied("A727_REDUCED_SOURCE_DUP", fromReduced != FALSE,
                 sourceError, sourceAttempt, true);
    std::cout << "A727_CASE_PASSED REDUCED_SOURCE_PROCESS_DUP_DENIED\n";

    HANDLE targetAttempt = nullptr;
    const BOOL intoReduced = DuplicateHandle(GetCurrentProcess(), event.Get(),
                reduced.Get(), &targetAttempt, kSourceEventAccess, FALSE, 0);
    const DWORD targetError = intoReduced ? ERROR_SUCCESS : GetLastError();
    // targetAttempt would only be valid IN CHILD, never close it in parent.
    ExpectDenied("A727_REDUCED_TARGET_DUP", intoReduced != FALSE,
                 targetError, targetAttempt, false);
    std::cout << "A727_CASE_PASSED REDUCED_TARGET_PROCESS_DUP_DENIED\n";

    Handle exactCopy;
    HANDLE copyRaw = nullptr;
    Require(DuplicateHandle(own.process.Get(), remoteValue,
                GetCurrentProcess(), &copyRaw,
                kSourceEventAccess, FALSE, 0) != FALSE &&
            copyRaw, "A727_FULL_EXACT_CHILD_HANDLE_DUP_FAILED");
    exactCopy.Reset(copyRaw);
    Require(WaitForSingleObject(exactCopy.Get(), 0) == WAIT_TIMEOUT,
            "A727_DUP_EVENT_ALREADY_SIGNALED");
    Require(SetEvent(event.Get()) != FALSE &&
            WaitForSingleObject(exactCopy.Get(), 0) == WAIT_OBJECT_0,
            "A727_FULL_HANDLE_DUP_EVENT_IDENTITY_NOT_PROVEN");
    std::cout << "A727_CASE_PASSED FULL_EXACT_HANDLE_DUP_SUCCEEDS_SAME_EVENT\n";

    // Exact OWN child PID only; no scanning or any external OpenProcess.
    const DWORD ownedPid = GetProcessId(own.process.Get());
    Require(ownedPid == own.pid && ownedPid != GetCurrentProcessId(),
            "A727_FRESH_OPEN_PID_NOT_EXACT_OWN_CHILD");
    Handle reopened(OpenProcess(kFullDupQuery, FALSE, ownedPid));
    const DWORD openError = reopened.Valid() ? ERROR_SUCCESS : GetLastError();
    std::cout << "A727_REOPEN_OWN_CHILD_WITH_PROCESS_DUP_ERROR="
              << openError << "\n";
    Require(reopened.Valid() && GetProcessId(reopened.Get()) == ownedPid,
            "A727_DEFAULT_CHILD_DACL_DID_NOT_ALLOW_REOPEN_WITH_DUP_RIGHT");
    Require(WaitForSingleObject(own.process.Get(), 0) == WAIT_TIMEOUT,
            "A727_OWN_CHILD_NOT_ALIVE_BEFORE_FRESH_OPEN_TEST");
    Handle freshCopy;
    HANDLE freshRaw = nullptr;
    Require(DuplicateHandle(reopened.Get(), remoteValue,
                GetCurrentProcess(), &freshRaw,
                kSourceEventAccess, FALSE, 0) != FALSE &&
            freshRaw, "A727_FRESH_PROCESS_DUP_HANDLE_FAILED_TO_COPY");
    freshCopy.Reset(freshRaw);
    Require(WaitForSingleObject(freshCopy.Get(), 0) == WAIT_OBJECT_0,
            "A727_FRESH_PROCESS_HANDLE_NOT_SAME_EVENT");
    std::cout << "A727_CASE_PASSED OWN_CHILD_DEFAULT_DACL_PERMITS_FRESH_DUP_OPEN\n";

    Handle reopenedReduced(OpenProcess(kReducedProcess, FALSE, ownedPid));
    Require(reopenedReduced.Valid() &&
            GetProcessId(reopenedReduced.Get()) == ownedPid,
            "A727_REOPEN_OWN_CHILD_REDUCED_QUERY_FAILED");
    HANDLE freshReducedAttempt = nullptr;
    const BOOL reducedResult = DuplicateHandle(reopenedReduced.Get(), remoteValue,
                  GetCurrentProcess(), &freshReducedAttempt,
                  0, FALSE, DUPLICATE_SAME_ACCESS);
    const DWORD freshReducedError =
        reducedResult ? ERROR_SUCCESS : GetLastError();
    ExpectDenied("A727_FRESH_REDUCED_SOURCE_DUP",
                 reducedResult != FALSE, freshReducedError,
                 freshReducedAttempt, true);
    std::cout << "A727_CASE_PASSED FRESH_REDUCED_SOURCE_HANDLE_STILL_DENIED\n";

    Require(freshCopy.Close() && exactCopy.Close() &&
            reopenedReduced.Close() && reopened.Close() &&
            reduced.Close() && event.Close(),
            "A727_PARENT_EXACT_TEST_HANDLES_DID_NOT_CLOSE");
    own.Finish();
    Require(own.exitConfirmed, "A727_KILL_ON_JOB_CLOSE_CHILD_EXIT_NOT_CONFIRMED");
    std::cout << "A727_CASE_PASSED EXACT_JOB_KILL_CLOSE_EXIT_CONFIRMED\n";
    std::cout << "A727_EIGHT_WFP_FREE_WINDOWS_CASES_PASSED=8\n";
    std::cout << "A727_NO_EXTERNAL_PROCESS_HANDLE_WAS_OPENED\n";
    std::cout << "A727_REDUCED_HANDLE_IS_NOT_FULL_PROCESS_DACL_ISOLATION\n";
    std::cout << "A727_OWN_CHILD_OPENS_DO_NOT_PROVE_CROSS_USER_ACCESS\n";
    std::cout << "A727_EVENT_HANDLE_TEST_IS_NOT_NAMED_PIPE_PID_RETEST\n";
    std::cout << "A727_PRODUCTION_AUTHORIZED=False\n" << std::flush;
}
} // namespace fixture

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 2 && argv &&
            wcscmp(argv[1], L"--a727-never-resumed") == 0)
            return 89; // never resumed in this fixture
        fixture::Require(argc == 1, "A727_UNREVIEWED_COMMAND_LINE");
        fixture::RunOnlySyntheticProcessCapabilityChecks();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "A727_FIXTURE_FAILED " << error.what() << "\n" << std::flush;
        return 4;
    }
}
