// CNG A7.19 WFP-free disposable process-only Windows IPC experiment.
// No network, WFP, firewall changes, real Claude/Clash, or real VM interaction.
// Tests true overlapped named-pipe reads and cancellation acknowledgment.
// A successful test is NOT proof of an absolute real-time bound.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <array>
#include <algorithm>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#pragma comment(lib, "Bcrypt.lib")

namespace fixture {
constexpr DWORD kShortDeadlineMs = 1500; // TEST ONLY. Full FIX11 stays 8000ms.
constexpr DWORD kNormalDeadlineMs = 4000;
constexpr DWORD kCancelSettleMs = 2500;
constexpr size_t kOutputCap = 16384;
constexpr DWORD kPipeOpenFlags =
    PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE;
constexpr DWORD kPipeMode =
    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

void Require(bool okay, const char* reason) {
    if (!okay) throw std::runtime_error(reason);
}
struct Handle {
    HANDLE value = nullptr;
    explicit Handle(HANDLE h = nullptr) noexcept : value(h) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() noexcept { Close(); }
    bool Valid() const noexcept { return value && value != INVALID_HANDLE_VALUE; }
    HANDLE Get() const noexcept { return value; }
    HANDLE Release() noexcept { HANDLE old = value; value = nullptr; return old; }
    void Reset(HANDLE next = nullptr) noexcept { Close(); value = next; }
    void Close() noexcept {
        if (Valid()) ::CloseHandle(value);
        value = nullptr;
    }
};

std::wstring OwnExe() {
    std::vector<wchar_t> buffer(32768, L'\0');
    const DWORD count = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    Require(count > 0 && count < buffer.size(), "A719_SELF_EXE_NOT_FOUND");
    return std::wstring(buffer.data(), count);
}
std::wstring FreshLocalPipeName() {
    std::array<UCHAR, 16> secret{};
    const NTSTATUS status = BCryptGenRandom(nullptr, secret.data(),
        static_cast<ULONG>(secret.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    Require(BCRYPT_SUCCESS(status), "A719_SYSTEM_RANDOM_FAILED");
    const wchar_t hex[] = L"0123456789abcdef";
    std::wstring name = L"\\\\.\\pipe\\CNG-A719-";
    for (UCHAR byte : secret) {
        name.push_back(hex[byte >> 4]);
        name.push_back(hex[byte & 15]);
    }
    return name;
}

struct LocalOverlappedPipe {
    Handle server;
    Handle clientWriter;
    LocalOverlappedPipe() {
        // The namespace exists only during this fixture. The server is not inheritable.
        const std::wstring name = FreshLocalPipeName();
        server.Reset(CreateNamedPipeW(name.c_str(), kPipeOpenFlags, kPipeMode,
                                      1, 0, 4096, 0, nullptr));
        Require(server.Valid(), "A719_CREATE_LOCAL_NAMED_PIPE_FAILED");
        DWORD flags = 0;
        Require(GetHandleInformation(server.Get(), &flags) != FALSE &&
                (flags & HANDLE_FLAG_INHERIT) == 0, "A719_SERVER_HANDLE_INHERITED");

        // Verify FIRST_PIPE_INSTANCE rejects a second server with the same name.
        HANDLE duplicate = CreateNamedPipeW(name.c_str(), kPipeOpenFlags, kPipeMode,
                                             1, 0, 4096, 0, nullptr);
        const DWORD duplicateError = duplicate == INVALID_HANDLE_VALUE ?
            GetLastError() : ERROR_SUCCESS;
        if (duplicate != INVALID_HANDLE_VALUE) CloseHandle(duplicate);
        // A saturated single-instance pipe can report ACCESS_DENIED or PIPE_BUSY.
        // Log the observed code; never accept a second successful server handle.
        std::cout << "A719_SECOND_SERVER_DENIAL_ERROR=" << duplicateError
                  << "\n" << std::flush;
        Require(duplicate == INVALID_HANDLE_VALUE &&
                (duplicateError == ERROR_ACCESS_DENIED || duplicateError == ERROR_PIPE_BUSY),
                "A719_SECOND_SERVER_INSTANCE_WAS_NOT_DENIED");

        Handle connectEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        Require(connectEvent.Valid(), "A719_CONNECT_EVENT_FAILED");
        OVERLAPPED connect{};
        connect.hEvent = connectEvent.Get();
        const BOOL connected = ConnectNamedPipe(server.Get(), &connect);
        const DWORD connectError = connected ? ERROR_SUCCESS : GetLastError();
        Require(connected || connectError == ERROR_IO_PENDING ||
                connectError == ERROR_PIPE_CONNECTED, "A719_ASYNC_CONNECT_START_FAILED");

        SECURITY_ATTRIBUTES inherit{};
        inherit.nLength = sizeof(inherit);
        inherit.bInheritHandle = TRUE;
        clientWriter.Reset(CreateFileW(name.c_str(), GENERIC_WRITE, 0, &inherit,
                                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        Require(clientWriter.Valid(), "A719_LOCAL_WRITE_CLIENT_OPEN_FAILED");
        Require(GetHandleInformation(clientWriter.Get(), &flags) != FALSE &&
                (flags & HANDLE_FLAG_INHERIT) != 0, "A719_WRITER_NOT_INHERITABLE");
        if (!connected && connectError == ERROR_IO_PENDING) {
            const DWORD signaled = WaitForSingleObject(connectEvent.Get(), 3000);
            // Pending OVERLAPPED owns stack memory: do not return with pending I/O.
            if (signaled != WAIT_OBJECT_0) {
                CancelIoEx(server.Get(), &connect);
                if (WaitForSingleObject(connectEvent.Get(), kCancelSettleMs) != WAIT_OBJECT_0)
                    ExitProcess(73); // disposable fixture only; OS closes Job/pipe handles
                throw std::runtime_error("A719_CONNECT_WAIT_FAILED");
            }
            DWORD transferred = 0;
            Require(GetOverlappedResult(server.Get(), &connect, &transferred, FALSE) != FALSE,
                    "A719_ASYNC_CONNECT_RESULT_FAILED");
        }
    }
};

struct Observation {
    bool assignedBeforeResume = false;
    bool pendingReadObserved = false;
    bool cancellationRequested = false;
    bool cancellationAcknowledged = false;
    bool childExitConfirmed = false;
    bool jobCloseConfirmed = false;
    DWORD cancellationResult = ERROR_SUCCESS;
    DWORD childExitCode = 0xFFFFFFFF;
    ULONGLONG elapsedMs = 0;
    unsigned readCalls = 0;
};

void FinalizeExactChildAndJob(Handle& child, Handle& job, Observation& obs) noexcept {
    if (child.Valid() && WaitForSingleObject(child.Get(), 0) == WAIT_TIMEOUT)
        (void)TerminateProcess(child.Get(), 0xEF);
    if (job.Valid()) {
        const HANDLE owned = job.Release();
        obs.jobCloseConfirmed = CloseHandle(owned) != FALSE;
    } else {
        obs.jobCloseConfirmed = false;
    }
    obs.childExitConfirmed = child.Valid() &&
        WaitForSingleObject(child.Get(), 5000) == WAIT_OBJECT_0;
}

DWORD Remaining(ULONGLONG began, DWORD limit) {
    const ULONGLONG elapsed = GetTickCount64() - began;
    return elapsed >= limit ? 0 : (limit - static_cast<DWORD>(elapsed));
}
enum class ReadState { Bytes, End, Deadline };
struct ReadResult {
    ReadState state = ReadState::End;
    DWORD bytes = 0;
};

// All OVERLAPPED and buffer storage remains valid until completion.
// If cancellation cannot be acknowledged after a second bounded wait,
// fail the ENTIRE disposable fixture process rather than free pending storage.
ReadResult ReadWithDeadline(HANDLE pipe, ULONGLONG began, DWORD limit,
                            std::array<char, 1024>& buffer, Observation& obs) {
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Require(event.Valid(), "A719_READ_EVENT_FAILED");
    OVERLAPPED pending{};
    pending.hEvent = event.Get();
    ++obs.readCalls;
    const BOOL immediate = ReadFile(pipe, buffer.data(),
                                    static_cast<DWORD>(buffer.size()), nullptr, &pending);
    const DWORD firstError = immediate ? ERROR_SUCCESS : GetLastError();
    if (!immediate && (firstError == ERROR_BROKEN_PIPE ||
                       firstError == ERROR_PIPE_NOT_CONNECTED))
        return {ReadState::End, 0};
    Require(immediate || firstError == ERROR_IO_PENDING, "A719_OVERLAPPED_READ_START_FAILED");
    if (!immediate) {
        obs.pendingReadObserved = true;
        const DWORD waited = WaitForSingleObject(event.Get(), Remaining(began, limit));
        if (waited == WAIT_TIMEOUT) {
            obs.cancellationRequested = true;
            const BOOL asked = CancelIoEx(pipe, &pending);
            const DWORD cancelCode = asked ? ERROR_SUCCESS : GetLastError();
            Require(asked || cancelCode == ERROR_NOT_FOUND,
                    "A719_CANCEL_REQUEST_FAILED");
            if (WaitForSingleObject(event.Get(), kCancelSettleMs) != WAIT_OBJECT_0) {
                std::cerr << "A719_FATAL_PENDING_IO_NOT_SETTLED\n" << std::flush;
                ExitProcess(74); // do not free OVERLAPPED while in kernel use
            }
            DWORD ignored = 0;
            const BOOL finish = GetOverlappedResult(pipe, &pending, &ignored, FALSE);
            obs.cancellationResult = finish ? ERROR_SUCCESS : GetLastError();
            obs.cancellationAcknowledged = !finish &&
                obs.cancellationResult == ERROR_OPERATION_ABORTED;
            return {ReadState::Deadline, 0};
        }
        if (waited != WAIT_OBJECT_0) {
            (void)CancelIoEx(pipe, &pending);
            if (WaitForSingleObject(event.Get(), kCancelSettleMs) != WAIT_OBJECT_0)
                ExitProcess(75);
            throw std::runtime_error("A719_IO_EVENT_WAIT_FAILED");
        }
    }
    DWORD transferred = 0;
    if (!GetOverlappedResult(pipe, &pending, &transferred, FALSE)) {
        const DWORD resultError = GetLastError();
        if (resultError == ERROR_BROKEN_PIPE ||
            resultError == ERROR_PIPE_NOT_CONNECTED)
            return {ReadState::End, 0};
        throw std::runtime_error("A719_OVERLAPPED_READ_COMPLETION_FAILED");
    }
    if (GetTickCount64() - began >= limit)
        return {ReadState::Deadline, 0}; // FIX11-style late-completion gate
    Require(transferred != 0, "A719_UNEXPECTED_ZERO_BYTE_PIPE_READ");
    return {ReadState::Bytes, transferred};
}

struct ProbeResult {
    DWORD exitCode = 0xFFFFFFFF;
    std::string output;
};

ProbeResult RunOwnSyntheticChild(const wchar_t* mode, DWORD timeout,
                                 bool keepParentWriter, Observation& obs) {
    Require(OwnExe().find(L"CNG-A719-") != std::wstring::npos,
            "A719_UNIQUE_DISPOSABLE_FIXTURE_NAME_REQUIRED");
    LocalOverlappedPipe pipe;
    Handle extraWriter;
    if (keepParentWriter) {
        HANDLE duplicated = nullptr;
        Require(DuplicateHandle(GetCurrentProcess(), pipe.clientWriter.Get(),
                GetCurrentProcess(), &duplicated, 0, FALSE, DUPLICATE_SAME_ACCESS) != FALSE,
                "A719_DUPLICATE_OWN_WRITER_FAILED");
        extraWriter.Reset(duplicated); // explicitly non-inheritable test-only holder
    }
    Handle job(CreateJobObjectW(nullptr, nullptr));
    Require(job.Valid(), "A719_CREATE_JOB_FAILED");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    Require(SetInformationJobObject(job.Get(), JobObjectExtendedLimitInformation,
                                    &limits, sizeof(limits)) != FALSE,
            "A719_CONFIGURE_JOB_FAILED");
    SECURITY_ATTRIBUTES inherit{};
    inherit.nLength = sizeof(inherit);
    inherit.bInheritHandle = TRUE;
    Handle stdinNull(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 &inherit, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    Require(stdinNull.Valid(), "A719_NULL_INPUT_FAILED");
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = stdinNull.Get();
    startup.hStdOutput = pipe.clientWriter.Get();
    startup.hStdError = pipe.clientWriter.Get();
    PROCESS_INFORMATION pi{};
    Handle child;
    Handle thread;
    ProbeResult result;
    try {
        const std::wstring self = OwnExe();
        const std::wstring command = L"\"" + self + L"\" " + mode;
        std::vector<wchar_t> editable(command.begin(), command.end());
        editable.push_back(L'\0');
        Require(CreateProcessW(self.c_str(), editable.data(), nullptr, nullptr, TRUE,
                               CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr,
                               &startup, &pi) != FALSE, "A719_START_OWN_CHILD_FAILED");
        child.Reset(pi.hProcess);
        thread.Reset(pi.hThread);
        Require(AssignProcessToJobObject(job.Get(), child.Get()) != FALSE,
                "A719_ASSIGN_OWN_CHILD_FAILED");
        BOOL inJob = FALSE;
        obs.assignedBeforeResume = IsProcessInJob(child.Get(), job.Get(), &inJob) && inJob;
        Require(obs.assignedBeforeResume, "A719_CHILD_NOT_IN_EXACT_JOB");
        Require(ResumeThread(thread.Get()) == 1, "A719_RESUME_OWN_CHILD_FAILED");
        thread.Close();
        pipe.clientWriter.Close();
        const ULONGLONG began = GetTickCount64();
        bool eof = false;
        for (;;) {
            if (Remaining(began, timeout) == 0)
                throw std::runtime_error("A719_PROBE_DEADLINE");
            if (!eof) {
                std::array<char, 1024> data{};
                const ReadResult read = ReadWithDeadline(
                    pipe.server.Get(), began, timeout, data, obs);
                if (read.state == ReadState::Deadline)
                    throw std::runtime_error("A719_PROBE_DEADLINE");
                if (read.state == ReadState::End) eof = true;
                if (read.state == ReadState::Bytes) {
                    if (result.output.size() + read.bytes > kOutputCap)
                        throw std::runtime_error("A719_OUTPUT_CAP_REJECTED");
                    result.output.append(data.data(), data.data() + read.bytes);
                }
            }
            const DWORD waited = WaitForSingleObject(child.Get(),
                                      eof ? Remaining(began, timeout) : 0);
            if (waited == WAIT_OBJECT_0 && eof) break;
            Require(waited == WAIT_TIMEOUT || waited == WAIT_OBJECT_0,
                    "A719_CHILD_WAIT_FAILED");
        }
        if (Remaining(began, timeout) == 0)
            throw std::runtime_error("A719_PROBE_DEADLINE");
        Require(GetExitCodeProcess(child.Get(), &result.exitCode) != FALSE,
                "A719_GET_CHILD_EXIT_FAILED");
        obs.elapsedMs = GetTickCount64() - began;
    } catch (...) {
        // Only the fixture's own writer and exact child/job are ever touched.
        extraWriter.Close();
        pipe.clientWriter.Close();
        FinalizeExactChildAndJob(child, job, obs);
        Require(obs.jobCloseConfirmed && obs.childExitConfirmed,
                "A719_ERROR_PATH_CLEANUP_UNCONFIRMED");
        throw;
    }
    extraWriter.Close();
    FinalizeExactChildAndJob(child, job, obs);
    Require(obs.jobCloseConfirmed && obs.childExitConfirmed,
            "A719_SUCCESS_PATH_CLEANUP_UNCONFIRMED");
    return result;
}

bool ChildWrite(const std::string& bytes) {
    DWORD written = 0;
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes.data(),
                     static_cast<DWORD>(bytes.size()), &written, nullptr) != FALSE &&
           written == bytes.size();
}

int completed = 0;
void Passed(const char* label) {
    ++completed;
    std::cout << "A719_CASE_PASSED " << label << "\n" << std::flush;
}
void Success(const wchar_t* mode, DWORD exitCode, const std::string& output,
             const char* label, DWORD timeout = kNormalDeadlineMs) {
    Observation obs;
    const ProbeResult result = RunOwnSyntheticChild(mode, timeout, false, obs);
    Require(result.exitCode == exitCode && result.output == output,
            "A719_OUTPUT_OR_EXIT_DIFFERS");
    Require(obs.assignedBeforeResume && obs.jobCloseConfirmed && obs.childExitConfirmed,
            "A719_SUCCESS_JOB_LIFECYCLE_INCOMPLETE");
    Passed(label);
}
void ExpectedError(const wchar_t* mode, const char* substring, const char* label,
                   DWORD timeout, bool heldWriter, bool requireCancel) {
    Observation obs;
    const ULONGLONG started = GetTickCount64();
    bool rejected = false;
    try { (void)RunOwnSyntheticChild(mode, timeout, heldWriter, obs); }
    catch (const std::exception& e) {
        rejected = std::string(e.what()).find(substring) != std::string::npos;
    }
    const ULONGLONG elapsed = GetTickCount64() - started;
    Require(rejected, "A719_EXPECTED_ERROR_MISSING");
    Require(obs.assignedBeforeResume && obs.jobCloseConfirmed && obs.childExitConfirmed,
            "A719_ERROR_JOB_LIFECYCLE_INCOMPLETE");
    if (requireCancel) {
        Require(obs.pendingReadObserved && obs.cancellationRequested &&
                obs.cancellationAcknowledged &&
                obs.cancellationResult == ERROR_OPERATION_ABORTED,
                "A719_CANCELIOEX_COMPLETION_NOT_CONFIRMED");
        Require(elapsed >= timeout && elapsed < timeout + 6000,
                "A719_TEST_OBSERVED_DURATION_OUT_OF_BOUNDS");
        std::cout << "A719_CANCELIOEX_OPERATION_ABORTED_CONFIRMED\n" << std::flush;
    }
    Passed(label);
}

void ParentTests() {
    Success(L"--a719-normal", 0, "A719-OK\n", "NORMAL_OUTPUT");
    Success(L"--a719-burst", 0, std::string(12000, 'B'), "BURST_PIPE_BACKPRESSURE");
    Success(L"--a719-cap", 0, std::string(16384, 'C'), "EXACT_OUTPUT_CAP");
    Success(L"--a719-nonzero", 7, "", "NONZERO_EXIT");
    Success(L"--a719-delayed", 0, "D\n", "ASYNC_PENDING_THEN_DATA");
    ExpectedError(L"--a719-oversize", "A719_OUTPUT_CAP_REJECTED",
                  "OUTPUT_CAP_EXCEEDED", kNormalDeadlineMs, false, false);
    ExpectedError(L"--a719-hang", "A719_PROBE_DEADLINE",
                  "HUNG_CHILD_PENDING_READ_CANCELED", kShortDeadlineMs, false, true);
    ExpectedError(L"--a719-nonzero", "A719_PROBE_DEADLINE",
                  "CHILD_EXITED_PARENT_HELD_WRITER_CANCELED", kShortDeadlineMs, true, true);
    Require(completed == 8, "A719_EXPECTED_EIGHT_CASES");
    std::cout << "A719_EIGHT_WFP_FREE_WINDOWS_CASES_PASSED=8\n";
    std::cout << "A719_NO_PEEKNAMEDPIPE_OR_ANONYMOUS_OVERLAPPED_FALLBACK\n";
    std::cout << "A719_NO_FULL_WFP_BINARY_OR_VM_EXECUTION\n";
    std::cout << "A719_PRODUCTION_AUTHORIZED=False\n" << std::flush;
}
} // namespace fixture

int wmain(int argc, wchar_t** argv) {
    using namespace fixture;
    try {
        if (argc == 2) {
            if (wcscmp(argv[1], L"--a719-normal") == 0)
                return ChildWrite("A719-OK\n") ? 0 : 5;
            if (wcscmp(argv[1], L"--a719-burst") == 0)
                return ChildWrite(std::string(12000, 'B')) ? 0 : 5;
            if (wcscmp(argv[1], L"--a719-cap") == 0)
                return ChildWrite(std::string(16384, 'C')) ? 0 : 5;
            if (wcscmp(argv[1], L"--a719-oversize") == 0) {
                (void)ChildWrite(std::string(17000, 'X'));
                Sleep(60000);
                return 73;
            }
            if (wcscmp(argv[1], L"--a719-nonzero") == 0) return 7;
            if (wcscmp(argv[1], L"--a719-delayed") == 0) {
                Sleep(200);
                return ChildWrite("D\n") ? 0 : 5;
            }
            if (wcscmp(argv[1], L"--a719-hang") == 0) {
                Sleep(60000);
                return 73;
            }
        }
        Require(argc == 1, "A719_INVALID_TEST_MODE");
        ParentTests();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "A719_FIXTURE_FAILED " << e.what() << "\n" << std::flush;
        return 3;
    }
}
