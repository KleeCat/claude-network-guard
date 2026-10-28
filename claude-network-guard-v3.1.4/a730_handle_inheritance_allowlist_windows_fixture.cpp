// CNG v3.1.4 A7.30: disposable WFP-free own-EXE handle inheritance fixture.
// Uses only two anonymous Event handles and four short-lived own self children
// in one private kill-on-close Job. No external process/network/WFP/Claude/VM.
// Verifies bInheritHandles FALSE, broad TRUE, STARTUPINFOEX HANDLE_LIST and
// clearing HANDLE_FLAG_INHERIT in parent. No process injection or host changes.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <array>
#include <cstdlib>
#include <cwchar>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fixture {
constexpr DWORD kWaitMs = 5000;
void Require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}
struct Handle {
    HANDLE raw = nullptr;
    explicit Handle(HANDLE value = nullptr) noexcept : raw(value) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() noexcept { Close(); }
    bool Valid() const noexcept {
        return raw && raw != INVALID_HANDLE_VALUE;
    }
    HANDLE Get() const noexcept { return raw; }
    void Reset(HANDLE value = nullptr) noexcept { Close(); raw = value; }
    bool Close() noexcept {
        const bool success = !Valid() || CloseHandle(raw) != FALSE;
        raw = nullptr;
        return success;
    }
};
std::wstring OwnExe() {
    std::array<wchar_t,32768> buf{};
    const DWORD n = GetModuleFileNameW(nullptr, buf.data(),
                                        static_cast<DWORD>(buf.size()));
    Require(n > 0 && n < buf.size(), "A730_SELF_EXE_LOCATION_FAILED");
    std::wstring path(buf.data(), n);
    const size_t last = path.find_last_of(L"\\/");
    Require(path.substr(last == std::wstring::npos ? 0 : last+1) ==
            L"CNG-A730-inherit.exe", "A730_ONLY_SELF_DISPOSABLE_EXE");
    return path;
}
bool IsInheritable(HANDLE handle) {
    DWORD flags = 0;
    Require(GetHandleInformation(handle, &flags) != FALSE,
            "A730_OWN_HANDLE_FLAG_QUERY_FAILED");
    return (flags & HANDLE_FLAG_INHERIT) != 0;
}
ULONG_PTR ParseHandle(const wchar_t* argument) {
    Require(argument && *argument, "A730_EMPTY_HANDLE_ARG");
    const std::wstring value(argument);
    for (wchar_t ch : value) {
        Require(ch >= L'0' && ch <= L'9',
                "A730_HANDLE_ARGUMENT_NOT_DECIMAL");
    }
    size_t consumed = 0;
    const unsigned long long n = std::stoull(value, &consumed, 10);
    Require(consumed == value.size() && n != 0 &&
            sizeof(ULONG_PTR) == sizeof(n),
            "A730_HANDLE_ARGUMENT_OUTSIDE_X64");
    return static_cast<ULONG_PTR>(n);
}
void VerifyChildHandle(ULONG_PTR value, bool expectedValid) {
    HANDLE raw = reinterpret_cast<HANDLE>(value);
    DWORD flags = 0;
    const BOOL valid = GetHandleInformation(raw, &flags);
    const DWORD err = valid ? ERROR_SUCCESS : GetLastError();
    if (expectedValid) {
        Require(valid != FALSE &&
                WaitForSingleObject(raw, 0) == WAIT_OBJECT_0,
                "A730_EXPECTED_INHERITED_EVENT_NOT_VALID_AND_SIGNALED");
    } else {
        Require(valid == FALSE && err == ERROR_INVALID_HANDLE,
                "A730_UNLISTED_OR_DISABLED_HANDLE_WAS_USABLE");
    }
}
int ChildMain(int argc, wchar_t** argv) {
    (void)OwnExe();
    Require(argc == 6 && argv &&
            wcscmp(argv[1], L"--a730-test-own-inherited-events") == 0,
            "A730_CHILD_BAD_FIXED_ROLE");
    const ULONG_PTR accepted = ParseHandle(argv[2]);
    const ULONG_PTR secret = ParseHandle(argv[3]);
    Require(accepted != secret, "A730_EVENT_HANDLES_MUST_BE_DIFFERENT");
    const bool acceptedExpected =
        wcscmp(argv[4], L"1") == 0 ? true :
        wcscmp(argv[4], L"0") == 0 ? false :
        throw std::runtime_error("A730_BAD_ALLOW_EXPECTATION");
    const bool secretExpected =
        wcscmp(argv[5], L"1") == 0 ? true :
        wcscmp(argv[5], L"0") == 0 ? false :
        throw std::runtime_error("A730_BAD_SECRET_EXPECTATION");
    VerifyChildHandle(accepted, acceptedExpected);
    VerifyChildHandle(secret, secretExpected);
    return 0;
}
struct Attributes {
    std::vector<BYTE> bytes;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
    bool active = false;
    explicit Attributes(HANDLE allowed) {
        SIZE_T n = 0;
        const BOOL sizeCall = InitializeProcThreadAttributeList(
                                 nullptr, 1, 0, &n);
        Require(sizeCall == FALSE && GetLastError() ==
                    ERROR_INSUFFICIENT_BUFFER && n > 0,
                "A730_HANDLE_LIST_SIZE_LOOKUP_FAILED");
        bytes.resize(n);
        list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(bytes.data());
        Require(InitializeProcThreadAttributeList(list, 1, 0, &n) != FALSE,
                "A730_HANDLE_LIST_INITIALIZATION_FAILED");
        active = true;
        Require(UpdateProcThreadAttribute(list, 0,
                  PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &allowed,
                  sizeof(allowed), nullptr, nullptr) != FALSE,
                "A730_EXPLICIT_HANDLE_LIST_UPDATE_FAILED");
    }
    Attributes(const Attributes&) = delete;
    Attributes& operator=(const Attributes&) = delete;
    ~Attributes() noexcept {
        if (active) DeleteProcThreadAttributeList(list);
    }
};
struct PrivateJob {
    Handle job;
    unsigned naturallyExited = 0;
    PrivateJob() {
        job.Reset(CreateJobObjectW(nullptr, nullptr));
        Require(job.Valid(), "A730_PRIVATE_JOB_CREATE_FAILED");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        Require(SetInformationJobObject(job.Get(),
                  JobObjectExtendedLimitInformation,
                  &limits, sizeof(limits)) != FALSE,
                "A730_JOB_KILL_ON_CLOSE_CONFIG_FAILED");
    }
    void RunSelfCase(HANDLE allowed, HANDLE secret,
                     bool inherit, bool allowList,
                     bool wantAllowed, bool wantSecret) {
        const std::wstring exe = OwnExe();
        const std::wstring cmd = L"\"" + exe + L"\" " +
              L"--a730-test-own-inherited-events " +
              std::to_wstring(reinterpret_cast<ULONG_PTR>(allowed)) + L" " +
              std::to_wstring(reinterpret_cast<ULONG_PTR>(secret)) + L" " +
              (wantAllowed ? L"1" : L"0") + L" " +
              (wantSecret ? L"1" : L"0");
        std::vector<wchar_t> args(cmd.begin(), cmd.end());
        args.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        STARTUPINFOEXW extended{};
        extended.StartupInfo.cb = sizeof(extended);
        PROCESS_INFORMATION info{};
        DWORD flags = CREATE_SUSPENDED | CREATE_NO_WINDOW;
        BOOL created = FALSE;
        if (allowList) {
            Require(inherit && IsInheritable(allowed),
                    "A730_HANDLE_LIST_REQUIRES_INHERIT_TRUE");
            Attributes attributes(allowed);
            extended.lpAttributeList = attributes.list;
            flags |= EXTENDED_STARTUPINFO_PRESENT;
            created = CreateProcessW(exe.c_str(), args.data(), nullptr,
                       nullptr, TRUE, flags, nullptr, nullptr,
                       &extended.StartupInfo, &info);
        } else {
            created = CreateProcessW(exe.c_str(), args.data(), nullptr,
                       nullptr, inherit ? TRUE : FALSE, flags,
                       nullptr, nullptr, &startup, &info);
        }
        Require(created != FALSE, "A730_OWN_SELF_CHILD_CREATE_FAILED");
        Handle process(info.hProcess);
        Handle thread(info.hThread);
        if (!AssignProcessToJobObject(job.Get(), process.Get())) {
            (void)TerminateProcess(process.Get(), 89);
            (void)WaitForSingleObject(process.Get(), kWaitMs);
            throw std::runtime_error("A730_OWN_CHILD_ASSIGN_JOB_FAILED");
        }
        BOOL member = FALSE;
        Require(IsProcessInJob(process.Get(),job.Get(),&member) != FALSE &&
                member, "A730_CHILD_NOT_MEMBER_OF_PRIVATE_JOB");
        std::array<wchar_t,32768> actual{};
        DWORD count = static_cast<DWORD>(actual.size());
        Require(QueryFullProcessImageNameW(process.Get(),0,actual.data(),
                   &count) != FALSE &&
                _wcsicmp(exe.c_str(),actual.data()) == 0,
                "A730_CHILD_IMAGE_NOT_EXACT_SELF");
        Require(GetProcessId(process.Get()) == info.dwProcessId &&
                info.dwProcessId != GetCurrentProcessId(),
                "A730_CHILD_PID_NOT_EXACT_OWNED_PROCESS");
        Require(ResumeThread(thread.Get()) == 1,
                "A730_OWN_SUSPENDED_CHILD_RESUME_FAILED");
        Require(thread.Close(), "A730_OWN_THREAD_HANDLE_CLOSE_FAILED");
        if (WaitForSingleObject(process.Get(), kWaitMs) != WAIT_OBJECT_0)
            throw std::runtime_error("A730_OWN_CHILD_NATURAL_EXIT_TIMEOUT");
        DWORD exit = STILL_ACTIVE;
        Require(GetExitCodeProcess(process.Get(), &exit) != FALSE &&
                exit == 0, "A730_CHILD_VALIDATION_NONZERO_EXIT");
        ++naturallyExited;
        Require(process.Close(), "A730_OWN_PROCESS_HANDLE_CLOSE_FAILED");
    }
    bool Close() noexcept { return job.Close(); }
};
void RunOnlySelfHandleInheritance() {
    (void)OwnExe();
    Handle allowed(CreateEventW(nullptr, TRUE, TRUE, nullptr));
    Handle secret(CreateEventW(nullptr, TRUE, TRUE, nullptr));
    Require(allowed.Valid() && secret.Valid() &&
            allowed.Get() != secret.Get(),
            "A730_TWO_DISTINCT_OWN_EVENTS_REQUIRED");
    Require(SetHandleInformation(allowed.Get(), HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT) != FALSE &&
            SetHandleInformation(secret.Get(), HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT) != FALSE &&
            IsInheritable(allowed.Get()) && IsInheritable(secret.Get()),
            "A730_CREATE_TWO_INHERITABLE_EVENTS_FAILED");
    PrivateJob job;

    job.RunSelfCase(allowed.Get(),secret.Get(),
                    false,false,false,false);
    std::cout << "A730_CASE_PASSED INHERIT_FALSE_BLOCKS_BOTH_EVENTS\n";

    job.RunSelfCase(allowed.Get(),secret.Get(),
                    true,false,true,true);
    std::cout << "A730_CASE_PASSED INHERIT_TRUE_LEAKS_BOTH_EVENTS\n";

    // Secret is still inheritable in the parent; HANDLE_LIST is the
    // additional control that excludes it from this particular child.
    Require(IsInheritable(secret.Get()),
            "A730_SECRET_MUST_BE_INHERITABLE_FOR_LIST_CONTROL");
    job.RunSelfCase(allowed.Get(),secret.Get(),
                    true,true,true,false);
    std::cout << "A730_CASE_PASSED EXTENDED_HANDLE_LIST_ACCEPTS_ONLY_ALLOWED_EVENT\n";

    Require(SetHandleInformation(secret.Get(), HANDLE_FLAG_INHERIT, 0) != FALSE &&
            !IsInheritable(secret.Get()) && IsInheritable(allowed.Get()),
            "A730_CLEAR_OWN_SECRET_INHERIT_FLAG_FAILED");
    job.RunSelfCase(allowed.Get(),secret.Get(),
                    true,false,true,false);
    std::cout << "A730_CASE_PASSED CLEARED_HANDLE_INHERIT_FLAG_BLOCKS_SECRET\n";

    Require(job.naturallyExited == 4 &&
            job.Close() && allowed.Close() && secret.Close(),
            "A730_FOUR_OWN_CHILDREN_OR_HANDLES_NOT_CLEANED");
    std::cout << "A730_ALL_FOUR_CHILDREN_NATURAL_EXIT_ZERO_CONFIRMED\n";
    std::cout << "A730_FOUR_WFP_FREE_WINDOWS_CASES_PASSED=4\n";
    std::cout << "A730_DOES_NOT_CERTIFY_UNRELATED_HANDLE_TABLES\n";
    std::cout << "A730_NO_EXTERNAL_PROCESS_OR_NETWORK_WFP_EXECUTION\n";
    std::cout << "A730_PRODUCTION_AUTHORIZED=False\n" << std::flush;
}
} // namespace fixture

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 6 && argv &&
            wcscmp(argv[1], L"--a730-test-own-inherited-events") == 0)
            return fixture::ChildMain(argc, argv);
        fixture::Require(argc == 1, "A730_UNREVIEWED_COMMAND_LINE");
        fixture::RunOnlySelfHandleInheritance();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "A730_DISPOSABLE_FIXTURE_FAILED "
                  << e.what() << "\n" << std::flush;
        return 3;
    }
}
