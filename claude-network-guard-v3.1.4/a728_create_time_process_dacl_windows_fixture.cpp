// A7.28: disposable Windows self-only process-object DACL access-check fixture.
// WFP-FREE: two OWN suspended copies of this EXE, each in its OWN kill-on-close
// Job. No network, named pipe, host configuration, WFP, real Claude or VM.
// Process 1 has protected create-time LOGON SID query/wait/read-control ACE
// and OWNER RIGHTS read-control-only ACE; process 2 uses the OS default DACL.
// Parent retains exact CreateProcess handles and never resumes either child.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <array>
#include <cwchar>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#pragma comment(lib, "Advapi32.lib")

namespace fixture {
constexpr ACCESS_MASK kLimited =
    PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
constexpr ACCESS_MASK kSecurityRead = kLimited | READ_CONTROL;
constexpr DWORD kStopWaitMs = 5000;
constexpr ACCESS_MASK kEventRight = SYNCHRONIZE;
void Require(bool yes, const char* fail) {
    if (!yes) throw std::runtime_error(fail);
}
struct Handle {
    HANDLE h = nullptr;
    explicit Handle(HANDLE value = nullptr) noexcept : h(value) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    bool Valid() const noexcept { return h && h != INVALID_HANDLE_VALUE; }
    HANDLE Get() const noexcept { return h; }
    bool Close() noexcept {
        const bool ok = !Valid() || CloseHandle(h) != FALSE;
        h = nullptr;
        return ok;
    }
    void Reset(HANDLE value = nullptr) noexcept { (void)Close(); h = value; }
    ~Handle() noexcept { (void)Close(); }
};
struct Allocated {
    HLOCAL p = nullptr;
    explicit Allocated(HLOCAL ptr = nullptr) noexcept : p(ptr) {}
    Allocated(const Allocated&) = delete;
    Allocated& operator=(const Allocated&) = delete;
    ~Allocated() noexcept { if (p) (void)LocalFree(p); }
};
std::wstring OwnExecutable() {
    std::array<wchar_t, 32768> buffer{};
    DWORD n = GetModuleFileNameW(nullptr, buffer.data(),
                                  static_cast<DWORD>(buffer.size()));
    Require(n > 0 && n < buffer.size(), "A728_SELF_MODULE_PATH_FAILED");
    std::wstring exe(buffer.data(), n);
    const size_t last = exe.find_last_of(L"\\/");
    Require(exe.substr(last == std::wstring::npos ? 0 : last+1) ==
            L"CNG-A728-process.exe", "A728_ONLY_EXACT_SELF_EXE_ALLOWED");
    return exe;
}
std::vector<BYTE> TokenInfo(HANDLE token, TOKEN_INFORMATION_CLASS what) {
    DWORD n = 0;
    (void)GetTokenInformation(token, what, nullptr, 0, &n);
    Require(GetLastError() == ERROR_INSUFFICIENT_BUFFER && n > 0,
            "A728_TOKEN_SIZE_NOT_RETURNED");
    std::vector<BYTE> data(n);
    Require(GetTokenInformation(token, what, data.data(), n, &n) != FALSE,
            "A728_TOKEN_INFORMATION_FAILED");
    return data;
}
bool HasEnabledSeDebug(HANDLE token) {
    const std::vector<BYTE> privileges = TokenInfo(token, TokenPrivileges);
    const auto* allPrivileges =
        reinterpret_cast<const TOKEN_PRIVILEGES*>(privileges.data());
    LUID debug{};
    Require(LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &debug) != FALSE,
            "A728_DEBUG_PRIVILEGE_ID_LOOKUP_FAILED");
    for (DWORD i = 0; i < allPrivileges->PrivilegeCount; ++i) {
        const LUID_AND_ATTRIBUTES& p = allPrivileges->Privileges[i];
        if (p.Luid.LowPart == debug.LowPart &&
            p.Luid.HighPart == debug.HighPart &&
            (p.Attributes & SE_PRIVILEGE_ENABLED) != 0)
            return true;
    }
    return false;
}
struct OwnToken {
    Handle token;
    std::vector<BYTE> groups;
    std::vector<BYTE> owner;
    PSID logon = nullptr;
    PSID ownerSid = nullptr;
    Allocated ownerRightsSidAllocation;
    PSID ownerRightsSid = nullptr;
    std::wstring logonString;
    LUID authId{};
    bool initialDebugEnabled = false;

    OwnToken() {
        HANDLE raw = nullptr;
        Require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &raw) != FALSE,
                "A728_OWN_PROCESS_TOKEN_ONLY");
        token.Reset(raw);
        groups = TokenInfo(token.Get(), TokenGroups);
        TOKEN_GROUPS* all = reinterpret_cast<TOKEN_GROUPS*>(groups.data());
        DWORD matches = 0;
        for (DWORD i = 0; i < all->GroupCount; ++i) {
            const SID_AND_ATTRIBUTES& g = all->Groups[i];
            if ((g.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID &&
                (g.Attributes & SE_GROUP_ENABLED) != 0) {
                logon = g.Sid;
                ++matches;
            }
        }
        Require(matches == 1 && logon && IsValidSid(logon),
                "A728_EXPECT_ONE_ENABLED_LOGON_SID");
        owner = TokenInfo(token.Get(), TokenOwner);
        ownerSid = reinterpret_cast<TOKEN_OWNER*>(owner.data())->Owner;
        Require(ownerSid && IsValidSid(ownerSid), "A728_TOKEN_OWNER_INVALID");
        LPWSTR encoded = nullptr;
        Require(ConvertSidToStringSidW(logon, &encoded) != FALSE,
                "A728_LOGON_SID_ENCODING_FAILED");
        Allocated encodedMemory(encoded);
        logonString = encoded; // user/logon SID never printed
        PSID rights = nullptr;
        Require(ConvertStringSidToSidW(L"S-1-3-4", &rights) != FALSE,
                "A728_OWNER_RIGHTS_SID_CREATE_FAILED");
        ownerRightsSidAllocation.p = rights;
        ownerRightsSid = rights;
        TOKEN_STATISTICS stats{};
        DWORD n = 0;
        Require(GetTokenInformation(token.Get(), TokenStatistics, &stats,
                sizeof(stats), &n) != FALSE && n == sizeof(stats),
                "A728_OWN_LOGON_ID_QUERY_FAILED");
        authId = stats.AuthenticationId;
        initialDebugEnabled = HasEnabledSeDebug(token.Get());
        std::cout << "A728_ORIGINAL_RUNNER_SEDEBUG_ENABLED="
                  << (initialDebugEnabled ? 1 : 0) << "\n";
    }
};
struct RestrictedSelfThread {
    Handle reduced;
    Handle impersonation;
    bool active = false;
    explicit RestrictedSelfThread(const OwnToken& own) {
        HANDLE raw = nullptr;
        Require(CreateRestrictedToken(own.token.Get(), DISABLE_MAX_PRIVILEGE,
                    0, nullptr, 0, nullptr, 0, nullptr, &raw) != FALSE,
                "A728_CREATE_SELF_RESTRICTED_TOKEN_FAILED");
        reduced.Reset(raw);
        HANDLE imp = nullptr;
        Require(DuplicateTokenEx(reduced.Get(),
                    TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
                    SecurityImpersonation, TokenImpersonation, &imp) != FALSE,
                "A728_DUPLICATE_SELF_RESTRICTED_IMPERSONATION_FAILED");
        impersonation.Reset(imp);
        // Check the generated token before impersonation; the original
        // process token is never modified, enabled or weakened.
        Require(!HasEnabledSeDebug(impersonation.Get()),
                "A728_RESTRICTED_THREAD_SEDEBUG_MUST_NOT_BE_ENABLED");
        Require(ImpersonateLoggedOnUser(impersonation.Get()) != FALSE,
                "A728_SELF_ONLY_IMPERSONATION_FAILED");
        active = true; // no throwing operation after this in constructor
    }
    void VerifyActualThreadToken() const {
        Require(active, "A728_RESTRICTED_TOKEN_NOT_ACTIVE");
        HANDLE raw = nullptr;
        Require(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY,
                    FALSE, &raw) != FALSE,
                "A728_ACTUAL_THREAD_IMPERSONATION_TOKEN_MISSING");
        Handle threadToken(raw);
        Require(!HasEnabledSeDebug(threadToken.Get()),
                "A728_THREAD_SEDEBUG_STILL_ENABLED");
        std::cout << "A728_RESTRICTED_THREAD_SEDEBUG_DISABLED_CONFIRMED\n";
    }
    void Stop() noexcept {
        if (!active) return;
        if (!RevertToSelf()) ExitProcess(79); // disposable self only, fail closed
        active = false;
    }
    ~RestrictedSelfThread() noexcept { Stop(); }
};
struct CreatedSecureDescriptor {
    Allocated allocation;
    SECURITY_ATTRIBUTES attrs{};
    explicit CreatedSecureDescriptor(const OwnToken& own) {
        // 0x00121000: SYNCHRONIZE | READ_CONTROL | PROCESS_QUERY_LIMITED_INFORMATION
        // OWNER RIGHTS 0x00020000: READ_CONTROL only; no implicit WRITE_DAC.
        const std::wstring sddl =
            std::wstring(L"D:P(A;;0x00121000;;;") + own.logonString +
            L")(A;;0x00020000;;;S-1-3-4)";
        PSECURITY_DESCRIPTOR sd = nullptr;
        Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) != FALSE,
                "A728_CREATE_TIME_SDDL_INVALID");
        allocation.p = sd;
        attrs.nLength = sizeof(attrs);
        attrs.lpSecurityDescriptor = allocation.p;
        attrs.bInheritHandle = FALSE;
    }
};
struct OwnSuspendedChild {
    Handle job;
    Handle process;
    Handle thread;
    DWORD pid = 0;
    bool finished = false;
    bool cleanupConfirmed = false;

    explicit OwnSuspendedChild(SECURITY_ATTRIBUTES* processDacl) {
        const std::wstring exe = OwnExecutable();
        job.Reset(CreateJobObjectW(nullptr, nullptr));
        Require(job.Valid(), "A728_OWN_JOB_CREATION_FAILED");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
        info.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        Require(SetInformationJobObject(job.Get(),
                JobObjectExtendedLimitInformation, &info, sizeof(info)) != FALSE,
                "A728_OWN_JOB_KILL_ON_CLOSE_CONFIG_FAILED");
        std::wstring args = L"\"" + exe + L"\" --a728-never-resume";
        std::vector<wchar_t> cmd(args.begin(), args.end());
        cmd.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION p{};
        Require(CreateProcessW(exe.c_str(), cmd.data(),
                processDacl, nullptr, FALSE,
                CREATE_SUSPENDED | CREATE_NO_WINDOW,
                nullptr, nullptr, &startup, &p) != FALSE,
                "A728_CREATE_ONLY_OWN_SUSPENDED_EXE_FAILED");
        process.Reset(p.hProcess);
        thread.Reset(p.hThread);
        pid = p.dwProcessId;
        if (!AssignProcessToJobObject(job.Get(), process.Get())) {
            (void)TerminateProcess(process.Get(), 67); // exact OWN suspended child
            (void)WaitForSingleObject(process.Get(), kStopWaitMs);
            throw std::runtime_error("A728_ASSIGN_OWN_CHILD_JOB_FAILED");
        }
        BOOL member = FALSE;
        Require(IsProcessInJob(process.Get(), job.Get(), &member) != FALSE &&
                member, "A728_CHILD_NOT_IN_PRECREATED_JOB");
        Require(GetProcessId(process.Get()) == pid && pid != 0,
                "A728_OWN_CHILD_PROCESS_HANDLE_OR_PID_CHANGED");
        std::array<wchar_t,32768> image{};
        DWORD n = static_cast<DWORD>(image.size());
        Require(QueryFullProcessImageNameW(process.Get(), 0,
                image.data(), &n) != FALSE &&
                _wcsicmp(exe.c_str(), image.data()) == 0,
                "A728_OWN_CHILD_IMAGE_NOT_SELF");
        Require(WaitForSingleObject(process.Get(), 0) == WAIT_TIMEOUT,
                "A728_SUSPENDED_CHILD_NOT_ALIVE");
    }
    void VerifyLogon(const OwnToken& own) const {
        HANDLE raw = nullptr;
        Require(OpenProcessToken(process.Get(), TOKEN_QUERY, &raw) != FALSE,
                "A728_CHILD_TOKEN_QUERY_FAILED");
        Handle token(raw);
        TOKEN_STATISTICS stats{};
        DWORD n = 0;
        Require(GetTokenInformation(token.Get(), TokenStatistics,
                &stats, sizeof(stats), &n) != FALSE &&
                n == sizeof(stats) &&
                stats.AuthenticationId.LowPart == own.authId.LowPart &&
                stats.AuthenticationId.HighPart == own.authId.HighPart,
                "A728_CHILD_NOT_SAME_LOGON");
    }
    void Finish() noexcept {
        if (finished) return;
        finished = true;
        const bool closed = job.Close();
        const bool ended = process.Valid() &&
            WaitForSingleObject(process.Get(), kStopWaitMs) == WAIT_OBJECT_0;
        const bool threadClosed = thread.Close();
        cleanupConfirmed = closed && ended && threadClosed;
    }
    ~OwnSuspendedChild() noexcept { Finish(); }
};
void VerifyActualProcessDacl(const OwnSuspendedChild& target,
                             const OwnToken& own) {
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD status = GetSecurityInfo(target.process.Get(), SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &owner, nullptr, &dacl, nullptr, &sd);
    Require(status == ERROR_SUCCESS && sd && dacl && owner,
            "A728_CREATE_TIME_PROCESS_DACL_READBACK_FAILED");
    Allocated sdOwner(sd);
    Require(EqualSid(owner, own.ownerSid) != FALSE,
            "A728_CREATED_PROCESS_OWNER_NOT_EXPECTED");
    BOOL present = FALSE, defaulted = TRUE;
    PACL embedded = nullptr;
    Require(GetSecurityDescriptorDacl(sd, &present, &embedded,
                &defaulted) != FALSE &&
            present && embedded == dacl,
            "A728_CREATED_PROCESS_DACL_NOT_EXPLICIT");
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    Require(GetSecurityDescriptorControl(sd, &control, &revision) != FALSE &&
            (control & SE_DACL_PROTECTED) != 0,
            "A728_CREATED_PROCESS_DACL_NOT_PROTECTED");
    ACL_SIZE_INFORMATION info{};
    Require(GetAclInformation(dacl, &info, sizeof(info),
               AclSizeInformation) != FALSE && info.AceCount == 2,
            "A728_UNEXPECTED_PROCESS_DACL_ACE_COUNT");
    void* rawLogon = nullptr;
    void* rawOwner = nullptr;
    Require(GetAce(dacl, 0, &rawLogon) != FALSE && rawLogon &&
            GetAce(dacl, 1, &rawOwner) != FALSE && rawOwner,
            "A728_CREATED_PROCESS_DACL_ACE_LOOKUP_FAILED");
    const auto* logonAce =
        reinterpret_cast<const ACCESS_ALLOWED_ACE*>(rawLogon);
    const auto* ownerAce =
        reinterpret_cast<const ACCESS_ALLOWED_ACE*>(rawOwner);
    PSID logonSid = reinterpret_cast<PSID>(
        const_cast<DWORD*>(&logonAce->SidStart));
    PSID ownerSid = reinterpret_cast<PSID>(
        const_cast<DWORD*>(&ownerAce->SidStart));
    Require(logonAce->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            logonAce->Mask == kSecurityRead &&
            EqualSid(logonSid, own.logon) != FALSE &&
            ownerAce->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            ownerAce->Mask == READ_CONTROL &&
            EqualSid(ownerSid, own.ownerRightsSid) != FALSE,
            "A728_ACTUAL_PROCESS_ACE_MASK_OR_SID_CHANGED");
    Require((kSecurityRead & (PROCESS_DUP_HANDLE |
            PROCESS_TERMINATE | WRITE_DAC | WRITE_OWNER |
            PROCESS_CREATE_THREAD)) == 0,
            "A728_HARDENED_PROCESS_DACL_TOO_BROAD");
}
void RequireOpenDenied(const char* name, DWORD access, DWORD ownedPid) {
    HANDLE found = OpenProcess(access, FALSE, ownedPid);
    const DWORD code = found ? ERROR_SUCCESS : GetLastError();
    if (found) (void)CloseHandle(found);
    std::cout << name << "_ERROR=" << code << "\n";
    Require(!found && code == ERROR_ACCESS_DENIED,
            "A728_HARDENED_PROCESS_REOPEN_FORBIDDEN_RIGHT_GRANTED");
}
void RunOnlyOwnProcessSecurityCases() {
    (void)OwnExecutable();
    OwnToken own;
    CreatedSecureDescriptor hardenedAttrs(own);
    OwnSuspendedChild hardened(&hardenedAttrs.attrs);
    hardened.VerifyLogon(own);
    VerifyActualProcessDacl(hardened, own);
    std::cout << "A728_CASE_PASSED HARDENED_CREATE_TIME_EXACT_PROCESS_DACL\n";
    // Create both children using this disposable process's unchanged primary
    // token before beginning the temporary restricted-thread access checks.
    OwnSuspendedChild control(nullptr); // independent default process DACL
    control.VerifyLogon(own);
    const DWORD defaultPid = GetProcessId(control.process.Get());
    Require(defaultPid == control.pid && defaultPid != hardened.pid &&
            defaultPid != GetCurrentProcessId(),
            "A728_CONTROL_DEFAULT_PID_NOT_OWN_DISTINCT_CHILD");
    RestrictedSelfThread thread(own);
    thread.VerifyActualThreadToken();

    const DWORD hardenedPid = GetProcessId(hardened.process.Get());
    Require(hardenedPid == hardened.pid &&
            hardenedPid != GetCurrentProcessId(),
            "A728_HARDENED_PID_NOT_SELF_CREATED_CHILD");
    Handle narrow(OpenProcess(kSecurityRead, FALSE, hardenedPid));
    const DWORD narrowErr = narrow.Valid() ? ERROR_SUCCESS : GetLastError();
    std::cout << "A728_HARDENED_OPEN_QUERY_WAIT_READCONTROL_ERROR="
              << narrowErr << "\n";
    Require(narrow.Valid() && GetProcessId(narrow.Get()) == hardenedPid &&
            WaitForSingleObject(narrow.Get(), 0) == WAIT_TIMEOUT,
            "A728_HARDENED_QUERY_WAIT_READCONTROL_NOT_ALLOWED");
    VerifyActualProcessDacl(hardened, own);
    std::cout << "A728_CASE_PASSED HARDENED_NARROW_QUERY_WAIT_ALLOWED\n";

    RequireOpenDenied("A728_HARDENED_OPEN_DUP", PROCESS_DUP_HANDLE, hardenedPid);
    std::cout << "A728_CASE_PASSED HARDENED_FRESH_DUP_OPEN_DENIED\n";
    RequireOpenDenied("A728_HARDENED_OPEN_WRITE_DAC", WRITE_DAC, hardenedPid);
    std::cout << "A728_CASE_PASSED HARDENED_OWNER_WRITE_DAC_DENIED\n";
    RequireOpenDenied("A728_HARDENED_OPEN_TERMINATE", PROCESS_TERMINATE,
                      hardenedPid);
    std::cout << "A728_CASE_PASSED HARDENED_FRESH_TERMINATE_DENIED\n";

    Handle controlFresh(OpenProcess(PROCESS_DUP_HANDLE |
           PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
           FALSE, defaultPid));
    const DWORD controlErr =
        controlFresh.Valid() ? ERROR_SUCCESS : GetLastError();
    std::cout << "A728_DEFAULT_OPEN_DUP_ERROR=" << controlErr << "\n";
    Require(controlFresh.Valid() &&
            GetProcessId(controlFresh.Get()) == defaultPid,
            "A728_DEFAULT_DACL_CONTROL_NOT_GRANTED_DUP");
    std::cout << "A728_CASE_PASSED DEFAULT_CHILD_FRESH_DUP_OPEN_ALLOWED\n";

    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Require(event.Valid(), "A728_SELF_EVENT_NOT_CREATED");
    HANDLE remoteDefault = nullptr;
    Require(DuplicateHandle(GetCurrentProcess(), event.Get(),
              control.process.Get(), &remoteDefault, SYNCHRONIZE,
              FALSE, 0) != FALSE && remoteDefault,
            "A728_DEFAULT_CHILD_EVENT_SEED_FAILED");
    Handle controlDuplicate;
    HANDLE fromDefault = nullptr;
    Require(DuplicateHandle(controlFresh.Get(), remoteDefault,
              GetCurrentProcess(), &fromDefault, SYNCHRONIZE,
              FALSE, 0) != FALSE && fromDefault,
            "A728_DEFAULT_FRESH_DUP_PROCESS_HANDLE_FAILED");
    controlDuplicate.Reset(fromDefault);
    Require(WaitForSingleObject(controlDuplicate.Get(), 0) == WAIT_TIMEOUT,
            "A728_DEFAULT_EVENT_INITIAL_STATE_WRONG");
    std::cout << "A728_CASE_PASSED DEFAULT_CHILD_FRESH_HANDLE_DUP_WORKS\n";

    // A hardened process DACL does not revoke handles the creator already
    // holds. Check this separately to avoid claiming stronger protection.
    HANDLE remoteHardened = nullptr;
    Require(DuplicateHandle(GetCurrentProcess(), event.Get(),
             hardened.process.Get(), &remoteHardened, SYNCHRONIZE,
             FALSE, 0) != FALSE && remoteHardened,
            "A728_CREATOR_RETAINED_HANDLE_CANNOT_SEED_EVENT");
    Handle fromCreator;
    HANDLE copy = nullptr;
    Require(DuplicateHandle(hardened.process.Get(), remoteHardened,
             GetCurrentProcess(), &copy, SYNCHRONIZE, FALSE, 0) != FALSE &&
            copy, "A728_CREATOR_RETAINED_PROCESS_HANDLE_UNEXPECTEDLY_REVOKED");
    fromCreator.Reset(copy);
    Require(SetEvent(event.Get()) != FALSE &&
            WaitForSingleObject(fromCreator.Get(), 0) == WAIT_OBJECT_0 &&
            WaitForSingleObject(controlDuplicate.Get(), 0) == WAIT_OBJECT_0,
            "A728_DUPLICATED_OBJECT_NOT_SAME_SIGNALED_EVENT");
    std::cout << "A728_CASE_PASSED CREATOR_RETAINED_HANDLE_STILL_DUP_CAPABLE\n";

    Require(fromCreator.Close() && controlDuplicate.Close() &&
            event.Close() && controlFresh.Close() && narrow.Close(),
            "A728_OWN_TEST_HANDLES_NOT_CLOSED");
    thread.Stop();
    std::cout << "A728_THREAD_IMPERSONATION_REVERTED_CONFIRMED\n";
    hardened.Finish();
    control.Finish();
    Require(hardened.cleanupConfirmed && control.cleanupConfirmed,
            "A728_BOTH_PRIVATE_JOBS_NOT_CLEANED_OR_CHILDREN_ALIVE");
    std::cout << "A728_CASE_PASSED BOTH_SUSPENDED_JOBS_KILL_CLOSE_CONFIRMED\n";
    std::cout << "A728_NINE_WFP_FREE_WINDOWS_CASES_PASSED=9\n";
    std::cout << "A728_NO_EXTERNAL_PROCESS_OPENED_OR_CHANGED\n";
    std::cout << "A728_PROCESS_PRIMARY_TOKEN_UNMODIFIED\n";
    std::cout << "A728_ONLY_DISPOSABLE_THREAD_RESTRICTED_IMPERSONATION\n";
    std::cout << "A728_CREATOR_HANDLE_AND_PRIVILEGED_ADMIN_REMAIN_RISKS\n";
    std::cout << "A728_NOT_CROSS_USER_OR_NAMED_PIPE_AUTHENTICATION\n";
    std::cout << "A728_NO_WFP_HOST_NETWORK_OR_REAL_CLAUDE\n";
    std::cout << "A728_PRODUCTION_AUTHORIZED=False\n" << std::flush;
}
} // namespace fixture

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 2 && argv &&
            wcscmp(argv[1], L"--a728-never-resume") == 0)
            return 87; // disposable child never resumed by parent
        fixture::Require(argc == 1, "A728_UNREVIEWED_ARGUMENTS");
        fixture::RunOnlyOwnProcessSecurityCases();
        return 0;
    } catch (const std::exception& failure) {
        std::cerr << "A728_FIXTURE_FAILED " << failure.what() << "\n" << std::flush;
        return 4;
    }
}
