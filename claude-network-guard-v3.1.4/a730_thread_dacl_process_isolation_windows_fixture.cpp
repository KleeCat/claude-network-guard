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
constexpr ACCESS_MASK kThreadRead =
    THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL;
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
    Require(n > 0 && n < buffer.size(), "A730_SELF_MODULE_PATH_FAILED");
    std::wstring exe(buffer.data(), n);
    const size_t last = exe.find_last_of(L"\\/");
    Require(exe.substr(last == std::wstring::npos ? 0 : last+1) ==
            L"CNG-A730-thread.exe", "A730_ONLY_EXACT_SELF_EXE_ALLOWED");
    return exe;
}
std::vector<BYTE> TokenInfo(HANDLE token, TOKEN_INFORMATION_CLASS what) {
    DWORD n = 0;
    (void)GetTokenInformation(token, what, nullptr, 0, &n);
    Require(GetLastError() == ERROR_INSUFFICIENT_BUFFER && n > 0,
            "A730_TOKEN_SIZE_NOT_RETURNED");
    std::vector<BYTE> data(n);
    Require(GetTokenInformation(token, what, data.data(), n, &n) != FALSE,
            "A730_TOKEN_INFORMATION_FAILED");
    return data;
}
bool HasEnabledSeDebug(HANDLE token) {
    const std::vector<BYTE> privileges = TokenInfo(token, TokenPrivileges);
    const auto* allPrivileges =
        reinterpret_cast<const TOKEN_PRIVILEGES*>(privileges.data());
    LUID debug{};
    Require(LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &debug) != FALSE,
            "A730_DEBUG_PRIVILEGE_ID_LOOKUP_FAILED");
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
                "A730_OWN_PROCESS_TOKEN_ONLY");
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
                "A730_EXPECT_ONE_ENABLED_LOGON_SID");
        owner = TokenInfo(token.Get(), TokenOwner);
        ownerSid = reinterpret_cast<TOKEN_OWNER*>(owner.data())->Owner;
        Require(ownerSid && IsValidSid(ownerSid), "A730_TOKEN_OWNER_INVALID");
        LPWSTR encoded = nullptr;
        Require(ConvertSidToStringSidW(logon, &encoded) != FALSE,
                "A730_LOGON_SID_ENCODING_FAILED");
        Allocated encodedMemory(encoded);
        logonString = encoded; // user/logon SID never printed
        PSID rights = nullptr;
        Require(ConvertStringSidToSidW(L"S-1-3-4", &rights) != FALSE,
                "A730_OWNER_RIGHTS_SID_CREATE_FAILED");
        ownerRightsSidAllocation.p = rights;
        ownerRightsSid = rights;
        TOKEN_STATISTICS stats{};
        DWORD n = 0;
        Require(GetTokenInformation(token.Get(), TokenStatistics, &stats,
                sizeof(stats), &n) != FALSE && n == sizeof(stats),
                "A730_OWN_LOGON_ID_QUERY_FAILED");
        authId = stats.AuthenticationId;
        initialDebugEnabled = HasEnabledSeDebug(token.Get());
        std::cout << "A730_ORIGINAL_RUNNER_SEDEBUG_ENABLED="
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
                "A730_CREATE_SELF_RESTRICTED_TOKEN_FAILED");
        reduced.Reset(raw);
        HANDLE imp = nullptr;
        Require(DuplicateTokenEx(reduced.Get(),
                    TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
                    SecurityImpersonation, TokenImpersonation, &imp) != FALSE,
                "A730_DUPLICATE_SELF_RESTRICTED_IMPERSONATION_FAILED");
        impersonation.Reset(imp);
        // Check the generated token before impersonation; the original
        // process token is never modified, enabled or weakened.
        Require(!HasEnabledSeDebug(impersonation.Get()),
                "A730_RESTRICTED_THREAD_SEDEBUG_MUST_NOT_BE_ENABLED");
        Require(ImpersonateLoggedOnUser(impersonation.Get()) != FALSE,
                "A730_SELF_ONLY_IMPERSONATION_FAILED");
        active = true; // no throwing operation after this in constructor
    }
    void VerifyActualThreadToken() const {
        Require(active, "A730_RESTRICTED_TOKEN_NOT_ACTIVE");
        HANDLE raw = nullptr;
        Require(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY,
                    FALSE, &raw) != FALSE,
                "A730_ACTUAL_THREAD_IMPERSONATION_TOKEN_MISSING");
        Handle threadToken(raw);
        Require(!HasEnabledSeDebug(threadToken.Get()),
                "A730_THREAD_SEDEBUG_STILL_ENABLED");
        std::cout << "A730_RESTRICTED_THREAD_SEDEBUG_DISABLED_CONFIRMED\n";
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
    explicit CreatedSecureDescriptor(const OwnToken& own, bool forThread) {
        // Process DACL 0x00121000, THREAD DACL 0x00120800:
        // each allows only query-limited/synchronize/read-control to logon
        // SID, plus OWNER RIGHTS read-control only; never SET_CONTEXT.
        const std::wstring sddl =
            std::wstring(forThread ?
                L"D:P(A;;0x00120800;;;" : L"D:P(A;;0x00121000;;;") +
            own.logonString + L")(A;;0x00020000;;;S-1-3-4)";
        PSECURITY_DESCRIPTOR sd = nullptr;
        Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) != FALSE,
                "A730_CREATE_TIME_SDDL_INVALID");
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

    explicit OwnSuspendedChild(SECURITY_ATTRIBUTES* processDacl,
                               SECURITY_ATTRIBUTES* threadDacl) {
        const std::wstring exe = OwnExecutable();
        job.Reset(CreateJobObjectW(nullptr, nullptr));
        Require(job.Valid(), "A730_OWN_JOB_CREATION_FAILED");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
        info.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        Require(SetInformationJobObject(job.Get(),
                JobObjectExtendedLimitInformation, &info, sizeof(info)) != FALSE,
                "A730_OWN_JOB_KILL_ON_CLOSE_CONFIG_FAILED");
        std::wstring args = L"\"" + exe + L"\" --a730-never-resume";
        std::vector<wchar_t> cmd(args.begin(), args.end());
        cmd.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION p{};
        Require(CreateProcessW(exe.c_str(), cmd.data(),
                processDacl, threadDacl, FALSE,
                CREATE_SUSPENDED | CREATE_NO_WINDOW,
                nullptr, nullptr, &startup, &p) != FALSE,
                "A730_CREATE_ONLY_OWN_SUSPENDED_EXE_FAILED");
        process.Reset(p.hProcess);
        thread.Reset(p.hThread);
        pid = p.dwProcessId;
        if (!AssignProcessToJobObject(job.Get(), process.Get())) {
            (void)TerminateProcess(process.Get(), 67); // exact OWN suspended child
            (void)WaitForSingleObject(process.Get(), kStopWaitMs);
            throw std::runtime_error("A730_ASSIGN_OWN_CHILD_JOB_FAILED");
        }
        BOOL member = FALSE;
        Require(IsProcessInJob(process.Get(), job.Get(), &member) != FALSE &&
                member, "A730_CHILD_NOT_IN_PRECREATED_JOB");
        Require(GetProcessId(process.Get()) == pid && pid != 0,
                "A730_OWN_CHILD_PROCESS_HANDLE_OR_PID_CHANGED");
        std::array<wchar_t,32768> image{};
        DWORD n = static_cast<DWORD>(image.size());
        Require(QueryFullProcessImageNameW(process.Get(), 0,
                image.data(), &n) != FALSE &&
                _wcsicmp(exe.c_str(), image.data()) == 0,
                "A730_OWN_CHILD_IMAGE_NOT_SELF");
        Require(WaitForSingleObject(process.Get(), 0) == WAIT_TIMEOUT,
                "A730_SUSPENDED_CHILD_NOT_ALIVE");
    }
    void VerifyLogon(const OwnToken& own) const {
        HANDLE raw = nullptr;
        Require(OpenProcessToken(process.Get(), TOKEN_QUERY, &raw) != FALSE,
                "A730_CHILD_TOKEN_QUERY_FAILED");
        Handle token(raw);
        TOKEN_STATISTICS stats{};
        DWORD n = 0;
        Require(GetTokenInformation(token.Get(), TokenStatistics,
                &stats, sizeof(stats), &n) != FALSE &&
                n == sizeof(stats) &&
                stats.AuthenticationId.LowPart == own.authId.LowPart &&
                stats.AuthenticationId.HighPart == own.authId.HighPart,
                "A730_CHILD_NOT_SAME_LOGON");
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
            "A730_CREATE_TIME_PROCESS_DACL_READBACK_FAILED");
    Allocated sdOwner(sd);
    Require(EqualSid(owner, own.ownerSid) != FALSE,
            "A730_CREATED_PROCESS_OWNER_NOT_EXPECTED");
    BOOL present = FALSE, defaulted = TRUE;
    PACL embedded = nullptr;
    Require(GetSecurityDescriptorDacl(sd, &present, &embedded,
                &defaulted) != FALSE &&
            present && embedded == dacl,
            "A730_CREATED_PROCESS_DACL_NOT_EXPLICIT");
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    Require(GetSecurityDescriptorControl(sd, &control, &revision) != FALSE &&
            (control & SE_DACL_PROTECTED) != 0,
            "A730_CREATED_PROCESS_DACL_NOT_PROTECTED");
    ACL_SIZE_INFORMATION info{};
    Require(GetAclInformation(dacl, &info, sizeof(info),
               AclSizeInformation) != FALSE && info.AceCount == 2,
            "A730_UNEXPECTED_PROCESS_DACL_ACE_COUNT");
    void* rawLogon = nullptr;
    void* rawOwner = nullptr;
    Require(GetAce(dacl, 0, &rawLogon) != FALSE && rawLogon &&
            GetAce(dacl, 1, &rawOwner) != FALSE && rawOwner,
            "A730_CREATED_PROCESS_DACL_ACE_LOOKUP_FAILED");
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
            "A730_ACTUAL_PROCESS_ACE_MASK_OR_SID_CHANGED");
    Require((kSecurityRead & (PROCESS_DUP_HANDLE |
            PROCESS_TERMINATE | WRITE_DAC | WRITE_OWNER |
            PROCESS_CREATE_THREAD)) == 0,
            "A730_HARDENED_PROCESS_DACL_TOO_BROAD");
}
void VerifyRealThreadDacl(HANDLE thread, const OwnToken& own) {
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD err = GetSecurityInfo(thread, SE_KERNEL_OBJECT,
             OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
             &owner, nullptr, &dacl, nullptr, &sd);
    Require(err == ERROR_SUCCESS && owner && dacl && sd,
            "A730_CREATED_THREAD_DACL_READBACK_FAILED");
    Allocated holder(sd);
    Require(EqualSid(owner, own.ownerSid) != FALSE,
            "A730_ACTUAL_THREAD_OWNER_MISMATCH");
    BOOL present = FALSE, defaulted = TRUE;
    PACL nested = nullptr;
    Require(GetSecurityDescriptorDacl(sd, &present, &nested,
              &defaulted) != FALSE && present && nested == dacl,
            "A730_THREAD_DACL_NOT_PRESENT");
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    Require(GetSecurityDescriptorControl(sd, &control, &revision) != FALSE &&
            (control & SE_DACL_PROTECTED) != 0,
            "A730_THREAD_DACL_NOT_PROTECTED_FROM_CREATION");
    ACL_SIZE_INFORMATION info{};
    Require(GetAclInformation(dacl, &info, sizeof(info),
               AclSizeInformation) != FALSE && info.AceCount == 2,
            "A730_THREAD_EXTRA_OR_MISSING_DACL_ACE");
    void* firstRaw = nullptr;
    void* secondRaw = nullptr;
    Require(GetAce(dacl, 0, &firstRaw) != FALSE && firstRaw &&
            GetAce(dacl, 1, &secondRaw) != FALSE && secondRaw,
            "A730_THREAD_DACL_ACE_LOOKUP_FAILED");
    const auto* first = reinterpret_cast<const ACCESS_ALLOWED_ACE*>(firstRaw);
    const auto* second = reinterpret_cast<const ACCESS_ALLOWED_ACE*>(secondRaw);
    PSID logon = reinterpret_cast<PSID>(const_cast<DWORD*>(&first->SidStart));
    PSID ownerRights =
        reinterpret_cast<PSID>(const_cast<DWORD*>(&second->SidStart));
    Require(first->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            first->Mask == kThreadRead &&
            EqualSid(logon, own.logon) != FALSE &&
            second->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            second->Mask == READ_CONTROL &&
            EqualSid(ownerRights, own.ownerRightsSid) != FALSE,
            "A730_CREATED_THREAD_ACL_SID_OR_MASK_CHANGED");
    Require((kThreadRead & (THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME |
              THREAD_TERMINATE | WRITE_DAC | WRITE_OWNER)) == 0,
            "A730_HARDENED_THREAD_ALLOW_ACE_TOO_BROAD");
}
void OpenThreadMustDeny(const char* label, DWORD rights, DWORD threadId) {
    HANDLE maybe = OpenThread(rights, FALSE, threadId);
    const DWORD code = maybe ? ERROR_SUCCESS : GetLastError();
    if (maybe) (void)CloseHandle(maybe);
    std::cout << label << "_WIN32=" << code << "\n";
    Require(!maybe && code == ERROR_ACCESS_DENIED,
            "A730_HARDENED_THREAD_UNAUTHORIZED_ACCESS_GRANTED");
}
void RunThreadObjectRightsChecks() {
    (void)OwnExecutable();
    OwnToken own;
    CreatedSecureDescriptor processAcl(own, false);
    CreatedSecureDescriptor threadAcl(own, true);

    // Both processes use the same protected PROCESS DACL at creation.
    // Only the lpThreadAttributes differs; neither thread is resumed.
    OwnSuspendedChild defaultThread(&processAcl.attrs, nullptr);
    OwnSuspendedChild hardenedThread(&processAcl.attrs, &threadAcl.attrs);
    defaultThread.VerifyLogon(own);
    hardenedThread.VerifyLogon(own);
    VerifyActualProcessDacl(defaultThread, own);
    VerifyActualProcessDacl(hardenedThread, own);
    std::cout << "A730_CASE_PASSED TWO_SUSPENDED_PROCESSES_BOTH_PROCESS_DACL_HARDENED\n";

    VerifyRealThreadDacl(hardenedThread.thread.Get(), own);
    std::cout << "A730_CASE_PASSED CREATE_TIME_EXACT_THREAD_OWNER_RIGHTS_DACL\n";

    const DWORD hardenedTid = GetThreadId(hardenedThread.thread.Get());
    const DWORD defaultTid = GetThreadId(defaultThread.thread.Get());
    Require(hardenedTid != 0 && defaultTid != 0 &&
            hardenedTid != defaultTid &&
            GetProcessId(hardenedThread.process.Get()) == hardenedThread.pid &&
            GetProcessId(defaultThread.process.Get()) == defaultThread.pid,
            "A730_THREAD_IDENTITIES_NOT_TWO_DISTINCT_SELF_CHILDREN");

    RestrictedSelfThread restricted(own);
    restricted.VerifyActualThreadToken();
    Handle narrow(OpenThread(kThreadRead, FALSE, hardenedTid));
    const DWORD readErr = narrow.Valid() ? ERROR_SUCCESS : GetLastError();
    std::cout << "A730_HARDENED_THREAD_QUERY_WAIT_WIN32=" << readErr << "\n";
    Require(narrow.Valid() &&
            GetThreadId(narrow.Get()) == hardenedTid &&
            GetProcessIdOfThread(narrow.Get()) == hardenedThread.pid &&
            WaitForSingleObject(narrow.Get(), 0) == WAIT_TIMEOUT,
            "A730_THREAD_QUERY_WAIT_DENIED_BY_HARDENED_DACL");
    std::cout << "A730_CASE_PASSED HARDENED_THREAD_QUERY_AND_WAIT_ALLOWED\n";

    OpenThreadMustDeny("A730_HARDENED_THREAD_SET_CONTEXT",
                       THREAD_SET_CONTEXT, hardenedTid);
    std::cout << "A730_CASE_PASSED HARDENED_THREAD_SET_CONTEXT_DENIED\n";
    OpenThreadMustDeny("A730_HARDENED_THREAD_SUSPEND_RESUME",
                       THREAD_SUSPEND_RESUME, hardenedTid);
    std::cout << "A730_CASE_PASSED HARDENED_THREAD_SUSPEND_RESUME_DENIED\n";
    OpenThreadMustDeny("A730_HARDENED_THREAD_TERMINATE",
                       THREAD_TERMINATE, hardenedTid);
    std::cout << "A730_CASE_PASSED HARDENED_THREAD_TERMINATE_DENIED\n";

    Handle defaultSetContext(OpenThread(THREAD_SET_CONTEXT, FALSE, defaultTid));
    const DWORD contextErr = defaultSetContext.Valid() ?
                            ERROR_SUCCESS : GetLastError();
    std::cout << "A730_DEFAULT_THREAD_SET_CONTEXT_WIN32=" << contextErr << "\n";
    Require(defaultSetContext.Valid(),
            "A730_DEFAULT_THREAD_DACL_CONTROL_NOT_GRANTED_SET_CONTEXT");
    std::cout << "A730_CASE_PASSED DEFAULT_THREAD_SET_CONTEXT_OPEN_ALLOWED\n";

    Handle defaultSuspend(OpenThread(THREAD_SUSPEND_RESUME, FALSE, defaultTid));
    const DWORD suspendErr = defaultSuspend.Valid() ?
                            ERROR_SUCCESS : GetLastError();
    std::cout << "A730_DEFAULT_THREAD_SUSPEND_RESUME_WIN32=" << suspendErr << "\n";
    Require(defaultSuspend.Valid(),
            "A730_DEFAULT_THREAD_DACL_CONTROL_NOT_GRANTED_SUSPEND_RESUME");
    std::cout << "A730_CASE_PASSED DEFAULT_THREAD_SUSPEND_RESUME_OPEN_ALLOWED\n";

    // DACL cannot retroactively revoke CreateProcess's retained primary
    // thread handle. Verify capability *without* invoking SetThreadContext.
    Handle creatorCopy;
    HANDLE rawCopy = nullptr;
    Require(DuplicateHandle(GetCurrentProcess(), hardenedThread.thread.Get(),
               GetCurrentProcess(), &rawCopy, THREAD_SET_CONTEXT, FALSE, 0) != FALSE &&
            rawCopy != nullptr && rawCopy != INVALID_HANDLE_VALUE,
            "A730_RETAINED_CREATOR_THREAD_CONTEXT_CAPABILITY_MISSING");
    creatorCopy.Reset(rawCopy);
    DWORD flags = HANDLE_FLAG_INHERIT;
    Require(GetHandleInformation(creatorCopy.Get(), &flags) != FALSE &&
            (flags & HANDLE_FLAG_INHERIT) == 0,
            "A730_COPY_OF_CREATOR_THREAD_HANDLE_INHERITABLE");
    std::cout << "A730_CASE_PASSED CREATOR_RETAINED_FULL_THREAD_HANDLE_STILL_PRIVILEGED\n";

    Require(creatorCopy.Close() && defaultSetContext.Close() &&
            defaultSuspend.Close() && narrow.Close(),
            "A730_EXACT_THREAD_TEST_HANDLES_NOT_CLOSED");
    restricted.Stop();
    std::cout << "A730_TEMPORARY_THREAD_IMPERSONATION_REVERTED\n";

    defaultThread.Finish();
    hardenedThread.Finish();
    Require(defaultThread.cleanupConfirmed && hardenedThread.cleanupConfirmed,
            "A730_BOTH_PRIVATE_JOBS_CHILDREN_EXIT_NOT_CONFIRMED");
    std::cout << "A730_CASE_PASSED BOTH_SUSPENDED_CHILD_JOBS_CLOSED_AND_EXIT_CONFIRMED\n";

    std::cout << "A730_TEN_WFP_FREE_WINDOWS_CASES_PASSED=10\n";
    std::cout << "A730_NO_SET_THREAD_CONTEXT_OR_THREAD_RESUME_EXECUTED\n";
    std::cout << "A730_PROCESS_DACL_ALONE_NOT_THREAD_DACL\n";
    std::cout << "A730_NO_CROSS_USER_OR_PRIVILEGED_ATTACK_PROOF\n";
    std::cout << "A730_NO_WFP_NETWORK_HOST_OR_REAL_CLAUDE\n";
    std::cout << "A730_PRODUCTION_AUTHORIZED=False\n" << std::flush;
}
} // namespace fixture

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 2 && argv &&
            wcscmp(argv[1], L"--a730-never-resume") == 0)
            return 87; // disposable child never resumed by parent
        fixture::Require(argc == 1, "A730_UNREVIEWED_ARGUMENTS");
        fixture::RunThreadObjectRightsChecks();
        return 0;
    } catch (const std::exception& failure) {
        std::cerr << "A730_FIXTURE_FAILED " << failure.what() << "\n" << std::flush;
        return 4;
    }
}
