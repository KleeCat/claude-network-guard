// A.7.29: WFP-free, disposable self-only Win32 capability quarantine fixture.
// First CreateProcessW uses narrow process-object DACL + OWNER RIGHTS. The
// parent copies a limited query/wait PROCESS handle, closes the original
// creation-time high-capability handle, then verifies denial using that limited
// handle and a fresh OpenProcess under a restricted thread impersonation token.
// Exactly ONE OWN SUSPENDED self EXE, ONE PRIVATE kill-on-close Job, ONE Event.
// Never modify HOST process token, external process, network, firewall or WFP.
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
constexpr ACCESS_MASK kLow = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
constexpr ACCESS_MASK kClientAllowed = kLow | READ_CONTROL;
constexpr DWORD kExitWaitMs = 5000;
void Require(bool v, const char* reason) {
    if (!v) throw std::runtime_error(reason);
}
struct Handle {
    HANDLE h = nullptr;
    explicit Handle(HANDLE value = nullptr) noexcept : h(value) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    bool Valid() const noexcept { return h && h != INVALID_HANDLE_VALUE; }
    HANDLE Get() const noexcept { return h; }
    void Reset(HANDLE value) noexcept { (void)Close(); h = value; }
    bool Close() noexcept {
        const bool ok = !Valid() || CloseHandle(h) != FALSE;
        h = nullptr;
        return ok;
    }
    ~Handle() noexcept { (void)Close(); }
};
struct Allocated {
    HLOCAL ptr = nullptr;
    explicit Allocated(HLOCAL v = nullptr) noexcept : ptr(v) {}
    Allocated(const Allocated&) = delete;
    Allocated& operator=(const Allocated&) = delete;
    ~Allocated() noexcept { if(ptr) (void)LocalFree(ptr); }
};
std::wstring OnlyOwnExecutable() {
    std::array<wchar_t, 32768> buf{};
    const DWORD n = GetModuleFileNameW(nullptr, buf.data(),
                                  static_cast<DWORD>(buf.size()));
    Require(n > 0 && n < buf.size(), "A729_SELF_EXE_LOOKUP_FAILED");
    std::wstring path(buf.data(), n);
    const size_t at = path.find_last_of(L"\\/");
    Require(path.substr(at == std::wstring::npos ? 0 : at+1) ==
            L"CNG-A729-quarantine.exe", "A729_DISPOSABLE_SELF_EXE_ONLY");
    return path;
}
std::vector<BYTE> TokenInfo(HANDLE t, TOKEN_INFORMATION_CLASS cls) {
    DWORD bytes = 0;
    (void)GetTokenInformation(t, cls, nullptr, 0, &bytes);
    Require(GetLastError() == ERROR_INSUFFICIENT_BUFFER && bytes > 0,
            "A729_TOKEN_QUERY_SIZE_FAILED");
    std::vector<BYTE> value(bytes);
    Require(GetTokenInformation(t, cls, value.data(), bytes, &bytes) != FALSE,
            "A729_TOKEN_QUERY_FAILED");
    return value;
}
bool SeDebugIsEnabled(HANDLE token) {
    const auto raw = TokenInfo(token, TokenPrivileges);
    const auto* p = reinterpret_cast<const TOKEN_PRIVILEGES*>(raw.data());
    LUID target{};
    Require(LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &target) != FALSE,
            "A729_SEDEBUG_LUID_NOT_FOUND");
    for (DWORD i=0; i<p->PrivilegeCount; ++i) {
        const auto& v = p->Privileges[i];
        if (v.Luid.LowPart == target.LowPart &&
            v.Luid.HighPart == target.HighPart)
            return (v.Attributes & SE_PRIVILEGE_ENABLED) != 0;
    }
    return false;
}
struct OwnToken {
    Handle token;
    std::vector<BYTE> groups;
    std::vector<BYTE> owner;
    PSID logon = nullptr;
    PSID ownerSid = nullptr;
    Allocated ownerRightsMemory;
    PSID ownerRightsSid = nullptr;
    std::wstring encodedLogon;
    LUID authenticationId{};
    OwnToken() {
        HANDLE raw = nullptr;
        Require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY |
                  TOKEN_DUPLICATE, &raw) != FALSE, "A729_OWN_TOKEN_ONLY");
        token.Reset(raw);
        groups = TokenInfo(token.Get(), TokenGroups);
        auto* all = reinterpret_cast<TOKEN_GROUPS*>(groups.data());
        DWORD count = 0;
        for (DWORD i=0; i<all->GroupCount; ++i) {
            const SID_AND_ATTRIBUTES& g = all->Groups[i];
            if ((g.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID &&
                (g.Attributes & SE_GROUP_ENABLED) != 0) {
                logon = g.Sid;
                ++count;
            }
        }
        Require(count == 1 && logon && IsValidSid(logon),
                "A729_EXACT_ENABLED_LOGON_SID_REQUIRED");
        owner = TokenInfo(token.Get(), TokenOwner);
        ownerSid = reinterpret_cast<TOKEN_OWNER*>(owner.data())->Owner;
        Require(ownerSid && IsValidSid(ownerSid), "A729_TOKEN_OWNER_INVALID");
        LPWSTR text = nullptr;
        Require(ConvertSidToStringSidW(logon, &text) != FALSE,
                "A729_LOGON_SID_ENCODE_FAILED");
        Allocated encoded(text);
        encodedLogon = text; // no logging of SID or account identity
        PSID rights = nullptr;
        Require(ConvertStringSidToSidW(L"S-1-3-4", &rights) != FALSE,
                "A729_OWNER_RIGHTS_SID_CREATE_FAILED");
        ownerRightsMemory.ptr = rights;
        ownerRightsSid = rights;
        const auto statsRaw = TokenInfo(token.Get(), TokenStatistics);
        authenticationId =
            reinterpret_cast<const TOKEN_STATISTICS*>(statsRaw.data())->AuthenticationId;
        std::cout << "A729_ORIGINAL_PRIMARY_TOKEN_SEDEBUG_ENABLED="
                  << SeDebugIsEnabled(token.Get()) << "\n";
    }
};
struct SecurityAtCreation {
    Allocated sdOwner;
    SECURITY_ATTRIBUTES attrs{};
    explicit SecurityAtCreation(const OwnToken& own) {
        const std::wstring sddl =
          std::wstring(L"D:P(A;;0x00121000;;;") + own.encodedLogon +
          L")(A;;0x00020000;;;S-1-3-4)";
        PSECURITY_DESCRIPTOR sd = nullptr;
        Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                  sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) != FALSE,
                "A729_CREATED_PROCESS_SDDL_FAILED");
        sdOwner.ptr = sd;
        attrs.nLength = sizeof(attrs);
        attrs.lpSecurityDescriptor = sdOwner.ptr;
        attrs.bInheritHandle = FALSE;
    }
};
struct ThreadImpersonation {
    Handle limited;
    Handle impersonation;
    bool active = false;
    explicit ThreadImpersonation(const OwnToken& own) {
        HANDLE raw = nullptr;
        Require(CreateRestrictedToken(own.token.Get(), DISABLE_MAX_PRIVILEGE,
                  0, nullptr, 0, nullptr, 0, nullptr, &raw) != FALSE,
                "A729_RESTRICTED_SELF_TOKEN_CREATION_FAILED");
        limited.Reset(raw);
        HANDLE imp = nullptr;
        Require(DuplicateTokenEx(limited.Get(), TOKEN_QUERY | TOKEN_IMPERSONATE,
                  nullptr, SecurityImpersonation, TokenImpersonation, &imp) != FALSE,
                "A729_SELF_TOKEN_IMPERSONATION_DUP_FAILED");
        impersonation.Reset(imp);
        Require(!SeDebugIsEnabled(impersonation.Get()),
                "A729_SEDEBUG_ENABLED_IN_RESTRICTED_TOKEN");
        Require(ImpersonateLoggedOnUser(impersonation.Get()) != FALSE,
                "A729_SELF_THREAD_IMPERSONATION_FAILED");
        active = true; // no throwing operations follow until ctor returns
    }
    void VerifyActive() {
        HANDLE raw = nullptr;
        Require(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY,
                  FALSE, &raw) != FALSE,
                "A729_NO_ACTUAL_RESTRICTED_THREAD_TOKEN");
        Handle threadToken(raw);
        Require(!SeDebugIsEnabled(threadToken.Get()),
                "A729_RESTRICTED_THREAD_STILL_HAS_SEDEBUG");
        std::cout << "A729_RESTRICTED_THREAD_SEDEBUG_DISABLED\n";
    }
    void Stop() noexcept {
        if (!active) return;
        if (!RevertToSelf()) ExitProcess(92); // only disposable self EXE
        active = false;
    }
    ~ThreadImpersonation() noexcept { Stop(); }
};
struct OwnChild {
    Handle job;
    Handle originalProcess;
    Handle thread;
    Handle reduced;
    DWORD childPid = 0;
    bool done = false;
    bool ended = false;
    OwnChild(const SecurityAtCreation& security, const OwnToken& own) {
        job.Reset(CreateJobObjectW(nullptr, nullptr));
        Require(job.Valid(), "A729_CREATE_PRIVATE_JOB_FAILED");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        Require(SetInformationJobObject(job.Get(),
                 JobObjectExtendedLimitInformation, &limits,
                 sizeof(limits)) != FALSE,
                "A729_CONFIG_KILL_ON_JOB_CLOSE_FAILED");
        const std::wstring exe = OnlyOwnExecutable();
        std::wstring cmd = L"\"" + exe + L"\" --a729-never-resume";
        std::vector<wchar_t> mutableCmd(cmd.begin(), cmd.end());
        mutableCmd.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION info{};
        Require(CreateProcessW(exe.c_str(), mutableCmd.data(),
                 const_cast<SECURITY_ATTRIBUTES*>(&security.attrs),
                 nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW,
                 nullptr, nullptr, &startup, &info) != FALSE,
                "A729_CREATE_ONLY_SELF_SUSPENDED_CHILD_FAILED");
        originalProcess.Reset(info.hProcess);
        thread.Reset(info.hThread);
        childPid = info.dwProcessId;
        if (!AssignProcessToJobObject(job.Get(), originalProcess.Get())) {
            (void)TerminateProcess(originalProcess.Get(), 88); // exact OWN child
            (void)WaitForSingleObject(originalProcess.Get(), kExitWaitMs);
            throw std::runtime_error("A729_FAILED_ASSIGN_OWN_JOB");
        }
        BOOL member = FALSE;
        Require(IsProcessInJob(originalProcess.Get(), job.Get(),
                     &member) != FALSE && member,
                "A729_OWN_CHILD_NOT_IN_PRIVATE_JOB");
        Require(childPid == GetProcessId(originalProcess.Get()) &&
                childPid != GetCurrentProcessId(),
                "A729_EXACT_SELF_CREATED_CHILD_PID_MISMATCH");
        std::array<wchar_t,32768> path{};
        DWORD count=static_cast<DWORD>(path.size());
        Require(QueryFullProcessImageNameW(originalProcess.Get(), 0,
                path.data(), &count) != FALSE &&
                _wcsicmp(path.data(),exe.c_str())==0,
                "A729_OWN_CHILD_IMAGE_NOT_SELF");
        HANDLE childToken = nullptr;
        Require(OpenProcessToken(originalProcess.Get(), TOKEN_QUERY,
                &childToken) != FALSE,
                "A729_OWN_CHILD_TOKEN_NOT_ACCESSIBLE");
        Handle t(childToken);
        const auto stats = TokenInfo(t.Get(), TokenStatistics);
        const LUID id =
           reinterpret_cast<const TOKEN_STATISTICS*>(stats.data())->AuthenticationId;
        Require(id.HighPart == own.authenticationId.HighPart &&
                id.LowPart == own.authenticationId.LowPart,
                "A729_OWN_CHILD_IS_DIFFERENT_LOGON");
        Require(WaitForSingleObject(originalProcess.Get(),0)==WAIT_TIMEOUT,
                "A729_SUSPENDED_CHILD_NOT_ALIVE");
    }
    void Finish() noexcept {
        if (done) return;
        done = true;
        const HANDLE waitHandle =
            reduced.Valid() ? reduced.Get() : originalProcess.Get();
        const bool jobClosed = job.Close();
        const bool childClosed = waitHandle &&
           WaitForSingleObject(waitHandle, kExitWaitMs)==WAIT_OBJECT_0;
        const bool threadClosed = thread.Close();
        ended = jobClosed && childClosed && threadClosed;
    }
    ~OwnChild() noexcept { Finish(); }
};
void CheckActualProcessAcl(HANDLE process, const OwnToken& own) {
    PSID owner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD error = GetSecurityInfo(process, SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &owner,nullptr,&acl,nullptr,&sd);
    Require(error==ERROR_SUCCESS && owner && acl && sd,
            "A729_REAL_PROCESS_DACL_READBACK_FAILED");
    Allocated holder(sd);
    Require(EqualSid(owner,own.ownerSid) != FALSE,
            "A729_PROCESS_OWNER_MISMATCH");
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision=0;
    Require(GetSecurityDescriptorControl(sd,&control,&revision) != FALSE &&
            (control & SE_DACL_PROTECTED)!=0,
            "A729_PROCESS_DACL_NOT_PROTECTED_FROM_CREATION");
    ACL_SIZE_INFORMATION info{};
    Require(GetAclInformation(acl,&info,sizeof(info),
            AclSizeInformation)!=FALSE && info.AceCount==2,
            "A729_PROCESS_DACL_ACE_COUNT_NOT_TWO");
    void* raw0=nullptr;
    void* raw1=nullptr;
    Require(GetAce(acl,0,&raw0)!=FALSE && raw0 &&
            GetAce(acl,1,&raw1)!=FALSE && raw1,
            "A729_PROCESS_DACL_ACE_READ_FAILED");
    const auto* ace0=reinterpret_cast<const ACCESS_ALLOWED_ACE*>(raw0);
    const auto* ace1=reinterpret_cast<const ACCESS_ALLOWED_ACE*>(raw1);
    PSID sid0=reinterpret_cast<PSID>(const_cast<DWORD*>(&ace0->SidStart));
    PSID sid1=reinterpret_cast<PSID>(const_cast<DWORD*>(&ace1->SidStart));
    Require(ace0->Header.AceType==ACCESS_ALLOWED_ACE_TYPE &&
            ace0->Mask==kClientAllowed &&
            EqualSid(sid0,own.logon)!=FALSE &&
            ace1->Header.AceType==ACCESS_ALLOWED_ACE_TYPE &&
            ace1->Mask==READ_CONTROL &&
            EqualSid(sid1,own.ownerRightsSid)!=FALSE,
            "A729_PROCESS_DACL_SID_OR_MASK_MISMATCH");
    Require((kClientAllowed & (PROCESS_DUP_HANDLE |
            PROCESS_TERMINATE | WRITE_DAC | WRITE_OWNER))==0,
            "A729_PROCESS_DACL_FORBIDDEN_RIGHT_PRESENT");
}
void RunNoWfpCapabilityQuarantine() {
    (void)OnlyOwnExecutable();
    OwnToken own;
    SecurityAtCreation security(own);
    OwnChild child(security,own);
    CheckActualProcessAcl(child.originalProcess.Get(),own);
    std::cout<<"A729_CASE_PASSED CREATE_TIME_NARROW_PROCESS_DACL_VERIFIED\n";

    Handle event(CreateEventW(nullptr,TRUE,FALSE,nullptr));
    Require(event.Valid(),"A729_SELF_EVENT_CREATE_FAILED");
    HANDLE remote = nullptr;
    Require(DuplicateHandle(GetCurrentProcess(),event.Get(),
            child.originalProcess.Get(),&remote,SYNCHRONIZE,FALSE,0)!=FALSE &&
            remote && remote!=INVALID_HANDLE_VALUE,
            "A729_SEED_EXACT_CHILD_EVENT_FAILED");
    // remote is valid ONLY in our suspended child process's handle table.
    Handle initialCopy;
    HANDLE fullCopy=nullptr;
    Require(DuplicateHandle(child.originalProcess.Get(),remote,
            GetCurrentProcess(),&fullCopy,SYNCHRONIZE,FALSE,0)!=FALSE &&
            fullCopy, "A729_INITIAL_CREATOR_HANDLE_DUP_FAILED");
    initialCopy.Reset(fullCopy);
    Require(WaitForSingleObject(initialCopy.Get(),0)==WAIT_TIMEOUT,
            "A729_INITIAL_DUP_EVENT_ALREADY_SIGNALED");
    std::cout<<"A729_CASE_PASSED INITIAL_CREATOR_HANDLE_HAS_DUP_CAPABILITY\n";

    HANDLE narrowRaw = nullptr;
    Require(DuplicateHandle(GetCurrentProcess(),
              child.originalProcess.Get(),GetCurrentProcess(),&narrowRaw,
              kLow,FALSE,0)!=FALSE && narrowRaw,
              "A729_CREATE_NONINHERITABLE_REDUCED_PROCESS_HANDLE_FAILED");
    child.reduced.Reset(narrowRaw);
    DWORD flags=HANDLE_FLAG_INHERIT;
    Require(GetHandleInformation(child.reduced.Get(),&flags)!=FALSE &&
            (flags & HANDLE_FLAG_INHERIT)==0,
            "A729_REDUCED_HANDLE_INHERITANCE_ENABLED");
    Require(GetProcessId(child.reduced.Get())==child.childPid &&
            WaitForSingleObject(child.reduced.Get(),0)==WAIT_TIMEOUT,
            "A729_REDUCED_QUERY_OR_WAIT_FAILED");
    BOOL inJob=FALSE;
    Require(IsProcessInJob(child.reduced.Get(),child.job.Get(),&inJob)!=FALSE &&
            inJob, "A729_REDUCED_HANDLE_NOT_SAME_PRIVATE_JOB");
    std::cout<<"A729_CASE_PASSED REDUCED_PROCESS_QUERY_WAIT_JOB_PRESERVED\n";

    // Deliberately drop the ONLY original full PROCESS handle in this fixture.
    Require(child.originalProcess.Close() &&
            !child.originalProcess.Valid(),
            "A729_CREATOR_HIGH_PROCESS_HANDLE_CLOSE_UNCONFIRMED");
    std::cout<<"A729_CASE_PASSED CREATOR_FULL_PROCESS_HANDLE_CLOSED\n";

    HANDLE deniedCopy=nullptr;
    const BOOL result=DuplicateHandle(child.reduced.Get(),remote,
                      GetCurrentProcess(),&deniedCopy,0,FALSE,
                      DUPLICATE_SAME_ACCESS);
    const DWORD deniedCode=result?ERROR_SUCCESS:GetLastError();
    if (result && deniedCopy) (void)CloseHandle(deniedCopy);
    std::cout<<"A729_REDUCED_DUP_WIN32="<<deniedCode<<"\n";
    Require(result==FALSE && deniedCode==ERROR_ACCESS_DENIED,
            "A729_REDUCED_PROCESS_HANDLE_STILL_HAS_DUP_PERMISSION");
    std::cout<<"A729_CASE_PASSED REDUCED_HANDLE_CANNOT_DUPLICATE_EVENT\n";

    // This thread's security context, not the HOST/runner process primary
    // token, is temporarily restricted for independent object DACL checks.
    ThreadImpersonation impersonate(own);
    impersonate.VerifyActive();
    const DWORD exactPid=GetProcessId(child.reduced.Get());
    Require(exactPid==child.childPid && exactPid!=GetCurrentProcessId(),
            "A729_FRESH_OPEN_NOT_OUR_PINNED_CHILD");
    HANDLE reop=OpenProcess(PROCESS_DUP_HANDLE,FALSE,exactPid);
    const DWORD deniedOpen=reop?ERROR_SUCCESS:GetLastError();
    if(reop) (void)CloseHandle(reop);
    std::cout<<"A729_RESTRICTED_FRESH_DUP_OPEN_WIN32="<<deniedOpen<<"\n";
    Require(reop==nullptr && deniedOpen==ERROR_ACCESS_DENIED,
            "A729_PROTECTED_DACL_REOPENED_WITH_DUP_RIGHTS");
    std::cout<<"A729_CASE_PASSED RESTRICTED_FRESH_DUP_OPEN_DENIED\n";

    Handle narrowFresh(OpenProcess(kLow,FALSE,exactPid));
    const DWORD lowCode=narrowFresh.Valid()?ERROR_SUCCESS:GetLastError();
    std::cout<<"A729_RESTRICTED_FRESH_NARROW_OPEN_WIN32="<<lowCode<<"\n";
    Require(narrowFresh.Valid() &&
            GetProcessId(narrowFresh.Get())==exactPid &&
            WaitForSingleObject(narrowFresh.Get(),0)==WAIT_TIMEOUT,
            "A729_PROTECTED_DACL_NARROW_REOPEN_NOT_ALLOWED");
    std::cout<<"A729_CASE_PASSED RESTRICTED_FRESH_NARROW_OPEN_ALLOWED\n";

    HANDLE writeDac=OpenProcess(WRITE_DAC,FALSE,exactPid);
    const DWORD writeDacError=writeDac?ERROR_SUCCESS:GetLastError();
    if(writeDac) (void)CloseHandle(writeDac);
    Require(writeDac==nullptr && writeDacError==ERROR_ACCESS_DENIED,
            "A729_HARDENED_OWNER_DACL_MUTATION_GRANTED");
    std::cout<<"A729_RESTRICTED_FRESH_WRITE_DAC_WIN32="<<writeDacError<<"\n";
    std::cout<<"A729_CASE_PASSED RESTRICTED_OWNER_WRITE_DAC_DENIED\n";

    impersonate.Stop();
    std::cout<<"A729_IMPERSONATION_REVERTED_CONFIRMED\n";
    Require(SetEvent(event.Get())!=FALSE &&
            WaitForSingleObject(initialCopy.Get(),0)==WAIT_OBJECT_0,
            "A729_INITIAL_EVENT_COPY_OBJECT_IDENTITY_NOT_CONFIRMED");
    Require(initialCopy.Close() && narrowFresh.Close() && event.Close(),
            "A729_EXACT_EVENT_AND_QUERY_HANDLES_NOT_CLOSED");
    child.Finish();
    Require(child.ended &&
            WaitForSingleObject(child.reduced.Get(),0)==WAIT_OBJECT_0,
            "A729_JOB_CLOSED_BUT_EXACT_CHILD_EXIT_NOT_VERIFIED");
    std::cout<<"A729_CASE_PASSED PRIVATE_JOB_KILL_CLOSE_AND_REDUCED_WAIT\n";

    std::cout<<"A729_NINE_WFP_FREE_WIN32_CASES_PASSED=9\n";
    std::cout<<"A729_NO_HIGH_CHILD_PROCESS_HANDLE_RETAINED_AFTER_DROP\n";
    std::cout<<"A729_NO_EXTERNAL_PROCESS_ACCESSED_OR_MODIFIED\n";
    std::cout<<"A729_NO_TOKEN_PRIVILEGES_OR_HOST_SETTINGS_CHANGED\n";
    std::cout<<"A729_DOES_NOT_PROVE_NO_OTHER_PROCESS_HOLDS_COPY\n";
    std::cout<<"A729_NO_NAMED_PIPE_WFP_NETWORK_OR_REAL_CLAUDE\n";
    std::cout<<"A729_PRODUCTION_AUTHORIZED=False\n"<<std::flush;
}
} // namespace fixture
int wmain(int argc, wchar_t** argv) {
    try {
        if(argc==2 && argv && wcscmp(argv[1],L"--a729-never-resume")==0)
            return 87; // child never resumed
        fixture::Require(argc==1,"A729_UNREVIEWED_COMMAND_LINE");
        fixture::RunNoWfpCapabilityQuarantine();
        return 0;
    } catch (const std::exception& e) {
        std::cerr<<"A729_SELF_FIXTURE_FAILED "<<e.what()<<"\n"<<std::flush;
        return 3;
    }
}
