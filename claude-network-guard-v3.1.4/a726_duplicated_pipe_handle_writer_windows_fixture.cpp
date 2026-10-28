// CNG v3.1.4 A.7.26: disposable WFP-FREE Windows named-pipe handle transfer.
// Only creates this exact, renamed self-EXE's suspended children in its own
// kill-on-close Job and randomly named LOCAL pipes. Never runs any WFP writer.
// A direct client PID does not necessarily identify the process that WRITEFile'd
// bytes through a DuplicateHandle copy of that original client's pipe handle.
// Not strong authentication, not proof of a real hostile attack or production.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <array>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Bcrypt.lib")

namespace fixture {
constexpr ACCESS_MASK kTargetClientAce = FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
constexpr ACCESS_MASK kControlClientAce = FILE_READ_DATA | FILE_WRITE_DATA |
                                           FILE_READ_ATTRIBUTES | SYNCHRONIZE;
constexpr ACCESS_MASK kTargetClientDesired = FILE_WRITE_DATA | SYNCHRONIZE;
constexpr ACCESS_MASK kControlClientDesired = FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE;
constexpr DWORD kTargetMode = PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE |
                              FILE_FLAG_OVERLAPPED;
constexpr DWORD kControlMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE |
                               FILE_FLAG_OVERLAPPED;
constexpr DWORD kOtherServerMode = PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED;
constexpr DWORD kFlags = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE |
                         PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
constexpr DWORD kInstances = 2;
constexpr DWORD kWaitConnectMs = 4000;
constexpr DWORD kWaitIoMs = 4000;
constexpr DWORD kWaitSettleMs = 2500;
constexpr DWORD kWaitChildMs = 5000;
constexpr DWORD kWaitOpenMs = 4000;
constexpr char kDirectMessage[] = "A726-DIRECT-EXPECTED";
constexpr char kDuplicatedWriterMessage[] = "A726-WRITTEN-BY-DUPLICATE-HOLDER";
unsigned gAppReadCount = 0;

void Must(bool yes, const char* error) {
    if (!yes) throw std::runtime_error(error);
}
struct Handle {
    HANDLE h = nullptr;
    explicit Handle(HANDLE initial = nullptr) noexcept : h(initial) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() noexcept { (void)Close(); }
    bool Valid() const noexcept { return h && h != INVALID_HANDLE_VALUE; }
    HANDLE Get() const noexcept { return h; }
    void Reset(HANDLE value = nullptr) noexcept { (void)Close(); h = value; }
    bool Close() noexcept {
        if (!Valid()) { h = nullptr; return true; }
        const BOOL result = CloseHandle(h);
        h = nullptr;
        return result != FALSE;
    }
};
struct Local {
    HLOCAL raw = nullptr;
    explicit Local(HLOCAL ptr = nullptr) noexcept : raw(ptr) {}
    Local(const Local&) = delete;
    Local& operator=(const Local&) = delete;
    ~Local() noexcept { if (raw) (void)LocalFree(raw); }
};
std::wstring OwnExecutable() {
    std::vector<wchar_t> path(32768, L'\0');
    const DWORD len = GetModuleFileNameW(nullptr, path.data(),
                                          static_cast<DWORD>(path.size()));
    Must(len > 0 && len < path.size(), "A726_SELF_IMAGE_UNAVAILABLE");
    const std::wstring result(path.data(), len);
    Must(result.find(L"CNG-A726-") != std::wstring::npos,
         "A726_ONLY_RENAMED_DISPOSABLE_SELF_EXE");
    return result;
}
bool IsDisposablePipe(const std::wstring& value) {
    const std::wstring prefix = L"\\\\.\\pipe\\CNG-A726-";
    if (value.rfind(prefix, 0) != 0 || value.size() != prefix.size() + 32)
        return false;
    for (size_t i = prefix.size(); i < value.size(); ++i) {
        const wchar_t c = value[i];
        if (!((c >= L'0' && c <= L'9') ||
              (c >= L'a' && c <= L'f'))) return false;
    }
    return true;
}
std::wstring NewLocalPipe() {
    std::array<UCHAR,16> bytes{};
    Must(BCRYPT_SUCCESS(BCryptGenRandom(nullptr, bytes.data(),
                     static_cast<ULONG>(bytes.size()),
                     BCRYPT_USE_SYSTEM_PREFERRED_RNG)),
         "A726_BCRYPT_RANDOM_LOCAL_PIPE_FAILED");
    const wchar_t digits[] = L"0123456789abcdef";
    std::wstring result = L"\\\\.\\pipe\\CNG-A726-";
    for (const UCHAR b : bytes) {
        result.push_back(digits[b >> 4]);
        result.push_back(digits[b & 15]);
    }
    Must(IsDisposablePipe(result), "A726_RANDOM_PIPE_FORMAT_FAILED");
    return result;
}
std::vector<BYTE> TokenData(HANDLE token, TOKEN_INFORMATION_CLASS field) {
    DWORD size = 0;
    (void)GetTokenInformation(token, field, nullptr, 0, &size);
    Must(GetLastError() == ERROR_INSUFFICIENT_BUFFER && size > 0,
         "A726_OWN_TOKEN_SIZE_FAILED");
    std::vector<BYTE> result(size);
    Must(GetTokenInformation(token, field, result.data(), size, &size) != FALSE,
         "A726_OWN_TOKEN_DATA_FAILED");
    return result;
}
PSID EnabledLogonSid(std::vector<BYTE>& groups) {
    const auto* list = reinterpret_cast<TOKEN_GROUPS*>(groups.data());
    PSID value = nullptr;
    DWORD count = 0;
    for (DWORD i = 0; i < list->GroupCount; ++i) {
        const auto& group = list->Groups[i];
        if ((group.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID &&
            (group.Attributes & SE_GROUP_ENABLED) != 0) {
            value = group.Sid;
            ++count;
        }
    }
    Must(count == 1 && value && IsValidSid(value),
         "A726_EXACT_ENABLED_LOGON_SID_REQUIRED");
    return value;
}
struct OwnLogon {
    Handle token;
    std::vector<BYTE> groups;
    std::vector<BYTE> ownerBuffer;
    PSID logonSid = nullptr;
    PSID ownerSid = nullptr;
    std::wstring logonText;
    Local ownerRightsMem;
    PSID ownerRightsSid = nullptr;
    OwnLogon() {
        HANDLE rawToken = nullptr;
        Must(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken) != FALSE,
             "A726_ONLY_CURRENT_TOKEN_QUERY_FAILED");
        token.Reset(rawToken);
        groups = TokenData(token.Get(), TokenGroups);
        logonSid = EnabledLogonSid(groups);
        ownerBuffer = TokenData(token.Get(), TokenOwner);
        ownerSid = reinterpret_cast<TOKEN_OWNER*>(ownerBuffer.data())->Owner;
        Must(ownerSid && IsValidSid(ownerSid), "A726_TOKEN_OWNER_INVALID");
        LPWSTR text = nullptr;
        Must(ConvertSidToStringSidW(logonSid, &text) != FALSE,
             "A726_LOGON_SID_STRING_FAILED");
        Local lifetime(text);
        logonText = text; // never print SID
        PSID sid = nullptr;
        Must(ConvertStringSidToSidW(L"S-1-3-4", &sid) != FALSE,
             "A726_OWNER_RIGHTS_SID_FAILED");
        ownerRightsMem.raw = sid;
        ownerRightsSid = sid;
    }
};
struct SecurityDescriptor {
    Local allocated;
    SECURITY_ATTRIBUTES attributes{};
    ACCESS_MASK actualMask;
    explicit SecurityDescriptor(const OwnLogon& logon, bool duplex)
        : actualMask(duplex ? kControlClientAce : kTargetClientAce) {
        const std::wstring sddl = std::wstring(L"D:P(A;;") +
            (duplex ? L"0x00100083" : L"0x00100082") +
            L";;;" + logon.logonText +
            L")(A;;0x00020000;;;S-1-3-4)";
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        Must(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                 sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr) != FALSE,
             "A726_ATOMIC_DACL_SDDL_CONVERSION_FAILED");
        allocated.raw = descriptor;
        attributes.nLength = sizeof(attributes);
        attributes.lpSecurityDescriptor = descriptor;
        attributes.bInheritHandle = FALSE;
    }
};
void CheckActualPipeAcl(HANDLE pipe, const OwnLogon& logon, ACCESS_MASK mask) {
    PSECURITY_DESCRIPTOR returned = nullptr;
    PACL acl = nullptr;
    PSID owner = nullptr;
    const DWORD status = GetSecurityInfo(pipe, SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
        &owner, nullptr, &acl, nullptr, &returned);
    Must(status == ERROR_SUCCESS && returned && owner && acl,
         "A726_CREATED_PIPE_SECURITY_READBACK_FAILED");
    Local lifetime(returned);
    Must(EqualSid(owner, logon.ownerSid) != FALSE,
         "A726_PIPE_OBJECT_OWNER_MISMATCH");
    BOOL present = FALSE, defaulted = TRUE;
    PACL copied = nullptr;
    Must(GetSecurityDescriptorDacl(returned, &present, &copied, &defaulted) != FALSE &&
         present && copied == acl, "A726_CREATED_DACL_NOT_EXPLICIT");
    SECURITY_DESCRIPTOR_CONTROL flags{};
    DWORD revision = 0;
    Must(GetSecurityDescriptorControl(returned, &flags, &revision) != FALSE &&
         (flags & SE_DACL_PROTECTED) != 0,
         "A726_CREATED_DACL_NOT_PROTECTED");
    ACL_SIZE_INFORMATION info{};
    Must(GetAclInformation(acl, &info, sizeof(info),
         AclSizeInformation) != FALSE && info.AceCount == 2,
         "A726_CREATED_ACL_ACE_COUNT_WRONG");
    void* clientRaw = nullptr;
    void* ownerRaw = nullptr;
    Must(GetAce(acl, 0, &clientRaw) != FALSE && clientRaw &&
         GetAce(acl, 1, &ownerRaw) != FALSE && ownerRaw,
         "A726_CREATED_ACL_ACE_READ_FAILED");
    const auto* first = reinterpret_cast<const ACCESS_ALLOWED_ACE*>(clientRaw);
    const auto* second = reinterpret_cast<const ACCESS_ALLOWED_ACE*>(ownerRaw);
    PSID clientSid = reinterpret_cast<PSID>(const_cast<DWORD*>(&first->SidStart));
    PSID specialSid = reinterpret_cast<PSID>(const_cast<DWORD*>(&second->SidStart));
    Must(first->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
         first->Mask == mask &&
         EqualSid(clientSid, logon.logonSid) != FALSE &&
         second->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
         second->Mask == READ_CONTROL &&
         EqualSid(specialSid, logon.ownerRightsSid) != FALSE,
         "A726_CREATED_ACL_EXACT_ACES_CHANGED");
    Must((mask & FILE_CREATE_PIPE_INSTANCE) == 0 &&
         (mask & FILE_WRITE_ATTRIBUTES) == 0 &&
         (mask & WRITE_DAC) == 0,
         "A726_PIPE_CLIENT_MASK_UNEXPECTEDLY_BROAD");
}
struct SecuredPipe {
    const OwnLogon& logon;
    const std::wstring name;
    SecurityDescriptor descriptor;
    Handle server;
    explicit SecuredPipe(const OwnLogon& token, bool duplex)
        : logon(token), name(NewLocalPipe()), descriptor(token, duplex) {
        const DWORD open = duplex ? kControlMode : kTargetMode;
        server.Reset(CreateNamedPipeW(name.c_str(), open, kFlags,
             kInstances, 4096, 4096, 0, &descriptor.attributes));
        if (!server.Valid()) {
            std::cerr << "A726_SECURED_PIPE_CREATE_WIN32=" << GetLastError() << "\n";
            throw std::runtime_error("A726_FIRST_PIPE_CREATION_FAILED");
        }
        DWORD flags = 0;
        Must(GetHandleInformation(server.Get(), &flags) != FALSE &&
             (flags & HANDLE_FLAG_INHERIT) == 0,
             "A726_PIPE_SERVER_HANDLE_WAS_INHERITABLE");
        CheckActualPipeAcl(server.Get(), logon, descriptor.actualMask);
    }
};
struct Child {
    Handle process;
    Handle thread;
    bool resumed = false;
    DWORD Id() const {
        Must(process.Valid(), "A726_EXACT_CHILD_HANDLE_MISSING");
        const DWORD pid = GetProcessId(process.Get());
        Must(pid != 0, "A726_EXACT_CHILD_PID_INVALID");
        return pid;
    }
};
struct OwnJob {
    Handle job;
    Child expected;
    Child wrong;
    bool closed = false;
    bool cleanupConfirmed = false;
    OwnJob() {
        job.Reset(CreateJobObjectW(nullptr, nullptr));
        Must(job.Valid(), "A726_PRIVATE_JOB_CREATION_FAILED");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        Must(SetInformationJobObject(job.Get(), JobObjectExtendedLimitInformation,
                        &limits, sizeof(limits)) != FALSE,
             "A726_PRIVATE_JOB_CONFIGURATION_FAILED");
    }
    void Spawn(Child& child, const std::wstring& target,
               const std::wstring& control, const wchar_t* role) {
        Must(!child.process.Valid() && !child.thread.Valid(),
             "A726_DUPLICATE_SPAWN_SLOT");
        Must(IsDisposablePipe(target) && IsDisposablePipe(control) &&
             target != control, "A726_ONLY_DISPOSABLE_CHILD_PIPE_ARGUMENTS");
        const std::wstring image = OwnExecutable();
        const std::wstring command = L"\"" + image + L"\" " + role +
             L" \"" + target + L"\" \"" + control + L"\"";
        std::vector<wchar_t> cmd(command.begin(), command.end());
        cmd.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION pi{};
        Must(CreateProcessW(image.c_str(), cmd.data(),
                 nullptr, nullptr, FALSE,
                 CREATE_SUSPENDED | CREATE_NO_WINDOW,
                 nullptr, nullptr, &startup, &pi) != FALSE,
             "A726_SPAWN_ONLY_SUSPENDED_SELF_CHILD_FAILED");
        Handle p(pi.hProcess);
        Handle t(pi.hThread);
        if (!AssignProcessToJobObject(job.Get(), p.Get())) {
            (void)TerminateProcess(p.Get(), 0xEE); // exact OWN suspended child
            (void)WaitForSingleObject(p.Get(), kWaitChildMs);
            throw std::runtime_error("A726_OWN_CHILD_JOB_ASSIGNMENT_FAILED");
        }
        BOOL member = FALSE;
        Must(IsProcessInJob(p.Get(), job.Get(), &member) != FALSE && member,
             "A726_OWN_CHILD_JOB_MEMBERSHIP_FAILED");
        child.process.Reset(p.h);
        p.h = nullptr;
        child.thread.Reset(t.h);
        t.h = nullptr;
    }
    void Resume(Child& c) {
        Must(c.process.Valid() && c.thread.Valid() && !c.resumed,
             "A726_UNREVIEWED_CHILD_RESUME");
        Must(ResumeThread(c.thread.Get()) == 1,
             "A726_OWN_CHILD_RESUME_FAILED");
        c.resumed = true;
        Must(c.thread.Close(), "A726_THREAD_HANDLE_CLOSE_FAILED");
    }
    void CloseAndConfirm() noexcept {
        if (closed) return;
        closed = true;
        const bool jobClosed = job.Close();
        const bool expectedExited = !expected.process.Valid() ||
               WaitForSingleObject(expected.process.Get(), kWaitChildMs) == WAIT_OBJECT_0;
        const bool wrongExited = !wrong.process.Valid() ||
               WaitForSingleObject(wrong.process.Get(), kWaitChildMs) == WAIT_OBJECT_0;
        cleanupConfirmed = jobClosed && expectedExited && wrongExited;
    }
    ~OwnJob() noexcept { CloseAndConfirm(); }
};
void VerifyPinnedSelfChild(const Child& child, const OwnJob& job,
                            const OwnLogon& current) {
    Must(child.process.Valid() && job.job.Valid(),
         "A726_OWN_CHILD_OR_JOB_NOT_PRESENT");
    BOOL member = FALSE;
    Must(IsProcessInJob(child.process.Get(), job.job.Get(), &member) != FALSE &&
         member, "A726_CHILD_NOT_PINNED_JOB_MEMBER");
    std::array<wchar_t,32768> path{};
    DWORD chars = static_cast<DWORD>(path.size());
    Must(QueryFullProcessImageNameW(child.process.Get(), 0, path.data(),
            &chars) != FALSE &&
         _wcsicmp(path.data(), OwnExecutable().c_str()) == 0,
         "A726_CHILD_NOT_OWN_EXE_IMAGE");
    HANDLE childToken = nullptr;
    Must(OpenProcessToken(child.process.Get(), TOKEN_QUERY, &childToken) != FALSE,
         "A726_OWN_CHILD_TOKEN_QUERY_FAILED");
    Handle token(childToken);
    auto groups = TokenData(token.Get(), TokenGroups);
    Must(EqualSid(EnabledLogonSid(groups), current.logonSid) != FALSE,
         "A726_CHILD_NOT_SAME_LOGON_GROUP");
}
void SettleOverlappedFailure(HANDLE h, OVERLAPPED* ov, DWORD exitCode) {
    (void)CancelIoEx(h, ov);
    if (WaitForSingleObject(ov->hEvent, kWaitSettleMs) != WAIT_OBJECT_0) {
        std::cerr << "A726_PENDING_IO_CANNOT_BE_SETTLED_FAIL_CLOSED\n" << std::flush;
        ExitProcess(exitCode); // disposable fixture only
    }
    DWORD ignored = 0;
    (void)GetOverlappedResult(h, ov, &ignored, FALSE);
    throw std::runtime_error("A726_SYNTHETIC_OVERLAPPED_IO_DEADLINE");
}
void ExactTransfer(HANDLE h, void* bytes, DWORD length, bool sending) {
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Must(event.Valid(), "A726_OVERLAPPED_EVENT_FAILED");
    OVERLAPPED ov{};
    ov.hEvent = event.Get();
    const BOOL immediate = sending ?
        WriteFile(h, bytes, length, nullptr, &ov) :
        ReadFile(h, bytes, length, nullptr, &ov);
    const DWORD error = immediate ? ERROR_SUCCESS : GetLastError();
    Must(immediate || error == ERROR_IO_PENDING,
         "A726_OVERLAPPED_TRANSFER_START_FAILED");
    if (!immediate &&
        WaitForSingleObject(event.Get(), kWaitIoMs) != WAIT_OBJECT_0) {
        SettleOverlappedFailure(h, &ov, 76);
    }
    DWORD transferred = 0;
    Must(GetOverlappedResult(h, &ov, &transferred, FALSE) != FALSE &&
         transferred == length, "A726_OVERLAPPED_TRANSFER_LENGTH_MISMATCH");
}
void AcceptPipe(HANDLE server) {
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Must(event.Valid(), "A726_CONNECT_EVENT_FAILED");
    OVERLAPPED ov{};
    ov.hEvent = event.Get();
    const BOOL immediate = ConnectNamedPipe(server, &ov);
    const DWORD code = immediate ? ERROR_SUCCESS : GetLastError();
    if (immediate || code == ERROR_PIPE_CONNECTED) return;
    Must(code == ERROR_IO_PENDING, "A726_CONNECT_NAMED_PIPE_START_FAILED");
    if (WaitForSingleObject(event.Get(), kWaitConnectMs) != WAIT_OBJECT_0)
        SettleOverlappedFailure(server, &ov, 77);
    DWORD got = 0;
    Must(GetOverlappedResult(server, &ov, &got, FALSE) != FALSE,
         "A726_CONNECT_NAMED_PIPE_ASYNC_FAILED");
}
Handle OpenSelfPipe(const std::wstring& name, ACCESS_MASK access) {
    Must(IsDisposablePipe(name), "A726_CHILD_PIPE_NAME_NOT_DISPOSABLE");
    const ULONGLONG start = GetTickCount64();
    for (;;) {
        Handle h(CreateFileW(name.c_str(), access, 0, nullptr,
                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
                   nullptr));
        if (h.Valid()) return Handle(h.h);
        const DWORD code = GetLastError();
        if (code != ERROR_FILE_NOT_FOUND && code != ERROR_PIPE_BUSY) {
            std::cerr << "A726_OPEN_SELF_PIPE_WIN32=" << code << "\n";
            throw std::runtime_error("A726_SELF_PIPE_OPEN_UNEXPECTED_ERROR");
        }
        if (GetTickCount64() - start >= kWaitOpenMs)
            throw std::runtime_error("A726_SELF_PIPE_OPEN_DEADLINE");
        Sleep(10);
    }
}
ULONG ConnectedPid(HANDLE server) {
    ULONG pid = 0;
    Must(GetNamedPipeClientProcessId(server, &pid) != FALSE && pid != 0,
         "A726_REAL_CONNECTED_CLIENT_PID_UNKNOWN");
    return pid;
}
void CheckRealControlPeer(const SecuredPipe& control, const Child& child) {
    AcceptPipe(control.server.Get());
    Must(ConnectedPid(control.server.Get()) == child.Id(),
         "A726_CONTROL_PIPE_WRONG_SELF_CHILD_CONNECTED");
}
std::string ApplicationReadAfterGate(HANDLE pipe) {
    ++gAppReadCount;
    std::array<char, sizeof(kDuplicatedWriterMessage)> bytes{};
    // Tests send the exact fixed payload length. Two independent cases.
    const DWORD len = static_cast<DWORD>(
        gAppReadCount == 1 ? sizeof(kDirectMessage)-1 :
                            sizeof(kDuplicatedWriterMessage)-1);
    ExactTransfer(pipe, bytes.data(), len, false);
    return std::string(bytes.data(), bytes.data() + len);
}
void ConfirmNaturalZero(const Child& child, const char* reason) {
    Must(WaitForSingleObject(child.process.Get(), kWaitChildMs) == WAIT_OBJECT_0,
         reason);
    DWORD exitCode = STILL_ACTIVE;
    Must(GetExitCodeProcess(child.process.Get(), &exitCode) != FALSE &&
         exitCode == 0, reason);
}
void CaseInitialAclAndNegativeRights(const OwnLogon& logon) {
    SecuredPipe target(logon, false);
    SecuredPipe control(logon, true);
    CheckActualPipeAcl(target.server.Get(), logon, kTargetClientAce);
    CheckActualPipeAcl(control.server.Get(), logon, kControlClientAce);
    std::cout << "A726_CASE_PASSED CREATE_TIME_TARGET_AND_CONTROL_DACLS\n";
    Handle tooWide(CreateFileW(target.name.c_str(), GENERIC_WRITE, 0,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    Must(!tooWide.Valid() && GetLastError() == ERROR_ACCESS_DENIED,
         "A726_GENERIC_WRITE_ACCIDENTALLY_ALLOWED");
    std::cout << "A726_CASE_PASSED GENERIC_WRITE_DENIED\n";
    Handle other(CreateNamedPipeW(target.name.c_str(), kOtherServerMode,
                      kFlags, kInstances, 4096, 4096, 0, nullptr));
    Must(!other.Valid() && GetLastError() == ERROR_ACCESS_DENIED,
         "A726_SECOND_PIPE_SERVER_CREATED");
    std::cout << "A726_CASE_PASSED SECOND_INSTANCE_DENIED\n";
}
void CaseExpectedDirect(const OwnLogon& own) {
    SecuredPipe target(own, false);
    SecuredPipe control(own, true);
    OwnJob job;
    job.Spawn(job.expected, target.name, control.name, L"--a726-direct");
    VerifyPinnedSelfChild(job.expected, job, own);
    job.Resume(job.expected);
    AcceptPipe(target.server.Get());
    Must(ConnectedPid(target.server.Get()) == job.expected.Id(),
         "A726_DIRECT_EXPECTED_PID_NOT_MATCHED");
    Must(gAppReadCount == 0, "A726_APPLICATION_READ_BEFORE_EXPECTED_PID");
    const auto data = ApplicationReadAfterGate(target.server.Get());
    Must(data == kDirectMessage && gAppReadCount == 1,
         "A726_DIRECT_EXPECTED_MESSAGE_NOT_ACCEPTED");
    ConfirmNaturalZero(job.expected, "A726_DIRECT_CHILD_NOT_NATURAL_ZERO");
    Must(target.server.Close(), "A726_DIRECT_SERVER_PIPE_CLOSE_FAILED");
    job.CloseAndConfirm();
    Must(job.cleanupConfirmed, "A726_DIRECT_JOB_CLEANUP_FAILED");
    std::cout << "A726_CASE_PASSED DIRECT_EXPECTED_PID_ACCEPTED\n";
}
void CaseWrongDirectRejected(const OwnLogon& own) {
    SecuredPipe target(own, false);
    SecuredPipe expectedControl(own, true);
    SecuredPipe wrongControl(own, true);
    OwnJob job;
    job.Spawn(job.expected, target.name, expectedControl.name, L"--a726-direct");
    job.Spawn(job.wrong, target.name, wrongControl.name, L"--a726-wrong");
    VerifyPinnedSelfChild(job.expected, job, own);
    VerifyPinnedSelfChild(job.wrong, job, own);
    job.Resume(job.wrong);
    AcceptPipe(target.server.Get());
    const ULONG pid = ConnectedPid(target.server.Get());
    Must(pid == job.wrong.Id() && pid != job.expected.Id(),
         "A726_WRONG_CLIENT_PID_WAS_NOT_OBSERVED");
    Must(!job.expected.resumed &&
         WaitForSingleObject(job.expected.process.Get(), 0) == WAIT_TIMEOUT,
         "A726_SUSPENDED_EXPECTED_CLIENT_WAS_RESUMED");
    Must(gAppReadCount == 1, "A726_WRONG_CLIENT_TRIGGERED_APPLICATION_READ");
    Must(target.server.Close(), "A726_WRONG_PIPE_CLOSE_FAILED");
    job.CloseAndConfirm();
    Must(job.cleanupConfirmed && gAppReadCount == 1,
         "A726_WRONG_CLIENT_JOB_CLEANUP_OR_NO_READ_FAILED");
    std::cout << "A726_WRONG_DIRECT_SAME_LOGON_CLIENT_REJECTED_BEFORE_READ\n";
    std::cout << "A726_EXPECTED_CLIENT_STILL_SUSPENDED_AND_JOB_CLEANED\n";
    std::cout << "A726_CASE_PASSED WRONG_DIRECT_CLIENT_FAIL_CLOSED\n";
}
void CaseHandleDuplicatedIntoDifferentWriter(const OwnLogon& own) {
    SecuredPipe target(own, false);
    SecuredPipe openerControl(own, true);
    SecuredPipe writerControl(own, true);
    OwnJob job;
    job.Spawn(job.expected, target.name, openerControl.name, L"--a726-opener");
    job.Spawn(job.wrong, target.name, writerControl.name, L"--a726-dup-writer");
    VerifyPinnedSelfChild(job.expected, job, own);
    VerifyPinnedSelfChild(job.wrong, job, own);
    Must(job.expected.Id() != job.wrong.Id(),
         "A726_EXPECTED_AND_WRITER_MUST_DIFFER");
    Must(!job.expected.resumed && !job.wrong.resumed,
         "A726_CHILDREN_MUST_START_SUSPENDED");

    job.Resume(job.expected);
    CheckRealControlPeer(openerControl, job.expected);
    std::uint64_t numericSourceHandle = 0;
    ExactTransfer(openerControl.server.Get(), &numericSourceHandle,
                  sizeof(numericSourceHandle), false);
    Must(numericSourceHandle != 0 &&
         numericSourceHandle != static_cast<std::uint64_t>(
              reinterpret_cast<std::uintptr_t>(INVALID_HANDLE_VALUE)),
         "A726_SOURCE_HANDLE_VALUE_INVALID");
    Must(WaitForSingleObject(job.expected.process.Get(), 0) == WAIT_TIMEOUT,
         "A726_OPENER_EXITED_BEFORE_DUPLICATION");

    // Both exact PROCESS handles came from our CREATE_SUSPENDED self children.
    // No OpenProcess, no unknown PID and no external process is used.
    HANDLE remoteRaw = nullptr;
    Must(DuplicateHandle(job.expected.process.Get(),
              reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(numericSourceHandle)),
              job.wrong.process.Get(), &remoteRaw, 0, FALSE,
              DUPLICATE_SAME_ACCESS) != FALSE && remoteRaw &&
              remoteRaw != INVALID_HANDLE_VALUE,
         "A726_EXACT_SELF_TO_SELF_DUPLICATE_HANDLE_FAILED");
    const std::uint64_t remoteNumeric =
          static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(remoteRaw));

    // Explicitly release the opener. The duplicate keeps the pipe open
    // even after the original opener has exited naturally.
    unsigned char ack = 0xA6;
    ExactTransfer(openerControl.server.Get(), &ack, 1, true);
    ConfirmNaturalZero(job.expected, "A726_ORIGINAL_OPENER_NOT_NATURAL_ZERO");
    std::cout << "A726_OPENER_NATURAL_EXIT_ZERO_BEFORE_WRITER_RESUMED\n";
    AcceptPipe(target.server.Get());
    Must(ConnectedPid(target.server.Get()) == job.expected.Id(),
         "A726_ORIGINAL_CLIENT_PID_CHANGED_AFTER_DUPLICATION");
    Must(gAppReadCount == 1, "A726_READ_BEFORE_DUPLICATE_PID_GATE");

    job.Resume(job.wrong);
    CheckRealControlPeer(writerControl, job.wrong);
    ExactTransfer(writerControl.server.Get(),
                  const_cast<std::uint64_t*>(&remoteNumeric),
                  sizeof(remoteNumeric), true);
    ConfirmNaturalZero(job.wrong, "A726_REMOTE_DUPLICATE_WRITER_NOT_NATURAL_ZERO");
    Must(ConnectedPid(target.server.Get()) == job.expected.Id() &&
         ConnectedPid(target.server.Get()) != job.wrong.Id(),
         "A726_WRITER_PID_WAS_NOT_DISTINCT_FROM_REPORTED_CLIENT_PID");
    const auto bytes = ApplicationReadAfterGate(target.server.Get());
    Must(bytes == kDuplicatedWriterMessage && gAppReadCount == 2,
         "A726_DUPLICATE_WRITER_PAYLOAD_NOT_READ_AFTER_PID_GATE");
    Must(target.server.Close(), "A726_DUPLICATE_SERVER_PIPE_CLOSE_FAILED");
    job.CloseAndConfirm();
    Must(job.cleanupConfirmed, "A726_EXACT_JOB_AND_BOTH_CHILD_CLEANUP_FAILED");

    std::cout << "A726_ORIGINAL_OPENER_PID_REPORTED_AFTER_NATURAL_EXIT\n";
    std::cout << "A726_DIFFERENT_CHILD_WROTE_THROUGH_DUPLICATED_PIPE_HANDLE\n";
    std::cout << "A726_WRITER_NATURAL_EXIT_ZERO_CONFIRMED\n";
    std::cout << "A726_EXPECTED_AND_WRITER_EXACT_JOB_CLEANUP_CONFIRMED\n";
    std::cout << "A726_CASE_PASSED DUPLICATED_PIPE_HANDLE_PID_ATTRIBUTION_BLIND_SPOT\n";
}
int ChildDirect(const std::wstring& target) {
    Handle client = OpenSelfPipe(target, kTargetClientDesired);
    std::array<char,sizeof(kDirectMessage)-1> payload{};
    std::memcpy(payload.data(), kDirectMessage, payload.size());
    ExactTransfer(client.Get(), payload.data(),
                  static_cast<DWORD>(payload.size()), true);
    Must(client.Close(), "A726_DIRECT_CLIENT_HANDLE_CLOSE_FAILED");
    return 0;
}
int ChildWrongDirect(const std::wstring& target) {
    Handle client = OpenSelfPipe(target, kTargetClientDesired);
    std::array<char,16> payload{};
    std::memcpy(payload.data(), "A726-ROGUE-DIRECT", 16);
    ExactTransfer(client.Get(), payload.data(), 16, true);
    Sleep(1200); // Job close ends this disposable wrong-PID branch
    return 0;
}
int ChildOriginalOpener(const std::wstring& target,
                        const std::wstring& control) {
    Handle targetHandle = OpenSelfPipe(target, kTargetClientDesired);
    Handle controlHandle = OpenSelfPipe(control, kControlClientDesired);
    const std::uint64_t localNumeric =
        static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(
                                          targetHandle.Get()));
    Must(localNumeric != 0, "A726_SOURCE_HANDLE_CANNOT_BE_NULL");
    ExactTransfer(controlHandle.Get(),
             const_cast<std::uint64_t*>(&localNumeric),
             sizeof(localNumeric), true);
    unsigned char ack = 0;
    ExactTransfer(controlHandle.Get(), &ack, 1, false);
    Must(ack == 0xA6, "A726_OPENER_ACK_NOT_VALID");
    Must(controlHandle.Close(), "A726_OPENER_CONTROL_HANDLE_CLOSE_FAILED");
    Must(targetHandle.Close(), "A726_ORIGINAL_CLIENT_HANDLE_CLOSE_FAILED");
    return 0;
}
int ChildDuplicateWriter(const std::wstring& target,
                         const std::wstring& control) {
    Must(IsDisposablePipe(target) && IsDisposablePipe(control) &&
         target != control, "A726_WRITER_ARGS_NOT_DISPOSABLE");
    // Deliberately NO CreateFileW on the protected target pipe.
    Handle controlHandle = OpenSelfPipe(control, kControlClientDesired);
    std::uint64_t remoteNumeric = 0;
    ExactTransfer(controlHandle.Get(), &remoteNumeric,
                  sizeof(remoteNumeric), false);
    Must(remoteNumeric != 0 && remoteNumeric != static_cast<std::uint64_t>(
             reinterpret_cast<std::uintptr_t>(INVALID_HANDLE_VALUE)),
         "A726_DUPLICATE_TARGET_HANDLE_NUMBER_INVALID");
    Handle duplicate(reinterpret_cast<HANDLE>(
                  static_cast<std::uintptr_t>(remoteNumeric)));
    DWORD flags = 0;
    Must(GetHandleInformation(duplicate.Get(), &flags) != FALSE &&
         (flags & HANDLE_FLAG_INHERIT) == 0,
         "A726_DUPLICATE_HANDLE_NOT_PRESENT_OR_INHERITABLE");
    std::array<char,sizeof(kDuplicatedWriterMessage)-1> content{};
    std::memcpy(content.data(), kDuplicatedWriterMessage, content.size());
    ExactTransfer(duplicate.Get(), content.data(),
                  static_cast<DWORD>(content.size()), true);
    Must(duplicate.Close(), "A726_DUPLICATE_CLIENT_HANDLE_CLOSE_FAILED");
    Must(controlHandle.Close(), "A726_WRITER_CONTROL_CLOSE_FAILED");
    return 0;
}
void ParentOnly() {
    (void)OwnExecutable();
    OwnLogon own;
    CaseInitialAclAndNegativeRights(own);
    CaseExpectedDirect(own);
    CaseWrongDirectRejected(own);
    CaseHandleDuplicatedIntoDifferentWriter(own);
    Must(gAppReadCount == 2,
         "A726_APPLICATION_READ_ENTRY_COUNTER_MUST_BE_TWO");
    std::cout << "A726_SIX_WFP_FREE_WIN32_SCENARIOS_PASSED=6\n";
    std::cout << "A726_APPLICATION_READ_ENTRIES_TOTAL=2\n";
    std::cout << "A726_CREATE_TIME_LOGON_OWNER_RIGHTS_NO_POSTCREATE_ACL\n";
    std::cout << "A726_NO_HANDLE_INHERITANCE_OR_UNKNOWN_TARGET_PROCESS\n";
    std::cout << "A726_PID_CANNOT_PROVE_WHICH_PROCESS_WROTE_DUPLICATED_HANDLE\n";
    std::cout << "A726_NOT_PROOF_OF_INJECTION_OR_STRONG_AUTH_BYPASS\n";
    std::cout << "A726_NO_FULL_WFP_CLAUDE_PROXY_WSL_OR_HOST_EXECUTION\n";
    std::cout << "A726_PRODUCTION_AUTHORIZED=False\n" << std::flush;
}
} // namespace fixture

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 4 && argv && argv[1] && argv[2] && argv[3]) {
            (void)fixture::OwnExecutable();
            const std::wstring target = argv[2], control = argv[3];
            fixture::Must(fixture::IsDisposablePipe(target) &&
                          fixture::IsDisposablePipe(control) &&
                          target != control,
                          "A726_UNREVIEWED_CHILD_PIPE_ARGS");
            if (wcscmp(argv[1], L"--a726-direct") == 0)
                return fixture::ChildDirect(target);
            if (wcscmp(argv[1], L"--a726-wrong") == 0)
                return fixture::ChildWrongDirect(target);
            if (wcscmp(argv[1], L"--a726-opener") == 0)
                return fixture::ChildOriginalOpener(target, control);
            if (wcscmp(argv[1], L"--a726-dup-writer") == 0)
                return fixture::ChildDuplicateWriter(target, control);
        }
        fixture::Must(argc == 1, "A726_UNREVIEWED_ARGUMENTS");
        fixture::ParentOnly();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "A726_FIXTURE_FAILED " << e.what() << "\n" << std::flush;
        return 3;
    }
}
