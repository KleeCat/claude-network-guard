// CNG v3.1.4 A7.24: isolated WFP-FREE Windows security integration fixture.
// Integrates A7.23 first-CreateNamedPipeW LOGON SID / OWNER RIGHTS DACL
// with A7.21 exact pinned self-child PID gate before application ReadFile.
// All process handles belong to THIS disposable self-EXE, created suspended,
// assigned to a private KILL_ON_JOB_CLOSE Job before resume.
// NO real Claude/Clash/WSL/network/WFP/VM/host firewall changes or execution.
// PID is OS metadata, NOT cryptographic process/client authentication.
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
#include <cstring>
#include <cwchar>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#pragma comment(lib, "Bcrypt.lib")
#pragma comment(lib, "Advapi32.lib")

namespace fixture {
constexpr ACCESS_MASK kClientDacl = FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
constexpr ACCESS_MASK kClientDesired = FILE_WRITE_DATA | SYNCHRONIZE;
constexpr ACCESS_MASK kOwnerRights = READ_CONTROL;
constexpr DWORD kServerOpen = PIPE_ACCESS_INBOUND |
    FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED;
constexpr DWORD kSecondOpen = PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED;
constexpr DWORD kPipeMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE |
    PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
constexpr DWORD kConnectDeadlineMs = 4000;
constexpr DWORD kReadDeadlineMs = 3500;
constexpr DWORD kCancelSettleMs = 2500;
constexpr DWORD kOwnChildExitDeadlineMs = 5000;
constexpr DWORD kMaxInstances = 2;
constexpr DWORD kRelayOpenDeadlineMs = 4000;
unsigned gApplicationReadEntries = 0;

void Require(bool value, const char* error) {
    if (!value) throw std::runtime_error(error);
}
struct Handle {
    HANDLE h = nullptr;
    explicit Handle(HANDLE value = nullptr) noexcept : h(value) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() noexcept { Close(); }
    bool Valid() const noexcept { return h && h != INVALID_HANDLE_VALUE; }
    HANDLE Get() const noexcept { return h; }
    void Reset(HANDLE value = nullptr) noexcept { Close(); h = value; }
    bool Close() noexcept {
        const bool good = !Valid() || CloseHandle(h) != FALSE;
        h = nullptr;
        return good;
    }
};
struct Allocated {
    HLOCAL p = nullptr;
    explicit Allocated(HLOCAL value = nullptr) noexcept : p(value) {}
    Allocated(const Allocated&) = delete;
    Allocated& operator=(const Allocated&) = delete;
    ~Allocated() noexcept { if (p) (void)LocalFree(p); }
};
std::wstring OwnExe() {
    std::vector<wchar_t> value(32768, L'\0');
    const DWORD size = GetModuleFileNameW(nullptr, value.data(),
                                           static_cast<DWORD>(value.size()));
    Require(size > 0 && size < value.size(), "A725_SELF_EXE_LOOKUP_FAILED");
    const std::wstring result(value.data(), size);
    Require(result.find(L"CNG-A725-") != std::wstring::npos,
            "A725_ONLY_DISPOSABLE_SELF_EXE_ALLOWED");
    return result;
}
std::wstring FreshPipeName() {
    std::array<UCHAR, 16> nonce{};
    Require(BCRYPT_SUCCESS(BCryptGenRandom(nullptr, nonce.data(),
              static_cast<ULONG>(nonce.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG)),
            "A725_RANDOM_PIPE_NAME_FAILED");
    const wchar_t digits[] = L"0123456789abcdef";
    std::wstring name = L"\\\\.\\pipe\\CNG-A725-";
    for (UCHAR c : nonce) {
        name.push_back(digits[c >> 4]);
        name.push_back(digits[c & 15]);
    }
    return name;
}

bool ExactDisposablePipeName(const std::wstring& name) {
    const std::wstring prefix = L"\\\\.\\pipe\\CNG-A725-";
    if (name.rfind(prefix, 0) != 0 || name.size() != prefix.size() + 32)
        return false;
    for (size_t i = prefix.size(); i < name.size(); ++i) {
        const wchar_t c = name[i];
        if (!((c >= L'0' && c <= L'9') ||
              (c >= L'a' && c <= L'f')))
            return false;
    }
    return true;
}

std::vector<BYTE> TokenInfo(HANDLE token, TOKEN_INFORMATION_CLASS field) {
    DWORD size = 0;
    (void)GetTokenInformation(token, field, nullptr, 0, &size);
    Require(GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
            size > 0, "A725_TOKEN_INFO_LENGTH_FAILED");
    std::vector<BYTE> value(size);
    Require(GetTokenInformation(token, field, value.data(), size, &size) != FALSE,
            "A725_TOKEN_INFO_READ_FAILED");
    return value;
}
PSID FindEnabledLogonSid(std::vector<BYTE>& tokenGroups) {
    auto* groups = reinterpret_cast<TOKEN_GROUPS*>(tokenGroups.data());
    PSID found = nullptr;
    DWORD count = 0;
    for (DWORD i = 0; i < groups->GroupCount; ++i) {
        const SID_AND_ATTRIBUTES& group = groups->Groups[i];
        if ((group.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID &&
            (group.Attributes & SE_GROUP_ENABLED) != 0) {
            found = group.Sid;
            ++count;
        }
    }
    Require(count == 1 && found && IsValidSid(found),
            "A725_EXACT_ONE_ENABLED_LOGON_SID_REQUIRED");
    return found;
}
struct OwnLogon {
    Handle token;
    std::vector<BYTE> groups;
    std::vector<BYTE> owner;
    PSID logonSid = nullptr;
    PSID ownerSid = nullptr;
    std::wstring logonText;
    Allocated ownerRightsAllocation;
    PSID ownerRightsSid = nullptr;

    OwnLogon() {
        HANDLE raw = nullptr;
        Require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw) != FALSE,
                "A725_SELF_TOKEN_QUERY_FAILED");
        token.Reset(raw);
        groups = TokenInfo(token.Get(), TokenGroups);
        logonSid = FindEnabledLogonSid(groups);
        owner = TokenInfo(token.Get(), TokenOwner);
        ownerSid = reinterpret_cast<TOKEN_OWNER*>(owner.data())->Owner;
        Require(ownerSid && IsValidSid(ownerSid), "A725_TOKEN_OWNER_INVALID");
        LPWSTR value = nullptr;
        Require(ConvertSidToStringSidW(logonSid, &value) != FALSE,
                "A725_LOGON_SID_TO_STRING_FAILED");
        Allocated valueOwner(value);
        logonText = value; // never log SID or token
        PSID rights = nullptr;
        Require(ConvertStringSidToSidW(L"S-1-3-4", &rights) != FALSE,
                "A725_OWNER_RIGHTS_SID_FAILED");
        ownerRightsAllocation.p = rights;
        ownerRightsSid = rights;
    }
};
struct SecurityAtCreation {
    Allocated descriptor;
    SECURITY_ATTRIBUTES attributes{};
    explicit SecurityAtCreation(const OwnLogon& own) {
        // The same protected two-ACE descriptor is used FROM THE FIRST
        // CreateNamedPipeW. No default or broad DACL is ever installed.
        const std::wstring sddl =
            std::wstring(L"D:P(A;;0x00100082;;;") + own.logonText +
            L")(A;;0x00020000;;;S-1-3-4)";
        PSECURITY_DESCRIPTOR sd = nullptr;
        Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                   sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) != FALSE,
                "A725_EXACT_CREATE_TIME_SDDL_FAILED");
        descriptor.p = sd;
        attributes.nLength = sizeof(attributes);
        attributes.lpSecurityDescriptor = descriptor.p;
        attributes.bInheritHandle = FALSE;
    }
};
void VerifyActualCreatedDacl(HANDLE pipe, const OwnLogon& own) {
    PSID actualOwner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD code = GetSecurityInfo(pipe, SE_FILE_OBJECT,
             OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
             &actualOwner, nullptr, &acl, nullptr, &sd);
    Require(code == ERROR_SUCCESS && sd && actualOwner && acl,
            "A725_PIPE_SECURITY_READBACK_FAILED");
    Allocated sdOwner(sd);
    Require(EqualSid(actualOwner, own.ownerSid) != FALSE,
            "A725_PIPE_ACTUAL_OWNER_MISMATCH");
    BOOL present = FALSE, defaulted = TRUE;
    PACL fromDescriptor = nullptr;
    Require(GetSecurityDescriptorDacl(sd, &present,
                &fromDescriptor, &defaulted) != FALSE &&
            present && fromDescriptor == acl, "A725_DACL_NOT_PRESENT");
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    Require(GetSecurityDescriptorControl(sd, &control, &revision) != FALSE &&
            (control & SE_DACL_PROTECTED) != 0,
            "A725_DACL_NOT_PROTECTED_FROM_CREATION");
    ACL_SIZE_INFORMATION info{};
    Require(GetAclInformation(acl, &info, sizeof(info),
            AclSizeInformation) != FALSE && info.AceCount == 2,
            "A725_UNEXPECTED_EXTRA_OR_MISSING_ACE");
    void* rawClient = nullptr;
    void* rawOwner = nullptr;
    Require(GetAce(acl, 0, &rawClient) != FALSE && rawClient &&
            GetAce(acl, 1, &rawOwner) != FALSE && rawOwner,
            "A725_CREATE_TIME_ACE_READ_FAILED");
    const auto* clientAce =
        reinterpret_cast<const ACCESS_ALLOWED_ACE*>(rawClient);
    const auto* ownerAce =
        reinterpret_cast<const ACCESS_ALLOWED_ACE*>(rawOwner);
    PSID clientSid = reinterpret_cast<PSID>(
        const_cast<DWORD*>(&clientAce->SidStart));
    PSID ownerSid = reinterpret_cast<PSID>(
        const_cast<DWORD*>(&ownerAce->SidStart));
    Require(clientAce->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            clientAce->Mask == kClientDacl &&
            EqualSid(clientSid, own.logonSid) != FALSE &&
            ownerAce->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            ownerAce->Mask == READ_CONTROL &&
            EqualSid(ownerSid, own.ownerRightsSid) != FALSE,
            "A725_EXACT_TWO_CREATE_TIME_ACES_MISMATCH");
    Require((kClientDacl & FILE_CREATE_PIPE_INSTANCE) == 0 &&
            (kClientDacl & FILE_WRITE_ATTRIBUTES) == 0 &&
            (kClientDacl & FILE_WRITE_EA) == 0 &&
            (kClientDacl & WRITE_DAC) == 0,
            "A725_CLIENT_ACE_NOT_MINIMAL");
}
struct SecuredPipe {
    const OwnLogon& own;
    std::wstring name;
    SecurityAtCreation security;
    Handle server;
    explicit SecuredPipe(const OwnLogon& identity,
                         const std::wstring& chosenName = L"")
       : own(identity),
         name(chosenName.empty() ? FreshPipeName() : chosenName),
         security(identity) {
        Require(ExactDisposablePipeName(name),
                "A725_UNREVIEWED_PIPE_NAME_REJECTED");
        server.Reset(CreateNamedPipeW(name.c_str(), kServerOpen, kPipeMode,
                     kMaxInstances, 0, 4096, 0, &security.attributes));
        Require(server.Valid(), "A725_SECURE_FIRST_PIPE_CREATE_FAILED");
        DWORD flags = 0;
        Require(GetHandleInformation(server.Get(), &flags) != FALSE &&
                (flags & HANDLE_FLAG_INHERIT) == 0,
                "A725_SERVER_HANDLE_INHERITANCE_ENABLED");
        VerifyActualCreatedDacl(server.Get(), own);
    }
};
struct Child {
    Handle process;
    Handle thread;
    bool resumed = false;
};
struct ExactOwnJob {
    Handle job;
    Child expected;
    Child wrong;
    bool finished = false;
    bool allExited = false;

    ExactOwnJob() {
        job.Reset(CreateJobObjectW(nullptr, nullptr));
        Require(job.Valid(), "A725_PRIVATE_JOB_CREATE_FAILED");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
        limit.BasicLimitInformation.LimitFlags =
             JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        Require(SetInformationJobObject(job.Get(),
            JobObjectExtendedLimitInformation, &limit, sizeof(limit)) != FALSE,
            "A725_PRIVATE_JOB_CONFIG_FAILED");
    }
    void Spawn(Child& target, const std::wstring& pipe,
               const wchar_t* role, const std::wstring& relay = L"") {
        Require(!target.process.Valid() && !target.thread.Valid(),
                "A725_DUPLICATE_EXACT_CHILD_SLOT");
        const std::wstring self = OwnExe();
        const std::wstring command = L"\"" + self + L"\" " + role +
             L" \"" + pipe + L"\"" +
             (relay.empty() ? L"" : L" \"" + relay + L"\"");
        Require(ExactDisposablePipeName(pipe) &&
                (relay.empty() || ExactDisposablePipeName(relay)),
                "A725_ONLY_LOCAL_REVIEWED_CHILD_PIPE_ARGS");
        std::vector<wchar_t> cmd(command.begin(), command.end());
        cmd.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION pi{};
        Require(CreateProcessW(self.c_str(), cmd.data(), nullptr, nullptr,
                FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW,
                nullptr, nullptr, &startup, &pi) != FALSE,
                "A725_CREATE_ONLY_SUSPENDED_SELF_CHILD_FAILED");
        Handle process(pi.hProcess);
        Handle thread(pi.hThread);
        if (!AssignProcessToJobObject(job.Get(), process.Get())) {
            (void)TerminateProcess(process.Get(), 0xEE); // exact owned suspended child
            (void)WaitForSingleObject(process.Get(), kOwnChildExitDeadlineMs);
            throw std::runtime_error("A725_ASSIGN_EXACT_CHILD_TO_JOB_FAILED");
        }
        BOOL member = FALSE;
        Require(IsProcessInJob(process.Get(), job.Get(), &member) != FALSE &&
                member != FALSE, "A725_EXACT_CHILD_NOT_JOB_MEMBER");
        target.process.Reset(process.h);
        process.h = nullptr;
        target.thread.Reset(thread.h);
        thread.h = nullptr;
    }
    void Resume(Child& child) {
        Require(child.thread.Valid() && !child.resumed,
                "A725_CHILD_RESUME_NOT_ALLOWED");
        const DWORD before = ResumeThread(child.thread.Get());
        Require(before == 1, "A725_EXACT_CHILD_RESUME_FAILED");
        child.resumed = true;
        Require(child.thread.Close(), "A725_PRIMARY_THREAD_HANDLE_CLOSE_FAILED");
    }
    bool ChildExited(const Child& child) const noexcept {
        return !child.process.Valid() ||
            WaitForSingleObject(child.process.Get(),
                               kOwnChildExitDeadlineMs) == WAIT_OBJECT_0;
    }
    void CloseAndConfirm() noexcept {
        if (finished) return;
        finished = true;
        const bool closed = job.Close();
        const bool first = ChildExited(expected);
        const bool second = ChildExited(wrong);
        allExited = closed && first && second;
    }
    ~ExactOwnJob() noexcept { CloseAndConfirm(); }
};
void VerifyExactChild(const Child& child, const ExactOwnJob& job,
                      const OwnLogon& logon) {
    Require(child.process.Valid() && job.job.Valid(),
            "A725_PINNED_CHILD_OR_JOB_NOT_PRESENT");
    BOOL member = FALSE;
    Require(IsProcessInJob(child.process.Get(), job.job.Get(), &member) != FALSE &&
            member != FALSE, "A725_CLIENT_NOT_IN_PREASSIGNED_JOB");
    std::array<wchar_t,32768> image{};
    DWORD count = static_cast<DWORD>(image.size());
    Require(QueryFullProcessImageNameW(child.process.Get(), 0, image.data(),
                &count) != FALSE && _wcsicmp(OwnExe().c_str(), image.data()) == 0,
            "A725_CLIENT_NOT_EXACT_SELF_EXE");
    HANDLE rawToken = nullptr;
    Require(OpenProcessToken(child.process.Get(), TOKEN_QUERY, &rawToken) != FALSE,
            "A725_EXACT_CHILD_TOKEN_QUERY_FAILED");
    Handle token(rawToken);
    std::vector<BYTE> tokenGroups = TokenInfo(token.Get(), TokenGroups);
    PSID childLogon = FindEnabledLogonSid(tokenGroups);
    Require(EqualSid(childLogon, logon.logonSid) != FALSE,
            "A725_EXACT_CHILD_NOT_SAME_LOGON");
}
void AwaitConnect(HANDLE server) {
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Require(event.Valid(), "A725_CONNECT_EVENT_FAILED");
    OVERLAPPED pending{};
    pending.hEvent = event.Get();
    const BOOL immediate = ConnectNamedPipe(server, &pending);
    const DWORD code = immediate ? ERROR_SUCCESS : GetLastError();
    if (immediate || code == ERROR_PIPE_CONNECTED) return;
    Require(code == ERROR_IO_PENDING, "A725_CONNECT_START_FAILED");
    if (WaitForSingleObject(event.Get(), kConnectDeadlineMs) != WAIT_OBJECT_0) {
        (void)CancelIoEx(server, &pending);
        if (WaitForSingleObject(event.Get(), kCancelSettleMs) != WAIT_OBJECT_0) {
            std::cerr << "A725_UNSETTLED_CONNECT_FAIL_CLOSED\n" << std::flush;
            ExitProcess(74); // disposable fixture only, preserve OVERLAPPED storage
        }
        DWORD ignored = 0;
        (void)GetOverlappedResult(server, &pending, &ignored, FALSE);
        throw std::runtime_error("A725_CONNECT_DEADLINE_EXCEEDED");
    }
    DWORD ignored = 0;
    Require(GetOverlappedResult(server, &pending, &ignored, FALSE) != FALSE,
            "A725_CONNECT_ASYNC_COMPLETION_FAILED");
}
ULONG ConnectedPid(HANDLE pipe) {
    ULONG pid = 0;
    Require(GetNamedPipeClientProcessId(pipe, &pid) != FALSE && pid != 0,
            "A725_CONNECTED_CLIENT_PID_QUERY_FAILED");
    return pid;
}
std::string ReadLocalMessageWithDeadline(HANDLE server) {
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Require(event.Valid(), "A725_READ_EVENT_FAILED");
    OVERLAPPED read{};
    read.hEvent = event.Get();
    std::array<char,128> bytes{};
    const BOOL done = ReadFile(server, bytes.data(),
             static_cast<DWORD>(bytes.size()), nullptr, &read);
    const DWORD code = done ? ERROR_SUCCESS : GetLastError();
    Require(done || code == ERROR_IO_PENDING,
            "A725_READFILE_OVERLAPPED_START_FAILED");
    if (!done && WaitForSingleObject(event.Get(),
                                    kReadDeadlineMs) != WAIT_OBJECT_0) {
        (void)CancelIoEx(server, &read);
        if (WaitForSingleObject(event.Get(), kCancelSettleMs) != WAIT_OBJECT_0) {
            std::cerr << "A725_UNSETTLED_READ_FAIL_CLOSED\n" << std::flush;
            ExitProcess(75); // only self-fixture process: no use-after-free
        }
        DWORD ignored = 0;
        (void)GetOverlappedResult(server, &read, &ignored, FALSE);
        throw std::runtime_error("A725_APP_READ_DEADLINE_EXCEEDED");
    }
    DWORD count = 0;
    Require(GetOverlappedResult(server, &read, &count, FALSE) != FALSE &&
            count > 0 && count < bytes.size(),
            "A725_APP_READ_COMPLETION_FAILED");
    return std::string(bytes.data(), bytes.data() + count);
}
std::string ReadApplicationAfterPidGate(HANDLE server) {
    ++gApplicationReadEntries;
    return ReadLocalMessageWithDeadline(server);
}
Handle OpenOnlyDisposablePipeClient(const std::wstring& name) {
    Require(ExactDisposablePipeName(name), "A725_CLIENT_NOT_DISPOSABLE_PIPE");
    const ULONGLONG start = GetTickCount64();
    for (;;) {
        HANDLE raw = CreateFileW(name.c_str(), kClientDesired, 0,
                       nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (raw != INVALID_HANDLE_VALUE) return Handle(raw);
        const DWORD code = GetLastError();
        if (code != ERROR_FILE_NOT_FOUND && code != ERROR_PIPE_BUSY)
            throw std::runtime_error("A725_LOCAL_PIPE_CLIENT_OPEN_DENIED");
        if (GetTickCount64() - start >= kRelayOpenDeadlineMs)
            throw std::runtime_error("A725_LOCAL_PIPE_CLIENT_OPEN_DEADLINE");
        Sleep(10); // bounded wait for self-expected relay pipe creation
    }
}
void CaseCreateTimeSecurity(const OwnLogon& logon) {
    SecuredPipe pipe(logon);
    // All checks were made before any client could connect to the pipe.
    VerifyActualCreatedDacl(pipe.server.Get(), logon);
    std::cout << "A725_CASE_PASSED CREATE_TIME_LOGON_OWNER_RIGHTS_DACL\n";
}
void CaseTooBroadClientRejected(const OwnLogon& logon) {
    SecuredPipe pipe(logon);
    Handle extra(CreateFileW(pipe.name.c_str(), GENERIC_WRITE, 0, nullptr,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    const DWORD code = extra.Valid() ? ERROR_SUCCESS : GetLastError();
    Require(!extra.Valid() && code == ERROR_ACCESS_DENIED,
            "A725_BROAD_CLIENT_WAS_GRANTED_ACCESS");
    std::cout << "A725_CASE_PASSED GENERIC_WRITE_DENIED_BEFORE_CONNECT\n";
}
void CaseSecondInstanceDenied(const OwnLogon& logon) {
    SecuredPipe pipe(logon);
    Handle second(CreateNamedPipeW(pipe.name.c_str(), kSecondOpen, kPipeMode,
                     kMaxInstances, 0, 4096, 0, nullptr));
    const DWORD code = second.Valid() ? ERROR_SUCCESS : GetLastError();
    Require(!second.Valid() && code == ERROR_ACCESS_DENIED,
            "A725_SECOND_SERVER_CREATE_INSTANCE_ALLOWED");
    std::cout << "A725_CASE_PASSED SECOND_PIPE_INSTANCE_DENIED\n";
}
void CaseExpectedClientAccepted(const OwnLogon& logon) {
    SecuredPipe pipe(logon);
    ExactOwnJob job;
    job.Spawn(job.expected, pipe.name, L"--a725-expected");
    VerifyExactChild(job.expected, job, logon);
    job.Resume(job.expected);
    AwaitConnect(pipe.server.Get());
    const ULONG actual = ConnectedPid(pipe.server.Get());
    const DWORD expectedPid = GetProcessId(job.expected.process.Get());
    Require(actual == expectedPid && actual != 0,
            "A725_EXPECTED_CONNECTED_PID_MISMATCH");
    Require(gApplicationReadEntries == 0,
            "A725_APPLICATION_READ_BEFORE_CLIENT_PID_VERIFICATION");
    const std::string payload = ReadApplicationAfterPidGate(pipe.server.Get());
    Require(payload == "CNG-A725-EXPECTED" && gApplicationReadEntries == 1,
            "A725_PINNED_CLIENT_PAYLOAD_NOT_VERIFIED");
    pipe.server.Close();
    job.CloseAndConfirm();
    Require(job.allExited, "A725_EXPECTED_EXACT_JOB_CLEANUP_UNCONFIRMED");
    std::cout << "A725_VERIFIED_PID_BEFORE_APPLICATION_READ\n";
    std::cout << "A725_CASE_PASSED EXPECTED_EXACT_CHILD_ACCEPTED\n";
}
void CaseWrongSameLogonClientFirst(const OwnLogon& logon) {
    SecuredPipe pipe(logon);
    ExactOwnJob job;
    job.Spawn(job.expected, pipe.name, L"--a725-expected");
    job.Spawn(job.wrong, pipe.name, L"--a725-wrong");
    VerifyExactChild(job.expected, job, logon);
    VerifyExactChild(job.wrong, job, logon);
    // Both same logon SID, same EXE, same Job. Only the wrong child is resumed.
    Require(!job.expected.resumed && !job.wrong.resumed,
            "A725_WRONG_FIRST_CHILD_STATE_CHANGED");
    job.Resume(job.wrong);
    AwaitConnect(pipe.server.Get());
    const ULONG actual = ConnectedPid(pipe.server.Get());
    const DWORD expectedPid = GetProcessId(job.expected.process.Get());
    const DWORD wrongPid = GetProcessId(job.wrong.process.Get());
    Require(actual == wrongPid && actual != expectedPid,
            "A725_WRONG_CONNECTED_CHILD_IDENTITY_NOT_OBSERVED");
    Require(!job.expected.resumed &&
            WaitForSingleObject(job.expected.process.Get(), 0) == WAIT_TIMEOUT,
            "A725_EXPECTED_CHILD_WAS_ACTIVATED");
    const unsigned before = gApplicationReadEntries;
    Require(before == 1, "A725_UNEXPECTED_READ_COUNTER_BEFORE_ROGUE");
    // FAIL CLOSED: we NEVER call ReadApplicationAfterPidGate on this path.
    // Do not retry on the same pipe and do not resume the expected client.
    const bool refusedBeforeRead = (actual != expectedPid);
    Require(refusedBeforeRead && gApplicationReadEntries == before,
            "A725_ROGUE_APPLICATION_READ_ATTEMPTED");
    Require(pipe.server.Close(), "A725_FAIL_CLOSED_PIPE_CLOSE_FAILED");
    job.CloseAndConfirm();
    Require(job.allExited, "A725_WRONG_AND_SUSPENDED_CHILD_CLEANUP_FAILED");
    Require(gApplicationReadEntries == before,
            "A725_APP_READ_COUNTER_CHANGED_AFTER_REJECT");
    std::cout << "A725_ROGUE_SAME_LOGON_SAME_IMAGE_SAME_JOB_CONNECTED\n";
    std::cout << "A725_WRONG_CLIENT_REJECTED_WITHOUT_APPLICATION_READ\n";
    std::cout << "A725_EXPECTED_CHILD_NEVER_RESUMED\n";
    std::cout << "A725_BOTH_EXACT_CHILDREN_EXIT_CONFIRMED\n";
    std::cout << "A725_CASE_PASSED WRONG_SAME_LOGON_CLIENT_FAIL_CLOSED\n";
}
void CaseExpectedPidRelaysRogueOrigin(const OwnLogon& logon) {
    SecuredPipe protectedPipe(logon);
    const std::wstring relayName = FreshPipeName();
    Require(ExactDisposablePipeName(relayName) &&
            relayName != protectedPipe.name,
            "A725_INDEPENDENT_RELAY_PIPE_NAME_REQUIRED");
    ExactOwnJob job;
    job.Spawn(job.expected, protectedPipe.name,
              L"--a725-expected-relay", relayName);
    job.Spawn(job.wrong, relayName, L"--a725-rogue-origin");
    VerifyExactChild(job.expected, job, logon);
    VerifyExactChild(job.wrong, job, logon);
    const DWORD expectedPid = GetProcessId(job.expected.process.Get());
    const DWORD originPid = GetProcessId(job.wrong.process.Get());
    Require(expectedPid != originPid && expectedPid != 0 && originPid != 0,
            "A725_TWO_SEPARATE_REAL_PROCESSES_REQUIRED");
    Require(gApplicationReadEntries == 1,
            "A725_RELAY_CASE_UNEXPECTED_APP_READ_BASELINE");

    // The legitimate PID explicitly operates as a relay server. Rogue origin
    // has a different real PID but can feed the legitimate process.
    job.Resume(job.expected);
    job.Resume(job.wrong);
    AwaitConnect(protectedPipe.server.Get());
    const ULONG visiblePid = ConnectedPid(protectedPipe.server.Get());
    Require(visiblePid == expectedPid && visiblePid != originPid,
            "A725_RELAY_DID_NOT_HIDE_ORIGINAL_SENDER_PID");
    Require(gApplicationReadEntries == 1,
            "A725_RELAY_APPLICATION_READ_BEFORE_VISIBLE_PID_GATE");
    const std::string accepted = ReadApplicationAfterPidGate(
                                         protectedPipe.server.Get());
    Require(accepted == "CNG-A725-ROGUE-ORIGIN" &&
            gApplicationReadEntries == 2,
            "A725_ROGUE_ORIGIN_NOT_FORWARDED_AND_ACCEPTED");
    // Both real children must naturally finish with zero exit status before
    // Job Close; a Job kill cannot be mistaken for successful relay delivery.
    Require(WaitForSingleObject(job.wrong.process.Get(),
                               kOwnChildExitDeadlineMs) == WAIT_OBJECT_0,
            "A725_ROGUE_ORIGIN_NOT_FINISHED");
    DWORD rogueExit = STILL_ACTIVE;
    Require(GetExitCodeProcess(job.wrong.process.Get(), &rogueExit) != FALSE &&
            rogueExit == 0, "A725_ROGUE_ORIGIN_WRITE_NOT_CONFIRMED");
    Require(WaitForSingleObject(job.expected.process.Get(),
                               kOwnChildExitDeadlineMs) == WAIT_OBJECT_0,
            "A725_EXPECTED_RELAY_NOT_FINISHED");
    DWORD relayExit = STILL_ACTIVE;
    Require(GetExitCodeProcess(job.expected.process.Get(), &relayExit) != FALSE &&
            relayExit == 0, "A725_EXPECTED_RELAY_FORWARDED_WRITE_NOT_CONFIRMED");
    Require(protectedPipe.server.Close(),
            "A725_RELAY_PROTECTED_PIPE_CLOSE_FAILED");
    job.CloseAndConfirm();
    Require(job.allExited, "A725_RELAY_CHILDREN_AND_JOB_CLEANUP_UNCONFIRMED");

    std::cout << "A725_REAL_ROGUE_ORIGIN_EXIT_ZERO_AND_EXPECTED_RELAY_EXIT_ZERO\n";
    std::cout << "A725_DIRECT_CONNECTED_PID_WAS_EXPECTED_NOT_ROGUE\n";
    std::cout << "A725_ROGUE_ORIGIN_CONTENT_ACCEPTED_AFTER_LEGITIMATE_PID_GATE\n";
    std::cout << "A725_BOTH_RELAY_PARTICIPANTS_EXIT_INDEPENDENTLY_CONFIRMED\n";
    std::cout << "A725_CASE_PASSED CONTROLLED_EXPECTED_RELAY_PID_BLIND_SPOT\n";
}
int ChildExpectedRelay(const std::wstring& target,
                       const std::wstring& relayName) {
    (void)OwnExe();
    Require(ExactDisposablePipeName(target) &&
            ExactDisposablePipeName(relayName) &&
            target != relayName, "A725_RELAY_ROLE_UNREVIEWED_PATHS");
    OwnLogon own;
    SecuredPipe relay(own, relayName); // create-time narrow DACL; no default ACL
    AwaitConnect(relay.server.Get());
    // This process, with the ACTUAL expected PID, intentionally forwards
    // whatever bytes it received from the independent rogue origin process.
    const std::string fromOrigin = ReadLocalMessageWithDeadline(
                                            relay.server.Get());
    Require(!fromOrigin.empty() && fromOrigin.size() < 128,
            "A725_RELAY_RECEIVED_EMPTY_OR_OVERLONG_DATA");
    Require(relay.server.Close(), "A725_RELAY_INPUT_PIPE_CLOSE_FAILED");
    Handle outbound = OpenOnlyDisposablePipeClient(target);
    DWORD transferred = 0;
    Require(WriteFile(outbound.Get(), fromOrigin.data(),
                 static_cast<DWORD>(fromOrigin.size()),
                 &transferred, nullptr) != FALSE &&
            transferred == static_cast<DWORD>(fromOrigin.size()),
            "A725_EXPECTED_RELAY_WRITE_FAILED");
    return 0;
}

int ChildConnect(const wchar_t* mode, const wchar_t* pipeName) {
    (void)OwnExe();
    Require(ExactDisposablePipeName(pipeName),
            "A725_CHILD_ARGUMENT_NOT_LOCAL_RANDOM_PIPE");
    Handle client = OpenOnlyDisposablePipeClient(pipeName);
    const char* message =
        wcscmp(mode, L"--a725-expected") == 0 ? "CNG-A725-EXPECTED" :
        wcscmp(mode, L"--a725-wrong") == 0 ? "CNG-A725-WRONG" :
        wcscmp(mode, L"--a725-rogue-origin") == 0 ?
                                     "CNG-A725-ROGUE-ORIGIN" : nullptr;
    Require(message != nullptr, "A725_UNREVIEWED_CLIENT_ROLE");
    const DWORD count = static_cast<DWORD>(std::strlen(message));
    DWORD written = 0;
    Require(WriteFile(client.Get(), message, count, &written, nullptr) != FALSE &&
            written == count, "A725_CLIENT_LOCAL_WRITE_FAILED");
    if (wcscmp(mode, L"--a725-rogue-origin") != 0)
        Sleep(1200); // disposable direct test child, private Job closes it
    return 0;
}
void RunParent() {
    (void)OwnExe();
    OwnLogon logon;
    CaseCreateTimeSecurity(logon);
    CaseTooBroadClientRejected(logon);
    CaseSecondInstanceDenied(logon);
    CaseExpectedClientAccepted(logon);
    CaseWrongSameLogonClientFirst(logon);
    CaseExpectedPidRelaysRogueOrigin(logon);
    Require(gApplicationReadEntries == 2,
            "A725_EXACTLY_TWO_APPLICATION_READ_ENTRIES_REQUIRED");
    std::cout << "A725_SIX_WFP_FREE_WINDOWS_SCENARIOS_PASSED=6\n";
    std::cout << "A725_FIRST_CREATE_NARROW_LOGON_SID_OWNER_RIGHTS_ONLY\n";
    std::cout << "A725_APPLICATION_READ_ATTEMPTS_TOTAL=2\n";
    std::cout << "A725_NO_POST_CREATE_DACL_CHANGE\n";
    std::cout << "A725_ORIGIN_RELAY_DEMONSTRATES_PID_GATE_LIMIT\n";
    std::cout << "A725_SAME_LOGON_CLIENT_CAN_STILL_CONNECT_NOT_AUTHENTICATED\n";
    std::cout << "A725_PID_CHECK_IS_NOT_CRYPTOGRAPHIC_AUTHENTICATION\n";
    std::cout << "A725_NO_WFP_CLAUDE_PROXY_WSL_OR_HOST_EXECUTION\n";
    std::cout << "A725_PRODUCTION_AUTHORIZED=False\n" << std::flush;
}
} // namespace fixture

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 4 && argv && argv[1] && argv[2] && argv[3] &&
            wcscmp(argv[1], L"--a725-expected-relay") == 0)
            return fixture::ChildExpectedRelay(argv[2], argv[3]);
        if (argc == 3 && argv && argv[1] && argv[2] &&
            (wcscmp(argv[1], L"--a725-expected") == 0 ||
             wcscmp(argv[1], L"--a725-wrong") == 0 ||
             wcscmp(argv[1], L"--a725-rogue-origin") == 0))
            return fixture::ChildConnect(argv[1], argv[2]);
        fixture::Require(argc == 1, "A725_UNREVIEWED_PROCESS_ARGUMENTS");
        fixture::RunParent();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "A725_FIXTURE_FAILED " << error.what() << "\n" << std::flush;
        return 3;
    }
}
