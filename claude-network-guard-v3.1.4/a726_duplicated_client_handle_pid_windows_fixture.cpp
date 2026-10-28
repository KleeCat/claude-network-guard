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
#include <cstdint>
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
constexpr ACCESS_MASK kControlReadDacl = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
constexpr ACCESS_MASK kControlReadDesired = FILE_READ_DATA | SYNCHRONIZE;
constexpr ACCESS_MASK kOwnerRights = READ_CONTROL;
constexpr DWORD kOutboundControlOpen = PIPE_ACCESS_OUTBOUND |
    FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED;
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
constexpr DWORD kReleaseEventWaitMs = 15000;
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
    Require(size > 0 && size < value.size(), "A726_SELF_EXE_LOOKUP_FAILED");
    const std::wstring result(value.data(), size);
    Require(result.find(L"CNG-A726-") != std::wstring::npos,
            "A726_ONLY_DISPOSABLE_SELF_EXE_ALLOWED");
    return result;
}
std::wstring FreshPipeName() {
    std::array<UCHAR, 16> nonce{};
    Require(BCRYPT_SUCCESS(BCryptGenRandom(nullptr, nonce.data(),
              static_cast<ULONG>(nonce.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG)),
            "A726_RANDOM_PIPE_NAME_FAILED");
    const wchar_t digits[] = L"0123456789abcdef";
    std::wstring name = L"\\\\.\\pipe\\CNG-A726-";
    for (UCHAR c : nonce) {
        name.push_back(digits[c >> 4]);
        name.push_back(digits[c & 15]);
    }
    return name;
}

bool ExactDisposablePipeName(const std::wstring& name) {
    const std::wstring prefix = L"\\\\.\\pipe\\CNG-A726-";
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

std::wstring ReleaseEventFor(const std::wstring& readyPipe) {
    Require(ExactDisposablePipeName(readyPipe),
            "A726_RELEASE_EVENT_MUST_MATCH_OWN_RANDOM_PIPE");
    const std::wstring prefix = L"\\\\.\\pipe\\CNG-A726-";
    return L"Local\\CNG-A726-" + readyPipe.substr(prefix.size());
}
std::vector<BYTE> TokenInfo(HANDLE token, TOKEN_INFORMATION_CLASS field) {
    DWORD size = 0;
    (void)GetTokenInformation(token, field, nullptr, 0, &size);
    Require(GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
            size > 0, "A726_TOKEN_INFO_LENGTH_FAILED");
    std::vector<BYTE> value(size);
    Require(GetTokenInformation(token, field, value.data(), size, &size) != FALSE,
            "A726_TOKEN_INFO_READ_FAILED");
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
            "A726_EXACT_ONE_ENABLED_LOGON_SID_REQUIRED");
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
                "A726_SELF_TOKEN_QUERY_FAILED");
        token.Reset(raw);
        groups = TokenInfo(token.Get(), TokenGroups);
        logonSid = FindEnabledLogonSid(groups);
        owner = TokenInfo(token.Get(), TokenOwner);
        ownerSid = reinterpret_cast<TOKEN_OWNER*>(owner.data())->Owner;
        Require(ownerSid && IsValidSid(ownerSid), "A726_TOKEN_OWNER_INVALID");
        LPWSTR value = nullptr;
        Require(ConvertSidToStringSidW(logonSid, &value) != FALSE,
                "A726_LOGON_SID_TO_STRING_FAILED");
        Allocated valueOwner(value);
        logonText = value; // never log SID or token
        PSID rights = nullptr;
        Require(ConvertStringSidToSidW(L"S-1-3-4", &rights) != FALSE,
                "A726_OWNER_RIGHTS_SID_FAILED");
        ownerRightsAllocation.p = rights;
        ownerRightsSid = rights;
    }
};
struct SecurityAtCreation {
    Allocated descriptor;
    SECURITY_ATTRIBUTES attributes{};
    explicit SecurityAtCreation(const OwnLogon& own,
                                ACCESS_MASK allowed = kClientDacl) {
        Require(allowed == kClientDacl || allowed == kControlReadDacl,
                "A726_UNREVIEWED_DACL_MASK");
        // The same protected two-ACE descriptor is used FROM THE FIRST
        // CreateNamedPipeW. No default or broad DACL is ever installed.
        const std::wstring sddl =
            std::wstring(allowed == kClientDacl ?
                L"D:P(A;;0x00100082;;;" : L"D:P(A;;0x00100081;;;") +
            own.logonText + L")(A;;0x00020000;;;S-1-3-4)";
        PSECURITY_DESCRIPTOR sd = nullptr;
        Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                   sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) != FALSE,
                "A726_EXACT_CREATE_TIME_SDDL_FAILED");
        descriptor.p = sd;
        attributes.nLength = sizeof(attributes);
        attributes.lpSecurityDescriptor = descriptor.p;
        attributes.bInheritHandle = FALSE;
    }
};
void VerifyActualCreatedDacl(HANDLE pipe, const OwnLogon& own,
                             ACCESS_MASK expected = kClientDacl) {
    PSID actualOwner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD code = GetSecurityInfo(pipe, SE_FILE_OBJECT,
             OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
             &actualOwner, nullptr, &acl, nullptr, &sd);
    Require(code == ERROR_SUCCESS && sd && actualOwner && acl,
            "A726_PIPE_SECURITY_READBACK_FAILED");
    Allocated sdOwner(sd);
    Require(EqualSid(actualOwner, own.ownerSid) != FALSE,
            "A726_PIPE_ACTUAL_OWNER_MISMATCH");
    BOOL present = FALSE, defaulted = TRUE;
    PACL fromDescriptor = nullptr;
    Require(GetSecurityDescriptorDacl(sd, &present,
                &fromDescriptor, &defaulted) != FALSE &&
            present && fromDescriptor == acl, "A726_DACL_NOT_PRESENT");
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    Require(GetSecurityDescriptorControl(sd, &control, &revision) != FALSE &&
            (control & SE_DACL_PROTECTED) != 0,
            "A726_DACL_NOT_PROTECTED_FROM_CREATION");
    ACL_SIZE_INFORMATION info{};
    Require(GetAclInformation(acl, &info, sizeof(info),
            AclSizeInformation) != FALSE && info.AceCount == 2,
            "A726_UNEXPECTED_EXTRA_OR_MISSING_ACE");
    void* rawClient = nullptr;
    void* rawOwner = nullptr;
    Require(GetAce(acl, 0, &rawClient) != FALSE && rawClient &&
            GetAce(acl, 1, &rawOwner) != FALSE && rawOwner,
            "A726_CREATE_TIME_ACE_READ_FAILED");
    const auto* clientAce =
        reinterpret_cast<const ACCESS_ALLOWED_ACE*>(rawClient);
    const auto* ownerAce =
        reinterpret_cast<const ACCESS_ALLOWED_ACE*>(rawOwner);
    PSID clientSid = reinterpret_cast<PSID>(
        const_cast<DWORD*>(&clientAce->SidStart));
    PSID ownerSid = reinterpret_cast<PSID>(
        const_cast<DWORD*>(&ownerAce->SidStart));
    Require(clientAce->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            clientAce->Mask == expected &&
            EqualSid(clientSid, own.logonSid) != FALSE &&
            ownerAce->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            ownerAce->Mask == READ_CONTROL &&
            EqualSid(ownerSid, own.ownerRightsSid) != FALSE,
            "A726_EXACT_TWO_CREATE_TIME_ACES_MISMATCH");
    Require((kClientDacl & FILE_CREATE_PIPE_INSTANCE) == 0 &&
            (kClientDacl & FILE_WRITE_ATTRIBUTES) == 0 &&
            (kClientDacl & FILE_WRITE_EA) == 0 &&
            (kClientDacl & WRITE_DAC) == 0,
            "A726_CLIENT_ACE_NOT_MINIMAL");
}
struct SecuredPipe {
    const OwnLogon& own;
    std::wstring name;
    SecurityAtCreation security;
    Handle server;
    explicit SecuredPipe(const OwnLogon& identity,
                         const std::wstring& chosenName = L"",
                         bool outboundControl = false)
       : own(identity),
         name(chosenName.empty() ? FreshPipeName() : chosenName),
         security(identity,
             outboundControl ? kControlReadDacl : kClientDacl) {
        Require(ExactDisposablePipeName(name),
                "A726_UNREVIEWED_PIPE_NAME_REJECTED");
        server.Reset(CreateNamedPipeW(name.c_str(),
                     outboundControl ? kOutboundControlOpen : kServerOpen, kPipeMode,
                     kMaxInstances, 0, 4096, 0, &security.attributes));
        Require(server.Valid(), "A726_SECURE_FIRST_PIPE_CREATE_FAILED");
        DWORD flags = 0;
        Require(GetHandleInformation(server.Get(), &flags) != FALSE &&
                (flags & HANDLE_FLAG_INHERIT) == 0,
                "A726_SERVER_HANDLE_INHERITANCE_ENABLED");
        VerifyActualCreatedDacl(server.Get(), own,
                 outboundControl ? kControlReadDacl : kClientDacl);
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
        Require(job.Valid(), "A726_PRIVATE_JOB_CREATE_FAILED");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
        limit.BasicLimitInformation.LimitFlags =
             JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        Require(SetInformationJobObject(job.Get(),
            JobObjectExtendedLimitInformation, &limit, sizeof(limit)) != FALSE,
            "A726_PRIVATE_JOB_CONFIG_FAILED");
    }
    void Spawn(Child& target, const std::wstring& pipe,
               const wchar_t* role, const std::wstring& relay = L"") {
        Require(!target.process.Valid() && !target.thread.Valid(),
                "A726_DUPLICATE_EXACT_CHILD_SLOT");
        const std::wstring self = OwnExe();
        const std::wstring command = L"\"" + self + L"\" " + role +
             L" \"" + pipe + L"\"" +
             (relay.empty() ? L"" : L" \"" + relay + L"\"");
        Require(ExactDisposablePipeName(pipe) &&
                (relay.empty() || ExactDisposablePipeName(relay)),
                "A726_ONLY_LOCAL_REVIEWED_CHILD_PIPE_ARGS");
        std::vector<wchar_t> cmd(command.begin(), command.end());
        cmd.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION pi{};
        Require(CreateProcessW(self.c_str(), cmd.data(), nullptr, nullptr,
                FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW,
                nullptr, nullptr, &startup, &pi) != FALSE,
                "A726_CREATE_ONLY_SUSPENDED_SELF_CHILD_FAILED");
        Handle process(pi.hProcess);
        Handle thread(pi.hThread);
        if (!AssignProcessToJobObject(job.Get(), process.Get())) {
            (void)TerminateProcess(process.Get(), 0xEE); // exact owned suspended child
            (void)WaitForSingleObject(process.Get(), kOwnChildExitDeadlineMs);
            throw std::runtime_error("A726_ASSIGN_EXACT_CHILD_TO_JOB_FAILED");
        }
        BOOL member = FALSE;
        Require(IsProcessInJob(process.Get(), job.Get(), &member) != FALSE &&
                member != FALSE, "A726_EXACT_CHILD_NOT_JOB_MEMBER");
        target.process.Reset(process.h);
        process.h = nullptr;
        target.thread.Reset(thread.h);
        thread.h = nullptr;
    }
    void Resume(Child& child) {
        Require(child.thread.Valid() && !child.resumed,
                "A726_CHILD_RESUME_NOT_ALLOWED");
        const DWORD before = ResumeThread(child.thread.Get());
        Require(before == 1, "A726_EXACT_CHILD_RESUME_FAILED");
        child.resumed = true;
        Require(child.thread.Close(), "A726_PRIMARY_THREAD_HANDLE_CLOSE_FAILED");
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
            "A726_PINNED_CHILD_OR_JOB_NOT_PRESENT");
    BOOL member = FALSE;
    Require(IsProcessInJob(child.process.Get(), job.job.Get(), &member) != FALSE &&
            member != FALSE, "A726_CLIENT_NOT_IN_PREASSIGNED_JOB");
    std::array<wchar_t,32768> image{};
    DWORD count = static_cast<DWORD>(image.size());
    Require(QueryFullProcessImageNameW(child.process.Get(), 0, image.data(),
                &count) != FALSE && _wcsicmp(OwnExe().c_str(), image.data()) == 0,
            "A726_CLIENT_NOT_EXACT_SELF_EXE");
    HANDLE rawToken = nullptr;
    Require(OpenProcessToken(child.process.Get(), TOKEN_QUERY, &rawToken) != FALSE,
            "A726_EXACT_CHILD_TOKEN_QUERY_FAILED");
    Handle token(rawToken);
    std::vector<BYTE> tokenGroups = TokenInfo(token.Get(), TokenGroups);
    PSID childLogon = FindEnabledLogonSid(tokenGroups);
    Require(EqualSid(childLogon, logon.logonSid) != FALSE,
            "A726_EXACT_CHILD_NOT_SAME_LOGON");
}
void AwaitConnect(HANDLE server) {
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Require(event.Valid(), "A726_CONNECT_EVENT_FAILED");
    OVERLAPPED pending{};
    pending.hEvent = event.Get();
    const BOOL immediate = ConnectNamedPipe(server, &pending);
    const DWORD code = immediate ? ERROR_SUCCESS : GetLastError();
    if (immediate || code == ERROR_PIPE_CONNECTED) return;
    Require(code == ERROR_IO_PENDING, "A726_CONNECT_START_FAILED");
    if (WaitForSingleObject(event.Get(), kConnectDeadlineMs) != WAIT_OBJECT_0) {
        (void)CancelIoEx(server, &pending);
        if (WaitForSingleObject(event.Get(), kCancelSettleMs) != WAIT_OBJECT_0) {
            std::cerr << "A726_UNSETTLED_CONNECT_FAIL_CLOSED\n" << std::flush;
            ExitProcess(74); // disposable fixture only, preserve OVERLAPPED storage
        }
        DWORD ignored = 0;
        (void)GetOverlappedResult(server, &pending, &ignored, FALSE);
        throw std::runtime_error("A726_CONNECT_DEADLINE_EXCEEDED");
    }
    DWORD ignored = 0;
    Require(GetOverlappedResult(server, &pending, &ignored, FALSE) != FALSE,
            "A726_CONNECT_ASYNC_COMPLETION_FAILED");
}
ULONG ConnectedPid(HANDLE pipe) {
    ULONG pid = 0;
    Require(GetNamedPipeClientProcessId(pipe, &pid) != FALSE && pid != 0,
            "A726_CONNECTED_CLIENT_PID_QUERY_FAILED");
    return pid;
}
std::string ReadLocalMessageWithDeadline(HANDLE server) {
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Require(event.Valid(), "A726_READ_EVENT_FAILED");
    OVERLAPPED read{};
    read.hEvent = event.Get();
    std::array<char,128> bytes{};
    const BOOL done = ReadFile(server, bytes.data(),
             static_cast<DWORD>(bytes.size()), nullptr, &read);
    const DWORD code = done ? ERROR_SUCCESS : GetLastError();
    Require(done || code == ERROR_IO_PENDING,
            "A726_READFILE_OVERLAPPED_START_FAILED");
    if (!done && WaitForSingleObject(event.Get(),
                                    kReadDeadlineMs) != WAIT_OBJECT_0) {
        (void)CancelIoEx(server, &read);
        if (WaitForSingleObject(event.Get(), kCancelSettleMs) != WAIT_OBJECT_0) {
            std::cerr << "A726_UNSETTLED_READ_FAIL_CLOSED\n" << std::flush;
            ExitProcess(75); // only self-fixture process: no use-after-free
        }
        DWORD ignored = 0;
        (void)GetOverlappedResult(server, &read, &ignored, FALSE);
        throw std::runtime_error("A726_APP_READ_DEADLINE_EXCEEDED");
    }
    DWORD count = 0;
    Require(GetOverlappedResult(server, &read, &count, FALSE) != FALSE &&
            count > 0 && count < bytes.size(),
            "A726_APP_READ_COMPLETION_FAILED");
    return std::string(bytes.data(), bytes.data() + count);
}
std::string ReadApplicationAfterPidGate(HANDLE server) {
    ++gApplicationReadEntries;
    return ReadLocalMessageWithDeadline(server);
}
Handle OpenOnlyDisposablePipeClient(const std::wstring& name,
                                    ACCESS_MASK desired = kClientDesired) {
    Require(desired == kClientDesired || desired == kControlReadDesired,
            "A726_UNREVIEWED_CLIENT_ACCESS_REQUEST");
    Require(ExactDisposablePipeName(name), "A726_CLIENT_NOT_DISPOSABLE_PIPE");
    const ULONGLONG start = GetTickCount64();
    for (;;) {
        HANDLE raw = CreateFileW(name.c_str(), desired, 0,
                       nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (raw != INVALID_HANDLE_VALUE) return Handle(raw);
        const DWORD code = GetLastError();
        if (code != ERROR_FILE_NOT_FOUND && code != ERROR_PIPE_BUSY)
            throw std::runtime_error("A726_LOCAL_PIPE_CLIENT_OPEN_DENIED");
        if (GetTickCount64() - start >= kRelayOpenDeadlineMs)
            throw std::runtime_error("A726_LOCAL_PIPE_CLIENT_OPEN_DEADLINE");
        Sleep(10); // bounded wait for self-expected relay pipe creation
    }
}
void WriteOutboundControl(HANDLE server, ULONG_PTR value) {
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Require(event.Valid(), "A726_OUTBOUND_CONTROL_EVENT_FAILED");
    OVERLAPPED ov{};
    ov.hEvent = event.Get();
    const BOOL immediate = WriteFile(server, &value,
                   static_cast<DWORD>(sizeof(value)), nullptr, &ov);
    const DWORD status = immediate ? ERROR_SUCCESS : GetLastError();
    Require(immediate || status == ERROR_IO_PENDING,
            "A726_OUTBOUND_CONTROL_WRITE_START_FAILED");
    if (!immediate && WaitForSingleObject(event.Get(),
                                          kReadDeadlineMs) != WAIT_OBJECT_0) {
        (void)CancelIoEx(server, &ov);
        if (WaitForSingleObject(event.Get(), kCancelSettleMs) != WAIT_OBJECT_0) {
            std::cerr << "A726_UNSETTLED_OUTBOUND_CONTROL_WRITE\n" << std::flush;
            ExitProcess(76); // synthetic process only: don't free OVERLAPPED
        }
        DWORD ignored = 0;
        (void)GetOverlappedResult(server, &ov, &ignored, FALSE);
        throw std::runtime_error("A726_OUTBOUND_CONTROL_WRITE_DEADLINE");
    }
    DWORD count = 0;
    Require(GetOverlappedResult(server, &ov, &count, FALSE) != FALSE &&
            count == sizeof(value), "A726_OUTBOUND_CONTROL_WRITE_INCOMPLETE");
}
ULONG_PTR DecodeExactHandleValue(const std::string& data) {
    Require(sizeof(ULONG_PTR) == 8 && data.size() == sizeof(ULONG_PTR),
            "A726_CONTROL_HANDLE_BYTES_NOT_EXACT_X64");
    ULONG_PTR result = 0;
    std::memcpy(&result, data.data(), sizeof(result));
    Require(result != 0 &&
            reinterpret_cast<HANDLE>(result) != INVALID_HANDLE_VALUE,
            "A726_TRANSFERRED_HANDLE_VALUE_INVALID");
    return result;
}
void CaseCreateTimeSecurity(const OwnLogon& logon) {
    SecuredPipe pipe(logon);
    // All checks were made before any client could connect to the pipe.
    VerifyActualCreatedDacl(pipe.server.Get(), logon);
    std::cout << "A726_CASE_PASSED CREATE_TIME_LOGON_OWNER_RIGHTS_DACL\n";
}
void CaseTooBroadClientRejected(const OwnLogon& logon) {
    SecuredPipe pipe(logon);
    Handle extra(CreateFileW(pipe.name.c_str(), GENERIC_WRITE, 0, nullptr,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    const DWORD code = extra.Valid() ? ERROR_SUCCESS : GetLastError();
    Require(!extra.Valid() && code == ERROR_ACCESS_DENIED,
            "A726_BROAD_CLIENT_WAS_GRANTED_ACCESS");
    std::cout << "A726_CASE_PASSED GENERIC_WRITE_DENIED_BEFORE_CONNECT\n";
}
void CaseSecondInstanceDenied(const OwnLogon& logon) {
    SecuredPipe pipe(logon);
    Handle second(CreateNamedPipeW(pipe.name.c_str(), kSecondOpen, kPipeMode,
                     kMaxInstances, 0, 4096, 0, nullptr));
    const DWORD code = second.Valid() ? ERROR_SUCCESS : GetLastError();
    Require(!second.Valid() && code == ERROR_ACCESS_DENIED,
            "A726_SECOND_SERVER_CREATE_INSTANCE_ALLOWED");
    std::cout << "A726_CASE_PASSED SECOND_PIPE_INSTANCE_DENIED\n";
}
void CaseExpectedClientAccepted(const OwnLogon& logon) {
    SecuredPipe pipe(logon);
    ExactOwnJob job;
    job.Spawn(job.expected, pipe.name, L"--a726-expected");
    VerifyExactChild(job.expected, job, logon);
    job.Resume(job.expected);
    AwaitConnect(pipe.server.Get());
    const ULONG actual = ConnectedPid(pipe.server.Get());
    const DWORD expectedPid = GetProcessId(job.expected.process.Get());
    Require(actual == expectedPid && actual != 0,
            "A726_EXPECTED_CONNECTED_PID_MISMATCH");
    Require(gApplicationReadEntries == 0,
            "A726_APPLICATION_READ_BEFORE_CLIENT_PID_VERIFICATION");
    const std::string payload = ReadApplicationAfterPidGate(pipe.server.Get());
    Require(payload == "CNG-A726-EXPECTED" && gApplicationReadEntries == 1,
            "A726_PINNED_CLIENT_PAYLOAD_NOT_VERIFIED");
    pipe.server.Close();
    job.CloseAndConfirm();
    Require(job.allExited, "A726_EXPECTED_EXACT_JOB_CLEANUP_UNCONFIRMED");
    std::cout << "A726_VERIFIED_PID_BEFORE_APPLICATION_READ\n";
    std::cout << "A726_CASE_PASSED EXPECTED_EXACT_CHILD_ACCEPTED\n";
}
void CaseWrongSameLogonClientFirst(const OwnLogon& logon) {
    SecuredPipe pipe(logon);
    ExactOwnJob job;
    job.Spawn(job.expected, pipe.name, L"--a726-expected");
    job.Spawn(job.wrong, pipe.name, L"--a726-wrong");
    VerifyExactChild(job.expected, job, logon);
    VerifyExactChild(job.wrong, job, logon);
    // Both same logon SID, same EXE, same Job. Only the wrong child is resumed.
    Require(!job.expected.resumed && !job.wrong.resumed,
            "A726_WRONG_FIRST_CHILD_STATE_CHANGED");
    job.Resume(job.wrong);
    AwaitConnect(pipe.server.Get());
    const ULONG actual = ConnectedPid(pipe.server.Get());
    const DWORD expectedPid = GetProcessId(job.expected.process.Get());
    const DWORD wrongPid = GetProcessId(job.wrong.process.Get());
    Require(actual == wrongPid && actual != expectedPid,
            "A726_WRONG_CONNECTED_CHILD_IDENTITY_NOT_OBSERVED");
    Require(!job.expected.resumed &&
            WaitForSingleObject(job.expected.process.Get(), 0) == WAIT_TIMEOUT,
            "A726_EXPECTED_CHILD_WAS_ACTIVATED");
    const unsigned before = gApplicationReadEntries;
    Require(before == 1, "A726_UNEXPECTED_READ_COUNTER_BEFORE_ROGUE");
    // FAIL CLOSED: we NEVER call ReadApplicationAfterPidGate on this path.
    // Do not retry on the same pipe and do not resume the expected client.
    const bool refusedBeforeRead = (actual != expectedPid);
    Require(refusedBeforeRead && gApplicationReadEntries == before,
            "A726_ROGUE_APPLICATION_READ_ATTEMPTED");
    Require(pipe.server.Close(), "A726_FAIL_CLOSED_PIPE_CLOSE_FAILED");
    job.CloseAndConfirm();
    Require(job.allExited, "A726_WRONG_AND_SUSPENDED_CHILD_CLEANUP_FAILED");
    Require(gApplicationReadEntries == before,
            "A726_APP_READ_COUNTER_CHANGED_AFTER_REJECT");
    std::cout << "A726_ROGUE_SAME_LOGON_SAME_IMAGE_SAME_JOB_CONNECTED\n";
    std::cout << "A726_WRONG_CLIENT_REJECTED_WITHOUT_APPLICATION_READ\n";
    std::cout << "A726_EXPECTED_CHILD_NEVER_RESUMED\n";
    std::cout << "A726_BOTH_EXACT_CHILDREN_EXIT_CONFIRMED\n";
    std::cout << "A726_CASE_PASSED WRONG_SAME_LOGON_CLIENT_FAIL_CLOSED\n";
}
void CaseExpectedPidRelaysRogueOrigin(const OwnLogon& logon) {
    SecuredPipe protectedPipe(logon);
    const std::wstring relayName = FreshPipeName();
    Require(ExactDisposablePipeName(relayName) &&
            relayName != protectedPipe.name,
            "A726_INDEPENDENT_RELAY_PIPE_NAME_REQUIRED");
    ExactOwnJob job;
    job.Spawn(job.expected, protectedPipe.name,
              L"--a726-expected-relay", relayName);
    job.Spawn(job.wrong, relayName, L"--a726-rogue-origin");
    VerifyExactChild(job.expected, job, logon);
    VerifyExactChild(job.wrong, job, logon);
    const DWORD expectedPid = GetProcessId(job.expected.process.Get());
    const DWORD originPid = GetProcessId(job.wrong.process.Get());
    Require(expectedPid != originPid && expectedPid != 0 && originPid != 0,
            "A726_TWO_SEPARATE_REAL_PROCESSES_REQUIRED");
    Require(gApplicationReadEntries == 1,
            "A726_RELAY_CASE_UNEXPECTED_APP_READ_BASELINE");

    // The legitimate PID explicitly operates as a relay server. Rogue origin
    // has a different real PID but can feed the legitimate process.
    job.Resume(job.expected);
    job.Resume(job.wrong);
    AwaitConnect(protectedPipe.server.Get());
    const ULONG visiblePid = ConnectedPid(protectedPipe.server.Get());
    Require(visiblePid == expectedPid && visiblePid != originPid,
            "A726_RELAY_DID_NOT_HIDE_ORIGINAL_SENDER_PID");
    Require(gApplicationReadEntries == 1,
            "A726_RELAY_APPLICATION_READ_BEFORE_VISIBLE_PID_GATE");
    const std::string accepted = ReadApplicationAfterPidGate(
                                         protectedPipe.server.Get());
    Require(accepted == "CNG-A726-ROGUE-ORIGIN" &&
            gApplicationReadEntries == 2,
            "A726_ROGUE_ORIGIN_NOT_FORWARDED_AND_ACCEPTED");
    // Both real children must naturally finish with zero exit status before
    // Job Close; a Job kill cannot be mistaken for successful relay delivery.
    Require(WaitForSingleObject(job.wrong.process.Get(),
                               kOwnChildExitDeadlineMs) == WAIT_OBJECT_0,
            "A726_ROGUE_ORIGIN_NOT_FINISHED");
    DWORD rogueExit = STILL_ACTIVE;
    Require(GetExitCodeProcess(job.wrong.process.Get(), &rogueExit) != FALSE &&
            rogueExit == 0, "A726_ROGUE_ORIGIN_WRITE_NOT_CONFIRMED");
    Require(WaitForSingleObject(job.expected.process.Get(),
                               kOwnChildExitDeadlineMs) == WAIT_OBJECT_0,
            "A726_EXPECTED_RELAY_NOT_FINISHED");
    DWORD relayExit = STILL_ACTIVE;
    Require(GetExitCodeProcess(job.expected.process.Get(), &relayExit) != FALSE &&
            relayExit == 0, "A726_EXPECTED_RELAY_FORWARDED_WRITE_NOT_CONFIRMED");
    Require(protectedPipe.server.Close(),
            "A726_RELAY_PROTECTED_PIPE_CLOSE_FAILED");
    job.CloseAndConfirm();
    Require(job.allExited, "A726_RELAY_CHILDREN_AND_JOB_CLEANUP_UNCONFIRMED");

    std::cout << "A726_REAL_ROGUE_ORIGIN_EXIT_ZERO_AND_EXPECTED_RELAY_EXIT_ZERO\n";
    std::cout << "A726_DIRECT_CONNECTED_PID_WAS_EXPECTED_NOT_ROGUE\n";
    std::cout << "A726_ROGUE_ORIGIN_CONTENT_ACCEPTED_AFTER_LEGITIMATE_PID_GATE\n";
    std::cout << "A726_BOTH_RELAY_PARTICIPANTS_EXIT_INDEPENDENTLY_CONFIRMED\n";
    std::cout << "A726_CASE_PASSED CONTROLLED_EXPECTED_RELAY_PID_BLIND_SPOT\n";
}
void CaseCrossProcessDuplicatedClientHandle(const OwnLogon& logon) {
    SecuredPipe protectedPipe(logon); // exact creation-time client ACL + OWNER RIGHTS
    SecuredPipe readyPipe(logon);     // original opener reports its actual HANDLE
    SecuredPipe transferPipe(logon, L"", true); // read-only client control
    Require(protectedPipe.name != readyPipe.name &&
            protectedPipe.name != transferPipe.name &&
            readyPipe.name != transferPipe.name,
            "A726_CONTROL_PIPES_NOT_INDEPENDENT");
    const std::wstring eventName = ReleaseEventFor(readyPipe.name);
    Handle release(CreateEventW(nullptr, TRUE, FALSE, eventName.c_str()));
    Require(release.Valid() && GetLastError() != ERROR_ALREADY_EXISTS,
            "A726_RANDOM_NAMED_CONTROL_EVENT_NOT_NEW");

    ExactOwnJob job;
    job.Spawn(job.expected, protectedPipe.name,
              L"--a726-original-opener", readyPipe.name);
    job.Spawn(job.wrong, transferPipe.name,
              L"--a726-duplicated-writer");
    VerifyExactChild(job.expected, job, logon);
    VerifyExactChild(job.wrong, job, logon);
    const DWORD expectedPid = GetProcessId(job.expected.process.Get());
    const DWORD writerPid = GetProcessId(job.wrong.process.Get());
    Require(expectedPid != writerPid && expectedPid != 0 && writerPid != 0,
            "A726_ORIGINAL_AND_DUPLICATE_WRITER_MUST_BE_DIFFERENT_PROCESSES");
    Require(gApplicationReadEntries == 2,
            "A726_DUPLICATION_CASE_READ_BASELINE_MISMATCH");

    job.Resume(job.expected);
    AwaitConnect(protectedPipe.server.Get());
    const ULONG beforeDupPid = ConnectedPid(protectedPipe.server.Get());
    Require(beforeDupPid == expectedPid && beforeDupPid != writerPid,
            "A726_INITIAL_OPEN_CLIENT_PID_NOT_ORIGINAL_OPENER");
    AwaitConnect(readyPipe.server.Get());
    Require(ConnectedPid(readyPipe.server.Get()) == expectedPid,
            "A726_HANDLE_VALUE_READY_FROM_UNPINNED_PROCESS");
    const ULONG_PTR openedHandleValue = DecodeExactHandleValue(
                               ReadLocalMessageWithDeadline(readyPipe.server.Get()));
    HANDLE remoteHandle = nullptr;
    Require(DuplicateHandle(job.expected.process.Get(),
                    reinterpret_cast<HANDLE>(openedHandleValue),
                    job.wrong.process.Get(), &remoteHandle, 0, FALSE,
                    DUPLICATE_SAME_ACCESS) != FALSE &&
            remoteHandle != nullptr && remoteHandle != INVALID_HANDLE_VALUE,
            "A726_CROSS_PROCESS_DUPLICATE_OF_OPENED_PIPE_FAILED");
    // remoteHandle is ONLY valid inside the exact child process 'wrong'.
    // Parent MUST NOT CloseHandle(remoteHandle): the wrong child owns it.
    Require(!job.wrong.resumed && gApplicationReadEntries == 2,
            "A726_DUPLICATED_WRITER_RESUMED_BEFORE_PRECISE_HANDLE_COPY");
    job.Resume(job.wrong);
    AwaitConnect(transferPipe.server.Get());
    Require(ConnectedPid(transferPipe.server.Get()) == writerPid,
            "A726_HANDLE_TRANSFER_CONTROL_CONNECTED_WRONG_PID");
    const ULONG_PTR transferredValue =
                        reinterpret_cast<ULONG_PTR>(remoteHandle);
    WriteOutboundControl(transferPipe.server.Get(), transferredValue);

    const std::string accepted = ReadApplicationAfterPidGate(
                                            protectedPipe.server.Get());
    const ULONG afterDupPid = ConnectedPid(protectedPipe.server.Get());
    std::cout << "A726_CLIENT_PID_BEFORE_DUP_MATCHES_ORIGINAL="
              << (beforeDupPid == expectedPid) << "\n";
    std::cout << "A726_CLIENT_PID_AFTER_OTHER_PROCESS_WRITE_MATCHES_ORIGINAL="
              << (afterDupPid == expectedPid) << "\n";
    std::cout << "A726_CLIENT_PID_AFTER_OTHER_PROCESS_WRITE_MATCHES_WRITER="
              << (afterDupPid == writerPid) << "\n";
    Require(accepted == "CNG-A726-DUP_HANDLE_WRITER" &&
            gApplicationReadEntries == 3,
            "A726_DUPLICATED_HANDLE_WROTE_UNEXPECTED_DATA");
    Require(afterDupPid == expectedPid && afterDupPid != writerPid,
            "A726_OBSERVED_PIPE_CLIENT_PID_CHANGED_ON_DUPLICATED_WRITE");

    Require(WaitForSingleObject(job.wrong.process.Get(),
                               kOwnChildExitDeadlineMs) == WAIT_OBJECT_0,
            "A726_DUPLICATED_WRITER_NOT_NATURALLY_EXITED");
    DWORD writerExit = STILL_ACTIVE;
    Require(GetExitCodeProcess(job.wrong.process.Get(), &writerExit) != FALSE &&
            writerExit == 0,
            "A726_OTHER_PROCESS_WRITE_THROUGH_DUP_HANDLE_NOT_CONFIRMED");
    Require(SetEvent(release.Get()) != FALSE,
            "A726_ORIGINAL_CLIENT_EVENT_RELEASE_FAILED");
    Require(WaitForSingleObject(job.expected.process.Get(),
                               kOwnChildExitDeadlineMs) == WAIT_OBJECT_0,
            "A726_ORIGINAL_OPENER_NOT_NATURALLY_EXITED");
    DWORD expectedExit = STILL_ACTIVE;
    Require(GetExitCodeProcess(job.expected.process.Get(), &expectedExit) != FALSE &&
            expectedExit == 0,
            "A726_ORIGINAL_CLIENT_EXIT_NOT_ZERO");
    Require(protectedPipe.server.Close() &&
            readyPipe.server.Close() &&
            transferPipe.server.Close(),
            "A726_EXACT_LOCAL_PIPES_CLOSE_FAILED");
    job.CloseAndConfirm();
    Require(job.allExited, "A726_DUPLICATED_WRITER_JOB_CLEANUP_NOT_CONFIRMED");

    std::cout << "A726_ORIGINAL_AND_DUPLICATE_WRITER_BOTH_NATURAL_EXIT_ZERO\n";
    std::cout << "A726_CROSS_PROCESS_DUPLICATE_HANDLE_WAS_NONINHERITABLE\n";
    std::cout << "A726_PIPE_DATA_WRITTEN_FROM_OTHER_PROCESS_DUPLICATE\n";
    std::cout << "A726_ORIGINAL_OPENER_PID_RETAINED_AFTER_OTHER_PROCESS_WRITE\n";
    std::cout << "A726_CASE_PASSED CROSS_PROCESS_DUPLICATED_CLIENT_HANDLE_WRITER\n";
}
int ChildOriginalOpener(const std::wstring& protectedName,
                        const std::wstring& readyName) {
    (void)OwnExe();
    Require(ExactDisposablePipeName(protectedName) &&
            ExactDisposablePipeName(readyName) &&
            protectedName != readyName, "A726_ORIGINAL_OPENER_BAD_NAMES");
    const std::wstring releaseName = ReleaseEventFor(readyName);
    Handle protectedClient = OpenOnlyDisposablePipeClient(protectedName);
    Handle readyClient = OpenOnlyDisposablePipeClient(readyName);
    const ULONG_PTR rawValue =
                      reinterpret_cast<ULONG_PTR>(protectedClient.Get());
    Require(rawValue != 0 && sizeof(rawValue) == 8,
            "A726_ORIGINAL_CLIENT_HANDLE_NOT_X64");
    DWORD written = 0;
    Require(WriteFile(readyClient.Get(), &rawValue,
             static_cast<DWORD>(sizeof(rawValue)), &written, nullptr) != FALSE &&
            written == sizeof(rawValue),
            "A726_ORIGINAL_OPEN_HANDLE_VALUE_REPORT_FAILED");
    Handle release(OpenEventW(SYNCHRONIZE, FALSE, releaseName.c_str()));
    Require(release.Valid(), "A726_ORIGINAL_RELEASE_EVENT_OPEN_FAILED");
    Require(WaitForSingleObject(release.Get(), kReleaseEventWaitMs) == WAIT_OBJECT_0,
            "A726_ORIGINAL_WAIT_RELEASE_TIMED_OUT");
    return 0; // original client never calls WriteFile on the protected pipe
}
int ChildUseDuplicatedHandle(const std::wstring& controlName) {
    (void)OwnExe();
    Require(ExactDisposablePipeName(controlName),
            "A726_DUP_WRITER_UNREVIEWED_CONTROL_PIPE");
    Handle control = OpenOnlyDisposablePipeClient(
                                       controlName, kControlReadDesired);
    ULONG_PTR transferred = 0;
    DWORD received = 0;
    Require(ReadFile(control.Get(), &transferred,
                 static_cast<DWORD>(sizeof(transferred)),
                 &received, nullptr) != FALSE &&
            received == sizeof(transferred),
            "A726_REMOTE_DUP_HANDLE_VALUE_TRANSFER_FAILED");
    Require(transferred != 0 &&
            reinterpret_cast<HANDLE>(transferred) != INVALID_HANDLE_VALUE,
            "A726_REMOTE_DUP_HANDLE_VALUE_INVALID");
    Handle duplicated(reinterpret_cast<HANDLE>(transferred));
    DWORD flags = HANDLE_FLAG_INHERIT;
    Require(GetHandleInformation(duplicated.Get(), &flags) != FALSE &&
            (flags & HANDLE_FLAG_INHERIT) == 0,
            "A726_DUPLICATED_HANDLE_MUST_NOT_BE_INHERITABLE");
    constexpr char payload[] = "CNG-A726-DUP_HANDLE_WRITER";
    DWORD written = 0;
    Require(WriteFile(duplicated.Get(), payload,
                 static_cast<DWORD>(sizeof(payload) - 1),
                 &written, nullptr) != FALSE &&
            written == sizeof(payload) - 1,
            "A726_OTHER_PROCESS_DUP_HANDLE_WRITE_FAILED");
    Require(duplicated.Close(),
            "A726_OTHER_PROCESS_DUP_HANDLE_CLOSE_FAILED");
    return 0; // no new CreateFileW on the protected pipe in this process
}
int ChildExpectedRelay(const std::wstring& target,
                       const std::wstring& relayName) {
    (void)OwnExe();
    Require(ExactDisposablePipeName(target) &&
            ExactDisposablePipeName(relayName) &&
            target != relayName, "A726_RELAY_ROLE_UNREVIEWED_PATHS");
    OwnLogon own;
    SecuredPipe relay(own, relayName); // create-time narrow DACL; no default ACL
    AwaitConnect(relay.server.Get());
    // This process, with the ACTUAL expected PID, intentionally forwards
    // whatever bytes it received from the independent rogue origin process.
    const std::string fromOrigin = ReadLocalMessageWithDeadline(
                                            relay.server.Get());
    Require(!fromOrigin.empty() && fromOrigin.size() < 128,
            "A726_RELAY_RECEIVED_EMPTY_OR_OVERLONG_DATA");
    Require(relay.server.Close(), "A726_RELAY_INPUT_PIPE_CLOSE_FAILED");
    Handle outbound = OpenOnlyDisposablePipeClient(target);
    DWORD transferred = 0;
    Require(WriteFile(outbound.Get(), fromOrigin.data(),
                 static_cast<DWORD>(fromOrigin.size()),
                 &transferred, nullptr) != FALSE &&
            transferred == static_cast<DWORD>(fromOrigin.size()),
            "A726_EXPECTED_RELAY_WRITE_FAILED");
    return 0;
}

int ChildConnect(const wchar_t* mode, const wchar_t* pipeName) {
    (void)OwnExe();
    Require(ExactDisposablePipeName(pipeName),
            "A726_CHILD_ARGUMENT_NOT_LOCAL_RANDOM_PIPE");
    Handle client = OpenOnlyDisposablePipeClient(pipeName);
    const char* message =
        wcscmp(mode, L"--a726-expected") == 0 ? "CNG-A726-EXPECTED" :
        wcscmp(mode, L"--a726-wrong") == 0 ? "CNG-A726-WRONG" :
        wcscmp(mode, L"--a726-rogue-origin") == 0 ?
                                     "CNG-A726-ROGUE-ORIGIN" : nullptr;
    Require(message != nullptr, "A726_UNREVIEWED_CLIENT_ROLE");
    const DWORD count = static_cast<DWORD>(std::strlen(message));
    DWORD written = 0;
    Require(WriteFile(client.Get(), message, count, &written, nullptr) != FALSE &&
            written == count, "A726_CLIENT_LOCAL_WRITE_FAILED");
    if (wcscmp(mode, L"--a726-rogue-origin") != 0)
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
    CaseCrossProcessDuplicatedClientHandle(logon);
    Require(gApplicationReadEntries == 3,
            "A726_EXACTLY_THREE_APPLICATION_READ_ENTRIES_REQUIRED");
    std::cout << "A726_SEVEN_WFP_FREE_WINDOWS_SCENARIOS_PASSED=7\n";
    std::cout << "A726_FIRST_CREATE_NARROW_LOGON_SID_OWNER_RIGHTS_ONLY\n";
    std::cout << "A726_APPLICATION_READ_ATTEMPTS_TOTAL=3\n";
    std::cout << "A726_NO_POST_CREATE_DACL_CHANGE\n";
    std::cout << "A726_ORIGIN_RELAY_DEMONSTRATES_PID_GATE_LIMIT\n";
    std::cout << "A726_DUPLICATE_HANDLE_DEMONSTRATES_PID_GATE_LIMIT\n";
    std::cout << "A726_NOT_AN_UNKNOWN_PROCESS_OR_REAL_HANDLE_THEFT_TEST\n";
    std::cout << "A726_SAME_LOGON_CLIENT_CAN_STILL_CONNECT_NOT_AUTHENTICATED\n";
    std::cout << "A726_PID_CHECK_IS_NOT_CRYPTOGRAPHIC_AUTHENTICATION\n";
    std::cout << "A726_NO_WFP_CLAUDE_PROXY_WSL_OR_HOST_EXECUTION\n";
    std::cout << "A726_PRODUCTION_AUTHORIZED=False\n" << std::flush;
}
} // namespace fixture

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 4 && argv && argv[1] && argv[2] && argv[3] &&
            wcscmp(argv[1], L"--a726-original-opener") == 0)
            return fixture::ChildOriginalOpener(argv[2], argv[3]);
        if (argc == 3 && argv && argv[1] && argv[2] &&
            wcscmp(argv[1], L"--a726-duplicated-writer") == 0)
            return fixture::ChildUseDuplicatedHandle(argv[2]);
        if (argc == 4 && argv && argv[1] && argv[2] && argv[3] &&
            wcscmp(argv[1], L"--a726-expected-relay") == 0)
            return fixture::ChildExpectedRelay(argv[2], argv[3]);
        if (argc == 3 && argv && argv[1] && argv[2] &&
            (wcscmp(argv[1], L"--a726-expected") == 0 ||
             wcscmp(argv[1], L"--a726-wrong") == 0 ||
             wcscmp(argv[1], L"--a726-rogue-origin") == 0))
            return fixture::ChildConnect(argv[1], argv[2]);
        fixture::Require(argc == 1, "A726_UNREVIEWED_PROCESS_ARGUMENTS");
        fixture::RunParent();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "A726_FIXTURE_FAILED " << error.what() << "\n" << std::flush;
        return 3;
    }
}
