// CNG A7.21 isolated WFP-free, self-process-only Windows IPC access-control fixture.
// No real Claude, network, WFP writer, firewall, VM, proxy or host changes.
// Tests explicit current-TokenUser SID DACL, empty-DACL denial and a same-user
// wrong-PID connection. PID checks are NOT cryptographic client authentication.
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
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#pragma comment(lib, "Bcrypt.lib")
#pragma comment(lib, "Advapi32.lib")

namespace fixture {
constexpr DWORD kConnectDeadlineMs = 4000;
constexpr DWORD kCancelSettleMs = 2500;
constexpr DWORD kChildExitWaitMs = 5000;
constexpr DWORD kReadDeadlineMs = 3000;
constexpr DWORD kPipeOpen = PIPE_ACCESS_INBOUND |
    FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED;
constexpr DWORD kPipeMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE |
    PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

void Require(bool value, const char* label) {
    if (!value) throw std::runtime_error(label);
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
        bool result = !Valid() || CloseHandle(h) != FALSE;
        h = nullptr;
        return result;
    }
};
struct LocalAllocation {
    HLOCAL value = nullptr;
    explicit LocalAllocation(HLOCAL p = nullptr) noexcept : value(p) {}
    LocalAllocation(const LocalAllocation&) = delete;
    LocalAllocation& operator=(const LocalAllocation&) = delete;
    ~LocalAllocation() noexcept { if (value) LocalFree(value); }
};

std::wstring OwnExe() {
    std::vector<wchar_t> text(32768, L'\0');
    const DWORD n = GetModuleFileNameW(nullptr, text.data(),
                                        static_cast<DWORD>(text.size()));
    Require(n > 0 && n < text.size(), "A721_SELF_EXE_NOT_FOUND");
    return std::wstring(text.data(), n);
}
std::wstring FreshLocalName() {
    std::array<UCHAR,16> nonce{};
    Require(BCRYPT_SUCCESS(BCryptGenRandom(nullptr, nonce.data(),
            static_cast<ULONG>(nonce.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG)),
            "A721_SECURE_PIPE_NONCE_FAILED");
    const wchar_t* hex = L"0123456789abcdef";
    std::wstring name = L"\\\\.\\pipe\\CNG-A721-";
    for (UCHAR byte : nonce) {
        name.push_back(hex[byte >> 4]);
        name.push_back(hex[byte & 15]);
    }
    return name;
}

struct OwnUserSecurity {
    Handle processToken;
    std::vector<BYTE> tokenInfo;
    PSID userSid = nullptr;
    LocalAllocation descriptor;
    SECURITY_ATTRIBUTES attributes{};

    explicit OwnUserSecurity(bool denyAll) {
        HANDLE token = nullptr;
        Require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) != FALSE,
                "A721_QUERY_OWN_TOKEN_FAILED");
        processToken.Reset(token);
        DWORD bytes = 0;
        (void)GetTokenInformation(processToken.Get(), TokenUser, nullptr, 0, &bytes);
        Require(GetLastError() == ERROR_INSUFFICIENT_BUFFER && bytes >= sizeof(TOKEN_USER),
                "A721_OWN_USER_SID_SIZE_FAILED");
        tokenInfo.resize(bytes);
        Require(GetTokenInformation(processToken.Get(), TokenUser,
                        tokenInfo.data(), bytes, &bytes) != FALSE,
                "A721_OWN_USER_SID_READ_FAILED");
        userSid = reinterpret_cast<TOKEN_USER*>(tokenInfo.data())->User.Sid;
        Require(userSid && IsValidSid(userSid) != FALSE,
                "A721_OWN_USER_SID_INVALID");
        LPWSTR sidText = nullptr;
        Require(ConvertSidToStringSidW(userSid, &sidText) != FALSE,
                "A721_OWN_USER_SID_ENCODING_FAILED");
        LocalAllocation sidTextScope(sidText);
        // Restrict the DACL to ONLY the current token-user SID. This does
        // NOT differentiate two processes launched by the same user.
        const std::wstring sddl = denyAll ? L"D:P" :
            (std::wstring(L"D:P(A;;GA;;;") + sidText + L")");
        PSECURITY_DESCRIPTOR sd = nullptr;
        Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) != FALSE,
                "A721_EXPLICIT_DACL_CONVERSION_FAILED");
        descriptor.value = sd;
        attributes.nLength = sizeof(attributes);
        attributes.lpSecurityDescriptor = descriptor.value;
        attributes.bInheritHandle = FALSE;
    }
};

void VerifyOnObjectDacl(HANDLE pipe, PSID currentUser, bool denyAll) {
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD rc = GetSecurityInfo(pipe, SE_FILE_OBJECT,
                         DACL_SECURITY_INFORMATION, nullptr, nullptr,
                         &dacl, nullptr, &sd);
    Require(rc == ERROR_SUCCESS && sd != nullptr,
            "A721_NAMED_PIPE_DACL_QUERY_FAILED");
    LocalAllocation sdScope(sd);
    BOOL present = FALSE, defaulted = TRUE;
    PACL extracted = nullptr;
    Require(GetSecurityDescriptorDacl(sd, &present, &extracted, &defaulted) != FALSE &&
            present != FALSE && extracted != nullptr && extracted == dacl,
            "A721_EXPLICIT_DACL_NOT_PRESENT");
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    Require(GetSecurityDescriptorControl(sd, &control, &revision) != FALSE &&
            (control & SE_DACL_PROTECTED) != 0,
            "A721_DACL_NOT_PROTECTED");
    ACL_SIZE_INFORMATION info{};
    Require(GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation) != FALSE &&
            info.AceCount == (denyAll ? 0u : 1u),
            "A721_DACL_HAS_UNEXPECTED_PRINCIPALS");
    if (!denyAll) {
        void* ptr = nullptr;
        Require(GetAce(dacl, 0, &ptr) != FALSE && ptr != nullptr,
                "A721_SINGLE_ALLOW_ACE_MISSING");
        const auto* ace = reinterpret_cast<const ACCESS_ALLOWED_ACE*>(ptr);
        Require(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
                EqualSid(reinterpret_cast<PSID>(
                    const_cast<DWORD*>(&ace->SidStart)), currentUser) != FALSE,
                "A721_DACL_NOT_EXACT_TOKEN_USER_SID");
        Require(ace->Mask != 0, "A721_DACL_ALLOW_ACE_HAS_ZERO_RIGHTS");
    }
    std::cout << (denyAll ? "A721_EMPTY_DACL_CONFIRMED" :
                             "A721_EXACT_SINGLE_USER_DACL_CONFIRMED")
              << "\n" << std::flush;
}

struct SecuredLocalPipe {
    std::wstring name;
    OwnUserSecurity security;
    Handle server;

    explicit SecuredLocalPipe(bool denyAll)
      : name(FreshLocalName()), security(denyAll) {
        server.Reset(CreateNamedPipeW(name.c_str(), kPipeOpen, kPipeMode,
                       1, 0, 4096, 0, &security.attributes));
        Require(server.Valid(), "A721_SECURED_SERVER_PIPE_CREATE_FAILED");
        DWORD inherited = 0;
        Require(GetHandleInformation(server.Get(), &inherited) != FALSE &&
                (inherited & HANDLE_FLAG_INHERIT) == 0,
                "A721_SERVER_PIPE_HANDLE_INHERITED");
        VerifyOnObjectDacl(server.Get(), security.userSid, denyAll);
        // Do not accept an additional server instance under this name.
        HANDLE second = CreateNamedPipeW(name.c_str(), kPipeOpen, kPipeMode,
                           1, 0, 4096, 0, &security.attributes);
        const DWORD code = second == INVALID_HANDLE_VALUE ?
            GetLastError() : ERROR_SUCCESS;
        if (second != INVALID_HANDLE_VALUE) CloseHandle(second);
        Require(second == INVALID_HANDLE_VALUE &&
                (code == ERROR_PIPE_BUSY || code == ERROR_ACCESS_DENIED),
                "A721_SECOND_SERVER_INSTANCE_ALLOWED");
    }
};

struct ScopedOwnJob {
    Handle job;
    Handle expected;
    Handle wrong;
    bool closed = false;
    bool allExited = false;
    ScopedOwnJob() {
        job.Reset(CreateJobObjectW(nullptr, nullptr));
        Require(job.Valid(), "A721_JOB_CREATION_FAILED");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
        limit.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        Require(SetInformationJobObject(job.Get(),
            JobObjectExtendedLimitInformation, &limit, sizeof(limit)) != FALSE,
            "A721_JOB_CONFIGURATION_FAILED");
    }
    Handle Spawn(const std::wstring& pipeName, const wchar_t* mode) {
        const std::wstring self = OwnExe();
        const std::wstring command = L"\"" + self + L"\" " + mode +
                                     L" \"" + pipeName + L"\"";
        std::vector<wchar_t> editable(command.begin(), command.end());
        editable.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION pi{};
        Require(CreateProcessW(self.c_str(), editable.data(),
                nullptr, nullptr, FALSE,
                CREATE_SUSPENDED | CREATE_NO_WINDOW,
                nullptr, nullptr, &startup, &pi) != FALSE,
                "A721_ONLY_SELF_CHILD_CREATE_FAILED");
        Handle thread(pi.hThread);
        Handle child(pi.hProcess);
        Require(AssignProcessToJobObject(job.Get(), child.Get()) != FALSE,
                "A721_OWN_CHILD_JOB_ASSIGN_FAILED");
        BOOL member = FALSE;
        Require(IsProcessInJob(child.Get(), job.Get(), &member) != FALSE &&
                member != FALSE, "A721_DIRECT_CHILD_JOB_MEMBERSHIP_FAILED");
        // The caller resumes exactly its own child after choosing first connector.
        return child;
    }
    void CloseAndVerify() noexcept {
        if (closed) return;
        closed = true;
        const bool jobClose = job.Close();
        const bool first = !expected.Valid() ||
            WaitForSingleObject(expected.Get(), kChildExitWaitMs) == WAIT_OBJECT_0;
        const bool second = !wrong.Valid() ||
            WaitForSingleObject(wrong.Get(), kChildExitWaitMs) == WAIT_OBJECT_0;
        allExited = jobClose && first && second;
    }
    ~ScopedOwnJob() noexcept { CloseAndVerify(); }
};

void ResumeSelfChild(HANDLE process) {
    // ResumeThread needs the real primary thread handle. Instead of assuming
    // a process-thread lookup, use Nt-independent CreateToolhelp32Snapshot?
    // Not used: see exact-thread ownership in Spawning below.
    (void)process;
    throw std::runtime_error("A721_CALLER_MUST_HOLD_PRIMARY_THREAD");
}
} // namespace fixture
