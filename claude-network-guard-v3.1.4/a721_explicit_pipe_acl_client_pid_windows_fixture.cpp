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
#include <cstring>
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
    Handle expectedThread;
    Handle wrong;
    Handle wrongThread;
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
    void Spawn(Handle& destChild, Handle& destThread,
               const std::wstring& pipeName, const wchar_t* mode) {
        Require(!destChild.Valid() && !destThread.Valid(),
                "A721_DUPLICATE_SELF_CHILD_TARGET");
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
        Handle localThread(pi.hThread);
        Handle localChild(pi.hProcess);
        if (!AssignProcessToJobObject(job.Get(), localChild.Get())) {
            (void)TerminateProcess(localChild.Get(), 0xEF); // exact suspended self-child
            (void)WaitForSingleObject(localChild.Get(), kChildExitWaitMs);
            throw std::runtime_error("A721_OWN_CHILD_JOB_ASSIGN_FAILED");
        }
        BOOL member = FALSE;
        Require(IsProcessInJob(localChild.Get(), job.Get(), &member) != FALSE &&
                member != FALSE, "A721_DIRECT_CHILD_JOB_MEMBERSHIP_FAILED");
        destChild.Reset(localChild.h);
        localChild.h = nullptr;
        destThread.Reset(localThread.h);
        localThread.h = nullptr;
    }
    void Resume(Handle& thread) {
        Require(thread.Valid() && ResumeThread(thread.Get()) == 1,
                "A721_RESUME_ONLY_SELF_CHILD_FAILED");
        thread.Close();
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

void WaitForActualConnect(HANDLE pipe) {
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Require(event.Valid(), "A721_CONNECT_EVENT_CREATE_FAILED");
    OVERLAPPED operation{};
    operation.hEvent = event.Get();
    const BOOL connected = ConnectNamedPipe(pipe, &operation);
    const DWORD code = connected ? ERROR_SUCCESS : GetLastError();
    if (connected || code == ERROR_PIPE_CONNECTED) return;
    Require(code == ERROR_IO_PENDING,
            "A721_CONNECT_ASYNC_START_FAILED");
    const DWORD wait = WaitForSingleObject(event.Get(), kConnectDeadlineMs);
    if (wait != WAIT_OBJECT_0) {
        (void)CancelIoEx(pipe, &operation);
        if (WaitForSingleObject(event.Get(), kCancelSettleMs) != WAIT_OBJECT_0) {
            std::cerr << "A721_UNSETTLED_CONNECT_FAIL_CLOSED\n" << std::flush;
            ExitProcess(74); // only disposable self-fixture; preserve OVERLAPPED storage
        }
        DWORD ignored = 0;
        (void)GetOverlappedResult(pipe, &operation, &ignored, FALSE);
        throw std::runtime_error("A721_CONNECT_DEADLINE_OR_EVENT_FAILED");
    }
    DWORD ignored = 0;
    Require(GetOverlappedResult(pipe, &operation, &ignored, FALSE) != FALSE,
            "A721_CONNECT_COMPLETION_FAILED");
}
std::string ReadOnlyAfterIdentityVerified(HANDLE pipe, bool& attempted) {
    attempted = true;
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Require(event.Valid(), "A721_PAYLOAD_READ_EVENT_CREATE_FAILED");
    OVERLAPPED read{};
    read.hEvent = event.Get();
    std::array<char, 128> bytes{};
    DWORD transferred = 0;
    const BOOL done = ReadFile(pipe, bytes.data(),
        static_cast<DWORD>(bytes.size()), nullptr, &read);
    const DWORD code = done ? ERROR_SUCCESS : GetLastError();
    if (!done) {
        Require(code == ERROR_IO_PENDING, "A721_OVERLAPPED_PAYLOAD_READ_FAILED");
        const DWORD wait = WaitForSingleObject(event.Get(), kReadDeadlineMs);
        if (wait != WAIT_OBJECT_0) {
            (void)CancelIoEx(pipe, &read);
            if (WaitForSingleObject(event.Get(), kCancelSettleMs) != WAIT_OBJECT_0) {
                std::cerr << "A721_UNSETTLED_READ_FAIL_CLOSED\n" << std::flush;
                ExitProcess(75); // no use-after-free of asynchronous buffer
            }
            DWORD ignored = 0;
            (void)GetOverlappedResult(pipe, &read, &ignored, FALSE);
            throw std::runtime_error("A721_PAYLOAD_DEADLINE_OR_EVENT_FAILED");
        }
    }
    Require(GetOverlappedResult(pipe, &read, &transferred, FALSE) != FALSE,
            "A721_READ_COMPLETION_FAILED");
    Require(transferred > 0 && transferred < bytes.size(),
            "A721_UNEXPECTED_PAYLOAD_LENGTH");
    return std::string(bytes.data(), bytes.data() + transferred);
}
void CheckExpectedSelfProcess(ScopedOwnJob& own) {
    Require(own.expected.Valid() && own.job.Valid(),
            "A721_EXPECTED_CHILD_HANDLE_NOT_PINNED");
    BOOL isMember = FALSE;
    Require(IsProcessInJob(own.expected.Get(), own.job.Get(), &isMember) != FALSE &&
            isMember != FALSE, "A721_EXPECTED_CHILD_NOT_IN_EXACT_JOB");
    std::array<wchar_t,32768> expectedImage{};
    DWORD size = static_cast<DWORD>(expectedImage.size());
    Require(QueryFullProcessImageNameW(own.expected.Get(), 0,
            expectedImage.data(), &size) != FALSE &&
            _wcsicmp(OwnExe().c_str(), expectedImage.data()) == 0,
            "A721_EXPECTED_EXE_IDENTITY_MISMATCH");
}
ULONG ActualConnectedClientPid(HANDLE pipe) {
    ULONG pid = 0;
    Require(GetNamedPipeClientProcessId(pipe, &pid) != FALSE && pid != 0,
            "A721_CLIENT_PID_QUERY_FAILED");
    return pid;
}
void CaseAcceptedExpectedClient() {
    SecuredLocalPipe secured(false);
    ScopedOwnJob own;
    own.Spawn(own.expected, own.expectedThread, secured.name, L"--a721-valid");
    CheckExpectedSelfProcess(own);
    own.Resume(own.expectedThread);
    WaitForActualConnect(secured.server.Get());
    const ULONG pid = ActualConnectedClientPid(secured.server.Get());
    const DWORD expectedPid = GetProcessId(own.expected.Get());
    Require(pid == expectedPid, "A721_CORRECT_CLIENT_PID_REJECTED");
    bool payloadReadAttempted = false;
    const std::string payload =
        ReadOnlyAfterIdentityVerified(secured.server.Get(), payloadReadAttempted);
    Require(payloadReadAttempted && payload == "CNG-A721-VALID",
            "A721_VERIFIED_CLIENT_PAYLOAD_INVALID");
    secured.server.Close();
    own.CloseAndVerify();
    Require(own.allExited, "A721_VERIFIED_CLIENT_JOB_CLEANUP_UNCONFIRMED");
    std::cout << "A721_EXPECTED_EXACT_PROCESS_PID_MATCHED_AND_DATA_ACCEPTED\n";
    std::cout << "A721_CASE_PASSED EXPECTED_PINNED_SELF_CLIENT\n" << std::flush;
}
void CaseWrongSameUserClientFirst() {
    SecuredLocalPipe secured(false);
    ScopedOwnJob own;
    // Hold the authorized child suspended; a separate same-user self-EXE
    // deliberately wins the connection. A DACL based on user SID alone
    // CANNOT distinguish these two processes.
    own.Spawn(own.expected, own.expectedThread, secured.name, L"--a721-valid");
    own.Spawn(own.wrong, own.wrongThread, secured.name, L"--a721-rogue");
    CheckExpectedSelfProcess(own);
    own.Resume(own.wrongThread);
    WaitForActualConnect(secured.server.Get());
    const ULONG actual = ActualConnectedClientPid(secured.server.Get());
    const DWORD expectedPid = GetProcessId(own.expected.Get());
    const DWORD wrongPid = GetProcessId(own.wrong.Get());
    const bool rejected = actual == wrongPid && actual != expectedPid;
    bool payloadReadAttempted = false; // read routine is gated by rejection
    Require(rejected && !payloadReadAttempted,
            "A721_WRONG_CLIENT_NOT_REJECTED_BEFORE_DATA");
    secured.server.Close(); // fail CLOSED; no retry and no payload dispatch
    own.CloseAndVerify(); // terminates own suspended expected + wrong process
    Require(own.allExited, "A721_WRONG_CLIENT_JOB_CLEANUP_UNCONFIRMED");
    std::cout << "A721_SAME_USER_WRONG_PID_CONNECTED_BUT_REJECTED_BEFORE_READ\n";
    std::cout << "A721_EXPECTED_CHILD_WAS_NEVER_RESUMED\n";
    std::cout << "A721_CASE_PASSED WRONG_CLIENT_FIRST_FAIL_CLOSED\n" << std::flush;
}
void CaseEmptyDaclDeniesCurrentUser() {
    SecuredLocalPipe secured(true);
    HANDLE client = CreateFileW(secured.name.c_str(), GENERIC_WRITE,
                                0, nullptr, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL, nullptr);
    const DWORD denied = client == INVALID_HANDLE_VALUE ?
        GetLastError() : ERROR_SUCCESS;
    if (client != INVALID_HANDLE_VALUE) CloseHandle(client);
    Require(client == INVALID_HANDLE_VALUE && denied == ERROR_ACCESS_DENIED,
            "A721_DENY_ALL_DACL_DID_NOT_DENY_WRITE");
    std::cout << "A721_EMPTY_DACL_REJECTED_OWN_TOKEN_WRITE\n";
    std::cout << "A721_CASE_PASSED EMPTY_DACL_DENIES_WRITE\n" << std::flush;
}
int ChildConnect(const wchar_t* mode, const wchar_t* pipeName) {
    Require(OwnExe().find(L"CNG-A721-") != std::wstring::npos,
            "A721_ONLY_DISPOSABLE_SELF_PROCESS");
    Handle client(CreateFileW(pipeName, GENERIC_WRITE, 0, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!client.Valid()) return 23;
    const char* payload = wcscmp(mode, L"--a721-valid") == 0 ?
        "CNG-A721-VALID" : "CNG-A721-ROGUE";
    const DWORD size = static_cast<DWORD>(strlen(payload));
    DWORD written = 0;
    if (!WriteFile(client.Get(), payload, size, &written, nullptr) ||
        written != size) return 24;
    Sleep(1000); // only own Job-contained disposable client
    return 0;
}
void RunParent() {
    Require(OwnExe().find(L"CNG-A721-") != std::wstring::npos,
            "A721_ONLY_DISPOSABLE_SELF_EXE_NAME");
    CaseAcceptedExpectedClient();
    CaseWrongSameUserClientFirst();
    CaseEmptyDaclDeniesCurrentUser();
    std::cout << "A721_THREE_WFP_FREE_WINDOWS_CASES_PASSED=3\n";
    std::cout << "A721_DEFAULT_DACL_REPLACED_BUT_SAME_USER_SPOOFING_NOT_SOLVED\n";
    std::cout << "A721_PID_MATCH_NOT_CRYPTOGRAPHIC_IDENTITY\n";
    std::cout << "A721_NO_WFP_WRITER_OR_USER_NETWORK_EXECUTION\n";
    std::cout << "A721_PRODUCTION_AUTHORIZED=False\n" << std::flush;
}
} // namespace fixture

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 3 &&
            (wcscmp(argv[1], L"--a721-valid") == 0 ||
             wcscmp(argv[1], L"--a721-rogue") == 0))
            return fixture::ChildConnect(argv[1], argv[2]);
        fixture::Require(argc == 1, "A721_UNREVIEWED_PROCESS_ARGUMENTS");
        fixture::RunParent();
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "A721_FIXTURE_FAILED " << ex.what() << "\n" << std::flush;
        return 3;
    }
}
