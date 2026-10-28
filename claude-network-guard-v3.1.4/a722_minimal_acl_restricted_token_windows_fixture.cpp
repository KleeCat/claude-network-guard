// CNG v3.1.4 A7.22: independent, WFP-FREE Windows named-pipe security fixture.
// Synthetic local pipe and THIS process token only. No child process, real Claude,
// network, firewall, proxy, WSL, VM or WFP program is accessed or changed.
// IMPORTANT: SetSecurityInfo after pipe creation leaves a transient ACL window.
// This is a TEST, NOT A PRODUCTION SECURE IPC CREATION DESIGN.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <bcrypt.h>
#include <array>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#pragma comment(lib, "Bcrypt.lib")
#pragma comment(lib, "Advapi32.lib")

namespace fixture {
constexpr ACCESS_MASK kClientMinimal = FILE_WRITE_DATA | SYNCHRONIZE;
constexpr DWORD kReadDeadlineMs = 2500;
constexpr DWORD kCancelCompletionDeadlineMs = 2500;
constexpr DWORD kPipeOpen = PIPE_ACCESS_INBOUND | WRITE_DAC |
    FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED;
constexpr DWORD kPipeOtherOpen = PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED;
constexpr DWORD kPipeMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE |
    PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
constexpr DWORD kInstances = 2; // permit pre-tighten second server control

void Require(bool ok, const char* reason) {
    if (!ok) throw std::runtime_error(reason);
}
struct Handle {
    HANDLE value = nullptr;
    explicit Handle(HANDLE h = nullptr) noexcept : value(h) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() noexcept { Close(); }
    bool Valid() const noexcept {
        return value && value != INVALID_HANDLE_VALUE;
    }
    HANDLE Get() const noexcept { return value; }
    void Reset(HANDLE h = nullptr) noexcept { Close(); value = h; }
    void Close() noexcept {
        if (Valid()) (void)::CloseHandle(value);
        value = nullptr;
    }
};
struct LocalAllocation {
    HLOCAL value = nullptr;
    explicit LocalAllocation(HLOCAL p = nullptr) noexcept : value(p) {}
    LocalAllocation(const LocalAllocation&) = delete;
    LocalAllocation& operator=(const LocalAllocation&) = delete;
    ~LocalAllocation() noexcept { if (value) (void)LocalFree(value); }
};

std::wstring UniqueLocalName() {
    std::array<UCHAR,16> random{};
    Require(BCRYPT_SUCCESS(BCryptGenRandom(nullptr, random.data(),
            static_cast<ULONG>(random.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG)),
            "A722_RANDOM_PIPE_NAME_FAILED");
    const wchar_t hex[] = L"0123456789abcdef";
    std::wstring result = L"\\\\.\\pipe\\CNG-A722-";
    for (const UCHAR ch : random) {
        result.push_back(hex[ch >> 4]);
        result.push_back(hex[ch & 15]);
    }
    return result;
}
struct OwnSid {
    Handle originalToken;
    std::vector<BYTE> userBuffer;
    PSID user = nullptr;
    std::wstring sidText;
    OwnSid() {
        HANDLE token = nullptr;
        Require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY |
                TOKEN_DUPLICATE | TOKEN_IMPERSONATE, &token) != FALSE,
                "A722_OWN_TOKEN_QUERY_FAILED");
        originalToken.Reset(token);
        DWORD size = 0;
        (void)GetTokenInformation(originalToken.Get(), TokenUser, nullptr, 0, &size);
        Require(GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
                size >= sizeof(TOKEN_USER), "A722_TOKEN_USER_BUFFER_FAILED");
        userBuffer.resize(size);
        Require(GetTokenInformation(originalToken.Get(), TokenUser,
                    userBuffer.data(), size, &size) != FALSE,
                "A722_TOKEN_USER_LOOKUP_FAILED");
        user = reinterpret_cast<TOKEN_USER*>(userBuffer.data())->User.Sid;
        Require(user && IsValidSid(user), "A722_TOKEN_USER_SID_INVALID");
        LPWSTR value = nullptr;
        Require(ConvertSidToStringSidW(user, &value) != FALSE,
                "A722_TOKEN_USER_SID_STRING_FAILED");
        LocalAllocation stringOwner(value);
        sidText = value; // never log the actual user's SID
    }
};
struct Descriptor {
    LocalAllocation owner;
    PSECURITY_DESCRIPTOR sd = nullptr;
    PACL dacl = nullptr;
    explicit Descriptor(const std::wstring& sddl) {
        PSECURITY_DESCRIPTOR p = nullptr;
        Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.c_str(), SDDL_REVISION_1, &p, nullptr) != FALSE,
                "A722_EXPLICIT_SDDL_CONVERSION_FAILED");
        owner.value = p;
        sd = p;
        BOOL present = FALSE, defaulted = TRUE;
        Require(GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) != FALSE &&
                present && dacl != nullptr, "A722_GENERATED_DACL_INVALID");
    }
};
std::wstring InitialSddl(const OwnSid& id) {
    // GENERIC_ALL only during disposable test creation; deliberately tightened
    // immediately afterward, BEFORE trying any client connection.
    return L"D:P(A;;GA;;;" + id.sidText + L")";
}
std::wstring MinimalSddl(const OwnSid& id) {
    // EXACT 0x00100002 = SYNCHRONIZE | FILE_WRITE_DATA.
    // Importantly excludes FILE_APPEND_DATA = FILE_CREATE_PIPE_INSTANCE,
    // FILE_WRITE_ATTRIBUTES, FILE_WRITE_EA and GENERIC_WRITE.
    return L"D:P(A;;0x00100002;;;" + id.sidText + L")";
}
void VerifyActualDacl(HANDLE pipe, PSID user, ACCESS_MASK expected) {
    PSECURITY_DESCRIPTOR returned = nullptr;
    PACL acl = nullptr;
    const DWORD rc = GetSecurityInfo(pipe, SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION, nullptr, nullptr, &acl, nullptr, &returned);
    Require(rc == ERROR_SUCCESS && returned, "A722_OBJECT_DACL_READBACK_FAILED");
    LocalAllocation scope(returned);
    BOOL present = FALSE, wasDefault = TRUE;
    PACL obtained = nullptr;
    Require(GetSecurityDescriptorDacl(returned, &present, &obtained,
                &wasDefault) != FALSE && present && acl == obtained && acl,
            "A722_OBJECT_DACL_NOT_EXPLICIT");
    SECURITY_DESCRIPTOR_CONTROL flags{};
    DWORD revision = 0;
    Require(GetSecurityDescriptorControl(returned, &flags, &revision) != FALSE &&
            (flags & SE_DACL_PROTECTED), "A722_OBJECT_DACL_NOT_PROTECTED");
    ACL_SIZE_INFORMATION info{};
    Require(GetAclInformation(acl, &info, sizeof(info),
                AclSizeInformation) != FALSE && info.AceCount == 1,
            "A722_OBJECT_HAS_EXTRA_ACE");
    void* item = nullptr;
    Require(GetAce(acl, 0, &item) != FALSE && item,
            "A722_OBJECT_ALLOW_ACE_MISSING");
    const auto* ace = reinterpret_cast<const ACCESS_ALLOWED_ACE*>(item);
    const PSID aceSid = reinterpret_cast<PSID>(
        const_cast<DWORD*>(&ace->SidStart));
    Require(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            EqualSid(aceSid, user) != FALSE &&
            ace->Mask == expected, "A722_OBJECT_ALLOW_ACE_NOT_EXACT");
}
struct TestPipe {
    OwnSid identity;
    std::wstring name;
    Handle server;
    TestPipe() : name(UniqueLocalName()) {
        Descriptor broad(InitialSddl(identity));
        SECURITY_ATTRIBUTES attrs{};
        attrs.nLength = sizeof(attrs);
        attrs.lpSecurityDescriptor = broad.sd;
        attrs.bInheritHandle = FALSE;
        server.Reset(CreateNamedPipeW(name.c_str(), kPipeOpen, kPipeMode,
                        kInstances, 0, 4096, 0, &attrs));
        Require(server.Valid(), "A722_TEST_SERVER_CREATE_FAILED");
        DWORD flags = 0;
        Require(GetHandleInformation(server.Get(), &flags) != FALSE &&
                (flags & HANDLE_FLAG_INHERIT) == 0,
                "A722_PIPE_HANDLE_INHERITANCE_NOT_DISABLED");
        // Prove an extra instance is possible BEFORE the mask is narrowed.
        Handle control(CreateNamedPipeW(name.c_str(), kPipeOtherOpen, kPipeMode,
                             kInstances, 0, 4096, 0, nullptr));
        Require(control.Valid(), "A722_BASELINE_SECOND_INSTANCE_NOT_ALLOWED");
        control.Close();
        std::cout << "A722_SECOND_INSTANCE_BASELINE_BEFORE_TIGHTENING\n";
        Descriptor narrow(MinimalSddl(identity));
        const DWORD changed = SetSecurityInfo(server.Get(), SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr, nullptr, narrow.dacl, nullptr);
        if (changed != ERROR_SUCCESS) {
            std::cerr << "A722_SETSECURITYINFO_WIN32=" << changed << "\n" << std::flush;
            throw std::runtime_error("A722_DACL_ATOMICITY_NOT_CLAIMED_SET_FAILED");
        }
        VerifyActualDacl(server.Get(), identity.user, kClientMinimal);
    }
};

DWORD OpenCode(const wchar_t* name, DWORD desired, bool& wasOpened) {
    HANDLE candidate = CreateFileW(name, desired, 0, nullptr,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    const DWORD error = candidate == INVALID_HANDLE_VALUE ?
        GetLastError() : ERROR_SUCCESS;
    wasOpened = candidate != INVALID_HANDLE_VALUE;
    if (wasOpened) (void)CloseHandle(candidate);
    return error;
}
void CaseDaclReadback(TestPipe& pipe) {
    VerifyActualDacl(pipe.server.Get(), pipe.identity.user, kClientMinimal);
    Require((kClientMinimal & FILE_CREATE_PIPE_INSTANCE) == 0 &&
            (kClientMinimal & FILE_WRITE_ATTRIBUTES) == 0 &&
            (kClientMinimal & FILE_WRITE_EA) == 0,
            "A722_MINIMAL_MASK_ACCIDENTALLY_BROADENED");
    std::cout << "A722_EXACT_FILE_WRITE_DATA_SYNCHRONIZE_MASK_VERIFIED\n";
    std::cout << "A722_CASE_PASSED EXACT_MINIMAL_DACL_READBACK\n";
}
void CaseGenericWriteDenied(TestPipe& pipe) {
    bool opened = false;
    const DWORD err = OpenCode(pipe.name.c_str(), GENERIC_WRITE, opened);
    Require(!opened && err == ERROR_ACCESS_DENIED,
            "A722_GENERIC_WRITE_WAS_NOT_DENIED");
    std::cout << "A722_GENERIC_WRITE_ACCESS_DENIED\n";
    std::cout << "A722_CASE_PASSED GENERIC_WRITE_REJECTED\n";
}
void CaseAttributesDenied(TestPipe& pipe) {
    bool opened = false;
    const DWORD err = OpenCode(pipe.name.c_str(),
                                FILE_WRITE_ATTRIBUTES, opened);
    Require(!opened && err == ERROR_ACCESS_DENIED,
            "A722_ATTRIBUTE_WRITE_WAS_NOT_DENIED");
    std::cout << "A722_WRITE_ATTRIBUTES_ACCESS_DENIED\n";
    std::cout << "A722_CASE_PASSED WRITE_ATTRIBUTES_REJECTED\n";
}
void CaseSecondServerDenied(TestPipe& pipe) {
    HANDLE second = CreateNamedPipeW(pipe.name.c_str(), kPipeOtherOpen,
                             kPipeMode, kInstances, 0, 4096, 0, nullptr);
    const DWORD err = second == INVALID_HANDLE_VALUE ?
        GetLastError() : ERROR_SUCCESS;
    if (second != INVALID_HANDLE_VALUE) (void)CloseHandle(second);
    std::cout << "A722_SECOND_SERVER_ACTUAL_WIN32=" << err << "\n";
    Require(second == INVALID_HANDLE_VALUE && err == ERROR_ACCESS_DENIED,
            "A722_SECOND_SERVER_INSTANCE_WITHOUT_CREATE_RIGHTS_ALLOWED");
    std::cout << "A722_SECOND_SERVER_CREATE_RIGHTS_DENIED\n";
    std::cout << "A722_CASE_PASSED SECOND_PIPE_INSTANCE_REJECTED\n";
}
void CaseRestrictedTokenDenied(TestPipe& pipe) {
    SID_AND_ATTRIBUTES disabled{};
    disabled.Sid = pipe.identity.user;
    HANDLE tmp = nullptr;
    Require(CreateRestrictedToken(pipe.identity.originalToken.Get(),
                    DISABLE_MAX_PRIVILEGE, 1, &disabled, 0, nullptr, 0, nullptr,
                    &tmp) != FALSE, "A722_RESTRICTED_TOKEN_CREATE_FAILED");
    Handle restricted(tmp);
    HANDLE impersonation = nullptr;
    Require(DuplicateTokenEx(restricted.Get(), TOKEN_IMPERSONATE | TOKEN_QUERY,
                nullptr, SecurityImpersonation, TokenImpersonation,
                &impersonation) != FALSE,
            "A722_RESTRICTED_IMPERSONATION_TOKEN_FAILED");
    Handle impersonationOwner(impersonation);
    Require(ImpersonateLoggedOnUser(impersonationOwner.Get()) != FALSE,
            "A722_RESTRICTED_IMPERSONATION_START_FAILED");
    bool opened = false;
    const DWORD error = OpenCode(pipe.name.c_str(), kClientMinimal, opened);
    // Never leave THIS fixture's thread impersonating a restricted token.
    if (!RevertToSelf()) ExitProcess(77); // disposable synthetic fixture only
    Require(!opened && error == ERROR_ACCESS_DENIED,
            "A722_RESTRICTED_DENY_ONLY_USER_WAS_GRANTED_WRITE");
    std::cout << "A722_RESTRICTED_TOKEN_USER_DENY_ONLY_ACCESS_DENIED\n";
    std::cout << "A722_CASE_PASSED RESTRICTED_SID_TOKEN_REJECTED\n";
}
// Scoped diagnostic ONLY after the strict minimal client has already failed.
// The test never counts these extra grants as production-approved permissions.
// In particular FILE_CREATE_PIPE_INSTANCE has a dangerous same-user server
// creation implication and is tested LAST to characterize the incompatibility.
void DiagnoseMissingClientOpenRights(TestPipe& pipe) {
    struct Candidate {
        const wchar_t* maskText;
        ACCESS_MASK rights;
        const char* label;
    };
    const Candidate trials[] = {
        {L"0x00100082", kClientMinimal | FILE_READ_ATTRIBUTES, "READ_ATTRIBUTES"},
        {L"0x00120002", kClientMinimal | READ_CONTROL, "READ_CONTROL"},
        {L"0x00120082", kClientMinimal | FILE_READ_ATTRIBUTES | READ_CONTROL,
            "READ_ATTRIBUTES_AND_CONTROL"},
        {L"0x00100102", kClientMinimal | FILE_WRITE_ATTRIBUTES, "WRITE_ATTRIBUTES"},
        {L"0x00100012", kClientMinimal | FILE_WRITE_EA, "WRITE_EA"},
        {L"0x0010000A", kClientMinimal | FILE_READ_EA, "READ_EA"},
        {L"0x0012019A", kClientMinimal | FILE_READ_ATTRIBUTES | READ_CONTROL |
            FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | FILE_READ_EA,
            "ALL_TESTED_EXTRA_BITS_EXCEPT_CREATE_INSTANCE"},
        {L"0x00100006", kClientMinimal | FILE_CREATE_PIPE_INSTANCE,
            "UNSAFE_FILE_CREATE_PIPE_INSTANCE"}
    };
    for (const Candidate& trial : trials) {
        const std::wstring sddl = L"D:P(A;;" +
            std::wstring(trial.maskText) + L";;;" +
            pipe.identity.sidText + L")";
        Descriptor candidate(sddl);
        const DWORD setResult = SetSecurityInfo(pipe.server.Get(), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, candidate.dacl, nullptr);
        Require(setResult == ERROR_SUCCESS, "A722_DIAGNOSTIC_DACL_UPDATE_FAILED");
        VerifyActualDacl(pipe.server.Get(), pipe.identity.user, trial.rights);
        bool clientOpened = false;
        const DWORD code = OpenCode(pipe.name.c_str(), kClientMinimal, clientOpened);
        std::cerr << "A722_DIAGNOSTIC_GRANT=" << trial.label
                  << " CLIENT_OPENED=" << clientOpened
                  << " CLIENT_WIN32=" << code << "\n" << std::flush;
        if (clientOpened) {
            std::cerr << "A722_DIAGNOSTIC_CONNECTION_ONLY_NOT_A_PASS_CASE\n"
                      << std::flush;
            break;
        }
    }
}
void CaseMinimalWriteAllowed(TestPipe& pipe) {
    Handle client(CreateFileW(pipe.name.c_str(), kClientMinimal, 0, nullptr,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!client.Valid()) {
        const DWORD initialError = GetLastError();
        bool dataOnlyOpened = false;
        const DWORD dataOnlyError = OpenCode(
            pipe.name.c_str(), FILE_WRITE_DATA, dataOnlyOpened);
        std::cerr << "A722_MINIMAL_CLIENT_OPEN_WIN32=" << initialError
                  << " DATA_ONLY_OPENED=" << dataOnlyOpened
                  << " DATA_ONLY_WIN32=" << dataOnlyError << "\n" << std::flush;
        DiagnoseMissingClientOpenRights(pipe);
        throw std::runtime_error("A722_EXACT_MINIMAL_CLIENT_OPEN_FAILED");
    }
    const char payload[] = "CNG-A722-MINIMAL";
    DWORD written = 0;
    Require(WriteFile(client.Get(), payload,
                static_cast<DWORD>(sizeof(payload) - 1), &written, nullptr) != FALSE &&
            written == sizeof(payload) - 1,
            "A722_EXACT_MINIMAL_CLIENT_WRITE_FAILED");
    // Client already connected; ConnectNamedPipe must refuse the redundant
    // connect with ERROR_PIPE_CONNECTED. No network path is involved.
    Handle connectEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Require(connectEvent.Valid(), "A722_CONNECT_EVENT_FAILED");
    OVERLAPPED connection{};
    connection.hEvent = connectEvent.Get();
    const BOOL connect = ConnectNamedPipe(pipe.server.Get(), &connection);
    const DWORD connectCode = connect ? ERROR_SUCCESS : GetLastError();
    Require(connect || connectCode == ERROR_PIPE_CONNECTED,
            "A722_ACCEPT_ALREADY_CONNECTED_FAILED");

    Handle readEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Require(readEvent.Valid(), "A722_READ_EVENT_FAILED");
    OVERLAPPED ov{};
    ov.hEvent = readEvent.Get();
    std::array<char, 128> bytes{};
    const BOOL immediate = ReadFile(pipe.server.Get(), bytes.data(),
                 static_cast<DWORD>(bytes.size()), nullptr, &ov);
    const DWORD startError = immediate ? ERROR_SUCCESS : GetLastError();
    Require(immediate || startError == ERROR_IO_PENDING,
            "A722_OVERLAPPED_READ_START_FAILED");
    if (!immediate) {
        const DWORD wait = WaitForSingleObject(readEvent.Get(), kReadDeadlineMs);
        if (wait != WAIT_OBJECT_0) {
            (void)CancelIoEx(pipe.server.Get(), &ov);
            if (WaitForSingleObject(readEvent.Get(),
                    kCancelCompletionDeadlineMs) != WAIT_OBJECT_0) {
                std::cerr << "A722_PENDING_READ_UNSETTLED_FAIL_CLOSED\n";
                ExitProcess(78); // fixture-only: preserve pending buffer storage
            }
            DWORD ignored = 0;
            (void)GetOverlappedResult(pipe.server.Get(), &ov, &ignored, FALSE);
            throw std::runtime_error("A722_MINIMAL_PAYLOAD_READ_TIMEOUT");
        }
    }
    DWORD received = 0;
    Require(GetOverlappedResult(pipe.server.Get(), &ov, &received, FALSE) != FALSE &&
            received == sizeof(payload) - 1 &&
            std::string(bytes.data(), received) == payload,
            "A722_MINIMAL_PAYLOAD_READBACK_MISMATCH");
    std::cout << "A722_FILE_WRITE_DATA_SYNCHRONIZE_WRITE_READ_CONFIRMED\n";
    std::cout << "A722_CASE_PASSED MINIMAL_WRITE_ALLOWED\n";
}
void ParentTests() {
    TestPipe test;
    CaseDaclReadback(test);
    CaseGenericWriteDenied(test);
    CaseAttributesDenied(test);
    CaseSecondServerDenied(test);
    CaseRestrictedTokenDenied(test);
    CaseMinimalWriteAllowed(test);
    std::cout << "A722_SIX_WFP_FREE_WINDOWS_CASES_PASSED=6\n";
    std::cout << "A722_SETSECURITYINFO_POST_CREATE_WINDOW_NOT_PRODUCTION_SAFE\n";
    std::cout << "A722_OWNER_IMPLICIT_RIGHTS_AND_SAME_USER_RISK_REMAIN\n";
    std::cout << "A722_RESTRICTED_TOKEN_IS_NOT_DIFFERENT_OS_USER_TEST\n";
    std::cout << "A722_NO_WFP_WRITER_OR_REAL_NETWORK_EXECUTED\n";
    std::cout << "A722_PRODUCTION_AUTHORIZED=False\n" << std::flush;
}
} // namespace fixture

int wmain(int argc, wchar_t** argv) {
    try {
        fixture::Require(argc == 1 && argv != nullptr &&
            argv[0] != nullptr, "A722_NO_CHILD_OR_EXTERNAL_ARGUMENTS");
        fixture::ParentTests();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "A722_FIXTURE_FAILED " << error.what() << "\n" << std::flush;
        return 3;
    }
}
