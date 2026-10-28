// A7.23: WFP-free, self-only Windows named pipe create-time security fixture.
// Tests a logon-SID DACL set IN the first CreateNamedPipeW call, plus the
// OWNER RIGHTS SID distinction. No DACL mutation, child, network, WFP or host
// configuration changes. No authentication or production claim.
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
constexpr ACCESS_MASK kDaclClient = FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
constexpr ACCESS_MASK kClientRequested = FILE_WRITE_DATA | SYNCHRONIZE;
constexpr ACCESS_MASK kOwnerReadControl = READ_CONTROL;
constexpr DWORD kPipeCreate = PIPE_ACCESS_INBOUND |
    FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED;
constexpr DWORD kAnotherInstance = PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED;
constexpr DWORD kMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE |
    PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
constexpr DWORD kMaxInstances = 2;
constexpr DWORD kReadWaitMs = 2500;
constexpr DWORD kCancelWaitMs = 2500;

void Require(bool valid, const char* message) {
    if (!valid) throw std::runtime_error(message);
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
    void Close() noexcept { if (Valid()) (void)CloseHandle(h); h = nullptr; }
};
struct Allocated {
    HLOCAL p = nullptr;
    explicit Allocated(HLOCAL value = nullptr) noexcept : p(value) {}
    Allocated(const Allocated&) = delete;
    Allocated& operator=(const Allocated&) = delete;
    ~Allocated() noexcept { if (p) (void)LocalFree(p); }
};

std::wstring UniqueName() {
    std::array<UCHAR, 16> bytes{};
    Require(BCRYPT_SUCCESS(BCryptGenRandom(nullptr, bytes.data(),
             static_cast<ULONG>(bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG)),
            "A723_SECURE_RANDOM_NAME_FAILED");
    const wchar_t digits[] = L"0123456789abcdef";
    std::wstring name = L"\\\\.\\pipe\\CNG-A723-";
    for (const UCHAR c : bytes) {
        name.push_back(digits[c >> 4]);
        name.push_back(digits[c & 15]);
    }
    return name;
}
std::vector<BYTE> TokenInfo(HANDLE token, TOKEN_INFORMATION_CLASS klass) {
    DWORD size = 0;
    (void)GetTokenInformation(token, klass, nullptr, 0, &size);
    Require(GetLastError() == ERROR_INSUFFICIENT_BUFFER && size > 0,
            "A723_TOKEN_QUERY_LENGTH_FAILED");
    std::vector<BYTE> bytes(size);
    Require(GetTokenInformation(token, klass, bytes.data(), size, &size) != FALSE,
            "A723_TOKEN_INFORMATION_FAILED");
    return bytes;
}

struct CurrentLogon {
    Handle token;
    std::vector<BYTE> groups;
    std::vector<BYTE> owner;
    PSID logonSid = nullptr;
    PSID ownerSid = nullptr;
    std::wstring logonText;
    Allocated ownerRights;
    PSID ownerRightsSid = nullptr;

    CurrentLogon() {
        HANDLE raw = nullptr;
        Require(OpenProcessToken(GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, &raw) != FALSE,
                "A723_ONLY_OWN_PROCESS_TOKEN");
        token.Reset(raw);
        groups = TokenInfo(token.Get(), TokenGroups);
        auto* all = reinterpret_cast<TOKEN_GROUPS*>(groups.data());
        DWORD count = 0;
        for (DWORD i = 0; i < all->GroupCount; ++i) {
            const SID_AND_ATTRIBUTES& group = all->Groups[i];
            if ((group.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID &&
                (group.Attributes & SE_GROUP_ENABLED) != 0) {
                logonSid = group.Sid;
                ++count;
            }
        }
        Require(count == 1 && logonSid && IsValidSid(logonSid),
                "A723_ONE_ENABLED_LOGON_SID_REQUIRED");
        owner = TokenInfo(token.Get(), TokenOwner);
        ownerSid = reinterpret_cast<TOKEN_OWNER*>(owner.data())->Owner;
        Require(ownerSid && IsValidSid(ownerSid), "A723_TOKEN_OWNER_INVALID");
        LPWSTR encoded = nullptr;
        Require(ConvertSidToStringSidW(logonSid, &encoded) != FALSE,
                "A723_LOGON_SID_STRING_FAILED");
        Allocated encodedOwner(encoded);
        logonText = encoded; // Never print user or logon SID.
        PSID rights = nullptr;
        Require(ConvertStringSidToSidW(L"S-1-3-4", &rights) != FALSE,
                "A723_OWNER_RIGHTS_SID_CREATE_FAILED");
        ownerRights.p = rights;
        ownerRightsSid = rights;
        Require(IsValidSid(ownerRightsSid) != FALSE,
                "A723_OWNER_RIGHTS_SID_INVALID");
    }
};

struct ExplicitDescriptor {
    Allocated allocation;
    SECURITY_ATTRIBUTES attributes{};
    explicit ExplicitDescriptor(const CurrentLogon& current, bool ownerRights) {
        // A 0x00100082 grant ONLY for this logon SID. In the hardened case
        // OWNER RIGHTS gets READ_CONTROL only; never WRITE_DAC.
        const std::wstring sddl =
            std::wstring(L"D:P(A;;0x00100082;;;") + current.logonText +
            (ownerRights ? L")(A;;0x00020000;;;S-1-3-4)" : L")");
        PSECURITY_DESCRIPTOR sd = nullptr;
        Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) != FALSE,
                "A723_CREATE_TIME_SDDL_CONVERSION_FAILED");
        allocation.p = sd;
        attributes.nLength = sizeof(SECURITY_ATTRIBUTES);
        attributes.lpSecurityDescriptor = allocation.p;
        attributes.bInheritHandle = FALSE;
    }
};
void VerifyActualDacl(HANDLE pipe, const CurrentLogon& current,
                      bool ownerRightsExpected) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    PACL acl = nullptr;
    PSID owner = nullptr;
    const DWORD result = GetSecurityInfo(pipe, SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
        &owner, nullptr, &acl, nullptr, &sd);
    Require(result == ERROR_SUCCESS && sd && owner && acl,
            "A723_REAL_PIPE_SECURITY_READBACK_FAILED");
    Allocated sdOwner(sd);
    BOOL present = FALSE, defaulted = TRUE;
    PACL fromDescriptor = nullptr;
    Require(GetSecurityDescriptorDacl(sd, &present, &fromDescriptor,
                &defaulted) != FALSE &&
            present && fromDescriptor == acl,
            "A723_PIPE_DACL_NOT_EXPLICIT");
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    Require(GetSecurityDescriptorControl(sd, &control, &revision) != FALSE &&
            (control & SE_DACL_PROTECTED) != 0,
            "A723_DACL_MUST_BE_PROTECTED_FROM_CREATION");
    Require(EqualSid(owner, current.ownerSid) != FALSE,
            "A723_REAL_PIPE_OWNER_NOT_TOKEN_DEFAULT_OWNER");
    ACL_SIZE_INFORMATION info{};
    Require(GetAclInformation(acl, &info, sizeof(info),
                AclSizeInformation) != FALSE &&
            info.AceCount == (ownerRightsExpected ? 2u : 1u),
            "A723_REAL_DACL_HAS_EXTRA_OR_MISSING_ACE");
    void* firstRaw = nullptr;
    Require(GetAce(acl, 0, &firstRaw) != FALSE && firstRaw,
            "A723_LOGON_ACE_MISSING");
    const auto* first = reinterpret_cast<const ACCESS_ALLOWED_ACE*>(firstRaw);
    PSID granted = reinterpret_cast<PSID>(
        const_cast<DWORD*>(&first->SidStart));
    Require(first->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            first->Mask == kDaclClient &&
            EqualSid(granted, current.logonSid) != FALSE,
            "A723_REAL_LOGON_CLIENT_MASK_OR_SID_WRONG");
    if (ownerRightsExpected) {
        void* secondRaw = nullptr;
        Require(GetAce(acl, 1, &secondRaw) != FALSE && secondRaw,
                "A723_OWNER_RIGHTS_ACE_MISSING");
        const auto* second =
            reinterpret_cast<const ACCESS_ALLOWED_ACE*>(secondRaw);
        PSID protectedOwner = reinterpret_cast<PSID>(
            const_cast<DWORD*>(&second->SidStart));
        Require(second->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
                second->Mask == kOwnerReadControl &&
                EqualSid(protectedOwner, current.ownerRightsSid) != FALSE,
                "A723_OWNER_RIGHTS_READ_CONTROL_ONLY_NOT_CONFIRMED");
    }
}
struct LocalPipe {
    const CurrentLogon& current;
    std::wstring name;
    ExplicitDescriptor descriptor;
    Handle server;
    bool hasOwnerRights;

    LocalPipe(const CurrentLogon& identity, bool hardened)
      : current(identity), name(UniqueName()),
        descriptor(identity, hardened), hasOwnerRights(hardened) {
        // First instance and explicit DACL are created together. There is NO
        // default/broad-ACL interval and NO SetSecurityInfo after creation.
        server.Reset(CreateNamedPipeW(name.c_str(), kPipeCreate, kMode,
                           kMaxInstances, 0, 4096, 0,
                           &descriptor.attributes));
        if (!server.Valid()) {
            std::cerr << "A723_CREATE_TIME_WIN32=" << GetLastError() << "\n";
            throw std::runtime_error("A723_ATOMIC_SECURE_PIPE_CREATE_FAILED");
        }
        DWORD flags = 0;
        Require(GetHandleInformation(server.Get(), &flags) != FALSE &&
                (flags & HANDLE_FLAG_INHERIT) == 0,
                "A723_SERVER_HANDLE_INHERITED");
        // Do not open ANY client before checking the actual object DACL.
        VerifyActualDacl(server.Get(), current, hasOwnerRights);
    }
};
DWORD TryOpen(const std::wstring& name, DWORD desired, bool& opened) {
    HANDLE h = CreateFileW(name.c_str(), desired, 0,
                     nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    const DWORD error = h == INVALID_HANDLE_VALUE ?
        GetLastError() : ERROR_SUCCESS;
    opened = h != INVALID_HANDLE_VALUE;
    if (opened) (void)CloseHandle(h);
    return error;
}
void CaseCreateTimeReadback(const LocalPipe& pipe) {
    Require(pipe.hasOwnerRights, "A723_HARDENED_PIPE_REQUIRED");
    VerifyActualDacl(pipe.server.Get(), pipe.current, true);
    Require((kDaclClient & FILE_CREATE_PIPE_INSTANCE) == 0 &&
            (kDaclClient & FILE_WRITE_ATTRIBUTES) == 0 &&
            (kDaclClient & FILE_WRITE_EA) == 0 &&
            (kDaclClient & WRITE_DAC) == 0,
            "A723_LOGON_ACE_HAS_BROAD_RIGHTS");
    std::cout << "A723_LOGON_SID_OWNER_RIGHTS_CREATE_TIME_DACL_READBACK\n";
    std::cout << "A723_CASE_PASSED CREATE_TIME_EXACT_DACL\n";
}
void CaseOwnerControlComparison(const CurrentLogon& identity,
                                const LocalPipe& hardened) {
    // Separate disposable control pipe. It ALSO uses a narrow logon-SID
    // DACL FROM CREATION, but omits OWNER RIGHTS (no broad initial DACL).
    LocalPipe withoutOwnerRights(identity, false);
    bool ownerCanControl = false;
    const DWORD first = TryOpen(withoutOwnerRights.name,
                   kClientRequested | WRITE_DAC, ownerCanControl);
    std::cout << "A723_OWNER_CONTROL_WIN32=" << first
              << " OPENED=" << ownerCanControl << "\n";
    Require(ownerCanControl && first == ERROR_SUCCESS,
            "A723_OWNER_CONTROL_NOT_REPRODUCED");
    std::cout << "A723_CASE_PASSED DEFAULT_OWNER_WRITE_DAC_CONTROL\n";
    bool hardOwnerCanControl = false;
    const DWORD denied = TryOpen(hardened.name,
                   kClientRequested | WRITE_DAC, hardOwnerCanControl);
    std::cout << "A723_OWNER_RIGHTS_WIN32=" << denied
              << " OPENED=" << hardOwnerCanControl << "\n";
    Require(!hardOwnerCanControl && denied == ERROR_ACCESS_DENIED,
            "A723_OWNER_RIGHTS_DID_NOT_REMOVE_WRITE_DAC");
    std::cout << "A723_CASE_PASSED OWNER_RIGHTS_WRITE_DAC_REJECTED\n";
}
void CaseGenericWriteRejected(const LocalPipe& pipe) {
    bool opened = false;
    const DWORD error = TryOpen(pipe.name, GENERIC_WRITE, opened);
    Require(!opened && error == ERROR_ACCESS_DENIED,
            "A723_GENERIC_WRITE_ACCIDENTALLY_PERMITTED");
    std::cout << "A723_CASE_PASSED GENERIC_WRITE_REJECTED\n";
}
void CaseWriteAttributesRejected(const LocalPipe& pipe) {
    bool opened = false;
    const DWORD error = TryOpen(pipe.name, FILE_WRITE_ATTRIBUTES, opened);
    Require(!opened && error == ERROR_ACCESS_DENIED,
            "A723_FILE_WRITE_ATTRIBUTES_PERMITTED");
    std::cout << "A723_CASE_PASSED WRITE_ATTRIBUTES_REJECTED\n";
}
void CaseSecondServerRejected(const LocalPipe& pipe) {
    HANDLE other = CreateNamedPipeW(pipe.name.c_str(), kAnotherInstance,
            kMode, kMaxInstances, 0, 4096, 0, nullptr);
    const DWORD error = other == INVALID_HANDLE_VALUE ?
        GetLastError() : ERROR_SUCCESS;
    if (other != INVALID_HANDLE_VALUE) (void)CloseHandle(other);
    std::cout << "A723_SECOND_SERVER_WIN32=" << error << "\n";
    Require(other == INVALID_HANDLE_VALUE && error == ERROR_ACCESS_DENIED,
            "A723_SECOND_SERVER_WAS_GRANTED_CREATE_INSTANCE");
    std::cout << "A723_CASE_PASSED SECOND_INSTANCE_DENIED_FROM_CREATION\n";
}
void CaseRestrictedLogonDenied(const LocalPipe& pipe) {
    SID_AND_ATTRIBUTES disable{};
    disable.Sid = pipe.current.logonSid;
    HANDLE rawRestricted = nullptr;
    Require(CreateRestrictedToken(pipe.current.token.Get(),
              DISABLE_MAX_PRIVILEGE, 1, &disable, 0, nullptr, 0, nullptr,
              &rawRestricted) != FALSE,
            "A723_RESTRICTED_LOGON_TOKEN_CREATE_FAILED");
    Handle restricted(rawRestricted);
    const auto groupBytes = TokenInfo(restricted.Get(), TokenGroups);
    auto* groupList = reinterpret_cast<const TOKEN_GROUPS*>(groupBytes.data());
    bool denyOnly = false;
    for (DWORD i = 0; i < groupList->GroupCount; ++i) {
        const SID_AND_ATTRIBUTES& group = groupList->Groups[i];
        if (EqualSid(group.Sid, pipe.current.logonSid) != FALSE) {
            denyOnly = (group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) != 0 &&
                       (group.Attributes & SE_GROUP_ENABLED) == 0;
        }
    }
    Require(denyOnly, "A723_LOGON_SID_NOT_ACTUALLY_DENY_ONLY");
    HANDLE impRaw = nullptr;
    Require(DuplicateTokenEx(restricted.Get(), TOKEN_IMPERSONATE | TOKEN_QUERY,
                nullptr, SecurityImpersonation, TokenImpersonation,
                &impRaw) != FALSE,
            "A723_RESTRICTED_THREAD_IMPERSONATION_TOKEN_FAILED");
    Handle impersonation(impRaw);
    Require(ImpersonateLoggedOnUser(impersonation.Get()) != FALSE,
            "A723_RESTRICTED_LOGON_IMPERSONATION_FAILED");
    bool opened = false;
    const DWORD error = TryOpen(pipe.name, kClientRequested, opened);
    if (!RevertToSelf()) ExitProcess(79); // disposable self-only fixture
    Require(!opened && error == ERROR_ACCESS_DENIED,
            "A723_LOGON_DENY_ONLY_STILL_GRANTED_WRITE");
    std::cout << "A723_CASE_PASSED DENY_ONLY_LOGON_TOKEN_DENIED\n";
}
void CaseMinimalClientWrites(const LocalPipe& pipe) {
    Handle client(CreateFileW(pipe.name.c_str(), kClientRequested,
                   0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    Require(client.Valid(), "A723_NARROW_CLIENT_CREATEFILE_FAILED");
    constexpr char kMessage[] = "CNG-A723-CREATED-SECURELY";
    DWORD written = 0;
    Require(WriteFile(client.Get(), kMessage,
              static_cast<DWORD>(sizeof(kMessage) - 1), &written, nullptr) != FALSE &&
            written == sizeof(kMessage) - 1,
            "A723_NARROW_CLIENT_WRITEFILE_FAILED");
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Require(event.Valid(), "A723_READ_EVENT_FAILED");
    OVERLAPPED ov{};
    ov.hEvent = event.Get();
    std::array<char, 128> bytes{};
    const BOOL started = ReadFile(pipe.server.Get(), bytes.data(),
                   static_cast<DWORD>(bytes.size()), nullptr, &ov);
    const DWORD startError = started ? ERROR_SUCCESS : GetLastError();
    Require(started || startError == ERROR_IO_PENDING,
            "A723_READFILE_OVERLAPPED_START_FAILED");
    if (!started && WaitForSingleObject(event.Get(), kReadWaitMs) != WAIT_OBJECT_0) {
        (void)CancelIoEx(pipe.server.Get(), &ov);
        if (WaitForSingleObject(event.Get(), kCancelWaitMs) != WAIT_OBJECT_0) {
            std::cerr << "A723_UNSETTLED_READ_FAIL_CLOSED\n" << std::flush;
            ExitProcess(80); // don't free pending OVERLAPPED on fixture failure
        }
        DWORD ignored = 0;
        (void)GetOverlappedResult(pipe.server.Get(), &ov, &ignored, FALSE);
        throw std::runtime_error("A723_READFILE_BOUNDED_DEADLINE");
    }
    DWORD read = 0;
    Require(GetOverlappedResult(pipe.server.Get(), &ov, &read, FALSE) != FALSE &&
            read == sizeof(kMessage) - 1 &&
            std::string(bytes.data(), read) == kMessage,
            "A723_NARROW_CLIENT_PAYLOAD_MISMATCH");
    std::cout << "A723_CASE_PASSED NARROW_CLIENT_WRITES_AFTER_ATOMIC_DACL\n";
}
void RunOnlyLocalSyntheticChecks() {
    CurrentLogon current;
    LocalPipe secure(current, true);
    CaseCreateTimeReadback(secure);
    CaseOwnerControlComparison(current, secure);
    CaseGenericWriteRejected(secure);
    CaseWriteAttributesRejected(secure);
    CaseSecondServerRejected(secure);
    CaseRestrictedLogonDenied(secure);
    CaseMinimalClientWrites(secure);
    std::cout << "A723_EIGHT_WFP_FREE_WINDOWS_CASES_PASSED=8\n";
    std::cout << "A723_FIRST_CREATE_NAMED_PIPE_HAS_EXPLICIT_NARROW_DACL\n";
    std::cout << "A723_NO_POST_CREATE_DACL_UPDATE_OR_BROAD_CREATE_WINDOW\n";
    std::cout << "A723_LOGON_SID_IS_NOT_UNIQUE_PROCESS_AUTHENTICATION\n";
    std::cout << "A723_OWNER_RIGHTS_IS_NOT_CROSS_USER_OR_INJECTION_PROOF\n";
    std::cout << "A723_NO_REAL_CLAUDE_WFP_OR_NETWORK_EXECUTION\n";
    std::cout << "A723_PRODUCTION_AUTHORIZED=False\n" << std::flush;
}
} // namespace fixture

int wmain(int argc, wchar_t** argv) {
    try {
        fixture::Require(argc == 1 && argv && argv[0],
            "A723_FORBID_UNREVIEWED_COMMAND_LINE");
        fixture::RunOnlyLocalSyntheticChecks();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "A723_FIXTURE_FAILED " << error.what() << "\n" << std::flush;
        return 3;
    }
}
