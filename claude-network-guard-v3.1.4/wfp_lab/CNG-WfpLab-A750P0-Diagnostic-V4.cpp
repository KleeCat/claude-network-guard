// Independent diagnostic V4 fork. The old V3 candidate and its oracle remain unchanged.
// New versioned Probe records and supervised endpoint snapshots diagnose failures.
// Default builds are read-only. Writer builds require three explicit build flags
// and a separately generated exact-Guest binding header; activation is owned by
// the authorized outer operation. No production/deadline/attribution claim follows.
// Only dynamic, app-specific WFP objects and the five fixed loopback endpoints.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>       // Must precede windows.h and iphlpapi.h.
#include <ws2tcpip.h>       // IPv6 definitions must precede the first iphlpapi include.
#include <windows.h>
#include <wincrypt.h>
#include <iphlpapi.h>
#include <fwpmu.h>
#include <rpcdce.h>
#include <algorithm>
#include <cstddef>
#include <cwchar>
#include <cwctype>
#include <cstring>
#include <exception>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include "../a750p0_diagnostic_experiment.hpp"
#include "../a750p0_endpoint_snapshot_v1_windows.hpp"
#include "../a750p0_endpoint_drain.hpp"
#include "../a750p0_sixkey_recovery_windows.hpp"
#include "../a750p0_supervised_worker_windows.hpp"
#include "../a750p0_owned_listener_windows.hpp"
#include "../a750p0_event_attribution_windows.hpp"

#pragma comment(lib, "Fwpuclnt.lib")
#pragma comment(lib, "Rpcrt4.lib")
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Iphlpapi.lib")

#if defined(CNG_ENABLE_LAB_APPLY) && !defined(CNG_ACK_LAB_BUILD)
#error CNG_ENABLE_LAB_APPLY requires the second explicit CNG_ACK_LAB_BUILD flag.
#endif
#if defined(CNG_ENABLE_LAB_APPLY) && !defined(CNG_ACK_DIAGNOSTIC_V4_BINDINGS)
#error CNG_ACK_DIAGNOSTIC_V4_BINDINGS is required for the independent diagnostic Writer.
#endif
#if defined(CNG_ENABLE_LAB_APPLY)
#include "../a750p0_diagnostic_guest_bindings.hpp"
#endif

namespace {
#if defined(CNG_ENABLE_LAB_APPLY)
constexpr wchar_t kConfirm[] = L"A750 P0 DIAGNOSTIC V4 - ISOLATED VM ONLY";
constexpr wchar_t kVmEnv[] = L"CNG_VM_LAB";
constexpr wchar_t kVmValue[] = L"I_ACKNOWLEDGE_ISOLATED_VM";
constexpr UINT32 kDynamicSession = FWPM_SESSION_FLAG_DYNAMIC;
constexpr UINT8 kTcp = 6;
constexpr UINT16 kProxyPort = 7898;
constexpr UINT32 kLoopbackV4 = 0x7F000001; // IPv4 host order: 127.0.0.1.
constexpr DWORD kProbeTimeoutMs = 8000;
constexpr ULONGLONG kMaxActiveMs = 60000;
constexpr const char* kExpectedTargetProbeSha256 = cng::p0::diagnostic_binding::kTargetSha256;
constexpr const char* kExpectedNonTargetProbeSha256 = cng::p0::diagnostic_binding::kNonTargetSha256;
constexpr const char* kExpectedTargetAppIdSha256 = cng::p0::diagnostic_binding::kTargetAppIdSha256;
constexpr const char* kExpectedNonTargetAppIdSha256 = cng::p0::diagnostic_binding::kNonTargetAppIdSha256;
constexpr UINT32 kExpectedTargetAppIdBytes = cng::p0::diagnostic_binding::kTargetAppIdBytes;
constexpr UINT32 kExpectedNonTargetAppIdBytes = cng::p0::diagnostic_binding::kNonTargetAppIdBytes;
constexpr GUID kProviderKey =
    {0xA7503220, 0x7A32, 0x4D00, {0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x01}};
constexpr GUID kSublayerKey =
    {0xA7503220, 0x7A32, 0x4D00, {0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x02}};
constexpr GUID kFilterV4AddressKey =
    {0xA7503220, 0x7A32, 0x4D00, {0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x11}};
constexpr GUID kFilterV4PortKey =
    {0xA7503220, 0x7A32, 0x4D00, {0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x12}};
constexpr GUID kFilterV4ProtocolKey =
    {0xA7503220, 0x7A32, 0x4D00, {0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x13}};
constexpr GUID kFilterV6Key =
    {0xA7503220, 0x7A32, 0x4D00, {0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x14}};

std::string WfpError(const char* action, DWORD code) {
    std::ostringstream out;
    out << action << " failed (0x" << std::hex << std::uppercase << code << ")";
    return out.str();
}

struct Session {
    HANDLE engine = nullptr;
    FWP_BYTE_BLOB* appId = nullptr;
    FWP_BYTE_BLOB* nonTargetAppId = nullptr;
    Session() = default;
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    DWORD CloseEngine() {
        if (!engine) return ERROR_SUCCESS;
        const HANDLE exact = engine;
        engine = nullptr; // A failed close remains an error, never retry an uncertain handle.
        return FwpmEngineClose0(exact);
    }
    ~Session() {
        if (appId) FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
        if (nonTargetAppId) FwpmFreeMemory0(reinterpret_cast<void**>(&nonTargetAppId));
        if (engine) {
            const DWORD code = FwpmEngineClose0(engine);
            if (code == ERROR_SUCCESS) {
                std::cerr << "LAB_DYNAMIC_SESSION_CLOSED_ON_EXIT\n";
            } else {
                std::cerr << "WARNING: FwpmEngineClose0 failed 0x"
                          << std::hex << std::uppercase << code << "\n";
            }
        }
    }
};

// Always roll back a transaction when any add/commit fails.
// The Session destructor closes the dynamic session even after a commit.
struct WfpTransaction {
    HANDLE engine;
    bool active = false;
    cng::p0::ApiStatus& abortStatus;
    explicit WfpTransaction(HANDLE value, cng::p0::ApiStatus& status)
        : engine(value), abortStatus(status) {
        const DWORD code = FwpmTransactionBegin0(engine, 0);
        if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmTransactionBegin0", code));
        active = true;
    }
    WfpTransaction(const WfpTransaction&) = delete;
    WfpTransaction& operator=(const WfpTransaction&) = delete;
    void Commit() {
        const DWORD code = FwpmTransactionCommit0(engine);
        if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmTransactionCommit0", code));
        active = false;
    }
    ~WfpTransaction() {
        if (active) {
            const DWORD code = FwpmTransactionAbort0(engine);
            abortStatus = {true, code};
            if (code != ERROR_SUCCESS)
                std::cerr << "WARNING: transaction abort failed 0x" << std::hex
                          << std::uppercase << code << "\n";
        }
    }
};

std::wstring Lower(std::wstring value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
    return value;
}

std::wstring BiosValue(const wchar_t* name) {
    wchar_t text[512]{};
    DWORD bytes = sizeof(text);
    DWORD type = 0;
    const DWORD code = RegGetValueW(HKEY_LOCAL_MACHINE,
        L"HARDWARE\\DESCRIPTION\\System\\BIOS", name,
        RRF_RT_REG_SZ, &type, text, &bytes);
    if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("Read BIOS identity", code));
    return Lower(std::wstring(text));
}

void RequireHyperVGuest() {
    // Exact values were observed in the previously checked CNG-WFP-Lab VM.
    // Neither value nor the environment token proves isolation by itself.
    if (BiosValue(L"SystemManufacturer") != L"microsoft corporation" ||
        BiosValue(L"SystemProductName") != L"virtual machine") {
        throw std::runtime_error("LAB_ONLY: this is not the recognized Hyper-V guest");
    }
}

void RequireNoLiveNetworkAdapters() {
    // Defense in depth only: a guest cannot prove which Hyper-V switch is
    // attached. The HOST must separately verify SwitchName is empty.
    std::vector<unsigned char> memory(15 * 1024);
    // Do NOT set GAA_FLAG_INCLUDE_ALL_INTERFACES here. That flag intentionally
    // returns every NDIS interface, including interfaces not bound to the
    // requested IP address family (e.g. WAN Miniport / Network Monitor).
    // The host must independently verify that the Hyper-V switch is detached.
    const ULONG options = GAA_FLAG_SKIP_ANYCAST |
        GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    for (int attempt = 0; attempt < 4; ++attempt) {
        ULONG bytes = static_cast<ULONG>(memory.size());
        const ULONG code = GetAdaptersAddresses(AF_UNSPEC, options, nullptr,
            reinterpret_cast<PIP_ADAPTER_ADDRESSES>(memory.data()), &bytes);
        if (code == ERROR_BUFFER_OVERFLOW) {
            if (bytes <= memory.size() || bytes > (1024u * 1024u))
                throw std::runtime_error("LAB_ONLY: adapter enumeration size is invalid");
            memory.resize(bytes);
            continue;
        }
        if (code != ERROR_SUCCESS)
            throw std::runtime_error(WfpError("GetAdaptersAddresses", code));
        for (auto* adapter = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(memory.data());
             adapter != nullptr; adapter = adapter->Next) {
            if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
                adapter->OperStatus != IfOperStatusUp) {
                continue;
            }
            UINT32 unicastCount = 0;
            for (auto* unicast = adapter->FirstUnicastAddress;
                 unicast != nullptr; unicast = unicast->Next) {
                ++unicastCount;
            }
            std::wcerr << L"LAB_ACTIVE_IP_ADAPTER ifIndex=" << adapter->IfIndex
                       << L" ipv6IfIndex=" << adapter->Ipv6IfIndex
                       << L" ifType=" << adapter->IfType
                       << L" operStatus=" << static_cast<UINT32>(adapter->OperStatus)
                       << L" unicastCount=" << unicastCount
                       << L" friendlyName="
                       << (adapter->FriendlyName ? adapter->FriendlyName : L"(unknown)")
                       << L" description="
                       << (adapter->Description ? adapter->Description : L"(unknown)")
                       << L"\n" << std::flush;
            throw std::runtime_error("LAB_ONLY: active IP-capable non-loopback adapter is UP (see LAB_ACTIVE_IP_ADAPTER)");
        }
        return;
    }
    throw std::runtime_error("LAB_ONLY: adapter enumeration did not stabilize");
}

std::wstring LocalAppDataBase() {
    wchar_t value[32768]{};
    const DWORD capacity = static_cast<DWORD>(sizeof(value) / sizeof(value[0]));
    const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", value, capacity);
    if (n == 0 || n >= capacity)
        throw std::runtime_error("LAB_ONLY: LOCALAPPDATA missing or truncated");
    std::wstring base(value, n);
    if (base.size() < 4 || base[1] != L':' ||
        base.compare(0, 2, L"\\\\") == 0 ||
        base.compare(0, 4, L"\\\\?\\") == 0 ||
        base.compare(0, 4, L"\\\\.\\") == 0)
        throw std::runtime_error("LAB_ONLY: LOCALAPPDATA must be a local drive path");
    wchar_t full[32768]{};
    const DWORD fullCapacity = static_cast<DWORD>(sizeof(full) / sizeof(full[0]));
    const DWORD fullN = GetFullPathNameW(base.c_str(), fullCapacity, full, nullptr);
    if (fullN == 0 || fullN >= fullCapacity)
        throw std::runtime_error("LAB_ONLY: LOCALAPPDATA canonicalization failed");
    std::wstring result(full, fullN);
    if (result.size() < 3 || result[1] != L':' ||
        result.compare(0, 2, L"\\\\") == 0)
        throw std::runtime_error("LAB_ONLY: canonical LOCALAPPDATA is not local");
    return result;
}
std::wstring LabExePath() {
    return cng::p0::diagnostic_binding::kTargetPath;
}
std::wstring NonTargetExePath() {
    return cng::p0::diagnostic_binding::kNonTargetPath;
}

void RequireDiagnosticProbePath(const std::wstring& path) {
    const auto local = LocalAppDataBase() + L"\\";
    if (path.size() >= 32768 || path.size() <= local.size() ||
        CompareStringOrdinal(path.data(), static_cast<int>(local.size()), local.data(),
                             static_cast<int>(local.size()), TRUE) != CSTR_EQUAL ||
        path.find_first_of(L"\"\r\n") != std::wstring::npos || path.find(L':', 2) != std::wstring::npos)
        throw std::runtime_error("A750P0_DIAGNOSTIC_PROBE_PATH_OUTSIDE_PROFILE");
    wchar_t canonical[32768]{};
    const DWORD count = GetFullPathNameW(path.c_str(), 32768, canonical, nullptr);
    if (!count || count >= 32768 ||
        CompareStringOrdinal(path.c_str(), -1, canonical, -1, TRUE) != CSTR_EQUAL)
        throw std::runtime_error("A750P0_DIAGNOSTIC_PROBE_PATH_NOT_CANONICAL");
    const std::wstring relative = path.substr(local.size());
    constexpr wchar_t prefix[] = L"CNG-A750P0-Diagnostic-Preparation-";
    constexpr std::size_t prefixSize = sizeof(prefix) / sizeof(prefix[0]) - 1;
    if (relative.size() <= prefixSize + 32 || relative.compare(0, prefixSize, prefix) != 0 ||
        relative.compare(prefixSize + 32, 7, L"\\build\\") != 0)
        throw std::runtime_error("A750P0_DIAGNOSTIC_PROBE_PATH_NOT_NONCE_OWNED");
    for (std::size_t i = prefixSize; i < prefixSize + 32; ++i)
        if (!((relative[i] >= L'0' && relative[i] <= L'9') ||
              (relative[i] >= L'a' && relative[i] <= L'f')))
            throw std::runtime_error("A750P0_DIAGNOSTIC_PROBE_PATH_NONCE_INVALID");
    if (relative.find(L'\\', prefixSize + 32 + 7) != std::wstring::npos)
        throw std::runtime_error("A750P0_DIAGNOSTIC_PROBE_PATH_EXTRA_DIRECTORY");
}

void RequireNoReparseAncestors(const std::wstring& filePath) {
    if (filePath.size() < 3 || filePath[1] != L':')
        throw std::runtime_error("A750P0_ABORT_PATH_NOT_LOCAL_DRIVE");
    const std::size_t last = filePath.find_last_of(L'\\');
    if (last == std::wstring::npos)
        throw std::runtime_error("A750P0_ABORT_PATH_HAS_NO_PARENT");
    const std::wstring parent = filePath.substr(0, last);
    for (std::size_t end = 3; end <= parent.size();) {
        const std::size_t next = parent.find(L'\\', end);
        const std::wstring component = parent.substr(0, next == std::wstring::npos ? parent.size() : next);
        const DWORD attrs = GetFileAttributesW(component.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            throw std::runtime_error("A750P0_ABORT_PATH_ANCESTOR_INVALID_OR_REPARSE");
        if (next == std::wstring::npos) break;
        end = next + 1;
    }
}

void RequireOrdinaryFile(const std::wstring& path, bool directory) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES)
        throw std::runtime_error("LAB_ONLY: expected lab directory/file missing or inaccessible");
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) ||
        ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory) {
        throw std::runtime_error("LAB_ONLY: unexpected directory/file or reparse point");
    }
}

// Pin both separately bound, loopback-only diagnostic subprocess images.
// Even a correctly named, replaced EXE must be rejected before WFP writes.
struct ScopedHandle {
    HANDLE handle = nullptr;
    explicit ScopedHandle(HANDLE h = nullptr) : handle(h) {}
    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;
    ~ScopedHandle() { reset(); }
    void reset(HANDLE next = nullptr) {
        if (handle && handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
        handle = next;
    }
};

struct ScopedCrypto {
    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    ~ScopedCrypto() {
        if (hash) CryptDestroyHash(hash);
        if (provider) CryptReleaseContext(provider, 0);
    }
};

void RequirePinnedProbeHash(const std::wstring& path, const char* expectedSha256, ScopedHandle& pinnedFile) {
    pinnedFile.reset(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr));
    if (pinnedFile.handle == INVALID_HANDLE_VALUE)
        throw std::runtime_error(WfpError("Open pinned lab probe for SHA256", GetLastError()));
    LARGE_INTEGER zero{};
    if (!SetFilePointerEx(pinnedFile.handle, zero, nullptr, FILE_BEGIN))
        throw std::runtime_error(WfpError("Seek pinned lab probe", GetLastError()));

    ScopedCrypto crypto;
    if (!CryptAcquireContextW(&crypto.provider, nullptr, nullptr,
                             PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        throw std::runtime_error(WfpError("CryptAcquireContextW", GetLastError()));
    if (!CryptCreateHash(crypto.provider, CALG_SHA_256, 0, 0, &crypto.hash))
        throw std::runtime_error(WfpError("CryptCreateHash SHA256", GetLastError()));

    BYTE buffer[16384]{};
    for (;;) {
        DWORD count = 0;
        if (!ReadFile(pinnedFile.handle, buffer, sizeof(buffer), &count, nullptr))
            throw std::runtime_error(WfpError("Read pinned probe", GetLastError()));
        if (count == 0) break;
        if (!CryptHashData(crypto.hash, buffer, count, 0))
            throw std::runtime_error(WfpError("CryptHashData", GetLastError()));
    }
    BYTE digest[32]{};
    DWORD digestLen = sizeof(digest);
    if (!CryptGetHashParam(crypto.hash, HP_HASHVAL, digest, &digestLen, 0))
        throw std::runtime_error(WfpError("CryptGetHashParam", GetLastError()));
    if (digestLen != sizeof(digest))
        throw std::runtime_error("LAB_ONLY: unexpected SHA256 digest length");

    const char digits[] = "0123456789ABCDEF";
    std::string hex;
    hex.reserve(64);
    for (BYTE value : digest) {
        hex.push_back(digits[value >> 4]);
        hex.push_back(digits[value & 15]);
    }
    if (hex != expectedSha256)
        throw std::runtime_error("LAB_ONLY: probe SHA256 mismatch; refusing to launch probe");
    std::wcout << L"LAB_PROBE_SHA256_VERIFIED\n" << std::flush;
}

void VerifyLabOnlyPreconditions(const std::wstring& path, const std::wstring& nonTargetPath,
                                  ScopedHandle& targetPinned, ScopedHandle& nonTargetPinned,
                                  bool requireOperator = true) {
    RequireHyperVGuest();
    wchar_t token[128]{};
    const DWORD n = GetEnvironmentVariableW(kVmEnv, token, 128);
    if (n == 0 || n >= 128 || wcscmp(token, kVmValue) != 0)
        throw std::runtime_error("LAB_ONLY: explicit environment acknowledgement missing");
    const std::size_t pos = path.find_last_of(L'\\');
    const std::size_t nonPos = nonTargetPath.find_last_of(L'\\');
    if (pos == std::wstring::npos || path.substr(pos + 1) != L"CNG-LabProbe-Diagnostic-V2-Target.exe" ||
        nonPos == std::wstring::npos || nonTargetPath.substr(nonPos + 1) != L"CNG-LabProbe-Diagnostic-V2-NonTarget.exe" ||
        path == nonTargetPath)
        throw std::runtime_error("LAB_ONLY: unexpected or non-distinct pinned probe paths");
    RequireDiagnosticProbePath(path);
    RequireDiagnosticProbePath(nonTargetPath);
    if (path.substr(0, pos) != nonTargetPath.substr(0, nonPos))
        throw std::runtime_error("A750P0_DIAGNOSTIC_PROBE_NONCES_DIFFER");
    RequireNoReparseAncestors(path);
    RequireNoReparseAncestors(nonTargetPath);
    RequireOrdinaryFile(path.substr(0, pos), true);
    RequireOrdinaryFile(path, false);
    RequireOrdinaryFile(nonTargetPath.substr(0, nonPos), true);
    RequireOrdinaryFile(nonTargetPath, false);
    RequirePinnedProbeHash(path, kExpectedTargetProbeSha256, targetPinned);
    RequirePinnedProbeHash(nonTargetPath, kExpectedNonTargetProbeSha256, nonTargetPinned);
    RequireNoLiveNetworkAdapters();
    if (requireOperator) {
    std::wcout << L"A750P0_TARGET_PATH_PINNED=" << path << L"\n";
    std::wcout << L"A750P0_NONTARGET_PATH_PINNED=" << nonTargetPath << L"\n";
    std::wcout << L"HOST must independently verify exact VM ID, adapters and checkpoint.\n";
    std::wcout << L"Type EXACTLY: " << kConfirm << L"\n> " << std::flush;
    std::wstring input;
    if (!std::getline(std::wcin, input) || input != kConfirm)
        throw std::runtime_error("LAB_ONLY: operator acknowledgement missing");
    }
    RequireNoLiveNetworkAdapters();
}

void RequirePinnedAppId(const FWP_BYTE_BLOB* appId, UINT32 expectedBytes,
                       const char* expectedSha256, const char* label) {
    if (!appId || !appId->data || appId->size == 0 ||
        appId->size > 65536 || appId->size != expectedBytes)
        throw std::runtime_error(std::string("A750P0_ABORT_APPID_SHAPE_") + label);
    ScopedCrypto crypto;
    if (!CryptAcquireContextW(&crypto.provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        throw std::runtime_error(WfpError("CryptAcquireContextW AppID", GetLastError()));
    if (!CryptCreateHash(crypto.provider, CALG_SHA_256, 0, 0, &crypto.hash))
        throw std::runtime_error(WfpError("CryptCreateHash AppID SHA256", GetLastError()));
    if (!CryptHashData(crypto.hash, appId->data, appId->size, 0))
        throw std::runtime_error(WfpError("CryptHashData exact AppID blob", GetLastError()));
    BYTE digest[32]{};
    DWORD digestLen = sizeof(digest);
    if (!CryptGetHashParam(crypto.hash, HP_HASHVAL, digest, &digestLen, 0) ||
        digestLen != sizeof(digest))
        throw std::runtime_error("A750P0_ABORT_APPID_SHA256_READBACK");
    const char digits[] = "0123456789ABCDEF";
    std::string hex;
    hex.reserve(64);
    for (BYTE value : digest) {
        hex.push_back(digits[value >> 4]);
        hex.push_back(digits[value & 15]);
    }
    if (hex != expectedSha256)
        throw std::runtime_error(std::string("A750P0_ABORT_APPID_SHA256_MISMATCH_") + label);
}
FWPM_FILTER_CONDITION0 AppIdentity(FWP_BYTE_BLOB* appId) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    c.conditionValue.byteBlob = appId;
    return c;
}

FWPM_FILTER_CONDITION0 NotV4ProxyAddress() {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    c.matchType = FWP_MATCH_NOT_EQUAL;
    c.conditionValue.type = FWP_UINT32;
    c.conditionValue.uint32 = kLoopbackV4;
    return c;
}

FWPM_FILTER_CONDITION0 NotProxyPort() {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    c.matchType = FWP_MATCH_NOT_EQUAL;
    c.conditionValue.type = FWP_UINT16;
    c.conditionValue.uint16 = kProxyPort;
    return c;
}

FWPM_FILTER_CONDITION0 NotTcp() {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    c.matchType = FWP_MATCH_NOT_EQUAL;
    c.conditionValue.type = FWP_UINT8;
    c.conditionValue.uint8 = kTcp;
    return c;
}

UINT64 AddBlock(Session& s, const GUID& filterKey, const GUID& layer,
                const GUID& providerKey, const GUID& sublayer,
                const wchar_t* name, FWPM_FILTER_CONDITION0* conditions,
                UINT32 conditionCount) {
    FWPM_FILTER0 filter{};
    filter.displayData.name = const_cast<wchar_t*>(name);
    filter.displayData.description = const_cast<wchar_t*>(
        L"CNG isolated lab, temporary app-specific hard block");
    // Microsoft WFP: default FWP_ACTION_BLOCK is a hard block. Do NOT add
    // FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, which changes that behavior.
    filter.flags = 0;
    filter.filterKey = filterKey;
    filter.providerKey = const_cast<GUID*>(&providerKey);
    filter.layerKey = layer;
    filter.subLayerKey = sublayer;
    filter.weight.type = FWP_EMPTY; // BFE assigns effective weight.
    filter.numFilterConditions = conditionCount;
    filter.filterCondition = conditions;
    filter.action.type = FWP_ACTION_BLOCK;
    UINT64 id = 0;
    const DWORD code = FwpmFilterAdd0(s.engine, &filter, nullptr, &id);
    if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmFilterAdd0", code));
    std::wcout << L"LAB_STAGED_FILTER " << name << L" id=" << id << L"\n";
    return id;
}

// FIX10 strict semantic readback, including AppID blob (no sensitive output).
bool StrictConditionEqual(const FWPM_FILTER_CONDITION0& actual,
                          const FWPM_FILTER_CONDITION0& expected) {
    if (IsEqualGUID(actual.fieldKey, expected.fieldKey) == 0 ||
        actual.matchType != expected.matchType ||
        actual.conditionValue.type != expected.conditionValue.type)
        return false;
    const FWP_CONDITION_VALUE0& a = actual.conditionValue;
    const FWP_CONDITION_VALUE0& b = expected.conditionValue;
    switch (b.type) {
    case FWP_BYTE_BLOB_TYPE:
        if (!a.byteBlob || !b.byteBlob ||
            a.byteBlob->size == 0 || a.byteBlob->size > 65536 ||
            a.byteBlob->size != b.byteBlob->size ||
            !a.byteBlob->data || !b.byteBlob->data)
            return false;
        return std::memcmp(a.byteBlob->data, b.byteBlob->data,
                           a.byteBlob->size) == 0;
    case FWP_UINT32: return a.uint32 == b.uint32;
    case FWP_UINT16: return a.uint16 == b.uint16;
    case FWP_UINT8: return a.uint8 == b.uint8;
    default: return false;
    }
}
// Conditions are an AND set: require exact one-to-one semantic membership.
bool StrictConditionsEqual(const FWPM_FILTER_CONDITION0* actual,
                           UINT32 count,
                           const FWPM_FILTER_CONDITION0* expected,
                           UINT32 expectedCount) {
    if (!actual || !expected || count != expectedCount ||
        count == 0 || count > 4)
        return false;
    // These FOUR fixed lab schemas permit each WFP condition field only once.
    // Reject duplicated field keys on EITHER side, even if different match
    // types or values would otherwise match each other one-to-one.
    for (UINT32 i = 0; i < count; ++i) {
        for (UINT32 j = i + 1; j < count; ++j) {
            if (IsEqualGUID(actual[i].fieldKey, actual[j].fieldKey) != 0 ||
                IsEqualGUID(expected[i].fieldKey, expected[j].fieldKey) != 0)
                return false;
        }
    }
    bool used[4] = {};
    for (UINT32 i = 0; i < expectedCount; ++i) {
        bool found = false;
        for (UINT32 j = 0; j < count; ++j) {
            if (!used[j] && StrictConditionEqual(actual[j], expected[i])) {
                used[j] = true;
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

// Diagnostics only: report every read-back field without relaxing a single check.
// Return false on a mismatch; the caller closes the dynamic session immediately.
bool CheckCommittedFilter(Session& s, UINT64 id, const GUID& expectedFilterKey,
                          const GUID& layer, const GUID& expectedProviderKey,
                          const GUID& sublayer,
                          const FWPM_FILTER_CONDITION0* expectedConditions,
                          UINT32 conditionCount) {
    FWPM_FILTER0* filter = nullptr;
    const DWORD code = FwpmFilterGetById0(s.engine, id, &filter);
    if (code != ERROR_SUCCESS || filter == nullptr) {
        if (filter) FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
        throw std::runtime_error(WfpError("FwpmFilterGetById0", code));
    }

    const UINT32 flags = filter->flags;
    const UINT32 action = filter->action.type;
    const UINT32 actualCount = filter->numFilterConditions;
    // BFE may report FWPM_FILTER_FLAG_INDEXED after adding a zero-flags
    // filter. It affects lookup optimization, not the BLOCK action.
    // Fail closed on every other flag: PERSISTENT, BOOTTIME, DISABLED,
    // CLEAR_ACTION_RIGHT, provider context, or unknown flag bits.
    constexpr UINT32 kAllowedReadbackFlags =
        static_cast<UINT32>(FWPM_FILTER_FLAG_INDEXED);
    const UINT32 unexpectedFlags = flags & ~kAllowedReadbackFlags;
    const bool flagsMatch = (unexpectedFlags == 0);
    const bool actionMatch = (action == FWP_ACTION_BLOCK);
    const bool countMatch = (actualCount == conditionCount);
    const bool keyMatch = (IsEqualGUID(filter->filterKey, expectedFilterKey) != 0);
    const bool providerMatch = filter->providerKey != nullptr &&
        IsEqualGUID(*filter->providerKey, expectedProviderKey) != 0;
    const bool providerDataEmpty = filter->providerData.size == 0 &&
        filter->providerData.data == nullptr;
    const bool rawContextEmpty = filter->rawContext == 0;
    const bool layerMatch = (IsEqualGUID(filter->layerKey, layer) != 0);
    const bool sublayerMatch = (IsEqualGUID(filter->subLayerKey, sublayer) != 0);
    const bool idMatch = (filter->filterId == id);
    const bool conditionSemanticsMatch = countMatch &&
        StrictConditionsEqual(filter->filterCondition, actualCount,
                              expectedConditions, conditionCount);

    std::wcout << L"LAB_READBACK_META id=" << id
               << L" actualId=" << filter->filterId
               << L" flags=0x" << std::hex << std::uppercase << flags
               << L" unexpectedFlags=0x" << unexpectedFlags
               << L" action=0x" << action << std::dec
               << L" actualConditions=" << actualCount
               << L" expectedConditions=" << conditionCount
               << L" flagsMatch=" << flagsMatch
               << L" actionMatch=" << actionMatch
               << L" countMatch=" << countMatch
               << L" layerMatch=" << layerMatch
               << L" sublayerMatch=" << sublayerMatch
               << L" idMatch=" << idMatch
               << L" conditionSemanticsMatch=" << conditionSemanticsMatch
               << L" disabledFlag=" << ((flags & FWPM_FILTER_FLAG_DISABLED) != 0)
               << L" indexedFlag=" << ((flags & FWPM_FILTER_FLAG_INDEXED) != 0)
               << L"\n" << std::flush;

    const bool valid = flagsMatch && actionMatch && countMatch && keyMatch &&
        providerMatch && providerDataEmpty && rawContextEmpty &&
        layerMatch && sublayerMatch && idMatch && conditionSemanticsMatch;
    FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
    return valid;
}

// Exact type-specific NOT_FOUND codes are the only accepted no-collision results.
void RequireNoA750P0ObjectCollisions(HANDLE engine) {
    FWPM_PROVIDER0* provider = nullptr;
    DWORD code = FwpmProviderGetByKey0(engine, &kProviderKey, &provider);
    if (code == ERROR_SUCCESS) {
        if (provider) FwpmFreeMemory0(reinterpret_cast<void**>(&provider));
        throw std::runtime_error("A750P0_ABORT_PROVIDER_GUID_COLLISION");
    }
    if (provider) FwpmFreeMemory0(reinterpret_cast<void**>(&provider));
    if (code != FWP_E_PROVIDER_NOT_FOUND)
        throw std::runtime_error(WfpError("FwpmProviderGetByKey0 collision preflight", code));
    FWPM_SUBLAYER0* sublayer = nullptr;
    code = FwpmSubLayerGetByKey0(engine, &kSublayerKey, &sublayer);
    if (code == ERROR_SUCCESS) {
        if (sublayer) FwpmFreeMemory0(reinterpret_cast<void**>(&sublayer));
        throw std::runtime_error("A750P0_ABORT_SUBLAYER_GUID_COLLISION");
    }
    if (sublayer) FwpmFreeMemory0(reinterpret_cast<void**>(&sublayer));
    if (code != FWP_E_SUBLAYER_NOT_FOUND)
        throw std::runtime_error(WfpError("FwpmSubLayerGetByKey0 collision preflight", code));
    const GUID* keys[] = {&kFilterV4AddressKey, &kFilterV4PortKey,
                          &kFilterV4ProtocolKey, &kFilterV6Key};
    for (const GUID* key : keys) {
        FWPM_FILTER0* filter = nullptr;
        code = FwpmFilterGetByKey0(engine, key, &filter);
        if (code == ERROR_SUCCESS) {
            if (filter) FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
            throw std::runtime_error("A750P0_ABORT_FILTER_GUID_COLLISION");
        }
        if (filter) FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
        if (code != FWP_E_FILTER_NOT_FOUND)
            throw std::runtime_error(WfpError("FwpmFilterGetByKey0 collision preflight", code));
    }
}
void RequireA750P0ProviderAndSublayerReadback(HANDLE engine) {
    FWPM_PROVIDER0* provider = nullptr;
    DWORD code = FwpmProviderGetByKey0(engine, &kProviderKey, &provider);
    if (code != ERROR_SUCCESS || !provider) {
        if (provider) FwpmFreeMemory0(reinterpret_cast<void**>(&provider));
        throw std::runtime_error(WfpError("A750P0 provider readback", code));
    }
    const bool providerValid =
        IsEqualGUID(provider->providerKey, kProviderKey) != 0 &&
        provider->flags == 0 && provider->serviceName == nullptr &&
        provider->providerData.size == 0 && provider->providerData.data == nullptr;
    FwpmFreeMemory0(reinterpret_cast<void**>(&provider));
    if (!providerValid) throw std::runtime_error("A750P0_ABORT_PROVIDER_READBACK_MISMATCH");
    FWPM_SUBLAYER0* sublayer = nullptr;
    code = FwpmSubLayerGetByKey0(engine, &kSublayerKey, &sublayer);
    if (code != ERROR_SUCCESS || !sublayer) {
        if (sublayer) FwpmFreeMemory0(reinterpret_cast<void**>(&sublayer));
        throw std::runtime_error(WfpError("A750P0 sublayer readback", code));
    }
    const bool sublayerValid =
        IsEqualGUID(sublayer->subLayerKey, kSublayerKey) != 0 &&
        sublayer->flags == 0 && sublayer->providerKey != nullptr &&
        IsEqualGUID(*sublayer->providerKey, kProviderKey) != 0 &&
        sublayer->weight == 0x100 &&
        sublayer->providerData.size == 0 && sublayer->providerData.data == nullptr;
    FwpmFreeMemory0(reinterpret_cast<void**>(&sublayer));
    if (!sublayerValid) throw std::runtime_error("A750P0_ABORT_SUBLAYER_READBACK_MISMATCH");
}
// Only the two exact diagnostic images can enter this capture path. The fixed
// in-place record survives every caught child/API/cleanup failure.
void RecordProbePrimary(cng::p0::diagnostic::ProbeRecord& record,
                        const char* text, DWORD error) noexcept {
    if (record.primary_label[0]) return;
    record.primary_error = error ? error : ERROR_GEN_FAILURE;
    std::size_t i = 0;
    for (; i + 1 < record.primary_label.size() && text[i]; ++i)
        record.primary_label[i] = text[i];
    record.primary_label[i] = '\0';
}

ULONGLONG UtcFileTimeNow() noexcept {
    FILETIME time{};
    GetSystemTimePreciseAsFileTime(&time);
    return (static_cast<ULONGLONG>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

// FIX10: record cleanup requests and exit observations without allocating or
// throwing. The caller retains the exact process handle through final waiting.
struct ScopedPinnedProbeTerminator {
    HANDLE process = nullptr; // borrowed from the caller's ScopedHandle
    bool stopAttempted = false;
    bool finalWaitAttempted = false;
    bool processPresent = false;
    bool exitConfirmed = true;
    bool terminateAttempted = false;
    bool terminateSucceeded = false;
    DWORD terminateError = ERROR_SUCCESS;
    DWORD waitResult = WAIT_OBJECT_0;
    DWORD waitError = ERROR_SUCCESS;
    ScopedPinnedProbeTerminator() = default;
    ScopedPinnedProbeTerminator(const ScopedPinnedProbeTerminator&) = delete;
    ScopedPinnedProbeTerminator& operator=(const ScopedPinnedProbeTerminator&) = delete;

    void ObserveExit(DWORD timeout) noexcept {
        waitResult = WaitForSingleObject(process, timeout);
        if (waitResult == WAIT_FAILED) {
            const DWORD code = GetLastError();
            if (waitError == ERROR_SUCCESS)
                waitError = code ? code : ERROR_GEN_FAILURE;
        }
        exitConfirmed = waitResult == WAIT_OBJECT_0;
    }
    void RequestStopOnce() noexcept {
        if (stopAttempted) return;
        stopAttempted = true;
        processPresent = process && process != INVALID_HANDLE_VALUE;
        if (!processPresent) return;
        ObserveExit(0);
        if (exitConfirmed || waitResult != WAIT_TIMEOUT) return;
        terminateAttempted = true;
        terminateSucceeded = TerminateProcess(process, 0xEF) != FALSE;
        if (!terminateSucceeded) {
            const DWORD code = GetLastError();
            terminateError = code ? code : ERROR_GEN_FAILURE;
        }
        // Do not wait here: closing the Job may still terminate this member
        // even if the direct termination request failed.
    }
    void ConfirmExitOnce() noexcept {
        if (finalWaitAttempted) return;
        finalWaitAttempted = true;
        if (processPresent && !exitConfirmed) ObserveExit(5000);
    }
    ~ScopedPinnedProbeTerminator() noexcept {
        if (!stopAttempted) {
            RequestStopOnce();
            ConfirmExitOnce();
            if (!exitConfirmed) {
                try { std::cerr << "LAB_PINNED_PROBE_FALLBACK_EXIT_UNCONFIRMED\n"; }
                catch (...) {} // A destructor must not replace an active exception.
            }
        }
    }
};

// One dedicated, unnamed, non-inheritable Job. Initialization is explicit so
// a configuration failure still reaches the ordinary cleanup/reporting path.
struct ScopedPinnedJob {
    HANDLE handle = nullptr;
    bool initializeAttempted = false;
    bool jobPresent = false;
    bool finalized = false;
    bool closeAttempted = false;
    bool closeSucceeded = true;
    DWORD closeError = ERROR_SUCCESS;
    bool treeEmpty = false;
    DWORD treeStopError = ERROR_SUCCESS;
    DWORD treeQueryError = ERROR_SUCCESS;
    ScopedPinnedJob() = default;
    ScopedPinnedJob(const ScopedPinnedJob&) = delete;
    ScopedPinnedJob& operator=(const ScopedPinnedJob&) = delete;

    void Initialize() {
        if (initializeAttempted)
            throw std::runtime_error("LAB_ONLY: pinned Job initialized twice");
        initializeAttempted = true;
        handle = CreateJobObjectW(nullptr, nullptr);
        if (!handle)
            throw std::runtime_error(WfpError("CreateJobObjectW pinned lab job", GetLastError()));
        jobPresent = true;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!SetInformationJobObject(handle, JobObjectExtendedLimitInformation,
                                     &limits, sizeof(limits)))
            throw std::runtime_error(WfpError("SetInformationJobObject kill-on-close", GetLastError()));
    }
    void CloseOnce() noexcept {
        if (finalized) return;
        finalized = true;
        if (!handle) return;
        closeAttempted = true;
        const HANDLE owned = handle;
        const ULONGLONG started = GetTickCount64();
        bool stopRequested = false;
        for (;;) {
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};
            if (!QueryInformationJobObject(owned, JobObjectBasicAccountingInformation,
                    &accounting, sizeof(accounting), nullptr)) {
                treeQueryError = GetLastError();
                if (!treeQueryError) treeQueryError = ERROR_GEN_FAILURE;
                break;
            }
            if (!accounting.ActiveProcesses) { treeEmpty = true; break; }
            if (!stopRequested) {
                stopRequested = true;
                if (!TerminateJobObject(owned, 0xEF)) {
                    treeStopError = GetLastError();
                    if (!treeStopError) treeStopError = ERROR_GEN_FAILURE;
                }
            }
            if (GetTickCount64() - started >= 5000) {
                treeQueryError = WAIT_TIMEOUT;
                break;
            }
            Sleep(1);
        }
        // Disarm BEFORE the call. A failed close does not establish that the
        // same numeric handle is safe to retry later. Its failure is retained.
        handle = nullptr;
        closeSucceeded = CloseHandle(owned) != FALSE;
        if (!closeSucceeded) {
            const DWORD code = GetLastError();
            closeError = code ? code : ERROR_GEN_FAILURE;
        }
    }
    ~ScopedPinnedJob() noexcept {
        if (!finalized) {
            CloseOnce();
            if (!closeSucceeded) {
                try {
                    std::cerr << "LAB_PINNED_JOB_FALLBACK_CLOSE_UNCONFIRMED_0x"
                              << std::hex << std::uppercase << closeError << "\n";
                } catch (...) {}
            }
        }
    }
};

void FinalizePinnedProbe(ScopedPinnedProbeTerminator& stop, ScopedPinnedJob& job) noexcept {
    stop.RequestStopOnce();
    job.CloseOnce();
    // Observe the still-open probe Job empty before close, in addition to
    // waiting on the exact direct child. Outer supervisor containment remains.
    stop.ConfirmExitOnce();
}

bool PinnedCleanupHasErrors(const ScopedPinnedProbeTerminator& stop,
                           const ScopedPinnedJob& job) noexcept {
    return !stop.exitConfirmed || !job.closeSucceeded ||
           (job.jobPresent && !job.treeEmpty) || job.treeStopError || job.treeQueryError ||
           stop.terminateError != ERROR_SUCCESS || stop.waitError != ERROR_SUCCESS;
}

struct ProbeCleanupRecord {
    bool recorded = false, stop_attempted = false, final_wait_attempted = false;
    bool process_present = false, exit_confirmed = false;
    bool terminate_attempted = false, terminate_succeeded = false;
    DWORD terminate_error = 0, wait_result = WAIT_FAILED, wait_error = 0;
    bool job_present = false, job_close_attempted = false, job_close_succeeded = false, job_empty = false;
    DWORD job_close_error = 0, job_stop_error = 0, job_query_error = 0;
};
static_assert(std::is_trivially_copyable_v<ProbeCleanupRecord>);

void RunPinnedProbe(const std::wstring& path, const wchar_t* arguments, DWORD timeoutMs,
                    const cng::p0::native::WorkerContext& context,
                    cng::p0::diagnostic::ProbeRecord& record, ProbeCleanupRecord& cleanup) {
    record.output_partial = true;
    context.RequireAlive();
    if (!timeoutMs || timeoutMs > kProbeTimeoutMs)
        throw std::runtime_error("A750P0_INVALID_PROBE_BUDGET");
    const ULONGLONG started = GetTickCount64();
    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;
    HANDLE readHandle = nullptr;
    HANDLE writeHandle = nullptr;
    if (!CreatePipe(&readHandle, &writeHandle, &security, 0))
        throw std::runtime_error(WfpError("CreatePipe for lab probe", GetLastError()));
    ScopedHandle reader(readHandle), writer(writeHandle);
    if (!SetHandleInformation(reader.handle, HANDLE_FLAG_INHERIT, 0))
        throw std::runtime_error(WfpError("SetHandleInformation", GetLastError()));
    ScopedHandle nullInput(CreateFileW(L"NUL", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, &security, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr));
    if (nullInput.handle == INVALID_HANDLE_VALUE)
        throw std::runtime_error(WfpError("Open NUL stdin", GetLastError()));

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = nullInput.handle;
    startup.StartupInfo.hStdOutput = writer.handle;
    startup.StartupInfo.hStdError = writer.handle;

    // A.7.30 proved that bInheritHandles=TRUE without an explicit handle list
    // exposes every inheritable parent handle to the child. Keep the read end
    // private and pass only stdin plus the shared stdout/stderr writer.
    DWORD readerFlags = 0;
    DWORD writerFlags = 0;
    DWORD inputFlags = 0;
    if (!GetHandleInformation(reader.handle, &readerFlags) ||
        (readerFlags & HANDLE_FLAG_INHERIT) != 0)
        throw std::runtime_error("LAB_ONLY: probe pipe reader must remain non-inheritable");
    if (!GetHandleInformation(writer.handle, &writerFlags) ||
        (writerFlags & HANDLE_FLAG_INHERIT) == 0)
        throw std::runtime_error("LAB_ONLY: probe pipe writer must be inheritable");
    if (!GetHandleInformation(nullInput.handle, &inputFlags) ||
        (inputFlags & HANDLE_FLAG_INHERIT) == 0)
        throw std::runtime_error("LAB_ONLY: probe stdin must be inheritable");

    HANDLE inheritedHandles[] = {nullInput.handle, writer.handle};
    SIZE_T attributeBytes = 0;
    SetLastError(ERROR_SUCCESS);
    if (InitializeProcThreadAttributeList(nullptr, 1, 0, &attributeBytes) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || attributeBytes == 0)
        throw std::runtime_error("LAB_ONLY: STARTUPINFOEX attribute-list sizing failed");
    std::vector<std::max_align_t> attributeStorage(
        (attributeBytes + sizeof(std::max_align_t) - 1) / sizeof(std::max_align_t));
    auto* attributeList =
        reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributeStorage.data());
    if (!InitializeProcThreadAttributeList(attributeList, 1, 0, &attributeBytes))
        throw std::runtime_error(WfpError("InitializeProcThreadAttributeList", GetLastError()));
    struct AttributeListCleanup {
        LPPROC_THREAD_ATTRIBUTE_LIST value;
        ~AttributeListCleanup() { if (value) DeleteProcThreadAttributeList(value); }
    } attributeListCleanup{attributeList};
    if (!UpdateProcThreadAttribute(attributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   inheritedHandles, sizeof(inheritedHandles),
                                   nullptr, nullptr))
        throw std::runtime_error(WfpError("UpdateProcThreadAttribute HANDLE_LIST", GetLastError()));
    startup.lpAttributeList = attributeList;

    PROCESS_INFORMATION processInfo{};

    const std::wstring command = L"\"" + path + L"\" " + arguments;
    std::vector<wchar_t> commandLine(command.begin(), command.end());
    commandLine.push_back(L'\0');
    ScopedPinnedJob scopedJob;
    ScopedHandle child, thread;
    ScopedPinnedProbeTerminator stopOnlyThisProbe;
    try {
        scopedJob.Initialize();
        if (!CreateProcessW(path.c_str(), commandLine.data(), nullptr, nullptr,
                            TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS,
                            nullptr, nullptr, &startup.StartupInfo, &processInfo))
            throw std::runtime_error(WfpError("CreateProcessW suspended pinned probe", GetLastError()));
        child.reset(processInfo.hProcess);
        thread.reset(processInfo.hThread);
        stopOnlyThisProbe.process = child.handle;
        record.process_id = GetProcessId(child.handle);
        record.process_created = cng::p0::native::Created(child.handle);
        if (record.process_id != processInfo.dwProcessId || !record.process_created)
            throw std::runtime_error("A750P0_PROBE_CREATION_IDENTITY_MISMATCH");
        // On assignment/resume failure, the child has never run. The scoped
        // terminator first kills that precise child; closing Job also applies.
        if (!AssignProcessToJobObject(scopedJob.handle, child.handle))
            throw std::runtime_error(WfpError("AssignProcessToJobObject pinned probe", GetLastError()));
        context.RequireAlive();
        record.started_utc = UtcFileTimeNow();
        const DWORD resumed = ResumeThread(thread.handle);
        if (resumed == static_cast<DWORD>(-1))
            throw std::runtime_error(WfpError("ResumeThread pinned probe", GetLastError()));
        std::cerr << "LAB_PINNED_JOB_ASSIGNED_BEFORE_RESUME\n";
        writer.reset();

        // FIX10: bounded single-loop child + pipe pump. Waiting for child BEFORE
        // draining a pipe may deadlock when stdout fills the anonymous pipe.
        // After child exit, an inherited writer must not hang ReadFile forever.
        bool childExited = false;
        bool pipeClosed = false;
        while (!childExited || !pipeClosed) {
            context.RequireAlive();
            if (GetTickCount64() - started >= timeoutMs) {
                if (childExited)
                    throw std::runtime_error(
                        "LAB_ONLY: probe output pipe lingered after child exit");
                record.process_timed_out = true;
                throw std::runtime_error(
                    "LAB_ONLY: pinned probe deadline exceeded; scoped cleanup required");
            }
            if (!pipeClosed) {
                DWORD available = 0;
                if (!PeekNamedPipe(reader.handle, nullptr, 0, nullptr,
                                   &available, nullptr)) {
                    const DWORD err = GetLastError();
                    if (err == ERROR_BROKEN_PIPE) {
                        pipeClosed = true;
                    } else {
                        throw std::runtime_error(WfpError("PeekNamedPipe pinned probe", err));
                    }
                } else if (available > 0) {
                    char buffer[1024]{};
                    const DWORD ask = (std::min)(available, static_cast<DWORD>(sizeof(buffer)));
                    DWORD count = 0;
                    if (!ReadFile(reader.handle, buffer, ask, &count, nullptr)) {
                        const DWORD err = GetLastError();
                        if (err == ERROR_BROKEN_PIPE)
                            pipeClosed = true;
                        else
                            throw std::runtime_error(WfpError("Read pinned probe output", err));
                    } else {
                        if (count == 0)
                            throw std::runtime_error("LAB_ONLY: zero-byte pipe read after peek");
                        const std::size_t room = record.output.size() - record.output_size;
                        const std::size_t retained = (std::min)(room, static_cast<std::size_t>(count));
                        std::copy(buffer, buffer + retained, record.output.begin() + record.output_size);
                        record.output_size += static_cast<std::uint32_t>(retained);
                        if (retained != count) {
                            record.output_truncated = true;
                            throw std::runtime_error("LAB_ONLY: probe output exceeded safety cap");
                        }
                    }
                }
            }
            const DWORD wait = WaitForSingleObject(child.handle, 0);
            if (wait == WAIT_OBJECT_0)
                childExited = true;
            else if (wait != WAIT_TIMEOUT)
                throw std::runtime_error(WfpError("WaitForSingleObject pinned probe", GetLastError()));
            if (!childExited || !pipeClosed)
                Sleep(10);
        }
        record.output_partial = false; // Exact EOF and child exit were both observed.
        // FIX11: post-I/O completion gate; NOT an absolute wall-clock timeout.
        // A synchronous PeekNamedPipe/ReadFile may outlast the earlier loop check.
        // Refuse a late success after the pipe and child both became ready.
        if (GetTickCount64() - started >= timeoutMs)
            throw std::runtime_error(
                "LAB_ONLY: pinned probe deadline exceeded after pipe I/O; scoped cleanup required");
        DWORD exitCode = 0;
        if (!GetExitCodeProcess(child.handle, &exitCode))
            throw std::runtime_error(WfpError("GetExitCodeProcess", GetLastError()));
        record.exit_code = exitCode;
    } catch (const cng::p0::native::Error& primary) {
        RecordProbePrimary(record, primary.what(), primary.code);
    } catch (const std::exception& primary) {
        // std::runtime_error labels retain exact API error text when present;
        // this scalar is an orchestration failure code, not a Winsock error.
        RecordProbePrimary(record, primary.what(), ERROR_GEN_FAILURE);
    } catch (...) {
        RecordProbePrimary(record, "A750P0_DIAGNOSTIC_NONSTANDARD_PROBE_EXCEPTION", ERROR_UNHANDLED_EXCEPTION);
    }
    // Cleanup is an explicit return gate, not an unobserved destructor side effect.
    FinalizePinnedProbe(stopOnlyThisProbe, scopedJob);
    cleanup.recorded = true;
    cleanup.stop_attempted = stopOnlyThisProbe.stopAttempted;
    cleanup.final_wait_attempted = stopOnlyThisProbe.finalWaitAttempted;
    cleanup.process_present = stopOnlyThisProbe.processPresent;
    cleanup.exit_confirmed = stopOnlyThisProbe.exitConfirmed;
    cleanup.terminate_attempted = stopOnlyThisProbe.terminateAttempted;
    cleanup.terminate_succeeded = stopOnlyThisProbe.terminateSucceeded;
    cleanup.terminate_error = stopOnlyThisProbe.terminateError;
    cleanup.wait_result = stopOnlyThisProbe.waitResult;
    cleanup.wait_error = stopOnlyThisProbe.waitError;
    cleanup.job_present = scopedJob.jobPresent;
    cleanup.job_close_attempted = scopedJob.closeAttempted;
    cleanup.job_close_succeeded = scopedJob.closeSucceeded;
    cleanup.job_empty = scopedJob.treeEmpty;
    cleanup.job_close_error = scopedJob.closeError;
    cleanup.job_stop_error = scopedJob.treeStopError;
    cleanup.job_query_error = scopedJob.treeQueryError;
    if (PinnedCleanupHasErrors(stopOnlyThisProbe, scopedJob)) {
        const DWORD errors[] = {stopOnlyThisProbe.terminateError, stopOnlyThisProbe.waitError,
            scopedJob.closeError, scopedJob.treeStopError, scopedJob.treeQueryError};
        for (DWORD error : errors) if (error && !record.cleanup_error) record.cleanup_error = error;
        if (!record.cleanup_error) record.cleanup_error = ERROR_GEN_FAILURE;
    }
    if (child.handle && child.handle != INVALID_HANDLE_VALUE && stopOnlyThisProbe.exitConfirmed) {
        DWORD code = 0;
        if (GetExitCodeProcess(child.handle, &code)) record.exit_code = code;
        else if (!record.cleanup_error) record.cleanup_error = GetLastError();
    }
    record.finished_utc = UtcFileTimeNow();
    context.RequireAlive();
    if (GetTickCount64() - started >= timeoutMs)
        RecordProbePrimary(record, "A750P0_DIAGNOSTIC_PROBE_AND_CLEANUP_BUDGET_EXCEEDED", WAIT_TIMEOUT);
}

void InstallTemporaryFilters(Session& s, const std::wstring& path, const std::wstring& nonTargetPath,
                             cng::p0::diagnostic::PhaseExecution& report,
                             const cng::p0::native::WorkerContext& context) {
    // Only called after all VM, path, adapter and interactive preconditions.
    context.RequireAlive();
    FWPM_SESSION0 session{};
    session.flags = kDynamicSession;
    session.displayData.name = const_cast<wchar_t*>(L"CNG A750 P0 CORRECTED DRAFT dynamic VM session");
    DWORD code = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &s.engine);
    if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmEngineOpen0", code));
    code = FwpmGetAppIdFromFileName0(path.c_str(), &s.appId);
    if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmGetAppIdFromFileName0 target", code));
    code = FwpmGetAppIdFromFileName0(nonTargetPath.c_str(), &s.nonTargetAppId);
    if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmGetAppIdFromFileName0 non-target", code));
    RequirePinnedAppId(s.appId, kExpectedTargetAppIdBytes, kExpectedTargetAppIdSha256, "TARGET");
    RequirePinnedAppId(s.nonTargetAppId, kExpectedNonTargetAppIdBytes, kExpectedNonTargetAppIdSha256, "NONTARGET");
    if (s.appId->size == s.nonTargetAppId->size &&
        std::memcmp(s.appId->data, s.nonTargetAppId->data, s.appId->size) == 0)
        throw std::runtime_error("A750P0_ABORT_TARGET_NONTARGET_APPID_EQUAL");

    const GUID& sublayerKey = kSublayerKey;
    RequireNoA750P0ObjectCollisions(s.engine);

    UINT64 ids[4]{};
    {
        context.RequireAlive();
        WfpTransaction txn(s.engine, report.transaction_abort);
        RequireNoA750P0ObjectCollisions(s.engine);
        FWPM_PROVIDER0 provider{};
        provider.providerKey = kProviderKey;
        provider.displayData.name = const_cast<wchar_t*>(L"CNG A750 P0 isolated lab provider");
        provider.displayData.description = const_cast<wchar_t*>(L"Nonpersistent objects in disposable offline Guest");
        provider.flags = 0;
        code = FwpmProviderAdd0(s.engine, &provider, nullptr);
        if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmProviderAdd0", code));
        FWPM_SUBLAYER0 sublayer{};
        sublayer.subLayerKey = sublayerKey;
        sublayer.providerKey = const_cast<GUID*>(&kProviderKey);
        sublayer.flags = 0;
        sublayer.displayData.name = const_cast<wchar_t*>(L"CNG ISOLATED LAB sublayer");
        sublayer.displayData.description = const_cast<wchar_t*>(L"Deleted on dynamic session close");
        sublayer.weight = 0x100; // Weight != proof of winning all classifications.
        code = FwpmSubLayerAdd0(s.engine, &sublayer, nullptr);
        if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmSubLayerAdd0", code));

        // Within a filter, conditions are ANDed. Four independent hard BLOCK
        // filters collectively restrict only the exact LabProbe App ID.
        FWPM_FILTER_CONDITION0 address[] = {AppIdentity(s.appId), NotV4ProxyAddress()};
        ids[0] = AddBlock(s, kFilterV4AddressKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4, kProviderKey, sublayerKey,
            L"LAB block non-loopback IPv4", address, 2);
        FWPM_FILTER_CONDITION0 port[] = {AppIdentity(s.appId), NotProxyPort()};
        ids[1] = AddBlock(s, kFilterV4PortKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4, kProviderKey, sublayerKey,
            L"LAB block other IPv4 ports", port, 2);
        FWPM_FILTER_CONDITION0 protocol[] = {AppIdentity(s.appId), NotTcp()};
        ids[2] = AddBlock(s, kFilterV4ProtocolKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4, kProviderKey, sublayerKey,
            L"LAB block non-TCP IPv4", protocol, 2);
        FWPM_FILTER_CONDITION0 ipv6[] = {AppIdentity(s.appId)};
        ids[3] = AddBlock(s, kFilterV6Key, FWPM_LAYER_ALE_AUTH_CONNECT_V6, kProviderKey, sublayerKey,
            L"LAB block all IPv6", ipv6, 1);

        RequireNoLiveNetworkAdapters(); // Repeat immediately before commit.
        context.RequireAlive();
        txn.Commit();
    }
    // Refuse active probes unless all four added WFP filters have exact
    // expected IDs, action, layer, sublayer, conditions count and safe flags.
    // Post-commit expected values. AppID blob remains owned by Session.
    FWPM_FILTER_CONDITION0 expectedAddress[] = {AppIdentity(s.appId), NotV4ProxyAddress()};
    FWPM_FILTER_CONDITION0 expectedPort[] = {AppIdentity(s.appId), NotProxyPort()};
    FWPM_FILTER_CONDITION0 expectedProtocol[] = {AppIdentity(s.appId), NotTcp()};
    FWPM_FILTER_CONDITION0 expectedIPv6[] = {AppIdentity(s.appId)};
    bool valid = true;
    if (!CheckCommittedFilter(s, ids[0], kFilterV4AddressKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        kProviderKey, sublayerKey, expectedAddress, 2)) valid = false;
    if (!CheckCommittedFilter(s, ids[1], kFilterV4PortKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        kProviderKey, sublayerKey, expectedPort, 2)) valid = false;
    if (!CheckCommittedFilter(s, ids[2], kFilterV4ProtocolKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        kProviderKey, sublayerKey, expectedProtocol, 2)) valid = false;
    if (!CheckCommittedFilter(s, ids[3], kFilterV6Key, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        kProviderKey, sublayerKey, expectedIPv6, 1)) valid = false;
    if (!valid)
        throw std::runtime_error("A750P0_ABORT_FULL_FILTER_READBACK_MISMATCH (session closes)");
    RequireA750P0ProviderAndSublayerReadback(s.engine);
    if (ids[0] == 0 || ids[1] == 0 || ids[2] == 0 || ids[3] == 0 ||
        ids[0] == ids[1] || ids[0] == ids[2] || ids[0] == ids[3] ||
        ids[1] == ids[2] || ids[1] == ids[3] || ids[2] == ids[3])
        throw std::runtime_error("A750P0_ABORT_FILTER_IDENTITY_COLLISION");
    std::wcout << L"LAB_DIAGNOSTIC_READBACK_MATCHED=4\n" << std::flush;
    std::wcout << L"LAB_DIAGNOSTIC_FULL_CONDITION_READBACK_MATCHED=4\n" << std::flush;
    for (std::size_t i = 0; i < report.filter_ids.size(); ++i) report.filter_ids[i] = ids[i];

    context.SignalActivityReady();
}

// V4-only mapping and producer. The old listener role and its shared bytes
// remain unchanged; this role adds passive records to the same socket actions.
constexpr wchar_t kDiagnosticListenerRole[]=L"--p0-diagnostic-listener";
struct DiagnosticListenerShared {
    cng::p0::listener::detail::Shared lifecycle{};
    cng::p0::diagnostic::UdpListenerObservation udp{};
};
struct DiagnosticListenerView {
    DiagnosticListenerShared* value=nullptr;
    explicit DiagnosticListenerView(HANDLE mapping):value(static_cast<DiagnosticListenerShared*>(
        MapViewOfFile(mapping,FILE_MAP_READ|FILE_MAP_WRITE,0,0,sizeof(DiagnosticListenerShared)))) {
        cng::p0::native::Require(value!=nullptr,"diagnostic_listener_shared_mapping_view");
    }
    ~DiagnosticListenerView(){if(value)UnmapViewOfFile(value);}
};
void ServiceDiagnosticUdp(cng::p0::listener::detail::Socket& endpoint,std::size_t index,
                          cng::p0::diagnostic::UdpListenerObservation& evidence) {
    namespace owned=cng::p0::listener::detail;
    cng::p0::diagnostic::UdpListenerRecord row;
    row.endpoint=static_cast<std::uint32_t>(index);row.local_source=1;
    row.socket_raw=static_cast<std::uint64_t>(endpoint.value);
    static_assert(sizeof(sockaddr_storage)==128,"diagnostic peer raw storage matches Windows sockaddr_storage");
    sockaddr_storage peer{};int peerSize=static_cast<int>(sizeof(peer));
    std::array<char,128> buffer{};
    ++evidence.receive_attempts;row.recv_started=UtcFileTimeNow();
    row.recv_result=recvfrom(endpoint.value,buffer.data(),static_cast<int>(buffer.size()),0,
        reinterpret_cast<sockaddr*>(&peer),&peerSize);
    row.recv_error=row.recv_result==SOCKET_ERROR?static_cast<DWORD>(WSAGetLastError()):0;
    row.recv_finished=UtcFileTimeNow();
    if(row.recv_result==SOCKET_ERROR && row.recv_error==WSAEWOULDBLOCK) {
        ++evidence.would_block;return;
    }
    row.peer_size=peerSize;
    std::memcpy(row.peer_raw.data(),&peer,sizeof(peer));
    if(peerSize==static_cast<int>(sizeof(sockaddr_in)) && peer.ss_family==AF_INET) {
        const auto* address=reinterpret_cast<const sockaddr_in*>(&peer);
        row.peer_family=4;row.peer_port=ntohs(address->sin_port);
        std::memcpy(row.peer_address.data(),&address->sin_addr,4);row.peer_parsed=true;
    } else if(peerSize==static_cast<int>(sizeof(sockaddr_in6)) && peer.ss_family==AF_INET6) {
        const auto* address=reinterpret_cast<const sockaddr_in6*>(&peer);
        row.peer_family=6;row.peer_port=ntohs(address->sin6_port);row.peer_scope=address->sin6_scope_id;
        std::memcpy(row.peer_address.data(),address->sin6_addr.u.Byte,16);row.peer_parsed=true;
    }
    if(row.recv_result>0) {
        row.payload_bytes=static_cast<std::uint32_t>(row.recv_result);
        if(row.payload_bytes>row.payload.size())row.payload_bytes=static_cast<std::uint32_t>(row.payload.size());
        std::memcpy(row.payload.data(),buffer.data(),row.payload_bytes);
    }
    constexpr char ping[]="CNG_LAB_PING_001",ack[]="CNG_LAB_ACK_001";
    row.ping_matches=row.recv_result==static_cast<int>(sizeof(ping)-1) &&
        std::memcmp(buffer.data(),ping,sizeof(ping)-1)==0;
    if(row.recv_result==SOCKET_ERROR || !owned::LoopbackPeer(peer) || !row.ping_matches) {
        cng::p0::diagnostic::AppendUdpListenerRecord(evidence,row);
        owned::Check(row.recv_result!=SOCKET_ERROR,"listener_udp_receive",row.recv_error);
        owned::Check(false,"listener_exact_udp_ping");
    }
    row.ack_attempted=true;row.ack_started=UtcFileTimeNow();
    row.ack_result=sendto(endpoint.value,ack,static_cast<int>(sizeof(ack)-1),0,
        reinterpret_cast<const sockaddr*>(&peer),peerSize);
    row.ack_error=row.ack_result==SOCKET_ERROR?static_cast<DWORD>(WSAGetLastError()):0;
    row.ack_finished=UtcFileTimeNow();
    cng::p0::diagnostic::AppendUdpListenerRecord(evidence,row);
    owned::Check(row.ack_result==static_cast<int>(sizeof(ack)-1),"listener_exact_udp_ack",row.ack_error);
}
int RunDiagnosticListenerRole(const std::array<HANDLE,4>& handles,const cng::p0::native::Settings& limits) {
    namespace owned=cng::p0::listener::detail;
    namespace native=cng::p0::native;
    DiagnosticListenerView view(handles[0]);auto& state=view.value->lifecycle;auto& evidence=view.value->udp;
    owned::Check(state.magic==0xC7505101 && state.bytes==sizeof(owned::Shared) &&
        state.parent_pid==GetProcessId(handles[3]) && state.parent_created==native::Created(handles[3]) &&
        state.listener_pid==GetCurrentProcessId() && state.listener_created==native::Created(GetCurrentProcess()) &&
        evidence.magic==cng::p0::diagnostic::kUdpListenerMagic && evidence.version==1 &&
        evidence.bytes==sizeof(evidence) && evidence.capacity==evidence.records.size() &&
        !evidence.producer_started && !evidence.sealed && !evidence.count && !evidence.receive_attempts &&
        evidence.parent_pid==state.parent_pid && evidence.parent_created==state.parent_created &&
        evidence.listener_pid==state.listener_pid && evidence.listener_created==state.listener_created,
        "diagnostic_listener_protocol_identity");
    native::VerifyImage(GetCurrentProcess(),limits);
    std::array<owned::Socket,5> endpoints;bool winsock=false;
    try {
        WSADATA data{};const int opened=WSAStartup(MAKEWORD(2,2),&data);
        owned::Check(opened==0,"listener_winsock_start",static_cast<DWORD>(opened));winsock=true;
        owned::Check(data.wVersion==MAKEWORD(2,2),"listener_winsock_version");
        owned::PrepareSocket(endpoints[0],false,true,7898);owned::PrepareSocket(endpoints[1],false,true,7899);
        owned::PrepareSocket(endpoints[2],false,false,7898);owned::PrepareSocket(endpoints[3],true,true,7898);
        owned::PrepareSocket(endpoints[4],true,false,7898);
        evidence.started=UtcFileTimeNow();evidence.producer_started=true;
        InterlockedExchange64(&state.heartbeat_ms,static_cast<LONG64>(GetTickCount64()));
        native::Require(SetEvent(handles[1])!=FALSE,"listener_ready");
        const auto started=GetTickCount64();
        while(true) {
            const DWORD parent=WaitForSingleObject(handles[3],0),stop=WaitForSingleObject(handles[2],0);
            owned::Check(parent==WAIT_TIMEOUT,"listener_parent_exited",ERROR_PROCESS_ABORTED);
            if(stop==WAIT_OBJECT_0)break;
            owned::Check(stop==WAIT_TIMEOUT,"listener_stop_event_invalid");
            owned::Check(native::Remaining(started,180000)>0,"listener_maximum_lifetime",WAIT_TIMEOUT);
            fd_set readable;FD_ZERO(&readable);
            for(const auto& socket:endpoints)FD_SET(socket.value,&readable);
            timeval timeout{0,100000};
            const int ready=select(0,&readable,nullptr,nullptr,&timeout);
            owned::SocketCheck(ready!=SOCKET_ERROR,"listener_select");
            for(std::size_t i=0;i<endpoints.size();++i) {
                if(!FD_ISSET(endpoints[i].value,&readable))continue;
                if(i==2 || i==4)ServiceDiagnosticUdp(endpoints[i],i,evidence);
                else owned::ServiceSocket(endpoints[i],true);
            }
            InterlockedExchange64(&state.heartbeat_ms,static_cast<LONG64>(GetTickCount64()));
        }
    } catch(const native::Error& error) {state.service_error=error.code?error.code:ERROR_INVALID_DATA;}
      catch(...) {state.service_error=ERROR_UNHANDLED_EXCEPTION;}
    for(auto& socket:endpoints) {
        const DWORD code=socket.Close();if(code && !state.socket_close_error)state.socket_close_error=code;
    }
    if(winsock && WSACleanup()!=0)state.winsock_cleanup_error=static_cast<DWORD>(WSAGetLastError());
    evidence.service_error=state.service_error;evidence.socket_close_error=state.socket_close_error;
    evidence.winsock_cleanup_error=state.winsock_cleanup_error;
    evidence.finished=UtcFileTimeNow();
    evidence.sealed=!state.service_error && !state.socket_close_error && !state.winsock_cleanup_error;
    return state.service_error || state.socket_close_error || state.winsock_cleanup_error?84:0;
}

// This local parent-side wrapper preserves the exact shared listener role,
// handle allowlist, Job-at-create, identity, heartbeat and close observations.
// It deliberately omits parent endpoint queries; action 5 observes those.
class DiagnosticListenerSession {
    cng::p0::native::Settings limits_;
    cng::p0::native::Handle image_,mapping_,ready_,stop_,parent_,process_,thread_;
    std::unique_ptr<cng::p0::native::Job> job_;
    std::unique_ptr<DiagnosticListenerView> view_;
    std::unique_ptr<cng::p0::diagnostic::UdpListenerObservation> udp_snapshot_=
        std::make_unique<cng::p0::diagnostic::UdpListenerObservation>();
    DWORD parent_pid_=0;ULONGLONG parent_created_=0;
    bool udp_snapshot_present_=false,udp_complete_=false,ready_snapshot_verified_=false;
    cng::p0::listener::ListenerIdentity identity_{};
    bool started_=false,stop_done_=false;
    cng::p0::listener::ListenerStopReport stop_result_{};
public:
    explicit DiagnosticListenerSession(const wchar_t* executable_name):limits_{executable_name,5000,5000}{}
    DiagnosticListenerSession(const DiagnosticListenerSession&)=delete;DiagnosticListenerSession& operator=(const DiagnosticListenerSession&)=delete;
    ~DiagnosticListenerSession(){if(process_.Valid() && !stop_done_)(void)Stop();}
    cng::p0::listener::ListenerIdentity Identity() const noexcept {return identity_;}
    const cng::p0::diagnostic::UdpListenerObservation& UdpSnapshot() const noexcept {return *udp_snapshot_;}
    bool UdpSnapshotPresent() const noexcept {return udp_snapshot_present_;}
    bool UdpComplete() const noexcept {return udp_complete_;}
    bool ReadySnapshotVerified() const noexcept {return ready_snapshot_verified_;}
    void MarkReadySnapshotVerified() noexcept {ready_snapshot_verified_=true;}
    void Start() {
        cng::p0::listener::detail::Check(!started_,"listener_started_once");started_=true;
        const auto exe=cng::p0::native::OwnExe(limits_);
        image_=cng::p0::native::Handle(CreateFileW(exe.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                                         FILE_ATTRIBUTE_NORMAL,nullptr));
        cng::p0::native::Require(image_.Valid(),"listener_self_image_pin");
        SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
        mapping_=cng::p0::native::Handle(CreateFileMappingW(INVALID_HANDLE_VALUE,&sa,PAGE_READWRITE,0,
                                                   static_cast<DWORD>(sizeof(DiagnosticListenerShared)),nullptr));
        cng::p0::native::Require(mapping_.Valid(),"listener_anonymous_mapping");
        view_=std::make_unique<DiagnosticListenerView>(mapping_.value);
        auto* shared=new(view_->value)DiagnosticListenerShared{};
        auto& state=shared->lifecycle;
        parent_pid_=GetCurrentProcessId();parent_created_=cng::p0::native::Created(GetCurrentProcess());
        state.parent_pid=parent_pid_;state.parent_created=parent_created_;
        shared->udp.parent_pid=parent_pid_;shared->udp.parent_created=parent_created_;
        ready_=cng::p0::native::Event();stop_=cng::p0::native::Event();parent_=cng::p0::native::SelfObservation();
        job_=std::make_unique<cng::p0::native::Job>();
        std::array<HANDLE,4> allowed{mapping_.value,ready_.value,stop_.value,parent_.value};
        SIZE_T bytes=0;
        cng::p0::native::Require(!InitializeProcThreadAttributeList(nullptr,2,0,&bytes) &&
            GetLastError()==ERROR_INSUFFICIENT_BUFFER,"listener_handle_list_size");
        std::vector<std::max_align_t> storage((bytes+sizeof(std::max_align_t)-1)/sizeof(std::max_align_t));
        auto* list=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        cng::p0::native::Require(InitializeProcThreadAttributeList(list,2,0,&bytes)!=FALSE,"listener_handle_list_init");
        struct DeleteList {LPPROC_THREAD_ATTRIBUTE_LIST value;~DeleteList(){DeleteProcThreadAttributeList(value);}} cleanup{list};
        cng::p0::native::Require(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            allowed.data(),sizeof(allowed),nullptr,nullptr)!=FALSE,"listener_exact_handle_list");
        cng::p0::native::Require(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,
            &job_->handle.value,sizeof(HANDLE),nullptr,nullptr)!=FALSE,"listener_job_assigned_at_creation");
        std::wstring command=L"\""+exe+L"\" ";command+=kDiagnosticListenerRole;
        for(HANDLE handle:allowed)command+=L" "+std::to_wstring(reinterpret_cast<ULONG_PTR>(handle));
        std::vector<wchar_t> buffer(command.begin(),command.end());buffer.push_back(L'\0');
        STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.lpAttributeList=list;
        PROCESS_INFORMATION pi{};
        cng::p0::native::Require(CreateProcessW(exe.c_str(),buffer.data(),nullptr,nullptr,TRUE,
            CREATE_SUSPENDED|DETACHED_PROCESS|EXTENDED_STARTUPINFO_PRESENT,nullptr,nullptr,
            &si.StartupInfo,&pi)!=FALSE,"listener_create_suspended_self");
        process_=cng::p0::native::Handle(pi.hProcess);thread_=cng::p0::native::Handle(pi.hThread);
        identity_={pi.dwProcessId,cng::p0::native::Created(process_.value)};
        cng::p0::native::VerifyImage(process_.value,limits_);
        cng::p0::listener::detail::Check(cng::p0::native::InJob(process_.value,job_->handle.value),"listener_created_in_job_before_resume");
        state.listener_pid=identity_.pid;state.listener_created=identity_.created;
        shared->udp.listener_pid=identity_.pid;shared->udp.listener_created=identity_.created;
        cng::p0::native::Require(ResumeThread(thread_.value)==1,"listener_resume_once");
        cng::p0::native::Require(thread_.Close(),"listener_thread_handle_close");
        HANDLE waiters[]{process_.value,ready_.value};
        cng::p0::listener::detail::Check(WaitForMultipleObjects(2,waiters,FALSE,5000)==WAIT_OBJECT_0+1,
                      "listener_bounded_readiness",WAIT_TIMEOUT);
        Verify();
    }
    void Verify() const {
        cng::p0::listener::detail::Check(started_ && !stop_done_ && process_.Valid() && view_ && job_,"listener_session_required");
        cng::p0::listener::detail::Check(GetProcessId(process_.value)==identity_.pid && cng::p0::native::Created(process_.value)==identity_.created &&
            WaitForSingleObject(process_.value,0)==WAIT_TIMEOUT && job_->Active()==1 &&
            cng::p0::native::InJob(process_.value,job_->handle.value),"listener_pinned_owned_process");
        cng::p0::native::VerifyImage(process_.value,limits_);
        // Endpoint ownership is observed by native::Run action 5, never here.
        const LONG64 heartbeat=InterlockedCompareExchange64(&view_->value->lifecycle.heartbeat_ms,0,0);
        const auto now=GetTickCount64();
        cng::p0::listener::detail::Check(heartbeat>0 && now>=static_cast<ULONGLONG>(heartbeat) &&
            now-static_cast<ULONGLONG>(heartbeat)<=2000,"listener_heartbeat_fresh",WAIT_TIMEOUT);
    }
    cng::p0::listener::ListenerStopReport Stop() noexcept {
        if(stop_done_)return stop_result_;
        stop_done_=true;auto& out=stop_result_;out.attempted=process_.Valid();
        if(!out.attempted) {out.no_child_created=true;return out;}
        const auto started=GetTickCount64();
        if(!stop_.Valid() || !SetEvent(stop_.value))out.signal_error=GetLastError();
        DWORD wait=WaitForSingleObject(process_.value,3000);
        if(wait!=WAIT_OBJECT_0) {
            out.forced_termination=true;
            // The held exact child handle remains valid even if assignment failed.
            if(!TerminateProcess(process_.value,85))out.terminate_error=GetLastError();
            wait=WaitForSingleObject(process_.value,cng::p0::native::Remaining(started,5000));
        }
        out.process_stopped=wait==WAIT_OBJECT_0;
        if(!out.process_stopped)out.wait_error=wait==WAIT_FAILED?GetLastError():WAIT_TIMEOUT;
        if(out.process_stopped && !GetExitCodeProcess(process_.value,&out.exit_code))out.wait_error=GetLastError();
        try {out.job_empty=job_ && job_->EmptyBefore(started,5000);}
        catch(const cng::p0::native::Error& error){out.job_error=error.code?error.code:ERROR_INVALID_DATA;}
        catch(...){out.job_error=ERROR_UNHANDLED_EXCEPTION;}
        if(out.process_stopped && view_) {
            out.service_error=view_->value->lifecycle.service_error;
            out.socket_close_error=view_->value->lifecycle.socket_close_error;
            out.winsock_cleanup_error=view_->value->lifecycle.winsock_cleanup_error;
        }
        if(out.process_stopped && out.job_empty && view_ && view_->value) {
            *udp_snapshot_=view_->value->udp;udp_snapshot_present_=true;
        }
        // No endpoint API is called from parent cleanup. The independently
        // supervised ALL-state snapshot supplies the separate release result.
        // Observe held process and Job before closing the rescue handle.
        if(job_ && !job_->handle.Close())out.close_error=GetLastError();
        if(view_ && view_->value) {
            if(!UnmapViewOfFile(view_->value) && !out.close_error)out.close_error=GetLastError();
            view_->value=nullptr;
        }
        for(auto* handle:{&thread_,&process_,&parent_,&stop_,&ready_,&mapping_,&image_})
            if(!handle->Close() && !out.close_error)out.close_error=GetLastError();
        const bool stable=udp_snapshot_present_ && ready_snapshot_verified_ &&
            out.process_stopped && out.job_empty && !out.forced_termination && out.exit_code==0 &&
            !out.signal_error && !out.terminate_error && !out.wait_error && !out.job_error &&
            !out.close_error && !out.service_error && !out.socket_close_error && !out.winsock_cleanup_error;
        udp_complete_=cng::p0::diagnostic::UdpListenerObservationComplete(*udp_snapshot_,
            parent_pid_,parent_created_,identity_.pid,identity_.created,stable);
        return out;
    }
    static bool Dispatch(int argc,wchar_t** argv,const wchar_t* executable_name,int& exit_code) {
        if(argc<2 || wcscmp(argv[1],kDiagnosticListenerRole)!=0)return false;
        cng::p0::listener::detail::Check(argc==6,"listener_exact_internal_arguments");
        std::array<HANDLE,4> handles{};
        for(std::size_t i=0;i<handles.size();++i)handles[i]=cng::p0::native::ParseHandle(argv[i+2]);
        exit_code=RunDiagnosticListenerRole(handles,{executable_name,5000,5000});return true;
    }
};

// All child roles use the same fixed image and source-reviewed shared protocol.
constexpr cng::p0::native::Settings kV4Settings{
    L"CNG-A750P0-Diagnostic-V4.exe", 50000, 10000};
static_assert(FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET==cng::p0::diagnostic::kEventLocalAddressFlag &&
              FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET==cng::p0::diagnostic::kEventLocalPortFlag &&
              FWPM_NET_EVENT_FLAG_SCOPE_ID_SET==cng::p0::diagnostic::kEventScopeFlag);
cng::p0::diagnostic::DetailedEventObservation ObserveDetailedEvents(const wchar_t* pinned_target_path,
        std::uint64_t start,std::uint64_t end,DWORD budget_ms=4000) noexcept {
    using namespace cng::p0;
    using namespace cng::p0::events;
    cng::p0::diagnostic::DetailedEventObservation captured;
    auto& report=captured.common;report.window_start=start;report.window_end=end;
    if(!pinned_target_path || !*pinned_target_path || !start || end<start ||
       end-start>600000000ULL || !budget_ms || budget_ms>5000) {report.malformed=true;return captured;}
    const auto begun=GetTickCount64();
    const auto expired=[&]() noexcept {
        const auto now=GetTickCount64();
        if(now<begun || now-begun>=budget_ms) report.timed_out=true;
        return report.timed_out;
    };
    HANDLE engine=nullptr,enumeration=nullptr;
    const auto read=[&]() noexcept {
        report.engine_open={true,FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&engine)};
        report.engine_returned=engine!=nullptr;
        if(report.engine_open.error || !engine || expired()) return;
        FWP_BYTE_BLOB* app_id=nullptr;
        report.app_id_query={true,FwpmGetAppIdFromFileName0(pinned_target_path,&app_id)};
        const bool app_valid=!report.app_id_query.error && app_id && CopyAppId(*app_id,report.target_app_id);
        if(app_id) FwpmFreeMemory0(reinterpret_cast<void**>(&app_id));
        if(!app_valid) {report.malformed=true;return;}
        const bool collect_typed=ReadOption(engine,FWPM_ENGINE_COLLECT_NET_EVENTS,
                                            report.collection_query,report.collection_enabled);
        const bool keywords_typed=ReadOption(engine,FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS,
                                             report.keyword_query,report.keyword_mask);
        constexpr std::uint32_t allowed_keywords=FWPM_NET_EVENT_KEYWORD_INBOUND_MCAST|FWPM_NET_EVENT_KEYWORD_INBOUND_BCAST;
        report.options_typed=collect_typed && keywords_typed && report.collection_enabled<=1 &&
                             !(report.keyword_mask&~allowed_keywords);
        if(!report.options_typed || report.collection_enabled!=1 || expired()) return;
        const bool v4=ReadLayer(engine,FWPM_LAYER_ALE_AUTH_CONNECT_V4,report.layer_v4_query,report.layer_v4);
        const bool v6=ReadLayer(engine,FWPM_LAYER_ALE_AUTH_CONNECT_V6,report.layer_v6_query,report.layer_v6);
        if(!v4 || !v6 || report.layer_v4==report.layer_v6 || expired()) return;
        FWPM_NET_EVENT_ENUM_TEMPLATE0 query{};query.startTime=Time(start);query.endTime=Time(end);
        report.enum_create={true,FwpmNetEventCreateEnumHandle0(engine,&query,&enumeration)};
        report.enum_returned=enumeration!=nullptr;
        if(report.enum_create.error || !enumeration || expired()) return;
        while(!report.exhausted && report.count<kEventCapacity && !expired()) {
            const UINT32 capacity=static_cast<UINT32>(kEventCapacity)-report.count;
            const UINT32 request=capacity<8?capacity:8;
            FWPM_NET_EVENT2** entries=nullptr;UINT32 returned=0;
            report.enumeration={true,FwpmNetEventEnum2(engine,enumeration,request,&entries,&returned)};
            if(report.enumeration.error || returned>request || (returned && !entries)) {
                if(!report.enumeration.error) report.malformed=true;
                if(entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
                return;
            }
            for(UINT32 i=0;i<returned;++i) {
                if(!entries[i]) {report.malformed=true;continue;}
                auto& event=report.records[report.count+i];
                CopyEvent(*entries[i],event,report.malformed);
                auto& local=captured.local[report.count+i];
                const auto& header=entries[i]->header;
                local.copied=true;local.index=report.count+i;local.raw_flags=header.flags;
                local.address_present=(header.flags&FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET)!=0;
                local.port_present=(header.flags&FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET)!=0;
                local.scope_present=(header.flags&FWPM_NET_EVENT_FLAG_SCOPE_ID_SET)!=0;
                if(local.address_present) {
                    if(!(header.flags&FWPM_NET_EVENT_FLAG_IP_VERSION_SET))captured.local_malformed=true;
                    else if(header.ipVersion==FWP_IP_VERSION_V4)local.local_v4=header.localAddrV4;
                    else if(header.ipVersion==FWP_IP_VERSION_V6)
                        for(std::size_t b=0;b<16;++b)local.local_v6[b]=header.localAddrV6.byteArray16[b];
                    else captured.local_malformed=true;
                }
                if(local.port_present)local.local_port=header.localPort;
                if(local.scope_present)local.scope_id=header.scopeId;
                if(event.timestamp<start || event.timestamp>end) report.malformed=true;
            }
            report.count+=returned;
            if(entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
            if(returned<request) report.exhausted=true;
            else if(report.count==kEventCapacity) report.truncated=true;
        }
    };
    read();
    // Read both current options again; changes or errors remain inconclusive.
    if(engine && report.options_typed) {
        std::uint32_t collect_after=0,keywords_after=0;
        const bool collect_ok=ReadOption(engine,FWPM_ENGINE_COLLECT_NET_EVENTS,report.collection_after_query,collect_after);
        const bool keywords_ok=ReadOption(engine,FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS,report.keyword_after_query,keywords_after);
        report.options_unchanged=collect_ok && keywords_ok && collect_after==report.collection_enabled &&
                                 keywords_after==report.keyword_mask;
    }
    if(enumeration) report.enum_destroy={true,FwpmNetEventDestroyEnumHandle0(engine,enumeration)};
    if(engine) report.engine_close={true,FwpmEngineClose0(engine)};
    (void)expired();
    return captured;
}

struct V4Payload {
    DWORD action = 0; // 0 baseline, 1 active, 2 recovered, 3 recovery, 4 events, 5 endpoint snapshot.
    cng::p0::diagnostic::PhaseExecution phase{};
    std::array<ProbeCleanupRecord,10> probe_cleanup{};
    cng::p0::listener::ListenerIdentity listener{};
    cng::p0::RecoveryReport recovery{};
    cng::p0::EventWindow event_window{};
    cng::p0::diagnostic::DetailedEventObservation events{};
    cng::p0::endpoint_diag::Snapshot endpoint_snapshot{};
    ULONGLONG endpoint_started_utc = 0, endpoint_finished_utc = 0;
    bool endpoint_verify_live_listener = false;
    LONG endpoint_captured = 0;
    LONG completed = 0;
};
static_assert(std::is_trivially_copyable_v<V4Payload>);

struct EndpointCapture {
    cng::p0::ProcessEvidence process{};
    cng::p0::listener::ListenerIdentity expected_listener{};
    cng::p0::endpoint_diag::Snapshot snapshot{};
    ULONGLONG started_utc = 0, finished_utc = 0;
    bool payload_present = false;
    bool Complete() const noexcept {
        return process.VerifiedDelivery() && payload_present && started_utc &&
            finished_utc >= started_utc && snapshot.expected_pid == expected_listener.pid &&
            cng::p0::endpoint_diag::Complete(snapshot);
    }
    bool Released() const noexcept {
        return Complete() && cng::p0::endpoint_diag::Released(snapshot);
    }
};

void RecordPrimary(cng::p0::diagnostic::PhaseExecution& report, const char* text) noexcept {
    if (report.primary_label[0]) return;
    std::size_t i = 0;
    for (; i + 1 < report.primary_label.size() && text[i]; ++i)
        report.primary_label[i] = text[i];
    report.primary_label[i] = '\0';
}

void RunWorkerMatrix(cng::p0::Phase phase, const std::wstring& target,
                     const std::wstring& nonTarget, cng::p0::diagnostic::PhaseExecution& report,
                     std::array<ProbeCleanupRecord,10>& cleanup_records,
                     const cng::p0::native::WorkerContext& context,
                     const cng::p0::listener::ListenerIdentity& listener) {
    const std::size_t offset = static_cast<std::size_t>(phase) * 10;
    if (offset >= cng::p0::kPlan.size())
        throw std::runtime_error("A750P0_INVALID_FIXED_PHASE");
    bool allMatched = true;
    for (std::size_t i = 0; i < 10; ++i) {
        context.RequireAlive();
        RequireNoLiveNetworkAdapters();
        cng::p0::listener::VerifyOwnedListener(listener, kV4Settings.executable_name);
        const auto& planned = cng::p0::kPlan[offset + i];
        const DWORD budget = cng::p0::ProbeBudget(context.started, GetTickCount64());
        if (!budget) throw std::runtime_error("A750P0_NO_PROBE_BUDGET_AFTER_CLEANUP_RESERVE");
        const auto& path = planned.identity == cng::p0::Identity::Target ? target : nonTarget;
        auto& row = report.records[i];
        row.invocation = static_cast<std::uint32_t>(offset + i);
        row.output_partial = true;
        // Count records before execution/review so a partial or failed call
        // remains deliverable. PID/creation/output distinguish an actual child
        // from a launch failure; this count alone is not proof of execution.
        report.count = static_cast<std::uint32_t>(i + 1);
        try {
            RunPinnedProbe(path, cng::p0::ProbeArguments(planned), budget, context, row, cleanup_records[i]);
        } catch (const cng::p0::native::Error& primary) {
            RecordProbePrimary(row, primary.what(), primary.code);
        } catch (const std::exception& primary) {
            RecordProbePrimary(row, primary.what(), ERROR_GEN_FAILURE);
        } catch (...) {
            RecordProbePrimary(row, "A750P0_DIAGNOSTIC_NONSTANDARD_PROBE_LAUNCH_EXCEPTION", ERROR_UNHANDLED_EXCEPTION);
        }
        if (!row.finished_utc) row.finished_utc = UtcFileTimeNow();
        const auto decision = cng::p0::diagnostic::EvaluateProbeRecord(planned, row);
        if (!cng::p0::diagnostic::ObservationRowFollowsPrefix(report, i))
            throw std::runtime_error("A750P0_OBSERVATION_PREFIX_IDENTITY_OR_TIME_INVALID");
        if (!decision.matched) {
            if (!cng::p0::diagnostic::CompleteBehaviorMismatch(decision))
                throw std::runtime_error(std::string("A750P0_FIRST_CASE_MISMATCH:") + decision.reason);
            allMatched = false;
            RecordPrimary(report, cng::p0::diagnostic::kObservationMismatchLabel);
        }
        cng::p0::listener::VerifyOwnedListener(listener, kV4Settings.executable_name);
        RequireNoLiveNetworkAdapters();
        context.RequireAlive();
    }
    // Set only after the last post-check. A count of ten alone cannot admit
    // partial capture, a failed listener check or an exhausted supervisor.
    report.observations_complete = true;
    report.completed = allMatched;
}

int V4Worker(V4Payload& payload, const cng::p0::native::WorkerContext& context) {
    context.RequireAlive();
    if (payload.action == 3) {
        // Recovery must not depend on being able to reopen/hash the two probes.
        RequireHyperVGuest();
        RequireNoLiveNetworkAdapters();
        payload.recovery = cng::p0::ObserveSixKeys();
        InterlockedExchange(&payload.completed, 1);
        return payload.recovery.AllAbsent() ? 0 : 40;
    }
    if (payload.action == 4) {
        RequireHyperVGuest();
        RequireNoLiveNetworkAdapters();
        const auto target = LabExePath();
        ScopedHandle targetPinned;
        RequirePinnedProbeHash(target, kExpectedTargetProbeSha256, targetPinned);
        context.RequireAlive();
        if (!payload.event_window.valid) return 44;
        payload.events = ObserveDetailedEvents(target.c_str(),
            payload.event_window.start, payload.event_window.end);
        InterlockedExchange(&payload.completed, 1);
        return payload.events.Complete() ? 0 : 43;
    }
    if (payload.action == 5) {
        // This role performs the only V4 diagnostic endpoint query. It must
        // work after the listener has exited and independently of Probe pins.
        RequireHyperVGuest();
        RequireNoLiveNetworkAdapters();
        context.RequireAlive();
        payload.endpoint_started_utc = UtcFileTimeNow();
        if (payload.endpoint_verify_live_listener)
            cng::p0::listener::VerifyOwnedListener(payload.listener, kV4Settings.executable_name);
        payload.endpoint_snapshot = cng::p0::endpoint_diag::windows::Capture(payload.listener.pid);
        payload.endpoint_finished_utc = UtcFileTimeNow();
        InterlockedExchange(&payload.endpoint_captured, 1);
        InterlockedExchange(&payload.completed, 1);
        return cng::p0::endpoint_diag::Complete(payload.endpoint_snapshot) ? 0 : 45;
    }
    if (payload.action > 2) return 41;
    auto& report = payload.phase;
    report.phase = static_cast<cng::p0::Phase>(payload.action);
    Session session;
    try {
        const auto path = LabExePath(), nonTarget = NonTargetExePath();
        ScopedHandle targetPinned, nonTargetPinned;
        VerifyLabOnlyPreconditions(path, nonTarget, targetPinned, nonTargetPinned, false);
        context.RequireAlive();
        cng::p0::listener::VerifyOwnedListener(payload.listener, kV4Settings.executable_name);
        context.RequireAlive();
        if (report.phase == cng::p0::Phase::Active)
            InstallTemporaryFilters(session, path, nonTarget, report, context);
        RunWorkerMatrix(report.phase, path, nonTarget, report, payload.probe_cleanup, context, payload.listener);
    } catch (const std::exception& primary) {
        if (!cng::p0::diagnostic::RetainObservationStop(report, primary.what()))
            RecordPrimary(report, primary.what());
    } catch (...) {
        if (!cng::p0::diagnostic::RetainObservationStop(report, "A750P0_NONSTANDARD_WORKER_EXCEPTION"))
            RecordPrimary(report, "A750P0_NONSTANDARD_WORKER_EXCEPTION");
    }
    // Explicit single close attempt after success OR any caught apply/probe error.
    // The first error and the close/transaction errors are independent fields.
    if (session.engine) {
        report.close_attempted = true;
        report.close_error = session.CloseEngine();
        report.close_completed = true;
    }
    InterlockedExchange(&payload.completed, 1);
    return report.completed && !report.close_error ? 0 : 42;
}

class V4Backend {
    std::wstring target = LabExePath(), nonTarget = NonTargetExePath();
    ScopedHandle targetPinned, nonTargetPinned;
    ULONGLONG activeStarted = 0;
    DiagnosticListenerSession listeners{kV4Settings.executable_name};
    EndpointCapture listenerReady{};
    std::array<std::array<ProbeCleanupRecord,10>,3> probeCleanup{};
public:
    void Preflight() {
        VerifyLabOnlyPreconditions(target, nonTarget, targetPinned, nonTargetPinned);
        listeners.Start();
        listenerReady = ObserveEndpointSnapshot(true);
        if (!listenerReady.Complete() || !cng::p0::endpoint_diag::OwnedExactly(listenerReady.snapshot))
            throw std::runtime_error("A750P0_DIAGNOSTIC_LISTENER_READY_SNAPSHOT_UNVERIFIED");
        listeners.MarkReadySnapshotVerified();
        listeners.Verify();
    }
    void VerifyListeners() const { listeners.Verify(); }
    cng::p0::listener::ListenerStopReport StopListeners() noexcept { return listeners.Stop(); }
    void PrintUdpListenerEvidence(std::ostream& out) const {
        cng::p0::diagnostic::WriteUdpListenerObservation(out,listeners.UdpSnapshot(),
            listeners.UdpSnapshotPresent(),listeners.UdpComplete(),listeners.ReadySnapshotVerified());
    }
    const EndpointCapture& ListenerReadySnapshot() const noexcept { return listenerReady; }
    const std::array<std::array<ProbeCleanupRecord,10>,3>& ProbeCleanup() const noexcept { return probeCleanup; }
    // Fixed evidence arrays live on the heap in V4 callers. Construct returned
    // RunResult directly there: make_unique(Run(...)) would create a large stack
    // argument before allocation. The shared supervisor and wire layout are unchanged.
    EndpointCapture ObserveEndpointSnapshot(bool verifyLiveListener = false) noexcept {
        EndpointCapture report;
        report.expected_listener = listeners.Identity();
        try {
            auto initial = std::make_unique<V4Payload>(); initial->action = 5; initial->listener = report.expected_listener;
            initial->endpoint_verify_live_listener = verifyLiveListener;
            auto budget = kV4Settings; budget.execution_ms = 5000; budget.cleanup_ms = 1000;
            const auto observed = std::unique_ptr<cng::p0::native::RunResult<V4Payload>>(
                new cng::p0::native::RunResult<V4Payload>(cng::p0::native::Run(budget, *initial)));
            if (observed->payload_stable && observed->payload.action == 5 &&
                observed->payload.endpoint_captured == 1 &&
                observed->payload.listener.pid == report.expected_listener.pid &&
                observed->payload.listener.created == report.expected_listener.created) {
                report.payload_present = true;
                report.snapshot = observed->payload.endpoint_snapshot;
                report.started_utc = observed->payload.endpoint_started_utc;
                report.finished_utc = observed->payload.endpoint_finished_utc;
            }
            const bool expectedExit =
                (observed->outcome == cng::p0::native::Outcome::Completed &&
                 observed->worker_exit == 0 && observed->supervisor_exit == 0) ||
                (observed->outcome == cng::p0::native::Outcome::WorkerError &&
                 observed->worker_exit == 45 && observed->supervisor_exit == 33);
            report.process = cng::p0::BindProcessEvidence(*observed,
                report.payload_present && observed->payload.completed != 0, expectedExit);
        } catch (const cng::p0::native::Error& error) {
            report.process.attempted = true;
            report.process.error = error.code ? error.code : ERROR_INVALID_DATA;
        } catch (...) {
            report.process.attempted = true; report.process.error = ERROR_UNHANDLED_EXCEPTION;
        }
        return report;
    }
    cng::p0::diagnostic::PhaseExecution RunPhase(cng::p0::Phase phase) {
        auto initial = std::make_unique<V4Payload>(); initial->action = static_cast<DWORD>(phase);
        initial->listener = listeners.Identity();
        if (phase == cng::p0::Phase::Active) activeStarted = GetTickCount64();
        const auto observed = std::unique_ptr<cng::p0::native::RunResult<V4Payload>>(
            new cng::p0::native::RunResult<V4Payload>(cng::p0::native::Run(kV4Settings, *initial)));
        if (observed->payload_stable && static_cast<std::size_t>(phase) < probeCleanup.size())
            probeCleanup[static_cast<std::size_t>(phase)] = observed->payload.probe_cleanup;
        const bool expectedControlExit =
            (observed->outcome == cng::p0::native::Outcome::Completed &&
             observed->worker_exit == 0 && observed->supervisor_exit == 0) ||
            (observed->outcome == cng::p0::native::Outcome::WorkerError &&
             observed->worker_exit == 42 && observed->supervisor_exit == 33);
        return cng::p0::diagnostic::BindPhaseEvidence(phase, *observed, expectedControlExit);
    }
    cng::p0::RecoveryReport ObserveRecovery() {
        auto initial = std::make_unique<V4Payload>(); initial->action = 3;
        auto budget = kV4Settings;
        budget.execution_ms = 5000;
        budget.cleanup_ms = 1000;
        if (activeStarted) {
            const DWORD remaining = cng::p0::native::Remaining(activeStarted, static_cast<DWORD>(kMaxActiveMs));
            // Still attempt independent recovery if the activity bound was
            // already missed; RunThreePhases will retain the deadline failure.
            budget.execution_ms = remaining > 2000 ?
                (std::min)(static_cast<DWORD>(5000), remaining - static_cast<DWORD>(1000)) : 1000;
        }
        const auto observed = std::unique_ptr<cng::p0::native::RunResult<V4Payload>>(
                new cng::p0::native::RunResult<V4Payload>(cng::p0::native::Run(budget, *initial)));
        const bool expectedControlExit =
            (observed->outcome == cng::p0::native::Outcome::Completed &&
             observed->worker_exit == 0 && observed->supervisor_exit == 0) ||
            (observed->outcome == cng::p0::native::Outcome::WorkerError &&
             observed->worker_exit == 40 && observed->supervisor_exit == 33);
        return cng::p0::diagnostic::BindRecoveryEvidence(*observed, expectedControlExit);
    }
    cng::p0::diagnostic::DetailedEventObservation ObserveEvents(const cng::p0::diagnostic::PhaseExecution& active) noexcept {
        cng::p0::diagnostic::DetailedEventObservation report;
        try {
            auto initial = std::make_unique<V4Payload>(); initial->action = 4;
            initial->event_window = cng::p0::ActiveEventWindow(active);
            const bool completeWindow = initial->event_window.valid;
            if (!completeWindow)
                initial->event_window = cng::p0::diagnostic::PartialActiveEventWindow(active);
            std::cout << "A750P0_DIAGNOSTIC_V4_EVENT_WINDOW mode="
                      << (completeWindow ? "complete" : (initial->event_window.valid ? "partial" : "unavailable"))
                      << " count=" << active.count << " valid=" << initial->event_window.valid
                      << " started_filetime=" << initial->event_window.start
                      << " finished_filetime=" << initial->event_window.end << '\n';
            if (!initial->event_window.valid) return report;
            auto budget = kV4Settings; budget.execution_ms = 5000; budget.cleanup_ms = 1000;
            const auto observed = std::unique_ptr<cng::p0::native::RunResult<V4Payload>>(
                new cng::p0::native::RunResult<V4Payload>(cng::p0::native::Run(budget, *initial)));
            if (observed->payload_stable) report = observed->payload.events;
            const bool expectedExit =
                (observed->outcome == cng::p0::native::Outcome::Completed &&
                 observed->worker_exit == 0 && observed->supervisor_exit == 0) ||
                (observed->outcome == cng::p0::native::Outcome::WorkerError &&
                 observed->worker_exit == 43 && observed->supervisor_exit == 33);
            report.common.process = cng::p0::BindProcessEvidence(*observed,
                observed->payload_stable && observed->payload.completed != 0, expectedExit);
        } catch (const cng::p0::native::Error& error) {
            report.common.process.attempted = true;
            report.common.process.error = error.code ? error.code : ERROR_INVALID_DATA;
        } catch (...) {
            report.common.process.attempted = true; report.common.process.error = ERROR_UNHANDLED_EXCEPTION;
        }
        return report;
    }
    std::uint64_t ActiveElapsedMs() const {
        const auto now = GetTickCount64();
        if (!activeStarted || now < activeStarted)
            throw std::runtime_error("A750P0_ACTIVE_CLOCK_UNVERIFIED");
        return now - activeStarted;
    }
};

cng::p0::endpoint_drain::Observation DrainObservation(const EndpointCapture& capture) noexcept {
    cng::p0::endpoint_drain::Observation out;
    out.process=capture.process;out.snapshot=capture.snapshot;
    out.listener_pid=capture.expected_listener.pid;out.listener_created=capture.expected_listener.created;
    out.started_utc=capture.started_utc;out.finished_utc=capture.finished_utc;
    out.payload_present=capture.payload_present;return out;
}
struct EndpointDrainBackend {
    V4Backend& backend;
    cng::p0::endpoint_drain::Clock Now() const noexcept {return {GetTickCount64(),UtcFileTimeNow()};}
    void Wait(std::uint32_t milliseconds) const noexcept {Sleep(milliseconds);}
    cng::p0::endpoint_drain::Observation Observe() const noexcept {
        return DrainObservation(backend.ObserveEndpointSnapshot());
    }
};
cng::p0::endpoint_drain::StopEvidence DrainStopEvidence(
    const cng::p0::listener::ListenerStopReport& cleanup,const EndpointCapture& capture) noexcept {
    cng::p0::endpoint_drain::StopEvidence out;
    out.listener_pid=capture.expected_listener.pid;out.listener_created=capture.expected_listener.created;
    out.attempted=cleanup.attempted;
    out.no_child_created=cleanup.no_child_created;
    out.process_stopped=cleanup.process_stopped;
    out.job_empty=cleanup.job_empty;
    out.forced_termination=cleanup.forced_termination;
    out.exit_code=cleanup.exit_code;
    out.signal_error=cleanup.signal_error;
    out.terminate_error=cleanup.terminate_error;
    out.wait_error=cleanup.wait_error;
    out.job_error=cleanup.job_error;
    out.close_error=cleanup.close_error;
    out.service_error=cleanup.service_error;
    out.socket_close_error=cleanup.socket_close_error;
    out.winsock_cleanup_error=cleanup.winsock_cleanup_error;
    out.endpoint_query_error=cleanup.endpoint_query_error;
    return out;
}

void PrintProcessEvidence(const char* name, const cng::p0::ProcessEvidence& process) {
    std::cout << "A750P0_DIAGNOSTIC_V4_PROCESS=" << name << " attempted=" << process.attempted
              << " payload_stable=" << process.payload_stable << " completed=" << process.completed
              << " stopped=" << process.worker_stopped << " job_empty=" << process.job_empty
              << " expected_exit=" << process.expected_exit << " outcome=" << process.outcome
              << " worker_exit=" << process.worker_exit << " supervisor_exit=" << process.supervisor_exit
              << " error=" << process.error << " worker_error=" << process.worker_error
              << " supervisor_error=" << process.supervisor_error << " cleanup_error=" << process.cleanup_error << '\n';
}

void PrintEndpointEvidence(const char* name, const EndpointCapture& report) {
    PrintProcessEvidence(name, report.process);
    std::string text;
    if (report.payload_present) text = cng::p0::endpoint_diag::Serialize(report.snapshot);
    std::cout << "A750P0_DIAGNOSTIC_V4_ENDPOINT_BEGIN name=" << name
              << " payload_present=" << report.payload_present
              << " expected_listener_pid=" << report.expected_listener.pid
              << " expected_listener_creation=" << report.expected_listener.created
              << " started_filetime=" << report.started_utc << " finished_filetime=" << report.finished_utc
              << " complete=" << report.Complete() << " released=" << report.Released()
              << " output_bytes=" << text.size() << " atomic=0 pid_attribution=0\n";
    // Serialize emits only the fixed, bounded ASCII protocol. Keep the exact
    // text between explicit framing markers; no arbitrary child text enters it.
    std::cout << text
              << "A750P0_DIAGNOSTIC_V4_ENDPOINT_END name=" << name << '\n';
}

void PrintEndpointDrain(const cng::p0::endpoint_drain::Report& report) {
    std::cout << "A750P0_DIAGNOSTIC_V4_ENDPOINT_DRAIN attempted=" << report.attempted
              << " code=" << static_cast<unsigned>(report.code) << " count=" << report.count
              << " capacity=" << report.samples.size() << " history_complete=" << report.history_complete
              << " observed_empty=" << report.observed_empty << " initial_released=" << report.initial_released
              << " origin_ms=" << report.origin_ms << " finished_ms=" << report.finished_ms
              << " origin_filetime=" << report.origin_utc << " finished_filetime=" << report.finished_utc
              << " maximum_ms=" << cng::p0::endpoint_drain::kMaximumDurationMs
              << " immediate_verdict_changed=0 os_deadline_proved=0 pid_attribution=0\n";
    for(std::size_t i=0;i<report.count && i<report.samples.size();++i) {
        const auto& sample=report.samples[i];const auto& observed=sample.observation;
        std::cout << "A750P0_DIAGNOSTIC_V4_DRAIN_SAMPLE index=" << i << " initial=" << sample.initial
                  << " before_ms=" << sample.parent_before.ms << " after_ms=" << sample.parent_after.ms
                  << " before_filetime=" << sample.parent_before.utc << " after_filetime=" << sample.parent_after.utc << '\n';
        auto capture=std::make_unique<EndpointCapture>();capture->process=observed.process;
        capture->snapshot=observed.snapshot;capture->expected_listener.pid=observed.listener_pid;
        capture->expected_listener.created=observed.listener_created;
        capture->started_utc=observed.started_utc;capture->finished_utc=observed.finished_utc;
        capture->payload_present=observed.payload_present;
        const std::string name="drain_"+std::to_string(i);PrintEndpointEvidence(name.c_str(),*capture);
    }
}

void PrintProbeCleanupEvidence(const cng::p0::diagnostic::ExperimentReport& report,
        const std::array<std::array<ProbeCleanupRecord,10>,3>& records) {
    for (std::size_t p = 0; p < records.size(); ++p) {
        for (std::size_t i = 0; i < report.phases[p].count && i < records[p].size(); ++i) {
            const auto& record = records[p][i];
            std::cout << "A750P0_DIAGNOSTIC_V4_PROBE_CLEANUP phase=" << p
                      << " invocation=" << report.phases[p].records[i].invocation
                      << " recorded=" << record.recorded << " stop_attempted=" << record.stop_attempted
                      << " final_wait_attempted=" << record.final_wait_attempted
                      << " process_present=" << record.process_present << " exit_confirmed=" << record.exit_confirmed
                      << " terminate_attempted=" << record.terminate_attempted
                      << " terminate_succeeded=" << record.terminate_succeeded
                      << " terminate_error=" << record.terminate_error << " wait_result=" << record.wait_result
                      << " wait_error=" << record.wait_error << " job_present=" << record.job_present
                      << " job_close_attempted=" << record.job_close_attempted
                      << " job_close_succeeded=" << record.job_close_succeeded << " job_empty=" << record.job_empty
                      << " job_close_error=" << record.job_close_error << " job_stop_error=" << record.job_stop_error
                      << " job_query_error=" << record.job_query_error << '\n';
        }
    }
}
void PrintRecoveryEvidence(const char* name, const cng::p0::RecoveryReport& report) {
    PrintProcessEvidence(name, report.process);
    std::cout << "A750P0_DIAGNOSTIC_V4_RECOVERY_SUMMARY=" << name
              << " engine_returned=" << report.engine_returned << '\n';
    for (std::size_t i = 0; i < report.keys.size(); ++i) {
        const auto& key = report.keys[i];
        std::cout << "A750P0_DIAGNOSTIC_V4_RECOVERY=" << name << " key=" << i << " attempted=" << key.query.attempted
                  << " state=" << static_cast<unsigned>(key.state) << " error=" << key.query.error
                  << " result_returned=" << key.result_returned << '\n';
    }
    const cng::p0::ApiStatus statuses[] = {report.engine_open, report.snapshot_begin, report.snapshot_end, report.engine_close};
    const char* names[] = {"engine_open", "snapshot_begin", "snapshot_end", "engine_close"};
    for (std::size_t i = 0; i < 4; ++i)
        std::cout << "A750P0_DIAGNOSTIC_V4_RECOVERY=" << name << " api=" << names[i]
                  << " attempted=" << statuses[i].attempted << " error=" << statuses[i].error << '\n';
}

void PrintEventAppId(const cng::p0::EventAppId& appId) {
    constexpr char digits[] = "0123456789ABCDEF";
    for (std::size_t i = 0; i < appId.size && i < appId.bytes.size(); ++i) {
        const auto value = appId.bytes[i];
        std::cout << digits[value >> 4] << digits[value & 15];
    }
}
void PrintEventEvidence(const cng::p0::EventObservation& report,
                        const cng::p0::EventCorrelation& correlation) {
    PrintProcessEvidence("existing_events", report.process);
    std::cout << "A750P0_DIAGNOSTIC_V4_EVENT_OBSERVATION count=" << report.count
              << " complete=" << report.Complete() << " truncated=" << report.truncated
              << " timed_out=" << report.timed_out << " malformed=" << report.malformed
              << " collection_enabled=" << report.collection_enabled << " keyword_mask=" << report.keyword_mask
              << " options_typed=" << report.options_typed << " options_unchanged=" << report.options_unchanged
              << " window_start=" << report.window_start << " window_end=" << report.window_end << '\n';
    std::cout << "A750P0_DIAGNOSTIC_V4_EVENT_TARGET_APPID bytes=" << report.target_app_id.size << " hex=";
    PrintEventAppId(report.target_app_id); std::cout << '\n';
    for (std::size_t i = 0; i < report.count && i < report.records.size(); ++i) {
        const auto& event = report.records[i];
        std::cout << "A750P0_DIAGNOSTIC_V4_EVENT_RECORD index=" << i << " type=" << event.raw_type
                  << " flags=" << event.raw_flags << " fields=" << event.fields
                  << " timestamp=" << event.timestamp << " filter_id=" << event.filter_id
                  << " layer_id=" << event.layer_id << " direction=" << event.direction
                  << " loopback=" << event.loopback << " ip_version=" << static_cast<unsigned>(event.ip_version)
                  << " protocol=" << static_cast<unsigned>(event.protocol) << " remote_port=" << event.remote_port
                  << " remote_v4=" << event.remote_v4 << " remote_v6=";
        for (const auto value : event.remote_v6) std::cout << static_cast<unsigned>(value) << ':';
        std::cout << " app_id_bytes=" << event.app_id.size << " app_id_hex=";
        PrintEventAppId(event.app_id); std::cout << '\n';
    }
    const cng::p0::ApiStatus* statuses[] = {&report.engine_open, &report.app_id_query,
        &report.collection_query, &report.keyword_query, &report.layer_v4_query, &report.layer_v6_query,
        &report.enum_create, &report.enumeration, &report.collection_after_query, &report.keyword_after_query,
        &report.enum_destroy, &report.engine_close};
    const char* names[] = {"open", "app_id", "collection", "keywords", "layer_v4", "layer_v6",
        "enum_create", "enum", "collection_after", "keywords_after", "enum_destroy", "close"};
    for (std::size_t i = 0; i < 12; ++i)
        std::cout << "A750P0_DIAGNOSTIC_V4_EVENT_API=" << names[i] << " attempted=" << statuses[i]->attempted
                  << " error=" << statuses[i]->error << '\n';
    for (const auto& match : correlation.cases)
        std::cout << "A750P0_DIAGNOSTIC_V4_EVENT_MATCH invocation=" << match.invocation << " matches=" << match.matches
                  << " code=" << static_cast<unsigned>(match.code) << " event_index=" << match.event_index << '\n';
    std::cout << "A750P0_DIAGNOSTIC_V4_DROP_METADATA_MATCHED=" << correlation.metadata_matched << '\n'
              << "A750P0_DIAGNOSTIC_V4_EVENT_PROCESS_IDENTITY_PROVED=False\n"
              << "A750P0_DIAGNOSTIC_V4_COMPLETE_FILTER_COVERAGE=False\n";
}

void PrintLocalEventEvidence(const cng::p0::diagnostic::DetailedEventObservation& report,
                             const cng::p0::diagnostic::TupleCorrelation& correlation) {
    std::cout << "A750P0_DIAGNOSTIC_V4_LOCAL_EVENTS complete=" << report.Complete()
              << " malformed=" << report.local_malformed << " count=" << report.common.count
              << " layer_v4=" << report.common.layer_v4 << " layer_v6=" << report.common.layer_v6
              << " same_enumeration=1 pid_attribution=0\n";
    for(std::size_t i=0;i<report.common.count && i<report.local.size();++i) {
        const auto& row=report.local[i];
        std::cout << "A750P0_DIAGNOSTIC_V4_EVENT_LOCAL index=" << i << " copied=" << row.copied
                  << " source_index=" << row.index << " flags=" << row.raw_flags
                  << " address_available=" << row.address_present << " port_available=" << row.port_present
                  << " local_port=" << row.local_port << " local_v4_raw=" << row.local_v4
                  << " local_v6_raw=";
        for(const auto byte:row.local_v6)std::cout << static_cast<unsigned>(byte) << ':';
        std::cout << " scope_available=" << row.scope_present << " scope_raw=" << row.scope_id << '\n';
    }
    for(const auto& match:correlation.cases)
        std::cout << "A750P0_DIAGNOSTIC_V4_EVENT_TUPLE_MATCH invocation=" << match.invocation
                  << " probe_local_complete=" << match.probe_local_complete << " matches=" << match.matches
                  << " code=" << static_cast<unsigned>(match.code) << " event_index=" << match.event_index
                  << " event_scope_available=" << match.event_scope_available
                  << " pid_attribution=0 strict_verdict_changed=0\n";
}

void PrintExperimentReport(const cng::p0::diagnostic::ExperimentReport& report) {
    std::cout << "A750P0_DIAGNOSTIC_V4_PRIMARY=" << static_cast<unsigned>(report.primary)
              << " CLEANUP_FLAGS=" << report.cleanup_failures
              << " observation_safety_flags=" << report.observation_safety_failures
              << " active_attempted=" << report.active_attempted
              << " final_observer_attempted=" << report.final_observer_attempted
              << " recovery_admissible=" << report.recovery_admissible
              << " active_elapsed_verified=" << report.active_elapsed_verified << '\n';
    for (std::size_t p = 0; p < report.phases.size(); ++p) {
        const auto& phase = report.phases[p];
        std::cout << "A750P0_DIAGNOSTIC_V4_PHASE=" << p << " count=" << phase.count
                  << " completed=" << phase.completed
                  << " observations_complete=" << phase.observations_complete
                  << " worker_error=" << phase.worker_error << " supervisor_error=" << phase.supervisor_error
                  << " cleanup_error=" << phase.cleanup_error << " close_attempted=" << phase.close_attempted
                  << " close_completed=" << phase.close_completed
                  << " close_error=" << phase.close_error << " transaction_abort_error=" << phase.transaction_abort.error
                  << " primary=" << phase.primary_label.data() << " observation_stop_label_hex=";
        constexpr char digits[] = "0123456789ABCDEF";
        for (const char ch : phase.observation_stop_label) {
            if (!ch) break;
            const auto value = static_cast<unsigned char>(ch);
            std::cout << digits[value >> 4] << digits[value & 15];
        }
        std::cout << '\n';
        for (std::size_t i = 0; i < phase.filter_ids.size(); ++i)
            std::cout << "A750P0_DIAGNOSTIC_V4_FILTER_ID phase=" << p << " index=" << i
                      << " id=" << phase.filter_ids[i] << '\n';
        for (std::size_t i = 0; i < phase.count && i < phase.records.size(); ++i) {
            cng::p0::diagnostic::WriteProbeRecord(std::cout, static_cast<std::uint32_t>(p), phase.records[i]);
        }
    }
    PrintRecoveryEvidence("initial", report.initial_absence);
    PrintRecoveryEvidence("final", report.final_absence);
    for (std::size_t p = 0; p < report.phases.size(); ++p)
        PrintProcessEvidence(p == 0 ? "baseline" : p == 1 ? "active" : "recovered", report.phases[p].process);
    std::cout              << "A750P0_DIAGNOSTIC_V4_BEHAVIOR_MATRIX_MATCHED=" << report.behavior_matrix_matched << '\n'
              << "A750P0_DIAGNOSTIC_V4_LISTENER_CHECKS_PASSED=" << report.listener_checks_passed << '\n'
              << "A750P0_DIAGNOSTIC_V4_ACTIVE_TO_ABSENCE_MS=" << report.active_to_absence_ms << '\n'
              << "A750P0_DIAGNOSTIC_V4_ATTRIBUTION_PROVED=False\n"
              << "A750P0_DIAGNOSTIC_V4_LISTENER_IDENTITY_PROVED=False\n"
              << "A750P0_DIAGNOSTIC_V4_HARD_DEADLINE_PROVED=False\n"
              << "A750P0_DIAGNOSTIC_V4_PRODUCTION_AUTHORIZED=False\n";
}
#endif // CNG_ENABLE_LAB_APPLY
} // namespace

int wmain(int argc, wchar_t** argv) {
#if defined(CNG_ENABLE_LAB_APPLY)
    try {
        int internalExit = 0;
        if (argc > 1 && wcscmp(argv[1], kDiagnosticListenerRole) == 0) {
            RequireHyperVGuest();
            RequireNoLiveNetworkAdapters();
            if (DiagnosticListenerSession::Dispatch(argc, argv, kV4Settings.executable_name, internalExit))
                return internalExit;
        }
        if (cng::p0::native::Dispatch<V4Payload>(argc, argv, kV4Settings, V4Worker, internalExit))
            return internalExit;
    } catch (const std::exception& error) {
        std::cerr << "A750P0_DIAGNOSTIC_V4_INTERNAL_ROLE_ABORT: " << error.what() << '\n';
        return 12;
    }
#endif
    if (argc != 1 && !(argc == 2 && wcscmp(argv[1], L"--lab-apply") == 0)) {
        std::wcerr << L"INVALID_ARGUMENT: use no arguments for dry-run; --lab-apply is VM-only.\n";
        return 2;
    }
    if (argc == 1) {
        std::wcout << L"CNG WFP A750 P0 INDEPENDENT DIAGNOSTIC V4 - DRY RUN\n"
                   << L"No WFP API writes performed.\n"
                   << L"Target: exact separately reviewed Guest diagnostic binding\n"
                   << L"Diagnostic loopback matrix only; exact Guest bindings are required:\n"
                   << L"  IPv4 address != 127.0.0.1 -> BLOCK\n"
                   << L"  IPv4 port != 7898 -> BLOCK\n"
                   << L"  IPv4 protocol != TCP -> BLOCK\n"
                   << L"  IPv6 any -> BLOCK\n";
#if defined(CNG_ENABLE_LAB_APPLY)
        std::wcout << L"Build mode: DIAGNOSTIC WRITER; no production/deadline/attribution proof.\n";
#else
        std::wcout << L"Build mode: READ_ONLY (no WFP write path compiled).\n";
#endif
        return 0;
    }
#if !defined(CNG_ENABLE_LAB_APPLY)
    std::wcerr << L"APPLY_DISABLED_IN_BUILD: no WFP write path exists.\n";
    return 2;
#else
    try {
        std::cout << "A750P0_DIAGNOSTIC_V4_MODE=COMPLETE_VALID_OBSERVATIONS_STRICT_VERDICTS\n";
        const auto diagnosticStarted=GetTickCount64();
        auto backend = std::make_unique<V4Backend>();
        const auto report = std::unique_ptr<cng::p0::diagnostic::ExperimentReport>(
            new cng::p0::diagnostic::ExperimentReport(cng::p0::diagnostic::RunThreePhaseObservations(*backend)));
        auto cleanup = backend->StopListeners();
        // This runs after normal OR failed behavior/cleanup, independently of
        // Probe AppId availability. All TCP states remain part of release.
        const auto endpointAfter = std::unique_ptr<EndpointCapture>(
            new EndpointCapture(backend->ObserveEndpointSnapshot()));
        cleanup.endpoints_released = endpointAfter->Released();
        // Existing-event observation occurs after recovery/cleanup; it cannot
        // consume or postpone the active-to-absence safety budget.
        const auto events = std::unique_ptr<cng::p0::diagnostic::DetailedEventObservation>(
            new cng::p0::diagnostic::DetailedEventObservation(backend->ObserveEvents(report->phases[1])));
        const auto correlation = cng::p0::CorrelateBlockedTargetDrops(report->phases[1], events->common);
        PrintExperimentReport(*report);
        PrintProbeCleanupEvidence(*report, backend->ProbeCleanup());
        PrintEndpointEvidence("listener_ready", backend->ListenerReadySnapshot());
        PrintEndpointEvidence("listener_stopped", *endpointAfter);
        PrintEventEvidence(events->common, correlation);
        PrintLocalEventEvidence(*events, cng::p0::diagnostic::CorrelateObservedLocalTuples(report->phases[1],*events));
        backend->PrintUdpListenerEvidence(std::cout);
        std::cout << "A750P0_DIAGNOSTIC_V4_LISTENER_CLEANUP attempted=" << cleanup.attempted
                  << " no_child_created=" << cleanup.no_child_created
                  << " stopped=" << cleanup.process_stopped << " job_empty=" << cleanup.job_empty
                  << " endpoints_released=" << cleanup.endpoints_released << " forced=" << cleanup.forced_termination
                  << " exit=" << cleanup.exit_code << " signal_error=" << cleanup.signal_error
                  << " terminate_error=" << cleanup.terminate_error << " wait_error=" << cleanup.wait_error
                  << " job_error=" << cleanup.job_error << " close_error=" << cleanup.close_error
                  << " service_error=" << cleanup.service_error << " socket_close_error=" << cleanup.socket_close_error
                  << " winsock_cleanup_error=" << cleanup.winsock_cleanup_error
                  << " endpoint_query_error=" << cleanup.endpoint_query_error
                  << " parent_endpoint_query_attempted=0"
                  << " release_source=SUPERVISED_ALL_STATE_SNAPSHOT"
                  << " endpoint_snapshot_complete=" << endpointAfter->Complete() << '\n';
        // Existing-event capture precedes the optional read-only wait. The
        // original immediate endpoint verdict above is never overwritten.
        const auto beforeDrain=GetTickCount64();
        if(beforeDrain>=diagnosticStarted && beforeDrain-diagnosticStarted<=20000) {
            EndpointDrainBackend drainBackend{*backend};
            const auto drain=cng::p0::endpoint_drain::Run(drainBackend,
                DrainStopEvidence(cleanup,*endpointAfter),DrainObservation(*endpointAfter));
            PrintEndpointDrain(*drain);
        } else std::cout << "A750P0_DIAGNOSTIC_V4_ENDPOINT_DRAIN attempted=0 reason=OUTER_EXECUTION_HEADROOM observed_empty=0 immediate_verdict_changed=0\n";
        if (!cleanup.Succeeded()) return 2;
        // Behavioral consistency alone is inconclusive until independent
        // filter attribution and listener identity are reviewed and observed.
        return report->behavior_matrix_matched ? 3 : 2;
    } catch (const std::exception& e) {
        std::cerr << "CNG_LAB_ABORT: " << e.what() << "\n";
        return 2;
    }
#endif
}
