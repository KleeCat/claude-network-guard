// A.7.50 P0 corrected-candidate draft derived from immutable FIX11.
// V3 source-only integration: shared process supervision, full matrix, and independent recovery.
// Writer remains deliberately compile-blocked; only shared WFP-free components are runtime-tested.
// SOURCE-ONLY REVIEW DRAFT. WRITER MODE NOT READY, NOT COMPILED, NOT RUN.
// The default read-only configuration was compile-only checked; no binary was linked or run.
// Writer builds remain compile-blocked pending integration compilation/review,
// independent attribution, listener identity, timing evidence, and authorization.
// Shared mechanism tests do not prove real WFP runtime protection.
// No persistent WFP objects, no global filters, no firewall-profile changes.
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
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include "../a750p0_experiment.hpp"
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
#if defined(CNG_ENABLE_LAB_APPLY)
#error CNG_A750P0_WRITER_NOT_READY: V3 integration is not writer-compiled, runtime-reviewed, or authorized; hard deadline and attribution remain unproved.
#endif

namespace {
#if defined(CNG_ENABLE_LAB_APPLY)
constexpr wchar_t kConfirm[] = L"A750 P0 DRAFT - NOT APPROVED - NO RUN";
constexpr wchar_t kVmEnv[] = L"CNG_VM_LAB";
constexpr wchar_t kVmValue[] = L"I_ACKNOWLEDGE_ISOLATED_VM";
constexpr UINT32 kDynamicSession = FWPM_SESSION_FLAG_DYNAMIC;
constexpr UINT8 kTcp = 6;
constexpr UINT16 kProxyPort = 7898;
constexpr UINT32 kLoopbackV4 = 0x7F000001; // IPv4 host order: 127.0.0.1.
constexpr DWORD kProbeTimeoutMs = 8000;
constexpr ULONGLONG kMaxActiveMs = 60000;
constexpr char kExpectedTargetProbeSha256[] =
    "9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF";
constexpr char kExpectedNonTargetProbeSha256[] =
    "E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE";
constexpr char kExpectedTargetAppIdSha256[] =
    "B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802";
constexpr char kExpectedNonTargetAppIdSha256[] =
    "8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2";
constexpr UINT32 kExpectedTargetAppIdBytes = 184;
constexpr UINT32 kExpectedNonTargetAppIdBytes = 196;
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
    return LocalAppDataBase() + L"\\CNG-A750-ReadOnlyBuild\\CNG-LabProbe.exe";
}
std::wstring NonTargetExePath() {
    return LocalAppDataBase() + L"\\CNG-A750L-NonTarget-L1\\CNG-NonTargetProbe.exe";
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

// Pin the only subprocess to the exact known loopback-only CNG-LabProbe.exe.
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
    if (pos == std::wstring::npos || path.substr(pos + 1) != L"CNG-LabProbe.exe" ||
        nonPos == std::wstring::npos || nonTargetPath.substr(nonPos + 1) != L"CNG-NonTargetProbe.exe" ||
        path == nonTargetPath)
        throw std::runtime_error("LAB_ONLY: unexpected or non-distinct pinned probe paths");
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
// Run only the exact hash-pinned CNG-LabProbe.exe. Capture output in a private
// pipe and reject child processes that hang for more than eight seconds.
struct ProbeResult {
    DWORD exitCode = 0xFFFFFFFF;
    DWORD processId = 0;
    ULONGLONG processCreated = 0, startedUtc = 0, finishedUtc = 0;
    std::string output;
};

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
    // V3 observes the still-open probe Job empty before close, in addition to
    // waiting on the exact direct child. Outer supervisor containment remains.
    stop.ConfirmExitOnce();
}

bool PinnedCleanupHasErrors(const ScopedPinnedProbeTerminator& stop,
                           const ScopedPinnedJob& job) noexcept {
    return !stop.exitConfirmed || !job.closeSucceeded ||
           (job.jobPresent && !job.treeEmpty) || job.treeStopError || job.treeQueryError ||
           stop.terminateError != ERROR_SUCCESS || stop.waitError != ERROR_SUCCESS;
}

std::string DescribePinnedCleanup(const ScopedPinnedProbeTerminator& stop,
                                 const ScopedPinnedJob& job) {
    std::ostringstream out;
    const bool confirmed = stop.exitConfirmed && job.closeSucceeded;
    out << (confirmed ? "LAB_DIRECT_EXIT_CONFIRMED_JOB_CLOSE_REQUESTED_WITH_API_ERRORS" : "LAB_CLEANUP_UNCONFIRMED");
    if (stop.terminateError != ERROR_SUCCESS)
        out << " TERMINATE_REQUEST_FAILED_0x" << std::hex << std::uppercase << stop.terminateError;
    if (stop.waitError != ERROR_SUCCESS)
        out << " DIRECT_WAIT_FAILED_0x" << std::hex << std::uppercase << stop.waitError;
    if (!stop.processPresent)
        out << " DIRECT_CHILD_NOT_CREATED";
    else if (stop.exitConfirmed)
        out << " DIRECT_EXIT_CONFIRMED";
    else
        out << " LAB_PINNED_PROBE_TERMINATION_UNCONFIRMED wait=0x"
            << std::hex << std::uppercase << stop.waitResult;
    if (!job.closeSucceeded)
        out << " JOB_CLOSE_UNCONFIRMED_0x" << std::hex << std::uppercase << job.closeError;
    else if (job.jobPresent)
        out << " JOB_CLOSE_REQUESTED_KILL_ON_CLOSE";
    else
        out << " JOB_NOT_CREATED";
    out << " JOB_TREE_EMPTY=" << job.treeEmpty
        << " JOB_TREE_STOP_ERROR=" << job.treeStopError
        << " JOB_TREE_QUERY_ERROR=" << job.treeQueryError;
    return out.str();
}

ProbeResult RunPinnedProbe(const std::wstring& path, const wchar_t* arguments, DWORD timeoutMs,
                           const cng::p0::native::WorkerContext& context) {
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
    ProbeResult result;
    try {
        scopedJob.Initialize();
        if (!CreateProcessW(path.c_str(), commandLine.data(), nullptr, nullptr,
                            TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS,
                            nullptr, nullptr, &startup.StartupInfo, &processInfo))
            throw std::runtime_error(WfpError("CreateProcessW suspended pinned probe", GetLastError()));
        child.reset(processInfo.hProcess);
        thread.reset(processInfo.hThread);
        stopOnlyThisProbe.process = child.handle;
        result.processId = GetProcessId(child.handle);
        result.processCreated = cng::p0::native::Created(child.handle);
        if (result.processId != processInfo.dwProcessId || !result.processCreated)
            throw std::runtime_error("A750P0_PROBE_CREATION_IDENTITY_MISMATCH");
        // On assignment/resume failure, the child has never run. The scoped
        // terminator first kills that precise child; closing Job also applies.
        if (!AssignProcessToJobObject(scopedJob.handle, child.handle))
            throw std::runtime_error(WfpError("AssignProcessToJobObject pinned probe", GetLastError()));
        context.RequireAlive();
        result.startedUtc = UtcFileTimeNow();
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
                        if (result.output.size() + count > 16384)
                            throw std::runtime_error("LAB_ONLY: probe output exceeded safety cap");
                        result.output.append(buffer, buffer + count);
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
        // FIX11: post-I/O completion gate; NOT an absolute wall-clock timeout.
        // A synchronous PeekNamedPipe/ReadFile may outlast the earlier loop check.
        // Refuse a late success after the pipe and child both became ready.
        if (GetTickCount64() - started >= timeoutMs)
            throw std::runtime_error(
                "LAB_ONLY: pinned probe deadline exceeded after pipe I/O; scoped cleanup required");
        if (!GetExitCodeProcess(child.handle, &result.exitCode))
            throw std::runtime_error(WfpError("GetExitCodeProcess", GetLastError()));
    } catch (const std::exception& primary) {
        FinalizePinnedProbe(stopOnlyThisProbe, scopedJob);
        if (PinnedCleanupHasErrors(stopOnlyThisProbe, scopedJob))
            std::throw_with_nested(std::runtime_error(
                std::string(primary.what()) + "; " +
                DescribePinnedCleanup(stopOnlyThisProbe, scopedJob)));
        throw;
    } catch (...) {
        FinalizePinnedProbe(stopOnlyThisProbe, scopedJob);
        if (PinnedCleanupHasErrors(stopOnlyThisProbe, scopedJob))
            std::throw_with_nested(std::runtime_error(
                std::string("LAB_ONLY: non-standard probe exception; ") +
                DescribePinnedCleanup(stopOnlyThisProbe, scopedJob)));
        throw;
    }
    // Cleanup is an explicit return gate, not an unobserved destructor side effect.
    FinalizePinnedProbe(stopOnlyThisProbe, scopedJob);
    if (PinnedCleanupHasErrors(stopOnlyThisProbe, scopedJob))
        throw std::runtime_error(std::string("LAB_ONLY: probe completed but cleanup failed; ") +
                                 DescribePinnedCleanup(stopOnlyThisProbe, scopedJob));
    context.RequireAlive();
    if (GetTickCount64() - started >= timeoutMs)
        throw std::runtime_error("A750P0_PROBE_AND_CLEANUP_BUDGET_EXCEEDED");
    result.finishedUtc = UtcFileTimeNow();
    return result;
}

void InstallTemporaryFilters(Session& s, const std::wstring& path, const std::wstring& nonTargetPath,
                             cng::p0::PhaseExecution& report,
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

// All child roles use the same fixed image and source-reviewed shared protocol.
constexpr cng::p0::native::Settings kV3Settings{
    L"CNG-A750P0-Candidate-V3.exe", 50000, 10000};
struct V3Payload {
    DWORD action = 0; // 0 baseline, 1 active, 2 recovered, 3 recovery, 4 existing events.
    cng::p0::PhaseExecution phase{};
    cng::p0::listener::ListenerIdentity listener{};
    cng::p0::RecoveryReport recovery{};
    cng::p0::EventWindow event_window{};
    cng::p0::EventObservation events{};
    LONG completed = 0;
};

void RecordPrimary(cng::p0::PhaseExecution& report, const char* text) noexcept {
    if (report.primary_label[0]) return;
    std::size_t i = 0;
    for (; i + 1 < report.primary_label.size() && text[i]; ++i)
        report.primary_label[i] = text[i];
    report.primary_label[i] = '\0';
}

void RunWorkerMatrix(cng::p0::Phase phase, const std::wstring& target,
                     const std::wstring& nonTarget, cng::p0::PhaseExecution& report,
                     const cng::p0::native::WorkerContext& context,
                     const cng::p0::listener::ListenerIdentity& listener) {
    const std::size_t offset = static_cast<std::size_t>(phase) * 10;
    if (offset >= cng::p0::kPlan.size())
        throw std::runtime_error("A750P0_INVALID_FIXED_PHASE");
    for (std::size_t i = 0; i < 10; ++i) {
        context.RequireAlive();
        RequireNoLiveNetworkAdapters();
        cng::p0::listener::VerifyOwnedListener(listener, kV3Settings.executable_name);
        const auto& planned = cng::p0::kPlan[offset + i];
        const DWORD budget = cng::p0::ProbeBudget(context.started, GetTickCount64());
        if (!budget) throw std::runtime_error("A750P0_NO_PROBE_BUDGET_AFTER_CLEANUP_RESERVE");
        const auto& path = planned.identity == cng::p0::Identity::Target ? target : nonTarget;
        const auto observed = RunPinnedProbe(path, cng::p0::ProbeArguments(planned), budget, context);
        auto& row = report.records[i];
        if (observed.output.empty() || observed.output.size() > row.output.size())
            throw std::runtime_error("A750P0_PROBE_OUTPUT_EXCEEDS_STRICT_SCHEMA");
        row.invocation = static_cast<std::uint32_t>(offset + i);
        row.exit_code = observed.exitCode;
        row.process_id = observed.processId;
        row.process_created = observed.processCreated;
        row.started_utc = observed.startedUtc;
        row.finished_utc = observed.finishedUtc;
        row.output_size = static_cast<std::uint32_t>(observed.output.size());
        std::copy(observed.output.begin(), observed.output.end(), row.output.begin());
        report.count = static_cast<std::uint32_t>(i + 1);
        const auto decision = cng::p0::EvaluateProbe(planned, observed.exitCode, observed.output);
        if (!decision.matched)
            throw std::runtime_error(std::string("A750P0_FIRST_CASE_MISMATCH:") + decision.reason);
        cng::p0::listener::VerifyOwnedListener(listener, kV3Settings.executable_name);
        RequireNoLiveNetworkAdapters();
        context.RequireAlive();
    }
}

int V3Worker(V3Payload& payload, const cng::p0::native::WorkerContext& context) {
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
        payload.events = cng::p0::events::ObserveExistingEvents(target.c_str(),
            payload.event_window.start, payload.event_window.end);
        InterlockedExchange(&payload.completed, 1);
        return payload.events.Complete() ? 0 : 43;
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
        cng::p0::listener::VerifyOwnedListener(payload.listener, kV3Settings.executable_name);
        context.RequireAlive();
        if (report.phase == cng::p0::Phase::Active)
            InstallTemporaryFilters(session, path, nonTarget, report, context);
        RunWorkerMatrix(report.phase, path, nonTarget, report, context, payload.listener);
        report.completed = true;
    } catch (const std::exception& primary) {
        RecordPrimary(report, primary.what());
    } catch (...) {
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

class V3Backend {
    std::wstring target = LabExePath(), nonTarget = NonTargetExePath();
    ScopedHandle targetPinned, nonTargetPinned;
    ULONGLONG activeStarted = 0;
    cng::p0::listener::ListenerSession listeners{kV3Settings.executable_name};
public:
    void Preflight() {
        VerifyLabOnlyPreconditions(target, nonTarget, targetPinned, nonTargetPinned);
        listeners.Start();
    }
    void VerifyListeners() const { listeners.Verify(); }
    cng::p0::listener::ListenerStopReport StopListeners() noexcept { return listeners.Stop(); }
    cng::p0::PhaseExecution RunPhase(cng::p0::Phase phase) {
        V3Payload initial; initial.action = static_cast<DWORD>(phase);
        initial.listener = listeners.Identity();
        if (phase == cng::p0::Phase::Active) activeStarted = GetTickCount64();
        const auto observed = cng::p0::native::Run(kV3Settings, initial);
        const bool expectedControlExit =
            (observed.outcome == cng::p0::native::Outcome::Completed &&
             observed.worker_exit == 0 && observed.supervisor_exit == 0) ||
            (observed.outcome == cng::p0::native::Outcome::WorkerError &&
             observed.worker_exit == 42 && observed.supervisor_exit == 33);
        return cng::p0::BindPhaseEvidence(phase, observed, expectedControlExit);
    }
    cng::p0::RecoveryReport ObserveRecovery() {
        V3Payload initial; initial.action = 3;
        auto budget = kV3Settings;
        budget.execution_ms = 5000;
        budget.cleanup_ms = 1000;
        if (activeStarted) {
            const DWORD remaining = cng::p0::native::Remaining(activeStarted, static_cast<DWORD>(kMaxActiveMs));
            // Still attempt independent recovery if the activity bound was
            // already missed; RunThreePhases will retain the deadline failure.
            budget.execution_ms = remaining > 2000 ?
                (std::min)(static_cast<DWORD>(5000), remaining - static_cast<DWORD>(1000)) : 1000;
        }
        const auto observed = cng::p0::native::Run(budget, initial);
        const bool expectedControlExit =
            (observed.outcome == cng::p0::native::Outcome::Completed &&
             observed.worker_exit == 0 && observed.supervisor_exit == 0) ||
            (observed.outcome == cng::p0::native::Outcome::WorkerError &&
             observed.worker_exit == 40 && observed.supervisor_exit == 33);
        return cng::p0::BindRecoveryEvidence(observed, expectedControlExit);
    }
    cng::p0::EventObservation ObserveEvents(const cng::p0::PhaseExecution& active) noexcept {
        cng::p0::EventObservation report;
        V3Payload initial; initial.action = 4;
        initial.event_window = cng::p0::ActiveEventWindow(active);
        if (!initial.event_window.valid) return report;
        try {
            auto budget = kV3Settings; budget.execution_ms = 5000; budget.cleanup_ms = 1000;
            const auto observed = cng::p0::native::Run(budget, initial);
            if (observed.payload_stable) report = observed.payload.events;
            const bool expectedExit =
                (observed.outcome == cng::p0::native::Outcome::Completed &&
                 observed.worker_exit == 0 && observed.supervisor_exit == 0) ||
                (observed.outcome == cng::p0::native::Outcome::WorkerError &&
                 observed.worker_exit == 43 && observed.supervisor_exit == 33);
            report.process = cng::p0::BindProcessEvidence(observed,
                observed.payload_stable && observed.payload.completed != 0, expectedExit);
        } catch (const cng::p0::native::Error& error) {
            report.process.attempted = true;
            report.process.error = error.code ? error.code : ERROR_INVALID_DATA;
        } catch (...) {
            report.process.attempted = true; report.process.error = ERROR_UNHANDLED_EXCEPTION;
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

void PrintProcessEvidence(const char* name, const cng::p0::ProcessEvidence& process) {
    std::cout << "A750P0_V3_PROCESS=" << name << " attempted=" << process.attempted
              << " payload_stable=" << process.payload_stable << " completed=" << process.completed
              << " stopped=" << process.worker_stopped << " job_empty=" << process.job_empty
              << " expected_exit=" << process.expected_exit << " outcome=" << process.outcome
              << " worker_exit=" << process.worker_exit << " supervisor_exit=" << process.supervisor_exit
              << " error=" << process.error << " worker_error=" << process.worker_error
              << " supervisor_error=" << process.supervisor_error << " cleanup_error=" << process.cleanup_error << '\n';
}
void PrintRecoveryEvidence(const char* name, const cng::p0::RecoveryReport& report) {
    PrintProcessEvidence(name, report.process);
    for (std::size_t i = 0; i < report.keys.size(); ++i) {
        const auto& key = report.keys[i];
        std::cout << "A750P0_V3_RECOVERY=" << name << " key=" << i << " attempted=" << key.query.attempted
                  << " state=" << static_cast<unsigned>(key.state) << " error=" << key.query.error
                  << " result_returned=" << key.result_returned << '\n';
    }
    const cng::p0::ApiStatus statuses[] = {report.engine_open, report.snapshot_begin, report.snapshot_end, report.engine_close};
    const char* names[] = {"engine_open", "snapshot_begin", "snapshot_end", "engine_close"};
    for (std::size_t i = 0; i < 4; ++i)
        std::cout << "A750P0_V3_RECOVERY=" << name << " api=" << names[i]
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
    std::cout << "A750P0_V3_EVENT_OBSERVATION count=" << report.count
              << " complete=" << report.Complete() << " truncated=" << report.truncated
              << " timed_out=" << report.timed_out << " malformed=" << report.malformed
              << " collection_enabled=" << report.collection_enabled << " keyword_mask=" << report.keyword_mask
              << " options_typed=" << report.options_typed << " options_unchanged=" << report.options_unchanged
              << " window_start=" << report.window_start << " window_end=" << report.window_end << '\n';
    std::cout << "A750P0_V3_EVENT_TARGET_APPID bytes=" << report.target_app_id.size << " hex=";
    PrintEventAppId(report.target_app_id); std::cout << '\n';
    for (std::size_t i = 0; i < report.count && i < report.records.size(); ++i) {
        const auto& event = report.records[i];
        std::cout << "A750P0_V3_EVENT_RECORD index=" << i << " type=" << event.raw_type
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
        std::cout << "A750P0_V3_EVENT_API=" << names[i] << " attempted=" << statuses[i]->attempted
                  << " error=" << statuses[i]->error << '\n';
    for (const auto& match : correlation.cases)
        std::cout << "A750P0_V3_EVENT_MATCH invocation=" << match.invocation << " matches=" << match.matches
                  << " code=" << static_cast<unsigned>(match.code) << " event_index=" << match.event_index << '\n';
    std::cout << "A750P0_V3_DROP_METADATA_MATCHED=" << correlation.metadata_matched << '\n'
              << "A750P0_V3_EVENT_PROCESS_IDENTITY_PROVED=False\n"
              << "A750P0_V3_COMPLETE_FILTER_COVERAGE=False\n";
}

void PrintExperimentReport(const cng::p0::ExperimentReport& report) {
    std::cout << "A750P0_V3_PRIMARY=" << static_cast<unsigned>(report.primary)
              << " CLEANUP_FLAGS=" << report.cleanup_failures << '\n';
    for (std::size_t p = 0; p < report.phases.size(); ++p) {
        const auto& phase = report.phases[p];
        std::cout << "A750P0_V3_PHASE=" << p << " count=" << phase.count
                  << " worker_error=" << phase.worker_error << " supervisor_error=" << phase.supervisor_error
                  << " cleanup_error=" << phase.cleanup_error << " close_attempted=" << phase.close_attempted
                  << " close_completed=" << phase.close_completed
                  << " close_error=" << phase.close_error << " transaction_abort_error=" << phase.transaction_abort.error
                  << " primary=" << phase.primary_label.data() << '\n';
        for (std::size_t i = 0; i < phase.filter_ids.size(); ++i)
            std::cout << "A750P0_V3_FILTER_ID phase=" << p << " index=" << i
                      << " id=" << phase.filter_ids[i] << '\n';
        for (std::size_t i = 0; i < phase.count && i < phase.records.size(); ++i) {
            const auto& probe = phase.records[i];
            std::cout << "A750P0_V3_PROBE phase=" << p << " invocation=" << probe.invocation
                      << " pid=" << probe.process_id << " creation_filetime=" << probe.process_created
                      << " started_filetime=" << probe.started_utc << " finished_filetime=" << probe.finished_utc
                      << " exit=" << probe.exit_code << " output_bytes=" << probe.output_size << '\n';
        }
    }
    PrintRecoveryEvidence("initial", report.initial_absence);
    PrintRecoveryEvidence("final", report.final_absence);
    for (std::size_t p = 0; p < report.phases.size(); ++p)
        PrintProcessEvidence(p == 0 ? "baseline" : p == 1 ? "active" : "recovered", report.phases[p].process);
    std::cout              << "A750P0_V3_BEHAVIOR_MATRIX_MATCHED=" << report.behavior_matrix_matched << '\n'
              << "A750P0_V3_LISTENER_CHECKS_PASSED=" << report.listener_checks_passed << '\n'
              << "A750P0_V3_ACTIVE_TO_ABSENCE_MS=" << report.active_to_absence_ms << '\n'
              << "A750P0_V3_ATTRIBUTION_PROVED=False\n"
              << "A750P0_V3_LISTENER_IDENTITY_PROVED=False\n"
              << "A750P0_V3_HARD_DEADLINE_PROVED=False\n"
              << "A750P0_V3_PRODUCTION_AUTHORIZED=False\n";
}
#endif // CNG_ENABLE_LAB_APPLY
} // namespace

int wmain(int argc, wchar_t** argv) {
#if defined(CNG_ENABLE_LAB_APPLY)
    try {
        int internalExit = 0;
        if (argc > 1 && wcscmp(argv[1], L"--p0-listener") == 0) {
            RequireHyperVGuest();
            RequireNoLiveNetworkAdapters();
            if (cng::p0::listener::ListenerSession::Dispatch(argc, argv, kV3Settings.executable_name, internalExit))
                return internalExit;
        }
        if (cng::p0::native::Dispatch<V3Payload>(argc, argv, kV3Settings, V3Worker, internalExit))
            return internalExit;
    } catch (const std::exception& error) {
        std::cerr << "A750P0_V3_INTERNAL_ROLE_ABORT: " << error.what() << '\n';
        return 12;
    }
#endif
    if (argc != 1 && !(argc == 2 && wcscmp(argv[1], L"--lab-apply") == 0)) {
        std::wcerr << L"INVALID_ARGUMENT: use no arguments for dry-run; --lab-apply is VM-only.\n";
        return 2;
    }
    if (argc == 1) {
        std::wcout << L"CNG WFP A750 P0 V3 INTEGRATED CANDIDATE - NOT READY - DRY RUN\n"
                   << L"No WFP API writes performed.\n"
                   << L"Target: %LOCALAPPDATA%\\CNG-A750-ReadOnlyBuild\\CNG-LabProbe.exe\n"
                   << L"Planned loopback matrix only; source is not ready or authorized to run:\n"
                   << L"  IPv4 address != 127.0.0.1 -> BLOCK\n"
                   << L"  IPv4 port != 7898 -> BLOCK\n"
                   << L"  IPv4 protocol != TCP -> BLOCK\n"
                   << L"  IPv6 any -> BLOCK\n";
#if defined(CNG_ENABLE_LAB_APPLY)
        std::wcout << L"Build mode: WRITER BLOCKED; V3 integration/runtime/attribution review pending.\n";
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
        V3Backend backend;
        const auto report = cng::p0::RunThreePhases(backend);
        const auto cleanup = backend.StopListeners();
        // Existing-event observation occurs after recovery/cleanup; it cannot
        // consume or postpone the active-to-absence safety budget.
        const auto events = backend.ObserveEvents(report.phases[1]);
        const auto correlation = cng::p0::CorrelateBlockedTargetDrops(report.phases[1], events);
        PrintExperimentReport(report);
        PrintEventEvidence(events, correlation);
        std::cout << "A750P0_V3_LISTENER_CLEANUP attempted=" << cleanup.attempted
                  << " no_child_created=" << cleanup.no_child_created
                  << " stopped=" << cleanup.process_stopped << " job_empty=" << cleanup.job_empty
                  << " endpoints_released=" << cleanup.endpoints_released << " forced=" << cleanup.forced_termination
                  << " exit=" << cleanup.exit_code << " signal_error=" << cleanup.signal_error
                  << " terminate_error=" << cleanup.terminate_error << " wait_error=" << cleanup.wait_error
                  << " job_error=" << cleanup.job_error << " close_error=" << cleanup.close_error
                  << " service_error=" << cleanup.service_error << " socket_close_error=" << cleanup.socket_close_error
                  << " winsock_cleanup_error=" << cleanup.winsock_cleanup_error
                  << " endpoint_query_error=" << cleanup.endpoint_query_error << '\n';
        if (!cleanup.Succeeded()) return 2;
        // Behavioral consistency alone is inconclusive until independent
        // filter attribution and listener identity are reviewed and observed.
        return report.behavior_matrix_matched ? 3 : 2;
    } catch (const std::exception& e) {
        std::cerr << "CNG_LAB_ABORT: " << e.what() << "\n";
        return 2;
    }
#endif
}
