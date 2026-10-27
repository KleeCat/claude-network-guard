// Claude Network Guard v3.1.4 - FIX4 STRICT INDEXED-FLAG READBACK DIAGNOSTIC - SOURCE ONLY.
// Default build is read-only. The WFP writer exists only in an explicitly
// opt-in Windows/Hyper-V laboratory build. NOT production protection.
// No persistent WFP objects, no global filters, no firewall-profile changes.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>       // Must precede windows.h and iphlpapi.h.
#include <windows.h>
#include <iphlpapi.h>
#include <fwpmu.h>
#include <rpcdce.h>
#include <algorithm>
#include <cwchar>
#include <cwctype>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#pragma comment(lib, "Fwpuclnt.lib")
#pragma comment(lib, "Rpcrt4.lib")
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Iphlpapi.lib")

#if defined(CNG_ENABLE_LAB_APPLY) && !defined(CNG_ACK_LAB_BUILD)
#error CNG_ENABLE_LAB_APPLY requires the second explicit CNG_ACK_LAB_BUILD flag.
#endif

namespace {
#if defined(CNG_ENABLE_LAB_APPLY)
constexpr wchar_t kConfirm[] = L"LAB ONLY - NO CLAUDE";
constexpr wchar_t kVmEnv[] = L"CNG_VM_LAB";
constexpr wchar_t kVmValue[] = L"I_ACKNOWLEDGE_ISOLATED_VM";
constexpr UINT32 kDynamicSession = FWPM_SESSION_FLAG_DYNAMIC;
constexpr UINT8 kTcp = 6;
constexpr UINT16 kProxyPort = 7898;
constexpr UINT32 kLoopbackV4 = 0x7F000001; // IPv4 host order: 127.0.0.1.

std::string WfpError(const char* action, DWORD code) {
    std::ostringstream out;
    out << action << " failed (0x" << std::hex << std::uppercase << code << ")";
    return out.str();
}

struct Session {
    HANDLE engine = nullptr;
    FWP_BYTE_BLOB* appId = nullptr;
    Session() = default;
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    DWORD CloseEngine() {
        if (!engine) return ERROR_SUCCESS;
        const DWORD code = FwpmEngineClose0(engine);
        if (code == ERROR_SUCCESS) engine = nullptr;
        return code;
    }
    ~Session() {
        if (appId) FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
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
    explicit WfpTransaction(HANDLE value) : engine(value) {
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

std::wstring LabExePath() {
    wchar_t temp[MAX_PATH + 2]{};
    const DWORD n = GetTempPathW(MAX_PATH, temp);
    if (n == 0 || n >= MAX_PATH) throw std::runtime_error("GetTempPathW failed");
    std::wstring path(temp);
    if (path.empty() || path.compare(0, 2, L"\\\\") == 0)
        throw std::runtime_error("LAB_ONLY: UNC temp path not permitted");
    if (path.back() != L'\\') path += L'\\';
    return path + L"CNG-Lab\\CNG-LabProbe.exe";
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

void VerifyLabOnlyPreconditions(const std::wstring& path) {
    RequireHyperVGuest();
    wchar_t token[128]{};
    const DWORD n = GetEnvironmentVariableW(kVmEnv, token, 128);
    if (n == 0 || n >= 128 || wcscmp(token, kVmValue) != 0)
        throw std::runtime_error("LAB_ONLY: explicit environment acknowledgement missing");
    const std::size_t pos = path.find_last_of(L'\\');
    if (pos == std::wstring::npos || path.substr(pos + 1) != L"CNG-LabProbe.exe")
        throw std::runtime_error("LAB_ONLY: unexpected probe name");
    RequireOrdinaryFile(path.substr(0, pos), true);
    RequireOrdinaryFile(path, false);
    RequireNoLiveNetworkAdapters();
    std::wcout << L"LAB TARGET: " << path << L"\n";
    std::wcout << L"HOST must have verified CNG-WFP-Lab has NO connected virtual switch.\n";
    std::wcout << L"Type EXACTLY: " << kConfirm << L"\n> " << std::flush;
    std::wstring input;
    if (!std::getline(std::wcin, input) || input != kConfirm)
        throw std::runtime_error("LAB_ONLY: operator acknowledgement missing");
    RequireNoLiveNetworkAdapters();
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

UINT64 AddBlock(Session& s, const GUID& layer, const GUID& sublayer,
                const wchar_t* name, FWPM_FILTER_CONDITION0* conditions,
                UINT32 conditionCount) {
    FWPM_FILTER0 filter{};
    filter.displayData.name = const_cast<wchar_t*>(name);
    filter.displayData.description = const_cast<wchar_t*>(
        L"CNG isolated lab, temporary app-specific hard block");
    // Microsoft WFP: default FWP_ACTION_BLOCK is a hard block. Do NOT add
    // FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, which changes that behavior.
    filter.flags = 0;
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

// Diagnostics only: report every read-back field without relaxing a single check.
// Return false on a mismatch; the caller closes the dynamic session immediately.
bool CheckCommittedFilter(Session& s, UINT64 id, const GUID& layer,
                          const GUID& sublayer, UINT32 conditionCount) {
    FWPM_FILTER0* filter = nullptr;
    const DWORD code = FwpmFilterGetById0(s.engine, id, &filter);
    if (code != ERROR_SUCCESS || filter == nullptr)
        throw std::runtime_error(WfpError("FwpmFilterGetById0", code));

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
    const bool layerMatch = (IsEqualGUID(filter->layerKey, layer) != 0);
    const bool sublayerMatch = (IsEqualGUID(filter->subLayerKey, sublayer) != 0);
    const bool idMatch = (filter->filterId == id);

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
               << L" disabledFlag=" << ((flags & FWPM_FILTER_FLAG_DISABLED) != 0)
               << L" indexedFlag=" << ((flags & FWPM_FILTER_FLAG_INDEXED) != 0)
               << L"\n" << std::flush;

    const bool valid = flagsMatch && actionMatch && countMatch &&
        layerMatch && sublayerMatch && idMatch;
    FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
    return valid;
}

void ApplyTemporaryFilters(const std::wstring& path) {
    // Only called after all VM, path, adapter and interactive preconditions.
    Session s;
    FWPM_SESSION0 session{};
    session.flags = kDynamicSession;
    session.displayData.name = const_cast<wchar_t*>(L"CNG v3.1.4-LAB-FIX4-INDEXED-DIAG dynamic VM session");
    DWORD code = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &s.engine);
    if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmEngineOpen0", code));
    code = FwpmGetAppIdFromFileName0(path.c_str(), &s.appId);
    if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmGetAppIdFromFileName0", code));
    if (s.appId == nullptr) throw std::runtime_error("LAB_ONLY: WFP application ID was null");

    GUID sublayerKey{};
    const RPC_STATUS uuid = UuidCreate(&sublayerKey);
    if (uuid != RPC_S_OK && uuid != RPC_S_UUID_LOCAL_ONLY)
        throw std::runtime_error(WfpError("UuidCreate", static_cast<DWORD>(uuid)));

    UINT64 ids[4]{};
    {
        WfpTransaction txn(s.engine);
        FWPM_SUBLAYER0 sublayer{};
        sublayer.subLayerKey = sublayerKey;
        sublayer.displayData.name = const_cast<wchar_t*>(L"CNG ISOLATED LAB sublayer");
        sublayer.displayData.description = const_cast<wchar_t*>(L"Deleted on dynamic session close");
        sublayer.weight = 0x100; // Weight != proof of winning all classifications.
        code = FwpmSubLayerAdd0(s.engine, &sublayer, nullptr);
        if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmSubLayerAdd0", code));

        // Within a filter, conditions are ANDed. Four independent hard BLOCK
        // filters collectively restrict only the exact LabProbe App ID.
        FWPM_FILTER_CONDITION0 address[] = {AppIdentity(s.appId), NotV4ProxyAddress()};
        ids[0] = AddBlock(s, FWPM_LAYER_ALE_AUTH_CONNECT_V4, sublayerKey,
            L"LAB block non-loopback IPv4", address, 2);
        FWPM_FILTER_CONDITION0 port[] = {AppIdentity(s.appId), NotProxyPort()};
        ids[1] = AddBlock(s, FWPM_LAYER_ALE_AUTH_CONNECT_V4, sublayerKey,
            L"LAB block other IPv4 ports", port, 2);
        FWPM_FILTER_CONDITION0 protocol[] = {AppIdentity(s.appId), NotTcp()};
        ids[2] = AddBlock(s, FWPM_LAYER_ALE_AUTH_CONNECT_V4, sublayerKey,
            L"LAB block non-TCP IPv4", protocol, 2);
        FWPM_FILTER_CONDITION0 ipv6[] = {AppIdentity(s.appId)};
        ids[3] = AddBlock(s, FWPM_LAYER_ALE_AUTH_CONNECT_V6, sublayerKey,
            L"LAB block all IPv6", ipv6, 1);

        RequireNoLiveNetworkAdapters(); // Repeat immediately before commit.
        txn.Commit();
    }
    // Read back all four objects, then close immediately even on success.
    // No 120-second RuleActive window in this diagnostic-only build.
    bool valid = true;
    if (!CheckCommittedFilter(s, ids[0], FWPM_LAYER_ALE_AUTH_CONNECT_V4, sublayerKey, 2)) valid = false;
    if (!CheckCommittedFilter(s, ids[1], FWPM_LAYER_ALE_AUTH_CONNECT_V4, sublayerKey, 2)) valid = false;
    if (!CheckCommittedFilter(s, ids[2], FWPM_LAYER_ALE_AUTH_CONNECT_V4, sublayerKey, 2)) valid = false;
    if (!CheckCommittedFilter(s, ids[3], FWPM_LAYER_ALE_AUTH_CONNECT_V6, sublayerKey, 1)) valid = false;
    if (!valid) throw std::runtime_error("LAB_ONLY: committed filter metadata differs (see LAB_READBACK_META)");
    std::wcout << L"LAB_DIAGNOSTIC_READBACK_MATCHED=4\n" << std::flush;
    const DWORD closeStatus = s.CloseEngine();
    if (closeStatus != ERROR_SUCCESS)
        throw std::runtime_error(WfpError("FwpmEngineClose0", closeStatus));
    std::wcout << L"LAB_DYNAMIC_SESSION_CLOSED\n" << std::flush;
    std::wcout << L"LAB_DIAGNOSTIC_COMPLETE_NO_RULEACTIVE_TEST\n" << std::flush;
}
#endif // CNG_ENABLE_LAB_APPLY
} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc != 1 && !(argc == 2 && wcscmp(argv[1], L"--lab-apply") == 0)) {
        std::wcerr << L"INVALID_ARGUMENT: use no arguments for dry-run; --lab-apply is VM-only.\n";
        return 2;
    }
    if (argc == 1) {
        std::wcout << L"CNG WFP v3.1.4 FIX4 STRICT INDEXED-FLAG READBACK DIAGNOSTIC - DRY RUN\n"
                   << L"No WFP API writes performed.\n"
                   << L"Target: %TEMP%\\CNG-Lab\\CNG-LabProbe.exe (exact path)\n"
                   << L"Diagnostic-only 4 app-ID hard BLOCK rules in short-lived dynamic session:\n"
                   << L"  IPv4 address != 127.0.0.1 -> BLOCK\n"
                   << L"  IPv4 port != 7898 -> BLOCK\n"
                   << L"  IPv4 protocol != TCP -> BLOCK\n"
                   << L"  IPv6 any -> BLOCK\n";
#if defined(CNG_ENABLE_LAB_APPLY)
        std::wcout << L"Build mode: ISOLATED_VM_LAB_DIAGNOSTIC (closes immediately after readback).\n";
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
        const std::wstring path = LabExePath();
        VerifyLabOnlyPreconditions(path);
        ApplyTemporaryFilters(path);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "CNG_LAB_ABORT: " << e.what() << "\n";
        return 2;
    }
#endif
}
