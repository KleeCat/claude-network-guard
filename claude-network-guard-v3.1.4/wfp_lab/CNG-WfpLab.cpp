// Claude Network Guard v3.1.4 - LAB ONLY WFP prototype.
// Windows SDK + MSVC required. NOT validated on Windows; do not deploy on a live host.
// No Windows firewall profile changes, no persistent WFP objects, no global rules.
// Only CNG-LabProbe.exe under %TEMP%\CNG-Lab can ever be targeted.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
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

namespace {
#if defined(CNG_ENABLE_LAB_APPLY)
constexpr wchar_t kConfirm[] = L"LAB ONLY - NO CLAUDE";
constexpr wchar_t kVmEnv[] = L"CNG_VM_LAB";
constexpr wchar_t kVmValue[] = L"I_ACKNOWLEDGE_ISOLATED_VM";
constexpr UINT32 kDynamicSession = FWPM_SESSION_FLAG_DYNAMIC;
constexpr UINT8 kTcp = 6;
constexpr UINT16 kProxyPort = 7898;
constexpr UINT32 kLoopbackV4 = 0x7F000001;  // 127.0.0.1 in HOST byte order.

std::string WfpError(const char* action, DWORD code) {
    std::ostringstream out;
    out << action << " failed (WFP/Win32 status 0x"
        << std::hex << std::uppercase << code << ")";
    return out.str();
}

// Treat the four rules as an atomic laboratory policy. A failed add leaves no
// partially committed filters. The dynamic session also cleans up on exit.
// The default build does not compile the WFP write path at all.
// CNG_ENABLE_LAB_APPLY may only be set for a separate, never-linked API-check
// object or for deliberate lab-only mock tests. It is not set by the build script
// for the distributed executable.
struct WfpTransaction {
    HANDLE engine;
    bool active = false;
    explicit WfpTransaction(HANDLE value) : engine(value) {
        DWORD status = FwpmTransactionBegin0(engine, 0);
        if (status != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmTransactionBegin0", status));
        active = true;
    }
    void Commit() {
        DWORD status = FwpmTransactionCommit0(engine);
        if (status != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmTransactionCommit0", status));
        active = false;
    }
    ~WfpTransaction() { if (active) FwpmTransactionAbort0(engine); }
    WfpTransaction(const WfpTransaction&) = delete;
    WfpTransaction& operator=(const WfpTransaction&) = delete;
};

std::wstring LabExePath() {
    wchar_t buf[MAX_PATH + 2]{};
    DWORD n = GetTempPathW(MAX_PATH, buf);
    if (n == 0 || n >= MAX_PATH) throw std::runtime_error("GetTempPathW failed");
    std::wstring p(buf);
    if (p.back() != L'\\') p += L'\\';
    return p + L"CNG-Lab\\CNG-LabProbe.exe";
}

// Fail closed if Windows does not clearly self-identify as a VM. This is only
// a defense-in-depth check and is NOT proof of isolation from the host.
bool IsRecognizedVirtualMachine() {
    const wchar_t* valueNames[] = {L"SystemManufacturer", L"SystemProductName"};
    std::wstring identity;
    for (const auto* name : valueNames) {
        wchar_t data[512]{};
        DWORD bytes = sizeof(data);
        DWORD type = 0;
        auto status = RegGetValueW(HKEY_LOCAL_MACHINE,
            L"HARDWARE\\DESCRIPTION\\System\\BIOS", name,
            RRF_RT_REG_SZ, &type, data, &bytes);
        if (status == ERROR_SUCCESS) {
            identity += data;
            identity += L" ";
        }
    }
    std::transform(identity.begin(), identity.end(), identity.begin(),
        [](wchar_t ch) { return static_cast<wchar_t>(towlower(ch)); });
    const wchar_t* indicators[] = {
        L"virtual machine", L"vmware", L"virtualbox", L"qemu",
        L"kvm", L"parallels", L"bochs", L"xen"
    };
    for (const auto* needle : indicators) {
        if (identity.find(needle) != std::wstring::npos) return true;
    }
    return false;
}

// No target path is accepted from arguments. The intended executable MUST be
// exactly %TEMP%\CNG-Lab\CNG-LabProbe.exe; Claude or arbitrary EXEs cannot be supplied.
void VerifyLabOnlyPreconditions(const std::wstring& path) {
    if (!IsRecognizedVirtualMachine())
        throw std::runtime_error("Machine is not recognized as an isolated test VM");

    wchar_t env[128]{};
    DWORD n = GetEnvironmentVariableW(kVmEnv, env, 128);
    if (n == 0 || n >= 128 || wcscmp(env, kVmValue) != 0)
        throw std::runtime_error("Missing explicit isolated-VM acknowledgement");

    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY))
        throw std::runtime_error("CNG-LabProbe.exe absent at the exact lab path");

    std::wcout << L"LAB TARGET: " << path << L"\n";
    std::wcout << L"Type EXACTLY: " << kConfirm << L"\n> " << std::flush;
    std::wstring input;
    std::getline(std::wcin, input);
    if (input != kConfirm)
        throw std::runtime_error("Explicit operator acknowledgement missing");
}

struct Session {
    HANDLE engine = nullptr;
    FWP_BYTE_BLOB* appId = nullptr;
    ~Session() {
        if (appId) FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
        if (engine) FwpmEngineClose0(engine);  // Dynamic session deletes lab objects.
    }
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    Session() = default;
};

FWPM_FILTER_CONDITION0 AppIdentity(FWP_BYTE_BLOB* blob) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    c.conditionValue.byteBlob = blob;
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

void AddBlock(Session& session, const GUID& layer, const GUID& sublayer,
              const wchar_t* label, FWPM_FILTER_CONDITION0* conditions,
              UINT32 count) {
    FWPM_FILTER0 filter{};
    filter.displayData.name = const_cast<wchar_t*>(label);
    // Zero flags deliberately omit FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
    // keeping this BLOCK a hard block under WFP arbitration semantics.
    filter.flags = 0;
    filter.displayData.description = const_cast<wchar_t*>(L"CNG v3.1.4 lab-only dynamic filter; no persistent changes");
    filter.layerKey = layer;
    filter.subLayerKey = sublayer;
    filter.weight.type = FWP_EMPTY;  // Automatically assigned weight.
    filter.numFilterConditions = count;
    filter.filterCondition = conditions;
    filter.action.type = FWP_ACTION_BLOCK;
    DWORD code = FwpmFilterAdd0(session.engine, &filter, nullptr, nullptr);
    if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmFilterAdd0", code));
    std::wcout << L"Staged dynamic LAB filter (not yet committed): " << label << L"\n";
}

void ApplyTemporaryFilters() {
    Session s;
    FWPM_SESSION0 session{};
    session.flags = kDynamicSession;
    session.displayData.name = const_cast<wchar_t*>(L"CNG v3.1.4 isolated lab ephemeral session");
    DWORD code = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &s.engine);
    if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmEngineOpen0", code));

    std::wstring path = LabExePath();
    code = FwpmGetAppIdFromFileName0(path.c_str(), &s.appId);
    if (code != ERROR_SUCCESS || s.appId == nullptr)
        throw std::runtime_error(WfpError("FwpmGetAppIdFromFileName0", code));

    WfpTransaction txn(s.engine);

    GUID sublayerKey{};
    // In an isolated VM UuidCreate may return RPC_S_UUID_LOCAL_ONLY.
    // This still produces a UUID usable as a machine-local sublayer key.
    const RPC_STATUS uuidStatus = UuidCreate(&sublayerKey);
    if (uuidStatus != RPC_S_OK && uuidStatus != RPC_S_UUID_LOCAL_ONLY)
        throw std::runtime_error(WfpError("UuidCreate", static_cast<DWORD>(uuidStatus)));
    FWPM_SUBLAYER0 sublayer{};
    sublayer.subLayerKey = sublayerKey;
    sublayer.displayData.name = const_cast<wchar_t*>(L"CNG v3.1.4 ISOLATED LAB sublayer");
    sublayer.displayData.description = const_cast<wchar_t*>(L"Automatically removed at session end");
    sublayer.weight = 0x100; // Lab only; exact arbitration must be tested on Windows.
    code = FwpmSubLayerAdd0(s.engine, &sublayer, nullptr);
    if (code != ERROR_SUCCESS) throw std::runtime_error(WfpError("FwpmSubLayerAdd0", code));

    // WFP conditions within a single filter are ANDed. These 4 BLOCK filters
    // collectively allow only NEW TCP/IPv4 connections to 127.0.0.1:7898,
    // assuming no higher-priority conflicting policies. NO allow rules added.
    FWPM_FILTER_CONDITION0 otherAddr[] = {AppIdentity(s.appId), NotV4ProxyAddress()};
    AddBlock(s, FWPM_LAYER_ALE_AUTH_CONNECT_V4, sublayerKey,
             L"LAB block non-loopback IPv4", otherAddr, 2);

    FWPM_FILTER_CONDITION0 otherPort[] = {AppIdentity(s.appId), NotProxyPort()};
    AddBlock(s, FWPM_LAYER_ALE_AUTH_CONNECT_V4, sublayerKey,
             L"LAB block all other IPv4 ports", otherPort, 2);

    FWPM_FILTER_CONDITION0 otherProtocol[] = {AppIdentity(s.appId), NotTcp()};
    AddBlock(s, FWPM_LAYER_ALE_AUTH_CONNECT_V4, sublayerKey,
             L"LAB block non-TCP IPv4", otherProtocol, 2);

    FWPM_FILTER_CONDITION0 anyV6[] = {AppIdentity(s.appId)};
    AddBlock(s, FWPM_LAYER_ALE_AUTH_CONNECT_V6, sublayerKey,
             L"LAB block all IPv6", anyV6, 1);

    txn.Commit();  // All four rules enter force together, or none do.
    std::wcout << L"LAB filters active only for CNG-LabProbe.exe for 25 seconds.\n";
    std::wcout << L"They will be REMOVED when this dynamic session closes.\n";
    Sleep(25000);
    std::wcout << L"Closing dynamic WFP session now.\n";
}
#endif  // CNG_ENABLE_LAB_APPLY
} // namespace

int wmain(int argc, wchar_t** argv) {
    // No ambiguous options: a typo must not be reported as a successful test.
    if (argc != 1 && !(argc == 2 && wcscmp(argv[1], L"--lab-apply") == 0)) {
        std::wcerr << L"INVALID_ARGUMENT: use no arguments for dry-run; --lab-apply is VM-only.\n";
        return 2;
    }
    const bool apply = argc == 2;
    if (!apply) {
        std::wcout << L"CNG WFP v3.1.4 LAB PROTOTYPE - DRY RUN ONLY\n"
                   << L"No WFP operation performed.\n"
                   << L"Test identity: %TEMP%\\CNG-Lab\\CNG-LabProbe.exe\n"
                   << L"Planned dynamic, nonpersistent filters:\n"
                   << L"  V4: app-id AND remote-address != 127.0.0.1 -> BLOCK\n"
                   << L"  V4: app-id AND remote-port != 7898 -> BLOCK\n"
                   << L"  V4: app-id AND protocol != TCP -> BLOCK\n"
                   << L"  V6: app-id -> BLOCK\n"
                   << L"This BUILD-ONLY executable cannot apply WFP policies.\n";
        return 0;
    }
#if !defined(CNG_ENABLE_LAB_APPLY)
    std::wcerr << L"APPLY_DISABLED_IN_BUILD: this executable has no WFP write path.\n";
    return 2;
#else
    try {
        const auto path = LabExePath();
        VerifyLabOnlyPreconditions(path);
        ApplyTemporaryFilters();
        return 0;
    } catch (const std::exception& e) {
        // Keep failures non-secret and noninteractive; destructors close dynamic sessions.
        std::cerr << "CNG_LAB_ABORT: " << e.what() << "\n";
        return 2;
    }
#endif
}
