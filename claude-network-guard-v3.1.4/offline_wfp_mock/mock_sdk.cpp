// Linux executable implementing a NON-WINDOWS fake WFP API for CNG control-flow tests.
// Never calls Windows, never opens a socket, and never installs a real filter.
#include "fwpmu.h"
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <iostream>
#include <string>
#include <algorithm>

const GUID FWPM_CONDITION_ALE_APP_ID{1,0,0,{}};
const GUID FWPM_CONDITION_IP_REMOTE_ADDRESS{2,0,0,{}};
const GUID FWPM_CONDITION_IP_REMOTE_PORT{3,0,0,{}};
const GUID FWPM_CONDITION_IP_PROTOCOL{4,0,0,{}};
const GUID FWPM_LAYER_ALE_AUTH_CONNECT_V4{5,0,0,{}};
const GUID FWPM_LAYER_ALE_AUTH_CONNECT_V6{6,0,0,{}};

namespace {
struct Engine {
    bool dynamic = false;
    bool transaction = false;
    bool sublayerStaged = false;
    GUID sublayerKey{};
    int staged = 0;
    int committed = 0;
};
bool GuidEqual(const GUID& a, const GUID& b) {
    return a.Data1 == b.Data1 && a.Data2 == b.Data2 && a.Data3 == b.Data3 &&
           std::equal(std::begin(a.Data4), std::end(a.Data4), std::begin(b.Data4));
}
bool Identity(const FWPM_FILTER_CONDITION0& c) {
    return GuidEqual(c.fieldKey, FWPM_CONDITION_ALE_APP_ID) &&
           c.matchType == FWP_MATCH_EQUAL &&
           c.conditionValue.type == FWP_BYTE_BLOB_TYPE &&
           c.conditionValue.byteBlob != nullptr;
}
bool NegativeCondition(const FWPM_FILTER_CONDITION0& c, const GUID& field,
                       UINT32 type, UINT32 value) {
    if (!GuidEqual(c.fieldKey, field) || c.matchType != FWP_MATCH_NOT_EQUAL ||
        c.conditionValue.type != type) return false;
    if (type == FWP_UINT8) return c.conditionValue.uint8 == value;
    if (type == FWP_UINT16) return c.conditionValue.uint16 == value;
    if (type == FWP_UINT32) return c.conditionValue.uint32 == value;
    return false;
}
bool ExpectedFilter(const Engine& e, const FWPM_FILTER0& f) {
    if (!e.dynamic || !e.transaction || !e.sublayerStaged ||
        !GuidEqual(e.sublayerKey, f.subLayerKey) ||
        f.action.type != FWP_ACTION_BLOCK || f.flags != 0 ||
        f.weight.type != FWP_EMPTY ||
        f.filterCondition == nullptr || e.staged >= 4) return false;
    const int index = e.staged;
    const GUID& layer = index < 3 ? FWPM_LAYER_ALE_AUTH_CONNECT_V4
                                   : FWPM_LAYER_ALE_AUTH_CONNECT_V6;
    if (!GuidEqual(f.layerKey, layer) ||
        f.numFilterConditions != (index == 3 ? 1U : 2U) ||
        !Identity(f.filterCondition[0])) return false;
    if (index == 3) return true;
    const auto& c = f.filterCondition[1];
    if (index == 0) return NegativeCondition(c, FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                            FWP_UINT32, 0x7F000001U);
    if (index == 1) return NegativeCondition(c, FWPM_CONDITION_IP_REMOTE_PORT,
                                            FWP_UINT16, 7898U);
    return NegativeCondition(c, FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, 6U);
}
std::string fault() {
    const char* p = std::getenv("CNG_MOCK_FAIL_STAGE");
    return p ? p : "";
}
constexpr DWORD kMockFailure = 0x80320010;
}

DWORD GetTempPathW(DWORD len, wchar_t* data) {
    const wchar_t* temp = L"/tmp/";
    const DWORD n = static_cast<DWORD>(std::wcslen(temp));
    if (len <= n) return n+1;
    std::wcscpy(data, temp);
    return n;
}
DWORD GetEnvironmentVariableW(const wchar_t* name, wchar_t* data, DWORD len) {
    std::string key;
    for (const wchar_t* p = name; *p; ++p) key.push_back(static_cast<char>(*p));
    const char* value = std::getenv(key.c_str());
    if (!value) return 0;
    const std::size_t n = std::strlen(value);
    if (n >= len) return static_cast<DWORD>(n+1);
    for (std::size_t i=0; i<n; ++i) data[i] = static_cast<unsigned char>(value[i]);
    data[n] = L'\0';
    return static_cast<DWORD>(n);
}
DWORD GetFileAttributesW(const wchar_t*) { return fault() == "missing" ? INVALID_FILE_ATTRIBUTES : 0; }
DWORD RegGetValueW(HKEY, const wchar_t*, const wchar_t*, DWORD, DWORD* type, void* data, DWORD* bytes) {
    const wchar_t* value = (fault() == "notvm") ? L"Physical Computer" : L"Test Virtual Machine";
    const auto required = static_cast<DWORD>((std::wcslen(value)+1)*sizeof(wchar_t));
    if (*bytes < required) return 122;
    *type = RRF_RT_REG_SZ;
    std::wcscpy(static_cast<wchar_t*>(data), value);
    *bytes = required;
    return ERROR_SUCCESS;
}
void Sleep(DWORD) { std::cerr << "MOCK_SLEEP_SKIPPED\n"; }
RPC_STATUS UuidCreate(UUID* id) {
    if (fault() == "uuid") return RPC_S_UUID_NO_ADDRESS;
    *id = GUID{123,456,789,{}};
    return RPC_S_UUID_LOCAL_ONLY;  // Offline lab scenario.
}
DWORD FwpmEngineOpen0(const wchar_t*, UINT32, void*, const FWPM_SESSION0* sess, HANDLE* handle) {
    if (fault() == "open") return kMockFailure;
    auto* e = new Engine();
    e->dynamic = bool(sess->flags & FWPM_SESSION_FLAG_DYNAMIC);
    *handle = e;
    std::cerr << "MOCK_ENGINE_OPEN dynamic=" << e->dynamic << "\n";
    return 0;
}
DWORD FwpmEngineClose0(HANDLE handle) {
    auto* e = static_cast<Engine*>(handle);
    std::cerr << "MOCK_ENGINE_CLOSE dynamic=" << e->dynamic << " committed=" << e->committed << " cleanup=all\n";
    delete e;
    return 0;
}
DWORD FwpmGetAppIdFromFileName0(const wchar_t*, FWP_BYTE_BLOB** blob) {
    if (fault() == "appid") return kMockFailure;
    *blob = new FWP_BYTE_BLOB{};
    std::cerr << "MOCK_APP_ID_OBTAINED\n";
    return 0;
}
void FwpmFreeMemory0(void** ptr) {
    delete *reinterpret_cast<FWP_BYTE_BLOB**>(ptr);
    *ptr = nullptr;
    std::cerr << "MOCK_APP_ID_FREED\n";
}
DWORD FwpmTransactionBegin0(HANDLE handle, UINT32) {
    if (fault() == "begin") return kMockFailure;
    auto* e = static_cast<Engine*>(handle);
    e->transaction = true;
    std::cerr << "MOCK_TRANSACTION_BEGIN\n";
    return 0;
}
DWORD FwpmTransactionCommit0(HANDLE handle) {
    if (fault() == "commit") return kMockFailure;
    auto* e = static_cast<Engine*>(handle);
    if (!e->transaction || e->staged != 4) return kMockFailure;
    e->committed = e->staged;
    e->transaction = false;
    std::cerr << "MOCK_TRANSACTION_COMMIT filters=" << e->committed << "\n";
    return 0;
}
DWORD FwpmTransactionAbort0(HANDLE handle) {
    auto* e = static_cast<Engine*>(handle);
    e->transaction = false;
    e->staged = 0;
    std::cerr << "MOCK_TRANSACTION_ABORT\n";
    return 0;
}
DWORD FwpmSubLayerAdd0(HANDLE handle, const FWPM_SUBLAYER0* sublayer, void*) {
    if (fault() == "sublayer") return kMockFailure;
    auto* e = static_cast<Engine*>(handle);
    if (!e->transaction || !e->dynamic || e->sublayerStaged || !sublayer)
        return kMockFailure;
    e->sublayerKey = sublayer->subLayerKey;
    e->sublayerStaged = true;
    std::cerr << "MOCK_SUBLAYER_STAGED\n";
    return 0;
}
DWORD FwpmFilterAdd0(HANDLE handle, const FWPM_FILTER0* filter, void*, void*) {
    auto* e = static_cast<Engine*>(handle);
    if (!filter || !ExpectedFilter(*e, *filter)) {
        std::cerr << "MOCK_FILTER_CONDITION_REJECTED index=" << e->staged << "\n";
        return kMockFailure;
    }
    if (fault() == "filter2" && e->staged == 1) return kMockFailure;
    ++e->staged;
    std::cerr << "MOCK_FILTER_SHAPE_VERIFIED index=" << e->staged << "\n";
    std::cerr << "MOCK_FILTER_STAGED number=" << e->staged << "\n";
    return 0;
}
