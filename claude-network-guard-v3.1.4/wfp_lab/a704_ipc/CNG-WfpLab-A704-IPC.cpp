// Temporary A7-04 loopback fixture. Only the launcher can establish Host isolation.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <fwpmu.h>
#include <fwpmtypes.h>
#include <array>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "rpcrt4.lib")

namespace {
using Tick = std::uint64_t;
constexpr unsigned kRoles = 4;
constexpr unsigned kTargetRoles = 3;
constexpr unsigned kLanes = 6;
constexpr unsigned kPipeLanes = 4;
constexpr unsigned kCases = kRoles * kLanes + kPipeLanes;
constexpr DWORD kBound = 2400;
constexpr DWORD kIoBound = 1400;
constexpr UINT32 kLocalV4 = 0x7f000001;
constexpr unsigned short kProxyPort = 7898;
constexpr unsigned short kCoworkPort = 17981;
constexpr unsigned short kCodePort = 17982;
constexpr UINT32 kDynamicSession = 0x1;
constexpr std::array<const wchar_t*, kRoles> kRoleFiles{
    L"CNG-A704-Target.exe", L"CNG-A704-Cowork.exe", L"CNG-A704-Code.exe", L"CNG-A704-NonTarget.exe"};
constexpr std::array<const char*, kRoles> kRolesText{"Target", "Cowork", "Code", "NonTarget"};
constexpr std::array<const char*, 4> kPhases{"baseline", "original", "experimental", "recovered"};
constexpr wchar_t kWriterFile[] = L"CNG-A704-Writer.exe";
constexpr wchar_t kAck[] = L"A704_ZERO_NIC_ISOLATED_GUEST";
constexpr wchar_t kConsent[] = L"A704 TCP IPC ISOLATED GUEST ONLY";

struct Lane {
    unsigned short port;
    bool v6;
};
constexpr std::array<Lane, kLanes> kLane{{
    {kProxyPort, false}, {7899, false}, {kCoworkPort, false}, {kCodePort, false},
    {kCoworkPort, true}, {kCodePort, true}}};

void Need(bool pass, const char* what) {
    if (!pass) throw std::runtime_error(what);
}
void Win(DWORD status, const char* what) {
    if (status != ERROR_SUCCESS)
        throw std::runtime_error(std::string(what) + "=" + std::to_string(status));
}
Tick Ticks(const FILETIME& value) {
    return (static_cast<Tick>(value.dwHighDateTime) << 32) | value.dwLowDateTime;
}
FILETIME Time(Tick value) {
    return {static_cast<DWORD>(value), static_cast<DWORD>(value >> 32)};
}
Tick Now() {
    FILETIME value{};
    GetSystemTimePreciseAsFileTime(&value);
    return Ticks(value);
}

struct Handle {
    HANDLE value = nullptr;
    Handle() = default;
    explicit Handle(HANDLE h) : value(h) {}
    ~Handle() { if (valid()) CloseHandle(value); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    bool valid() const { return value && value != INVALID_HANDLE_VALUE; }
};
struct Sock {
    SOCKET value = INVALID_SOCKET;
    Sock() = default;
    explicit Sock(SOCKET s) : value(s) {}
    ~Sock() { if (value != INVALID_SOCKET) closesocket(value); }
    Sock(const Sock&) = delete;
    Sock& operator=(const Sock&) = delete;
};
struct SocketRuntime {
    SocketRuntime() {
        WSADATA data{};
        const int rc = WSAStartup(MAKEWORD(2, 2), &data);
        Need(rc == 0, "A704_WSA_START");
    }
    ~SocketRuntime() { WSACleanup(); }
};
struct Engine {
    HANDLE value = nullptr;
    explicit Engine(bool dynamic) {
        FWPM_SESSION0 session{};
        session.flags = dynamic ? kDynamicSession : 0;
        session.displayData.name = const_cast<wchar_t*>(L"CNG A7-04 isolated fixture");
        Win(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &value), "A704_ENGINE_OPEN");
        Need(value != nullptr, "A704_ENGINE_HANDLE");
    }
    ~Engine() { if (value) FwpmEngineClose0(value); }
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;
    void Close() {
        Win(FwpmEngineClose0(value), "A704_ENGINE_CLOSE");
        value = nullptr;
    }
};
template<class T> struct WfpMemory {
    T* value = nullptr;
    ~WfpMemory() { if (value) FwpmFreeMemory0(reinterpret_cast<void**>(&value)); }
    WfpMemory() = default;
    WfpMemory(const WfpMemory&) = delete;
    WfpMemory& operator=(const WfpMemory&) = delete;
};

std::wstring Bios(const wchar_t* field) {
    wchar_t value[160]{};
    DWORD bytes = sizeof(value);
    Win(RegGetValueW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", field,
                     RRF_RT_REG_SZ, nullptr, value, &bytes), "A704_BIOS");
    return value;
}
void GuestGuard() {
    wchar_t env[64]{};
    const DWORD size = GetEnvironmentVariableW(L"CNG_A704_GUEST", env, 64);
    Need(size && size < 64 && std::wcscmp(env, kAck) == 0, "A704_GUEST_TOKEN");
    wchar_t name[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD name_size = MAX_COMPUTERNAME_LENGTH + 1;
    Need(GetComputerNameW(name, &name_size) && std::wcscmp(name, L"CNG-A704-IPC") == 0,
         "A704_GUEST_NAME");
    Need(_wcsicmp(Bios(L"SystemManufacturer").c_str(), L"Microsoft Corporation") == 0 &&
         _wcsicmp(Bios(L"SystemProductName").c_str(), L"Virtual Machine") == 0, "A704_HYPERV");
    std::vector<unsigned char> data(15000);
    for (unsigned trial = 0; trial < 4; ++trial) {
        ULONG size_bytes = static_cast<ULONG>(data.size());
        auto* addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(data.data());
        const ULONG status = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_DNS_SERVER, nullptr, addresses, &size_bytes);
        if (status == ERROR_BUFFER_OVERFLOW && size_bytes > data.size() && size_bytes <= 1048576) {
            data.resize(size_bytes);
            continue;
        }
        Win(status, "A704_ADAPTER_READ");
        for (auto* row = addresses; row; row = row->Next)
            Need(row->IfType == IF_TYPE_SOFTWARE_LOOPBACK || row->OperStatus != IfOperStatusUp,
                 "A704_ACTIVE_NON_LOOPBACK_INTERFACE");
        return;
    }
    throw std::runtime_error("A704_ADAPTER_LIMIT");
}
std::wstring ExecutablePath() {
    std::vector<wchar_t> path(32768);
    const DWORD n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    Need(n && n < path.size(), "A704_IMAGE_PATH");
    return std::wstring(path.data(), n);
}
std::wstring Leaf(const std::wstring& path) {
    return path.substr(path.find_last_of(L'\\') + 1);
}
std::wstring Parent(const std::wstring& path) {
    const auto slash = path.find_last_of(L'\\');
    Need(slash != std::wstring::npos, "A704_IMAGE_DIRECTORY");
    return path.substr(0, slash);
}
bool Nonce(const std::wstring& value) {
    return value.size() == 32 && value.find_first_not_of(L"0123456789abcdef") == std::wstring::npos;
}
unsigned Index(const wchar_t* arg, unsigned limit) {
    const std::wstring value(arg);
    Need(!value.empty() && value.size() <= 3 &&
         value.find_first_not_of(L"0123456789") == std::wstring::npos, "A704_CASE_INDEX");
    const unsigned out = static_cast<unsigned>(std::stoul(value));
    Need(out < limit, "A704_CASE_RANGE");
    return out;
}
std::string Bytes(const std::wstring& value) { return std::string(value.begin(), value.end()); }
std::string Frame(const char* prefix, const std::wstring& nonce, unsigned number) {
    const auto index = std::to_string(number);
    return std::string(prefix) + Bytes(nonce) + ' ' + std::string(3 - index.size(), '0') + index + '\n';
}
std::wstring PipeName(const std::wstring& nonce) { return L"\\\\.\\pipe\\CNG-A704-" + nonce; }
std::wstring ResultPath(const std::wstring& directory, unsigned number) {
    return directory + L"\\case-" + std::to_wstring(number) + L".bin";
}
struct Result {
    DWORD case_number = 0, pid = 0, exit_code = 99, native_error = 0;
    unsigned short local = 0, remote = 0;
    Tick start = 0, end = 0;
};
void WriteResult(const std::wstring& path, const Result& result) {
    Handle out(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    DWORD written = 0;
    Need(out.valid() && WriteFile(out.value, &result, sizeof(result), &written, nullptr) &&
         written == sizeof(result) && FlushFileBuffers(out.value), "A704_CHILD_RESULT_WRITE");
}
Result ReadResult(const std::wstring& path) {
    Handle in(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                          FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    Result result{};
    LARGE_INTEGER size{};
    DWORD read = 0;
    Need(in.valid() && GetFileSizeEx(in.value, &size) && size.QuadPart == sizeof(result) &&
         ReadFile(in.value, &result, sizeof(result), &read, nullptr) && read == sizeof(result), "A704_CHILD_RESULT_READ");
    return result;
}
struct Endpoint {
    sockaddr_storage value{};
    int size = 0;
    explicit Endpoint(const Lane& lane, bool source = false) {
        if (lane.v6) {
            auto& addr = reinterpret_cast<sockaddr_in6&>(value);
            addr.sin6_family = AF_INET6;
            addr.sin6_addr = in6addr_loopback;
            addr.sin6_port = source ? 0 : htons(lane.port);
            size = sizeof(addr);
        } else {
            auto& addr = reinterpret_cast<sockaddr_in&>(value);
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(kLocalV4);
            addr.sin_port = source ? 0 : htons(lane.port);
            size = sizeof(addr);
        }
    }
    sockaddr* Address() { return reinterpret_cast<sockaddr*>(&value); }
    unsigned short Port() const {
        return value.ss_family == AF_INET6 ? ntohs(reinterpret_cast<const sockaddr_in6&>(value).sin6_port)
                                          : ntohs(reinterpret_cast<const sockaddr_in&>(value).sin_port);
    }
    bool Loopback(bool v6) const {
        if (!v6)
            return value.ss_family == AF_INET && reinterpret_cast<const sockaddr_in&>(value).sin_addr.s_addr == htonl(kLocalV4);
        return value.ss_family == AF_INET6 &&
            std::memcmp(&reinterpret_cast<const sockaddr_in6&>(value).sin6_addr, &in6addr_loopback, sizeof(in6addr_loopback)) == 0;
    }
};
void SocketDeadline(SOCKET sock) {
    const DWORD delay = kIoBound;
    Need(setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&delay), sizeof(delay)) == 0 &&
         setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&delay), sizeof(delay)) == 0,
         "A704_SOCKET_DEADLINE");
}
void TcpSend(SOCKET sock, const std::string& frame) {
    std::size_t total = 0;
    while (total < frame.size()) {
        const int wrote = send(sock, frame.data() + total, static_cast<int>(frame.size() - total), 0);
        Need(wrote > 0, "A704_TCP_SEND");
        total += static_cast<std::size_t>(wrote);
    }
}
std::string TcpRead(SOCKET sock, std::size_t wanted) {
    std::string frame(wanted, '\0');
    std::size_t total = 0;
    while (total < frame.size()) {
        const int read = recv(sock, frame.data() + total, static_cast<int>(frame.size() - total), 0);
        Need(read > 0, "A704_TCP_READ");
        total += static_cast<std::size_t>(read);
    }
    return frame;
}
void PipeSend(HANDLE pipe, const std::string& value) {
    DWORD written = 0;
    Need(WriteFile(pipe, value.data(), static_cast<DWORD>(value.size()), &written, nullptr) &&
         written == value.size(), "A704_PIPE_SEND");
}
bool SelectOne(SOCKET sock, bool read, long microseconds) {
    fd_set requested{};
    FD_ZERO(&requested);
    FD_SET(sock, &requested);
    fd_set errors{};
    FD_ZERO(&errors);
    FD_SET(sock, &errors);
    timeval timeout{microseconds / 1000000, microseconds % 1000000};
    const int ready = select(0, read ? &requested : nullptr, read ? nullptr : &requested, &errors, &timeout);
    Need(ready != SOCKET_ERROR, "A704_SELECT");
    return ready != 0;
}
unsigned Role(unsigned in_phase) {
    if (in_phase < kRoles * kLanes) return in_phase / kLanes;
    return 1 + (in_phase - kRoles * kLanes) / 2;
}
bool ExpectedTcp(unsigned phase, unsigned role, unsigned index) {
    if (phase == 0 || phase == 3 || role == 3) return true;
    if (index == 0) return true;
    return phase == 2 && ((role == 1 && index == 2) || (role == 2 && index == 3));
}

Result ChildTcp(const Lane& lane, unsigned number, const std::wstring& nonce) {
    SocketRuntime runtime;
    Sock socket(::socket(lane.v6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP));
    Need(socket.value != INVALID_SOCKET, "A704_CHILD_SOCKET");
    if (lane.v6) {
        const DWORD only = 1;
        Need(setsockopt(socket.value, IPPROTO_IPV6, IPV6_V6ONLY,
                        reinterpret_cast<const char*>(&only), sizeof(only)) == 0, "A704_CHILD_V6ONLY");
    }
    Endpoint local(lane, true), remote(lane);
    Need(bind(socket.value, local.Address(), local.size) == 0 &&
         getsockname(socket.value, local.Address(), &local.size) == 0 &&
         local.Loopback(lane.v6) && local.Port() != 0, "A704_CHILD_BIND");
    u_long enabled = 1;
    Need(ioctlsocket(socket.value, FIONBIO, &enabled) == 0, "A704_CHILD_NONBLOCK");
    Result result{number, GetCurrentProcessId(), 99, 0, local.Port(), lane.port};
    result.start = Now();
    const int connected = connect(socket.value, remote.Address(), remote.size);
    int error = connected == SOCKET_ERROR ? WSAGetLastError() : 0;
    if (error == WSAEWOULDBLOCK) {
        if (!SelectOne(socket.value, false, static_cast<long>(kIoBound) * 1000))
            error = WSAETIMEDOUT;
        else {
            int len = sizeof(error);
            Need(getsockopt(socket.value, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &len) == 0 &&
                 len == sizeof(error), "A704_CHILD_SO_ERROR");
        }
    }
    result.end = Now();
    result.native_error = static_cast<DWORD>(error);
    if (error) {
        result.exit_code = (error == WSAEACCES ? 13u : (error == WSAETIMEDOUT ? 14u : 15u));
        return result;
    }
    enabled = 0;
    Need(ioctlsocket(socket.value, FIONBIO, &enabled) == 0, "A704_CHILD_BLOCK");
    SocketDeadline(socket.value);
    Endpoint peer(lane);
    Need(getpeername(socket.value, peer.Address(), &peer.size) == 0 &&
         peer.Loopback(lane.v6) && peer.Port() == lane.port, "A704_CHILD_PEER_TUPLE");
    TcpSend(socket.value, Frame("CNG_A704_REQ1 ", nonce, number));
    const auto ack = Frame("CNG_A704_ACK1 ", nonce, number);
    Need(TcpRead(socket.value, ack.size()) == ack, "A704_CHILD_ACK");
    result.exit_code = 0;
    return result;
}

Result ChildPipe(unsigned number, const std::wstring& nonce, bool wrong) {
    const auto name = PipeName(nonce);
    Need(WaitNamedPipeW(name.c_str(), kIoBound) != FALSE, "A704_CHILD_PIPE_WAIT");
    Handle pipe(CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
    Need(pipe.valid(), "A704_CHILD_PIPE_CONNECT");
    Result result{number, GetCurrentProcessId()};
    result.start = Now();
    auto sent = Frame("CNG_A704_REQ1 ", nonce, number);
    if (wrong) sent[14] = sent[14] == '0' ? '1' : '0';
    PipeSend(pipe.value, sent);
    const auto ack = Frame("CNG_A704_ACK1 ", nonce, number);
    std::string reply(ack.size(), '\0');
    DWORD read = 0;
    const BOOL success = ReadFile(pipe.value, reply.data(), static_cast<DWORD>(reply.size()), &read, nullptr);
    const DWORD error = success ? 0 : GetLastError();
    result.end = Now();
    result.native_error = error;
    if (!wrong) {
        Need(success && read == ack.size() && reply == ack, "A704_CHILD_PIPE_ACK");
        result.exit_code = 0;
    } else {
        Need(!success && (error == ERROR_BROKEN_PIPE || error == ERROR_PIPE_NOT_CONNECTED ||
                         error == ERROR_NO_DATA) && read == 0, "A704_CHILD_PIPE_REJECT");
        result.exit_code = 16;
    }
    return result;
}

// GUID and event-flag values from the Microsoft WinSDK; the MinGW header
// provides the native v1 event structures and imports but omits these names.
constexpr GUID kV4{0xc38d57d1,0x05a7,0x4c33,{0x90,0x4f,0x7f,0xbc,0xee,0xe6,0x0e,0x82}};
constexpr GUID kV6{0x4a72393b,0x319f,0x44bc,{0x84,0xc3,0xba,0x54,0xdc,0xb3,0xb6,0xb4}};
constexpr GUID kApp{0xd78e1e87,0x8644,0x4ea5,{0x94,0x37,0xd8,0x09,0xec,0xef,0xc9,0x71}};
constexpr GUID kAddress{0xb235ae9a,0x1d64,0x49b8,{0xa4,0x4c,0x5f,0xf3,0xd9,0x09,0x50,0x45}};
constexpr GUID kPort{0xc35a604d,0xd22b,0x4e1a,{0x91,0xb4,0x68,0xf6,0x74,0xee,0x67,0x4b}};
constexpr GUID kProtocol{0x3971ef2b,0x623e,0x4f9a,{0x8c,0xb1,0x6e,0x79,0xb8,0x06,0xb9,0xa7}};
constexpr UINT32 kEventFields = 0x13f;
constexpr UINT32 kOutbound = 0x3901;
constexpr UINT32 kFilterFlagIndexed = 0x40;

GUID Key(unsigned role, unsigned slot) {
    return {0x4170a704,0x0fe8,0x412d,{0x9b,0xf0,0x20,0x26,0x11,0x07,
            static_cast<unsigned char>(role),static_cast<unsigned char>(slot)}};
}
bool Equal(const GUID& a, const GUID& b) { return IsEqualGUID(a, b) != 0; }
bool SameApp(const FWP_BYTE_BLOB& a, const FWP_BYTE_BLOB& b) {
    return a.size && a.size == b.size && a.data && b.data && std::memcmp(a.data, b.data, a.size) == 0;
}
std::string Hex(const FWP_BYTE_BLOB& bytes) {
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes.size * 2);
    for (UINT32 i = 0; i < bytes.size; ++i) {
        out.push_back(digits[bytes.data[i] >> 4]);
        out.push_back(digits[bytes.data[i] & 15]);
    }
    return out;
}
enum class Kind { Address, PortNotEqual, Protocol, V6, PortRange };
struct Rule {
    unsigned role, slot;
    Kind kind;
    unsigned short low = 0, high = 0;
    UINT64 id = 0;
};
const char* KindName(Kind kind) {
    switch (kind) {
    case Kind::Address: return "ipv4_address_ne";
    case Kind::PortNotEqual: return "tcp_proxy_port_ne";
    case Kind::Protocol: return "ip_protocol_ne";
    case Kind::V6: return "all_ipv6";
    case Kind::PortRange: return "ipv4_port_range";
    }
    return "invalid";
}
std::vector<Rule> Rules(unsigned phase) {
    std::vector<Rule> rules;
    for (unsigned role = 0; role < kTargetRoles; ++role) {
        rules.push_back({role, 0, Kind::Address});
        rules.push_back({role, 1, Kind::Protocol});
        rules.push_back({role, 2, Kind::V6});
        if (phase == 1 || role == 0) {
            rules.push_back({role, 3, Kind::PortNotEqual, kProxyPort, kProxyPort});
        } else {
            const auto selected = role == 1 ? kCoworkPort : kCodePort;
            rules.push_back({role, 3, Kind::PortRange, 0, static_cast<unsigned short>(kProxyPort - 1)});
            rules.push_back({role, 4, Kind::PortRange, static_cast<unsigned short>(kProxyPort + 1),
                             static_cast<unsigned short>(selected - 1)});
            rules.push_back({role, 5, Kind::PortRange, static_cast<unsigned short>(selected + 1), 65535});
        }
    }
    return rules;
}
unsigned short LayerId(HANDLE engine, const GUID& layer) {
    WfpMemory<FWPM_LAYER0> found;
    Win(FwpmLayerGetByKey0(engine, &layer, &found.value), "A704_LAYER_READ");
    Need(found.value && found.value->layerId && Equal(found.value->layerKey, layer), "A704_LAYER_ID");
    return found.value->layerId;
}
void CollectOption(HANDLE engine) {
    WfpMemory<FWP_VALUE0> value;
    Win(FwpmEngineGetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &value.value), "A704_EVENT_OPTION");
    Need(value.value && value.value->type == FWP_UINT32 && value.value->uint32 == 1, "A704_EVENT_COLLECTION_REQUIRED");
}
void Absent(const char* stage) {
    Engine engine(false);
    const auto sub = Key(255, 0);
    WfpMemory<FWPM_SUBLAYER0> found;
    const DWORD sub_status = FwpmSubLayerGetByKey0(engine.value, &sub, &found.value);
    Need(sub_status == static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND) && !found.value, "A704_SUBLAYER_PRESENT");
    for (unsigned role = 0; role < kTargetRoles; ++role) {
        for (unsigned slot = 0; slot < 6; ++slot) {
            const auto key = Key(role, slot);
            WfpMemory<FWPM_FILTER0> filter;
            const DWORD status = FwpmFilterGetByKey0(engine.value, &key, &filter.value);
            Need(status == static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND) && !filter.value, "A704_FILTER_PRESENT");
        }
    }
    std::cout << "A704 ABSENT stage=" << stage << " sublayer=1 filters=18\n";
}
struct Condition {
    std::array<FWPM_FILTER_CONDITION0, 2> value{};
    FWP_RANGE0 range{};
    UINT32 count = 1;
    Condition(const Rule& rule, FWP_BYTE_BLOB* app) {
        value[0].fieldKey = kApp;
        value[0].matchType = FWP_MATCH_EQUAL;
        value[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
        value[0].conditionValue.byteBlob = app;
        if (rule.kind == Kind::V6) return;
        ++count;
        auto& check = value[1];
        check.matchType = FWP_MATCH_NOT_EQUAL;
        if (rule.kind == Kind::Address) {
            check.fieldKey = kAddress;
            check.conditionValue.type = FWP_UINT32;
            check.conditionValue.uint32 = kLocalV4;
        } else if (rule.kind == Kind::Protocol) {
            check.fieldKey = kProtocol;
            check.conditionValue.type = FWP_UINT8;
            check.conditionValue.uint8 = IPPROTO_TCP;
        } else if (rule.kind == Kind::PortNotEqual) {
            check.fieldKey = kPort;
            check.conditionValue.type = FWP_UINT16;
            check.conditionValue.uint16 = kProxyPort;
        } else {
            check.fieldKey = kPort;
            check.matchType = FWP_MATCH_RANGE;
            check.conditionValue.type = FWP_RANGE_TYPE;
            range.valueLow.type = range.valueHigh.type = FWP_UINT16;
            range.valueLow.uint16 = rule.low;
            range.valueHigh.uint16 = rule.high;
            check.conditionValue.rangeValue = &range;
        }
    }
};
bool SameCondition(const FWPM_FILTER_CONDITION0& a, const FWPM_FILTER_CONDITION0& b) {
    if (!Equal(a.fieldKey, b.fieldKey) || a.matchType != b.matchType ||
        a.conditionValue.type != b.conditionValue.type) return false;
    const auto& x = a.conditionValue;
    const auto& y = b.conditionValue;
    switch (x.type) {
    case FWP_BYTE_BLOB_TYPE: return x.byteBlob && y.byteBlob && SameApp(*x.byteBlob, *y.byteBlob);
    case FWP_UINT8: return x.uint8 == y.uint8;
    case FWP_UINT16: return x.uint16 == y.uint16;
    case FWP_UINT32: return x.uint32 == y.uint32;
    case FWP_RANGE_TYPE:
        return x.rangeValue && y.rangeValue &&
            x.rangeValue->valueLow.type == FWP_UINT16 && x.rangeValue->valueHigh.type == FWP_UINT16 &&
            x.rangeValue->valueLow.uint16 == y.rangeValue->valueLow.uint16 &&
            x.rangeValue->valueHigh.uint16 == y.rangeValue->valueHigh.uint16;
    default: return false;
    }
}
void Install(Engine& engine, unsigned phase, std::vector<Rule>& rules,
             std::array<WfpMemory<FWP_BYTE_BLOB>, kRoles>& apps) {
    GuestGuard();
    CollectOption(engine.value);
    auto sub_key = Key(255, 0);
    FWPM_SUBLAYER0 sub{};
    sub.subLayerKey = sub_key;
    sub.displayData.name = const_cast<wchar_t*>(L"CNG A7-04 temporary fixture");
    sub.weight = 0x100;
    Win(FwpmTransactionBegin0(engine.value, 0), "A704_BEGIN");
    try {
        Win(FwpmSubLayerAdd0(engine.value, &sub, nullptr), "A704_SUBLAYER_ADD");
        for (auto& rule : rules) {
            Condition cond(rule, apps[rule.role].value);
            FWPM_FILTER0 filter{};
            filter.filterKey = Key(rule.role, rule.slot);
            filter.displayData.name = const_cast<wchar_t*>(L"CNG A7-04 isolated block");
            filter.layerKey = rule.kind == Kind::V6 ? kV6 : kV4;
            filter.subLayerKey = sub_key;
            filter.weight.type = FWP_EMPTY;
            filter.action.type = FWP_ACTION_BLOCK;
            filter.numFilterConditions = cond.count;
            filter.filterCondition = cond.value.data();
            Win(FwpmFilterAdd0(engine.value, &filter, nullptr, &rule.id), "A704_FILTER_ADD");
            Need(rule.id != 0, "A704_FILTER_ID");
        }
        GuestGuard();
        Win(FwpmTransactionCommit0(engine.value), "A704_COMMIT");
    } catch (...) {
        const DWORD aborted = FwpmTransactionAbort0(engine.value);
        std::cerr << "A704 ABORT transaction=" << aborted << '\n';
        throw;
    }
    Engine readback(false);
    WfpMemory<FWPM_SUBLAYER0> sub_read;
    Win(FwpmSubLayerGetByKey0(readback.value, &sub_key, &sub_read.value), "A704_SUBLAYER_READ");
    Need(sub_read.value && Equal(sub_read.value->subLayerKey, sub_key) &&
         sub_read.value->weight == sub.weight && sub_read.value->flags == 0, "A704_SUBLAYER_SEMANTICS");
    for (const auto& rule : rules) {
        const auto key = Key(rule.role, rule.slot);
        const auto& layer = rule.kind == Kind::V6 ? kV6 : kV4;
        Condition cond(rule, apps[rule.role].value);
        WfpMemory<FWPM_FILTER0> actual;
        Win(FwpmFilterGetByKey0(readback.value, &key, &actual.value), "A704_FILTER_READ");
        Need(actual.value && Equal(actual.value->filterKey, key) && actual.value->filterId == rule.id &&
             actual.value->action.type == FWP_ACTION_BLOCK && (actual.value->flags & ~kFilterFlagIndexed) == 0 &&
             Equal(actual.value->layerKey, layer) && Equal(actual.value->subLayerKey, sub_key) &&
             actual.value->numFilterConditions == cond.count && actual.value->filterCondition,
             "A704_FILTER_SEMANTICS");
        for (UINT32 i = 0; i < cond.count; ++i) {
            unsigned matches = 0;
            for (UINT32 j = 0; j < cond.count; ++j)
                if (SameCondition(actual.value->filterCondition[j], cond.value[i])) ++matches;
            Need(matches == 1, "A704_FILTER_CONDITION");
        }
        std::cout << "A704 FILTER phase=" << kPhases[phase] << " role=" << kRolesText[rule.role]
                  << " slot=" << rule.slot << " kind=" << KindName(rule.kind) << " low=" << rule.low
                  << " high=" << rule.high << " id=" << rule.id << " layer=" << LayerId(readback.value, layer)
                  << " conditions=" << cond.count << '\n';
    }
}
struct Process {
    Handle child;
    Handle job;
    DWORD pid = 0;
    explicit Process(const std::wstring& path, const std::wstring& directory,
                     const std::wstring& nonce, unsigned number) {
        job.value = CreateJobObjectW(nullptr, nullptr);
        Need(job.valid(), "A704_JOB_CREATE");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION flags{};
        flags.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        Need(SetInformationJobObject(job.value, JobObjectExtendedLimitInformation, &flags,
                                     sizeof(flags)) != FALSE, "A704_JOB_LIMIT");
        std::wstring command = L"\"" + path + L"\" --child " + nonce + L" " + std::to_wstring(number);
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION proc{};
        Need(CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW,
                            nullptr, directory.c_str(), &startup, &proc) != FALSE, "A704_CREATE_CHILD");
        child.value = proc.hProcess;
        Handle thread(proc.hThread);
        pid = proc.dwProcessId;
        if (!AssignProcessToJobObject(job.value, child.value)) {
            const DWORD err = GetLastError();
            TerminateProcess(child.value, 98);
            WaitForSingleObject(child.value, kBound);
            Win(err, "A704_ASSIGN_CHILD");
        }
        Need(ResumeThread(thread.value) == 1, "A704_RESUME_CHILD");
    }
    bool Exited() const {
        const DWORD state = WaitForSingleObject(child.value, 0);
        Need(state == WAIT_OBJECT_0 || state == WAIT_TIMEOUT, "A704_CHILD_POLL");
        return state == WAIT_OBJECT_0;
    }
    DWORD Wait() {
        const auto deadline = GetTickCount64() + kBound;
        Need(WaitForSingleObject(child.value, kBound) == WAIT_OBJECT_0, "A704_CHILD_TIMEOUT");
        DWORD exit = 0;
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION state{};
        Need(GetExitCodeProcess(child.value, &exit) != FALSE, "A704_CHILD_EXIT_CODE");
        Need(CloseHandle(child.value) != FALSE, "A704_CHILD_HANDLE_CLOSE");
        child.value = nullptr;
        for (;;) {
            Need(QueryInformationJobObject(job.value, JobObjectBasicAccountingInformation,
                                           &state, sizeof(state), nullptr) != FALSE, "A704_CHILD_JOB_QUERY");
            if (state.ActiveProcesses == 0) break;
            Need(GetTickCount64() < deadline, "A704_CHILD_JOB_NOT_EMPTY");
            Sleep(5);
        }
        return exit;
    }
};

void CreateListeners(std::array<Sock, kLanes>& listeners) {
    for (unsigned index = 0; index < kLanes; ++index) {
        const auto& lane = kLane[index];
        auto& slot = listeners[index];
        slot.value = ::socket(lane.v6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP);
        Need(slot.value != INVALID_SOCKET, "A704_LISTENER_SOCKET");
        const DWORD only = 1;
        Need(setsockopt(slot.value, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                        reinterpret_cast<const char*>(&only), sizeof(only)) == 0, "A704_EXCLUSIVE_BIND");
        if (lane.v6)
            Need(setsockopt(slot.value, IPPROTO_IPV6, IPV6_V6ONLY,
                            reinterpret_cast<const char*>(&only), sizeof(only)) == 0, "A704_LISTENER_V6ONLY");
        Endpoint endpoint(lane);
        Need(bind(slot.value, endpoint.Address(), endpoint.size) == 0 && listen(slot.value, 2) == 0,
             "A704_LISTENER_BIND");
        Need(getsockname(slot.value, endpoint.Address(), &endpoint.size) == 0 &&
             endpoint.Loopback(lane.v6) && endpoint.Port() == lane.port, "A704_LISTENER_TUPLE");
        std::cout << "A704 LISTENER lane=" << index << " family=" << (lane.v6 ? 6 : 4)
                  << " address=" << (lane.v6 ? "::1" : "127.0.0.1") << " port=" << lane.port << '\n';
    }
}
struct TcpCase {
    Result child{};
    unsigned role = 0, lane = 0;
    Tick start = 0, end = 0;
    bool accepted = false, ack = false;
    UINT64 filter = 0;
    unsigned short layer = 0;
    Tick event = 0;
    unsigned matches = 0;
};
TcpCase RunTcp(unsigned phase, unsigned number, unsigned role, unsigned lane_index,
               const std::wstring& path, const std::wstring& directory, const std::wstring& nonce,
               const Sock& listener) {
    const auto& lane = kLane[lane_index];
    Need(!SelectOne(listener.value, true, 0), "A704_STALE_LISTENER");
    TcpCase row{};
    row.role = role;
    row.lane = lane_index;
    row.start = Now();
    Process process(path, directory, nonce, number);
    const auto until = GetTickCount64() + kBound;
    unsigned short observed_port = 0;
    while (GetTickCount64() < until) {
        if (SelectOne(listener.value, true, 20000)) {
            Endpoint peer(lane), local(lane);
            Sock socket(accept(listener.value, peer.Address(), &peer.size));
            Need(socket.value != INVALID_SOCKET && peer.Loopback(lane.v6) &&
                 getsockname(socket.value, local.Address(), &local.size) == 0 &&
                 local.Loopback(lane.v6) && local.Port() == lane.port, "A704_RECEIVER_TUPLE");
            observed_port = peer.Port();
            row.accepted = true;
            SocketDeadline(socket.value);
            const auto request = Frame("CNG_A704_REQ1 ", nonce, number);
            Need(TcpRead(socket.value, request.size()) == request, "A704_RECEIVER_REQUEST");
            TcpSend(socket.value, Frame("CNG_A704_ACK1 ", nonce, number));
            row.ack = true;
            break;
        }
        if (process.Exited()) break;
    }
    const DWORD exit = process.Wait();
    row.end = Now();
    row.child = ReadResult(ResultPath(directory, number));
    Need(row.child.case_number == number && row.child.pid == process.pid && row.child.exit_code == exit &&
         row.child.start >= row.start && row.child.end >= row.child.start && row.child.end <= row.end &&
         row.child.local && row.child.remote == lane.port,
         "A704_TCP_CHILD_ID");
    const bool expected = ExpectedTcp(phase, role, lane_index);
    if (expected)
        Need(exit == 0 && row.child.native_error == 0 && row.accepted && row.ack &&
             observed_port == row.child.local, "A704_EXPECTED_TCP_ACK");
    else
        Need((exit == 13 || exit == 14) && !row.accepted && !row.ack &&
             !SelectOne(listener.value, true, 0), "A704_EXPECTED_TCP_BLOCK");
    return row;
}
void RunPipe(unsigned phase, unsigned number, unsigned role, bool wrong, const std::wstring& path,
             const std::wstring& directory, const std::wstring& nonce) {
    const auto pipe_name = PipeName(nonce);
    Handle server(CreateNamedPipeW(pipe_name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 1024, 1024,
        kIoBound, nullptr));
    Need(server.valid(), "A704_LOCAL_PIPE_CREATE");
    Process process(path, directory, nonce, number);
    const auto until = GetTickCount64() + kBound;
    bool connected = false;
    while (GetTickCount64() < until) {
        if (ConnectNamedPipe(server.value, nullptr)) { connected = true; break; }
        const DWORD error = GetLastError();
        if (error == ERROR_PIPE_CONNECTED) { connected = true; break; }
        Need(error == ERROR_PIPE_LISTENING, "A704_PIPE_ACCEPT");
        Sleep(5);
    }
    ULONG client = 0;
    Need(connected && GetNamedPipeClientProcessId(server.value, &client) &&
         client == process.pid, "A704_PIPE_PID");
    const auto expected = Frame("CNG_A704_REQ1 ", nonce, number);
    std::string request(expected.size(), '\0');
    std::size_t total = 0;
    while (total < request.size() && GetTickCount64() < until) {
        DWORD count = 0;
        if (ReadFile(server.value, request.data() + total, static_cast<DWORD>(request.size() - total), &count, nullptr))
            total += count;
        else
            Need(GetLastError() == ERROR_NO_DATA, "A704_PIPE_READ");
        if (total < request.size()) Sleep(5);
    }
    Need(total == request.size(), "A704_PIPE_REQUEST_LENGTH");
    auto altered = expected;
    altered[14] = altered[14] == '0' ? '1' : '0';
    Need(request == (wrong ? altered : expected), "A704_PIPE_EXACT_REQUEST");
    if (wrong)
        Need(DisconnectNamedPipe(server.value) != FALSE, "A704_PIPE_REJECT");
    else
        PipeSend(server.value, Frame("CNG_A704_ACK1 ", nonce, number));
    const auto exit = process.Wait();
    const auto receipt = ReadResult(ResultPath(directory, number));
    Need(receipt.case_number == number && receipt.pid == process.pid && receipt.exit_code == exit &&
         receipt.start && receipt.end >= receipt.start && exit == (wrong ? 16u : 0u), "A704_PIPE_RECEIPT");
    std::cout << "A704 PIPE phase=" << kPhases[phase] << " case=" << number
              << " role=" << kRolesText[role] << " mode=" << (wrong ? "wrong_nonce" : "exact")
              << " pid=" << process.pid << " peer_pid=" << client << " local_only=1"
              << " bytes=" << total << " start=" << receipt.start << " end=" << receipt.end
              << " exit=" << exit << " native_error=" << receipt.native_error
              << " ack=" << (!wrong) << '\n';
}

// MinGW-w64 11 provides only Enum1. Keep the official Enum2 ABI local to the
// fixture; Enum1 on the tested Windows build returned zero direction/loopback.
// https://learn.microsoft.com/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_header2
// https://learn.microsoft.com/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop2
struct EventHeader2 {
    FILETIME timeStamp;
    UINT32 flags;
    FWP_IP_VERSION ipVersion;
    UINT8 ipProtocol;
    union { UINT32 localAddrV4; FWP_BYTE_ARRAY16 localAddrV6; };
    union { UINT32 remoteAddrV4; FWP_BYTE_ARRAY16 remoteAddrV6; };
    UINT16 localPort, remotePort;
    UINT32 scopeId;
    FWP_BYTE_BLOB appId;
    SID* userId;
    FWP_AF addressFamily;
    SID* packageSid;
};
struct ClassifyDrop2 {
    UINT64 filterId;
    UINT16 layerId;
    UINT32 reauthReason, originalProfile, currentProfile, msFwpDirection;
    BOOL isLoopback;
    FWP_BYTE_BLOB vSwitchId;
    UINT32 vSwitchSourcePort, vSwitchDestinationPort;
};
struct NetEvent2 {
    EventHeader2 header;
    FWPM_NET_EVENT_TYPE type;
    union { ClassifyDrop2* classifyDrop; void* otherEvent; };
};
static_assert(sizeof(void*) == 8 && sizeof(EventHeader2) == 104 &&
              offsetof(EventHeader2, appId) == 64 && offsetof(EventHeader2, packageSid) == 96);
static_assert(sizeof(ClassifyDrop2) == 56 && offsetof(ClassifyDrop2, msFwpDirection) == 24 &&
              offsetof(ClassifyDrop2, isLoopback) == 28);
static_assert(sizeof(NetEvent2) == 120 && offsetof(NetEvent2, type) == 104 &&
              offsetof(NetEvent2, classifyDrop) == 112);
using EnumEvents2 = DWORD(WINAPI*)(HANDLE, HANDLE, UINT32, NetEvent2***, UINT32*);
EnumEvents2 EventApi2() {
    const auto module = GetModuleHandleW(L"fwpuclnt.dll");
    Need(module != nullptr, "A704_EVENT_MODULE");
    const auto address = GetProcAddress(module, "FwpmNetEventEnum2");
    Need(address != nullptr, "A704_EVENT_API2_REQUIRED");
    EnumEvents2 result = nullptr;
    static_assert(sizeof(result) == sizeof(address));
    std::memcpy(&result, &address, sizeof(result));
    return result;
}
struct EventEnumeration {
    HANDLE engine, value = nullptr;
    EventEnumeration(HANDLE source, const FWPM_NET_EVENT_ENUM_TEMPLATE0& criteria) : engine(source) {
        Win(FwpmNetEventCreateEnumHandle0(engine, &criteria, &value), "A704_ENUM_CREATE");
        Need(value != nullptr, "A704_ENUM_HANDLE");
    }
    ~EventEnumeration() { if (value) FwpmNetEventDestroyEnumHandle0(engine, value); }
    void Close() {
        Win(FwpmNetEventDestroyEnumHandle0(engine, value), "A704_ENUM_CLOSE");
        value = nullptr;
    }
};
bool EventAddress(const EventHeader2& header, const Lane& lane) {
    if (!lane.v6)
        return header.ipVersion == FWP_IP_VERSION_V4 &&
               header.localAddrV4 == kLocalV4 && header.remoteAddrV4 == kLocalV4;
    return header.ipVersion == FWP_IP_VERSION_V6 &&
           std::memcmp(header.localAddrV6.byteArray16, &in6addr_loopback, 16) == 0 &&
           std::memcmp(header.remoteAddrV6.byteArray16, &in6addr_loopback, 16) == 0;
}
const Rule& MatchingRule(const std::vector<Rule>& rules, const TcpCase& row) {
    const auto& lane = kLane[row.lane];
    const Rule* found = nullptr;
    for (const auto& rule : rules) {
        if (row.role != rule.role) continue;
        const bool match = lane.v6 ? rule.kind == Kind::V6 :
            (rule.kind == Kind::PortNotEqual && lane.port != kProxyPort) ||
            (rule.kind == Kind::PortRange && rule.low <= lane.port && lane.port <= rule.high);
        if (match) {
            Need(!found, "A704_OVERLAPPING_DROP_RULES");
            found = &rule;
        }
    }
    Need(found != nullptr, "A704_MISSING_DROP_RULE");
    return *found;
}
void ObserveDrops(unsigned phase, const std::vector<Rule>& rules,
                  const std::array<WfpMemory<FWP_BYTE_BLOB>, kRoles>& apps,
                  std::vector<TcpCase>& rows) {
    Engine engine(false);
    CollectOption(engine.value);
    const auto v4 = LayerId(engine.value, kV4), v6 = LayerId(engine.value, kV6);
    Need(v4 != v6 && !rows.empty(), "A704_LAYER_CARDINALITY");
    FWPM_NET_EVENT_ENUM_TEMPLATE0 criteria{};
    criteria.startTime = Time(rows.front().start);
    criteria.endTime = Time(rows.back().end);
    Sleep(300);
    EventEnumeration enumeration(engine.value, criteria);
    const auto enumerate = EventApi2();
    const auto until = GetTickCount64() + 4000;
    bool exhausted = false;
    constexpr UINT32 request = 32;
    for (unsigned page = 0; page < 8 && GetTickCount64() < until; ++page) {
        WfpMemory<NetEvent2*> entries;
        UINT32 count = 0;
        Win(enumerate(engine.value, enumeration.value, request, &entries.value, &count),
            "A704_ENUM_PAGE");
        Need(count <= request && (!count || entries.value), "A704_ENUM_COUNT");
        for (UINT32 index = 0; index < count; ++index) {
            const auto* event = entries.value[index];
            if (!event || event->type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || !event->classifyDrop) continue;
            const auto& header = event->header;
            const auto& drop = *event->classifyDrop;
            if ((header.flags & kEventFields) != kEventFields || header.ipProtocol != IPPROTO_TCP) continue;
            const Tick time = Ticks(header.timeStamp);
            for (auto& row : rows) {
                const auto& lane = kLane[row.lane];
                if (time < row.start || time > row.end || header.localPort != row.child.local ||
                    header.remotePort != row.child.remote || !EventAddress(header, lane) ||
                    !SameApp(header.appId, *apps[row.role].value))
                    continue;
                const auto label = " case=" + std::to_string(row.child.case_number);
                if (ExpectedTcp(phase, row.role, row.lane))
                    throw std::runtime_error("A704_DROP_FOR_EXPECTED_ACK" + label);
                if (drop.filterId != MatchingRule(rules, row).id || drop.layerId != (lane.v6 ? v6 : v4) ||
                    drop.msFwpDirection != kOutbound || drop.isLoopback != TRUE || drop.reauthReason != 0 || row.matches)
                    throw std::runtime_error("A704_DROP_ATTRIBUTION" + label +
                        " filter=" + std::to_string(drop.filterId) +
                        " expected_filter=" + std::to_string(MatchingRule(rules, row).id) +
                        " layer=" + std::to_string(drop.layerId) +
                        " expected_layer=" + std::to_string(lane.v6 ? v6 : v4) +
                        " direction=" + std::to_string(drop.msFwpDirection) +
                        " loopback=" + std::to_string(drop.isLoopback) +
                        " reason=" + std::to_string(drop.reauthReason) +
                        " matches=" + std::to_string(row.matches));
                row.filter = drop.filterId;
                row.layer = drop.layerId;
                row.event = time;
                ++row.matches;
                std::cout << "A704 EVENT phase=" << kPhases[phase] << label
                          << " filter=" << drop.filterId << " layer=" << drop.layerId << " time=" << time
                          << " type=" << static_cast<unsigned>(event->type) << " flags=" << header.flags
                          << " direction=" << drop.msFwpDirection << " loopback=" << drop.isLoopback
                          << " family=" << (lane.v6 ? 6 : 4)
                          << " protocol=" << static_cast<unsigned>(header.ipProtocol)
                          << " local=" << header.localPort << " remote=" << header.remotePort
                          << " address=" << (lane.v6 ? "::1" : "127.0.0.1")
                          << " app=" << Hex(header.appId) << " reason=" << drop.reauthReason << '\n';
            }
        }
        if (count < request) { exhausted = true; break; }
    }
    enumeration.Close();
    Need(exhausted, "A704_ENUMERATION_NOT_EXHAUSTED");
    for (const auto& row : rows)
        if (!ExpectedTcp(phase, row.role, row.lane) && row.matches != 1)
            throw std::runtime_error("A704_DROP_NOT_OBSERVED case=" + std::to_string(row.child.case_number));
}
void PrintCases(unsigned phase, const std::vector<TcpCase>& rows) {
    for (const auto& row : rows)
        std::cout << "A704 CASE phase=" << kPhases[phase] << " role=" << kRolesText[row.role]
                  << " lane=" << row.lane << " case=" << row.child.case_number
                  << " family=" << (kLane[row.lane].v6 ? 6 : 4)
                  << " local=" << row.child.local << " remote=" << row.child.remote
                  << " pid=" << row.child.pid << " start=" << row.start << " end=" << row.end
                  << " exit=" << row.child.exit_code << " native_error=" << row.child.native_error
                  << " server_accept=" << row.accepted << " ack=" << row.ack << " filter=" << row.filter
                  << " layer=" << row.layer << " event=" << row.event << " matches=" << row.matches << '\n';
}
void PlainDirectory(const std::wstring& directory) {
    Need(directory.size() > 3 && directory[1] == L':' && directory[2] == L'\\' &&
         (directory[0] == L'C' || directory[0] == L'c') &&
         directory.find_first_of(L"\r\n\"") == std::wstring::npos, "A704_LOCAL_DIRECTORY");
    for (auto part = directory; part.size() > 2; part = Parent(part)) {
        const DWORD attr = GetFileAttributesW(part.c_str());
        Need(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) &&
             !(attr & FILE_ATTRIBUTE_REPARSE_POINT), "A704_DIRECTORY_ATTRIBUTES");
    }
}
HANDLE OpenImage(const std::wstring& path) {
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    BY_HANDLE_FILE_INFORMATION metadata{};
    Need(file.valid() && GetFileInformationByHandle(file.value, &metadata) &&
         !(metadata.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
         metadata.nNumberOfLinks == 1, "A704_IMAGE_ATTRIBUTES");
    const HANDLE result = file.value;
    file.value = nullptr;
    return result;
}
void MatchImage(HANDLE writer, HANDLE role) {
    LARGE_INTEGER reset{};
    Need(SetFilePointerEx(writer, reset, nullptr, FILE_BEGIN), "A704_WRITER_REWIND");
    std::array<unsigned char, 8192> expected{}, actual{};
    for (;;) {
        DWORD wanted = 0, got = 0;
        Need(ReadFile(writer, expected.data(), static_cast<DWORD>(expected.size()), &wanted, nullptr) &&
             ReadFile(role, actual.data(), static_cast<DWORD>(actual.size()), &got, nullptr) &&
             wanted == got && std::memcmp(expected.data(), actual.data(), wanted) == 0, "A704_FIXTURE_IMAGE_MISMATCH");
        if (!wanted) break;
    }
}
void Writer(const std::wstring& path, const std::wstring& nonce) {
    const auto directory = Parent(path);
    PlainDirectory(directory);
    std::wstring consent;
    Need(static_cast<bool>(std::getline(std::wcin, consent)) && consent == kConsent, "A704_CONFIRMATION");
    Handle writer(OpenImage(path));
    std::array<Handle, kRoles> images;
    std::array<WfpMemory<FWP_BYTE_BLOB>, kRoles> apps;
    std::array<std::wstring, kRoles> paths;
    std::cout << "A704 START nonce=" << Bytes(nonce) << " schema=A704_IPC_V1\n";
    for (unsigned role = 0; role < kRoles; ++role) {
        paths[role] = directory + L'\\' + kRoleFiles[role];
        images[role].value = OpenImage(paths[role]);
        MatchImage(writer.value, images[role].value);
        Win(FwpmGetAppIdFromFileName0(paths[role].c_str(), &apps[role].value), "A704_APP_ID");
        const auto* app = apps[role].value;
        Need(app && app->size && app->size <= 2048 && app->data, "A704_APP_ID_SIZE");
        for (unsigned previous = 0; previous < role; ++previous)
            Need(!SameApp(*app, *apps[previous].value), "A704_APP_ID_NOT_DISTINCT");
        std::cout << "A704 APP role=" << kRolesText[role] << " hex=" << Hex(*app) << '\n';
    }
    for (unsigned number = 0; number < kPhases.size() * kCases; ++number)
        Need(GetFileAttributesW(ResultPath(directory, number).c_str()) == INVALID_FILE_ATTRIBUTES &&
             GetLastError() == ERROR_FILE_NOT_FOUND, "A704_STALE_RECEIPT");
    Absent("preflight");
    Engine observer(false);
    CollectOption(observer.value);
    SocketRuntime runtime;
    std::array<Sock, kLanes> listeners;
    CreateListeners(listeners);
    unsigned tcp_count = 0, pipe_count = 0, filter_count = 0;
    for (unsigned phase = 0; phase < kPhases.size(); ++phase) {
        const bool active = phase == 1 || phase == 2;
        std::vector<Rule> rules;
        std::unique_ptr<Engine> dynamic;
        if (active) {
            dynamic = std::make_unique<Engine>(true);
            rules = Rules(phase);
            Install(*dynamic, phase, rules, apps);
            filter_count += static_cast<unsigned>(rules.size());
        }
        std::vector<TcpCase> rows;
        for (unsigned role = 0; role < kRoles; ++role) {
            for (unsigned lane = 0; lane < kLanes; ++lane) {
                const unsigned number = phase * kCases + role * kLanes + lane;
                rows.push_back(RunTcp(phase, number, role, lane, paths[role], directory, nonce, listeners[lane]));
                ++tcp_count;
            }
        }
        if (active) ObserveDrops(phase, rules, apps, rows);
        PrintCases(phase, rows);
        for (unsigned pipe = 0; pipe < kPipeLanes; ++pipe) {
            const unsigned offset = kRoles * kLanes + pipe;
            const unsigned role = Role(offset);
            RunPipe(phase, phase * kCases + offset, role, pipe % 2 != 0, paths[role], directory, nonce);
            ++pipe_count;
        }
        if (active) {
            dynamic->Close();
            Absent(phase == 1 ? "after_original" : "after_experimental");
        }
        std::cout << std::flush;
    }
    Absent("final");
    GuestGuard();
    CollectOption(observer.value);
    std::cout << "A704 RESULT tcp=" << tcp_count << " pipe=" << pipe_count << " filters=" << filter_count
              << " absent=1 production_authorized=0\n";
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        GuestGuard();
        Need(argc >= 3 && Nonce(argv[2]), "A704_INVOCATION");
        const std::wstring nonce = argv[2];
        const auto path = ExecutablePath();
        const auto leaf = Leaf(path);
        const std::wstring action = argv[1];
        if (argc == 3 && leaf == kWriterFile) {
            if (action == L"--run") Writer(path, nonce);
            else if (action == L"--absence") Absent("failure_recheck");
            else Need(false, "A704_WRITER_ACTION");
            return 0;
        }
        Need(argc == 4 && action == L"--child", "A704_CHILD_INVOCATION");
        const unsigned number = Index(argv[3], static_cast<unsigned>(kPhases.size()) * kCases);
        const unsigned offset = number % kCases;
        Need(leaf == kRoleFiles[Role(offset)], "A704_CHILD_ROLE");
        const auto result = offset < kRoles * kLanes ? ChildTcp(kLane[offset % kLanes], number, nonce) :
            ChildPipe(number, nonce, offset % 2 != 0);
        WriteResult(ResultPath(Parent(path), number), result);
        return static_cast<int>(result.exit_code);
    } catch (const std::exception& error) {
        std::cerr << "A704 ERROR " << error.what() << '\n';
        return 99;
    }
}
