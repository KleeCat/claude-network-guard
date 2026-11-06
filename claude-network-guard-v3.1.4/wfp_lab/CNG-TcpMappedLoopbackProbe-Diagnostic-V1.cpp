// Fixed Winsock probe for the isolated mapped-loopback experiment.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "../a750p0_tcp_mapped_loopback_v1.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

#pragma comment(lib, "Ws2_32.lib")

namespace {
namespace plan = cng::p0::tcp_mapped_loopback_v1;
namespace tcp = cng::p0::tcp_tuple_probe_v1;

#if defined(CNG_TCP_MAPPED_LOOPBACK_NONTARGET)
constexpr plan::Role kRole = plan::Role::NonTarget;
#else
constexpr plan::Role kRole = plan::Role::Target;
#endif

constexpr ULONGLONG kBudgetMs = 2500;
constexpr std::size_t kMaximumCalls = 24;
constexpr std::size_t kTailCalls = 4;
constexpr std::size_t kMaximumOutput = 3900; // Also allow for CRT CRLF translation.
static_assert(sizeof(SOCKET) == sizeof(std::uint64_t));
static_assert(sizeof(sockaddr_in) == 16 && sizeof(sockaddr_in6) == 28);
static_assert(sizeof(int) == 4);

struct WireAddress {
    sockaddr_storage value{};
    int bytes = 0;
    bool captured = false;

    sockaddr* Data() noexcept { return reinterpret_cast<sockaddr*>(&value); }
};

WireAddress Address(const plan::Tuple& tuple) {
    WireAddress output;
    if (tuple.family == 4) {
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(static_cast<u_short>(tuple.port));
        std::memcpy(&address.sin_addr, tuple.address.data(), sizeof(address.sin_addr));
        std::memcpy(&output.value, &address, sizeof(address));
        output.bytes = static_cast<int>(sizeof(address));
    } else {
        sockaddr_in6 address{};
        address.sin6_family = AF_INET6;
        address.sin6_port = htons(static_cast<u_short>(tuple.port));
        address.sin6_scope_id = tuple.scope;
        std::memcpy(&address.sin6_addr, tuple.address.data(), sizeof(address.sin6_addr));
        std::memcpy(&output.value, &address, sizeof(address));
        output.bytes = static_cast<int>(sizeof(address));
    }
    output.captured = true;
    return output;
}

plan::Tuple Tuple(const WireAddress& raw) {
    plan::Tuple tuple;
    if (!raw.captured) return tuple;
    if (raw.value.ss_family == AF_INET && raw.bytes == static_cast<int>(sizeof(sockaddr_in))) {
        sockaddr_in address{};
        std::memcpy(&address, &raw.value, sizeof(address));
        tuple.family = 4;
        tuple.port = ntohs(address.sin_port);
        std::memcpy(tuple.address.data(), &address.sin_addr, sizeof(address.sin_addr));
    } else if (raw.value.ss_family == AF_INET6 && raw.bytes == static_cast<int>(sizeof(sockaddr_in6))) {
        sockaddr_in6 address{};
        std::memcpy(&address, &raw.value, sizeof(address));
        if (address.sin6_flowinfo) return {};
        tuple.family = 6;
        tuple.port = ntohs(address.sin6_port);
        tuple.scope = address.sin6_scope_id;
        std::memcpy(tuple.address.data(), &address.sin6_addr, sizeof(address.sin6_addr));
    }
    return tuple;
}

std::uint64_t FileTime() noexcept {
    FILETIME time{};
    GetSystemTimePreciseAsFileTime(&time);
    return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

struct Call {
    const char* op = nullptr;
    int returned = 0, error = 0;
    std::uint64_t first = 0, last = 0;
};

struct Trace {
    std::array<Call, kMaximumCalls> calls{};
    std::size_t count = 0;
    bool limited = false;
    const ULONGLONG started = GetTickCount64();

    template<class Operation>
    int Record(const char* op, Operation operation, bool tail = false, bool startup = false) {
        if (count >= (tail ? calls.size() : calls.size() - kTailCalls)) {
            limited = true;
            return SOCKET_ERROR;
        }
        const auto first = FileTime();
        const int returned = operation();
        const int error = startup ? returned : returned == SOCKET_ERROR ? WSAGetLastError() : 0;
        calls[count++] = {op, returned, error, first, FileTime()};
        return returned;
    }

    int LastError() const noexcept { return calls[count - 1].error; }

    int Wait(SOCKET socket, const char* op, bool writing, bool connecting = false) {
        fd_set ready{}, excepted{};
        FD_SET(socket, &ready);
        FD_SET(socket, &excepted);
        const auto elapsed = GetTickCount64() - started;
        const auto left = elapsed < kBudgetMs ? kBudgetMs - elapsed : 0;
        timeval timeout{static_cast<long>(left / 1000), static_cast<long>((left % 1000) * 1000)};
        return Record(op, [&] {
            return select(0, writing ? nullptr : &ready, writing ? &ready : nullptr,
                          connecting ? &excepted : nullptr, &timeout);
        });
    }
};

struct Owners {
    SOCKET socket = INVALID_SOCKET;
    bool winsock = false;
    ~Owners() {
        if (socket != INVALID_SOCKET) (void)closesocket(socket);
        if (winsock) (void)WSACleanup();
    }
};

struct Probe {
    std::string nonce;
    unsigned index = 0;
    plan::Route route = plan::Route::NativeV4Proxy;
    Trace trace;
    std::uint64_t socket_raw = tcp::kInvalidSocket;
    WireAddress bind_request, connect_request, bound, connected_peer, post_local, post_peer;
    int v6only = -1, v6only_bytes = 0, so_error = -1, so_error_bytes = 0;
    const char* result = "SETUP_ERROR";
    std::string request, expected_ack;
    std::size_t sent = 0, received = 0;
    std::array<char, tcp::kWireBytes + 1> reply{};
    bool complete = false, connected = false;
};

bool ReadName(Probe& probe, SOCKET socket, const char* op, WireAddress& output,
              bool peer, bool tail = false) {
    output.bytes = static_cast<int>(sizeof(output.value));
    const int result = probe.trace.Record(op, [&] {
        return peer ? getpeername(socket, output.Data(), &output.bytes) :
                      getsockname(socket, output.Data(), &output.bytes);
    }, tail);
    output.captured = result == 0;
    return output.captured;
}

bool Configure(Probe& probe, SOCKET socket, const plan::Tuple& endpoint) {
    auto& trace = probe.trace;
    u_long enabled = 1;
    if (trace.Record("NONBLOCKING", [&] { return ioctlsocket(socket, static_cast<long>(FIONBIO), &enabled); }))
        return false;
    if (endpoint.family == 6) {
        const int ipv6_only = probe.route == plan::Route::NativeV6Proxy ? 1 : 0;
        if (trace.Record("SET_V6ONLY", [&] {
            return setsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&ipv6_only),
                              static_cast<int>(sizeof(ipv6_only)));
        })) return false;
        const int option_bytes = static_cast<int>(sizeof(probe.v6only));
        probe.v6only_bytes = option_bytes;
        if (trace.Record("GET_V6ONLY", [&] {
            return getsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char*>(&probe.v6only),
                              &probe.v6only_bytes);
        }) || probe.v6only_bytes != option_bytes || probe.v6only != ipv6_only) return false;
    }

    if (trace.Record("BIND", [&] { return bind(socket, probe.bind_request.Data(), probe.bind_request.bytes); }) ||
        !ReadName(probe, socket, "BOUND_LOCAL", probe.bound, false)) return false;
    const auto bound = Tuple(probe.bound);
    auto source = endpoint;
    source.port = bound.port;
    return bound.port && bound.port != endpoint.port && tcp::SameTuple(source, bound);
}

bool Connect(Probe& probe, SOCKET socket, const plan::Tuple& endpoint) {
    auto& trace = probe.trace;
    probe.result = "EXCHANGE_ERROR";
    const int result = trace.Record("CONNECT", [&] {
        return connect(socket, probe.connect_request.Data(), probe.connect_request.bytes);
    });
    if (trace.limited) return false;
    if (result == SOCKET_ERROR) {
        if (!tcp::Pending(static_cast<std::uint32_t>(trace.LastError()))) {
            probe.result = "CONNECT_ERROR";
            probe.complete = trace.LastError() > 0;
            return false;
        }
        const int ready = trace.Wait(socket, "WAIT_CONNECT", true, true);
        if (ready == 0) {
            probe.result = "CONNECT_TIMEOUT";
            probe.complete = true;
        }
        if (ready <= 0) return false;
    }
    const int option_bytes = static_cast<int>(sizeof(probe.so_error));
    probe.so_error_bytes = option_bytes;
    if (trace.Record("SO_ERROR", [&] {
        return getsockopt(socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&probe.so_error),
                          &probe.so_error_bytes);
    }) || probe.so_error_bytes != option_bytes || probe.so_error < 0) return false;
    if (probe.so_error) {
        probe.result = "CONNECT_ERROR";
        probe.complete = true;
        return false;
    }
    probe.connected = true;
    return ReadName(probe, socket, "CONNECTED_PEER", probe.connected_peer, true) &&
        tcp::SameTuple(Tuple(probe.connected_peer), endpoint);
}

void Exchange(Probe& probe, SOCKET socket) {
    auto& trace = probe.trace;
    while (probe.sent < probe.request.size()) {
        if (trace.Wait(socket, "WAIT_SEND", true) <= 0) return;
        const int sent = trace.Record("SEND", [&] {
            return send(socket, probe.request.data() + probe.sent,
                        static_cast<int>(probe.request.size() - probe.sent), 0);
        });
        if (sent == SOCKET_ERROR && !trace.limited && trace.LastError() == WSAEWOULDBLOCK) continue;
        if (sent <= 0) return;
        probe.sent += static_cast<std::size_t>(sent);
    }
    while (probe.received < probe.expected_ack.size()) {
        if (trace.Wait(socket, "WAIT_RECV", false) <= 0) return;
        const int received = trace.Record("RECV", [&] {
            return recv(socket, probe.reply.data() + probe.received,
                        static_cast<int>(probe.reply.size() - probe.received), 0);
        });
        if (received == SOCKET_ERROR && !trace.limited && trace.LastError() == WSAEWOULDBLOCK) continue;
        if (received <= 0) return;
        probe.received += static_cast<std::size_t>(received);
    }
    if (GetTickCount64() - trace.started <= kBudgetMs &&
        std::string_view(probe.reply.data(), probe.received) == probe.expected_ack) {
        probe.result = "ACK";
        probe.complete = true;
    }
}

void Run(Probe& probe) {
    const auto endpoint = plan::ClientTuple(probe.route);
    auto source = endpoint;
    source.port = 0;
    probe.bind_request = Address(source);
    probe.connect_request = Address(endpoint);
    WSADATA info{};
    Owners owners;
    auto& trace = probe.trace;
    if (trace.Record("STARTUP", [&] { return WSAStartup(MAKEWORD(2, 2), &info); }, false, true)) return;
    owners.winsock = true;
    const int family = endpoint.family == 6 ? AF_INET6 : AF_INET;
    if (!trace.Record("SOCKET", [&] {
        owners.socket = WSASocketW(family, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                                   WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
        return owners.socket == INVALID_SOCKET ? SOCKET_ERROR : 0;
    })) {
        probe.socket_raw = static_cast<std::uint64_t>(owners.socket);
        if (Configure(probe, owners.socket, endpoint) && Connect(probe, owners.socket, endpoint))
            Exchange(probe, owners.socket);

        const bool local_exact = ReadName(probe, owners.socket, "POST_LOCAL", probe.post_local, false, true) &&
            tcp::SameTuple(Tuple(probe.bound), Tuple(probe.post_local));
        const bool peer_present = ReadName(probe, owners.socket, "POST_PEER", probe.post_peer, true, true);
        // A listener can close after sending its reply. CONNECTED_PEER already
        // recorded the tuple before the exchange. Preserve the late API result.
        const bool peer_expected = peer_present ?
            probe.connected && tcp::SameTuple(Tuple(probe.post_peer), endpoint) :
            trace.LastError() == WSAENOTCONN;
        if (probe.complete && (!local_exact || !peer_expected)) {
            probe.complete = false;
            probe.result = "EXCHANGE_ERROR";
        }
        if (!trace.Record("SOCKET_CLOSE", [&] { return closesocket(owners.socket); }, true))
            owners.socket = INVALID_SOCKET;
        else {
            probe.result = "CLEANUP_ERROR";
            probe.complete = false;
        }
    }
    if (!trace.Record("WSA_CLEANUP", [] { return WSACleanup(); }, true)) {
        owners.winsock = false;
        owners.socket = INVALID_SOCKET;
    } else {
        probe.result = "CLEANUP_ERROR";
        probe.complete = false;
    }
    if (trace.limited) probe.complete = false;
}

void Hex(std::ostream& output, const void* data, std::size_t bytes) {
    constexpr char kHex[] = "0123456789ABCDEF";
    if (!bytes) output << '-';
    const auto* raw = static_cast<const unsigned char*>(data);
    for (std::size_t i = 0; i < bytes; ++i)
        output << kHex[raw[i] >> 4] << kHex[raw[i] & 15];
}

void PrintAddress(std::ostream& output, const char* kind, const WireAddress& address) {
    output << "CNG_TCP_MAP1_TUPLE kind=" << kind << " len=" << address.bytes << " raw=";
    const auto bytes = address.captured && address.bytes > 0 ?
        static_cast<std::size_t>((std::min)(address.bytes, static_cast<int>(sizeof(sockaddr_in6)))) : 0;
    Hex(output, &address.value, bytes);
    output << '\n';
}

std::string Format(const Probe& probe) {
    std::ostringstream output;
    PrintAddress(output, "bind_request", probe.bind_request);
    PrintAddress(output, "connect_request", probe.connect_request);
    PrintAddress(output, "bound_local", probe.bound);
    PrintAddress(output, "connected_peer", probe.connected_peer);
    PrintAddress(output, "post_local", probe.post_local);
    PrintAddress(output, "post_peer", probe.post_peer);
    for (std::size_t index = 0; index < probe.trace.count; ++index) {
        const auto& call = probe.trace.calls[index];
        output << "CNG_TCP_MAP1_API index=" << index << " op=" << call.op << " ret=" << call.returned
               << " wsa=" << call.error << " t0=" << call.first << " t1=" << call.last << '\n';
    }
    output << "CNG_TCP_MAP1_SUMMARY case=" << probe.index / 10 << probe.index % 10 << " nonce=" << probe.nonce
           << " role=" << static_cast<unsigned>(kRole) << " route=" << static_cast<unsigned>(probe.route)
           << " complete=" << probe.complete << " result=" << probe.result << " socket=" << probe.socket_raw
           << " v6only=" << probe.v6only << " v6only_bytes=" << probe.v6only_bytes
           << " so_error=" << probe.so_error << " so_error_bytes=" << probe.so_error_bytes
           << " sent=" << probe.sent << " received=" << probe.received << " limited=" << probe.trace.limited
           << " request=";
    Hex(output, probe.request.data(), probe.sent);
    output << " ack=";
    Hex(output, probe.reply.data(), probe.received);
    output << '\n';
    return output.str();
}

bool Arguments(int argc, wchar_t** argv, Probe& probe) {
    if (argc != 5 || std::wstring_view(argv[1]) != L"--run-nonce" || std::wstring_view(argv[3]) != L"--case")
        return false;
    const std::wstring_view nonce(argv[2]), index(argv[4]);
    if (nonce.size() != 32 || index.size() != 2 ||
        index[0] < L'0' || index[0] > L'9' || index[1] < L'0' || index[1] > L'9') return false;
    for (const wchar_t character : nonce) {
        if (character > 127) return false;
        probe.nonce.push_back(static_cast<char>(character));
    }
    if (!plan::ValidNonce(probe.nonce)) return false;
    probe.index = static_cast<unsigned>((index[0] - L'0') * 10 + index[1] - L'0');
    if (probe.index >= plan::kCaseCount) return false;
    const auto selected = plan::Planned(probe.index);
    if (selected.role != kRole) return false;
    probe.route = selected.route;
    probe.request = plan::Frame(false, probe.nonce, probe.index);
    probe.expected_ack = plan::Frame(true, probe.nonce, probe.index);
    return probe.request.size() == tcp::kWireBytes && probe.expected_ack.size() == tcp::kWireBytes;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        Probe probe;
        if (!Arguments(argc, argv, probe)) {
            std::cerr << "CNG_TCP_MAP1_FIXED_ARGUMENTS_REQUIRED\n";
            return 2;
        }
        Run(probe);
        const auto output = Format(probe);
        if (output.size() > kMaximumOutput) {
            std::cerr << "CNG_TCP_MAP1_OUTPUT_BOUND\n";
            return 2;
        }
        std::cout << output << std::flush;
        if (!std::cout || !probe.complete) return 2;
        return probe.connected ? 0 : 1;
    } catch (...) {
        std::cerr << "CNG_TCP_MAP1_INTERNAL_EXCEPTION\n";
        return 2;
    }
}
