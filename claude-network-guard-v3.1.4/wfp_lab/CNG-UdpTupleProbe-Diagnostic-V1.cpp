// Build with an AMD64 MSVC toolset and /nologo /EHsc /W4 /WX /std:c++17.
// Add /DCNG_UDP_TUPLE_DIAGNOSTIC_NONTARGET for the separate non-target image.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "../a750p0_udp_tuple_probe_v1.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

#pragma comment(lib, "Ws2_32.lib")

#if !defined(_M_AMD64) && !defined(__x86_64__)
#error This diagnostic requires an AMD64 Windows target.
#endif

namespace {
namespace probe = cng::p0::udp_tuple_probe_v1;
namespace wire = cng::p0::udp_tuple_wire_v1;
using probe::Packet;
using probe::Stage;

static_assert(sizeof(SOCKET) == sizeof(std::uint64_t));
static_assert(static_cast<std::uint64_t>(INVALID_SOCKET) == probe::kInvalidSocket);
static_assert(sizeof(int) == probe::kOptionBytes && sizeof(DWORD) == probe::kOptionBytes);
static_assert(IPPROTO_UDP == static_cast<int>(wire::kProtocol) && SOCKET_ERROR == -1);

#if defined(CNG_UDP_TUPLE_DIAGNOSTIC_NONTARGET)
constexpr auto kIdentity = wire::Identity::NonTarget;
#else
constexpr auto kIdentity = wire::Identity::Target;
#endif

constexpr int kInvalidArguments = 2;
constexpr int kPlanRejected = 4;
constexpr int kFormatRejected = 5;
constexpr int kWriteFailed = 6;
constexpr int kInternalException = 7;

bool ParseArguments(int argc, wchar_t** argv, Packet& packet) {
    if (argc != 6 || std::wstring_view(argv[1]) != L"--udp" || std::wstring_view(argv[3]) != L"7898") {
        return false;
    }

    const std::wstring_view address(argv[2]);
    if (address == L"127.0.0.1") {
        packet.destination = wire::Destination::Udp4;
    } else if (address == L"::1") {
        packet.destination = wire::Destination::Udp6;
    } else {
        return false;
    }

    const std::wstring_view invocation(argv[5]);
    if (invocation.size() == 1 && invocation[0] >= L'0' && invocation[0] <= L'9') {
        packet.invocation = static_cast<std::uint32_t>(invocation[0] - L'0');
    } else if (invocation == L"10") {
        packet.invocation = 10;
    } else if (invocation == L"11") {
        packet.invocation = 11;
    } else {
        return false;
    }

    const std::wstring_view nonce(argv[4]);
    if (nonce.size() != wire::kNonceBytes) return false;
    std::array<char, wire::kNonceBytes> bytes{};
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (nonce[i] > 127) return false;
        bytes[i] = static_cast<char>(nonce[i]);
    }
    const std::string_view token(bytes.data(), bytes.size());
    if (!wire::ValidNonce(token)) return false;
    packet.run_nonce = token;
    packet.identity = kIdentity;
    packet.phase = wire::kPlan[packet.invocation].phase;
    return true;
}

std::uint64_t UtcFiletime() noexcept {
    FILETIME time{};
    GetSystemTimePreciseAsFileTime(&time);
    return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

struct Stamp {
    std::uint64_t tick;
    std::uint64_t filetime;
};

struct Recorder {
    Packet& packet;

    void Finish(Stage stage, Stamp start, int returned, int error) noexcept {
        const auto finished_filetime = UtcFiletime();
        const auto finished_tick = GetTickCount64();
        packet.calls[packet.count++] = {stage, returned, error, start.tick, finished_tick,
            start.filetime, finished_filetime};
    }

    template<class Operation>
    int Call(Stage stage, Operation operation) noexcept {
        const Stamp start{GetTickCount64(), UtcFiletime()};
        const int returned = operation();
        // The error belongs to the API call, before either finishing clock is read.
        const int error = returned == SOCKET_ERROR ? WSAGetLastError() : 0;
        Finish(stage, start, returned, error);
        return returned;
    }

    int Startup() noexcept {
        WSADATA data{};
        const Stamp start{GetTickCount64(), UtcFiletime()};
        const int returned = WSAStartup(MAKEWORD(2, 2), &data);
        // WSAStartup returns its error directly.
        Finish(Stage::Startup, start, returned, 0);
        return returned;
    }

    SOCKET Open(int family) noexcept {
        const Stamp start{GetTickCount64(), UtcFiletime()};
        const SOCKET socket = WSASocketW(family, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
        const int error = socket == INVALID_SOCKET ? WSAGetLastError() : 0;
        Finish(Stage::Socket, start, socket == INVALID_SOCKET ? SOCKET_ERROR : 0, error);
        packet.socket_raw = static_cast<std::uint64_t>(socket);
        return socket;
    }
};

struct Endpoints {
    explicit Endpoints(wire::Destination destination) noexcept {
        const auto peer = wire::DestinationTuple(destination);
        const auto port = htons(static_cast<u_short>(peer.port));
        if (destination == wire::Destination::Udp6) {
            local6.sin6_family = AF_INET6;
            std::memcpy(&local6.sin6_addr, peer.address.data(), sizeof(local6.sin6_addr));
            peer6 = local6;
            peer6.sin6_port = port;
            local_address = reinterpret_cast<const sockaddr*>(&local6);
            peer_address = reinterpret_cast<const sockaddr*>(&peer6);
            length = static_cast<int>(sizeof(local6));
        } else {
            local4.sin_family = AF_INET;
            std::memcpy(&local4.sin_addr, peer.address.data(), sizeof(local4.sin_addr));
            peer4 = local4;
            peer4.sin_port = port;
            local_address = reinterpret_cast<const sockaddr*>(&local4);
            peer_address = reinterpret_cast<const sockaddr*>(&peer4);
            length = static_cast<int>(sizeof(local4));
        }
    }

    Endpoints(const Endpoints&) = delete;
    Endpoints& operator=(const Endpoints&) = delete;

    sockaddr_in local4{}, peer4{};
    sockaddr_in6 local6{}, peer6{};
    const sockaddr* local_address = nullptr;
    const sockaddr* peer_address = nullptr;
    int length = 0;
};

void CaptureLocal(Recorder& record, SOCKET socket, Stage stage, wire::Tuple& tuple) noexcept {
    sockaddr_storage address{};
    int length = static_cast<int>(sizeof(address));
    if (record.Call(stage, [&] { return getsockname(socket, reinterpret_cast<sockaddr*>(&address), &length); }) != 0) {
        return;
    }

    if (address.ss_family == AF_INET && length == static_cast<int>(sizeof(sockaddr_in))) {
        sockaddr_in local{};
        std::memcpy(&local, &address, sizeof(local));
        tuple.family = 4;
        tuple.port = ntohs(local.sin_port);
        std::memcpy(tuple.address.data(), &local.sin_addr, sizeof(local.sin_addr));
    } else if (address.ss_family == AF_INET6 && length == static_cast<int>(sizeof(sockaddr_in6))) {
        sockaddr_in6 local{};
        std::memcpy(&local, &address, sizeof(local));
        tuple.family = 6;
        tuple.scope = local.sin6_scope_id;
        tuple.port = ntohs(local.sin6_port);
        std::memcpy(tuple.address.data(), &local.sin6_addr, sizeof(local.sin6_addr));
    } else {
        tuple.family = static_cast<std::uint32_t>(address.ss_family);
    }
}

void CaptureSocketError(Recorder& record, SOCKET socket) noexcept {
    auto& tail = record.packet.tail;
    int value = probe::kValueSentinel;
    int length = static_cast<int>(sizeof(value));
    tail.value_initial = value;
    tail.optlen_input = length;
    (void)record.Call(Stage::SocketError, [&] {
        return getsockopt(socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&value), &length);
    });
    tail.value_raw = value;
    tail.optlen_output = length;
}

int Exchange(Recorder& record, SOCKET socket, const Endpoints& endpoints, const std::string& request,
    std::array<char, wire::kReceiveBytes>& reply) noexcept {
    auto& packet = record.packet;
    if (packet.destination == wire::Destination::Udp6) {
        const int enabled = probe::kIpv6OnlyValue;
        if (record.Call(Stage::Ipv6Only, [&] {
            return setsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&enabled),
                static_cast<int>(sizeof(enabled)));
        }) != 0) return SOCKET_ERROR;
    }

    const DWORD timeout = wire::kReceiveTimeoutMs;
    if (record.Call(Stage::ReceiveTimeout, [&] {
        return setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
            static_cast<int>(sizeof(timeout)));
    }) != 0) return SOCKET_ERROR;

    packet.requested_local = probe::RequestedLocal(packet.destination);
    if (record.Call(Stage::Bind, [&] { return bind(socket, endpoints.local_address, endpoints.length); }) != 0) {
        return SOCKET_ERROR;
    }
    CaptureLocal(record, socket, Stage::PreLocal, packet.before);
    if (!wire::ExactSource(packet.before, packet.destination)) return SOCKET_ERROR;

    packet.peer = wire::DestinationTuple(packet.destination);
    int received = SOCKET_ERROR;
    if (record.Call(Stage::Connect, [&] { return connect(socket, endpoints.peer_address, endpoints.length); }) == 0) {
        const int sent = record.Call(Stage::Send, [&] {
            return send(socket, request.data(), static_cast<int>(request.size()), 0);
        });
        if (sent == static_cast<int>(wire::kWireBytes)) {
            received = record.Call(Stage::Receive, [&] {
                return recv(socket, reply.data(), static_cast<int>(reply.size()), 0);
            });
        }
    }
    CaptureSocketError(record, socket);
    return received;
}

void Run(Packet& packet, const std::string& request) {
    std::array<char, wire::kReceiveBytes> reply{};
    Recorder record{packet};
    if (record.Startup() != 0) return;

    const Endpoints endpoints(packet.destination);
    const SOCKET socket = record.Open(packet.destination == wire::Destination::Udp6 ? AF_INET6 : AF_INET);
    int received = SOCKET_ERROR;
    if (socket != INVALID_SOCKET) {
        received = Exchange(record, socket, endpoints, request, reply);
        CaptureLocal(record, socket, Stage::PostLocal, packet.after);
        (void)record.Call(Stage::SocketClose, [&] { return closesocket(socket); });
    }
    (void)record.Call(Stage::WinsockCleanup, [] { return WSACleanup(); });

    // A failed recv, including WSAEMSGSIZE, leaves the received field empty.
    if (received >= 0 && static_cast<std::size_t>(received) <= reply.size()) {
        packet.received.assign(reply.data(), static_cast<std::size_t>(received));
    }
}

bool WriteStdout(HANDLE handle, const std::string& bytes) noexcept {
    const auto size = static_cast<DWORD>(bytes.size());
    DWORD written = 0;
    return WriteFile(handle, bytes.data(), size, &written, nullptr) && written == size;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        Packet packet;
        if (!ParseArguments(argc, argv, packet)) return kInvalidArguments;
        if (!probe::MatchesPlan(packet)) return kPlanRejected;

        const HANDLE stdout_pipe = GetStdHandle(STD_OUTPUT_HANDLE);
        if (stdout_pipe == nullptr || stdout_pipe == INVALID_HANDLE_VALUE || GetFileType(stdout_pipe) != FILE_TYPE_PIPE) {
            return kWriteFailed;
        }

        const auto request = wire::Request(packet.run_nonce, packet.invocation);
        Run(packet, request);
        std::string output;
        if (!probe::Format(packet, output)) return kFormatRejected;
        const int exit_code = probe::Assess(packet).ExitCode();
        if (!WriteStdout(stdout_pipe, output)) return kWriteFailed;
        return exit_code;
    } catch (...) {
        return kInternalException;
    }
}
