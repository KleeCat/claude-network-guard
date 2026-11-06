#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "a750p0_udp_tuple_listener_v1.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <new>
#include <string>
#include <string_view>
#include <type_traits>

#pragma comment(lib, "Ws2_32.lib")

namespace cng::p0::udp_tuple_listener_v1::windows {
namespace wire = udp_tuple_wire_v1;

static_assert(SOCKET_ERROR == -1 && WSAEMSGSIZE == kWsaMessageSize);
static_assert(IPPROTO_UDP == static_cast<int>(wire::kProtocol));

struct CleanupCall {
    std::uint32_t attempted = 0;
    std::int32_t returned = -1;
    std::uint32_t wsa_error = 0;

    bool Pristine() const noexcept { return !attempted && returned == -1 && !wsa_error; }
    bool Succeeded() const noexcept { return attempted == 1 && returned == 0 && !wsa_error; }
};

// Stored beside the Snapshot in the same delivery. Read after producer exit.
struct Cleanup {
    std::array<CleanupCall, 2> socket_close{}; // UDP4, UDP6
    CleanupCall winsock_cleanup{};

    bool Succeeded() const noexcept {
        return socket_close[0].Succeeded() && socket_close[1].Succeeded() && winsock_cleanup.Succeeded();
    }
};

static_assert(std::is_trivially_copyable_v<Cleanup>);
inline constexpr DWORD kMaximumLifetimeMs = 180000;
inline constexpr int kFailureExitCode = 84;

namespace detail {

struct Failure {
    DWORD error;
};

inline void Require(bool condition, DWORD error) {
    if (!condition) throw Failure{error ? error : ERROR_INVALID_DATA};
}

inline void RequireSocket(bool condition) {
    if (!condition) Require(false, static_cast<DWORD>(WSAGetLastError()));
}

inline std::uint64_t Filetime() noexcept {
    FILETIME time{};
    GetSystemTimePreciseAsFileTime(&time);
    return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

inline Tuple Decode(const sockaddr_storage& raw, int length) noexcept {
    Tuple tuple;
    if (raw.ss_family == AF_INET && length == static_cast<int>(sizeof(sockaddr_in))) {
        sockaddr_in address{};
        std::memcpy(&address, &raw, sizeof(address));
        tuple.family = 4;
        tuple.port = ntohs(address.sin_port);
        std::memcpy(tuple.address.data(), &address.sin_addr, 4);
    } else if (raw.ss_family == AF_INET6 && length == static_cast<int>(sizeof(sockaddr_in6))) {
        sockaddr_in6 address{};
        std::memcpy(&address, &raw, sizeof(address));
        tuple.family = 6;
        tuple.port = ntohs(address.sin6_port);
        tuple.scope = address.sin6_scope_id;
        std::memcpy(tuple.address.data(), &address.sin6_addr, tuple.address.size());
    }
    return tuple;
}

struct Endpoint {
    Destination destination;
    SOCKET socket = INVALID_SOCKET;
    Tuple local{};
};

inline void Prepare(Endpoint& endpoint) {
    const bool ipv6 = endpoint.destination == Destination::Udp6;
    endpoint.socket = WSASocketW(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
        WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    RequireSocket(endpoint.socket != INVALID_SOCKET);

    const BOOL exclusive = TRUE;
    RequireSocket(setsockopt(endpoint.socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
        reinterpret_cast<const char*>(&exclusive), static_cast<int>(sizeof(exclusive))) == 0);

    const Tuple expected = wire::DestinationTuple(endpoint.destination);
    if (ipv6) {
        const DWORD only = 1;
        RequireSocket(setsockopt(endpoint.socket, IPPROTO_IPV6, IPV6_V6ONLY,
            reinterpret_cast<const char*>(&only), static_cast<int>(sizeof(only))) == 0);

        sockaddr_in6 address{};
        address.sin6_family = AF_INET6;
        address.sin6_port = htons(static_cast<u_short>(expected.port));
        std::memcpy(&address.sin6_addr, expected.address.data(), expected.address.size());
        RequireSocket(bind(endpoint.socket, reinterpret_cast<const sockaddr*>(&address),
            static_cast<int>(sizeof(address))) == 0);
    } else {
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(static_cast<u_short>(expected.port));
        std::memcpy(&address.sin_addr, expected.address.data(), 4);
        RequireSocket(bind(endpoint.socket, reinterpret_cast<const sockaddr*>(&address),
            static_cast<int>(sizeof(address))) == 0);
    }

    sockaddr_storage local{};
    int length = static_cast<int>(sizeof(local));
    RequireSocket(getsockname(endpoint.socket, reinterpret_cast<sockaddr*>(&local), &length) == 0);
    endpoint.local = Decode(local, length);
    Require(wire::SameTuple(endpoint.local, expected), ERROR_INVALID_DATA);

    u_long nonblocking = 1;
    RequireSocket(ioctlsocket(endpoint.socket, FIONBIO, &nonblocking) == 0);
}

// A monotonic cooperative deadline and nonblocking socket calls keep the
// service responsive to stop or parent exit between individual operations.
inline bool Running(HANDLE stop, HANDLE parent, ULONGLONG started) {
    const DWORD parent_wait = WaitForSingleObject(parent, 0);
    const DWORD parent_error = parent_wait == WAIT_FAILED ? GetLastError() : ERROR_PROCESS_ABORTED;
    Require(parent_wait == WAIT_TIMEOUT, parent_error);
    Require(GetTickCount64() - started < kMaximumLifetimeMs, WAIT_TIMEOUT);

    const DWORD stop_wait = WaitForSingleObject(stop, 0);
    const DWORD stop_error = stop_wait == WAIT_FAILED ? GetLastError() : ERROR_INVALID_HANDLE;
    if (stop_wait == WAIT_OBJECT_0) return false;
    Require(stop_wait == WAIT_TIMEOUT, stop_error);
    return true;
}

template<class Operation>
inline SocketCall CaptureSocketCall(Operation operation) noexcept {
    SocketCall call;
    call.window.started_filetime = Filetime();
    call.returned = operation();
    call.wsa_error = call.returned == SOCKET_ERROR ? static_cast<std::uint32_t>(WSAGetLastError()) : 0;
    call.window.finished_filetime = Filetime();
    return call;
}

using Replies = std::array<std::string, wire::kPlan.size()>;

inline bool Receive(const Endpoint& endpoint, Snapshot& snapshot, std::string_view nonce,
                    const Replies& replies) noexcept {
    Record row;
    row.destination = endpoint.destination;
    row.local = endpoint.local;

    sockaddr_storage peer{};
    int length = static_cast<int>(sizeof(peer));
    row.receive = CaptureSocketCall([&] {
        return recvfrom(endpoint.socket, row.payload.data(), static_cast<int>(row.payload.size()), 0,
            reinterpret_cast<sockaddr*>(&peer), &length);
    });
    row.peer = Decode(peer, length);
    if (row.receive.returned >= 0) {
        const auto received = static_cast<std::size_t>(row.receive.returned);
        row.payload_bytes = static_cast<std::uint32_t>(std::min(received, row.payload.size()));
    } else if (row.receive.wsa_error == WSAEMSGSIZE) {
        // Winsock fills the buffer with the truncated prefix of a UDP datagram.
        row.payload_bytes = static_cast<std::uint32_t>(row.payload.size());
    }

    std::uint32_t invocation = 0;
    if (row.receive.returned == static_cast<int>(wire::kWireBytes) &&
        wire::ParseRequest(std::string_view(row.payload.data(), row.payload_bytes), nonce, invocation) &&
        wire::kPlan[invocation].destination == endpoint.destination && wire::ExactSource(row.peer, endpoint.destination)) {
        const auto& reply = replies[invocation];
        row.ack_attempted = 1;
        row.ack_destination = row.peer;
        row.ack_payload_bytes = static_cast<std::uint32_t>(reply.size());
        std::copy(reply.begin(), reply.end(), row.ack_payload.begin());
        row.ack = CaptureSocketCall([&] {
            return sendto(endpoint.socket, row.ack_payload.data(), static_cast<int>(row.ack_payload_bytes), 0,
                reinterpret_cast<const sockaddr*>(&peer), length);
        });
    }
    return Append(snapshot, row);
}

inline void Collect(const std::array<Endpoint, 2>& endpoints, Snapshot& snapshot, std::string_view nonce,
                    const Replies& replies, HANDLE stop, HANDLE parent, ULONGLONG started) {
    while (Running(stop, parent, started)) {
        fd_set readable{};
        FD_ZERO(&readable);
        for (const auto& endpoint : endpoints) FD_SET(endpoint.socket, &readable);
        timeval timeout{0, 100000};
        const int ready = select(0, &readable, nullptr, nullptr, &timeout);
        RequireSocket(ready != SOCKET_ERROR);
        if (!ready) continue;
        for (const auto& endpoint : endpoints) {
            if (!FD_ISSET(endpoint.socket, &readable)) continue;
            if (!Running(stop, parent, started)) return;
            Require(Receive(endpoint, snapshot, nonce, replies), ERROR_BUFFER_OVERFLOW);
        }
    }
}

template<class Operation>
inline void CloseOnce(CleanupCall& observation, Operation operation) noexcept {
    observation.attempted = 1;
    observation.returned = operation();
    observation.wsa_error = observation.returned == SOCKET_ERROR ? static_cast<std::uint32_t>(WSAGetLastError()) : 0;
}

} // namespace detail

// The launcher validates inherited handles and the preinitialized producer
// identity and nonce before calling. A successful ready signal lets the parent
// independently verify owner rows while the producer and sockets are live.
__declspec(noinline) inline int Run(Snapshot& snapshot, Cleanup& cleanup, HANDLE stop, HANDLE parent,
                                   HANDLE ready) noexcept {
    using namespace detail;
    const std::string_view nonce(snapshot.run_nonce.data(), snapshot.run_nonce.size());
    if (snapshot.magic != kMagic || snapshot.version != kVersion || snapshot.bytes != sizeof(Snapshot) ||
        !snapshot.producer.pid || !snapshot.producer.created_filetime || !wire::ValidNonce(nonce) ||
        snapshot.window.started_filetime || snapshot.window.finished_filetime || snapshot.count || snapshot.observed_count ||
        snapshot.producer_started || snapshot.ready_endpoints_verified || snapshot.collection_finished || snapshot.sealed ||
        snapshot.overflow || snapshot.service_error || !cleanup.socket_close[0].Pristine() ||
        !cleanup.socket_close[1].Pristine() || !cleanup.winsock_cleanup.Pristine()) return kFailureExitCode;

    const auto started = GetTickCount64();
    snapshot.window.started_filetime = Filetime();
    snapshot.producer_started = 1;
    std::array<Endpoint, 2> endpoints{{{Destination::Udp4}, {Destination::Udp6}}};
    bool winsock_started = false;
    try {
        Require(snapshot.window.started_filetime >= snapshot.producer.created_filetime, ERROR_INVALID_DATA);
        Require(Running(stop, parent, started), ERROR_OPERATION_ABORTED);
        Replies replies;
        for (std::size_t i = 0; i < replies.size(); ++i) {
            replies[i] = wire::Ack(nonce, static_cast<std::uint32_t>(i));
            Require(replies[i].size() == wire::kWireBytes, ERROR_INVALID_DATA);
        }

        WSADATA data{};
        const int opened = WSAStartup(MAKEWORD(2, 2), &data);
        Require(opened == 0, static_cast<DWORD>(opened));
        winsock_started = true;
        Require(data.wVersion == MAKEWORD(2, 2), WSAVERNOTSUPPORTED);
        for (auto& endpoint : endpoints) Prepare(endpoint);

        Require(Running(stop, parent, started), ERROR_OPERATION_ABORTED);
        snapshot.ready_endpoints_verified = 1;
        MemoryBarrier();
        if (!SetEvent(ready)) Require(false, GetLastError());
        Collect(endpoints, snapshot, nonce, replies, stop, parent, started);
        snapshot.collection_finished = 1;
    } catch (const Failure& error) {
        snapshot.service_error = error.error;
    } catch (const std::bad_alloc&) {
        snapshot.service_error = ERROR_NOT_ENOUGH_MEMORY;
    } catch (...) {
        snapshot.service_error = ERROR_UNHANDLED_EXCEPTION;
    }

    for (std::size_t i = 0; i < endpoints.size(); ++i) {
        if (endpoints[i].socket != INVALID_SOCKET) {
            CloseOnce(cleanup.socket_close[i], [&] { return closesocket(endpoints[i].socket); });
        }
    }
    if (winsock_started) CloseOnce(cleanup.winsock_cleanup, [] { return WSACleanup(); });

    snapshot.window.finished_filetime = Filetime();
    MemoryBarrier();
    snapshot.sealed = 1;
    return !snapshot.service_error && snapshot.collection_finished == 1 && cleanup.Succeeded() ? 0 : kFailureExitCode;
}

} // namespace cng::p0::udp_tuple_listener_v1::windows
