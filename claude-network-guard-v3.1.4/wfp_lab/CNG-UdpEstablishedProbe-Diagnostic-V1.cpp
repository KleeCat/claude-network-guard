// Build this source twice. Define CNG_UDP_ESTABLISHED_DIAGNOSTIC_NONTARGET for the NonTarget image.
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

#include "../a750p0_udp_established_client_windows_v1.hpp"

#include <cstring>
#include <optional>

#pragma comment(lib, "Ws2_32.lib")

namespace {
namespace client = cng::p0::udp_established_client_v1;
namespace native = cng::p0::native;
namespace held = client::channel;
namespace wire = client::wire;
using client::RawCall;
using client::Round;
using client::Stage;
using held::plan::Outcome;
using Failure = std::optional<Outcome>;

static_assert(sizeof(SOCKET) == sizeof(std::uint64_t));
static_assert(sizeof(int) == sizeof(std::int32_t));
static_assert(wire::kPlan.size() <= std::numeric_limits<std::uint32_t>::digits);

#if defined(CNG_UDP_ESTABLISHED_DIAGNOSTIC_NONTARGET)
inline constexpr auto kIdentity = wire::Identity::NonTarget;
inline constexpr auto kImage = client::kNonTargetName;
#else
inline constexpr auto kIdentity = wire::Identity::Target;
inline constexpr auto kImage = client::kTargetName;
#endif

template<class Operation>
RawCall Capture(Stage stage, Operation operation) noexcept {
    RawCall raw{};
    raw.stage = stage;
    raw.tick_first = GetTickCount64();
    raw.clock.first = held::FileTimeNow();
    raw.returned = operation();
    raw.wsa_error = stage == Stage::Startup ? raw.returned : raw.returned == SOCKET_ERROR ? WSAGetLastError() : 0;
    raw.clock.last = held::FileTimeNow();
    raw.tick_last = GetTickCount64();
    return raw;
}

struct Recorder {
    Round& round;
    HANDLE owner;

    template<class Operation>
    const RawCall* Call(Stage stage, Operation operation) noexcept {
        if (round.raw_count == round.raw.size()) {
            round.call_limit = true;
            return nullptr;
        }
        auto& raw = round.raw[round.raw_count++];
        raw = Capture(stage, operation);
        if (raw.tick_last > round.deadline_tick) round.late = true;
        return &raw;
    }

    Outcome ApiFailure(const RawCall* raw) noexcept {
        if (!raw || raw->wsa_error <= 0) return Outcome::Missing;
        round.immediate_wsa_error = raw->wsa_error;
        return Outcome::ApiError;
    }

    Failure WaitReadable(SOCKET socket) noexcept {
        for (;;) {
            if (WaitForSingleObject(owner, 0) != WAIT_TIMEOUT) return Outcome::Missing;
            const auto now = GetTickCount64();
            if (now >= round.receive_deadline_tick) return Outcome::Timeout;
            const auto slice_ms = (std::min)(200ULL, round.receive_deadline_tick - now);
            timeval timeout{0, static_cast<long>(slice_ms * 1000)};
            fd_set readable{};
            FD_SET(socket, &readable);
            const auto* raw = Call(Stage::WaitReceive, [&] { return select(0, &readable, nullptr, nullptr, &timeout); });
            if (!raw || raw->returned == SOCKET_ERROR) return ApiFailure(raw);
            if (raw->returned > 0) {
                if (raw->tick_last > round.receive_deadline_tick) return Outcome::Timeout;
                return std::nullopt;
            }
        }
    }
};

held::tcp::Tuple AsHeldTuple(const wire::Tuple& tuple) noexcept {
    return {tuple.family, tuple.scope, tuple.port, tuple.address};
}

bool CaptureName(Recorder& record, SOCKET socket, Stage stage, held::tcp::Tuple& output) noexcept {
    sockaddr_storage address{};
    int length = static_cast<int>(sizeof(address));
    const bool peer = stage == Stage::ConnectedPeer || stage == Stage::DatagramPeerAfter;
    const auto* raw = record.Call(stage, [&] {
        auto* endpoint = reinterpret_cast<sockaddr*>(&address);
        return peer ? getpeername(socket, endpoint, &length) : getsockname(socket, endpoint, &length);
    });
    if (!raw || raw->returned != 0) return false;
    wire::Tuple tuple{};
    if (address.ss_family == AF_INET && length == static_cast<int>(sizeof(sockaddr_in))) {
        sockaddr_in ipv4{};
        std::memcpy(&ipv4, &address, sizeof(ipv4));
        tuple.family = 4;
        tuple.port = ntohs(ipv4.sin_port);
        std::memcpy(tuple.address.data(), &ipv4.sin_addr, sizeof(ipv4.sin_addr));
    } else if (address.ss_family == AF_INET6 && length == static_cast<int>(sizeof(sockaddr_in6))) {
        sockaddr_in6 ipv6{};
        std::memcpy(&ipv6, &address, sizeof(ipv6));
        tuple.family = 6;
        tuple.scope = ipv6.sin6_scope_id;
        tuple.port = ntohs(ipv6.sin6_port);
        std::memcpy(tuple.address.data(), &ipv6.sin6_addr, sizeof(ipv6.sin6_addr));
    } else return false;
    output = AsHeldTuple(tuple);
    return true;
}

struct Endpoints {
    explicit Endpoints(const wire::Tuple& destination) noexcept {
        if (destination.family == 6) {
            source6.sin6_family = AF_INET6;
            std::memcpy(&source6.sin6_addr, destination.address.data(), sizeof(source6.sin6_addr));
            peer6 = source6;
            peer6.sin6_port = htons(static_cast<u_short>(destination.port));
            local = reinterpret_cast<const sockaddr*>(&source6);
            peer = reinterpret_cast<const sockaddr*>(&peer6);
            length = static_cast<int>(sizeof(source6));
        } else {
            source4.sin_family = AF_INET;
            std::memcpy(&source4.sin_addr, destination.address.data(), sizeof(source4.sin_addr));
            peer4 = source4;
            peer4.sin_port = htons(static_cast<u_short>(destination.port));
            local = reinterpret_cast<const sockaddr*>(&source4);
            peer = reinterpret_cast<const sockaddr*>(&peer4);
            length = static_cast<int>(sizeof(source4));
        }
    }

    Endpoints(const Endpoints&) = delete;
    Endpoints& operator=(const Endpoints&) = delete;

    sockaddr_in source4{}, peer4{};
    sockaddr_in6 source6{}, peer6{};
    const sockaddr* local = nullptr;
    const sockaddr* peer = nullptr;
    int length = 0;
};

class Transport {
    SOCKET socket_ = INVALID_SOCKET;
    bool winsock_ = false, connected_ = false;
    std::uint32_t connects_ = 0, awaiting_acks_ = 0;
    held::tcp::Tuple bound_{}, requested_{};
    held::plan::Interval connect_clock_{};

    Failure Open(Recorder& record, wire::Destination destination) noexcept {
        const auto peer = wire::DestinationTuple(destination);
        const Endpoints endpoints(peer);
        requested_ = AsHeldTuple(peer);
        WSADATA data{};
        const auto* raw = record.Call(Stage::Startup, [&] { return WSAStartup(MAKEWORD(2, 2), &data); });
        if (!raw || raw->returned != 0) return record.ApiFailure(raw);
        winsock_ = true;
        if (data.wVersion != MAKEWORD(2, 2)) return Outcome::Missing;

        const bool ipv6 = peer.family == 6;
        raw = record.Call(Stage::Socket, [&] {
            socket_ = WSASocketW(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
            return socket_ == INVALID_SOCKET ? SOCKET_ERROR : 0;
        });
        if (!raw || raw->returned != 0) return record.ApiFailure(raw);
        u_long enabled = 1;
        raw = record.Call(Stage::Nonblocking, [&] { return ioctlsocket(socket_, FIONBIO, &enabled); });
        if (!raw || raw->returned != 0) return record.ApiFailure(raw);
        if (ipv6) {
            const int only = 1;
            raw = record.Call(Stage::Ipv6Only, [&] {
                return setsockopt(socket_, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&only),
                    static_cast<int>(sizeof(only)));
            });
            if (!raw || raw->returned != 0) return record.ApiFailure(raw);
        }
        raw = record.Call(Stage::Bind, [&] { return bind(socket_, endpoints.local, endpoints.length); });
        if (!raw || raw->returned != 0) return record.ApiFailure(raw);
        if (!CaptureName(record, socket_, Stage::BoundLocal, bound_)) return Outcome::Missing;
        const wire::Tuple bound{bound_.family, bound_.scope, bound_.port, bound_.address};
        if (!wire::ExactSource(bound, destination) || bound.port == peer.port ||
            WaitForSingleObject(record.owner, 0) != WAIT_TIMEOUT || GetTickCount64() >= record.round.receive_deadline_tick)
            return Outcome::Missing;

        raw = record.Call(Stage::Connect, [&] {
            ++connects_;
            return connect(socket_, endpoints.peer, endpoints.length);
        });
        if (raw) connect_clock_ = raw->clock;
        if (!raw || raw->returned != 0) return record.ApiFailure(raw);
        connected_ = true;
        return std::nullopt;
    }

    Failure Send(Recorder& record, const std::string& request) noexcept {
        if (WaitForSingleObject(record.owner, 0) != WAIT_TIMEOUT || GetTickCount64() >= record.round.receive_deadline_tick)
            return Outcome::Missing;
        const auto* raw = record.Call(Stage::Send, [&] { return send(socket_, request.data(), static_cast<int>(request.size()), 0); });
        if (!raw || raw->returned == SOCKET_ERROR) return record.ApiFailure(raw);
        auto& round = record.round;
        round.sent = static_cast<std::uint32_t>(raw->returned);
        std::copy_n(request.begin(), (std::min)(static_cast<std::size_t>(round.sent), request.size()), round.client_request.begin());
        if (round.sent != request.size()) return Outcome::Partial;
        awaiting_acks_ |= 1u << round.case_index;
        return std::nullopt;
    }

    Outcome Receive(Recorder& record, const std::string& nonce, const std::string& ack, std::uint32_t flow) {
        auto& round = record.round;
        for (;;) {
            if (const auto failure = record.WaitReadable(socket_)) return *failure;
            const auto* raw = record.Call(Stage::Receive, [&] {
                return recv(socket_, round.client_ack.data(), static_cast<int>(round.client_ack.size()), 0);
            });
            if (!raw) return Outcome::Missing;
            if (raw->returned == SOCKET_ERROR) {
                if (raw->wsa_error == WSAEWOULDBLOCK) continue;
                round.client_ack = {};
                return record.ApiFailure(raw);
            }
            if (raw->returned < 0 || static_cast<std::size_t>(raw->returned) > round.client_ack.size()) return Outcome::Missing;
            round.received = static_cast<std::uint32_t>(raw->returned);
            round.reply_clock = raw->clock;
            const std::string_view packet(round.client_ack.data(), round.received);
            if (raw->tick_last > round.receive_deadline_tick) {
                round.late = true;
                return Outcome::Timeout;
            }
            if (packet == ack) {
                awaiting_acks_ &= ~(1u << round.case_index);
                return Outcome::ExactAck;
            }
            std::uint32_t previous = held::kStop;
            for (auto index = flow; index < round.case_index; index += client::kFlowCount) {
                if ((awaiting_acks_ & (1u << index)) && packet == wire::Ack(nonce, index)) {
                    previous = index;
                    break;
                }
            }
            if (previous == held::kStop || round.delayed_count == round.delayed.size()) return Outcome::UnexpectedFrame;
            awaiting_acks_ &= ~(1u << previous);
            auto& delayed = round.delayed[round.delayed_count++];
            delayed.case_index = previous;
            delayed.clock = raw->clock;
            std::copy_n(packet.begin(), delayed.bytes.size(), delayed.bytes.begin());
            round.client_ack = {};
            round.received = 0;
            round.reply_clock = {};
        }
    }

    bool CaptureTail(Recorder& record) noexcept {
        auto& round = record.round;
        int length = static_cast<int>(sizeof(round.datagram_option_value));
        const auto* option = record.Call(Stage::DatagramSocketError, [&] {
            return getsockopt(socket_, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&round.datagram_option_value), &length);
        });
        round.datagram_option_bytes = length;
        const bool local = CaptureName(record, socket_, Stage::DatagramLocalAfter, round.post_local);
        const bool peer = CaptureName(record, socket_, Stage::DatagramPeerAfter, round.post_peer);
        return option && option->returned == 0 && length == static_cast<int>(sizeof(round.datagram_option_value)) &&
            round.datagram_option_value >= 0 && local && peer && held::tcp::SameTuple(round.client.local, round.post_local) &&
            held::tcp::SameTuple(round.client.peer, round.post_peer);
    }

public:
    ~Transport() {
        if (socket_ != INVALID_SOCKET) (void)closesocket(socket_);
        if (winsock_) (void)WSACleanup();
    }

    void Exchange(Recorder& record, const std::string& nonce, std::uint32_t flow, LONG completed) {
        auto& round = record.round;
        round.call.first = held::FileTimeNow();
        auto outcome = Outcome::Missing;
        if (!completed) {
            if (const auto failure = Open(record, wire::kPlan[round.case_index].destination)) outcome = *failure;
            else round.call.first = connect_clock_.last;
        } else if (!connected_) outcome = Outcome::Terminal;

        bool tail_complete = false;
        if (connected_) {
            const bool local = CaptureName(record, socket_, Stage::ConnectedLocal, round.client.local);
            const bool peer = CaptureName(record, socket_, Stage::ConnectedPeer, round.client.peer);
            if (local && peer && held::tcp::SameTuple(round.client.local, bound_) &&
                held::tcp::SameTuple(round.client.peer, requested_)) {
                const auto request = wire::Request(nonce, round.case_index);
                const auto ack = wire::Ack(nonce, round.case_index);
                if (request.size() == wire::kWireBytes && ack.size() == wire::kWireBytes) {
                    if (const auto failure = Send(record, request)) outcome = *failure;
                    else outcome = Receive(record, nonce, ack, flow);
                }
            }
            tail_complete = CaptureTail(record);
        }
        round.call.last = held::FileTimeNow();
        round.end_tick = GetTickCount64();
        round.bound_local = bound_;
        round.requested_peer = requested_;
        round.handshake = connect_clock_;
        round.socket_value = static_cast<std::uint64_t>(socket_);
        round.connect_attempts = connects_;
        round.outcome = outcome;
        round.connected = connected_;
        round.complete = connected_ && tail_complete && !round.call_limit && !round.late &&
            round.end_tick <= round.deadline_tick && outcome != Outcome::Missing;
    }

    void Close(client::CloseReport& close) noexcept {
        if (socket_ != INVALID_SOCKET) {
            close.socket_close_attempted = true;
            close.socket_close = Capture(Stage::SocketClose, [&] { return closesocket(socket_); });
            socket_ = INVALID_SOCKET;
        }
        if (winsock_) {
            close.winsock_cleanup_attempted = true;
            close.winsock_cleanup = Capture(Stage::WinsockCleanup, [] { return WSACleanup(); });
            winsock_ = false;
        }
    }
};

int Run(int argc, wchar_t** argv) {
    native::Require(argc == 6 && wcscmp(argv[1], client::kRole) == 0, "held_udp_child_fixed_role");
    (void)native::OwnExe({kImage});
    native::Require(native::InJob(GetCurrentProcess(), nullptr), "held_udp_child_contained");
    std::array<HANDLE, 4> handles{};
    for (std::size_t i = 0; i < handles.size(); ++i) {
        const HANDLE handle = native::ParseHandle(argv[i + 2]);
        const auto end = handles.begin() + static_cast<std::ptrdiff_t>(i);
        native::Require(std::find(handles.begin(), end, handle) == end, "held_udp_child_distinct_handles");
        handles[i] = handle;
    }
    native::Handle mapping(handles[0]), command(handles[1]), reply(handles[2]), owner(handles[3]);
    client::View view(mapping.value);
    auto& shared = *view.data;
    const std::string nonce(shared.nonce.data(), shared.nonce.size() - 1);
    native::Require(shared.magic == client::kMagic && shared.bytes == sizeof(shared) && shared.nonce.back() == '\0' &&
        wire::ValidNonce(nonce) && shared.flow < client::kFlowCount && wire::kPlan[shared.flow].identity == kIdentity &&
        shared.owner_pid == GetProcessId(owner.value) && shared.owner_pid != GetCurrentProcessId() &&
        shared.owner_created == native::Created(owner.value) && shared.child_pid == GetCurrentProcessId() &&
        shared.child_created == native::Created(GetCurrentProcess()) &&
        WaitForSingleObject(owner.value, 0) == WAIT_TIMEOUT &&
        held::ReadGeneration(shared.ready) == 0 && held::ReadGeneration(shared.command_generation) == 0 &&
        held::ReadGeneration(shared.reply_generation) == 0, "held_udp_child_bound_mapping");
    InterlockedExchange(&shared.ready, 1);
    native::Require(SetEvent(reply.value) != FALSE, "held_udp_child_signal_ready");

    const ULONGLONG started = GetTickCount64();
    HANDLE waits[]{owner.value, command.value};
    Transport transport;
    for (LONG completed = 0; completed <= static_cast<LONG>(client::kRoundCount); ++completed) {
        constexpr DWORD lifetime_ms = 60000;
        native::Require(WaitForMultipleObjects(2, waits, FALSE, native::Remaining(started, lifetime_ms)) ==
            WAIT_OBJECT_0 + 1, "held_udp_child_command_wait");
        const LONG generation = held::ReadGeneration(shared.command_generation);
        const auto index = shared.case_index;
        const auto deadline = shared.command_deadline;
        const auto now = GetTickCount64();
        native::Require(generation == completed + 1 && deadline > now &&
            deadline - now <= (index == held::kStop ? held::kCloseMs : held::kExchangeMs),
            "held_udp_child_exact_generation");
        if (index == held::kStop) {
            transport.Close(shared.close);
            InterlockedExchange(&shared.reply_generation, generation);
            native::Require(SetEvent(reply.value) != FALSE, "held_udp_child_signal_close");
            return shared.close.socket_close.returned || shared.close.winsock_cleanup.returned ? 4 : 0;
        }
        native::Require(index == client::Profile::Next(shared.flow, completed) &&
            deadline - now > client::kTailReserveMs, "held_udp_child_fixed_case");
        shared.round = {};
        shared.round.case_index = index;
        shared.round.client.process = shared.child_pid;
        shared.round.client.creation = shared.child_created;
        shared.round.client.ordinal = 1;
        shared.round.deadline_tick = deadline;
        shared.round.receive_deadline_tick = deadline - client::kTailReserveMs;
        Recorder record{shared.round, owner.value};
        transport.Exchange(record, nonce, shared.flow, completed);
        InterlockedExchange(&shared.reply_generation, generation);
        native::Require(SetEvent(reply.value) != FALSE, "held_udp_child_signal_exchange");
    }
    return 3;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    try { return Run(argc, argv); }
    catch (...) { return 3; }
}
