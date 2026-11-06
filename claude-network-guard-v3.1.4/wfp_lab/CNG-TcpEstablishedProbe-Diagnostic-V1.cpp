// Build this source twice. Define CNG_TCP_ESTABLISHED_DIAGNOSTIC_NONTARGET only for the NonTarget image.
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

#include "../a750p0_tcp_established_client_windows_v1.hpp"

#include <cstring>
#include <optional>

#pragma comment(lib, "Ws2_32.lib")

namespace {
namespace client = cng::p0::tcp_established_client_v1;
namespace native = cng::p0::native;
namespace plan = client::plan;
namespace tcp = client::tcp;
using client::RawCall;
using client::Round;
using client::Stage;
using plan::Outcome;
using Failure = std::optional<Outcome>;

static_assert(sizeof(SOCKET) == sizeof(std::uint64_t));
static_assert(sizeof(int) == sizeof(std::int32_t));
static_assert(plan::kPlan.size() <= std::numeric_limits<std::uint32_t>::digits);

#if defined(CNG_TCP_ESTABLISHED_DIAGNOSTIC_NONTARGET)
inline constexpr auto kIdentity = tcp::Identity::NonTarget;
inline constexpr auto kImage = client::kNonTargetName;
#else
inline constexpr auto kIdentity = tcp::Identity::Target;
inline constexpr auto kImage = client::kTargetName;
#endif

template<class Operation>
RawCall Capture(Stage stage, Operation operation, bool startup = false) noexcept {
    RawCall raw{};
    raw.stage = stage;
    raw.tick_first = GetTickCount64();
    raw.clock.first = client::FileTimeNow();
    raw.returned = operation();
    raw.wsa_error = startup ? raw.returned : raw.returned == SOCKET_ERROR ? WSAGetLastError() : 0;
    raw.clock.last = client::FileTimeNow();
    raw.tick_last = GetTickCount64();
    return raw;
}

struct Recorder {
    Round& round;
    HANDLE owner;
    ULONGLONG deadline;

    template<class Operation>
    const RawCall* Call(Stage stage, Operation operation, bool startup = false) noexcept {
        if (round.raw_count == round.raw.size()) {
            round.call_limit = true;
            return nullptr;
        }
        auto& raw = round.raw[round.raw_count];
        raw = Capture(stage, operation, startup);
        ++round.raw_count;
        const bool select_wait = stage == Stage::WaitConnect || stage == Stage::WaitSend || stage == Stage::WaitReceive;
        if (raw.tick_last > deadline && (!select_wait || raw.returned != 0)) round.late = true;
        return &raw;
    }

    Outcome ApiFailure(const RawCall* raw) noexcept {
        if (!raw || raw->wsa_error <= 0) return Outcome::Missing;
        round.immediate_wsa_error = raw->wsa_error;
        return Outcome::ApiError;
    }

    Failure WaitUntilReady(SOCKET socket, Stage stage) noexcept {
        for (;;) {
            if (WaitForSingleObject(owner, 0) != WAIT_TIMEOUT) return Outcome::Missing;
            const auto now = GetTickCount64();
            if (now >= deadline) return Outcome::Timeout;
            const auto ms = (std::min)(200ULL, deadline - now);
            timeval timeout{0, static_cast<long>(ms * 1000)};
            fd_set ready{}, excepted{};
            FD_SET(socket, &ready);
            if (stage == Stage::WaitConnect) FD_SET(socket, &excepted);
            const bool read = stage == Stage::WaitReceive;
            const auto* raw = Call(stage, [&] {
                return select(0, read ? &ready : nullptr, read ? nullptr : &ready,
                    stage == Stage::WaitConnect ? &excepted : nullptr, &timeout);
            });
            if (!raw || raw->returned == SOCKET_ERROR) return ApiFailure(raw);
            if (raw->returned > 0) return round.late ? Failure{Outcome::Missing} : std::nullopt;
        }
    }
};

bool SocketTuple(Recorder& record, SOCKET socket, Stage stage, tcp::Tuple& output) noexcept {
    sockaddr_storage address{};
    int length = static_cast<int>(sizeof(address));
    const auto* raw = record.Call(stage, [&] {
        auto* endpoint = reinterpret_cast<sockaddr*>(&address);
        return stage == Stage::ConnectedPeer ? getpeername(socket, endpoint, &length) :
            getsockname(socket, endpoint, &length);
    });
    if (!raw || raw->returned != 0) return false;
    tcp::Tuple tuple{};
    if (address.ss_family == AF_INET && length == static_cast<int>(sizeof(sockaddr_in))) {
        const auto& v4 = *reinterpret_cast<const sockaddr_in*>(&address);
        tuple.family = 4;
        tuple.port = ntohs(v4.sin_port);
        std::memcpy(tuple.address.data(), &v4.sin_addr, sizeof(v4.sin_addr));
    } else if (address.ss_family == AF_INET6 && length == static_cast<int>(sizeof(sockaddr_in6))) {
        const auto& v6 = *reinterpret_cast<const sockaddr_in6*>(&address);
        tuple.family = 6;
        tuple.scope = v6.sin6_scope_id;
        tuple.port = ntohs(v6.sin6_port);
        std::memcpy(tuple.address.data(), &v6.sin6_addr, sizeof(v6.sin6_addr));
    } else return false;
    output = tuple;
    return true;
}

bool ConnectionEnded(int error) noexcept {
    return error == WSAECONNABORTED || error == WSAECONNRESET || error == WSAENETRESET ||
        error == WSAENOTCONN || error == WSAESHUTDOWN || error == WSAETIMEDOUT;
}

class Transport {
    SOCKET socket_ = INVALID_SOCKET;
    bool winsock_ = false, connected_ = false, terminal_ = false, framing_lost_ = false;
    std::uint32_t connect_attempts_ = 0, awaiting_acks_ = 0;
    tcp::Tuple bound_{}, requested_{}, local_{}, peer_{};
    plan::Interval handshake_{};
    std::array<char, tcp::kWireBytes> incoming_{};
    std::size_t incoming_size_ = 0;
    plan::Interval incoming_clock_{};

    Failure Connect(Recorder& record, tcp::Destination destination) noexcept {
        auto& round = record.round;
        const bool ipv6 = destination == tcp::Destination::Tcp6;
        round.requested_peer = requested_ = {ipv6 ? 6u : 4u, 0, tcp::Port(destination), tcp::SourceAddress(destination)};
        WSADATA data{};
        const auto* startup = record.Call(Stage::Startup, [&] { return WSAStartup(MAKEWORD(2, 2), &data); }, true);
        if (!startup || startup->returned != 0) return record.ApiFailure(startup);
        winsock_ = true;
        if (data.wVersion != MAKEWORD(2, 2)) return Outcome::Missing;
        const auto* socket = record.Call(Stage::Socket, [&] {
            socket_ = WSASocketW(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
            return socket_ == INVALID_SOCKET ? SOCKET_ERROR : 0;
        });
        round.socket_value = static_cast<std::uint64_t>(socket_);
        if (!socket || socket->returned != 0) return record.ApiFailure(socket);
        u_long enabled = 1;
        const auto* nonblocking = record.Call(Stage::Nonblocking, [&] { return ioctlsocket(socket_, FIONBIO, &enabled); });
        if (!nonblocking || nonblocking->returned != 0) return record.ApiFailure(nonblocking);
        if (ipv6) {
            const int only = 1;
            const auto* option = record.Call(Stage::Ipv6Only, [&] {
                return setsockopt(socket_, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&only),
                    static_cast<int>(sizeof(only)));
            });
            if (!option || option->returned != 0) return record.ApiFailure(option);
        }
        sockaddr_in source4{}, destination4{};
        sockaddr_in6 source6{}, destination6{};
        const sockaddr* source;
        const sockaddr* endpoint;
        int address_bytes;
        if (ipv6) {
            source6.sin6_family = AF_INET6;
            source6.sin6_addr.u.Byte[15] = 1;
            destination6 = source6;
            destination6.sin6_port = htons(static_cast<u_short>(requested_.port));
            source = reinterpret_cast<const sockaddr*>(&source6);
            endpoint = reinterpret_cast<const sockaddr*>(&destination6);
            address_bytes = static_cast<int>(sizeof(source6));
        } else {
            source4.sin_family = AF_INET;
            source4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            destination4 = source4;
            destination4.sin_port = htons(static_cast<u_short>(requested_.port));
            source = reinterpret_cast<const sockaddr*>(&source4);
            endpoint = reinterpret_cast<const sockaddr*>(&destination4);
            address_bytes = static_cast<int>(sizeof(source4));
        }
        const auto* bound = record.Call(Stage::Bind, [&] { return bind(socket_, source, address_bytes); });
        if (!bound || bound->returned != 0) return record.ApiFailure(bound);
        if (!SocketTuple(record, socket_, Stage::BoundLocal, bound_)) return Outcome::Missing;
        round.bound_local = bound_;
        if (!tcp::ExactSource(bound_, destination) || bound_.port == requested_.port ||
            WaitForSingleObject(record.owner, 0) != WAIT_TIMEOUT || GetTickCount64() >= record.deadline)
            return Outcome::Missing;

        round.handshake.first = handshake_.first = client::FileTimeNow();
        const auto* connect_call = record.Call(Stage::Connect, [&] {
            round.connect_attempts = ++connect_attempts_;
            return connect(socket_, endpoint, address_bytes);
        });
        if (!connect_call) return Outcome::Missing;
        if (connect_call->returned == SOCKET_ERROR) {
            if (!tcp::Pending(static_cast<std::uint32_t>(connect_call->wsa_error)))
                return record.ApiFailure(connect_call);
            if (const auto failure = record.WaitUntilReady(socket_, Stage::WaitConnect)) return failure;
            int error = 0, length = static_cast<int>(sizeof(error));
            const auto* option = record.Call(Stage::ConnectOption, [&] {
                return getsockopt(socket_, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length);
            });
            round.connect_option_value = error;
            round.connect_option_bytes = length;
            if (!option || option->returned != 0) return record.ApiFailure(option);
            if (length != static_cast<int>(sizeof(error)) || error < 0) return Outcome::Missing;
            if (error) return Outcome::ApiError;
        }
        if (!SocketTuple(record, socket_, Stage::ConnectedLocal, local_) ||
            !SocketTuple(record, socket_, Stage::ConnectedPeer, peer_) ||
            !tcp::SameTuple(local_, bound_) || !tcp::SameTuple(peer_, requested_)) return Outcome::Missing;
        connected_ = true;
        return std::nullopt;
    }

    Failure Send(Recorder& record, const std::string& request) noexcept {
        auto& round = record.round;
        while (round.sent < request.size()) {
            if (const auto failure = record.WaitUntilReady(socket_, Stage::WaitSend)) return failure;
            const auto* raw = record.Call(Stage::Send, [&] {
                return send(socket_, request.data() + round.sent, static_cast<int>(request.size() - round.sent), 0);
            });
            if (!raw) return Outcome::Missing;
            if (raw->returned == SOCKET_ERROR) {
                if (raw->wsa_error == WSAEWOULDBLOCK) continue;
                return record.ApiFailure(raw);
            }
            if (raw->returned == 0) return Outcome::PeerClosed;
            std::copy_n(request.data() + round.sent, static_cast<std::size_t>(raw->returned),
                round.client_request.data() + round.sent);
            round.sent += static_cast<std::uint32_t>(raw->returned);
        }
        return std::nullopt;
    }

    Outcome Receive(Recorder& record, const std::string& nonce, std::uint32_t flow, LONG completed,
                    const std::string& ack) {
        auto& round = record.round;
        for (;;) {
            if (const auto failure = record.WaitUntilReady(socket_, Stage::WaitReceive)) return *failure;
            const auto* raw = record.Call(Stage::Receive, [&] {
                return recv(socket_, incoming_.data() + incoming_size_,
                    static_cast<int>(incoming_.size() - incoming_size_), 0);
            });
            if (!raw) return Outcome::Missing;
            if (raw->returned == SOCKET_ERROR) {
                if (raw->wsa_error == WSAEWOULDBLOCK) continue;
                return record.ApiFailure(raw);
            }
            if (raw->returned == 0) return Outcome::PeerClosed;
            if (!incoming_size_) incoming_clock_.first = raw->clock.first;
            incoming_clock_.last = raw->clock.last;
            incoming_size_ += static_cast<std::size_t>(raw->returned);
            round.received = static_cast<std::uint32_t>(incoming_size_);
            std::copy_n(incoming_.begin(), incoming_size_, round.client_ack.begin());
            round.reply_clock = incoming_clock_;
            if (incoming_size_ < incoming_.size()) continue;

            const std::string_view frame(incoming_.data(), incoming_.size());
            if (frame == ack) {
                awaiting_acks_ &= ~(1u << round.case_index);
                return Outcome::ExactAck;
            }
            std::uint32_t previous = client::kStop;
            for (LONG i = 0; i < completed; ++i) {
                const auto index = client::NextCase(flow, i);
                if ((awaiting_acks_ & (1u << index)) && frame == plan::Frame(true, nonce, index)) {
                    previous = index;
                    break;
                }
            }
            if (previous == client::kStop || round.delayed_count == round.delayed.size()) {
                framing_lost_ = true;
                return Outcome::UnexpectedFrame;
            }
            awaiting_acks_ &= ~(1u << previous);
            round.delayed[round.delayed_count++] = {previous, incoming_clock_, incoming_};
            incoming_size_ = 0;
            incoming_clock_ = {};
            round.received = 0;
            round.client_ack = {};
            round.reply_clock = {};
        }
    }

public:
    ~Transport() {
        if (socket_ != INVALID_SOCKET) (void)closesocket(socket_);
        if (winsock_) (void)WSACleanup();
    }

    void Exchange(Recorder& record, const std::string& nonce, std::uint32_t flow, LONG completed) {
        auto& round = record.round;
        const auto& spec = plan::kPlan[round.case_index];
        round.call.first = client::FileTimeNow();
        round.deadline_tick = record.deadline;
        Failure failure;
        if (spec.first_exchange) {
            failure = Connect(record, spec.destination);
            if (handshake_.first) handshake_.last = client::FileTimeNow();
            if (connected_) round.call.first = handshake_.last;
            else terminal_ = true;
        } else if (!connected_ || terminal_ || framing_lost_) failure = Outcome::Terminal;

        auto outcome = failure.value_or(Outcome::Missing);
        if (!failure) {
            const auto request = plan::Frame(false, nonce, round.case_index);
            const auto ack = plan::Frame(true, nonce, round.case_index);
            if (request.size() == tcp::kWireBytes && ack.size() == tcp::kWireBytes) {
                if (const auto send_failure = Send(record, request)) {
                    outcome = *send_failure;
                    if (round.sent) framing_lost_ = true;
                } else {
                    awaiting_acks_ |= 1u << round.case_index;
                    outcome = Receive(record, nonce, flow, completed, ack);
                }
            }
            round.received = static_cast<std::uint32_t>(incoming_size_);
            std::copy_n(incoming_.begin(), incoming_size_, round.client_ack.begin());
            round.reply_clock = incoming_clock_;
            if (outcome == Outcome::ExactAck) {
                incoming_size_ = 0;
                incoming_clock_ = {};
            }
            if (outcome == Outcome::Timeout && (framing_lost_ || round.received)) outcome = Outcome::Partial;
            if (outcome == Outcome::PeerClosed || ConnectionEnded(round.immediate_wsa_error)) terminal_ = true;
        }

        if (!connected_ && handshake_.first) round.call.first = handshake_.first;
        round.call.last = client::FileTimeNow();
        round.end_tick = GetTickCount64();
        round.client.local = local_;
        round.client.peer = peer_;
        round.bound_local = bound_;
        round.requested_peer = requested_;
        round.handshake = handshake_;
        round.socket_value = static_cast<std::uint64_t>(socket_);
        round.connect_attempts = connect_attempts_;
        round.outcome = outcome;
        round.connected = connected_;
        round.framing_lost = framing_lost_;
        round.complete = !round.call_limit && !round.late && outcome != Outcome::Missing;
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
    native::Require(argc == 6 && wcscmp(argv[1], client::kRole) == 0, "held_tcp_child_fixed_role");
    (void)native::OwnExe({kImage});
    std::array<HANDLE, 4> handles{};
    for (std::size_t i = 0; i < handles.size(); ++i) {
        const HANDLE handle = native::ParseHandle(argv[i + 2]);
        const auto end = handles.begin() + static_cast<std::ptrdiff_t>(i);
        native::Require(std::find(handles.begin(), end, handle) == end,
            "held_tcp_child_distinct_handles");
        handles[i] = handle;
    }
    native::Handle mapping(handles[0]), command(handles[1]), reply(handles[2]), owner(handles[3]);
    client::View view(mapping.value);
    auto& shared = *view.data;
    const std::string nonce(shared.nonce.data(), shared.nonce.size() - 1);
    native::Require(shared.magic == client::kMagic && shared.bytes == sizeof(shared) && shared.nonce.back() == '\0' &&
        tcp::ValidNonce(nonce) && shared.flow < plan::kFlowCount &&
        plan::kPlan[client::NextCase(shared.flow, 0)].identity == kIdentity &&
        shared.owner_pid == GetProcessId(owner.value) && shared.owner_pid != GetCurrentProcessId() &&
        shared.owner_created == native::Created(owner.value) && shared.child_pid == GetCurrentProcessId() &&
        shared.child_created == native::Created(GetCurrentProcess()) &&
        WaitForSingleObject(owner.value, 0) == WAIT_TIMEOUT &&
        client::ReadGeneration(shared.ready) == 0 && client::ReadGeneration(shared.command_generation) == 0 &&
        client::ReadGeneration(shared.reply_generation) == 0, "held_tcp_child_bound_mapping");
    InterlockedExchange(&shared.ready, 1);
    native::Require(SetEvent(reply.value) != FALSE, "held_tcp_child_signal_ready");

    const ULONGLONG started = GetTickCount64();
    HANDLE waits[]{owner.value, command.value};
    Transport transport;
    for (LONG completed = 0; completed <= 3; ++completed) {
        constexpr DWORD lifetime_ms = 60000;
        native::Require(WaitForMultipleObjects(2, waits, FALSE, native::Remaining(started, lifetime_ms)) ==
            WAIT_OBJECT_0 + 1, "held_tcp_child_command_wait");
        const LONG generation = client::ReadGeneration(shared.command_generation);
        const auto index = shared.case_index;
        const auto deadline = shared.command_deadline;
        const auto now = GetTickCount64();
        native::Require(generation == completed + 1 && deadline > now &&
            deadline - now <= (index == client::kStop ? client::kCloseMs : client::kExchangeMs),
            "held_tcp_child_exact_generation");
        if (index == client::kStop) {
            transport.Close(shared.close);
            InterlockedExchange(&shared.reply_generation, generation);
            native::Require(SetEvent(reply.value) != FALSE, "held_tcp_child_signal_close");
            return shared.close.socket_close.returned || shared.close.winsock_cleanup.returned ? 4 : 0;
        }
        native::Require(index == client::NextCase(shared.flow, completed), "held_tcp_child_fixed_case");
        shared.round = {};
        shared.round.case_index = index;
        shared.round.client.process = shared.child_pid;
        shared.round.client.creation = shared.child_created;
        shared.round.client.ordinal = 1;
        Recorder record{shared.round, owner.value, deadline};
        transport.Exchange(record, nonce, shared.flow, completed);
        InterlockedExchange(&shared.reply_generation, generation);
        native::Require(SetEvent(reply.value) != FALSE, "held_tcp_child_signal_exchange");
    }
    return 3;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    try { return Run(argc, argv); }
    catch (...) { return 3; }
}
