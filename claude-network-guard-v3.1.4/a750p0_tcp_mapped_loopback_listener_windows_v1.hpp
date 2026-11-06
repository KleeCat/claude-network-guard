#pragma once

#include "a750p0_tcp_mapped_loopback_v1.hpp"
#include "a750p0_tcp_tuple_listener_windows_v1.hpp"

#include <algorithm>
#include <atomic>
#include <thread>

namespace cng::p0::tcp_mapped_loopback_listener_v1 {
namespace plan = tcp_mapped_loopback_v1;
namespace tuple = tcp_tuple_probe_v1;
namespace sockets = tcp_tuple_listener_v1::detail;

inline constexpr std::size_t kWireBytes = tuple::kWireBytes;
inline constexpr std::uint32_t kUnknownIndex = 0xffffffffu;
inline constexpr std::array<plan::Route, 3> kEndpoints{{
    plan::Route::NativeV4Proxy, plan::Route::MappedOther, plan::Route::NativeV6Proxy,
}};
static_assert(kEndpoints.size() <= FD_SETSIZE);

struct Call {
    int returned = 0;
    DWORD error = 0;
    bool attempted = false;
};
struct Interval {
    std::uint64_t first = 0, last = 0;
};
struct Address {
    Call call{};
    int bytes = 0;
    std::uint32_t raw_family = 0;
    std::array<unsigned char, sizeof(sockaddr_in6)> raw{};
    plan::Tuple parsed{};
};
enum class Failure : std::uint32_t {
    None, WinsockStartup, ThreadIdentity, Socket, Exclusive, V6Only, Bind, BoundName,
    Nonblocking, Listen, Control, Select, Accept, Overflow, Inherit, LocalName,
    PeerName, EndpointMismatch, Receive, Eof, Timeout, InvalidFrame, Duplicate, Route,
    Reply, ClientClose, ListenerClose, WinsockCleanup, Signal, Unexpected, HandleClose
};
struct Setup {
    std::uint64_t socket = tuple::kInvalidSocket;
    Call created{}, exclusive{}, v6_only{}, bound{}, nonblocking{}, listening{};
    Address local{};
    DWORD close_error = 0;
};
struct Exchange {
    std::uint32_t index = kUnknownIndex, listener = kUnknownIndex;
    std::uint64_t socket = tuple::kInvalidSocket;
    Interval accepted{}, receive{}, reply{};
    Address peer_at_accept{}, local{}, peer{};
    Call no_inherit{}, nonblocking{}, last_receive{}, last_reply{};
    std::uint32_t received = 0, sent = 0, receive_calls = 0, reply_calls = 0;
    std::array<char, kWireBytes + 1> request{};
    std::array<char, kWireBytes> ack{};
    Failure failure = Failure::None;
    DWORD error = 0, close_error = 0;
    bool complete = false;
};
struct Snapshot {
    std::array<Setup, kEndpoints.size()> setup{};
    std::array<Exchange, plan::kCaseCount + 1> exchanges{};
    std::uint32_t count = 0, pid = 0, thread_id = 0;
    std::uint64_t created = 0, started = 0, finished = 0;
    Failure failure = Failure::None;
    DWORD error = 0, winsock_start = 0, winsock_cleanup = 0;
    bool ready = false, stop_seen = false, sealed = false, normal = false;
};
static_assert(std::is_trivially_copyable_v<Snapshot>);

namespace detail {
inline Call Winsock(int returned) noexcept {
    return {returned, returned == SOCKET_ERROR ? static_cast<DWORD>(WSAGetLastError()) : 0u, true};
}
inline Address Capture(const sockaddr_storage& raw, int bytes, Call call) noexcept {
    Address value{};
    value.call = call;
    value.bytes = bytes;
    if (call.returned != 0) return value;
    value.raw_family = static_cast<std::uint16_t>(raw.ss_family);
    if (bytes > 0)
        std::memcpy(value.raw.data(), &raw, (std::min)(static_cast<std::size_t>(bytes), value.raw.size()));
    tcp_tuple_listener_v1::Tuple parsed{};
    if (sockets::ParseTuple(raw, bytes, parsed))
        value.parsed = {parsed.family, parsed.scope, parsed.port, parsed.address};
    return value;
}
inline Address Name(SOCKET socket, bool peer) noexcept {
    sockaddr_storage raw{};
    int bytes = static_cast<int>(sizeof(raw));
    auto* address = reinterpret_cast<sockaddr*>(&raw);
    const auto call = Winsock(peer ? getpeername(socket, address, &bytes) :
                                     getsockname(socket, address, &bytes));
    return Capture(raw, bytes, call);
}
inline bool SetNonblocking(SOCKET socket, Call& call) noexcept {
    u_long nonblocking = 1;
    call = Winsock(ioctlsocket(socket, static_cast<long>(FIONBIO), &nonblocking));
    return call.returned == 0;
}
inline std::uint64_t Now() noexcept { return sockets::Filetime(); }
inline int NativeAddress(const plan::Tuple& endpoint, sockaddr_storage& storage) noexcept {
    if (endpoint.family == 6) {
        auto& value = *reinterpret_cast<sockaddr_in6*>(&storage);
        value.sin6_family = AF_INET6;
        value.sin6_port = htons(static_cast<u_short>(endpoint.port));
        std::memcpy(&value.sin6_addr, endpoint.address.data(), sizeof(value.sin6_addr));
        return static_cast<int>(sizeof(value));
    }
    auto& value = *reinterpret_cast<sockaddr_in*>(&storage);
    value.sin_family = AF_INET;
    value.sin_port = htons(static_cast<u_short>(endpoint.port));
    std::memcpy(&value.sin_addr, endpoint.address.data(), sizeof(value.sin_addr));
    return static_cast<int>(sizeof(value));
}
} // namespace detail

// The receiver owns all of its sockets on a separate thread inside the
// supervised worker. Rows are immutable after release publication.
template <bool Datagram = false>
class Session {
    static constexpr DWORD kSelectSliceMs = 25, kExchangeMs = 2500, kPublishMs = 250;
    native::WorkerContext context_{};
    native::Handle ready_{}, progress_{};
    std::thread thread_{};
    std::atomic<bool> stop_{false}, running_{false};
    std::atomic<std::uint32_t> published_{0};
    std::array<std::string, plan::kCaseCount> requests_{}, replies_{};
    std::array<bool, plan::kCaseCount> seen_{};
    Snapshot snapshot_{};
    bool started_ = false;

    void Fail(Failure failure, DWORD code) noexcept {
        if (snapshot_.failure == Failure::None) {
            snapshot_.failure = failure;
            snapshot_.error = code;
        }
    }

    bool Prepare(sockets::Socket& owned, std::size_t index) {
        auto& setup = snapshot_.setup[index];
        const auto endpoint = plan::ServerTuple(kEndpoints[index]);
        const bool ipv6 = endpoint.family == 6;
        owned.value = WSASocketW(ipv6 ? AF_INET6 : AF_INET, Datagram ? SOCK_DGRAM : SOCK_STREAM,
            Datagram ? IPPROTO_UDP : IPPROTO_TCP,
            nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
        setup.created = detail::Winsock(owned.value == INVALID_SOCKET ? SOCKET_ERROR : 0);
        setup.socket = static_cast<std::uint64_t>(owned.value);
        if (setup.created.returned) {
            Fail(Failure::Socket, setup.created.error);
            return false;
        }
        const DWORD enabled = 1;
        const auto* option = reinterpret_cast<const char*>(&enabled);
        constexpr int option_bytes = static_cast<int>(sizeof(enabled));
        setup.exclusive = detail::Winsock(setsockopt(owned.value, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
            option, option_bytes));
        if (setup.exclusive.returned) {
            Fail(Failure::Exclusive, setup.exclusive.error);
            return false;
        }
        if (ipv6) {
            setup.v6_only = detail::Winsock(setsockopt(owned.value, IPPROTO_IPV6, IPV6_V6ONLY,
                option, option_bytes));
            if (setup.v6_only.returned) {
                Fail(Failure::V6Only, setup.v6_only.error);
                return false;
            }
        }
        sockaddr_storage address{};
        const int bytes = detail::NativeAddress(endpoint, address);
        setup.bound = detail::Winsock(bind(owned.value, reinterpret_cast<const sockaddr*>(&address), bytes));
        if (setup.bound.returned) {
            Fail(Failure::Bind, setup.bound.error);
            return false;
        }
        setup.local = detail::Name(owned.value, false);
        if (!tuple::SameTuple(setup.local.parsed, endpoint)) {
            Fail(Failure::BoundName, setup.local.call.error ? setup.local.call.error : ERROR_INVALID_DATA);
            return false;
        }
        if (!detail::SetNonblocking(owned.value, setup.nonblocking)) {
            Fail(Failure::Nonblocking, setup.nonblocking.error);
            return false;
        }
        if constexpr (!Datagram) {
            setup.listening = detail::Winsock(listen(owned.value, 8));
            if (setup.listening.returned) {
                Fail(Failure::Listen, setup.listening.error);
                return false;
            }
        }
        return true;
    }

    bool Active() noexcept {
        if (!context_.Alive()) {
            Fail(Failure::Control, ERROR_OPERATION_ABORTED);
            return false;
        }
        snapshot_.stop_seen = stop_.load(std::memory_order_acquire);
        return !snapshot_.stop_seen;
    }

    bool Transfer(SOCKET socket, Exchange& row, ULONGLONG started, bool reply) {
        auto& clock = reply ? row.reply : row.receive;
        auto& calls = reply ? row.reply_calls : row.receive_calls;
        auto& last = reply ? row.last_reply : row.last_receive;
        auto& count = reply ? row.sent : row.received;
        const auto stage = reply ? Failure::Reply : Failure::Receive;
        clock.first = detail::Now();
        while (count < kWireBytes) {
            if (!Active()) {
                row.failure = Failure::Control;
                row.error = ERROR_OPERATION_ABORTED;
                break;
            }
            const DWORD remaining = native::Remaining(started, kExchangeMs);
            if (!remaining) {
                row.failure = Failure::Timeout;
                row.error = WSAETIMEDOUT;
                break;
            }
            fd_set ready{};
            FD_SET(socket, &ready);
            const DWORD milliseconds = (std::min)(kSelectSliceMs, remaining);
            timeval timeout{0, static_cast<long>(milliseconds * 1000)};
            const auto selected = detail::Winsock(select(0, reply ? nullptr : &ready,
                reply ? &ready : nullptr, nullptr, &timeout));
            if (selected.returned == 0) continue;
            if (selected.returned == SOCKET_ERROR) {
                row.failure = Failure::Select;
                row.error = selected.error;
                break;
            }
            last = detail::Winsock(reply ?
                send(socket, row.ack.data() + count, static_cast<int>(row.ack.size() - count), 0) :
                recv(socket, row.request.data() + count, static_cast<int>(row.request.size() - count), 0));
            ++calls;
            if (last.error == WSAEWOULDBLOCK) continue;
            if (last.returned <= 0) {
                row.failure = last.returned == 0 ? Failure::Eof : stage;
                row.error = last.error ? last.error : ERROR_HANDLE_EOF;
                break;
            }
            count += static_cast<std::uint32_t>(last.returned);
        }
        clock.last = detail::Now();
        if (row.failure == Failure::None && !native::Remaining(started, kExchangeMs)) {
            row.failure = Failure::Timeout;
            row.error = WSAETIMEDOUT;
        }
        return row.failure == Failure::None;
    }

    void ExchangeFrame(SOCKET socket, Exchange& row) {
        const auto started = GetTickCount64();
        const BOOL private_socket = SetHandleInformation(reinterpret_cast<HANDLE>(socket),
            HANDLE_FLAG_INHERIT, 0);
        row.no_inherit = {private_socket ? 0 : -1, private_socket ? 0u : GetLastError(), true};
        if (!private_socket) {
            row.failure = Failure::Inherit;
            row.error = row.no_inherit.error;
            return;
        }
        if (!detail::SetNonblocking(socket, row.nonblocking)) {
            row.failure = Failure::Nonblocking;
            row.error = row.nonblocking.error;
            return;
        }
        row.local = detail::Name(socket, false);
        row.peer = detail::Name(socket, true);
        if (row.local.call.returned || row.peer.call.returned) {
            row.failure = row.local.call.returned ? Failure::LocalName : Failure::PeerName;
            row.error = row.local.call.returned ? row.local.call.error : row.peer.call.error;
            return;
        }
        const auto endpoint = plan::ServerTuple(kEndpoints[row.listener]);
        auto expected_peer = endpoint;
        expected_peer.port = row.peer.parsed.port;
        if (!expected_peer.port || expected_peer.port == endpoint.port ||
            !tuple::SameTuple(row.local.parsed, endpoint) ||
            !tuple::SameTuple(row.peer.parsed, expected_peer) ||
            !tuple::SameTuple(row.peer_at_accept.parsed, expected_peer)) {
            row.failure = Failure::EndpointMismatch;
            row.error = ERROR_INVALID_DATA;
            return;
        }
        if (!Transfer(socket, row, started, false)) return;
        if (PrepareReply(row, endpoint)) row.complete = Transfer(socket, row, started, true);
    }

    bool PrepareReply(Exchange& row, const plan::Tuple& endpoint) {
        const std::string_view request(row.request.data(), row.received);
        const auto match = std::find(requests_.begin(), requests_.end(), request);
        if (match == requests_.end()) {
            row.failure = Failure::InvalidFrame;
            row.error = ERROR_INVALID_DATA;
            return false;
        }
        row.index = static_cast<std::uint32_t>(match - requests_.begin());
        if (seen_[row.index]) {
            row.failure = Failure::Duplicate;
            row.error = ERROR_ALREADY_EXISTS;
            return false;
        }
        if (!tuple::SameTuple(endpoint, plan::ServerTuple(plan::Planned(row.index).route))) {
            row.failure = Failure::Route;
            row.error = ERROR_INVALID_DATA;
            return false;
        }
        seen_[row.index] = true;
        std::copy(replies_[row.index].begin(), replies_[row.index].end(), row.ack.begin());
        return true;
    }

    void Publish(Exchange& row) noexcept {
        if (row.failure != Failure::None) Fail(row.failure, row.error);
        published_.store(++snapshot_.count, std::memory_order_release);
        if (!SetEvent(progress_.value)) Fail(Failure::Signal, GetLastError());
    }

    void ReceiveDatagram(SOCKET socket, std::size_t index) {
        Exchange row{};
        row.listener = static_cast<std::uint32_t>(index);
        row.socket = static_cast<std::uint64_t>(socket);
        row.local = detail::Name(socket, false);
        sockaddr_storage raw{};
        int bytes = static_cast<int>(sizeof(raw));
        auto* peer = reinterpret_cast<sockaddr*>(&raw);
        row.receive.first = detail::Now();
        row.last_receive = detail::Winsock(recvfrom(socket, row.request.data(),
            static_cast<int>(row.request.size()), 0, peer, &bytes));
        row.receive.last = detail::Now();
        if (row.last_receive.error == WSAEWOULDBLOCK) return;
        ++row.receive_calls;
        const auto endpoint = plan::ServerTuple(kEndpoints[index]);
        if (row.last_receive.returned == SOCKET_ERROR) {
            row.failure = Failure::Receive;
            row.error = row.last_receive.error;
        } else if (snapshot_.count == plan::kCaseCount) {
            row.failure = Failure::Overflow;
            row.error = ERROR_BUFFER_OVERFLOW;
        } else {
            row.received = static_cast<std::uint32_t>(row.last_receive.returned);
            row.peer = detail::Capture(raw, bytes, {0, 0, true});
            auto expected_peer = endpoint;
            expected_peer.port = row.peer.parsed.port;
            if (!expected_peer.port || expected_peer.port == endpoint.port ||
                !tuple::SameTuple(row.local.parsed, endpoint) ||
                !tuple::SameTuple(row.peer.parsed, expected_peer)) {
                row.failure = Failure::EndpointMismatch;
                row.error = ERROR_INVALID_DATA;
            } else if (PrepareReply(row, endpoint)) {
                row.reply.first = detail::Now();
                row.last_reply = detail::Winsock(sendto(socket, row.ack.data(),
                    static_cast<int>(row.ack.size()), 0, peer, bytes));
                row.reply.last = detail::Now();
                ++row.reply_calls;
                if (row.last_reply.returned == static_cast<int>(kWireBytes)) {
                    row.sent = static_cast<std::uint32_t>(row.last_reply.returned);
                    row.complete = true;
                } else {
                    row.failure = Failure::Reply;
                    row.error = row.last_reply.error ? row.last_reply.error : ERROR_INVALID_DATA;
                }
            }
        }
        auto& entry = snapshot_.exchanges[snapshot_.count];
        entry = row;
        Publish(entry);
    }

    void Accept(SOCKET listener, std::size_t endpoint) {
        sockets::Socket owned;
        sockaddr_storage raw{};
        int bytes = static_cast<int>(sizeof(raw));
        const auto began = detail::Now();
        owned.value = accept(listener, reinterpret_cast<sockaddr*>(&raw), &bytes);
        const auto accepted = detail::Winsock(owned.value == INVALID_SOCKET ? SOCKET_ERROR : 0);
        const auto ended = detail::Now();
        if (accepted.error == WSAEWOULDBLOCK) return;
        auto& row = snapshot_.exchanges[snapshot_.count];
        row.listener = static_cast<std::uint32_t>(endpoint);
        row.socket = static_cast<std::uint64_t>(owned.value);
        row.accepted = {began, ended};
        row.peer_at_accept = detail::Capture(raw, bytes, accepted);
        if (accepted.returned) {
            row.failure = Failure::Accept;
            row.error = accepted.error;
        } else if (snapshot_.count == plan::kCaseCount) {
            row.failure = Failure::Overflow;
            row.error = ERROR_BUFFER_OVERFLOW;
        } else {
            ExchangeFrame(owned.value, row);
        }
        row.close_error = owned.Close();
        if (row.close_error && row.failure == Failure::None) {
            row.failure = Failure::ClientClose;
            row.error = row.close_error;
            row.complete = false;
        }
        Publish(row);
    }

    void Serve(const std::array<sockets::Socket, kEndpoints.size()>& owned) {
        while (snapshot_.failure == Failure::None && Active()) {
            fd_set ready{};
            for (const auto& endpoint : owned) FD_SET(endpoint.value, &ready);
            timeval timeout{0, static_cast<long>(kSelectSliceMs * 1000)};
            const auto selected = detail::Winsock(select(0, &ready, nullptr, nullptr, &timeout));
            if (selected.returned == SOCKET_ERROR) {
                Fail(Failure::Select, selected.error);
                return;
            }
            if (selected.returned == 0) continue;
            for (std::size_t index = 0; index < owned.size(); ++index) {
                if (!Active()) return;
                if (FD_ISSET(owned[index].value, &ready)) {
                    if constexpr (Datagram) ReceiveDatagram(owned[index].value, index);
                    else Accept(owned[index].value, index);
                }
                if (snapshot_.failure != Failure::None) return;
            }
        }
    }

    void Run() noexcept {
        std::array<sockets::Socket, kEndpoints.size()> owned{};
        bool winsock = false;
        try {
            snapshot_.pid = GetCurrentProcessId();
            snapshot_.thread_id = GetCurrentThreadId();
            snapshot_.created = native::Created(GetCurrentProcess());
            snapshot_.started = detail::Now();
            if (!snapshot_.pid || !snapshot_.thread_id || !snapshot_.created)
                Fail(Failure::ThreadIdentity, ERROR_INVALID_DATA);
            if (snapshot_.failure == Failure::None && Active()) {
                WSADATA data{};
                snapshot_.winsock_start = static_cast<DWORD>(WSAStartup(MAKEWORD(2, 2), &data));
                winsock = snapshot_.winsock_start == 0;
                if (!winsock || data.wVersion != MAKEWORD(2, 2))
                    Fail(Failure::WinsockStartup, winsock ? WSAVERNOTSUPPORTED : snapshot_.winsock_start);
            }
            for (std::size_t index = 0; index < owned.size() &&
                    snapshot_.failure == Failure::None && Active(); ++index)
                if (!Prepare(owned[index], index)) break;
            if (snapshot_.failure == Failure::None && Active()) {
                snapshot_.ready = true;
                running_.store(true, std::memory_order_release);
                if (SetEvent(ready_.value)) Serve(owned);
                else Fail(Failure::Signal, GetLastError());
            }
        } catch (const native::Error& error) {
            Fail(Failure::ThreadIdentity, error.code);
        } catch (...) {
            Fail(Failure::Unexpected, ERROR_UNHANDLED_EXCEPTION);
        }
        running_.store(false, std::memory_order_release);
        for (std::size_t index = 0; index < owned.size(); ++index) {
            auto& setup = snapshot_.setup[index];
            setup.close_error = owned[index].Close();
            if (setup.close_error) Fail(Failure::ListenerClose, setup.close_error);
        }
        if (winsock && WSACleanup() == SOCKET_ERROR) {
            snapshot_.winsock_cleanup = static_cast<DWORD>(WSAGetLastError());
            Fail(Failure::WinsockCleanup, snapshot_.winsock_cleanup);
        }
        if (!SetEvent(ready_.value) || !SetEvent(progress_.value)) Fail(Failure::Signal, GetLastError());
        snapshot_.finished = detail::Now();
        snapshot_.sealed = true;
        snapshot_.normal = snapshot_.ready && snapshot_.stop_seen && snapshot_.failure == Failure::None;
    }

    void Finish() noexcept {
        stop_.store(true, std::memory_order_release);
        if (thread_.joinable()) thread_.join();
        if (!ready_.Close()) Fail(Failure::HandleClose, GetLastError());
        if (!progress_.Close()) Fail(Failure::HandleClose, GetLastError());
        if (snapshot_.failure != Failure::None) snapshot_.normal = false;
    }

public:
    Session() = default;
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    ~Session() { Finish(); }

    void Start(std::string_view nonce, const native::WorkerContext& context) {
        if (started_ || stop_.load(std::memory_order_acquire) || !plan::ValidNonce(nonce))
            throw native::Error("mapped_listener_start_once_and_nonce", ERROR_INVALID_DATA);
        context.RequireAlive();
        if (!native::InJob(GetCurrentProcess(), nullptr))
            throw native::Error("mapped_listener_supervised_worker_required", ERROR_INVALID_DATA);
        context_ = context;
        for (std::uint32_t index = 0; index < plan::kCaseCount; ++index) {
            requests_[index] = plan::Frame(false, nonce, index);
            replies_[index] = plan::Frame(true, nonce, index);
            if (requests_[index].size() != kWireBytes || replies_[index].size() != kWireBytes)
                throw native::Error("mapped_listener_frame_size", ERROR_INVALID_DATA);
        }
        ready_ = native::Handle(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        native::Require(ready_.Valid(), "mapped_listener_ready_event");
        progress_ = native::Handle(CreateEventW(nullptr, FALSE, FALSE, nullptr));
        native::Require(progress_.Valid(), "mapped_listener_progress_event");
        started_ = true;
        thread_ = std::thread(&Session::Run, this);
        const auto budget = (std::min)(DWORD{5000}, native::Remaining(context.started, context.execution_ms));
        const DWORD result = WaitForSingleObject(ready_.value, budget);
        if (result != WAIT_OBJECT_0)
            throw native::Error("mapped_listener_ready_wait", result == WAIT_TIMEOUT ? WAIT_TIMEOUT : GetLastError());
        Verify();
    }

    void Verify() const {
        context_.RequireAlive();
        if (!running_.load(std::memory_order_acquire))
            throw native::Error("mapped_listener_not_running", ERROR_PROCESS_ABORTED);
    }

    bool Read(std::uint32_t index, Exchange& exchange) const {
        if (index >= plan::kCaseCount) return false;
        Verify();
        const auto started = GetTickCount64();
        while (true) {
            const auto count = published_.load(std::memory_order_acquire);
            for (std::uint32_t current = 0; current < count; ++current) {
                const auto& row = snapshot_.exchanges[current];
                if (row.index == index && row.complete) {
                    exchange = row;
                    return true;
                }
            }
            const DWORD remaining = native::Remaining(started, kPublishMs);
            if (!remaining || !running_.load(std::memory_order_acquire)) return false;
            if (WaitForSingleObject(progress_.value, remaining) != WAIT_OBJECT_0) return false;
        }
    }

    Snapshot Stop() noexcept {
        Finish();
        return snapshot_;
    }
};
} // namespace cng::p0::tcp_mapped_loopback_listener_v1
