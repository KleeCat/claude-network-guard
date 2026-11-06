#pragma once

#include "a750p0_tcp_tuple_listener_windows_v1.hpp"
#include "a750p0_tcp_established_v1.hpp"

#include <algorithm>
#include <limits>
#include <memory>

namespace cng::p0::tcp_established_listener_v1 {
namespace protocol = tcp_established_v1;
namespace tcp = protocol::tcp;
namespace fixed = tcp_tuple_listener_v1;

inline constexpr wchar_t kRole[] = L"--p0-tcp-established-listener";
inline constexpr auto kUnrecognized = (std::numeric_limits<std::uint32_t>::max)();
inline constexpr std::size_t kFrameCapacity = protocol::kPlan.size() + protocol::kFlowCount;
inline constexpr std::size_t kIoCapacity = 64;
inline constexpr DWORD kObservationWaitMs = 250;
static_assert(protocol::kFlowCount + 2 <= FD_SETSIZE);
static_assert(static_cast<std::uint32_t>(tcp::Destination::Tcp4) == 0 &&
              static_cast<std::uint32_t>(tcp::Destination::Tcp6) == 1);

struct ApiResult {
    std::int32_t returned = 0;
    std::uint32_t error = 0;
};

enum class End : std::uint32_t { Open, Stop, Eof, ReceiveError, ReplyError, Rejected, ServiceError };
enum class FrameState : std::uint32_t { Receiving, Replying, Complete, Partial, Rejected };

struct AcceptRecord {
    protocol::SocketIdentity socket{};
    protocol::Interval call{};
    std::uint32_t endpoint = 0;
    std::uint64_t handle = 0;
    ApiResult accepted{}, local_name{}, peer_name{}, no_inherit{}, nonblocking{};
    std::uint32_t accept_peer_bytes = 0, local_bytes = 0, peer_bytes = 0;
    tcp::Tuple accept_peer{};
    bool qualified = false;
};

struct FrameRecord {
    std::uint32_t ordinal = 0, invocation = kUnrecognized, received = 0, sent = 0;
    protocol::Interval receive{}, reply{};
    std::array<char, tcp::kWireBytes> request{}, ack{};
    std::array<ApiResult, kIoCapacity> reads{}, writes{};
    std::uint32_t receive_calls = 0, reply_calls = 0;
    FrameState state = FrameState::Receiving;
};

struct TerminalRecord {
    std::uint32_t ordinal = 0, invocation = kUnrecognized;
    std::uint64_t time = 0;
    End reason = End::Open;
    ApiResult last_io{};
    DWORD close_error = 0;
};

struct Snapshot {
    fixed::ListenerIdentity parent{}, producer{};
    std::array<char, 33> nonce{};
    std::array<fixed::Setup, 2> setup{};
    std::array<AcceptRecord, protocol::kFlowCount> accepted{};
    std::array<FrameRecord, kFrameCapacity> frames{};
    std::array<FrameRecord, protocol::kFlowCount> in_flight{};
    std::array<TerminalRecord, protocol::kFlowCount> terminals{};
    std::uint32_t accepted_count = 0, frame_count = 0, accept_attempts = 0, accept_would_block = 0;
    protocol::Interval lifetime{}, last_accept{};
    ApiResult last_accept_result{};
    std::array<ApiResult, 2> last_select{};
    std::array<DWORD, 2> listener_close_errors{};
    std::array<char, 96> failure_stage{};
    DWORD failure = 0, winsock_start_error = 0, winsock_close_error = 0;
    bool owners_verified = false, overflow = false, stop_seen = false, sealed = false;
};

struct StopResult {
    DWORD exit_code = STILL_ACTIVE;
    DWORD signal_error = 0, wait_error = 0, terminate_error = 0, job_error = 0, close_error = 0;
    bool process_started = false, process_stopped = false, job_empty = false;
    bool forced = false, stable = false, normal = false;
};

namespace detail {
inline constexpr DWORD kMagic = 0xC7507401u;
struct Shared {
    DWORD magic = kMagic, bytes = static_cast<DWORD>(sizeof(Shared));
    ULONGLONG worker_started = 0;
    DWORD worker_ms = 0;
    volatile LONG accepted_published = 0, frames_published = 0;
    Snapshot snapshot{};
};
static_assert(std::is_trivially_copyable_v<Shared>);

struct View {
    Shared* value;
    explicit View(HANDLE mapping) : value(static_cast<Shared*>(MapViewOfFile(mapping,
        FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(Shared)))) {
        native::Require(value != nullptr, "established_listener_map");
    }
    View(const View&) = delete;
    View& operator=(const View&) = delete;
    ~View() { (void)Close(); }
    bool Close() noexcept {
        auto* mapped = std::exchange(value, nullptr);
        return !mapped || UnmapViewOfFile(mapped) != FALSE;
    }
};

inline std::uint64_t Now() noexcept { return fixed::detail::Filetime(); }
inline bool SameProcess(HANDLE handle, const fixed::ListenerIdentity& identity) {
    return identity.pid && identity.created && GetProcessId(handle) == identity.pid &&
        native::Created(handle) == identity.created;
}

inline ApiResult Winsock(int result) noexcept {
    return {result, result == SOCKET_ERROR ? static_cast<std::uint32_t>(WSAGetLastError()) : 0u};
}

inline tcp::Tuple Tuple(const sockaddr_storage& raw, int bytes) noexcept {
    fixed::Tuple parsed{};
    if (!fixed::detail::ParseTuple(raw, bytes, parsed)) return {};
    return {parsed.family, parsed.scope, parsed.port, parsed.address};
}

struct Stream {
    fixed::detail::Socket socket{};
    std::uint32_t flow = kUnrecognized, last = kUnrecognized;
};

class Receiver {
    Shared& shared_;
    Snapshot& out_;
    std::array<fixed::detail::Socket, 2> listeners_{};
    std::array<Stream, protocol::kFlowCount> streams_{};
    std::array<std::string, protocol::kPlan.size()> requests_{}, replies_{};
    std::array<bool, protocol::kPlan.size()> seen_{};
    std::array<bool, protocol::kFlowCount> bound_{};

    void Publish(std::size_t slot) {
        auto& frame = out_.in_flight[slot];
        if (out_.frame_count == out_.frames.size()) {
            out_.overflow = true;
            throw native::Error("established_listener_frame_capacity", ERROR_BUFFER_OVERFLOW);
        }
        out_.frames[out_.frame_count] = frame;
        ++out_.frame_count;
        InterlockedExchange(&shared_.frames_published, static_cast<LONG>(out_.frame_count));
        frame = {};
        frame.ordinal = out_.accepted[slot].socket.ordinal;
    }

    void Close(std::size_t slot, End why, ApiResult last = {}) noexcept {
        auto& stream = streams_[slot];
        if (stream.socket.value == INVALID_SOCKET) return;
        auto& terminal = out_.terminals[slot];
        terminal = {out_.accepted[slot].socket.ordinal, stream.last, Now(), why, last, stream.socket.Close()};
    }

    void EndFrame(std::size_t slot, End why, ApiResult last = {}) {
        auto& frame = out_.in_flight[slot];
        if (frame.received) {
            frame.state = why == End::Rejected ? FrameState::Rejected : FrameState::Partial;
            Publish(slot);
        }
        Close(slot, why, last);
    }

    void Accept(std::size_t endpoint) {
        sockaddr_storage remote{};
        int remote_bytes = static_cast<int>(sizeof(remote));
        const auto began = Now();
        fixed::detail::Socket incoming;
        incoming.value = accept(listeners_[endpoint].value, reinterpret_cast<sockaddr*>(&remote), &remote_bytes);
        const auto result = Winsock(incoming.value == INVALID_SOCKET ? SOCKET_ERROR : 0);
        const protocol::Interval call{began, Now()};
        ++out_.accept_attempts;
        out_.last_accept = call;
        out_.last_accept_result = result;
        if (result.returned == SOCKET_ERROR && result.error == WSAEWOULDBLOCK) {
            ++out_.accept_would_block;
            return;
        }
        if (result.returned == SOCKET_ERROR) throw native::Error("established_listener_accept", result.error);
        if (out_.accepted_count == out_.accepted.size()) {
            out_.overflow = true;
            throw native::Error("established_listener_accept_capacity", ERROR_BUFFER_OVERFLOW);
        }
        const auto slot = out_.accepted_count;
        auto& row = out_.accepted[slot];
        row.call = call;
        row.socket.ordinal = slot + 1;
        row.socket.process = out_.producer.pid;
        row.socket.creation = out_.producer.created;
        row.endpoint = static_cast<std::uint32_t>(endpoint);
        row.handle = static_cast<std::uint64_t>(incoming.value);
        row.accepted = result;
        row.accept_peer_bytes = remote_bytes > 0 ? static_cast<std::uint32_t>(remote_bytes) : 0u;
        row.accept_peer = Tuple(remote, remote_bytes);
        streams_[slot].socket.value = std::exchange(incoming.value, INVALID_SOCKET);
        const auto socket = streams_[slot].socket.value;
        sockaddr_storage local{}, peer{};
        int local_bytes = static_cast<int>(sizeof(local)), peer_bytes = static_cast<int>(sizeof(peer));
        row.local_name = Winsock(getsockname(socket, reinterpret_cast<sockaddr*>(&local), &local_bytes));
        row.peer_name = Winsock(getpeername(socket, reinterpret_cast<sockaddr*>(&peer), &peer_bytes));
        row.local_bytes = local_bytes > 0 ? static_cast<std::uint32_t>(local_bytes) : 0u;
        row.peer_bytes = peer_bytes > 0 ? static_cast<std::uint32_t>(peer_bytes) : 0u;
        if (!row.local_name.returned) row.socket.local = Tuple(local, local_bytes);
        if (!row.peer_name.returned) row.socket.peer = Tuple(peer, peer_bytes);
        const BOOL private_handle = SetHandleInformation(reinterpret_cast<HANDLE>(socket), HANDLE_FLAG_INHERIT, 0);
        row.no_inherit = {private_handle ? 0 : -1, private_handle ? 0u : GetLastError()};
        u_long nonblocking = 1;
        row.nonblocking = Winsock(ioctlsocket(socket, FIONBIO, &nonblocking));
        const auto destination = endpoint ? tcp::Destination::Tcp6 : tcp::Destination::Tcp4;
        row.qualified = !row.local_name.returned && !row.peer_name.returned && !row.no_inherit.returned &&
            !row.nonblocking.returned && tcp::ExactSource(row.socket.local, destination) &&
            tcp::ExactSource(row.socket.peer, destination) && tcp::SameTuple(row.socket.peer, row.accept_peer) &&
            row.socket.local.port == tcp::Port(destination) && row.socket.local.port != row.socket.peer.port;
        out_.in_flight[slot].ordinal = row.socket.ordinal;
        ++out_.accepted_count;
        InterlockedExchange(&shared_.accepted_published, static_cast<LONG>(out_.accepted_count));
        if (!row.qualified) {
            Close(slot, End::Rejected);
            throw native::Error("established_listener_accepted_tuple_or_setup", ERROR_INVALID_DATA);
        }
    }

    void Match(std::size_t slot) {
        auto& stream = streams_[slot];
        auto& frame = out_.in_flight[slot];
        const auto request = std::string_view(frame.request.data(), frame.request.size());
        const auto found = std::find(requests_.begin(), requests_.end(), request);
        if (found != requests_.end()) frame.invocation = static_cast<std::uint32_t>(found - requests_.begin());
        if (frame.invocation == kUnrecognized) {
            EndFrame(slot, End::Rejected);
            return;
        }
        const auto& planned = protocol::kPlan[frame.invocation];
        const bool family_matches = out_.accepted[slot].endpoint == static_cast<std::uint32_t>(planned.destination);
        const bool flow_matches = stream.flow == kUnrecognized ? planned.first_exchange && !bound_[planned.flow] :
            !planned.first_exchange && stream.flow == planned.flow && stream.last < frame.invocation;
        if (!family_matches || !flow_matches || seen_[frame.invocation]) {
            EndFrame(slot, End::Rejected);
            return;
        }
        seen_[frame.invocation] = true;
        bound_[planned.flow] = true;
        stream.flow = planned.flow;
        stream.last = frame.invocation;
        frame.state = FrameState::Replying;
    }

    void Receive(std::size_t slot) {
        auto& frame = out_.in_flight[slot];
        if (frame.receive_calls == frame.reads.size()) {
            out_.overflow = true;
            throw native::Error("established_listener_receive_capacity", ERROR_BUFFER_OVERFLOW);
        }
        const auto began = Now();
        const auto result = Winsock(recv(streams_[slot].socket.value, frame.request.data() + frame.received,
            static_cast<int>(frame.request.size() - frame.received), 0));
        const auto ended = Now();
        frame.reads[frame.receive_calls++] = result;
        if (result.returned == SOCKET_ERROR && result.error == WSAEWOULDBLOCK) return;
        if (result.returned <= 0) {
            EndFrame(slot, result.returned == 0 ? End::Eof : End::ReceiveError, result);
            return;
        }
        if (!frame.received) frame.receive.first = began;
        frame.receive.last = ended;
        frame.received += static_cast<std::uint32_t>(result.returned);
        if (frame.received == frame.request.size()) Match(slot);
    }

    void Reply(std::size_t slot) {
        auto& frame = out_.in_flight[slot];
        if (frame.reply_calls == frame.writes.size()) {
            out_.overflow = true;
            throw native::Error("established_listener_reply_capacity", ERROR_BUFFER_OVERFLOW);
        }
        const auto& exact = replies_[frame.invocation];
        const auto began = Now();
        const auto result = Winsock(send(streams_[slot].socket.value, exact.data() + frame.sent,
            static_cast<int>(exact.size() - frame.sent), 0));
        const auto ended = Now();
        frame.writes[frame.reply_calls++] = result;
        if (result.returned == SOCKET_ERROR && result.error == WSAEWOULDBLOCK) return;
        if (result.returned <= 0) {
            EndFrame(slot, End::ReplyError, result);
            return;
        }
        if (!frame.sent) frame.reply.first = began;
        frame.reply.last = ended;
        std::copy_n(exact.data() + frame.sent, result.returned, frame.ack.data() + frame.sent);
        frame.sent += static_cast<std::uint32_t>(result.returned);
        if (frame.sent == frame.ack.size()) {
            frame.state = FrameState::Complete;
            Publish(slot);
        }
    }

    bool Poll(std::size_t endpoint) {
        fd_set readable{}, writable{};
        FD_ZERO(&readable);
        FD_ZERO(&writable);
        const auto listener = listeners_[endpoint].value;
        FD_SET(listener, &readable);
        for (std::size_t slot = 0; slot < out_.accepted_count; ++slot) {
            const auto socket = streams_[slot].socket.value;
            if (socket == INVALID_SOCKET || out_.accepted[slot].endpoint != endpoint) continue;
            if (out_.in_flight[slot].state == FrameState::Replying) FD_SET(socket, &writable);
            else FD_SET(socket, &readable);
        }
        timeval timeout{};
        const auto selected = Winsock(select(0, &readable, writable.fd_count ? &writable : nullptr, nullptr, &timeout));
        out_.last_select[endpoint] = selected;
        if (selected.returned == SOCKET_ERROR) throw native::Error("established_listener_select", selected.error);
        if (!selected.returned) return false;
        // Service the readiness snapshot before accepting sockets whose raw handles may be reused.
        for (std::size_t slot = 0; slot < out_.accepted_count; ++slot) {
            const auto socket = streams_[slot].socket.value;
            if (socket == INVALID_SOCKET || out_.accepted[slot].endpoint != endpoint) continue;
            if (FD_ISSET(socket, &readable)) Receive(slot);
            else if (FD_ISSET(socket, &writable)) Reply(slot);
        }
        if (FD_ISSET(listener, &readable)) Accept(endpoint);
        return true;
    }

    void Serve(HANDLE stop, HANDLE parent, HANDLE ready) {
        const std::string nonce(out_.nonce.data(), 32);
        native::Require(out_.nonce.back() == 0 && tcp::ValidNonce(nonce), "established_listener_nonce");
        for (std::uint32_t index = 0; index < protocol::kPlan.size(); ++index) {
            requests_[index] = protocol::Frame(false, nonce, index);
            replies_[index] = protocol::Frame(true, nonce, index);
            native::Require(requests_[index].size() == tcp::kWireBytes && replies_[index].size() == tcp::kWireBytes,
                            "established_listener_wire_size");
        }
        for (std::uint32_t index = 0; index < listeners_.size(); ++index)
            fixed::detail::Prepare(listeners_[index], index, out_.setup[index]);
        out_.owners_verified = fixed::OwnedExactly(fixed::ObserveEndpoints(out_.producer.pid));
        native::Require(out_.owners_verified, "established_listener_exact_endpoint_owners");
        native::Require(SetEvent(ready) != FALSE, "established_listener_ready_signal");
        HANDLE waiters[]{parent, stop};
        for (;;) {
            if (WaitForSingleObject(parent, 0) != WAIT_TIMEOUT)
                throw native::Error("established_listener_worker_exited", ERROR_PROCESS_ABORTED);
            const DWORD stopped = WaitForSingleObject(stop, 0);
            if (stopped == WAIT_OBJECT_0) {
                out_.stop_seen = true;
                return;
            }
            native::Require(stopped == WAIT_TIMEOUT, "established_listener_stop_handle");
            const auto left = native::Remaining(shared_.worker_started, shared_.worker_ms);
            if (!left) throw native::Error("established_listener_lifetime", WAIT_TIMEOUT);
            // Winsock requires the sockets in one select call to share a service provider.
            const bool tcp4_ready = Poll(0);
            const bool tcp6_ready = Poll(1);
            if (!tcp4_ready && !tcp6_ready)
                native::Require(WaitForMultipleObjects(2, waiters, FALSE, (std::min)(left, DWORD{5})) != WAIT_FAILED,
                                "established_listener_idle_wait");
        }
    }

public:
    explicit Receiver(Shared& shared) : shared_(shared), out_(shared.snapshot) {}

    int Run(HANDLE stop, HANDLE parent, HANDLE ready) noexcept {
        out_.lifetime.first = Now();
        WSADATA data{};
        out_.winsock_start_error = static_cast<DWORD>(WSAStartup(MAKEWORD(2, 2), &data));
        try {
            if (out_.winsock_start_error) throw native::Error("established_listener_wsa_start", out_.winsock_start_error);
            if (data.wVersion != MAKEWORD(2, 2)) throw native::Error("established_listener_wsa_version", WSAVERNOTSUPPORTED);
            Serve(stop, parent, ready);
        } catch (const native::Error& error) {
            out_.failure = error.code ? error.code : ERROR_INVALID_DATA;
            const auto stage = std::string_view(error.what()).substr(0, out_.failure_stage.size() - 1);
            std::copy(stage.begin(), stage.end(), out_.failure_stage.begin());
        } catch (...) {
            out_.failure = ERROR_UNHANDLED_EXCEPTION;
        }
        for (std::size_t slot = 0; slot < streams_.size(); ++slot) {
            const auto why = out_.stop_seen ? End::Stop : End::ServiceError;
            try { EndFrame(slot, why); }
            catch (...) {
                if (!out_.failure) out_.failure = ERROR_BUFFER_OVERFLOW;
                Close(slot, End::ServiceError);
            }
        }
        for (std::size_t index = 0; index < listeners_.size(); ++index)
            out_.listener_close_errors[index] = listeners_[index].Close();
        if (!out_.winsock_start_error) out_.winsock_close_error = Winsock(WSACleanup()).error;
        out_.lifetime.last = Now();
        out_.sealed = true;
        const bool stream_close_error = std::any_of(out_.terminals.begin(), out_.terminals.end(),
            [](const TerminalRecord& row) { return row.close_error != 0; });
        return out_.stop_seen && !out_.failure && !out_.overflow && !out_.winsock_close_error &&
            !out_.listener_close_errors[0] && !out_.listener_close_errors[1] && !stream_close_error ? 0 : 85;
    }
};
} // namespace detail

class Session {
    native::Settings limits_;
    native::Handle image_, mapping_, ready_, stop_, parent_, process_, thread_;
    std::unique_ptr<native::Job> job_;
    std::unique_ptr<detail::View> view_;
    std::unique_ptr<Snapshot> evidence_;
    fixed::ListenerIdentity parent_identity_{}, identity_{};
    StopResult result_{};
    bool started_ = false, stop_done_ = false;

    void Launch() {
        const auto executable = native::OwnExe(limits_);
        image_ = native::Handle(CreateFileW(executable.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        native::Require(image_.Valid(), "established_listener_image_pin");
        std::array<HANDLE, 4> allowed{mapping_.value, ready_.value, stop_.value, parent_.value};
        for (const auto handle : allowed) {
            DWORD flags = 0;
            native::Require(GetHandleInformation(handle, &flags) != FALSE && (flags & HANDLE_FLAG_INHERIT),
                            "established_listener_inherited_handle_flag");
        }
        SIZE_T bytes = 0;
        native::Require(!InitializeProcThreadAttributeList(nullptr, 2, 0, &bytes) &&
            GetLastError() == ERROR_INSUFFICIENT_BUFFER && bytes > 0, "established_listener_attribute_size");
        std::vector<std::max_align_t> storage((bytes + sizeof(std::max_align_t) - 1) / sizeof(std::max_align_t));
        auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        native::Require(InitializeProcThreadAttributeList(attributes, 2, 0, &bytes) != FALSE,
                        "established_listener_attributes");
        struct DeleteAttributes {
            LPPROC_THREAD_ATTRIBUTE_LIST value;
            ~DeleteAttributes() { DeleteProcThreadAttributeList(value); }
        } cleanup{attributes};
        native::Require(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            allowed.data(), sizeof(allowed), nullptr, nullptr) != FALSE, "established_listener_handle_allowlist");
        native::Require(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
            &job_->handle.value, sizeof(HANDLE), nullptr, nullptr) != FALSE, "established_listener_job_at_creation");
        std::wstring command = L"\"" + executable + L"\" " + kRole;
        for (const auto handle : allowed) command += L" " + std::to_wstring(reinterpret_cast<ULONG_PTR>(handle));
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        startup.lpAttributeList = attributes;
        PROCESS_INFORMATION process{};
        native::Require(CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE,
            CREATE_SUSPENDED | DETACHED_PROCESS | EXTENDED_STARTUPINFO_PRESENT,
            nullptr, nullptr, &startup.StartupInfo, &process) != FALSE, "established_listener_spawn");
        process_ = native::Handle(process.hProcess);
        thread_ = native::Handle(process.hThread);
        identity_ = {process.dwProcessId, native::Created(process_.value)};
        native::Require(detail::SameProcess(process_.value, identity_) && identity_.pid != parent_identity_.pid,
                        "established_listener_created_identity");
        native::VerifyImage(process_.value, limits_);
        native::Require(native::InJob(process_.value, job_->handle.value), "established_listener_created_in_job");
        view_->value->snapshot.producer = identity_;
        native::Require(ResumeThread(thread_.value) == 1, "established_listener_resume");
        native::Require(thread_.Close(), "established_listener_close_thread");
    }

    void ObserveEmpty(ULONGLONG began, DWORD budget) noexcept {
        try {
            result_.job_empty = job_ && job_->EmptyBefore(began, budget);
        } catch (const native::Error& error) {
            if (!result_.job_error) result_.job_error = error.code ? error.code : ERROR_INVALID_DATA;
        } catch (...) {
            if (!result_.job_error) result_.job_error = ERROR_UNHANDLED_EXCEPTION;
        }
    }

public:
    explicit Session(const native::Settings& limits) : limits_(limits) {}
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    ~Session() { (void)Stop(); }

    fixed::ListenerIdentity Identity() const noexcept { return identity_; }
    const Snapshot* Evidence() const noexcept { return result_.stable ? evidence_.get() : nullptr; }

    __declspec(noinline) void Start(const std::string& nonce, const native::WorkerContext& context) {
        native::Require(!started_ && !stop_done_ && tcp::ValidNonce(nonce), "established_listener_start_once");
        context.RequireAlive();
        native::Require(native::InJob(GetCurrentProcess(), nullptr), "established_listener_worker_job");
        started_ = true;
        evidence_ = std::make_unique<Snapshot>();
        SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
        mapping_ = native::Handle(CreateFileMappingW(INVALID_HANDLE_VALUE, &security, PAGE_READWRITE, 0,
            static_cast<DWORD>(sizeof(detail::Shared)), nullptr));
        native::Require(mapping_.Valid(), "established_listener_mapping_create");
        view_ = std::make_unique<detail::View>(mapping_.value);
        auto& shared = *new(view_->value) detail::Shared{};
        shared.worker_started = context.started;
        shared.worker_ms = context.execution_ms;
        parent_ = native::SelfObservation();
        parent_identity_ = {GetCurrentProcessId(), native::Created(GetCurrentProcess())};
        native::Require(detail::SameProcess(parent_.value, parent_identity_), "established_listener_parent_pin");
        shared.snapshot.parent = parent_identity_;
        std::copy(nonce.begin(), nonce.end(), shared.snapshot.nonce.begin());
        ready_ = native::Event();
        stop_ = native::Event();
        job_ = std::make_unique<native::Job>();
        context.RequireAlive();
        Launch();
        HANDLE waiters[]{process_.value, ready_.value};
        const auto ready_ms = (std::min)(DWORD{5000}, native::Remaining(context.started, context.execution_ms));
        native::Require(WaitForMultipleObjects(2, waiters, FALSE, ready_ms) == WAIT_OBJECT_0 + 1,
                        "established_listener_ready_wait");
        context.RequireAlive();
        Verify();
    }

    void Verify() const {
        native::Require(started_ && !stop_done_ && process_.Valid() && job_ &&
            detail::SameProcess(process_.value, identity_) && WaitForSingleObject(process_.value, 0) == WAIT_TIMEOUT &&
            native::InJob(process_.value, job_->handle.value) && job_->Active() == 1,
            "established_listener_held_alive");
        fixed::VerifyOwnedListener(identity_, limits_.executable_name);
    }

    bool ReadFrame(std::uint32_t invocation, const protocol::SocketIdentity& client,
                   AcceptRecord& accepted, FrameRecord& frame, DWORD timeout_ms = kObservationWaitMs) const noexcept {
        if (invocation >= protocol::kPlan.size() || !client.process || !client.creation || !client.ordinal ||
            !view_ || stop_done_ || !process_.Valid()) return false;
        const auto began = GetTickCount64();
        auto& shared = *view_->value;
        const auto budget = (std::min)(timeout_ms, kObservationWaitMs);
        for (;;) {
            // The child only appends. Publication gates every live copy of a row.
            const auto accepts = InterlockedCompareExchange(&shared.accepted_published, 0, 0);
            const auto frames = InterlockedCompareExchange(&shared.frames_published, 0, 0);
            if (accepts < 0 || frames < 0 || static_cast<std::size_t>(accepts) > shared.snapshot.accepted.size() ||
                static_cast<std::size_t>(frames) > shared.snapshot.frames.size()) return false;
            for (LONG index = 0; index < frames; ++index) {
                const auto& row = shared.snapshot.frames[static_cast<std::size_t>(index)];
                if (row.invocation != invocation || !row.ordinal || row.ordinal > static_cast<std::uint32_t>(accepts)) continue;
                const auto& pair = shared.snapshot.accepted[row.ordinal - 1];
                if (!pair.qualified || !tcp::SameTuple(pair.socket.local, client.peer) ||
                    !tcp::SameTuple(pair.socket.peer, client.local)) continue;
                accepted = pair;
                frame = row;
                return true;
            }
            if (!native::Remaining(began, budget) || !native::Remaining(shared.worker_started, shared.worker_ms) ||
                WaitForSingleObject(process_.value, 1) != WAIT_TIMEOUT) return false;
        }
    }

    __declspec(noinline) StopResult Stop() noexcept {
        if (stop_done_) return result_;
        stop_done_ = true;
        auto& result = result_;
        result.process_started = process_.Valid();
        if (result.process_started) {
            const auto began = GetTickCount64();
            const auto budget = (std::min)(limits_.cleanup_ms, DWORD{5000});
            if (!SetEvent(stop_.value)) result.signal_error = GetLastError();
            auto wait = WaitForSingleObject(process_.value, (std::min)(budget, DWORD{1500}));
            if (wait != WAIT_OBJECT_0) {
                result.forced = true;
                if (wait == WAIT_FAILED) result.wait_error = GetLastError();
                if (!TerminateJobObject(job_->handle.value, 85)) result.terminate_error = GetLastError();
                wait = WaitForSingleObject(process_.value, native::Remaining(began, budget));
            }
            result.process_stopped = wait == WAIT_OBJECT_0;
            if (!result.process_stopped && !result.wait_error)
                result.wait_error = wait == WAIT_FAILED ? GetLastError() : WAIT_TIMEOUT;
            if (result.process_stopped && !GetExitCodeProcess(process_.value, &result.exit_code))
                result.wait_error = GetLastError();
            ObserveEmpty(began, budget);
            if (!result.job_empty && !result.job_error) result.job_error = WAIT_TIMEOUT;
            if (result.process_stopped && result.job_empty && view_ && evidence_) {
                try {
                    auto& shared = *view_->value;
                    const auto accepts = InterlockedCompareExchange(&shared.accepted_published, 0, 0);
                    const auto frames = InterlockedCompareExchange(&shared.frames_published, 0, 0);
                    if (shared.magic == detail::kMagic && shared.bytes == sizeof(detail::Shared) &&
                        detail::SameProcess(process_.value, shared.snapshot.producer) &&
                        detail::SameProcess(parent_.value, shared.snapshot.parent) && accepts >= 0 && frames >= 0 &&
                        static_cast<std::size_t>(accepts) <= shared.snapshot.accepted.size() &&
                        static_cast<std::size_t>(frames) <= shared.snapshot.frames.size()) {
                        *evidence_ = shared.snapshot;
                        evidence_->accepted_count = static_cast<std::uint32_t>(accepts);
                        evidence_->frame_count = static_cast<std::uint32_t>(frames);
                        result.stable = true;
                    }
                } catch (...) {}
            }
        }
        if (job_ && !job_->handle.Close()) result.close_error = GetLastError();
        if (view_ && !view_->Close() && !result.close_error) result.close_error = GetLastError();
        for (auto* handle : {&thread_, &process_, &parent_, &stop_, &ready_, &mapping_, &image_})
            if (!handle->Close() && !result.close_error) result.close_error = GetLastError();
        result.normal = result.stable && evidence_->sealed && evidence_->stop_seen && !result.forced &&
            result.exit_code == 0 && !result.signal_error && !result.wait_error && !result.terminate_error &&
            !result.job_error && !result.close_error;
        return result;
    }
};

inline bool Dispatch(int argc, wchar_t** argv, const native::Settings& limits, int& exit_code) {
    if (argc < 2 || wcscmp(argv[1], kRole) != 0) return false;
    native::Require(argc == 6, "established_listener_internal_arity");
    std::array<HANDLE, 4> handles{};
    for (std::size_t index = 0; index < handles.size(); ++index) {
        handles[index] = native::ParseHandle(argv[index + 2]);
        for (std::size_t earlier = 0; earlier < index; ++earlier)
            native::Require(handles[earlier] != handles[index], "established_listener_distinct_handles");
    }
    detail::View view(handles[0]);
    auto& shared = *view.value;
    native::Require(shared.magic == detail::kMagic && shared.bytes == sizeof(detail::Shared) &&
        detail::SameProcess(handles[3], shared.snapshot.parent) &&
        detail::SameProcess(GetCurrentProcess(), shared.snapshot.producer) &&
        shared.snapshot.parent.pid != shared.snapshot.producer.pid && native::InJob(GetCurrentProcess(), nullptr) &&
        shared.worker_ms && shared.worker_ms <= limits.execution_ms && native::Remaining(shared.worker_started, shared.worker_ms),
        "established_listener_mapping_identity");
    native::VerifyImage(handles[3], limits);
    detail::Receiver receiver(shared);
    exit_code = receiver.Run(handles[2], handles[3], handles[1]);
    return true;
}
} // namespace cng::p0::tcp_established_listener_v1
