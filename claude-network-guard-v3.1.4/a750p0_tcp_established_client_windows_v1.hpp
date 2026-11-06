#pragma once

#include "a750p0_supervised_worker_windows.hpp"
#include "a750p0_tcp_established_v1.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>

namespace cng::p0::tcp_established_client_v1 {
namespace plan = tcp_established_v1;
namespace tcp = tcp_tuple_probe_v1;

inline constexpr wchar_t kTargetName[] = L"CNG-TcpEstablishedProbe-Diagnostic-V1-Target.exe";
inline constexpr wchar_t kNonTargetName[] = L"CNG-TcpEstablishedProbe-Diagnostic-V1-NonTarget.exe";
inline constexpr wchar_t kRole[] = L"--cng-tcp-established-v1";
inline constexpr DWORD kExchangeMs = 3000, kStartupMs = 1500, kCloseMs = 1500;
inline constexpr DWORD kMagic = 0xC750E101;
inline constexpr std::uint32_t kStop = (std::numeric_limits<std::uint32_t>::max)();
inline constexpr std::size_t kRawCallLimit = 64;

inline std::uint64_t FileTimeNow() noexcept {
    FILETIME stamp{};
    GetSystemTimePreciseAsFileTime(&stamp);
    return (static_cast<std::uint64_t>(stamp.dwHighDateTime) << 32) | stamp.dwLowDateTime;
}

inline std::uint32_t NextCase(std::uint32_t flow, LONG completed) noexcept {
    if (flow < 4) {
        if (completed == 0) return flow;
        if (completed == 1) return flow + 4;
        if (completed == 2) return flow + 12;
    } else if (flow < plan::kFlowCount && completed == 0) {
        return flow + (flow < 8 ? 4u : 8u);
    }
    return kStop;
}

inline const wchar_t* ImageName(std::uint32_t flow) noexcept {
    return flow % 2 ? kNonTargetName : kTargetName;
}

inline bool ExactName(const std::wstring& path, const wchar_t* name) {
    const auto slash = path.find_last_of(L"\\/");
    return slash != std::wstring::npos && path.substr(slash + 1) == name;
}

enum class Stage : std::uint32_t { Startup, Socket, Nonblocking, Ipv6Only, Bind, BoundLocal,
    Connect, WaitConnect, ConnectOption, ConnectedLocal, ConnectedPeer, WaitSend, Send,
    WaitReceive, Receive, SocketClose, WinsockCleanup,
    DatagramSocketError, DatagramLocalAfter, DatagramPeerAfter };

struct RawCall {
    Stage stage{};
    std::int32_t returned = 0, wsa_error = 0;
    plan::Interval clock{};
    std::uint64_t tick_first = 0, tick_last = 0;
};

struct DelayedFrame {
    std::uint32_t case_index = kStop;
    plan::Interval clock{};
    std::array<char, tcp::kWireBytes> bytes{};
};

template<std::size_t ReceiveBytes = tcp::kWireBytes>
struct ExchangeRound {
    std::uint32_t case_index = kStop;
    plan::SocketIdentity client{};
    tcp::Tuple bound_local{}, requested_peer{};
    plan::Interval handshake{}, call{}, reply_clock{};
    std::uint64_t socket_value = tcp::kInvalidSocket;
    std::uint64_t deadline_tick = 0, end_tick = 0;
    std::uint32_t connect_attempts = 0, sent = 0, received = 0;
    plan::Outcome outcome = plan::Outcome::Missing;
    std::int32_t immediate_wsa_error = 0, connect_option_value = 0, connect_option_bytes = 0;
    bool connected = false, framing_lost = false, call_limit = false, late = false, complete = false;
    std::array<char, tcp::kWireBytes> client_request{};
    std::array<char, ReceiveBytes> client_ack{};
    std::array<DelayedFrame, 2> delayed{};
    std::uint32_t delayed_count = 0, raw_count = 0;
    std::array<RawCall, kRawCallLimit> raw{};
};
using Round = ExchangeRound<>;

struct CloseReport {
    RawCall socket_close{}, winsock_cleanup{};
    bool socket_close_attempted = false, winsock_cleanup_attempted = false, child_reply = false;
    bool process_exited = false, forced = false, job_empty = false, job_closed = false;
    DWORD exit_code = STILL_ACTIVE, control_error = 0, termination_error = 0;
    bool Normal() const noexcept {
        return child_reply && process_exited && !forced && job_empty && job_closed &&
            exit_code == 0 && !control_error && !termination_error &&
            (!socket_close_attempted || socket_close.returned == 0) &&
            (!winsock_cleanup_attempted || winsock_cleanup.returned == 0);
    }
};

struct TcpProfile {
    using RoundType = Round;
    static constexpr auto role = kRole;
    static constexpr auto magic = kMagic;
    static constexpr auto flow_count = plan::kFlowCount;
    static constexpr auto case_count = plan::kPlan.size();
    static const wchar_t* Image(std::uint32_t flow) noexcept { return ImageName(flow); }
    static std::uint32_t Next(std::uint32_t flow, LONG completed) noexcept { return NextCase(flow, completed); }
};

template<class Profile>
struct SharedState {
    DWORD magic = Profile::magic, bytes = static_cast<DWORD>(sizeof(SharedState)), flow = 0;
    DWORD owner_pid = 0, child_pid = 0;
    ULONGLONG owner_created = 0, child_created = 0, command_deadline = 0;
    std::array<char, 33> nonce{};
    volatile LONG ready = 0, command_generation = 0, reply_generation = 0;
    std::uint32_t case_index = kStop;
    typename Profile::RoundType round{};
    CloseReport close{};
};
using Shared = SharedState<TcpProfile>;
static_assert(std::is_trivially_copyable_v<Shared>);

template<class State>
struct MappingView {
    State* data;
    explicit MappingView(HANDLE mapping) : data(static_cast<State*>(
        MapViewOfFile(mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(State)))) {
        native::Require(data != nullptr, "held_tcp_shared_view");
    }
    MappingView(const MappingView&) = delete;
    MappingView& operator=(const MappingView&) = delete;
    ~MappingView() { (void)UnmapViewOfFile(data); }
};
using View = MappingView<Shared>;

inline LONG ReadGeneration(volatile LONG& value) noexcept {
    return InterlockedCompareExchange(&value, 0, 0);
}

template<class State>
native::Handle Mapping() {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    native::Handle result(CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0,
        static_cast<DWORD>(sizeof(State)), nullptr));
    native::Require(result.Valid(), "held_tcp_anonymous_mapping");
    return result;
}

inline native::Handle AutoEvent() {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    native::Handle result(CreateEventW(&sa, FALSE, FALSE, nullptr));
    native::Require(result.Valid(), "held_tcp_anonymous_event");
    return result;
}

template<class Profile>
class ProfileSession {
    using State = SharedState<Profile>;
    using Reply = typename Profile::RoundType;
    const native::WorkerContext& context_;
    native::Handle image_pin_, mapping_ = Mapping<State>(), command_ = AutoEvent(), reply_ = AutoEvent();
    native::Handle owner_ = native::SelfObservation(), process_;
    MappingView<State> view_{mapping_.value};
    native::Job job_;
    std::uint32_t flow_;
    LONG generation_ = 0;
    bool ready_ = false, closed_ = false, pending_ = false;
    Reply last_{};
    CloseReport close_{};

    void WaitReply(DWORD ms, const char* label) const {
        HANDLE waits[]{context_.parent, context_.supervisor, process_.value, reply_.value};
        const DWORD wait = WaitForMultipleObjects(4, waits, FALSE, ms);
        if (wait != WAIT_OBJECT_0 + 3) {
            const DWORD error = wait == WAIT_FAILED ? GetLastError() :
                wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : ERROR_INVALID_STATE;
            throw native::Error(label, error);
        }
    }

    void Signal(std::uint32_t index, DWORD budget) {
        auto& shared = *view_.data;
        shared.case_index = index;
        shared.command_deadline = GetTickCount64() + budget;
        ++generation_;
        InterlockedExchange(&shared.command_generation, generation_);
        pending_ = true;
        native::Require(SetEvent(command_.value) != FALSE, "held_tcp_signal_command");
    }

    void Launch(const std::wstring& image, HANDLE expected_pin) {
        context_.RequireAlive();
        native::Require(native::InJob(GetCurrentProcess(), nullptr), "held_tcp_owner_contained");
        native::Require(ExactName(image, Profile::Image(flow_)) && image.find(L'\"') == std::wstring::npos,
            "held_tcp_image_fixed_name");
        HANDLE duplicate = nullptr;
        native::Require(DuplicateHandle(GetCurrentProcess(), expected_pin, GetCurrentProcess(), &duplicate,
            0, FALSE, DUPLICATE_SAME_ACCESS) != FALSE, "held_tcp_retain_image_pin");
        image_pin_ = native::Handle(duplicate);
        native::Handle path_pin(CreateFileW(image.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        BY_HANDLE_FILE_INFORMATION expected{}, actual{};
        native::Require(path_pin.Valid() && GetFileInformationByHandle(image_pin_.value, &expected) &&
            GetFileInformationByHandle(path_pin.value, &actual) &&
            !(actual.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) &&
            expected.dwVolumeSerialNumber == actual.dwVolumeSerialNumber &&
            expected.nFileIndexHigh == actual.nFileIndexHigh && expected.nFileIndexLow == actual.nFileIndexLow,
            "held_tcp_exact_pinned_image_identity");

        HANDLE allowed[]{mapping_.value, command_.value, reply_.value, owner_.value};
        SIZE_T size = 0;
        native::Require(!InitializeProcThreadAttributeList(nullptr, 2, 0, &size) &&
            GetLastError() == ERROR_INSUFFICIENT_BUFFER && size, "held_tcp_attribute_size");
        std::vector<std::max_align_t> buffer((size + sizeof(std::max_align_t) - 1) / sizeof(std::max_align_t));
        auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.data());
        native::Require(InitializeProcThreadAttributeList(attributes, 2, 0, &size) != FALSE,
            "held_tcp_attribute_initialize");
        struct AttributeCleanup {
            LPPROC_THREAD_ATTRIBUTE_LIST value;
            ~AttributeCleanup() { DeleteProcThreadAttributeList(value); }
        } cleanup{attributes};
        native::Require(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            allowed, sizeof(allowed), nullptr, nullptr) != FALSE, "held_tcp_handle_allowlist");
        native::Require(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
            &job_.handle.value, sizeof(HANDLE), nullptr, nullptr) != FALSE, "held_tcp_creation_job");
        std::wstring command_line = L"\"" + image + L"\" " + Profile::role;
        for (HANDLE handle : allowed) command_line += L" " + std::to_wstring(reinterpret_cast<ULONG_PTR>(handle));
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        startup.lpAttributeList = attributes;
        PROCESS_INFORMATION info{};
        native::Require(CreateProcessW(image.c_str(), command_line.data(), nullptr, nullptr, TRUE,
            CREATE_SUSPENDED | DETACHED_PROCESS | EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr,
            &startup.StartupInfo, &info) != FALSE, "held_tcp_create_suspended");
        process_ = native::Handle(info.hProcess);
        native::Handle thread(info.hThread);
        std::wstring observed(32768, L'\0');
        DWORD size_chars = static_cast<DWORD>(observed.size());
        native::Require(QueryFullProcessImageNameW(process_.value, 0, observed.data(), &size_chars) &&
            _wcsicmp(observed.c_str(), image.c_str()) == 0 && info.dwProcessId == GetProcessId(process_.value) &&
            info.dwProcessId != GetCurrentProcessId() && native::InJob(process_.value, job_.handle.value),
            "held_tcp_verify_suspended_child");
        auto& shared = *view_.data;
        shared.child_pid = info.dwProcessId;
        shared.child_created = native::Created(process_.value);
        context_.RequireAlive();
        native::Require(ResumeThread(thread.value) == 1 && thread.Close(), "held_tcp_resume_once");
        WaitReply((std::min)(kStartupMs, native::Remaining(context_.started, context_.execution_ms)),
            "held_tcp_ready_wait");
        native::Require(ReadGeneration(shared.ready) == 1 && ReadGeneration(shared.reply_generation) == 0,
            "held_tcp_exact_ready");
        ready_ = true;
    }

public:
    ProfileSession(const native::WorkerContext& context, const std::wstring& exact_image, HANDLE retained_image_pin,
            const std::string& nonce, std::uint32_t flow) : context_(context), flow_(flow) {
        native::Require(flow < Profile::flow_count && tcp::ValidNonce(nonce), "held_tcp_fixed_session_plan");
        auto& shared = *new (view_.data) State{};
        shared.flow = flow;
        shared.owner_pid = GetCurrentProcessId();
        shared.owner_created = native::Created(GetCurrentProcess());
        std::copy(nonce.begin(), nonce.end(), shared.nonce.begin());
        try { Launch(exact_image, retained_image_pin); }
        catch (...) {
            if (process_.Valid()) (void)Close();
            throw;
        }
    }
    ProfileSession(const ProfileSession&) = delete;
    ProfileSession& operator=(const ProfileSession&) = delete;
    ~ProfileSession() { (void)Close(); }

    const Reply& Exchange(std::uint32_t case_index) {
        context_.RequireAlive();
        native::Require(!closed_ && !pending_ && case_index < Profile::case_count &&
            case_index == Profile::Next(flow_, generation_), "held_tcp_exchange_order");
        const DWORD remaining = native::Remaining(context_.started, context_.execution_ms);
        native::Require(remaining > kCloseMs + 250, "held_tcp_exchange_cleanup_reserve");
        const DWORD budget = (std::min)(kExchangeMs, remaining - kCloseMs - 250);
        Signal(case_index, budget);
        WaitReply(budget + 250, "held_tcp_exchange_reply_wait");
        auto& shared = *view_.data;
        native::Require(ReadGeneration(shared.reply_generation) == generation_ &&
            shared.round.case_index == case_index && shared.round.client.process == shared.child_pid &&
            shared.round.client.creation == shared.child_created && shared.round.client.ordinal == 1 &&
            shared.round.raw_count <= shared.round.raw.size(), "held_tcp_exchange_binding");
        last_ = shared.round;
        pending_ = false;
        return last_;
    }

    const Reply& LastRound() const noexcept { return last_; }

    const CloseReport& Close() noexcept {
        if (closed_) return close_;
        closed_ = true;
        const ULONGLONG started = GetTickCount64();
        if (ready_ && !pending_ && context_.Alive() && WaitForSingleObject(process_.value, 0) == WAIT_TIMEOUT) {
            try {
                Signal(kStop, kCloseMs);
                // Stop publishes its receipt and exits; both are independently checked below.
                HANDLE waits[]{reply_.value, process_.value};
                const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, kCloseMs / 2);
                auto& shared = *view_.data;
                if ((wait == WAIT_OBJECT_0 || wait == WAIT_OBJECT_0 + 1) &&
                    ReadGeneration(shared.reply_generation) == generation_) {
                    close_ = shared.close;
                    close_.child_reply = true;
                } else close_.control_error = wait == WAIT_FAILED ? GetLastError() : ERROR_TIMEOUT;
            } catch (const native::Error& error) { close_.control_error = error.code; }
            catch (...) { close_.control_error = ERROR_UNHANDLED_EXCEPTION; }
        }
        const DWORD wait = WaitForSingleObject(process_.value,
            close_.child_reply ? native::Remaining(started, kCloseMs) : 0);
        if (wait == WAIT_FAILED) close_.control_error = GetLastError();
        close_.process_exited = wait == WAIT_OBJECT_0;
        if (!close_.process_exited) {
            close_.forced = true;
            if (!TerminateJobObject(job_.handle.value, 99)) close_.termination_error = GetLastError();
            close_.process_exited = WaitForSingleObject(process_.value, kCloseMs) == WAIT_OBJECT_0;
        }
        if (close_.process_exited && !GetExitCodeProcess(process_.value, &close_.exit_code))
            close_.control_error = GetLastError();
        try { close_.job_empty = job_.EmptyBefore(started, 2 * kCloseMs); }
        catch (const native::Error& error) { close_.control_error = error.code; }
        catch (...) { close_.control_error = ERROR_UNHANDLED_EXCEPTION; }
        if (close_.process_exited && close_.job_empty && pending_ && !close_.child_reply) {
            const auto& raw = view_.data->round;
            if (raw.case_index == view_.data->case_index && raw.raw_count <= raw.raw.size()) last_ = raw;
        }
        close_.job_closed = job_.handle.Close();
        return close_;
    }
};
using Session = ProfileSession<TcpProfile>;
} // namespace cng::p0::tcp_established_client_v1
