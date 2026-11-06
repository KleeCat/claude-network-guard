#pragma once
#include "a750p0_udp_tuple_listener_windows_v1.hpp"
#include "a750p0_supervised_worker_windows.hpp"

#include <algorithm>
#include <cstddef>
#include <memory>
#include <new>
#include <utility>

namespace cng::p0::udp_tuple_receiver_session_v1 {
namespace listener = udp_tuple_listener_v1;

inline constexpr wchar_t kRole[] = L"--p0-udp-tuple-listener";
inline constexpr DWORD kReadinessMs = 5000, kNormalStopMs = 3000, kCleanupMs = 5000;

struct Shared {
    DWORD magic = 0xC7507202u;
    DWORD bytes = static_cast<DWORD>(sizeof(Shared));
    listener::ProcessIdentity parent{};
    listener::Snapshot snapshot{};
    listener::windows::Cleanup cleanup{};
};
static_assert(std::is_trivially_copyable_v<Shared>);

inline bool SameProcess(HANDLE held, const listener::ProcessIdentity& identity) {
    return identity.pid && identity.created_filetime && GetProcessId(held) == identity.pid &&
        native::Created(held) == identity.created_filetime;
}

struct View {
    Shared* value;
    explicit View(HANDLE mapping) : value(static_cast<Shared*>(
        MapViewOfFile(mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(Shared)))) {
        native::Require(value != nullptr, "udp_listener_map");
    }
    View(const View&) = delete;
    View& operator=(const View&) = delete;
    ~View() { if (value) UnmapViewOfFile(value); }
    bool Close() noexcept {
        auto* mapped = std::exchange(value, nullptr);
        return !mapped || UnmapViewOfFile(mapped) != FALSE;
    }
};

struct StopReport {
    listener::Closure closure{};
    DWORD exit_code = STILL_ACTIVE;
    DWORD signal_error = 0, wait_error = 0, terminate_error = 0, job_error = 0, close_error = 0;
    bool process_started = false, process_stopped = false, forced = false;
    listener::windows::Cleanup socket_cleanup{};
};

class Session {
    native::Settings limits_;
    native::Handle image_, mapping_, ready_, stop_, parent_, process_, thread_;
    std::unique_ptr<native::Job> job_;
    std::unique_ptr<View> view_;
    std::unique_ptr<listener::Snapshot> evidence_;
    listener::ProcessIdentity parent_identity_{}, identity_{};
    StopReport stop_report_{};
    bool started_ = false, stop_done_ = false;

    void Launch() {
        const auto executable = native::OwnExe(limits_);
        image_ = native::Handle(CreateFileW(executable.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        native::Require(image_.Valid(), "udp_listener_image_pin");
        std::array<HANDLE, 4> allowed{mapping_.value, ready_.value, stop_.value, parent_.value};
        for (const auto handle : allowed) {
            DWORD flags = 0;
            native::Require(GetHandleInformation(handle, &flags) != FALSE && (flags & HANDLE_FLAG_INHERIT),
                            "udp_listener_inherited_handle_flag");
        }
        SIZE_T bytes = 0;
        native::Require(!InitializeProcThreadAttributeList(nullptr, 2, 0, &bytes) &&
            GetLastError() == ERROR_INSUFFICIENT_BUFFER && bytes > 0, "udp_listener_attribute_size");
        std::vector<std::max_align_t> storage((bytes + sizeof(std::max_align_t) - 1) / sizeof(std::max_align_t));
        auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        native::Require(InitializeProcThreadAttributeList(attributes, 2, 0, &bytes) != FALSE, "udp_listener_attributes");
        struct DeleteAttributes {
            LPPROC_THREAD_ATTRIBUTE_LIST value;
            ~DeleteAttributes() { DeleteProcThreadAttributeList(value); }
        } destroy{attributes};
        native::Require(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            allowed.data(), sizeof(allowed), nullptr, nullptr) != FALSE, "udp_listener_handle_allowlist");
        native::Require(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
            &job_->handle.value, sizeof(HANDLE), nullptr, nullptr) != FALSE, "udp_listener_job_at_creation");
        std::wstring command = L"\"" + executable + L"\" " + kRole;
        for (const auto handle : allowed) command += L" " + std::to_wstring(reinterpret_cast<ULONG_PTR>(handle));
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        startup.lpAttributeList = attributes;
        PROCESS_INFORMATION process{};
        native::Require(CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE,
            CREATE_SUSPENDED | DETACHED_PROCESS | EXTENDED_STARTUPINFO_PRESENT,
            nullptr, nullptr, &startup.StartupInfo, &process) != FALSE, "udp_listener_spawn");
        process_ = native::Handle(process.hProcess);
        thread_ = native::Handle(process.hThread);
        identity_ = {process.dwProcessId, native::Created(process_.value)};
        native::Require(SameProcess(process_.value, identity_) && identity_.pid != parent_identity_.pid,
                        "udp_listener_created_identity");
        native::VerifyImage(process_.value, limits_);
        native::Require(native::InJob(process_.value, job_->handle.value), "udp_listener_created_in_job");
        view_->value->snapshot.producer = identity_;
        native::Require(ResumeThread(thread_.value) == 1, "udp_listener_resume");
        native::Require(thread_.Close(), "udp_listener_close_thread");
    }

    void ObserveEmpty(ULONGLONG began) noexcept {
        auto& result = stop_report_;
        try {
            result.closure.job_empty_verified = job_ && job_->EmptyBefore(began, kCleanupMs);
        } catch (const native::Error& error) {
            if (!result.job_error) result.job_error = error.code ? error.code : ERROR_INVALID_DATA;
        } catch (...) {
            if (!result.job_error) result.job_error = ERROR_UNHANDLED_EXCEPTION;
        }
    }

public:
    explicit Session(const native::Settings& limits) : limits_(limits) {}
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    ~Session() { if (!stop_done_) (void)Stop(); }

    listener::ProcessIdentity Identity() const noexcept { return identity_; }
    const listener::Snapshot* Evidence() const noexcept {
        return stop_report_.closure.stable_delivery_verified ? evidence_.get() : nullptr;
    }

    __declspec(noinline) void Start(std::string_view nonce) {
        native::Require(!started_ && !stop_done_ && udp_tuple_wire_v1::ValidNonce(nonce), "udp_listener_start_once");
        started_ = true;
        evidence_ = std::make_unique<listener::Snapshot>();
        SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
        mapping_ = native::Handle(CreateFileMappingW(INVALID_HANDLE_VALUE, &security, PAGE_READWRITE, 0,
            static_cast<DWORD>(sizeof(Shared)), nullptr));
        native::Require(mapping_.Valid(), "udp_listener_mapping_create");
        view_ = std::make_unique<View>(mapping_.value);
        auto& shared = *new(view_->value) Shared{};
        parent_ = native::SelfObservation();
        parent_identity_ = {GetCurrentProcessId(), native::Created(GetCurrentProcess())};
        native::Require(SameProcess(parent_.value, parent_identity_), "udp_listener_parent_pin");
        shared.parent = parent_identity_;
        std::copy(nonce.begin(), nonce.end(), shared.snapshot.run_nonce.begin());
        ready_ = native::Event();
        stop_ = native::Event();
        job_ = std::make_unique<native::Job>();
        Launch();
        HANDLE waiters[]{process_.value, ready_.value};
        native::Require(WaitForMultipleObjects(2, waiters, FALSE, kReadinessMs) == WAIT_OBJECT_0 + 1,
                        "udp_listener_ready_wait");
        Verify();
    }

    void Verify() const {
        native::Require(started_ && !stop_done_ && process_.Valid() && job_ &&
            SameProcess(process_.value, identity_) && WaitForSingleObject(process_.value, 0) == WAIT_TIMEOUT &&
            native::InJob(process_.value, job_->handle.value) && job_->Active() == 1, "udp_listener_held_alive");
    }

    __declspec(noinline) StopReport Stop() noexcept {
        if (stop_done_) return stop_report_;
        stop_done_ = true;
        auto& result = stop_report_;
        result.process_started = process_.Valid();
        if (result.process_started) {
            const auto began = GetTickCount64();
            if (!SetEvent(stop_.value)) result.signal_error = GetLastError();
            DWORD wait = WaitForSingleObject(process_.value, kNormalStopMs);
            if (wait != WAIT_OBJECT_0) {
                result.forced = true;
                if (wait == WAIT_FAILED) result.wait_error = GetLastError();
                if (!TerminateProcess(process_.value, 85)) result.terminate_error = GetLastError();
                wait = WaitForSingleObject(process_.value, native::Remaining(began, kCleanupMs));
            }
            result.process_stopped = wait == WAIT_OBJECT_0;
            if (!result.process_stopped && !result.wait_error)
                result.wait_error = wait == WAIT_FAILED ? GetLastError() : WAIT_TIMEOUT;
            if (result.process_stopped && !GetExitCodeProcess(process_.value, &result.exit_code))
                result.wait_error = GetLastError();
            ObserveEmpty(began);
            if (!result.closure.job_empty_verified && job_) {
                result.forced = true;
                if (!TerminateJobObject(job_->handle.value, 85) && !result.terminate_error)
                    result.terminate_error = GetLastError();
                ObserveEmpty(began);
            }
            result.closure.held_producer = identity_;
            try {
                result.closure.held_delivery_verified = SameProcess(process_.value, identity_) &&
                    SameProcess(parent_.value, parent_identity_);
            } catch (...) {}
            if (result.process_stopped && result.closure.job_empty_verified && view_ && evidence_) {
                *evidence_ = view_->value->snapshot;
                result.socket_cleanup = view_->value->cleanup;
                result.closure.stable_delivery_verified = true;
            }
            result.closure.normal_exit_verified = result.process_stopped && !result.forced &&
                result.exit_code == 0 && !result.wait_error;
        }
        if (job_ && !job_->handle.Close()) result.close_error = GetLastError();
        if (view_ && !view_->Close() && !result.close_error) result.close_error = GetLastError();
        for (auto* handle : {&thread_, &process_, &parent_, &stop_, &ready_, &mapping_, &image_}) {
            if (!handle->Close() && !result.close_error) result.close_error = GetLastError();
        }
        result.closure.cleanup_verified = result.socket_cleanup.Succeeded() && !result.signal_error &&
            !result.wait_error && !result.terminate_error && !result.job_error && !result.close_error;
        return result;
    }

    static bool Dispatch(int argc, wchar_t** argv, const native::Settings& limits, int& exit_code) {
        if (argc < 2 || wcscmp(argv[1], kRole) != 0) return false;
        native::Require(argc == 6, "udp_listener_internal_arity");
        std::array<HANDLE, 4> handles{};
        for (std::size_t index = 0; index < handles.size(); ++index) {
            handles[index] = native::ParseHandle(argv[index + 2]);
            for (std::size_t earlier = 0; earlier < index; ++earlier)
                native::Require(handles[earlier] != handles[index], "udp_listener_distinct_handles");
        }
        View view(handles[0]);
        auto& shared = *view.value;
        native::Require(shared.magic == 0xC7507202u && shared.bytes == sizeof(Shared) &&
            SameProcess(handles[3], shared.parent) && SameProcess(GetCurrentProcess(), shared.snapshot.producer) &&
            shared.parent.pid != shared.snapshot.producer.pid, "udp_listener_mapping_identity");
        native::VerifyImage(handles[3], limits);
        exit_code = listener::windows::Run(shared.snapshot, shared.cleanup, handles[2], handles[3], handles[1]);
        return true;
    }
};
} // namespace cng::p0::udp_tuple_receiver_session_v1
