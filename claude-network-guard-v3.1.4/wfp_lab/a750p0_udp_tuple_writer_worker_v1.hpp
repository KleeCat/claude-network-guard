#pragma once
// Included after the frozen V4 implementation, the UDP evidence model and
// the UDP receiver session. The caller dispatches only the new Writer roles.
#if defined(CNG_ENABLE_LAB_APPLY)
#include <new>
#include <optional>

namespace {
namespace udp_worker_evidence = cng::p0::udp_tuple_evidence_v1;
namespace udp_worker_seq = cng::p0::udp_tuple_sequence_v1;
namespace udp_worker_wire = cng::p0::udp_tuple_wire_v1;
namespace udp_worker_probe = cng::p0::udp_tuple_probe_v1;
namespace udp_worker_listener = cng::p0::udp_tuple_listener_v1;
namespace udp_worker_native = cng::p0::native;
namespace udp_worker_endpoints = cng::p0::endpoint_diag;

constexpr udp_worker_native::Settings kUdpTupleSettings{
    L"CNG-A750P0-UdpTuple-Diagnostic-V1.exe", 40000, 10000};
constexpr wchar_t kUdpTupleConfirm[] = L"A750 P0 UDP TUPLE DIAGNOSTIC V1 - ISOLATED VM ONLY";
constexpr DWORD kUdpTupleRecoveryAction = 3;
constexpr DWORD kUdpTupleEventsAction = 4;
constexpr DWORD kUdpTupleEndpointAction = 5;
constexpr DWORD kUdpTupleRecoveryIncomplete = 40;
constexpr DWORD kUdpTupleInvalidAction = 41;
constexpr DWORD kUdpTuplePhaseIncomplete = 42;
constexpr DWORD kUdpTupleEventsIncomplete = 43;
constexpr DWORD kUdpTupleEndpointIncomplete = 45;

struct UdpTuplePhaseStatus {
    DWORD error = 0;
    std::array<char, 128> label{};

    void Record(const char* text, DWORD code) noexcept {
        if (error) return;
        error = code ? code : ERROR_GEN_FAILURE;
        std::size_t index = 0;
        for (; index + 1 < label.size() && text[index]; ++index) label[index] = text[index];
        label[index] = '\0';
    }
};

// Only the member selected by action is initialized and read. Keep the raw
// phase and event arrays in the shared mapping or on the parent heap.
struct UdpTuplePayload {
    DWORD action = 0;
    LONG completed = 0;
    udp_worker_listener::ProcessIdentity listener{};
    std::array<char, udp_worker_wire::kNonceBytes> nonce{};
    UdpTuplePhaseStatus phase_status{};
    std::array<ProbeCleanupRecord, 4> probe_cleanup{};
    cng::p0::EventWindow window{};
    bool verify_live_listener = false;
    bool endpoint_captured = false;
    ULONGLONG started_utc = 0, finished_utc = 0;
    union {
        udp_worker_seq::PhaseCapture phase;
        cng::p0::RecoveryReport recovery;
        cng::p0::diagnostic::DetailedEventObservation events;
        udp_worker_endpoints::Snapshot endpoint;
    };

    explicit UdpTuplePayload(DWORD selected = 0) : action(selected), phase{} {
        switch (action) {
        case kUdpTupleRecoveryAction:
            new (&recovery) cng::p0::RecoveryReport{};
            break;
        case kUdpTupleEventsAction:
            new (&events) cng::p0::diagnostic::DetailedEventObservation{};
            break;
        case kUdpTupleEndpointAction:
            new (&endpoint) udp_worker_endpoints::Snapshot{};
            break;
        default:
            phase.phase = static_cast<udp_worker_wire::Phase>(action);
            break;
        }
    }
};
static_assert(std::is_trivially_copyable_v<UdpTuplePayload>);

using UdpTupleRunResult = udp_worker_native::RunResult<UdpTuplePayload>;

bool UdpTupleExpectedExit(const UdpTupleRunResult& result, DWORD incomplete) noexcept {
    return (result.outcome == udp_worker_native::Outcome::Completed &&
            result.worker_exit == 0 && result.supervisor_exit == 0) ||
           (result.outcome == udp_worker_native::Outcome::WorkerError &&
            result.worker_exit == incomplete && result.supervisor_exit == 33);
}

// Construct the returned shared payload directly on the heap.
__declspec(noinline) std::unique_ptr<UdpTupleRunResult> RunUdpTupleAction(
        const udp_worker_native::Settings& settings, const UdpTuplePayload& initial) {
    return std::unique_ptr<UdpTupleRunResult>(new UdpTupleRunResult(udp_worker_native::Run(settings, initial)));
}

void RequireUdpTupleProbeFile(const std::wstring& path, const char* hash, ScopedHandle& pinned) {
    RequireDiagnosticProbePath(path);
    RequireNoReparseAncestors(path);
    RequireOrdinaryFile(path.substr(0, path.find_last_of(L'\\')), true);
    RequireOrdinaryFile(path, false);
    RequirePinnedProbeHash(path, hash, pinned);
}

__declspec(noinline) void UdpTuplePreconditions(const std::wstring& target, const std::wstring& other,
        ScopedHandle& target_pin, ScopedHandle& other_pin) {
    RequireHyperVGuest();
    RequireNoLiveNetworkAdapters();
    wchar_t token[128]{};
    const DWORD length = GetEnvironmentVariableW(kVmEnv, token, 128);
    if (!length || length >= 128 || wcscmp(token, kVmValue) != 0)
        throw std::runtime_error("UDP_TUPLE_VM_ACK_MISSING");
    const auto target_slash = target.find_last_of(L'\\');
    const auto other_slash = other.find_last_of(L'\\');
    if (target_slash == std::wstring::npos || other_slash == std::wstring::npos ||
        target.substr(0, target_slash) != other.substr(0, other_slash) ||
        target.substr(target_slash + 1) != L"CNG-UdpTupleProbe-Diagnostic-V1-Target.exe" ||
        other.substr(other_slash + 1) != L"CNG-UdpTupleProbe-Diagnostic-V1-NonTarget.exe")
        throw std::runtime_error("UDP_TUPLE_FIXED_DISTINCT_PROBE_PATHS_REQUIRED");
    RequireUdpTupleProbeFile(target, kExpectedTargetProbeSha256, target_pin);
    RequireUdpTupleProbeFile(other, kExpectedNonTargetProbeSha256, other_pin);
    RequireNoLiveNetworkAdapters();
}

cng::p0::EventAppId ReadUdpTuplePinnedAppIds(const std::wstring& target, const std::wstring& other) {
    Session ids;
    const DWORD target_error = FwpmGetAppIdFromFileName0(target.c_str(), &ids.appId);
    if (target_error) throw udp_worker_native::Error("UDP_TUPLE_TARGET_APP_ID_QUERY", target_error);
    const DWORD other_error = FwpmGetAppIdFromFileName0(other.c_str(), &ids.nonTargetAppId);
    if (other_error) throw udp_worker_native::Error("UDP_TUPLE_NONTARGET_APP_ID_QUERY", other_error);
    RequirePinnedAppId(ids.appId, kExpectedTargetAppIdBytes, kExpectedTargetAppIdSha256, "UDP_TUPLE_TARGET");
    RequirePinnedAppId(ids.nonTargetAppId, kExpectedNonTargetAppIdBytes,
        kExpectedNonTargetAppIdSha256, "UDP_TUPLE_NONTARGET");
    if (ids.appId->size == ids.nonTargetAppId->size &&
        std::memcmp(ids.appId->data, ids.nonTargetAppId->data, ids.appId->size) == 0)
        throw std::runtime_error("UDP_TUPLE_TARGET_NONTARGET_APPID_EQUAL");
    cng::p0::EventAppId target_id{};
    if (!cng::p0::events::CopyAppId(*ids.appId, target_id))
        throw std::runtime_error("UDP_TUPLE_PINNED_APPID_EVIDENCE_BOUND");
    return target_id;
}

void RequireUdpTupleListenerAlive(HANDLE held) {
    const DWORD wait = WaitForSingleObject(held, 0);
    if (wait != WAIT_TIMEOUT)
        throw udp_worker_native::Error("UDP_TUPLE_RECEIVER_NOT_ALIVE",
            wait == WAIT_FAILED ? GetLastError() : ERROR_PROCESS_ABORTED);
}

__declspec(noinline) udp_worker_native::Handle HoldUdpTupleListener(
        const udp_worker_listener::ProcessIdentity& identity) {
    if (!identity.pid || !identity.created_filetime || identity.pid == GetCurrentProcessId())
        throw udp_worker_native::Error("UDP_TUPLE_RECEIVER_IDENTITY_REQUIRED", ERROR_INVALID_DATA);
    udp_worker_native::Handle held(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
        FALSE, identity.pid));
    udp_worker_native::Require(held.Valid(), "UDP_TUPLE_RECEIVER_OPEN");
    if (GetProcessId(held.value) != identity.pid ||
        udp_worker_native::Created(held.value) != identity.created_filetime)
        throw udp_worker_native::Error("UDP_TUPLE_RECEIVER_IDENTITY_MISMATCH", ERROR_INVALID_DATA);
    udp_worker_native::VerifyImage(held.value, kUdpTupleSettings);
    RequireUdpTupleListenerAlive(held.value);
    return held;
}

__declspec(noinline) void RunUdpTupleMatrix(UdpTuplePayload& payload, const std::string& nonce,
        const std::wstring& target, const std::wstring& other, HANDLE held_listener,
        const udp_worker_native::WorkerContext& context) {
    auto& phase = payload.phase;
    const auto offset = static_cast<std::uint32_t>(phase.phase) * 4;
    for (std::uint32_t index = 0; index < phase.probes.size(); ++index) {
        context.RequireAlive();
        RequireNoLiveNetworkAdapters();
        RequireUdpTupleListenerAlive(held_listener);
        const auto invocation = offset + index;
        const auto& planned = udp_worker_wire::kPlan[invocation];
        const auto& path = planned.identity == udp_worker_wire::Identity::Target ? target : other;
        const auto address = planned.destination == udp_worker_wire::Destination::Udp4 ? L"127.0.0.1" : L"::1";
        const std::wstring args = std::wstring(L"--udp ") + address + L" 7898 " +
            std::wstring(nonce.begin(), nonce.end()) + L" " + std::to_wstring(invocation);
        const DWORD remaining = udp_worker_native::Remaining(context.started, context.execution_ms);
        constexpr DWORD cleanup_reserve = 2000;
        if (remaining <= cleanup_reserve)
            throw udp_worker_native::Error("UDP_TUPLE_PHASE_CLEANUP_RESERVE_EXHAUSTED", WAIT_TIMEOUT);

        auto& row = phase.probes[index];
        row.invocation = invocation;
        row.output_partial = true;
        phase.count = index + 1;
        try {
            RunPinnedProbe(path, args.c_str(), (std::min)(kProbeTimeoutMs, remaining - cleanup_reserve),
                context, row, payload.probe_cleanup[index]);
        } catch (const udp_worker_native::Error& error) {
            RecordProbePrimary(row, error.what(), error.code);
        } catch (const std::exception& error) {
            RecordProbePrimary(row, error.what(), ERROR_GEN_FAILURE);
        } catch (...) {
            RecordProbePrimary(row, "UDP_TUPLE_PROBE_EXCEPTION", ERROR_UNHANDLED_EXCEPTION);
        }
        if (!row.finished_utc) row.finished_utc = UtcFileTimeNow();

        // Bind held output to the packet and its structural exit code. An
        // observed Winsock failure or SO_ERROR-tail failure still belongs here.
        udp_worker_probe::Packet packet;
        udp_worker_probe::Assessment assessment;
        if (!udp_worker_seq::BindPacket(row, invocation, nonce, packet, assessment))
            throw std::runtime_error("UDP_TUPLE_PROBE_OUTPUT_OR_PROVENANCE_INVALID");
        for (std::uint32_t earlier = 0; earlier < index; ++earlier) {
            if (!udp_worker_seq::OrderedDistinct(phase.probes[earlier], row))
                throw std::runtime_error("UDP_TUPLE_PROBE_INTERVAL_OR_IDENTITY_REUSED");
        }
        RequireUdpTupleListenerAlive(held_listener);
        RequireNoLiveNetworkAdapters();
        context.RequireAlive();
    }
    phase.complete = true;
}

__declspec(noinline) int RunUdpTuplePhase(UdpTuplePayload& payload, const udp_worker_native::WorkerContext& context) {
    auto& phase = payload.phase;
    Session dynamic;
    try {
        const std::string nonce(payload.nonce.begin(), payload.nonce.end());
        if (!udp_worker_wire::ValidNonce(nonce) || phase.phase != static_cast<udp_worker_wire::Phase>(payload.action))
            throw std::runtime_error("UDP_TUPLE_INVALID_PHASE_OR_NONCE");
        const auto target = LabExePath(), other = NonTargetExePath();
        ScopedHandle target_pin, other_pin;
        UdpTuplePreconditions(target, other, target_pin, other_pin);
        auto held_listener = HoldUdpTupleListener(payload.listener);
        context.RequireAlive();
        if (phase.phase == udp_worker_wire::Phase::Active) {
            const auto installation = std::make_unique<cng::p0::diagnostic::PhaseExecution>();
            try {
                InstallTemporaryFilters(dynamic, target, other, *installation, context);
            } catch (...) {
                phase.transaction_abort = installation->transaction_abort;
                phase.filter_ids = installation->filter_ids;
                throw;
            }
            phase.transaction_abort = installation->transaction_abort;
            phase.filter_ids = installation->filter_ids;
        }
        RunUdpTupleMatrix(payload, nonce, target, other, held_listener.value, context);
    } catch (const udp_worker_native::Error& error) {
        payload.phase_status.Record(error.what(), error.code);
    } catch (const std::exception& error) {
        payload.phase_status.Record(error.what(), ERROR_GEN_FAILURE);
    } catch (...) {
        payload.phase_status.Record("UDP_TUPLE_PHASE_EXCEPTION", ERROR_UNHANDLED_EXCEPTION);
    }
    if (dynamic.engine) {
        phase.dynamic_close.attempted = true;
        phase.dynamic_close.error = dynamic.CloseEngine();
    }
    InterlockedExchange(&payload.completed, 1);
    return phase.complete && !payload.phase_status.error && !phase.dynamic_close.error ? 0 : kUdpTuplePhaseIncomplete;
}

__declspec(noinline) int RunUdpTupleEvents(UdpTuplePayload& payload, const udp_worker_native::WorkerContext& context) {
    if (!payload.window.valid) return kUdpTupleEventsIncomplete;
    const auto target = LabExePath();
    ScopedHandle pinned;
    RequireUdpTupleProbeFile(target, kExpectedTargetProbeSha256, pinned);
    context.RequireAlive();
    payload.events = ObserveDetailedEvents(target.c_str(), payload.window.start, payload.window.end);
    auto& common = payload.events.common;
    auto& app_id = common.target_app_id;
    if (app_id.Valid()) {
        FWP_BYTE_BLOB blob{};
        blob.size = app_id.size;
        blob.data = app_id.bytes.data();
        try {
            RequirePinnedAppId(&blob, kExpectedTargetAppIdBytes,
                kExpectedTargetAppIdSha256, "UDP_TUPLE_EVENT_TARGET");
        } catch (...) {
            common.malformed = true;
        }
    } else {
        common.malformed = true;
    }
    InterlockedExchange(&payload.completed, 1);
    return payload.events.Complete() ? 0 : kUdpTupleEventsIncomplete;
}

__declspec(noinline) int UdpTupleWorker(UdpTuplePayload& payload, const udp_worker_native::WorkerContext& context) {
    context.RequireAlive();
    if (payload.action <= static_cast<DWORD>(udp_worker_wire::Phase::Recovered))
        return RunUdpTuplePhase(payload, context);

    RequireHyperVGuest();
    RequireNoLiveNetworkAdapters();
    context.RequireAlive();
    switch (payload.action) {
    case kUdpTupleRecoveryAction:
        payload.recovery = cng::p0::ObserveSixKeys();
        InterlockedExchange(&payload.completed, 1);
        return payload.recovery.AllAbsent() ? 0 : kUdpTupleRecoveryIncomplete;
    case kUdpTupleEventsAction:
        return RunUdpTupleEvents(payload, context);
    case kUdpTupleEndpointAction: {
        udp_worker_native::Handle held;
        if (payload.verify_live_listener) held = HoldUdpTupleListener(payload.listener);
        payload.started_utc = UtcFileTimeNow();
        payload.endpoint = udp_worker_endpoints::windows::Capture(payload.listener.pid);
        payload.finished_utc = UtcFileTimeNow();
        payload.endpoint_captured = true;
        if (held.Valid()) RequireUdpTupleListenerAlive(held.value);
        InterlockedExchange(&payload.completed, 1);
        return udp_worker_endpoints::Complete(payload.endpoint) ? 0 : kUdpTupleEndpointIncomplete;
    }
    default:
        return kUdpTupleInvalidAction;
    }
}

struct UdpTupleEndpointCapture {
    cng::p0::ProcessEvidence process{};
    udp_worker_listener::ProcessIdentity listener{};
    udp_worker_endpoints::Snapshot snapshot{};
    ULONGLONG started_utc = 0, finished_utc = 0;
    bool present = false, verified_live_listener = false;

    bool Complete() const noexcept {
        return process.VerifiedDelivery() && present && started_utc && finished_utc >= started_utc &&
            snapshot.expected_pid == listener.pid && udp_worker_endpoints::Complete(snapshot);
    }

    bool OwnedExactly() const noexcept {
        if (!Complete() || !verified_live_listener || !listener.pid || !listener.created_filetime) return false;
        unsigned udp4 = 0, udp6 = 0;
        for (std::size_t index = 0; index < snapshot.retained_rows; ++index) {
            const auto& record = snapshot.rows[index];
            if (udp_worker_endpoints::Tcp(record.table)) continue;
            if (record.reasons || record.value.owner_pid != listener.pid) return false;
            if (record.table == udp_worker_endpoints::Table::Udp4) ++udp4;
            if (record.table == udp_worker_endpoints::Table::Udp6) ++udp6;
        }
        return udp4 == 1 && udp6 == 1;
    }

    bool Released() const noexcept {
        if (!Complete() || verified_live_listener || !listener.pid || !listener.created_filetime) return false;
        for (std::size_t index = 0; index < snapshot.retained_rows; ++index)
            if (!udp_worker_endpoints::Tcp(snapshot.rows[index].table)) return false;
        return true;
    }
};

class UdpTupleBackend {
    const std::wstring target_ = LabExePath(), other_ = NonTargetExePath();
    ScopedHandle target_pin_, other_pin_;
    cng::p0::EventAppId pinned_target_app_id_{};
    const std::string nonce_;
    std::optional<ULONGLONG> active_started_;
    std::optional<std::uint64_t> active_to_absence_ms_;

    static udp_worker_native::Settings ObserverSettings() noexcept {
        return {kUdpTupleSettings.executable_name, 5000, 1000};
    }

public:
    cng::p0::udp_tuple_receiver_session_v1::Session listeners{kUdpTupleSettings};
    UdpTupleEndpointCapture ready{};
    UdpTuplePhaseStatus preflight_status{};
    std::array<UdpTuplePhaseStatus, 3> phase_status{};
    std::array<std::array<ProbeCleanupRecord, 4>, 3> probe_cleanup{};

    explicit UdpTupleBackend(std::string nonce) : nonce_(std::move(nonce)) {}

    __declspec(noinline) bool Preflight() noexcept {
        try {
            UdpTuplePreconditions(target_, other_, target_pin_, other_pin_);
            pinned_target_app_id_ = ReadUdpTuplePinnedAppIds(target_, other_);
            std::wcout << L"Type EXACTLY: " << kUdpTupleConfirm << L"\n> " << std::flush;
            std::wstring input;
            if (!std::getline(std::wcin, input) || input != kUdpTupleConfirm)
                throw std::runtime_error("UDP_TUPLE_OPERATOR_ACK_MISSING");
            RequireNoLiveNetworkAdapters();
            listeners.Start(nonce_);
            ready = ObserveEndpoint(true);
            if (!ready.OwnedExactly()) throw std::runtime_error("UDP_TUPLE_RECEIVER_OWNERS_UNVERIFIED");
            listeners.Verify();
            return true;
        } catch (const udp_worker_native::Error& error) {
            preflight_status.Record(error.what(), error.code);
        } catch (const std::exception& error) {
            preflight_status.Record(error.what(), ERROR_GEN_FAILURE);
        } catch (...) {
            preflight_status.Record("UDP_TUPLE_PREFLIGHT_EXCEPTION", ERROR_UNHANDLED_EXCEPTION);
        }
        return false;
    }

    bool VerifyListeners() {
        listeners.Verify();
        return true;
    }

    __declspec(noinline) void CapturePhase(udp_worker_wire::Phase phase, const std::string& nonce,
            udp_worker_seq::PhaseCapture& report) {
        report.phase = phase;
        const auto action = static_cast<DWORD>(phase);
        if (action >= phase_status.size())
            throw udp_worker_native::Error("UDP_TUPLE_PARENT_PHASE_INVALID", ERROR_INVALID_DATA);
        auto& status = phase_status[action];
        try {
            if (nonce != nonce_ || !udp_worker_wire::ValidNonce(nonce))
                throw udp_worker_native::Error("UDP_TUPLE_PARENT_NONCE_MISMATCH", ERROR_INVALID_DATA);
            auto initial = std::make_unique<UdpTuplePayload>(action);
            initial->listener = listeners.Identity();
            std::copy(nonce.begin(), nonce.end(), initial->nonce.begin());
            if (phase == udp_worker_wire::Phase::Active) {
                active_started_ = GetTickCount64();
                active_to_absence_ms_.reset();
            }
            const auto observed = RunUdpTupleAction(kUdpTupleSettings, *initial);
            const auto& raw = observed->payload;
            const bool same = observed->payload_stable && raw.action == action && raw.nonce == initial->nonce &&
                raw.listener.pid == initial->listener.pid &&
                raw.listener.created_filetime == initial->listener.created_filetime && raw.phase.phase == phase;
            if (same) {
                report = raw.phase;
                status = raw.phase_status;
                probe_cleanup[action] = raw.probe_cleanup;
            }
            report.process = cng::p0::BindProcessEvidence(*observed, same && raw.completed == 1,
                UdpTupleExpectedExit(*observed, kUdpTuplePhaseIncomplete));
            if (!report.process.VerifiedDelivery()) report.complete = false;
        } catch (const udp_worker_native::Error& error) {
            status.Record(error.what(), error.code);
            report.process.attempted = true;
            report.process.error = status.error;
        } catch (...) {
            status.Record("UDP_TUPLE_PHASE_DELIVERY_EXCEPTION", ERROR_UNHANDLED_EXCEPTION);
            report.process.attempted = true;
            report.process.error = status.error;
        }
    }

    __declspec(noinline) cng::p0::RecoveryReport ObserveRecovery() noexcept {
        cng::p0::RecoveryReport report{};
        try {
            const auto initial = std::make_unique<UdpTuplePayload>(kUdpTupleRecoveryAction);
            auto settings = ObserverSettings();
            if (active_started_) {
                const DWORD remaining = udp_worker_native::Remaining(*active_started_, static_cast<DWORD>(kMaxActiveMs));
                settings.execution_ms = remaining > 2000 ? (std::min)(settings.execution_ms, remaining - 1000) : 1000;
            }
            const auto observed = RunUdpTupleAction(settings, *initial);
            const auto now = GetTickCount64();
            const auto& raw = observed->payload;
            const bool present = observed->payload_stable && raw.action == kUdpTupleRecoveryAction;
            if (present) report = raw.recovery;
            report.process = cng::p0::BindProcessEvidence(*observed, present && raw.completed == 1,
                UdpTupleExpectedExit(*observed, kUdpTupleRecoveryIncomplete));
            if (active_started_ && now >= *active_started_ && udp_worker_seq::VerifiedAbsence(report))
                active_to_absence_ms_ = now - *active_started_;
        } catch (const udp_worker_native::Error& error) {
            report.process.attempted = true;
            report.process.error = error.code ? error.code : ERROR_INVALID_DATA;
        } catch (...) {
            report.process.attempted = true;
            report.process.error = ERROR_UNHANDLED_EXCEPTION;
        }
        return report;
    }

    std::optional<std::uint64_t> ActiveToAbsenceMs() const noexcept { return active_to_absence_ms_; }

    __declspec(noinline) UdpTupleEndpointCapture ObserveEndpoint(bool verify_live = false) noexcept {
        UdpTupleEndpointCapture report{};
        report.listener = listeners.Identity();
        try {
            const auto initial = std::make_unique<UdpTuplePayload>(kUdpTupleEndpointAction);
            initial->listener = report.listener;
            initial->verify_live_listener = verify_live;
            const auto observed = RunUdpTupleAction(ObserverSettings(), *initial);
            const auto& raw = observed->payload;
            if (observed->payload_stable && raw.action == kUdpTupleEndpointAction && raw.endpoint_captured &&
                raw.listener.pid == report.listener.pid && raw.listener.created_filetime == report.listener.created_filetime &&
                raw.verify_live_listener == verify_live) {
                report.present = true;
                report.verified_live_listener = verify_live && raw.completed == 1;
                report.snapshot = raw.endpoint;
                report.started_utc = raw.started_utc;
                report.finished_utc = raw.finished_utc;
            }
            report.process = cng::p0::BindProcessEvidence(*observed, report.present && raw.completed == 1,
                UdpTupleExpectedExit(*observed, kUdpTupleEndpointIncomplete));
        } catch (const udp_worker_native::Error& error) {
            report.process.attempted = true;
            report.process.error = error.code ? error.code : ERROR_INVALID_DATA;
        } catch (...) {
            report.process.attempted = true;
            report.process.error = ERROR_UNHANDLED_EXCEPTION;
        }
        return report;
    }

    const cng::p0::EventAppId& PinnedTargetAppId() const noexcept { return pinned_target_app_id_; }

    __declspec(noinline) cng::p0::diagnostic::DetailedEventObservation ObserveEvents(
            const udp_worker_seq::PhaseCapture& active) noexcept {
        cng::p0::diagnostic::DetailedEventObservation report{};
        try {
            const auto window = udp_worker_evidence::ActiveWindow(active, nonce_);
            if (!window.valid || !pinned_target_app_id_.Valid()) return report;
            const auto initial = std::make_unique<UdpTuplePayload>(kUdpTupleEventsAction);
            initial->window = window;
            const auto observed = RunUdpTupleAction(ObserverSettings(), *initial);
            const auto& raw = observed->payload;
            const bool present = observed->payload_stable && raw.action == kUdpTupleEventsAction &&
                raw.window.valid && raw.window.start == window.start && raw.window.end == window.end;
            if (present) {
                report = raw.events;
                if (!cng::p0::SameEventAppId(report.common.target_app_id, pinned_target_app_id_))
                    report.common.malformed = true;
            }
            report.common.process = cng::p0::BindProcessEvidence(*observed, present && raw.completed == 1,
                UdpTupleExpectedExit(*observed, kUdpTupleEventsIncomplete));
        } catch (const udp_worker_native::Error& error) {
            report.common.process.attempted = true;
            report.common.process.error = error.code ? error.code : ERROR_INVALID_DATA;
        } catch (...) {
            report.common.process.attempted = true;
            report.common.process.error = ERROR_UNHANDLED_EXCEPTION;
        }
        return report;
    }
};
} // namespace
#endif
