#pragma once
#include "a750p0_diagnostic_experiment.hpp"
#include "a750p0_udp_tuple_probe_v1.hpp"
#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>

namespace cng::p0::udp_tuple_sequence_v1 {
namespace wire = udp_tuple_wire_v1;
namespace probe = udp_tuple_probe_v1;

inline constexpr std::uint64_t kActiveBudgetMs = 60000;
inline constexpr std::uint64_t kMaximumPhaseFileTime = kActiveBudgetMs * 10000;

// The existing held-child carrier retains the bounded combined stdout/stderr
// bytes and observes both EOF and child exit before marking output complete.
using ProbeCapture = diagnostic::ProbeRecord;
static_assert(probe::kMaximumOutputBytes == diagnostic::kMaximumProbeOutputBytes);

struct PhaseCapture {
    wire::Phase phase = wire::Phase::Baseline;
    ProcessEvidence process{};
    std::uint32_t count = 0;
    bool complete = false;
    std::array<std::uint64_t, 4> filter_ids{};
    ApiStatus transaction_abort{};
    ApiStatus dynamic_close{};
    std::array<ProbeCapture, 4> probes{};
};

static_assert(std::is_trivially_copyable_v<PhaseCapture>);

struct PhaseAssessment {
    bool delivery_complete = false;
    bool observation_complete = false;
    std::array<bool, 4> ack_verified{};
    std::array<bool, 4> concrete_tuple{};
};

inline bool OrderedDistinct(const ProbeCapture& earlier, const ProbeCapture& later) noexcept {
    return earlier.finished_utc < later.started_utc &&
        (earlier.process_id != later.process_id || earlier.process_created != later.process_created);
}

inline bool DistinctPhases(const PhaseCapture& earlier, const PhaseCapture& later) noexcept {
    if (earlier.count != earlier.probes.size() || later.count != later.probes.size()) return false;
    for (const auto& before : earlier.probes) {
        for (const auto& after : later.probes) {
            if (!OrderedDistinct(before, after)) return false;
        }
    }
    return true;
}

inline bool ValidFilterIds(const PhaseCapture& capture) noexcept {
    for (std::size_t index = 0; index < capture.filter_ids.size(); ++index) {
        const auto id = capture.filter_ids[index];
        if (capture.phase != wire::Phase::Active) {
            if (id != 0) return false;
            continue;
        }
        if (id == 0) return false;
        for (std::size_t earlier = 0; earlier < index; ++earlier) {
            if (capture.filter_ids[earlier] == id) return false;
        }
    }
    return true;
}

inline bool HasBoundOutput(const ProbeCapture& capture, std::size_t invocation) noexcept {
    return capture.invocation == invocation && capture.process_id != 0 && capture.process_created != 0 &&
        capture.started_utc >= capture.process_created && capture.finished_utc >= capture.started_utc &&
        capture.finished_utc - capture.started_utc <= kMaximumPhaseFileTime &&
        diagnostic::OutputComplete(capture) && !capture.process_timed_out &&
        !capture.primary_error && !capture.primary_label[0] && !capture.cleanup_error;
}

inline bool VerifiedAbsence(const RecoveryReport& report) noexcept {
    return report.process.VerifiedDelivery() && report.AllAbsent();
}

inline bool BindPacket(const ProbeCapture& capture, std::uint32_t invocation, std::string_view nonce,
                       probe::Packet& packet, probe::Assessment& assessment) {
    if (invocation >= wire::kPlan.size() || !HasBoundOutput(capture, invocation) ||
        !probe::Parse(std::string_view(capture.output.data(), capture.output_size), packet) ||
        packet.run_nonce != nonce || packet.invocation != invocation) return false;
    assessment = probe::Assess(packet);
    if (!assessment.valid || !assessment.plan_matches || !assessment.clocks_valid ||
        capture.exit_code != static_cast<std::uint32_t>(assessment.ExitCode())) return false;
    for (std::size_t index = 0; index < packet.count; ++index) {
        const auto& call = packet.calls[index];
        if (call.started_filetime < capture.started_utc || call.finished_filetime > capture.finished_utc) return false;
    }
    return true;
}

inline PhaseAssessment AssessPhase(const PhaseCapture& capture, wire::Phase expected, std::string_view nonce) {
    PhaseAssessment result;
    const auto phase = static_cast<std::uint32_t>(expected);
    if (phase > static_cast<std::uint32_t>(wire::Phase::Recovered) || !wire::ValidNonce(nonce) ||
        capture.phase != expected || !capture.complete || !capture.process.VerifiedDelivery() ||
        capture.count != capture.probes.size() || !ValidFilterIds(capture) ||
        capture.transaction_abort.attempted || capture.transaction_abort.error) return result;
    if (expected != wire::Phase::Active && (capture.dynamic_close.attempted || capture.dynamic_close.error))
        return result;

    for (std::size_t index = 0; index < capture.probes.size(); ++index) {
        const auto& current = capture.probes[index];
        if (!HasBoundOutput(current, phase * 4 + index)) return result;
        for (std::size_t earlier = 0; earlier < index; ++earlier) {
            if (!OrderedDistinct(capture.probes[earlier], current)) return result;
        }
    }
    if (capture.probes.back().finished_utc - capture.probes.front().started_utc > kMaximumPhaseFileTime)
        return result;

    result.delivery_complete = true;
    bool observations = true;
    for (std::uint32_t index = 0; index < capture.probes.size(); ++index) {
        const auto invocation = phase * 4 + index;
        const auto& current = capture.probes[index];
        probe::Packet packet;
        probe::Assessment assessment;
        if (!BindPacket(current, invocation, nonce, packet, assessment)) {
            observations = false;
            continue;
        }
        result.ack_verified[index] = assessment.ack == probe::AckResult::Match;
        const auto destination = wire::DestinationTuple(wire::kPlan[invocation].destination);
        result.concrete_tuple[index] = probe::AdmitJoin(packet, nonce, invocation, packet.before, destination);
    }
    result.observation_complete = observations;
    return result;
}

enum class Error : std::uint32_t {
    None, InvalidNonce, Preflight, InitialAbsence, Listener, BaselineDelivery, BaselineControls,
    ActiveDelivery, ActiveContainment, DynamicClose, FinalAbsence, ActiveBudget, RecoveredDelivery
};

struct Report {
    Error primary = Error::None;
    std::array<PhaseCapture, 3> phases{};
    std::array<PhaseAssessment, 3> assessments{};
    RecoveryReport initial_absence{};
    RecoveryReport final_absence{};
    bool active_attempted = false;
    bool active_worker_contained = false;
    bool dynamic_close_verified = false;
    bool final_absence_attempted = false;
    bool final_absence_verified = false;
    bool active_elapsed_observed = false;
    std::uint64_t active_to_absence_ms = 0;
    bool recovered_attempted = false;
    bool probe_observation_set_complete = false;

    void Latch(Error error) noexcept {
        if (primary == Error::None) primary = error;
    }
};

// CapturePhase fills the destination incrementally so errors leave the raw
// prefix intact. VerifyListeners checks the already-started held receiver.
// ActiveToAbsenceMs reports an observed interval or std::nullopt.
template<class Backend>
std::unique_ptr<Report> RunThreePhases(Backend& backend, const std::string& nonce) {
    auto report = std::make_unique<Report>();
    if (!wire::ValidNonce(nonce)) {
        report->Latch(Error::InvalidNonce);
        return report;
    }

    const auto checked = [&](Error error, const auto& check) {
        try {
            if (check()) return true;
        } catch (...) {}
        report->Latch(error);
        return false;
    };
    if (!checked(Error::Preflight, [&] { return backend.Preflight(); })) return report;
    if (!checked(Error::InitialAbsence, [&] {
        report->initial_absence = backend.ObserveRecovery();
        return VerifiedAbsence(report->initial_absence);
    })) return report;

    const auto verify_listeners = [&] {
        return checked(Error::Listener, [&] { return backend.VerifyListeners(); });
    };
    const auto capture = [&](wire::Phase phase, Error error) {
        const auto index = static_cast<std::size_t>(phase);
        auto& raw = report->phases[index];
        return checked(error, [&] {
            backend.CapturePhase(phase, nonce, raw);
            report->assessments[index] = AssessPhase(raw, phase, nonce);
            return report->assessments[index].observation_complete;
        });
    };
    if (!verify_listeners() || !capture(wire::Phase::Baseline, Error::BaselineDelivery)) return report;
    for (std::size_t index = 0; index < report->phases[0].probes.size(); ++index) {
        if (!report->assessments[0].ack_verified[index] || report->phases[0].probes[index].exit_code != 0) {
            report->Latch(Error::BaselineControls);
            return report;
        }
    }
    if (!verify_listeners()) return report;

    report->active_attempted = true;
    const bool active_observed = capture(wire::Phase::Active, Error::ActiveDelivery);
    const auto& active = report->phases[1];
    const bool distinct_active = DistinctPhases(report->phases[0], active);
    if (!distinct_active) report->Latch(Error::ActiveDelivery);
    report->active_worker_contained = active.process.attempted && active.process.worker_stopped &&
        active.process.job_empty && !active.process.cleanup_error;
    if (!report->active_worker_contained) report->Latch(Error::ActiveContainment);
    report->dynamic_close_verified = active.dynamic_close.attempted && !active.dynamic_close.error;
    if (!report->dynamic_close_verified) report->Latch(Error::DynamicClose);

    report->final_absence_attempted = true;
    report->final_absence_verified = checked(Error::FinalAbsence, [&] {
        report->final_absence = backend.ObserveRecovery();
        return VerifiedAbsence(report->final_absence);
    });
    const bool within_budget = checked(Error::ActiveBudget, [&] {
        const std::optional<std::uint64_t> interval = backend.ActiveToAbsenceMs();
        if (!interval) return false;
        report->active_elapsed_observed = true;
        report->active_to_absence_ms = *interval;
        return *interval < kActiveBudgetMs;
    });
    if (!active_observed || !distinct_active || !report->active_worker_contained ||
        !report->dynamic_close_verified || !report->final_absence_verified || !within_budget ||
        !verify_listeners()) return report;

    report->recovered_attempted = true;
    if (!capture(wire::Phase::Recovered, Error::RecoveredDelivery)) return report;
    report->probe_observation_set_complete = DistinctPhases(report->phases[0], report->phases[2]) &&
        DistinctPhases(active, report->phases[2]);
    if (!report->probe_observation_set_complete) report->Latch(Error::RecoveredDelivery);
    return report;
}

} // namespace cng::p0::udp_tuple_sequence_v1
