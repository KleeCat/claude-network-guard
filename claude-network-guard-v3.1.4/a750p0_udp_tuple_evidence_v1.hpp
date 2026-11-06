#pragma once
#include "a750p0_udp_tuple_listener_v1.hpp"
#include "a750p0_udp_tuple_sequence_v1.hpp"
#include "a750p0_udp_tuple_wfp_v1.hpp"

namespace cng::p0::udp_tuple_evidence_v1 {
namespace seq = udp_tuple_sequence_v1;
namespace probe = udp_tuple_probe_v1;
namespace wire = udp_tuple_wire_v1;
namespace listener = udp_tuple_listener_v1;
namespace wfp = udp_tuple_wfp_v1;

inline bool BindExchange(const seq::ProbeCapture& record, std::uint32_t invocation,
                         std::string_view nonce, probe::Packet& packet, probe::Assessment& assessment,
                         probe::CallRange& exchange) {
    if (!seq::BindPacket(record, invocation, nonce, packet, assessment) ||
        !probe::AdmitJoin(packet, nonce, invocation, packet.before,
                         wire::DestinationTuple(packet.destination))) return false;
    const auto range = probe::ExchangeRange(packet);
    if (!range || !range->coherent) return false;
    exchange = *range;
    return true;
}

struct ReceiverCase {
    listener::Correlation metadata{};
    bool probe_send_attempted = false;
    bool probe_ack = false;
    bool request_observed = false;
    bool positive_control_matched = false;
};

inline ReceiverCase ObserveReceiverCase(const seq::Report& report, const listener::Snapshot& snapshot,
                                        const listener::Closure& closure, std::string_view nonce,
                                        std::uint32_t invocation) {
    ReceiverCase result;
    if (invocation >= wire::kPlan.size() || !report.probe_observation_set_complete) return result;
    const auto& plan = wire::kPlan[invocation];
    const auto& capture = report.phases[invocation / 4].probes[invocation % 4];
    probe::Packet packet;
    probe::Assessment assessment;
    probe::CallRange range{};
    if (!BindExchange(capture, invocation, nonce, packet, assessment, range)) return result;

    auto first = range.started_filetime;
    for (std::size_t index = 0; index < packet.count; ++index) {
        if (packet.calls[index].stage != probe::Stage::Send) continue;
        result.probe_send_attempted = true;
        first = packet.calls[index].started_filetime;
        break;
    }
    // The receiver's sendto can return after the Probe's recv has returned.
    // The held process interval supplies a common upper bound for both.
    const listener::Binding binding{invocation, {capture.process_id, capture.process_created},
        {first, capture.finished_utc}, plan.destination, packet.before};
    result.metadata = listener::Correlate(snapshot, closure, nonce, binding);
    result.request_observed = result.metadata.candidate_count != 0;
    result.probe_ack = assessment.ack == probe::AckResult::Match;
    result.positive_control_matched = !plan.active_target && result.probe_ack &&
        result.metadata.received && result.metadata.ack_within_binding;
    return result;
}

inline EventWindow ActiveWindow(const seq::PhaseCapture& active, std::string_view nonce) {
    if (!seq::AssessPhase(active, wire::Phase::Active, nonce).observation_complete) return {};
    return {active.probes.front().started_utc, active.probes.back().finished_utc, true};
}

inline wfp::DropCorrelation ObserveWfpCase(const seq::PhaseCapture& active,
                                           const diagnostic::DetailedEventObservation& events,
                                           const EventAppId& pinned_app_id, std::string_view nonce,
                                           std::uint32_t invocation) {
    wfp::DropCorrelation result;
    result.match.invocation = invocation;
    if (invocation >= wire::kPlan.size() || !wire::kPlan[invocation].active_target) return result;
    const auto window = ActiveWindow(active, nonce);
    if (!window.valid) return result;
    probe::Packet packet;
    probe::Assessment assessment;
    probe::CallRange range{};
    if (!BindExchange(active.probes[invocation - 4], invocation, nonce, packet, assessment, range))
        return result;
    const wfp::Binding binding{invocation, packet.destination, packet.before, range.started_filetime, range.finished_filetime};
    return wfp::CorrelateUdpDrop(binding, window, active.filter_ids, events, pinned_app_id);
}

} // namespace cng::p0::udp_tuple_evidence_v1
