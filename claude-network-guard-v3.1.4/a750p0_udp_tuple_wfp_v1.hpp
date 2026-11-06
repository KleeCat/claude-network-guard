#pragma once

#include "a750p0_diagnostic_experiment.hpp"
#include "a750p0_udp_tuple_wire_v1.hpp"

namespace cng::p0::udp_tuple_wfp_v1 {
namespace wire = udp_tuple_wire_v1;

// Supplied by the caller from independently bound Active Probe evidence.
struct Binding {
    std::uint32_t invocation = 0;
    wire::Destination destination = wire::Destination::Udp4;
    wire::Tuple source{};
    std::uint64_t exchange_start = 0, exchange_end = 0;
};

struct DropCorrelation {
    EventCaseMatch match{};
    std::uint32_t incomplete_candidates = 0;
    bool binding_complete = false;
    bool event_observation_complete = false;
    bool app_id_binding_agrees = false;
    bool event_scope_available = false;
};

namespace detail {
inline constexpr std::uint32_t kRawClassifyDrop = 3, kOutbound = 0x3901;
inline constexpr std::uint32_t kRawProtocol = 0x1, kRawRemoteAddress = 0x4,
    kRawRemotePort = 0x10, kRawAppId = 0x20, kRawIpVersion = 0x100;
inline constexpr std::uint32_t kLoopbackV4 = 0x7F000001;
inline constexpr std::size_t kUdp4FilterSlot = 2, kUdp6FilterSlot = 3;
inline constexpr std::uint64_t kMaxActiveWindowTicks = 600000000;

inline bool ValidBinding(const Binding& binding, const EventWindow& window) noexcept {
    if (!window.valid || !window.start || window.end < window.start ||
        window.end - window.start > kMaxActiveWindowTicks ||
        binding.exchange_start < window.start || binding.exchange_end < binding.exchange_start ||
        binding.exchange_end > window.end || binding.invocation >= wire::kPlan.size()) return false;
    const auto& planned = wire::kPlan[binding.invocation];
    return planned.active_target && binding.destination == planned.destination &&
        wire::ExactSource(binding.source, binding.destination);
}

inline bool ValidFilterIds(const std::array<std::uint64_t, 4>& filter_ids) noexcept {
    for (std::size_t i = 0; i < filter_ids.size(); ++i) {
        if (!filter_ids[i]) return false;
        for (std::size_t j = 0; j < i; ++j) {
            if (filter_ids[i] == filter_ids[j]) return false;
        }
    }
    return true;
}

inline bool CompleteObservation(const diagnostic::DetailedEventObservation& observed,
                                const EventWindow& window) noexcept {
    const auto& common = observed.common;
    if (!common.process.VerifiedDelivery() || !observed.Complete() ||
        common.window_start != window.start || common.window_end != window.end) return false;
    for (std::size_t i = 0; i < common.count; ++i) {
        const auto time = common.records[i].timestamp;
        if (time < window.start || time > window.end) return false;
    }
    return true;
}

inline std::uint32_t TrustedFields(const TypedEvent& event) noexcept {
    std::uint32_t fields = 0;
    if (event.raw_flags & kRawProtocol) fields |= EventFieldProtocol;
    if (event.raw_flags & kRawRemoteAddress) fields |= EventFieldRemoteAddress;
    if (event.raw_flags & kRawRemotePort) fields |= EventFieldRemotePort;
    if (event.raw_flags & kRawAppId) fields |= EventFieldAppId;
    if (event.raw_flags & kRawIpVersion) fields |= EventFieldIpVersion;
    return fields & event.fields;
}

enum class Candidate { Different, Incomplete, Exact };

inline Candidate Compare(const TypedEvent& event, const diagnostic::LocalEventTuple& local,
                         const Binding& binding, const EventAppId& pinned_app_id,
                         std::uint64_t filter_id, std::uint16_t layer_id) noexcept {
    const bool typed_drop = event.kind == EventKind::ClassifyDrop;
    const bool raw_drop = event.raw_type == kRawClassifyDrop;
    if ((!typed_drop && !raw_drop) ||
        event.timestamp < binding.exchange_start || event.timestamp > binding.exchange_end ||
        (event.filter_id && event.filter_id != filter_id) ||
        (event.layer_id && event.layer_id != layer_id) ||
        (typed_drop && ((event.direction && event.direction != kOutbound) || !event.loopback))) {
        return Candidate::Different;
    }

    // A field with both presence indicators can exclude a row independently.
    // Missing or inconsistent fields leave an otherwise plausible row unresolved.
    const auto fields = TrustedFields(event);
    const bool app_id_known = (fields & EventFieldAppId) && event.app_id.Valid();
    const bool family_known = (fields & EventFieldIpVersion) && (event.ip_version == 4 || event.ip_version == 6);
    const auto destination = wire::DestinationTuple(binding.destination);
    if ((app_id_known && !SameEventAppId(event.app_id, pinned_app_id)) ||
        (family_known && event.ip_version != destination.family) ||
        ((fields & EventFieldProtocol) && event.protocol != wire::kProtocol) ||
        ((fields & EventFieldRemotePort) && event.remote_port != destination.port) ||
        (local.port_present && local.local_port != binding.source.port) ||
        (local.scope_present && local.scope_id != binding.source.scope)) return Candidate::Different;

    if (family_known) {
        const bool v6 = event.ip_version == 6;
        if (((fields & EventFieldRemoteAddress) &&
             (v6 ? event.remote_v6 != destination.address : event.remote_v4 != kLoopbackV4)) ||
            (local.address_present &&
             (v6 ? local.local_v6 != binding.source.address : local.local_v4 != kLoopbackV4))) {
            return Candidate::Different;
        }
    }

    if (!typed_drop || !raw_drop || !event.filter_id || !event.layer_id || !event.direction ||
        !app_id_known || !family_known || fields != kRequiredEventFields ||
        event.fields != kRequiredEventFields || !local.address_present || !local.port_present) {
        return Candidate::Incomplete;
    }
    return Candidate::Exact;
}
} // namespace detail

// Reports agreement with WFP metadata for one invocation. The Probe outcome
// is independent of this join.
inline DropCorrelation CorrelateUdpDrop(const Binding& binding, const EventWindow& active_window,
                                        const std::array<std::uint64_t, 4>& filter_ids,
                                        const diagnostic::DetailedEventObservation& observed,
                                        const EventAppId& externally_pinned_target_app_id) noexcept {
    DropCorrelation out;
    out.match.invocation = binding.invocation;
    out.binding_complete = detail::ValidBinding(binding, active_window);
    if (!out.binding_complete) return out;
    out.event_observation_complete = detail::CompleteObservation(observed, active_window);
    if (!out.event_observation_complete) return out;

    const auto& common = observed.common;
    out.app_id_binding_agrees = SameEventAppId(externally_pinned_target_app_id, common.target_app_id);
    if (!out.app_id_binding_agrees || !detail::ValidFilterIds(filter_ids)) return out;

    const bool v6 = binding.destination == wire::Destination::Udp6;
    const auto filter_id = filter_ids[v6 ? detail::kUdp6FilterSlot : detail::kUdp4FilterSlot];
    const auto layer_id = v6 ? common.layer_v6 : common.layer_v4;
    std::size_t exact_index = 0;
    for (std::size_t i = 0; i < common.count; ++i) {
        switch (detail::Compare(common.records[i], observed.local[i], binding,
                                externally_pinned_target_app_id, filter_id, layer_id)) {
        case detail::Candidate::Different:
            break;
        case detail::Candidate::Incomplete:
            ++out.incomplete_candidates;
            break;
        case detail::Candidate::Exact:
            ++out.match.matches;
            exact_index = i;
            break;
        }
    }

    if (out.match.matches > 1) {
        out.match.code = EventMatchCode::Ambiguous;
    } else if (!out.incomplete_candidates) {
        if (out.match.matches == 1) {
            out.match.code = EventMatchCode::Matched;
            out.match.event_index = static_cast<std::uint32_t>(exact_index);
            out.event_scope_available = observed.local[exact_index].scope_present;
        } else {
            out.match.code = EventMatchCode::Missing;
        }
    }
    return out;
}
} // namespace cng::p0::udp_tuple_wfp_v1
