#include "a750p0_udp_tuple_wfp_v1.hpp"

#include <cstdlib>
#include <iostream>

namespace {
namespace p0 = cng::p0;
namespace wfp = p0::udp_tuple_wfp_v1;
namespace wire = p0::udp_tuple_wire_v1;
namespace diag = p0::diagnostic;
using p0::EventMatchCode;

constexpr p0::EventWindow kActive{100, 900, true};
constexpr std::array<std::uint64_t, 4> kFilterIds{101, 102, 103, 104};
constexpr std::uint32_t kNoIndex = 0xFFFFFFFFu;

void Check(bool valid, const char* label) {
    if (valid) return;
    std::cerr << label << '\n';
    std::exit(1);
}

p0::EventAppId PinnedApp() {
    p0::EventAppId app;
    app.size = 3;
    app.bytes[0] = 0x42;
    app.bytes[2] = 0x99;
    return app;
}

wfp::Binding Bind(bool v6 = false) {
    const auto destination = v6 ? wire::Destination::Udp6 : wire::Destination::Udp4;
    auto source = wire::DestinationTuple(destination);
    source.port = v6 ? 52201 : 52200;
    return {v6 ? 6u : 4u, destination, source, v6 ? 400u : 120u, v6 ? 500u : 200u};
}

diag::DetailedEventObservation CompleteObservation() {
    diag::DetailedEventObservation observed;
    auto& common = observed.common;
    common.process = {true, true, true, true, true, true, 0, 0, 0, 0, 0, 0, 0};
    for (auto* status : {&common.engine_open, &common.app_id_query, &common.collection_query,
                        &common.keyword_query, &common.layer_v4_query, &common.layer_v6_query,
                        &common.enum_create, &common.enumeration, &common.collection_after_query,
                        &common.keyword_after_query, &common.enum_destroy, &common.engine_close}) {
        status->attempted = true;
    }
    common.engine_returned = common.enum_returned = common.options_typed = true;
    common.options_unchanged = common.exhausted = true;
    common.collection_enabled = 1;
    common.layer_v4 = 48;
    common.layer_v6 = 50;
    common.window_start = kActive.start;
    common.window_end = kActive.end;
    common.target_app_id = PinnedApp();
    return observed;
}

void AppendExact(diag::DetailedEventObservation& observed, const wfp::Binding& binding) {
    auto& common = observed.common;
    const auto index = common.count++;
    auto& event = common.records[index];
    auto& local = observed.local[index];
    const bool v6 = binding.destination == wire::Destination::Udp6;
    event.kind = p0::EventKind::ClassifyDrop;
    event.raw_type = 3;
    event.raw_flags = 0x57F;
    event.fields = p0::kRequiredEventFields;
    event.direction = 0x3901;
    event.loopback = true;
    event.timestamp = binding.exchange_start;
    event.filter_id = kFilterIds[v6 ? 3 : 2];
    event.layer_id = v6 ? common.layer_v6 : common.layer_v4;
    event.ip_version = v6 ? 6 : 4;
    event.protocol = 17;
    event.remote_port = 7898;
    event.app_id = common.target_app_id;
    local.index = index;
    local.raw_flags = event.raw_flags;
    local.copied = local.address_present = local.port_present = true;
    local.local_port = static_cast<std::uint16_t>(binding.source.port);
    if (v6) {
        event.remote_v6[15] = 1;
        local.local_v6[15] = 1;
    } else {
        event.remote_v4 = 0x7F000001;
        local.local_v4 = 0x7F000001;
    }
}

diag::DetailedEventObservation OneExact(const wfp::Binding& binding = Bind()) {
    auto observed = CompleteObservation();
    AppendExact(observed, binding);
    return observed;
}

void SetFlags(diag::DetailedEventObservation& observed, std::uint32_t index, std::uint32_t flags) {
    observed.common.records[index].raw_flags = flags;
    auto& local = observed.local[index];
    local.raw_flags = flags;
    local.address_present = (flags & diag::kEventLocalAddressFlag) != 0;
    local.port_present = (flags & diag::kEventLocalPortFlag) != 0;
    local.scope_present = (flags & diag::kEventScopeFlag) != 0;
}

wfp::DropCorrelation Correlate(const diag::DetailedEventObservation& observed,
                              const wfp::Binding& binding = Bind()) {
    return wfp::CorrelateUdpDrop(binding, kActive, kFilterIds, observed, PinnedApp());
}

void Expect(const wfp::DropCorrelation& result, EventMatchCode code, const char* label,
            std::uint32_t exact = 0, std::uint32_t incomplete = 0,
            std::uint32_t index = kNoIndex, bool scope = false) {
    Check(result.match.code == code && result.match.matches == exact &&
          result.match.event_index == index && result.incomplete_candidates == incomplete &&
          result.event_scope_available == scope, label);
}

void ExactMatches() {
    const auto v4 = Bind(), v6 = Bind(true);
    auto observed = CompleteObservation();
    AppendExact(observed, v6);
    AppendExact(observed, v4);
    observed.common.records[1].timestamp = v4.exchange_end;
    for (bool family_v6 : {false, true}) {
        const auto& binding = family_v6 ? v6 : v4;
        const auto index = family_v6 ? 0u : 1u;
        const auto result = Correlate(observed, binding);
        Expect(result, EventMatchCode::Matched, "both families match their own row", 1, 0, index);
        Check(result.binding_complete && result.event_observation_complete && result.app_id_binding_agrees &&
              result.match.invocation == binding.invocation, "all evidence gates for an exact match");

        auto scoped = observed;
        SetFlags(scoped, index, scoped.common.records[index].raw_flags | diag::kEventScopeFlag);
        Expect(Correlate(scoped, binding), EventMatchCode::Matched, "zero scope explicitly present", 1, 0, index, true);
        scoped.local[index].scope_id = 4;
        Expect(Correlate(scoped, binding), EventMatchCode::Missing, "nonzero scope excludes the event");

        auto wrong_address = observed;
        if (family_v6) wrong_address.common.records[index].remote_v6[0] = 1;
        else wrong_address.common.records[index].remote_v4 = 0x0100007F;
        Expect(Correlate(wrong_address, binding), EventMatchCode::Missing, "remote address bytes differ");
        wrong_address = observed;
        if (family_v6) wrong_address.local[index].local_v6[0] = 1;
        else wrong_address.local[index].local_v4 = 0x0100007F;
        Expect(Correlate(wrong_address, binding), EventMatchCode::Missing, "local address bytes differ");
    }
}

void DifferentRows() {
    auto observed = CompleteObservation();
    Expect(Correlate(observed), EventMatchCode::Missing, "verified empty enumeration");
    for (unsigned fault = 0; fault < 13; ++fault) {
        observed = OneExact();
        auto& event = observed.common.records[0];
        switch (fault) {
        case 0: event.kind = p0::EventKind::ClassifyAllow; event.raw_type = 6; break;
        case 1: event.timestamp = Bind().exchange_start - 1; break;
        case 2: event.timestamp = Bind().exchange_end + 1; break;
        case 3: event.filter_id = kFilterIds[1]; break;
        case 4: event.filter_id = kFilterIds[3]; break;
        case 5: event.layer_id = observed.common.layer_v6; break;
        case 6: event.direction = 0x3900; break;
        case 7: event.loopback = false; break;
        case 8: event.app_id.bytes[2] ^= 1; break;
        case 9: event.ip_version = 6; break;
        case 10: event.protocol = 6; break;
        case 11: ++event.remote_port; break;
        case 12: ++observed.local[0].local_port; break;
        }
        Expect(Correlate(observed), EventMatchCode::Missing, "coherent independent mismatch");
        SetFlags(observed, 0, event.raw_flags & ~diag::kEventLocalAddressFlag);
        Expect(Correlate(observed), EventMatchCode::Missing, "missing local field on an unrelated row");
    }
}

void IncompleteRows() {
    for (const auto flag : {diag::kEventLocalAddressFlag, diag::kEventLocalPortFlag,
                            0x1u, 0x4u, 0x10u, 0x20u, 0x100u}) {
        auto observed = OneExact();
        SetFlags(observed, 0, observed.common.records[0].raw_flags & ~flag);
        Expect(Correlate(observed), EventMatchCode::Unavailable, "raw flag missing on plausible row", 0, 1);
    }
    for (const auto field : {p0::EventFieldAppId, p0::EventFieldIpVersion, p0::EventFieldProtocol,
                            p0::EventFieldRemoteAddress, p0::EventFieldRemotePort}) {
        auto observed = OneExact();
        observed.common.records[0].fields &= ~field;
        Expect(Correlate(observed), EventMatchCode::Unavailable, "typed field missing on plausible row", 0, 1);
    }
    for (unsigned fault = 0; fault < 8; ++fault) {
        auto observed = OneExact();
        auto& event = observed.common.records[0];
        switch (fault) {
        case 0: event.raw_type = 0; break;
        case 1: event.kind = p0::EventKind::Other; break;
        case 2: event.filter_id = 0; break;
        case 3: event.layer_id = 0; break;
        case 4: event.direction = 0; break;
        case 5: event.app_id.size = 0; break;
        case 6: event.ip_version = 0; break;
        case 7: event.fields |= 0x8000; break;
        }
        Expect(Correlate(observed), EventMatchCode::Unavailable, "incomplete or incoherent plausible row", 0, 1);
    }

    auto observed = OneExact();
    AppendExact(observed, Bind());
    SetFlags(observed, 1, observed.common.records[1].raw_flags & ~diag::kEventLocalPortFlag);
    Expect(Correlate(observed), EventMatchCode::Unavailable, "one exact and one unresolved", 1, 1);
    AppendExact(observed, Bind());
    Expect(Correlate(observed), EventMatchCode::Ambiguous, "two exact already establish ambiguity", 2, 1);
}

void CandidateBounds() {
    auto observed = CompleteObservation();
    for (std::size_t i = 0; i < p0::kEventCapacity; ++i) AppendExact(observed, Bind());
    Expect(Correlate(observed), EventMatchCode::Ambiguous, "all bounded rows can be counted", p0::kEventCapacity);
    for (std::uint32_t i = 0; i + 1 < observed.common.count; ++i) observed.common.records[i].protocol = 6;
    Expect(Correlate(observed), EventMatchCode::Matched, "last bounded row is addressable", 1, 0, p0::kEventCapacity - 1);
    ++observed.common.count;
    Expect(Correlate(observed), EventMatchCode::Unavailable, "excess row count rejected");
}

void AdmissionGates() {
    const auto valid = OneExact();
    for (unsigned fault = 0; fault < 16; ++fault) {
        auto observed = valid;
        auto& common = observed.common;
        switch (fault) {
        case 0: common.process.attempted = false; break;
        case 1: common.process.job_empty = false; break;
        case 2: common.process.cleanup_error = 5; break;
        case 3: common.truncated = true; break;
        case 4: common.timed_out = true; break;
        case 5: common.malformed = true; break;
        case 6: common.options_unchanged = false; break;
        case 7: common.enumeration.error = 5; break;
        case 8: common.window_start = Bind().exchange_start; common.window_end = Bind().exchange_end; break;
        case 9: common.records[0].timestamp = kActive.end + 1; break;
        case 10: observed.local[0].copied = false; break;
        case 11: observed.local[0].index = 1; break;
        case 12: observed.local[0].raw_flags ^= 2; break;
        case 13: observed.local[0].address_present = false; break;
        case 14: observed.local_malformed = true; break;
        case 15: common.layer_v4 = common.layer_v6; break;
        }
        const auto result = Correlate(observed);
        Expect(result, EventMatchCode::Unavailable, "incomplete or misbound observation");
        Check(result.binding_complete && !result.event_observation_complete && !result.app_id_binding_agrees,
              "failed observation does not progress to AppID binding");
    }

    auto observed = valid;
    observed.common.target_app_id.bytes[0] ^= 1;
    observed.common.records[0].app_id = observed.common.target_app_id;
    const auto wrong_app = Correlate(observed);
    Expect(wrong_app, EventMatchCode::Unavailable, "observer and event agreement cannot replace independent AppID");
    Check(wrong_app.event_observation_complete && !wrong_app.app_id_binding_agrees, "pin disagreement reported");
    Expect(wfp::CorrelateUdpDrop(Bind(), kActive, kFilterIds, valid, {}), EventMatchCode::Unavailable, "missing pin");

    for (std::size_t i = 0; i < kFilterIds.size(); ++i) {
        auto ids = kFilterIds;
        ids[i] = 0;
        Expect(wfp::CorrelateUdpDrop(Bind(), kActive, ids, valid, PinnedApp()), EventMatchCode::Unavailable,
               "all four runtime filter IDs must be supplied");
        ids[i] = ids[(i + 1) % ids.size()];
        Expect(wfp::CorrelateUdpDrop(Bind(), kActive, ids, valid, PinnedApp()), EventMatchCode::Unavailable,
               "all four runtime filter IDs must be distinct");
    }

    for (unsigned fault = 0; fault < 14; ++fault) {
        auto binding = Bind();
        auto window = kActive;
        switch (fault) {
        case 0: binding.invocation = 0; break;
        case 1: binding.invocation = 5; break;
        case 2: binding.invocation = 12; break;
        case 3: binding.destination = wire::Destination::Udp6; break;
        case 4: binding.source.family = 6; break;
        case 5: binding.source.port = 0; break;
        case 6: binding.source.port = 65536; break;
        case 7: binding.source.scope = 1; break;
        case 8: binding.source.address = {}; break;
        case 9: binding.exchange_start = kActive.start - 1; break;
        case 10: binding.exchange_end = binding.exchange_start - 1; break;
        case 11: binding.exchange_end = kActive.end + 1; break;
        case 12: window.valid = false; break;
        case 13: window.end = window.start + 600000001; break;
        }
        const auto result = wfp::CorrelateUdpDrop(binding, window, kFilterIds, valid, PinnedApp());
        Expect(result, EventMatchCode::Unavailable, "invalid Active target binding");
        Check(!result.binding_complete && result.match.invocation == binding.invocation, "binding rejected before join");
    }
}
} // namespace

int main() {
    ExactMatches();
    DifferentRows();
    IncompleteRows();
    CandidateBounds();
    AdmissionGates();
    std::cout << "UDP tuple WFP metadata fixtures passed\n";
}
