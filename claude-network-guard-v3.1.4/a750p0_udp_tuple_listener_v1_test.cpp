#include "a750p0_udp_tuple_listener_v1.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>

namespace listener = cng::p0::udp_tuple_listener_v1;
namespace wire = cng::p0::udp_tuple_wire_v1;

namespace {

constexpr std::string_view kNonce = "0123456789abcdef0123456789abcdef";
constexpr std::string_view kOtherNonce = "1123456789abcdef0123456789abcdef";
constexpr std::uint32_t kActiveUdp4 = 4;
constexpr std::uint32_t kActiveUdp6 = 6;
unsigned checks = 0;

void Check(bool condition, const char* description) {
    ++checks;
    if (condition) return;
    std::cerr << "UDP tuple listener check failed: " << description << '\n';
    std::exit(EXIT_FAILURE);
}

listener::Snapshot Started() {
    listener::Snapshot snapshot;
    snapshot.producer = {10, 90};
    snapshot.window = {100, 1000};
    snapshot.producer_started = 1;
    snapshot.ready_endpoints_verified = 1;
    std::copy(kNonce.begin(), kNonce.end(), snapshot.run_nonce.begin());
    return snapshot;
}

void Seal(listener::Snapshot& snapshot) {
    snapshot.collection_finished = 1;
    snapshot.sealed = 1;
}

listener::Closure Closed() {
    return {{10, 90}, true, true, true, true, true};
}

listener::Binding Bound(std::uint32_t invocation) {
    const auto destination = wire::kPlan[invocation].destination;
    auto source = wire::DestinationTuple(destination);
    source.port = 53000;
    return {invocation, {20, 120}, {200, 300}, destination, source};
}

listener::Record RequestRow(const listener::Binding& binding, std::string_view nonce = kNonce) {
    listener::Record row;
    row.destination = binding.destination;
    row.peer = binding.source;
    row.local = wire::DestinationTuple(binding.destination);
    const auto request = wire::Request(nonce, binding.invocation);
    std::copy(request.begin(), request.end(), row.payload.begin());
    row.payload_bytes = static_cast<std::uint32_t>(request.size());
    row.receive = {{230, 240}, static_cast<std::int32_t>(request.size()), 0};
    return row;
}

void SetAck(listener::Record& row, const listener::Binding& binding) {
    const auto ack = wire::Ack(kNonce, binding.invocation);
    std::copy(ack.begin(), ack.end(), row.ack_payload.begin());
    row.ack_payload_bytes = static_cast<std::uint32_t>(ack.size());
    row.ack_attempted = 1;
    row.ack_destination = binding.source;
    row.ack = {{250, 260}, static_cast<std::int32_t>(ack.size()), 0};
}

listener::Snapshot WithRow(const listener::Record& row) {
    auto snapshot = Started();
    Check(listener::Append(snapshot, row), "retain the fixture row");
    Seal(snapshot);
    return snapshot;
}

bool HasNoPositiveResult(const listener::Correlation& result) {
    return !result.index && !result.received && !result.ack_sent && !result.ack_within_binding;
}

void CheckAckSemantics() {
    for (std::uint32_t invocation = 0; invocation < wire::kPlan.size(); ++invocation) {
        const auto binding = Bound(invocation);
        auto row = RequestRow(binding);
        SetAck(row, binding);
        const auto good = listener::Correlate(WithRow(row), Closed(), kNonce, binding);
        Check(good.state == listener::State::Matched && good.candidate_count == 1 && good.index == 0 &&
            good.received && good.ack_sent && good.ack_within_binding, "complete matching request and ACK in all plan cells");
    }
    const auto binding = Bound(kActiveUdp4);
    Check(wire::kPlan[binding.invocation].active_target, "the failed ACK fixture binds an active target");
    auto row = RequestRow(binding);
    SetAck(row, binding);
    row.ack.returned = -1;
    row.ack.wsa_error = 10065;
    const auto failed = WithRow(row);
    const auto observed = listener::Correlate(failed, Closed(), kNonce, binding);
    Check(listener::Complete(failed, Closed(), kNonce) && observed.state == listener::State::Matched && observed.received &&
        !observed.ack_sent && !observed.ack_within_binding && failed.records[0].ack.wsa_error == 10065,
        "failed sendto retains active-target receive evidence and immediate WSA error");

    SetAck(row, binding);
    row.ack.window = {295, 305};
    const auto late = listener::Correlate(WithRow(row), Closed(), kNonce, binding);
    Check(late.state == listener::State::Matched && late.received && late.ack_sent && !late.ack_within_binding,
        "a successful listener sendto straddling probe end remains separately timed");
    row.ack_destination.port++;
    const auto wrong_ack_peer = listener::Correlate(WithRow(row), Closed(), kNonce, binding);
    Check(wrong_ack_peer.received && !wrong_ack_peer.ack_sent, "ACK sent to a different peer does not satisfy ACK correlation");
    SetAck(row, binding);
    row.ack_payload[0] = 'X';
    const auto wrong_ack_payload = listener::Correlate(WithRow(row), Closed(), kNonce, binding);
    Check(wrong_ack_payload.received && !wrong_ack_payload.ack_sent, "50 bytes of the wrong ACK payload do not qualify");
}

void CheckAdverseRows() {
    const auto binding = Bound(kActiveUdp6);
    auto snapshot = Started();

    auto unknown = RequestRow(binding);
    unknown.payload[0] = '\0';
    Check(listener::Append(snapshot, unknown), "retain unknown complete binary payload");
    Check(listener::Append(snapshot, RequestRow(binding, kOtherNonce)), "retain wrong-nonce datagram");
    Check(listener::Append(snapshot, RequestRow(Bound(kActiveUdp6 + 1))), "retain wrong-invocation datagram");

    auto oversized = RequestRow(binding);
    oversized.payload.back() = '!';
    oversized.payload_bytes = 51;
    oversized.receive.returned = 51;
    Check(listener::Append(snapshot, oversized), "retain complete 51-byte datagram with a valid request prefix");
    oversized.receive.returned = -1;
    oversized.receive.wsa_error = listener::kWsaMessageSize;
    Check(listener::Append(snapshot, oversized), "retain truncated WSAEMSGSIZE prefix");

    auto receive_error = RequestRow(binding);
    receive_error.receive.returned = -1;
    receive_error.receive.wsa_error = 10054;
    Check(listener::Append(snapshot, receive_error), "retain bounded raw data and unrelated recvfrom error");

    auto zero_length = RequestRow(binding);
    zero_length.receive.returned = 0;
    zero_length.payload_bytes = 0;
    Check(listener::Append(snapshot, zero_length), "retain successful empty UDP datagram");

    auto adverse_only = snapshot;
    Seal(adverse_only);
    auto result = listener::Correlate(adverse_only, Closed(), kNonce, binding);
    Check(listener::Complete(adverse_only, Closed(), kNonce) && result.state == listener::State::Missing &&
        result.exact_token_count == 0 && HasNoPositiveResult(result), "adverse rows are retained without promoting a prefix or error to a token");
    Check(adverse_only.records[0].payload[0] == '\0' && adverse_only.records[4].payload.back() == '!' &&
        adverse_only.records[4].receive.wsa_error == listener::kWsaMessageSize && adverse_only.records[5].receive.wsa_error == 10054,
        "binary payload, truncation prefix and exact receive errors survive sealing");

    auto valid = RequestRow(binding);
    Check(listener::Append(snapshot, valid), "retain valid row after adverse rows");
    Seal(snapshot);
    result = listener::Correlate(snapshot, Closed(), kNonce, binding);
    Check(result.state == listener::State::Matched && result.index == 7 && result.received && !result.ack_sent,
        "coherent adverse rows do not hide the independently matching receive");
}

void CheckCandidateStates() {
    const auto binding = Bound(kActiveUdp4);
    auto row = RequestRow(binding);
    auto snapshot = Started();
    Check(listener::Append(snapshot, row) && listener::Append(snapshot, row), "retain identical duplicate rows");
    Seal(snapshot);
    auto result = listener::Correlate(snapshot, Closed(), kNonce, binding);
    Check(listener::Complete(snapshot, Closed(), kNonce) && result.state == listener::State::Ambiguous &&
        result.candidate_count == 2 && result.exact_token_count == 2 && HasNoPositiveResult(result), "duplicate eligible rows are ambiguous");

    row.peer.port++;
    result = listener::Correlate(WithRow(row), Closed(), kNonce, binding);
    Check(result.state == listener::State::Missing && result.exact_token_count == 1 && result.tuple_mismatch_count == 1 &&
        result.candidate_count == 0 && HasNoPositiveResult(result), "wrong concrete source is a recorded token collision");

    row = RequestRow(binding);
    row.local.port++;
    result = listener::Correlate(WithRow(row), Closed(), kNonce, binding);
    Check(result.state == listener::State::Missing && result.tuple_mismatch_count == 1, "local tuple is checked independently from the peer");

    row = RequestRow(binding);
    row.peer = {};
    result = listener::Correlate(WithRow(row), Closed(), kNonce, binding);
    Check(result.state == listener::State::Unavailable && result.unresolved_tuple_count == 1 && HasNoPositiveResult(result),
        "a matching token with unresolved source cannot establish Missing or Matched");

    for (const listener::Window stale : {listener::Window{160, 170}, {190, 210}, {290, 310}, {310, 320}}) {
        row = RequestRow(binding);
        row.receive.window = stale;
        result = listener::Correlate(WithRow(row), Closed(), kNonce, binding);
        Check(result.state == listener::State::Unavailable && result.stale_count == 1 && result.candidate_count == 0 &&
            HasNoPositiveResult(result), "stale or boundary-straddling matching receive fails closed");
    }

    snapshot = Started();
    Check(listener::Append(snapshot, row) && listener::Append(snapshot, RequestRow(binding)), "retain both stale and eligible receives");
    Seal(snapshot);
    result = listener::Correlate(snapshot, Closed(), kNonce, binding);
    Check(result.state == listener::State::Unavailable && result.stale_count == 1 && result.candidate_count == 1 &&
        HasNoPositiveResult(result), "a stale exact token prevents a unique admitted match");

    snapshot = Started();
    Seal(snapshot);
    result = listener::Correlate(snapshot, Closed(), kNonce, binding);
    Check(result.state == listener::State::Missing && result.candidate_count == 0 && HasNoPositiveResult(result),
        "complete empty capture can report observational Missing for a covered concrete binding");
    auto invalid_binding = binding;
    invalid_binding.source.port = 0;
    Check(listener::Correlate(snapshot, Closed(), kNonce, invalid_binding).state == listener::State::Unavailable,
        "no concrete source means Missing cannot be issued");
    invalid_binding = binding;
    invalid_binding.window = {200, 1001};
    Check(listener::Correlate(snapshot, Closed(), kNonce, invalid_binding).state == listener::State::Unavailable,
        "incomplete producer coverage means Missing cannot be issued");
    invalid_binding.window = {300, 200};
    Check(listener::Correlate(snapshot, Closed(), kNonce, invalid_binding).state == listener::State::Unavailable,
        "inverted binding window is unavailable");
    invalid_binding = binding;
    invalid_binding.held_probe.created_filetime = 201;
    Check(listener::Correlate(snapshot, Closed(), kNonce, invalid_binding).state == listener::State::Unavailable,
        "held probe creation must precede the binding window");
}

void CheckAdmissionAndBounds() {
    const auto binding = Bound(kActiveUdp4);
    const auto row = RequestRow(binding);
    auto snapshot = Started();
    for (std::size_t i = 0; i < listener::kCapacity; ++i) {
        Check(listener::Append(snapshot, row) && snapshot.records[i].sequence == i, "append keeps raw rows in sequence at the capacity bound");
    }
    const auto at_capacity = snapshot;
    Check(!listener::Append(snapshot, row) && snapshot.count == 16 && snapshot.observed_count == 17 && snapshot.overflow == 1,
        "the seventeenth observation cannot overwrite a retained record");
    Seal(snapshot);
    auto result = listener::Correlate(snapshot, Closed(), kNonce, binding);
    Check(result.state == listener::State::Unavailable && result.candidate_count == 0 && HasNoPositiveResult(result),
        "overflow never admits correlation");
    snapshot = at_capacity;
    Seal(snapshot);
    Check(listener::Complete(snapshot, Closed(), kNonce) && !listener::Append(snapshot, row) &&
        snapshot.count == 16 && snapshot.observed_count == 16 && !snapshot.overflow, "sealed at-capacity snapshot remains stable");

    const auto good = WithRow(row);
    for (auto evidence : {&listener::Closure::held_delivery_verified, &listener::Closure::stable_delivery_verified,
                          &listener::Closure::normal_exit_verified, &listener::Closure::job_empty_verified, &listener::Closure::cleanup_verified}) {
        auto closure = Closed();
        closure.*evidence = false;
        result = listener::Correlate(good, closure, kNonce, binding);
        Check(result.state == listener::State::Unavailable && HasNoPositiveResult(result), "each closure observation is required");
    }
    auto closure = Closed();
    closure.held_producer.created_filetime++;
    Check(!listener::Complete(good, closure, kNonce), "same PID with different creation is a different producer");
    Check(!listener::Complete(good, Closed(), kOtherNonce), "snapshot delivery is scoped to the expected nonce");

    for (auto member : {&listener::Snapshot::producer_started, &listener::Snapshot::ready_endpoints_verified,
                        &listener::Snapshot::collection_finished, &listener::Snapshot::sealed}) {
        snapshot = good;
        snapshot.*member = 0;
        Check(!listener::Complete(snapshot, Closed(), kNonce), "producer start, readiness, completion and seal are required");
    }
    snapshot = good;
    snapshot.count = 17;
    Check(!listener::Complete(snapshot, Closed(), kNonce), "an oversized count cannot index the fixed records array");
    snapshot = good;
    snapshot.observed_count++;
    Check(!listener::Complete(snapshot, Closed(), kNonce), "count and observed count must agree for a complete collection");
    snapshot = good;
    snapshot.records[0].payload_bytes = 52;
    Check(!listener::Complete(snapshot, Closed(), kNonce), "an out-of-range payload is malformed");
    snapshot = good;
    snapshot.records[0].receive.window = {98, 99};
    Check(!listener::Complete(snapshot, Closed(), kNonce), "record capture window must be inside producer window");
    snapshot = good;
    snapshot.window.finished_filetime = 99;
    Check(!listener::Complete(snapshot, Closed(), kNonce), "inverted producer window fails closure");
}

} // namespace

int main() {
    CheckAckSemantics();
    CheckAdverseRows();
    CheckCandidateStates();
    CheckAdmissionAndBounds();
    std::cout << "UDP tuple listener fabricated checks=" << checks << " PASS\n";
}
