#include "a750p0_udp_tuple_evidence_v1.hpp"

#include <algorithm>
#include <cassert>
#include <iostream>

namespace cng::p0 {
namespace {

namespace seq = udp_tuple_sequence_v1;
namespace wire = udp_tuple_wire_v1;
namespace probe = udp_tuple_probe_v1;
namespace evidence = udp_tuple_evidence_v1;
namespace listener = udp_tuple_listener_v1;

const std::string kNonce = "0123456789abcdef0123456789abcdef";

ProcessEvidence Delivered() {
    ProcessEvidence result;
    result.attempted = result.payload_stable = result.completed = true;
    result.worker_stopped = result.job_empty = result.expected_exit = true;
    result.worker_exit = result.supervisor_exit = 0;
    return result;
}

RecoveryReport SixAbsent() {
    RecoveryReport result;
    result.process = Delivered();
    result.engine_open = result.snapshot_begin = result.snapshot_end = result.engine_close = {true, 0};
    result.engine_returned = true;
    for (std::size_t index = 0; index < result.keys.size(); ++index) {
        const auto& expected = kSixKeys[index];
        result.keys[index] = {expected.kind, expected.suffix, ObjectState::Absent, {true, expected.not_found}, false};
    }
    return result;
}

probe::Packet MakePacket(std::uint32_t invocation, std::uint64_t started, bool timeout, int tail,
                         const std::string& nonce) {
    const auto& plan = wire::kPlan[invocation];
    probe::Packet packet;
    packet.run_nonce = nonce;
    packet.invocation = invocation;
    packet.identity = plan.identity;
    packet.destination = plan.destination;
    packet.phase = plan.phase;
    packet.requested_local = probe::RequestedLocal(plan.destination);
    packet.before = packet.after = packet.requested_local;
    packet.before.port = packet.after.port = 50000u + invocation;
    packet.peer = wire::DestinationTuple(plan.destination);
    packet.socket_raw = 170 + invocation;
    packet.tail.value_raw = tail;
    auto record = [&](probe::Stage stage, int returned = 0, int error = 0) {
        const auto tick = packet.count;
        const auto time = started + 5 + tick * 2;
        packet.calls[packet.count++] = {stage, returned, error, tick, tick, time, time + 1};
    };
    record(probe::Stage::Startup);
    record(probe::Stage::Socket);
    if (plan.destination == wire::Destination::Udp6) record(probe::Stage::Ipv6Only);
    record(probe::Stage::ReceiveTimeout);
    record(probe::Stage::Bind);
    record(probe::Stage::PreLocal);
    record(probe::Stage::Connect);
    record(probe::Stage::Send, 50);
    if (timeout) {
        record(probe::Stage::Receive, -1, 10060);
    } else {
        packet.received = wire::Ack(nonce, invocation);
        record(probe::Stage::Receive, 50);
    }
    record(probe::Stage::SocketError);
    record(probe::Stage::PostLocal);
    record(probe::Stage::SocketClose);
    record(probe::Stage::WinsockCleanup);
    return packet;
}

struct Fake {
    bool reject_final_absence = false, reject_containment = false, reject_close = false;
    bool wrong_nonce = false, reuse_identity = false, skew_packet_time = false, allow_active_ack = false;
    bool reject_baseline_ack = false, interrupt_active = false;
    std::optional<std::uint64_t> active_elapsed = 1000;
    int tail_for_timeout = 0;
    unsigned phase_calls = 0, recovery_reads = 0, listener_checks = 0;

    bool Preflight() const { return true; }
    bool VerifyListeners() { return ++listener_checks <= 3; }
    std::optional<std::uint64_t> ActiveToAbsenceMs() const { return active_elapsed; }
    RecoveryReport ObserveRecovery() {
        auto result = SixAbsent();
        if (++recovery_reads == 2 && reject_final_absence) result.keys[4].state = ObjectState::Present;
        return result;
    }
    void CapturePhase(wire::Phase phase, const std::string& nonce, seq::PhaseCapture& result) {
        ++phase_calls;
        const bool active = phase == wire::Phase::Active;
        result.phase = phase;
        for (std::size_t row = 0; row < result.probes.size(); ++row) {
            auto& got = result.probes[row];
            const auto invocation = static_cast<std::uint32_t>(phase) * 4 + static_cast<std::uint32_t>(row);
            got.invocation = invocation;
            got.started_utc = 1000 + invocation * 100;
            got.finished_utc = got.started_utc + 90;
            got.process_created = got.started_utc - 1;
            got.process_id = 220 + invocation;
            if (invocation == 4) {
                // Windows may reuse a PID. The held creation time disambiguates it.
                got.process_id = 220;
                if (reuse_identity) got.process_created = 999;
            }
            const bool timeout = (wire::kPlan[invocation].active_target && !allow_active_ack) ||
                (reject_baseline_ack && invocation == 0);
            const auto nonce_for_packet = wrong_nonce && invocation == 4 ? std::string(32, 'a') : nonce;
            const auto started = skew_packet_time && invocation == 4 ? got.finished_utc : got.started_utc;
            const auto packet = MakePacket(invocation, started, timeout, timeout ? tail_for_timeout : 0, nonce_for_packet);
            std::string payload;
            assert(probe::Format(packet, payload));
            got.exit_code = static_cast<std::uint32_t>(probe::Assess(packet).ExitCode());
            got.output_size = static_cast<std::uint32_t>(payload.size());
            std::copy(payload.begin(), payload.end(), got.output.begin());
            ++result.count;
            if (interrupt_active && active && row == 0) throw 42;
        }
        result.process = Delivered();
        result.complete = true;
        if (active) {
            result.filter_ids = {101, 102, 103, 104};
            result.dynamic_close = {true, reject_close ? 5u : 0u};
            result.process.job_empty = !reject_containment;
        }
    }
};

void ObservedTimeoutStillRecovers(int tail) {
    Fake fake;
    fake.tail_for_timeout = tail;
    const auto result = seq::RunThreePhases(fake, kNonce);
    assert(result->primary == seq::Error::None && result->probe_observation_set_complete);
    assert(result->assessments[1].observation_complete && !result->assessments[1].ack_verified[0]);
    assert(result->assessments[1].concrete_tuple[0] && result->assessments[1].concrete_tuple[2]);
    const auto& active = result->phases[1].probes[0];
    probe::Packet packet;
    probe::Assessment assessment;
    assert(seq::BindPacket(active, 4, kNonce, packet, assessment));
    assert(assessment.first_api_failure.stage == probe::Stage::Receive);
    assert(assessment.first_api_failure.code == 10060 && packet.tail.value_raw == tail);
    assert(fake.phase_calls == 3 && fake.listener_checks == 3 && fake.recovery_reads == 2);
}

void FailsClosedWithRawPrefix() {
    for (auto member : {&Fake::reject_final_absence, &Fake::reject_containment, &Fake::reject_close,
                        &Fake::wrong_nonce, &Fake::reuse_identity, &Fake::skew_packet_time, &Fake::interrupt_active}) {
        Fake fake;
        fake.*member = true;
        const auto result = seq::RunThreePhases(fake, kNonce);
        assert(result->primary != seq::Error::None && !result->probe_observation_set_complete);
        assert(result->active_attempted && result->final_absence_attempted);
        assert(!result->recovered_attempted && fake.phase_calls == 2 && fake.recovery_reads == 2);
        assert(result->phases[1].probes[0].output_size > 0);
    }
}

void ReceiverCounterevidenceDoesNotChangePrimary() {
    Fake fake;
    const auto result = seq::RunThreePhases(fake, kNonce);
    listener::Snapshot snapshot;
    snapshot.producer = {900, 100};
    snapshot.window = {200, 3000};
    std::copy(kNonce.begin(), kNonce.end(), snapshot.run_nonce.begin());
    snapshot.producer_started = snapshot.ready_endpoints_verified = snapshot.collection_finished = 1;
    const auto& capture = result->phases[1].probes[0];
    probe::Packet packet;
    probe::Assessment assessment;
    assert(seq::BindPacket(capture, 4, kNonce, packet, assessment));

    const auto request = wire::Request(kNonce, 4);
    const auto ack = wire::Ack(kNonce, 4);
    listener::Record row;
    row.receive = {{capture.started_utc + 50, capture.started_utc + 51}, 50, 0};
    row.ack = {{capture.started_utc + 51, capture.started_utc + 52}, -1, 10013};
    row.peer = row.ack_destination = packet.before;
    row.local = packet.peer;
    row.payload_bytes = row.ack_payload_bytes = 50;
    row.ack_attempted = 1;
    std::copy(request.begin(), request.end(), row.payload.begin());
    std::copy(ack.begin(), ack.end(), row.ack_payload.begin());
    assert(listener::Append(snapshot, row));
    snapshot.sealed = 1;
    const listener::Closure closure{snapshot.producer, true, true, true, true, true};
    const auto observed = evidence::ObserveReceiverCase(*result, snapshot, closure, kNonce, 4);
    assert(observed.request_observed && observed.probe_send_attempted && !observed.probe_ack);
    assert(observed.metadata.state == listener::State::Matched && !observed.metadata.ack_sent);
    assert(!observed.positive_control_matched && assessment.first_api_failure.code == 10060);
    assert(evidence::ActiveWindow(result->phases[1], kNonce).valid);
    const auto without_events = evidence::ObserveWfpCase(result->phases[1], {}, {}, kNonce, 4);
    assert(without_events.binding_complete && without_events.match.code == EventMatchCode::Unavailable);
}

} // namespace
} // namespace cng::p0

int main() {
    using namespace cng::p0;
    ObservedTimeoutStillRecovers(0);
    ObservedTimeoutStillRecovers(10013);
    FailsClosedWithRawPrefix();
    ReceiverCounterevidenceDoesNotChangePrimary();

    Fake positive;
    positive.allow_active_ack = true;
    const auto unexpected_ack = seq::RunThreePhases(positive, kNonce);
    assert(unexpected_ack->probe_observation_set_complete && unexpected_ack->assessments[1].ack_verified[0]);

    Fake deadline;
    deadline.active_elapsed = 60000;
    const auto missed_budget = seq::RunThreePhases(deadline, kNonce);
    assert(missed_budget->primary == seq::Error::ActiveBudget && !missed_budget->recovered_attempted);

    Fake baseline;
    baseline.reject_baseline_ack = true;
    const auto bad_control = seq::RunThreePhases(baseline, kNonce);
    assert(bad_control->primary == seq::Error::BaselineControls && !bad_control->active_attempted);
    assert(bad_control->assessments[0].observation_complete);
    std::cout << "UDP12 sequencing retained timeout, tail, ACK, and recovery boundaries\n";
}
