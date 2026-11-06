#include "a750p0_tcp_established_v1.hpp"

#include <cassert>
#include <iostream>

namespace established = cng::p0::tcp_established_v1;
namespace tcp = established::tcp;
using established::Outcome;

namespace {
constexpr char nonce[] = "0123456789abcdef0123456789abcdef";
const established::Timeline timeline{{100, 199}, {210, 399}, {450, 650}, 205, 400, 430};

established::Pair Pair(tcp::Destination destination, std::uint32_t ordinal, std::uint64_t time) {
    const auto family = destination == tcp::Destination::Tcp4 ? 4u : 6u;
    const tcp::Tuple local{family, 0, 49000 + ordinal, tcp::SourceAddress(destination)};
    const tcp::Tuple peer{family, 0, tcp::Port(destination), tcp::SourceAddress(destination)};
    return {{100 + ordinal, 1, time - 10, local, peer},
            {200, ordinal, 10, peer, local}, {time, time + 1}, 1, 1};
}
}

int main() {
    using established::Assess;
    using established::Frame;
    using established::kPlan;
    assert(established::kFlowCount == 12 && kPlan.size() == 20);
    std::array<unsigned, established::kFlowCount> calls{};
    for (std::uint32_t index = 0; index < kPlan.size(); ++index) {
        const auto& plan = kPlan[index];
        assert(plan.flow < calls.size());
        assert(plan.first_exchange == (calls[plan.flow]++ == 0));
        assert((plan.flow % 4 < 2) == (plan.destination == tcp::Destination::Tcp4));
        assert((plan.flow % 2 == 0) == (plan.identity == tcp::Identity::Target));
        const auto request = Frame(false, nonce, index);
        const auto ack = Frame(true, nonce, index);
        assert(request.size() == 50 && ack.size() == 50 && request != ack);
        for (std::uint32_t prior = 0; prior < index; ++prior) assert(ack != Frame(true, nonce, prior));
        const auto time = plan.flow < 4 ? 120u : plan.flow < 8 ? 220u : 460u;
        const auto pair = Pair(plan.destination, plan.flow + 1, time);
        const auto start = timeline.Window(plan.phase).first + 30;
        const established::Exchange exchange{pair.client, pair.server, {start, start + 5}, Outcome::ExactAck,
            50, 50, 0, request, ack, ack, {start + 1, start + 3}};
        const auto measured = Assess(pair, timeline, exchange, nonce, index);
        assert(measured.same_pair && measured.exchange_observed && measured.exact_request && measured.exact_ack);
    }
    for (std::size_t flow = 0; flow < calls.size(); ++flow) assert(calls[flow] == (flow < 4 ? 3u : 1u));
    assert(Frame(false, "0123456789ABCDEF0123456789abcdef", 0).empty());
    assert(Frame(false, nonce, 20).empty());

    const auto original = Pair(tcp::Destination::Tcp4, 1, 120);
    const auto request = Frame(false, nonce, 4), ack = Frame(true, nonce, 4), stale = Frame(true, nonce, 0);
    const established::Exchange active{original.client, original.server, {235, 280}, Outcome::ExactAck,
        50, 50, 0, request, ack, ack, {240, 250}};
    assert(Assess(original, timeline, active, nonce, 4).exact_ack);
    auto changed = active;
    ++changed.server.ordinal;
    assert(!Assess(original, timeline, changed, nonce, 4).same_pair);
    changed = active;
    ++changed.client.creation;
    assert(!Assess(original, timeline, changed, nonce, 4).same_pair);
    changed = active;
    ++changed.client.local.port;
    assert(!Assess(original, timeline, changed, nonce, 4).same_pair);
    auto replacement = original;
    replacement.connects = 2;
    assert(!Assess(replacement, timeline, active, nonce, 4).same_pair);
    replacement = original;
    ++replacement.server.peer.port;
    assert(!Assess(replacement, timeline, active, nonce, 4).same_pair);
    changed = active;
    changed.receiver_io = {460, 470};
    assert(!Assess(original, timeline, changed, nonce, 4).exact_ack);
    changed = active;
    changed.client_ack = stale;
    assert(!Assess(original, timeline, changed, nonce, 4).exchange_observed);
    changed = active;
    changed.outcome = Outcome::Timeout;
    changed.receiver_request = changed.receiver_ack = changed.client_ack = {};
    changed.received = 0;
    const auto timeout = Assess(original, timeline, changed, nonce, 4);
    assert(timeout.same_pair && timeout.exchange_observed && !timeout.exact_request && !timeout.exact_ack);
    changed.receiver_request = request;
    assert(Assess(original, timeline, changed, nonce, 4).exact_request);
    changed.outcome = Outcome::ApiError;
    assert(!Assess(original, timeline, changed, nonce, 4).exchange_observed);
    changed.immediate_wsa_error = 10054;
    assert(Assess(original, timeline, changed, nonce, 4).exchange_observed);
    changed.outcome = Outcome::Terminal;
    changed.immediate_wsa_error = 0;
    assert(!Assess(original, timeline, changed, nonce, 4).exchange_observed);
    auto precommit = timeline;
    precommit.readback = 236;
    assert(!Assess(original, precommit, active, nonce, 4).same_pair);
    const auto baseline_request = Frame(false, nonce, 0), baseline_ack = Frame(true, nonce, 0);
    const established::Exchange baseline{original.client, original.server, {130, 150}, Outcome::ExactAck,
        50, 50, 0, baseline_request, baseline_ack, baseline_ack, {135, 145}};
    assert(Assess(original, {timeline.baseline}, baseline, nonce, 0).exact_ack);
    std::cout << "Established TCP phase, held socket and exact exchange fixtures passed\n";
}
