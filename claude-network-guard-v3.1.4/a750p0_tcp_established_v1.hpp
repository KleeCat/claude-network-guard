#pragma once

#include "a750p0_tcp_tuple_probe_v1.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace cng::p0::tcp_established_v1 {
namespace tcp = tcp_tuple_probe_v1;

enum class Phase : std::uint32_t { Baseline, Active, Recovered };
enum class Outcome : std::uint32_t { Missing, ExactAck, Timeout, PeerClosed, ApiError, Partial, UnexpectedFrame, Terminal };

struct Case {
    Phase phase;
    std::uint32_t flow;
    tcp::Identity identity;
    tcp::Destination destination;
    bool first_exchange;
};

inline constexpr std::size_t kFlowCount = 12;
inline constexpr std::array<Case, 20> kPlan = [] {
    std::array<Case, 20> plan{};
    for (std::uint32_t index = 0; index < plan.size(); ++index) {
        const auto phase = index < 4 ? Phase::Baseline : index < 12 ? Phase::Active : Phase::Recovered;
        const auto lane = index % 4;
        const bool fresh = (index >= 8 && index < 12) || index >= 16;
        const auto flow = lane + (fresh ? (phase == Phase::Active ? 4u : 8u) : 0u);
        plan[index] = {phase, flow, lane % 2 ? tcp::Identity::NonTarget : tcp::Identity::Target,
                       lane < 2 ? tcp::Destination::Tcp4 : tcp::Destination::Tcp6,
                       phase == Phase::Baseline || fresh};
    }
    return plan;
}();

inline std::string Frame(bool ack, const std::string& nonce, std::uint32_t index) {
    if (index >= kPlan.size() || !tcp::ValidNonce(nonce)) return {};
    return std::string(ack ? "CNG_TCP2_ACK1 " : "CNG_TCP2_REQ1 ") + nonce + ' ' +
        static_cast<char>('0' + index / 10) + static_cast<char>('0' + index % 10) + '\n';
}

struct Interval { std::uint64_t first = 0, last = 0; };
inline bool Covers(Interval outer, Interval inner) noexcept {
    return outer.first && inner.first && outer.first <= inner.first &&
        inner.first <= inner.last && inner.last <= outer.last;
}

struct Timeline {
    Interval baseline{}, active{}, recovered{};
    std::uint64_t readback = 0, close_started = 0, absent = 0;
    Interval Window(Phase phase) const noexcept {
        if (!Covers(baseline, baseline)) return {};
        if (phase == Phase::Baseline) return baseline;
        if (!Covers(active, active) || baseline.last >= readback || readback > active.first ||
            active.last > close_started) return {};
        if (phase == Phase::Active) return active;
        if (!Covers(recovered, recovered) || close_started >= absent || absent > recovered.first) return {};
        return recovered;
    }
};

struct SocketIdentity {
    std::uint32_t process = 0, ordinal = 0;
    std::uint64_t creation = 0;
    tcp::Tuple local{}, peer{};
};

inline bool SameSocket(const SocketIdentity& a, const SocketIdentity& b) noexcept {
    return a.process == b.process && a.creation == b.creation && a.ordinal == b.ordinal &&
        tcp::SameTuple(a.local, b.local) && tcp::SameTuple(a.peer, b.peer);
}

struct Pair {
    SocketIdentity client{}, server{};
    Interval handshake{};
    std::uint32_t connects = 0, accepts = 0;
};

inline bool Connected(const Pair& pair, tcp::Destination destination, Interval initial) noexcept {
    const auto& client = pair.client;
    const auto& server = pair.server;
    return pair.connects == 1 && pair.accepts == 1 && Covers(initial, pair.handshake) &&
        client.process && client.creation && client.ordinal && client.creation <= pair.handshake.first &&
        server.process && server.creation && server.ordinal && server.creation <= pair.handshake.first &&
        (client.process != server.process || client.creation != server.creation) &&
        tcp::ExactSource(client.local, destination) && tcp::ExactSource(client.peer, destination) &&
        client.local.port != client.peer.port && client.peer.port == tcp::Port(destination) &&
        tcp::SameTuple(client.local, server.peer) && tcp::SameTuple(client.peer, server.local);
}

struct Exchange {
    SocketIdentity client{}, server{};
    Interval call{};
    Outcome outcome = Outcome::Missing;
    std::uint32_t sent = 0, received = 0;
    std::int32_t immediate_wsa_error = 0;
    std::string_view receiver_request{}, receiver_ack{}, client_ack{};
    Interval receiver_io{};
};

struct Assessment { bool same_pair = false, exchange_observed = false, exact_request = false, exact_ack = false; };

inline Assessment Assess(const Pair& pair, const Timeline& timeline,
                         const Exchange& exchange, const std::string& nonce, std::uint32_t index) {
    Assessment result;
    if (index >= kPlan.size() || !tcp::ValidNonce(nonce)) return result;
    const auto& planned = kPlan[index];
    const auto phase = timeline.Window(planned.phase);
    const auto initial = timeline.Window(planned.flow < 4 ? Phase::Baseline :
        planned.flow < 8 ? Phase::Active : Phase::Recovered);
    if (!Connected(pair, planned.destination, initial) || !SameSocket(pair.client, exchange.client) ||
        !SameSocket(pair.server, exchange.server) || !Covers(phase, exchange.call) ||
        exchange.call.first < pair.handshake.last) return result;
    result.same_pair = true;
    if (exchange.outcome <= Outcome::Missing || exchange.outcome > Outcome::Terminal ||
        exchange.sent > tcp::kWireBytes || exchange.received > tcp::kWireBytes ||
        exchange.client_ack.size() != exchange.received || exchange.immediate_wsa_error < 0 ||
        (exchange.immediate_wsa_error > 0) != (exchange.outcome == Outcome::ApiError)) return result;
    const auto request = Frame(false, nonce, index);
    const auto ack = Frame(true, nonce, index);
    result.exact_request = exchange.sent == request.size() && exchange.receiver_request == request &&
        Covers(phase, exchange.receiver_io) && exchange.call.first <= exchange.receiver_io.first;
    if (exchange.outcome == Outcome::ExactAck) {
        result.exact_ack = result.exact_request && exchange.client_ack == ack && exchange.receiver_ack == ack;
        result.exchange_observed = result.exact_ack;
    } else {
        // An exact reply paired with a reported failure is contradictory evidence.
        result.exchange_observed = exchange.client_ack != ack && exchange.outcome != Outcome::Terminal;
    }
    return result;
}
} // namespace cng::p0::tcp_established_v1
