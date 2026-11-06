#pragma once

#include "a750p0_tcp_established_v1.hpp"
#include "a750p0_udp_tuple_listener_v1.hpp"

namespace cng::p0::udp_established_v1 {
namespace held = tcp_established_v1;
namespace wire = udp_tuple_wire_v1;
namespace listener = udp_tuple_listener_v1;

inline constexpr std::uint32_t kFlowCount = 4;
static_assert(wire::kPlan.size() == 3 * kFlowCount);

inline wire::Tuple UdpTuple(const held::tcp::Tuple& tuple) noexcept {
    return {tuple.family, tuple.scope, tuple.port, tuple.address};
}

struct Socket {
    held::SocketIdentity identity{};
    held::tcp::Tuple post_local{}, post_peer{};
    std::uint64_t handle = held::tcp::kInvalidSocket;
    std::uint32_t connect_attempts = 0;
};

inline bool Valid(const Socket& socket, wire::Destination destination) noexcept {
    const auto& identity = socket.identity;
    const auto local = UdpTuple(identity.local);
    const auto peer = UdpTuple(identity.peer);
    return identity.process && identity.creation && identity.ordinal == 1 &&
        socket.handle != held::tcp::kInvalidSocket && socket.connect_attempts == 1 &&
        wire::ExactSource(local, destination) && local.port != wire::kServicePort &&
        wire::SameTuple(peer, wire::DestinationTuple(destination)) &&
        held::tcp::SameTuple(identity.local, socket.post_local) &&
        held::tcp::SameTuple(identity.peer, socket.post_peer);
}

inline bool SameFlow(const Socket& baseline, const Socket& exchange, wire::Destination destination) noexcept {
    return Valid(baseline, destination) && Valid(exchange, destination) && baseline.handle == exchange.handle &&
        held::SameSocket(baseline.identity, exchange.identity);
}

inline listener::Correlation Correlate(const listener::Snapshot& snapshot, const listener::Closure& closure,
        const Socket& socket, held::Interval call, std::string_view nonce, std::uint32_t index) {
    if (index >= wire::kPlan.size() || !Valid(socket, wire::kPlan[index].destination)) return {};
    return listener::Correlate(snapshot, closure, nonce,
        {index, {socket.identity.process, socket.identity.creation}, {call.first, call.last},
         wire::kPlan[index].destination, UdpTuple(socket.identity.local)});
}
} // namespace cng::p0::udp_established_v1
