#include "a750p0_udp_established_v1.hpp"

#include <cassert>

int main() {
    namespace udp = cng::p0::udp_established_v1;
    namespace wire = udp::wire;
    for (const auto destination : {wire::Destination::Udp4, wire::Destination::Udp6}) {
        const auto address = wire::DestinationTuple(destination);
        const udp::held::tcp::Tuple peer{address.family, address.scope, address.port, address.address};
        auto local = peer;
        local.port = 49159;
        const udp::Socket baseline{{120, 1, 300, local, peer}, local, peer, 512, 1};
        assert(udp::SameFlow(baseline, baseline, destination));
        auto later = baseline;
        later.handle++;
        assert(!udp::SameFlow(baseline, later, destination));
        later = baseline;
        later.identity.creation++;
        assert(!udp::SameFlow(baseline, later, destination));
        later = baseline;
        later.connect_attempts++;
        assert(!udp::SameFlow(baseline, later, destination));
        later = baseline;
        later.identity.local.port++;
        later.post_local = later.identity.local;
        assert(!udp::SameFlow(baseline, later, destination));
        later = baseline;
        later.post_peer.port++;
        assert(!udp::SameFlow(baseline, later, destination));
        later = baseline;
        later.post_local.port++;
        assert(!udp::SameFlow(baseline, later, destination));
    }
}
