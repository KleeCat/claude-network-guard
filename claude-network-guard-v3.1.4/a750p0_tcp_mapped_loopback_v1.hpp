#pragma once

#include "a750p0_tcp_tuple_probe_v1.hpp"

#include <string_view>

namespace cng::p0::tcp_mapped_loopback_v1 {
using Tuple = tcp_tuple_probe_v1::Tuple;

enum class Route { NativeV4Proxy, MappedProxy, MappedOther, NativeV6Proxy };
enum class Role { Target, NonTarget };

struct Case {
    Route route;
    Role role;
};

inline constexpr unsigned kCasesPerPhase = 8;
inline constexpr unsigned kCaseCount = 3 * kCasesPerPhase;
inline constexpr std::string_view kRequestPrefix = "CNG_MAP1_REQ1 ";
inline constexpr std::string_view kAckPrefix = "CNG_MAP1_ACK1 ";
static_assert(kRequestPrefix.size() + 32 + 1 + 2 + 1 == tcp_tuple_probe_v1::kWireBytes);
static_assert(kAckPrefix.size() == kRequestPrefix.size());

inline constexpr Case Planned(unsigned index) noexcept {
    const unsigned lane = index % kCasesPerPhase;
    return {static_cast<Route>(lane / 2), static_cast<Role>(lane % 2)};
}

inline bool ValidNonce(std::string_view nonce) noexcept {
    return nonce.size() == 32 && nonce.find_first_not_of("0123456789abcdef") == std::string_view::npos;
}

inline std::string Frame(bool ack, std::string_view nonce, unsigned index) {
    if (index >= kCaseCount || !ValidNonce(nonce)) return {};
    return std::string(ack ? kAckPrefix : kRequestPrefix) + std::string(nonce) + ' ' +
        static_cast<char>('0' + index / 10) + static_cast<char>('0' + index % 10) + '\n';
}

inline constexpr Tuple ServerTuple(Route route) noexcept {
    Tuple value{};
    value.port = route == Route::MappedOther ? 7899 : 7898;
    if (route == Route::NativeV6Proxy) {
        value.family = 6;
        value.address[15] = 1;
    } else {
        value.family = 4;
        value.address[0] = 127;
        value.address[3] = 1;
    }
    return value;
}

inline constexpr Tuple ClientTuple(Route route) noexcept {
    if (route != Route::MappedProxy && route != Route::MappedOther) return ServerTuple(route);
    Tuple value{};
    value.family = 6;
    value.port = ServerTuple(route).port;
    value.address[10] = value.address[11] = 0xff;
    value.address[12] = 127;
    value.address[15] = 1;
    return value;
}

inline bool MirrorPeer(Route route, const Tuple& client, const Tuple& server) noexcept {
    auto client_expected = ClientTuple(route);
    auto server_expected = ServerTuple(route);
    if (!client.port || client.port > 65535 || client.port == server_expected.port) return false;
    client_expected.port = server_expected.port = client.port;
    return tcp_tuple_probe_v1::SameTuple(client, client_expected) &&
        tcp_tuple_probe_v1::SameTuple(server, server_expected);
}
} // namespace cng::p0::tcp_mapped_loopback_v1
