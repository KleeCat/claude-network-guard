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

#if defined(CNG_MAPPED_NONLOOPBACK)
inline constexpr bool kNonLoopback = true;
#else
inline constexpr bool kNonLoopback = false;
#endif
inline constexpr unsigned kCasesPerPhase = kNonLoopback ? 6 : 8;
inline constexpr unsigned kCaseCount = 3 * kCasesPerPhase;
inline constexpr std::string_view kRequestPrefix = "CNG_MAP1_REQ1 ";
inline constexpr std::string_view kAckPrefix = "CNG_MAP1_ACK1 ";
static_assert(kRequestPrefix.size() + 32 + 1 + 2 + 1 == tcp_tuple_probe_v1::kWireBytes);
static_assert(kAckPrefix.size() == kRequestPrefix.size());

inline constexpr Case Planned(unsigned index) noexcept {
    const unsigned lane = index % kCasesPerPhase;
    if constexpr (kNonLoopback) {
        constexpr Route routes[]{Route::NativeV4Proxy, Route::MappedProxy, Route::NativeV6Proxy};
        return {routes[lane / 2], static_cast<Role>(lane % 2)};
    } else {
        return {static_cast<Route>(lane / 2), static_cast<Role>(lane % 2)};
    }
}

inline bool ValidNonce(std::string_view nonce) noexcept {
    return nonce.size() == 32 && nonce.find_first_not_of("0123456789abcdef") == std::string_view::npos;
}

inline std::string Frame(bool ack, std::string_view nonce, unsigned index) {
    if (index >= kCaseCount || !ValidNonce(nonce)) return {};
    return std::string(ack ? kAckPrefix : kRequestPrefix) + std::string(nonce) + ' ' +
        static_cast<char>('0' + index / 10) + static_cast<char>('0' + index % 10) + '\n';
}

inline constexpr Tuple NativeTuple(Route route, bool sender) noexcept {
    Tuple value{};
    value.port = sender ? 0 : (!kNonLoopback && route == Route::MappedOther ? 7899 : 7898);
    if (route == Route::NativeV6Proxy) {
        value.family = 6;
        if constexpr (kNonLoopback) {
            // 2001:db8:a7:3::/64, host 1 for the sender and host 2 for the peer.
            value.address = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0xa7, 0x00, 0x03};
        }
        value.address[15] = kNonLoopback && !sender ? 2 : 1;
    } else {
        value.family = 4;
        if constexpr (kNonLoopback) {
            value.address = {192, 0, 2, static_cast<unsigned char>(sender ? 1 : 2)};
        } else {
            value.address = {127, 0, 0, 1};
        }
    }
    return value;
}

inline constexpr Tuple ServerTuple(Route route) noexcept {
    return NativeTuple(route, false);
}

inline constexpr Tuple ClientAddress(Route route, bool sender) noexcept {
    const auto native = NativeTuple(route, sender);
    if (route != Route::MappedProxy && route != Route::MappedOther) return native;
    Tuple value{};
    value.family = 6;
    value.port = native.port;
    value.address[10] = value.address[11] = 0xff;
    for (unsigned i = 0; i < 4; ++i) value.address[12 + i] = native.address[i];
    return value;
}

inline constexpr Tuple ClientTuple(Route route) noexcept {
    return ClientAddress(route, false);
}

inline constexpr Tuple SourceTuple(Route route) noexcept {
    return ClientAddress(route, true);
}

inline bool MirrorPeer(Route route, const Tuple& client, const Tuple& server) noexcept {
    auto client_expected = SourceTuple(route);
    auto server_expected = NativeTuple(route, true);
    if (!client.port || client.port > 65535 || client.port == ServerTuple(route).port) return false;
    client_expected.port = server_expected.port = client.port;
    return tcp_tuple_probe_v1::SameTuple(client, client_expected) &&
        tcp_tuple_probe_v1::SameTuple(server, server_expected);
}
} // namespace cng::p0::tcp_mapped_loopback_v1
