#pragma once

// Included by the Windows sender after Winsock, Windows and Iphlpapi.
#include "../a750p0_tcp_mapped_loopback_v1.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <cwchar>
#include <memory>
#include <stdexcept>
#include <vector>

namespace cng::p0::a703_nonloopback_guard_v1 {
namespace plan = tcp_mapped_loopback_v1;
static_assert(plan::kNonLoopback);

inline constexpr std::array<unsigned char, 6> kSenderMac{0x02, 0xa7, 0x03, 0, 0, 1};

inline bool SameAddress(const SOCKADDR* address, int bytes, const plan::Tuple& expected) noexcept {
    if (!address) return false;
    if (expected.family == 4 && bytes == static_cast<int>(sizeof(SOCKADDR_IN)) && address->sa_family == AF_INET) {
        const auto& ipv4 = *reinterpret_cast<const SOCKADDR_IN*>(address);
        return std::memcmp(&ipv4.sin_addr, expected.address.data(), 4) == 0;
    }
    if (expected.family == 6 && bytes == static_cast<int>(sizeof(SOCKADDR_IN6)) && address->sa_family == AF_INET6) {
        const auto& ipv6 = *reinterpret_cast<const SOCKADDR_IN6*>(address);
        return !ipv6.sin6_scope_id && std::memcmp(&ipv6.sin6_addr, expected.address.data(), 16) == 0;
    }
    return false;
}

inline SOCKADDR_INET NativeAddress(const plan::Tuple& address) noexcept {
    SOCKADDR_INET native{};
    if (address.family == 4) {
        native.Ipv4.sin_family = AF_INET;
        std::memcpy(&native.Ipv4.sin_addr, address.address.data(), 4);
    } else {
        native.Ipv6.sin6_family = AF_INET6;
        std::memcpy(&native.Ipv6.sin6_addr, address.address.data(), 16);
    }
    return native;
}

inline void RequirePeerRoute(NET_LUID luid, plan::Route family, unsigned char prefix_length) {
    const auto expected_source = plan::SourceTuple(family);
    const auto source = NativeAddress(expected_source);
    const auto peer = NativeAddress(plan::ServerTuple(family));
    MIB_IPFORWARD_ROW2 route{};
    SOCKADDR_INET best_source{};
    if (GetBestRoute2(&luid, 0, &source, &peer, 0, &route, &best_source) != NO_ERROR)
        throw std::runtime_error("A703_NONLOOPBACK_PEER_ROUTE_QUERY");
    const int bytes = static_cast<int>(expected_source.family == 4 ? sizeof(SOCKADDR_IN) : sizeof(SOCKADDR_IN6));
    plan::Tuple no_hop{};
    no_hop.family = expected_source.family;
    if (route.InterfaceLuid.Value != luid.Value || route.DestinationPrefix.PrefixLength != prefix_length ||
        !SameAddress(reinterpret_cast<const SOCKADDR*>(&route.NextHop), bytes, no_hop) ||
        !SameAddress(reinterpret_cast<const SOCKADDR*>(&best_source), bytes, expected_source))
        throw std::runtime_error("A703_NONLOOPBACK_PEER_ROUTE_IDENTITY");

    MIB_IPINTERFACE_ROW ip_interface{};
    InitializeIpInterfaceEntry(&ip_interface);
    ip_interface.Family = source.si_family;
    ip_interface.InterfaceLuid = luid;
    if (GetIpInterfaceEntry(&ip_interface) != NO_ERROR || ip_interface.ForwardingEnabled)
        throw std::runtime_error("A703_NONLOOPBACK_INTERFACE_FORWARDING");
}

inline NET_LUID RequireSenderAdapter() {
    std::vector<unsigned char> memory(15 * 1024);
    constexpr ULONG options = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
        GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_GATEWAYS;
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        ULONG bytes = static_cast<ULONG>(memory.size());
        auto* const first = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(memory.data());
        const ULONG status = GetAdaptersAddresses(AF_UNSPEC, options, nullptr, first, &bytes);
        if (status == ERROR_BUFFER_OVERFLOW && bytes > memory.size() && bytes <= 1024u * 1024u) {
            memory.resize(bytes);
            continue;
        }
        if (status != NO_ERROR) throw std::runtime_error("A703_NONLOOPBACK_ADAPTER_QUERY");
        const IP_ADAPTER_ADDRESSES* sender = nullptr;
        for (auto* adapter = first; adapter; adapter = adapter->Next) {
            if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK || adapter->OperStatus != IfOperStatusUp) continue;
            if (sender || adapter->IfType != IF_TYPE_ETHERNET_CSMACD || !adapter->Luid.Value ||
                adapter->PhysicalAddressLength != kSenderMac.size() ||
                !std::equal(kSenderMac.begin(), kSenderMac.end(), adapter->PhysicalAddress) ||
                adapter->FirstGatewayAddress)
                throw std::runtime_error("A703_NONLOOPBACK_ADAPTER_IDENTITY");
            sender = adapter;
        }
        if (!sender) throw std::runtime_error("A703_NONLOOPBACK_SENDER_ADAPTER_ABSENT");
        const auto ipv4 = plan::SourceTuple(plan::Route::NativeV4Proxy);
        const auto ipv6 = plan::SourceTuple(plan::Route::NativeV6Proxy);
        unsigned matches_v4 = 0, matches_v6 = 0;
        for (auto* unicast = sender->FirstUnicastAddress; unicast; unicast = unicast->Next) {
            if (unicast->PrefixOrigin != IpPrefixOriginManual || unicast->DadState != IpDadStatePreferred) continue;
            const auto& address = unicast->Address;
            if (unicast->OnLinkPrefixLength == 30 && SameAddress(address.lpSockaddr, address.iSockaddrLength, ipv4))
                ++matches_v4;
            if (unicast->OnLinkPrefixLength == 64 && SameAddress(address.lpSockaddr, address.iSockaddrLength, ipv6))
                ++matches_v6;
        }
        if (matches_v4 != 1 || matches_v6 != 1)
            throw std::runtime_error("A703_NONLOOPBACK_SENDER_STATIC_ADDRESSES");
        return sender->Luid;
    }
    throw std::runtime_error("A703_NONLOOPBACK_ADAPTER_QUERY_LIMIT");
}

inline void RequireSealedSenderNetwork() {
    constexpr wchar_t expected[] = L"I_VERIFIED_THE_PRIVATE_SWITCH";
    wchar_t consent[64]{};
    const DWORD length = GetEnvironmentVariableW(L"CNG_A703_SEALED_PEER", consent, 64);
    if (length != std::size(expected) - 1 || std::wcscmp(consent, expected) != 0)
        throw std::runtime_error("A703_NONLOOPBACK_TOPOLOGY_ACK_REQUIRED");
    const auto sender = RequireSenderAdapter();
    PMIB_IPFORWARD_TABLE2 raw = nullptr;
    const DWORD status = GetIpForwardTable2(AF_UNSPEC, &raw);
    const std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> routes(raw, &FreeMibTable);
    if (status != NO_ERROR || !routes || routes->NumEntries > 16384)
        throw std::runtime_error("A703_NONLOOPBACK_ROUTE_TABLE_QUERY");
    for (ULONG index = 0; index < routes->NumEntries; ++index) {
        if (!routes->Table[index].DestinationPrefix.PrefixLength)
            throw std::runtime_error("A703_NONLOOPBACK_DEFAULT_ROUTE_PRESENT");
    }
    RequirePeerRoute(sender, plan::Route::NativeV4Proxy, 30);
    RequirePeerRoute(sender, plan::Route::NativeV6Proxy, 64);
}
} // namespace cng::p0::a703_nonloopback_guard_v1
