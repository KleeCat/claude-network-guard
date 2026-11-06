#pragma once

#include "a750p0_tcp_established_client_windows_v1.hpp"
#include "a750p0_udp_tuple_wire_v1.hpp"

namespace cng::p0::udp_established_client_v1 {
namespace channel = tcp_established_client_v1;
namespace wire = udp_tuple_wire_v1;

using channel::CloseReport;
using channel::ExactName;
using channel::RawCall;
using channel::Stage;

inline constexpr wchar_t kTargetName[] = L"CNG-UdpEstablishedProbe-Diagnostic-V1-Target.exe";
inline constexpr wchar_t kNonTargetName[] = L"CNG-UdpEstablishedProbe-Diagnostic-V1-NonTarget.exe";
inline constexpr wchar_t kRole[] = L"--cng-udp-established-v1";
inline constexpr DWORD kMagic = 0xC750E201u;
inline constexpr std::uint32_t kFlowCount = 4;
inline constexpr std::uint32_t kRoundCount = 3;
inline constexpr std::int32_t kDatagramOptionUnset = (std::numeric_limits<std::int32_t>::min)();
inline constexpr DWORD kTailReserveMs = 150;
static_assert(wire::kPlan.size() == kFlowCount * kRoundCount);
static_assert(wire::kWireBytes == channel::tcp::kWireBytes && kTailReserveMs < channel::kExchangeMs);

struct Round : channel::ExchangeRound<wire::kReceiveBytes> {
    channel::tcp::Tuple post_local{}, post_peer{};
    std::uint64_t receive_deadline_tick = 0;
    std::int32_t datagram_option_value = kDatagramOptionUnset;
    std::int32_t datagram_option_bytes = 0;
};

struct Profile {
    using RoundType = Round;
    static constexpr auto role = kRole;
    static constexpr auto magic = kMagic;
    static constexpr auto flow_count = kFlowCount;
    static constexpr auto case_count = wire::kPlan.size();
    static const wchar_t* Image(std::uint32_t flow) noexcept { return flow % 2 ? kNonTargetName : kTargetName; }
    static std::uint32_t Next(std::uint32_t flow, LONG completed) noexcept {
        return flow < kFlowCount && completed >= 0 && static_cast<std::uint32_t>(completed) < kRoundCount
            ? flow + static_cast<std::uint32_t>(completed) * kFlowCount : channel::kStop;
    }
};

using Shared = channel::SharedState<Profile>;
using View = channel::MappingView<Shared>;
using Session = channel::ProfileSession<Profile>;
static_assert(std::is_trivially_copyable_v<Shared>);
} // namespace cng::p0::udp_established_client_v1
