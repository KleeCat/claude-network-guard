#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace cng::p0::udp_tuple_wire_v1 {

enum class Identity : std::uint32_t { Target, NonTarget };
enum class Destination : std::uint32_t { Udp4, Udp6 };
enum class Phase : std::uint32_t { Baseline, Active, Recovered };

struct PlanEntry {
    Identity identity;
    Destination destination;
    Phase phase;
    bool active_target;
};

constexpr std::array<PlanEntry, 12> MakePlan() noexcept {
    std::array<PlanEntry, 12> plan{};
    for (std::size_t index = 0; index < plan.size(); ++index) {
        const auto identity = index % 2 == 0 ? Identity::Target : Identity::NonTarget;
        const auto destination = index % 4 < 2 ? Destination::Udp4 : Destination::Udp6;
        const auto phase = static_cast<Phase>(index / 4);
        plan[index] = {identity, destination, phase, phase == Phase::Active && identity == Identity::Target};
    }
    return plan;
}

inline constexpr auto kPlan = MakePlan();
inline constexpr std::uint32_t kProtocol = 17;
inline constexpr std::uint32_t kServicePort = 7898;
inline constexpr std::uint32_t kReceiveTimeoutMs = 3000;
inline constexpr std::size_t kNonceBytes = 32;
inline constexpr std::size_t kWireBytes = 50;
inline constexpr std::size_t kReceiveBytes = kWireBytes + 1;

struct Tuple {
    std::uint32_t family = 0;
    std::uint32_t scope = 0;
    std::uint32_t port = 0;
    std::array<std::uint8_t, 16> address{};
};

inline constexpr bool ValidDestination(Destination destination) noexcept {
    return destination == Destination::Udp4 || destination == Destination::Udp6;
}

inline constexpr Tuple DestinationTuple(Destination destination) noexcept {
    Tuple tuple;
    switch (destination) {
    case Destination::Udp4:
        tuple.family = 4;
        tuple.address[0] = 127;
        tuple.address[3] = 1;
        break;
    case Destination::Udp6:
        tuple.family = 6;
        tuple.address[15] = 1;
        break;
    default:
        return tuple;
    }
    tuple.port = kServicePort;
    return tuple;
}

inline bool SameTuple(const Tuple& left, const Tuple& right) noexcept {
    return left.family == right.family && left.scope == right.scope &&
        left.port == right.port && left.address == right.address;
}

inline bool ZeroTuple(const Tuple& tuple) noexcept {
    return SameTuple(tuple, Tuple{});
}

inline bool ExactSource(const Tuple& tuple, Destination destination) noexcept {
    if (!ValidDestination(destination) || tuple.port == 0 || tuple.port > 65535) return false;
    Tuple expected = DestinationTuple(destination);
    expected.port = tuple.port;
    return SameTuple(tuple, expected);
}

inline bool ValidNonce(std::string_view nonce) noexcept {
    if (nonce.size() != kNonceBytes) return false;
    for (char c : nonce) {
        if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) return false;
    }
    return true;
}

namespace detail {
inline constexpr std::string_view kRequestPrefix = "CNG_UDP1_REQ1 ";
inline constexpr std::string_view kAckPrefix = "CNG_UDP1_ACK1 ";
static_assert(kRequestPrefix.size() + kNonceBytes + 4 == kWireBytes);
static_assert(kAckPrefix.size() + kNonceBytes + 4 == kWireBytes);

inline std::string Frame(std::string_view prefix, std::string_view nonce, std::uint32_t invocation) {
    if (!ValidNonce(nonce) || invocation >= kPlan.size()) return {};
    std::string frame(prefix);
    frame.reserve(kWireBytes);
    frame.append(nonce);
    frame.push_back(' ');
    frame.push_back(static_cast<char>('0' + invocation / 10));
    frame.push_back(static_cast<char>('0' + invocation % 10));
    frame.push_back('\n');
    return frame;
}
} // namespace detail

inline std::string Request(std::string_view nonce, std::uint32_t invocation) {
    return detail::Frame(detail::kRequestPrefix, nonce, invocation);
}

inline std::string Ack(std::string_view nonce, std::uint32_t invocation) {
    return detail::Frame(detail::kAckPrefix, nonce, invocation);
}

inline bool ParseRequest(std::string_view payload, std::string_view nonce, std::uint32_t& invocation) noexcept {
    constexpr auto prefix = detail::kRequestPrefix;
    constexpr auto separator = prefix.size() + kNonceBytes;
    if (payload.size() != kWireBytes || !ValidNonce(nonce) ||
        payload.substr(0, prefix.size()) != prefix || payload.substr(prefix.size(), kNonceBytes) != nonce ||
        payload[separator] != ' ' || payload[separator + 3] != '\n') return false;
    const char tens = payload[separator + 1];
    const char units = payload[separator + 2];
    if (tens < '0' || tens > '1' || units < '0' || units > '9') return false;
    const auto index = static_cast<std::uint32_t>((tens - '0') * 10 + (units - '0'));
    if (index >= kPlan.size()) return false;
    invocation = index;
    return true;
}

} // namespace cng::p0::udp_tuple_wire_v1
