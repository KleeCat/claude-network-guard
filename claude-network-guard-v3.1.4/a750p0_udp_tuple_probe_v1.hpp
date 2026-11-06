#pragma once
#include "a750p0_udp_tuple_wire_v1.hpp"
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace cng::p0::udp_tuple_probe_v1 {

using udp_tuple_wire_v1::Destination;
using udp_tuple_wire_v1::Identity;
using udp_tuple_wire_v1::Phase;
using udp_tuple_wire_v1::Tuple;

inline constexpr std::size_t kMaximumCalls = 13;
inline constexpr std::size_t kMaximumOutputBytes = 4096;
inline constexpr std::uint64_t kInvalidSocket = std::numeric_limits<std::uint64_t>::max();
inline constexpr std::int32_t kValueSentinel = -2147483647;
inline constexpr std::int32_t kOptionBytes = 4;
inline constexpr std::int32_t kIpv6OnlyValue = 1;

enum class Stage {
    Startup, Socket, Ipv6Only, ReceiveTimeout, Bind, PreLocal, Connect, Send,
    Receive, SocketError, PostLocal, SocketClose, WinsockCleanup, None
};

struct Call {
    Stage stage = Stage::None;
    std::int32_t returned = 0;
    std::int32_t wsa_error = 0;
    std::uint64_t started_tick = 0, finished_tick = 0;
    std::uint64_t started_filetime = 0, finished_filetime = 0;
};

struct TailOption {
    std::int32_t value_initial = kValueSentinel, value_raw = kValueSentinel;
    std::int32_t optlen_input = kOptionBytes, optlen_output = kOptionBytes;
};

struct Packet {
    Identity identity = Identity::Target;
    Destination destination = Destination::Udp4;
    Phase phase = Phase::Baseline;
    std::string run_nonce;
    std::uint32_t invocation = 0, raw_protocol = udp_tuple_wire_v1::kProtocol;
    std::array<Call, kMaximumCalls> calls{};
    std::size_t count = 0;
    std::uint64_t socket_raw = 0;
    Tuple requested_local{}, before{}, peer{}, after{};
    std::string received;
    TailOption tail{};
};

enum class PrimaryResult { Invalid, ApiFailure, PreTupleMismatch, SendCountMismatch, AckMatched, AckMismatch };
enum class AckResult { NotReceived, Match, Empty, Short, Oversize, WrongBytes };
enum class ErrorSource { None, StartupReturn, WinsockLastError };

struct Failure {
    Stage stage = Stage::None;
    ErrorSource source = ErrorSource::None;
    std::int32_t code = 0;
};

struct Assessment {
    bool valid = false, plan_matches = false, clocks_valid = false;
    PrimaryResult primary = PrimaryResult::Invalid;
    Failure first_api_failure{};
    std::uint32_t sent_bytes = 0, received_bytes = 0;
    AckResult ack = AckResult::NotReceived;
    bool exchange_reached = false, pre_tuple_exact = false, post_tuple_exact = false, tuples_equal = false;
    bool socket_closed = false, winsock_cleaned = false;
    bool tail_attempted = false, tail_timing_valid = false, tail_complete = false;
    bool tail_value_available = false, tail_value_valid = false;

    int ExitCode() const noexcept {
        if (!valid || !plan_matches || !clocks_valid ||
            (tail_attempted && (!tail_complete || (tail_value_available && !tail_value_valid)))) return 3;
        if (primary == PrimaryResult::AckMatched && tuples_equal && socket_closed &&
            winsock_cleaned && tail_value_valid) return 0;
        return 1;
    }
};

struct CallRange {
    std::uint64_t started_tick, finished_tick, started_filetime, finished_filetime;
    bool coherent;
};

inline Tuple RequestedLocal(Destination destination) noexcept {
    auto tuple = udp_tuple_wire_v1::DestinationTuple(destination);
    tuple.port = 0;
    return tuple;
}

inline bool MatchesPlan(const Packet& p) noexcept {
    if (p.invocation >= udp_tuple_wire_v1::kPlan.size()) return false;
    const auto& entry = udp_tuple_wire_v1::kPlan[p.invocation];
    return p.identity == entry.identity && p.destination == entry.destination && p.phase == entry.phase;
}

namespace detail {
inline constexpr std::string_view kSchema = "CNG_UDP_TUPLE_PROBE_V1";
inline constexpr std::array<std::string_view, 2> kIdentityNames{"TARGET", "NONTARGET"};
inline constexpr std::array<std::string_view, 2> kDestinationNames{"UDP4", "UDP6"};
inline constexpr std::array<std::string_view, 3> kPhaseNames{"BASELINE", "ACTIVE", "RECOVERED"};
inline constexpr std::array<std::string_view, kMaximumCalls> kStageNames{
    "STARTUP", "SOCKET", "IPV6_ONLY", "RECEIVE_TIMEOUT", "BIND", "PRE_LOCAL",
    "CONNECT", "SEND", "RECV", "SO_ERROR", "POST_LOCAL", "SOCKET_CLOSE", "WSA_CLEANUP"
};

inline bool ValidTimes(const Call& c) noexcept {
    return c.started_tick <= c.finished_tick && c.started_filetime != 0 &&
        c.started_filetime <= c.finished_filetime;
}

inline bool Ordered(const Call& first, const Call& second) noexcept {
    return first.finished_tick <= second.started_tick && first.finished_filetime <= second.started_filetime;
}

inline bool ValidTimes(const Packet& p, std::size_t first, std::size_t last) noexcept {
    for (std::size_t i = first; i <= last; ++i) {
        if (!ValidTimes(p.calls[i]) || (i != first && !Ordered(p.calls[i - 1], p.calls[i]))) return false;
    }
    return true;
}

inline bool ApiShape(const Call& c) noexcept {
    if (c.stage == Stage::SocketError) return true;  // Raw tail defects are retained for independent assessment.
    if (c.stage == Stage::Startup) return c.wsa_error == 0;
    const auto maximum = c.stage == Stage::Send ? udp_tuple_wire_v1::kWireBytes :
        (c.stage == Stage::Receive ? udp_tuple_wire_v1::kReceiveBytes : 0);
    return c.returned == -1 || (c.returned >= 0 && static_cast<std::size_t>(c.returned) <= maximum && c.wsa_error == 0);
}

inline bool EmptyTail(const TailOption& tail) noexcept {
    return tail.value_initial == kValueSentinel && tail.value_raw == kValueSentinel &&
        tail.optlen_input == kOptionBytes && tail.optlen_output == kOptionBytes;
}

inline void AssessTail(const Packet& p, std::size_t index, Assessment& a) noexcept {
    const auto& call = p.calls[index];
    const auto& tail = p.tail;
    a.tail_attempted = true;
    a.tail_timing_valid = ValidTimes(p, index - 1, index + 1);
    a.tail_value_available = call.returned == 0 && tail.optlen_output == kOptionBytes;
    const bool query_shape = (call.returned == 0 && call.wsa_error == 0) ||
        (call.returned == -1 && call.wsa_error > 0 && call.wsa_error <= 65535);
    a.tail_complete = a.tail_timing_valid && query_shape && tail.value_initial == kValueSentinel &&
        tail.optlen_input == kOptionBytes && tail.optlen_output == kOptionBytes;
    a.tail_value_valid = a.tail_complete && a.tail_value_available &&
        tail.value_raw >= 0 && tail.value_raw <= 65535;
}

inline AckResult CheckAck(const Packet& p) {
    if (p.received.empty()) return AckResult::Empty;
    if (p.received.size() < udp_tuple_wire_v1::kWireBytes) return AckResult::Short;
    if (p.received.size() > udp_tuple_wire_v1::kWireBytes) return AckResult::Oversize;
    return p.received == udp_tuple_wire_v1::Ack(p.run_nonce, p.invocation) ? AckResult::Match : AckResult::WrongBytes;
}
} // namespace detail

inline Assessment Assess(const Packet& p) {
    using namespace udp_tuple_wire_v1;
    Assessment a;
    if (static_cast<std::size_t>(p.identity) >= detail::kIdentityNames.size() || !ValidDestination(p.destination) ||
        static_cast<std::size_t>(p.phase) >= detail::kPhaseNames.size() || p.raw_protocol != kProtocol ||
        !ValidNonce(p.run_nonce) || p.invocation >= udp_tuple_wire_v1::kPlan.size() || p.count == 0 || p.count > kMaximumCalls ||
        p.received.size() > kReceiveBytes) return a;

    for (std::size_t i = 0; i < p.count; ++i) {
        const auto& call = p.calls[i];
        if (static_cast<std::size_t>(call.stage) >= detail::kStageNames.size() || !detail::ApiShape(call)) return a;
    }

    a.plan_matches = MatchesPlan(p);
    a.clocks_valid = detail::ValidTimes(p, 0, p.count - 1);
    std::size_t next = 0;
    const auto take = [&](Stage stage) -> const Call* {
        if (next >= p.count || p.calls[next].stage != stage) return nullptr;
        const auto& call = p.calls[next++];
        if (a.first_api_failure.stage == Stage::None && stage != Stage::SocketError) {
            if (stage == Stage::Startup && call.returned != 0) {
                a.first_api_failure = {stage, ErrorSource::StartupReturn, call.returned};
            } else if (stage != Stage::Startup && call.returned == -1) {
                a.first_api_failure = {stage, ErrorSource::WinsockLastError, call.wsa_error};
            }
        }
        return &call;
    };

    const auto* startup = take(Stage::Startup);
    if (!startup) return {};
    bool attempted_bind = false, got_before = false, got_after = false;
    if (startup->returned != 0) {
        if (p.socket_raw != 0) return {};
        a.primary = PrimaryResult::ApiFailure;
    } else {
        const auto* socket = take(Stage::Socket);
        if (!socket || (socket->returned == -1) != (p.socket_raw == kInvalidSocket)) return {};
        if (socket->returned == -1) {
            a.primary = PrimaryResult::ApiFailure;
        } else {
            bool proceed = true;
            const auto advance = [&](Stage stage) {
                if (!proceed) return true;
                const auto* call = take(stage);
                if (!call) return false;
                proceed = call->returned != -1;
                if (!proceed) a.primary = PrimaryResult::ApiFailure;
                return true;
            };

            if (p.destination == Destination::Udp6 && !advance(Stage::Ipv6Only)) return {};
            if (!advance(Stage::ReceiveTimeout)) return {};
            attempted_bind = proceed;
            if (!advance(Stage::Bind) || !advance(Stage::PreLocal)) return {};
            got_before = proceed;
            if (got_before) {
                a.pre_tuple_exact = ExactSource(p.before, p.destination);
                if (!a.pre_tuple_exact) {
                    a.primary = PrimaryResult::PreTupleMismatch;
                    proceed = false;
                }
            }

            a.exchange_reached = proceed;
            if (!advance(Stage::Connect)) return {};
            if (proceed) {
                const auto* send = take(Stage::Send);
                if (!send) return {};
                if (send->returned < 0) {
                    a.primary = PrimaryResult::ApiFailure;
                } else {
                    a.sent_bytes = static_cast<std::uint32_t>(send->returned);
                    if (a.sent_bytes != kWireBytes) {
                        a.primary = PrimaryResult::SendCountMismatch;
                    } else {
                        const auto* receive = take(Stage::Receive);
                        if (!receive) return {};
                        if (receive->returned < 0) {
                            a.primary = PrimaryResult::ApiFailure;
                        } else {
                            a.received_bytes = static_cast<std::uint32_t>(receive->returned);
                            if (a.received_bytes != p.received.size()) return {};
                            a.ack = detail::CheckAck(p);
                            a.primary = a.ack == AckResult::Match ? PrimaryResult::AckMatched : PrimaryResult::AckMismatch;
                        }
                    }
                }
            }

            const auto tail_index = next;
            if (a.exchange_reached && !take(Stage::SocketError)) return {};
            const auto* post = take(Stage::PostLocal);
            if (!post) return {};
            if (a.exchange_reached) detail::AssessTail(p, tail_index, a);
            got_after = post->returned == 0;
            a.post_tuple_exact = got_after && ExactSource(p.after, p.destination);
            a.tuples_equal = a.pre_tuple_exact && a.post_tuple_exact && SameTuple(p.before, p.after);

            const auto* close = take(Stage::SocketClose);
            if (!close) return {};
            a.socket_closed = close->returned == 0;
        }
        const auto* cleanup = take(Stage::WinsockCleanup);
        if (!cleanup) return {};
        a.winsock_cleaned = cleanup->returned == 0;
    }

    if (next != p.count || a.received_bytes != p.received.size() ||
        !SameTuple(p.requested_local, attempted_bind ? RequestedLocal(p.destination) : Tuple{}) ||
        !SameTuple(p.peer, a.exchange_reached ? DestinationTuple(p.destination) : Tuple{}) ||
        (!got_before && !ZeroTuple(p.before)) || (!got_after && !ZeroTuple(p.after)) ||
        (!a.tail_attempted && !detail::EmptyTail(p.tail))) return {};
    a.valid = true;
    return a;
}

inline std::optional<CallRange> ExchangeRange(const Packet& p) {
    const auto a = Assess(p);
    if (!a.valid || !a.exchange_reached) return std::nullopt;
    std::size_t first = 0;
    while (p.calls[first].stage != Stage::Connect) ++first;
    std::size_t last = first;
    while (p.calls[last + 1].stage != Stage::SocketError) ++last;
    return CallRange{p.calls[first].started_tick, p.calls[last].finished_tick,
        p.calls[first].started_filetime, p.calls[last].finished_filetime, detail::ValidTimes(p, first, last)};
}

// Compares binding fields. Timing and the primary, tail and cleanup outcomes remain independent.
inline bool AdmitJoin(const Packet& p, std::string_view nonce, std::uint32_t invocation,
    const Tuple& source, const Tuple& destination) {
    const auto a = Assess(p);
    return a.valid && a.plan_matches && a.exchange_reached && a.tuples_equal &&
        p.run_nonce == nonce && p.invocation == invocation &&
        udp_tuple_wire_v1::SameTuple(p.before, source) && udp_tuple_wire_v1::SameTuple(p.peer, destination);
}

namespace detail {
inline std::string Hex(std::string_view bytes) {
    constexpr char digits[] = "0123456789ABCDEF";
    std::string hex;
    hex.reserve(bytes.size() * 2);
    for (const unsigned char byte : bytes) {
        hex += digits[byte >> 4];
        hex += digits[byte & 15];
    }
    return hex;
}

inline bool Unhex(std::string_view hex, std::string& bytes) {
    if (hex.size() % 2 != 0) return false;
    const auto digit = [](char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    bytes.clear();
    bytes.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int high = digit(hex[i]), low = digit(hex[i + 1]);
        if (high < 0 || low < 0) return false;
        bytes += static_cast<char>(high * 16 + low);
    }
    return true;
}

inline std::string TupleLine(std::string_view name, const Tuple& tuple) {
    const std::string_view address(reinterpret_cast<const char*>(tuple.address.data()), tuple.address.size());
    return std::string(name) + " family=" + std::to_string(tuple.family) + " address_hex=" + Hex(address) +
        " scope=" + std::to_string(tuple.scope) + " port=" + std::to_string(tuple.port) + "\n";
}

inline std::string_view Take(std::string_view& raw, char separator) noexcept {
    const auto end = raw.find(separator);
    const auto token = raw.substr(0, end);
    raw.remove_prefix(end == std::string_view::npos ? raw.size() : end + 1);
    return token;
}

struct Fields {
    std::string_view line;

    bool Label(std::string_view name) { return Take(line, ' ') == name; }

    bool Value(std::string_view key, std::string_view& value) {
        const auto field = Take(line, ' ');
        if (field.size() <= key.size() || field[key.size()] != '=' || field.substr(0, key.size()) != key) return false;
        value = field.substr(key.size() + 1);
        return true;
    }

    template<class Integer>
    bool Number(std::string_view key, Integer& number) {
        std::string_view raw;
        if (!Value(key, raw) || raw.empty()) return false;
        const auto end = raw.data() + raw.size();
        const auto result = std::from_chars(raw.data(), end, number);
        return result.ec == std::errc{} && result.ptr == end;
    }

    template<class Enum, std::size_t N>
    bool Named(std::string_view key, const std::array<std::string_view, N>& names, Enum& result) {
        std::string_view value;
        if (!Value(key, value)) return false;
        for (std::size_t i = 0; i < N; ++i) {
            if (value == names[i]) {
                result = static_cast<Enum>(i);
                return true;
            }
        }
        return false;
    }
};

inline bool ParseTuple(std::string_view line, std::string_view name, Tuple& tuple) {
    Fields fields{line};
    std::string_view address;
    std::string bytes;
    if (!fields.Label(name) || !fields.Number("family", tuple.family) || !fields.Value("address_hex", address) ||
        address.size() != tuple.address.size() * 2 || !Unhex(address, bytes) ||
        !fields.Number("scope", tuple.scope) || !fields.Number("port", tuple.port)) return false;
    for (std::size_t i = 0; i < tuple.address.size(); ++i) tuple.address[i] = static_cast<std::uint8_t>(bytes[i]);
    return true;
}
} // namespace detail

inline bool Format(const Packet& p, std::string& output) {
    output.clear();
    const auto a = Assess(p);
    if (!a.valid) return false;
    output = std::string(detail::kSchema) + " identity=";
    output += detail::kIdentityNames[static_cast<std::size_t>(p.identity)];
    output += " destination=";
    output += detail::kDestinationNames[static_cast<std::size_t>(p.destination)];
    output += " phase=";
    output += detail::kPhaseNames[static_cast<std::size_t>(p.phase)];
    output += " raw_protocol=" + std::to_string(p.raw_protocol) + " run_nonce=" + p.run_nonce +
        " invocation=" + std::to_string(p.invocation) + " calls=" + std::to_string(p.count) + "\n";
    output += "SOCKET raw=" + std::to_string(p.socket_raw) + "\n";
    output += detail::TupleLine("BIND_TUPLE", p.requested_local);
    output += detail::TupleLine("PRE_TUPLE", p.before);
    output += detail::TupleLine("PEER_TUPLE", p.peer);
    output += detail::TupleLine("POST_TUPLE", p.after);
    output += "RECEIVED count=" + std::to_string(p.received.size()) +
        " hex=" + (p.received.empty() ? "-" : detail::Hex(p.received)) + "\n";
    for (std::size_t i = 0; i < p.count; ++i) {
        const auto& call = p.calls[i];
        output += "CALL index=" + std::to_string(i) + " stage=";
        output += detail::kStageNames[static_cast<std::size_t>(call.stage)];
        output += " return=" + std::to_string(call.returned) + " wsa_error=" + std::to_string(call.wsa_error) +
            " started_tick=" + std::to_string(call.started_tick) + " finished_tick=" + std::to_string(call.finished_tick) +
            " started_filetime=" + std::to_string(call.started_filetime) +
            " finished_filetime=" + std::to_string(call.finished_filetime) + "\n";
    }
    if (a.tail_attempted) {
        output += "TAIL_OPTION value_initial=" + std::to_string(p.tail.value_initial) +
            " value_raw=" + std::to_string(p.tail.value_raw) + " optlen_input=" + std::to_string(p.tail.optlen_input) +
            " optlen_output=" + std::to_string(p.tail.optlen_output) + "\n";
    }
    output += "END ";
    output += detail::kSchema;
    output += '\n';
    if (output.size() <= kMaximumOutputBytes) return true;
    output.clear();
    return false;
}

inline bool Parse(std::string_view raw, Packet& output) {
    output = {};
    if (raw.empty() || raw.size() > kMaximumOutputBytes || raw.back() != '\n') return false;
    for (const unsigned char c : raw) {
        if (c != '\n' && (c < 32 || c > 126)) return false;
    }
    auto rest = raw;
    const auto next_line = [&] { return detail::Take(rest, '\n'); };

    Packet p;
    detail::Fields header{next_line()};
    std::string_view nonce;
    if (!header.Label(detail::kSchema) || !header.Named("identity", detail::kIdentityNames, p.identity) ||
        !header.Named("destination", detail::kDestinationNames, p.destination) ||
        !header.Named("phase", detail::kPhaseNames, p.phase) ||
        !header.Number("raw_protocol", p.raw_protocol) || !header.Value("run_nonce", nonce) ||
        !udp_tuple_wire_v1::ValidNonce(nonce) || !header.Number("invocation", p.invocation) ||
        !header.Number("calls", p.count) || p.count > kMaximumCalls) return false;
    p.run_nonce = nonce;

    detail::Fields socket{next_line()};
    if (!socket.Label("SOCKET") || !socket.Number("raw", p.socket_raw) ||
        !detail::ParseTuple(next_line(), "BIND_TUPLE", p.requested_local) ||
        !detail::ParseTuple(next_line(), "PRE_TUPLE", p.before) ||
        !detail::ParseTuple(next_line(), "PEER_TUPLE", p.peer) ||
        !detail::ParseTuple(next_line(), "POST_TUPLE", p.after)) return false;

    detail::Fields received{next_line()};
    std::size_t count = 0;
    std::string_view hex;
    if (!received.Label("RECEIVED") || !received.Number("count", count) ||
        count > udp_tuple_wire_v1::kReceiveBytes || !received.Value("hex", hex)) return false;
    if (count == 0 ? hex != "-" : (hex.size() != count * 2 || !detail::Unhex(hex, p.received))) return false;

    bool tail_attempted = false;
    for (std::size_t i = 0; i < p.count; ++i) {
        auto& call = p.calls[i];
        detail::Fields fields{next_line()};
        std::size_t index = 0;
        if (!fields.Label("CALL") || !fields.Number("index", index) || index != i ||
            !fields.Named("stage", detail::kStageNames, call.stage) || !fields.Number("return", call.returned) ||
            !fields.Number("wsa_error", call.wsa_error) ||
            !fields.Number("started_tick", call.started_tick) || !fields.Number("finished_tick", call.finished_tick) ||
            !fields.Number("started_filetime", call.started_filetime) ||
            !fields.Number("finished_filetime", call.finished_filetime)) return false;
        tail_attempted = tail_attempted || call.stage == Stage::SocketError;
    }
    if (tail_attempted) {
        detail::Fields tail{next_line()};
        if (!tail.Label("TAIL_OPTION") || !tail.Number("value_initial", p.tail.value_initial) ||
            !tail.Number("value_raw", p.tail.value_raw) || !tail.Number("optlen_input", p.tail.optlen_input) ||
            !tail.Number("optlen_output", p.tail.optlen_output)) return false;
    }
    detail::Fields footer{next_line()};
    if (!footer.Label("END") || !footer.Label(detail::kSchema) || !rest.empty()) return false;
    std::string canonical;
    if (!Format(p, canonical) || canonical != raw) return false;
    output = std::move(p);
    return true;
}
} // namespace cng::p0::udp_tuple_probe_v1
