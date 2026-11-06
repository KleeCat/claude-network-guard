#pragma once

#include "a750p0_udp_tuple_wire_v1.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string_view>
#include <type_traits>

namespace cng::p0::udp_tuple_listener_v1 {

using udp_tuple_wire_v1::Destination;
using udp_tuple_wire_v1::Tuple;

inline constexpr std::uint32_t kMagic = 0xC7507201u;
inline constexpr std::uint32_t kVersion = 1;
inline constexpr std::size_t kCapacity = 16;
inline constexpr std::uint32_t kWsaMessageSize = 10040;

struct Window {
    std::uint64_t started_filetime = 0;
    std::uint64_t finished_filetime = 0;
};

struct ProcessIdentity {
    std::uint32_t pid = 0;
    std::uint64_t created_filetime = 0;
};

struct SocketCall {
    Window window{};
    std::int32_t returned = -1;
    std::uint32_t wsa_error = 0;
};

struct Record {
    std::uint32_t sequence = 0;
    Destination destination = Destination::Udp4;
    SocketCall receive{}, ack{};
    // A zero tuple records an endpoint that could not be decoded.
    Tuple peer{}, local{}, ack_destination{};
    std::array<char, udp_tuple_wire_v1::kReceiveBytes> payload{};
    std::array<char, udp_tuple_wire_v1::kWireBytes> ack_payload{};
    std::uint32_t payload_bytes = 0;
    std::uint32_t ack_payload_bytes = 0;
    std::uint32_t ack_attempted = 0;
};

struct Snapshot {
    std::uint32_t magic = kMagic;
    std::uint32_t version = kVersion;
    std::uint32_t bytes = static_cast<std::uint32_t>(sizeof(Snapshot));
    ProcessIdentity producer{};
    Window window{};
    std::array<char, udp_tuple_wire_v1::kNonceBytes> run_nonce{};
    std::uint32_t count = 0;
    std::uint32_t observed_count = 0;
    std::array<Record, kCapacity> records{};
    std::uint32_t producer_started = 0;
    std::uint32_t ready_endpoints_verified = 0;
    std::uint32_t collection_finished = 0;
    std::uint32_t sealed = 0;
    std::uint32_t overflow = 0;
    std::uint32_t service_error = 0;
};

static_assert(std::is_trivially_copyable_v<Record> && std::is_trivially_copyable_v<Snapshot>);

// The consumer supplies these observations for this exact delivered snapshot.
struct Closure {
    ProcessIdentity held_producer{};
    bool held_delivery_verified = false;
    bool stable_delivery_verified = false;
    bool normal_exit_verified = false;
    bool job_empty_verified = false;
    bool cleanup_verified = false;
};

struct Binding {
    std::uint32_t invocation = std::numeric_limits<std::uint32_t>::max();
    ProcessIdentity held_probe{};
    Window window{};
    Destination destination = Destination::Udp4;
    Tuple source{};
};

enum class State { Matched, Missing, Ambiguous, Unavailable };

struct Correlation {
    State state = State::Unavailable;
    std::uint32_t candidate_count = 0;
    std::optional<std::size_t> index{};
    std::uint32_t exact_token_count = 0;
    std::uint32_t tuple_mismatch_count = 0;
    std::uint32_t unresolved_tuple_count = 0;
    std::uint32_t stale_count = 0;
    bool received = false;
    bool ack_sent = false;
    bool ack_within_binding = false;
};

inline bool Append(Snapshot& snapshot, Record record) noexcept {
    if (snapshot.sealed || snapshot.count > kCapacity) return false;
    if (snapshot.observed_count != std::numeric_limits<std::uint32_t>::max()) {
        ++snapshot.observed_count;
    }
    if (snapshot.count == kCapacity) {
        snapshot.overflow = 1;
        return false;
    }
    record.sequence = snapshot.count;
    snapshot.records[snapshot.count++] = record;
    return true;
}

namespace detail {

inline bool ValidWindow(const Window& window) noexcept {
    return window.started_filetime && window.started_filetime <= window.finished_filetime;
}

inline bool Covers(const Window& outer, const Window& inner) noexcept {
    return ValidWindow(outer) && ValidWindow(inner) && outer.started_filetime <= inner.started_filetime &&
        inner.finished_filetime <= outer.finished_filetime;
}

inline bool SameProcess(const ProcessIdentity& left, const ProcessIdentity& right) noexcept {
    return left.pid && left.created_filetime && left.pid == right.pid && left.created_filetime == right.created_filetime;
}

inline bool RawTupleShape(const Tuple& tuple) noexcept {
    if (tuple.port > 65535) return false;
    if (tuple.family == 6) return true;
    if (tuple.family != 4) return udp_tuple_wire_v1::ZeroTuple(tuple);
    if (tuple.scope) return false;
    for (std::size_t i = 4; i < tuple.address.size(); ++i) {
        if (tuple.address[i]) return false;
    }
    return true;
}

inline bool CallShape(const SocketCall& call, const Window& producer, std::size_t max_return) noexcept {
    if (!Covers(producer, call.window)) return false;
    if (call.returned == -1) return call.wsa_error != 0;
    return call.returned >= 0 && static_cast<std::size_t>(call.returned) <= max_return && !call.wsa_error;
}

inline bool RecordShape(const Record& row, const Window& producer) noexcept {
    if (!udp_tuple_wire_v1::ValidDestination(row.destination) || !RawTupleShape(row.peer) || !RawTupleShape(row.local) ||
        row.payload_bytes > row.payload.size() || !CallShape(row.receive, producer, row.payload.size())) return false;
    if (row.receive.returned >= 0 && static_cast<std::uint32_t>(row.receive.returned) != row.payload_bytes) return false;

    if (!row.ack_attempted) {
        return !row.ack.window.started_filetime && !row.ack.window.finished_filetime && row.ack.returned == -1 &&
            !row.ack.wsa_error && !row.ack_payload_bytes && udp_tuple_wire_v1::ZeroTuple(row.ack_destination);
    }
    return row.ack_attempted == 1 && row.ack_payload_bytes <= row.ack_payload.size() &&
        RawTupleShape(row.ack_destination) && CallShape(row.ack, producer, row.ack_payload_bytes) &&
        row.receive.window.finished_filetime <= row.ack.window.started_filetime;
}

inline bool TokenMatches(const Record& row, std::string_view nonce, std::uint32_t invocation) noexcept {
    std::uint32_t parsed = 0;
    return row.receive.returned == static_cast<std::int32_t>(udp_tuple_wire_v1::kWireBytes) &&
        udp_tuple_wire_v1::ParseRequest(std::string_view(row.payload.data(), row.payload_bytes), nonce, parsed) &&
        parsed == invocation;
}

inline bool AckSent(const Record& row, std::string_view nonce, const Binding& binding) {
    return row.ack_attempted && row.ack.returned == static_cast<std::int32_t>(udp_tuple_wire_v1::kWireBytes) &&
        udp_tuple_wire_v1::SameTuple(row.ack_destination, binding.source) &&
        std::string_view(row.ack_payload.data(), row.ack_payload_bytes) == udp_tuple_wire_v1::Ack(nonce, binding.invocation);
}

} // namespace detail

inline bool Complete(const Snapshot& snapshot, const Closure& closure, std::string_view nonce) noexcept {
    if (snapshot.magic != kMagic || snapshot.version != kVersion || snapshot.bytes != sizeof(Snapshot) ||
        !udp_tuple_wire_v1::ValidNonce(nonce) || std::string_view(snapshot.run_nonce.data(), snapshot.run_nonce.size()) != nonce ||
        !detail::SameProcess(snapshot.producer, closure.held_producer) || !closure.held_delivery_verified ||
        !closure.stable_delivery_verified || !closure.normal_exit_verified || !closure.job_empty_verified || !closure.cleanup_verified ||
        snapshot.producer_started != 1 || snapshot.ready_endpoints_verified != 1 || snapshot.collection_finished != 1 ||
        snapshot.sealed != 1 || snapshot.overflow || snapshot.service_error || snapshot.count > kCapacity ||
        snapshot.observed_count != snapshot.count || !detail::ValidWindow(snapshot.window) ||
        snapshot.producer.created_filetime > snapshot.window.started_filetime) return false;

    for (std::size_t i = 0; i < snapshot.count; ++i) {
        if (snapshot.records[i].sequence != i || !detail::RecordShape(snapshot.records[i], snapshot.window)) return false;
    }
    return true;
}

// Correlation is scoped to one bound call and its concrete tuple. Missing records
// the absence of a matching retained row in the covered collection.
inline Correlation Correlate(const Snapshot& snapshot, const Closure& closure, std::string_view nonce, const Binding& binding) {
    using namespace udp_tuple_wire_v1;
    Correlation result;
    if (!Complete(snapshot, closure, nonce) || binding.invocation >= udp_tuple_wire_v1::kPlan.size() ||
        udp_tuple_wire_v1::kPlan[binding.invocation].destination != binding.destination || !ExactSource(binding.source, binding.destination) ||
        !binding.held_probe.pid || !binding.held_probe.created_filetime || binding.held_probe.pid == snapshot.producer.pid ||
        binding.held_probe.created_filetime > binding.window.started_filetime || !detail::Covers(snapshot.window, binding.window)) {
        return result;
    }

    const Tuple expected_local = DestinationTuple(binding.destination);
    std::size_t last_candidate = 0;
    for (std::size_t i = 0; i < snapshot.count; ++i) {
        const Record& row = snapshot.records[i];
        if (!detail::TokenMatches(row, nonce, binding.invocation)) continue;
        ++result.exact_token_count;

        const bool local_known = !ZeroTuple(row.local);
        const bool peer_known = !ZeroTuple(row.peer);
        if (row.destination != binding.destination || (local_known && !SameTuple(row.local, expected_local)) ||
            (peer_known && !SameTuple(row.peer, binding.source))) {
            ++result.tuple_mismatch_count;
        } else if (!local_known || !peer_known) {
            ++result.unresolved_tuple_count;
        } else if (!detail::Covers(binding.window, row.receive.window)) {
            ++result.stale_count;
        } else {
            ++result.candidate_count;
            last_candidate = i;
        }
    }

    if (result.candidate_count > 1) {
        result.state = State::Ambiguous;
    } else if (!result.unresolved_tuple_count && !result.stale_count) {
        if (!result.candidate_count) {
            result.state = State::Missing;
        } else {
            result.state = State::Matched;
            result.index = last_candidate;
            result.received = true;
            const Record& row = snapshot.records[last_candidate];
            result.ack_sent = detail::AckSent(row, nonce, binding);
            result.ack_within_binding = result.ack_sent && detail::Covers(binding.window, row.ack.window);
        }
    }
    return result;
}

} // namespace cng::p0::udp_tuple_listener_v1
