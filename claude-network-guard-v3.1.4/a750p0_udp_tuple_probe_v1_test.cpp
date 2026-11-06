#include "a750p0_udp_tuple_probe_v1.hpp"
#include <cassert>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>

namespace {
namespace probe = cng::p0::udp_tuple_probe_v1;
namespace wire = cng::p0::udp_tuple_wire_v1;
using probe::AckResult;
using probe::ErrorSource;
using probe::Packet;
using probe::PrimaryResult;
using probe::Stage;

constexpr auto kNonce = "0123456789abcdef0123456789abcdef";
constexpr auto kOtherNonce = "fedcba9876543210fedcba9876543210";
constexpr std::uint64_t kFiletime = 134000000000000000ULL;

void Add(Packet& p, Stage stage, std::int32_t returned = 0, std::int32_t error = 0) {
    assert(p.count < p.calls.size());
    const auto tick = static_cast<std::uint64_t>(p.count) * 2;
    p.calls[p.count++] = {stage, returned, error, tick, tick + 1, kFiletime + tick, kFiletime + tick + 1};
}

probe::Call& Find(Packet& p, Stage stage) {
    for (std::size_t i = 0; i < p.count; ++i) {
        if (p.calls[i].stage == stage) return p.calls[i];
    }
    assert(false);
    return p.calls[0];
}

Packet Record(std::uint32_t invocation, Stage failure = Stage::None, std::int32_t error = 10013,
    std::int32_t sent = 50) {
    Packet p;
    const auto& plan = wire::kPlan[invocation];
    p.run_nonce = kNonce;
    p.invocation = invocation;
    p.identity = plan.identity;
    p.destination = plan.destination;
    p.phase = plan.phase;

    const auto call = [&](Stage stage, std::int32_t success = 0) {
        if (stage == failure) {
            if (stage == Stage::Startup) Add(p, stage, error);
            else Add(p, stage, -1, error);
            return false;
        }
        Add(p, stage, success);
        return true;
    };
    if (!call(Stage::Startup)) return p;
    const bool opened = call(Stage::Socket);
    p.socket_raw = opened ? 44 : probe::kInvalidSocket;
    if (opened) {
        bool proceed = p.destination != wire::Destination::Udp6 || call(Stage::Ipv6Only);
        if (proceed && call(Stage::ReceiveTimeout)) {
            p.requested_local = probe::RequestedLocal(p.destination);
            if (call(Stage::Bind) && call(Stage::PreLocal)) {
                p.before = p.requested_local;
                p.before.port = 52341;
                p.peer = wire::DestinationTuple(p.destination);
                if (call(Stage::Connect) && call(Stage::Send, sent) && sent == 50 && call(Stage::Receive, 50)) {
                    p.received = wire::Ack(p.run_nonce, p.invocation);
                }
                Add(p, Stage::SocketError);
                p.tail.value_raw = 0;
            }
        }
        if (call(Stage::PostLocal)) p.after = p.before;
        call(Stage::SocketClose);
    }
    call(Stage::WinsockCleanup);
    return p;
}

Packet RoundTrip(const Packet& original) {
    std::string bytes;
    assert(probe::Format(original, bytes));
    assert(bytes.size() <= probe::kMaximumOutputBytes);
    Packet parsed;
    assert(probe::Parse(bytes, parsed));
    std::string reencoded;
    assert(probe::Format(parsed, reencoded));
    assert(reencoded == bytes);
    return parsed;
}

void AssertPrimaryTimeout(const Packet& p) {
    const auto a = probe::Assess(p);
    assert(a.valid && a.primary == PrimaryResult::ApiFailure);
    assert(a.first_api_failure.stage == Stage::Receive && a.first_api_failure.code == 10060);
    assert(a.first_api_failure.source == ErrorSource::WinsockLastError);
    assert(a.sent_bytes == 50 && a.received_bytes == 0 && a.ack == AckResult::NotReceived);
}

void TailDoesNotReplacePrimary() {
    for (const std::int32_t value : {0, 10013}) {
        auto p = Record(4, Stage::Receive, 10060);
        p.tail.value_raw = value;
        p = RoundTrip(p);
        AssertPrimaryTimeout(p);
        const auto a = probe::Assess(p);
        assert(a.tail_complete && a.tail_value_available && a.tail_value_valid && a.ExitCode() == 1);
        assert(p.tail.value_raw == value);
        assert(probe::AdmitJoin(p, kNonce, 4, p.before, p.peer));
        const auto range = probe::ExchangeRange(p);
        assert(range && range->coherent);
        assert(range->started_tick == Find(p, Stage::Connect).started_tick);
        assert(range->finished_tick == Find(p, Stage::Receive).finished_tick);
        assert(range->started_filetime == Find(p, Stage::Connect).started_filetime);
        assert(range->finished_filetime == Find(p, Stage::Receive).finished_filetime);
    }

    auto p = Record(4, Stage::Receive, 10060);
    Find(p, Stage::SocketError).returned = -1;
    Find(p, Stage::SocketError).wsa_error = 10013;
    p.tail.value_raw = probe::kValueSentinel;
    p = RoundTrip(p);
    auto a = probe::Assess(p);
    assert(a.tail_complete && !a.tail_value_available && !a.tail_value_valid && a.ExitCode() == 1);
    AssertPrimaryTimeout(p);

    p.tail.optlen_output = -7;
    p.tail.optlen_input = 17;
    p.tail.value_raw = std::numeric_limits<std::int32_t>::min();
    Find(p, Stage::SocketError).returned = -8;
    Find(p, Stage::SocketError).wsa_error = -21;
    p = RoundTrip(p);
    a = probe::Assess(p);
    assert(!a.tail_complete && !a.tail_value_available && !a.tail_value_valid && a.ExitCode() == 3);
    assert(p.tail.optlen_output == -7 && p.tail.optlen_input == 17);
    assert(p.tail.value_raw == std::numeric_limits<std::int32_t>::min());
    assert(Find(p, Stage::SocketError).returned == -8 && Find(p, Stage::SocketError).wsa_error == -21);
    AssertPrimaryTimeout(p);

    p = Record(4, Stage::Receive, 10060);
    p.tail.value_raw = probe::kValueSentinel;
    a = probe::Assess(RoundTrip(p));
    assert(a.tail_complete && a.tail_value_available && !a.tail_value_valid && a.ExitCode() == 3);
}

void StagesAndIndependentOutcomes() {
    constexpr std::array<Stage, 12> original_stages{
        Stage::Startup, Stage::Socket, Stage::Ipv6Only, Stage::ReceiveTimeout,
        Stage::Bind, Stage::PreLocal, Stage::Connect, Stage::Send, Stage::Receive,
        Stage::PostLocal, Stage::SocketClose, Stage::WinsockCleanup
    };
    for (std::size_t i = 0; i < original_stages.size(); ++i) {
        const auto stage = original_stages[i];
        const auto p = RoundTrip(Record(2, stage));
        const auto a = probe::Assess(p);
        assert(a.valid && a.plan_matches && a.clocks_valid && a.ExitCode() == 1);
        assert(a.first_api_failure.stage == stage && a.first_api_failure.code == 10013);
        assert(a.first_api_failure.source == (i == 0 ? ErrorSource::StartupReturn : ErrorSource::WinsockLastError));
        assert(a.primary == (i < 9 ? PrimaryResult::ApiFailure : PrimaryResult::AckMatched));
        assert(a.tail_attempted == (i >= 6));
        assert(probe::ExchangeRange(p).has_value() == (i >= 6));
    }

    auto p = Record(4, Stage::Receive, 10060);
    Find(p, Stage::PostLocal).returned = -1;
    Find(p, Stage::PostLocal).wsa_error = 10022;
    p.after = {};
    Find(p, Stage::SocketClose).returned = -1;
    Find(p, Stage::SocketClose).wsa_error = 10038;
    Find(p, Stage::WinsockCleanup).returned = -1;
    Find(p, Stage::WinsockCleanup).wsa_error = 10093;
    p = RoundTrip(p);
    AssertPrimaryTimeout(p);
    const auto a = probe::Assess(p);
    assert(a.pre_tuple_exact && !a.post_tuple_exact && !a.tuples_equal && !a.socket_closed && !a.winsock_cleaned);
    assert(Find(p, Stage::PostLocal).wsa_error == 10022);
    assert(Find(p, Stage::SocketClose).wsa_error == 10038);
    assert(Find(p, Stage::WinsockCleanup).wsa_error == 10093);

    p = Record(0, Stage::Connect);
    const auto range = probe::ExchangeRange(RoundTrip(p));
    assert(range && range->finished_tick == Find(p, Stage::Connect).finished_tick);

    p = Record(0, Stage::None, 0, 7);
    const auto short_send = probe::Assess(RoundTrip(p));
    assert(short_send.primary == PrimaryResult::SendCountMismatch && short_send.sent_bytes == 7);
    assert(short_send.ack == AckResult::NotReceived && short_send.first_api_failure.stage == Stage::None);

    p = Record(0, Stage::Connect);
    p.before.address[3] = 2;
    p.peer = {};
    p.tail = {};
    for (std::size_t i = 5; i + 2 < p.count; ++i) p.calls[i] = p.calls[i + 2];
    p.count -= 2;
    const auto mismatch = probe::Assess(RoundTrip(p));
    assert(mismatch.primary == PrimaryResult::PreTupleMismatch && mismatch.first_api_failure.stage == Stage::None);
    assert(!mismatch.exchange_reached && !mismatch.tail_attempted);
}

void AckOutcomes() {
    for (std::uint32_t invocation = 0; invocation < wire::kPlan.size(); ++invocation) {
        auto p = RoundTrip(Record(invocation));
        const auto a = probe::Assess(p);
        assert(a.primary == PrimaryResult::AckMatched && a.ack == AckResult::Match && a.ExitCode() == 0);
        assert(a.sent_bytes == 50 && a.received_bytes == 50 && p.received == wire::Ack(kNonce, invocation));
        assert(probe::AdmitJoin(p, kNonce, invocation, p.before, p.peer));
    }

    auto p = Record(4);
    p.received.clear();
    Find(p, Stage::Receive).returned = 0;
    auto a = probe::Assess(RoundTrip(p));
    assert(a.primary == PrimaryResult::AckMismatch && a.ack == AckResult::Empty && a.ExitCode() == 1);
    assert(a.received_bytes == 0 && a.first_api_failure.stage == Stage::None);

    p.received = "ABC";
    Find(p, Stage::Receive).returned = 3;
    a = probe::Assess(RoundTrip(p));
    assert(a.ack == AckResult::Short && a.received_bytes == 3);

    p.received = wire::Ack(kNonce, 4) + '\0';
    Find(p, Stage::Receive).returned = 51;
    a = probe::Assess(RoundTrip(p));
    assert(a.ack == AckResult::Oversize && a.received_bytes == 51);

    Find(p, Stage::Receive).returned = 50;
    p.received = wire::Ack(kOtherNonce, 4);
    a = probe::Assess(RoundTrip(p));
    assert(a.ack == AckResult::WrongBytes && a.received_bytes == 50);
    p.received = wire::Ack(kNonce, 5);
    assert(probe::Assess(RoundTrip(p)).ack == AckResult::WrongBytes);

    p = RoundTrip(Record(4, Stage::Receive, 10040));
    a = probe::Assess(p);
    assert(a.primary == PrimaryResult::ApiFailure && a.ack == AckResult::NotReceived);
    assert(a.first_api_failure.code == 10040 && p.received.empty());
}

void TuplesAndClocks() {
    const auto good = Record(6);
    auto p = good;
    auto other = p.before;
    ++other.port;
    assert(!probe::AdmitJoin(p, kOtherNonce, 6, p.before, p.peer));
    assert(!probe::AdmitJoin(p, kNonce, 2, p.before, p.peer));
    assert(!probe::AdmitJoin(p, kNonce, 6, other, p.peer));
    assert(!probe::AdmitJoin(p, kNonce, 6, p.before, other));
    ++p.after.port;
    const auto unequal = probe::Assess(RoundTrip(p));
    assert(unequal.pre_tuple_exact && unequal.post_tuple_exact && !unequal.tuples_equal && unequal.ExitCode() == 1);
    assert(!probe::AdmitJoin(p, kNonce, 6, p.before, p.peer));
    p = good;
    p.after.scope = 1;
    assert(!probe::Assess(RoundTrip(p)).post_tuple_exact);
    p = good;
    p.identity = wire::Identity::NonTarget;
    const auto unbound = probe::Assess(RoundTrip(p));
    assert(unbound.valid && !unbound.plan_matches && unbound.ExitCode() == 3);
    assert(!probe::AdmitJoin(p, kNonce, 6, p.before, p.peer));
    p = good;
    p.phase = wire::Phase::Recovered;
    assert(!probe::AdmitJoin(p, kNonce, 6, p.before, p.peer));

    p = good;
    for (std::size_t i = 0; i < p.count; ++i) {
        p.calls[i].started_tick = p.calls[i].finished_tick = 0;
        p.calls[i].started_filetime = p.calls[i].finished_filetime = std::numeric_limits<std::uint64_t>::max();
    }
    auto a = probe::Assess(RoundTrip(p));
    assert(a.clocks_valid && a.tail_timing_valid && a.ExitCode() == 0);

    p = Record(6, Stage::Receive, 10060);
    Find(p, Stage::SocketError).started_filetime = Find(p, Stage::Receive).started_filetime;
    p = RoundTrip(p);
    AssertPrimaryTimeout(p);
    a = probe::Assess(p);
    assert(!a.clocks_valid && !a.tail_timing_valid && a.ExitCode() == 3);
    assert(probe::ExchangeRange(p)->coherent && probe::AdmitJoin(p, kNonce, 6, p.before, p.peer));

    p = Record(6, Stage::Receive, 10060);
    Find(p, Stage::Receive).finished_tick = 0;
    p = RoundTrip(p);
    AssertPrimaryTimeout(p);
    assert(!probe::Assess(p).clocks_valid);
    const auto range = probe::ExchangeRange(p);
    assert(range && !range->coherent && range->finished_tick == 0);

    p = good;
    Find(p, Stage::Connect).started_filetime = 0;
    assert(!probe::ExchangeRange(RoundTrip(p))->coherent);
}

std::string Replace(std::string input, std::string_view before, std::string_view after) {
    const auto index = input.find(before);
    assert(index != std::string::npos);
    input.replace(index, before.size(), after);
    return input;
}

void CanonicalStdoutOnly() {
    auto p = Record(6);
    std::string bytes;
    assert(probe::Format(p, bytes));
    const auto reject = [](const std::string& malformed) {
        auto packet = Record(6);
        assert(!probe::Parse(malformed, packet) && packet.count == 0);
    };

    reject(bytes.substr(0, bytes.size() - 1));
    reject(bytes + "\n");
    reject(bytes + bytes);
    reject("noise\n" + bytes);
    reject(std::string(probe::kMaximumOutputBytes + 1, '\n'));
    reject(Replace(bytes, "\n", "\r\n"));
    std::string windows;
    for (const char c : bytes) {
        if (c == '\n') windows += '\r';
        windows += c;
    }
    reject(windows);
    reject(Replace(bytes, "SOCKET", "SOCKET\t"));
    reject(Replace(bytes, "SOCKET", std::string("SOCKET\0", 7)));
    reject(Replace(bytes, "TARGET", "TARGET identity=TARGET"));
    reject(Replace(bytes, "identity=TARGET destination=UDP6", "destination=UDP6 identity=TARGET"));
    reject(Replace(bytes, "raw_protocol=17", "raw_protocol=6"));
    reject(Replace(bytes, "invocation=6", "invocation=06"));
    reject(Replace(bytes, "invocation=6", "invocation=12"));
    reject(Replace(bytes, "invocation=6", "invocation=+6"));
    reject(Replace(bytes, "invocation=6", "invocation=4294967296"));
    reject(Replace(bytes, "calls=13", "calls=12"));
    reject(Replace(bytes, "calls=13", "calls=14"));
    reject(Replace(bytes, "index=2", "index=1"));
    reject(Replace(bytes, "stage=IPV6_ONLY", "stage=RECEIVE_TIMEOUT"));
    reject(Replace(bytes, "stage=SO_ERROR", "stage=RECV"));
    reject(Replace(bytes, "return=0", "return=-0"));
    reject(Replace(bytes, "return=0", "return=-2147483649"));
    reject(Replace(bytes, "started_tick=0", "started_tick=18446744073709551616"));
    reject(Replace(bytes, "count=50", "count=49"));
    reject(Replace(bytes, "RECV return=50", "RECV return=52"));
    reject(Replace(bytes, "hex=434E", "hex=434e"));
    reject(Replace(bytes, "port=7898", "port=7899"));
    reject(Replace(bytes, "BIND_TUPLE family=6", "BIND_TUPLE family=4"));
    reject(Replace(bytes, "value_initial=", "optlen_input=4 value_initial="));
    reject(Replace(bytes, "optlen_output=4", "optlen_output=4 wsa_error=0"));
}
} // namespace

int main() {
    TailDoesNotReplacePrimary();
    StagesAndIndependentOutcomes();
    AckOutcomes();
    TuplesAndClocks();
    CanonicalStdoutOnly();
    std::cout << "UDP tuple probe v1 fixtures passed\n";
}
