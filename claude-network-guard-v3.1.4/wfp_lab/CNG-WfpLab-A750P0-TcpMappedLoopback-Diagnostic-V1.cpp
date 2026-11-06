// Isolated fresh-flow diagnostic for IPv4-mapped IPv6.
#if defined(CNG_MAPPED_NONLOOPBACK)
#if defined(CNG_TCP_MAPPED_IPV4_PROXY_CONTRAST)
#error The IPv4 proxy-port contrast is loopback-only.
#endif
#if defined(CNG_ENABLE_LAB_APPLY) && !defined(CNG_ACK_A703_NONLOOPBACK_V1)
#error CNG_ACK_A703_NONLOOPBACK_V1 is required.
#endif
#define CNG_MAPPED_NAME L"MappedNonLoopback"
#define CNG_MAPPED_SCOPE L"MAPPED NONLOOPBACK V1 - PRIVATE SWITCH ONLY"
#else
#if defined(CNG_ENABLE_LAB_APPLY) && !defined(CNG_ACK_TCP_MAPPED_LOOPBACK_V1) && !defined(CNG_MAPPED_UDP)
#error CNG_ACK_TCP_MAPPED_LOOPBACK_V1 is required.
#endif
#define CNG_MAPPED_NAME L"MappedLoopback"
#define CNG_MAPPED_SCOPE L"MAPPED LOOPBACK V1 - ISOLATED VM ONLY"
#endif
#define wmain CngUnusedLegacyV4Entry
#include "CNG-WfpLab-A750P0-Diagnostic-V4.cpp"
#undef wmain

#if defined(CNG_MAPPED_UDP)
#define CNG_MAPPED_TAG "CNG_UDP_MAP1_"
#define CNG_MAPPED_TRANSPORT L"Udp"
#define CNG_MAPPED_TRANSPORT_UPPER L"UDP"
#else
#define CNG_MAPPED_TAG "CNG_TCP_MAP1_"
#define CNG_MAPPED_TRANSPORT L"Tcp"
#define CNG_MAPPED_TRANSPORT_UPPER L"TCP"
#endif

#if defined(CNG_ENABLE_LAB_APPLY)
#include "../a750p0_tcp_established_events_windows_v1.hpp"
#include "../a750p0_tcp_established_v1.hpp"
#if defined(CNG_MAPPED_NONLOOPBACK)
#include "a750p0_a703_nonloopback_guard_windows_v1.hpp"
#else
#include "../a750p0_tcp_mapped_loopback_listener_windows_v1.hpp"
#endif

namespace {
namespace p0 = cng::p0;
namespace mapped = p0::tcp_mapped_loopback_v1;
#if !defined(CNG_MAPPED_NONLOOPBACK)
namespace receiver = p0::tcp_mapped_loopback_listener_v1;
namespace endpoint = p0::endpoint_diag;
#endif
namespace events = p0::tcp_established_events_v1;
namespace timing = p0::tcp_established_v1;
namespace native = p0::native;
#if defined(CNG_MAPPED_UDP)
constexpr bool kMappedUdp = true;
#else
constexpr bool kMappedUdp = false;
#endif
constexpr native::Settings kMappedSettings{
    L"CNG-A750P0-" CNG_MAPPED_TRANSPORT CNG_MAPPED_NAME L"-Diagnostic-V1.exe", 50000, 10000};
constexpr wchar_t kMappedConfirm[] =
    L"A750 P0 " CNG_MAPPED_TRANSPORT_UPPER L" " CNG_MAPPED_SCOPE;

enum class MappedAction : DWORD { Recovery, Experiment, Events, Endpoints };
enum class MappedResult : unsigned { Incomplete, Ack, ConnectError, ConnectTimeout, ExchangeTimeout };
struct MappedRow {
    p0::diagnostic::ProbeRecord probe{};
    ProbeCleanupRecord cleanup{};
    MappedResult result = MappedResult::Incomplete;
    bool exact_receiver = false;
};
struct MappedPayload {
    MappedAction action = MappedAction::Recovery;
    std::array<char, 33> nonce{};
    timing::Timeline timeline{};
    timing::Interval event_window{};
    std::array<MappedRow, mapped::kCaseCount> rows{};
#if !defined(CNG_MAPPED_NONLOOPBACK)
    receiver::Snapshot listener{};
#endif
    unsigned attempted = 0;
    p0::diagnostic::PhaseExecution writer{};
    p0::RecoveryReport recovery{};
#if defined(CNG_TCP_MAPPED_IPV4_PROXY_CONTRAST)
    bool contrast = false;
    DWORD extra_open = ERROR_NOT_READY, extra_lookup = ERROR_NOT_READY, extra_close = ERROR_NOT_READY;
    UINT64 extra_filter_id = 0;
#endif
    events::Observation event_capture{};
#if !defined(CNG_MAPPED_NONLOOPBACK)
    endpoint::Snapshot endpoints{};
#endif
};
static_assert(std::is_trivially_copyable_v<MappedPayload>);

void MappedNetworkGuard() {
#if defined(CNG_MAPPED_NONLOOPBACK)
    p0::a703_nonloopback_guard_v1::RequireSealedSenderNetwork();
#else
    RequireNoLiveNetworkAdapters();
#endif
}

void MappedGuestGuard() {
    RequireHyperVGuest();
    MappedNetworkGuard();
    wchar_t token[128]{};
    const DWORD size = GetEnvironmentVariableW(kVmEnv, token, 128);
    if (!size || size >= 128 || wcscmp(token, kVmValue) != 0)
        throw std::runtime_error("MAPPED_GUEST_ACK_REQUIRED");
}

void MappedProbePins(const std::wstring& target, const std::wstring& other,
                     ScopedHandle& target_pin, ScopedHandle& other_pin) {
    MappedGuestGuard();
    const auto a = target.find_last_of(L'\\'), b = other.find_last_of(L'\\');
    if (a == std::wstring::npos || b == std::wstring::npos || target.substr(0, a) != other.substr(0, b) ||
        target.substr(a + 1) != L"CNG-" CNG_MAPPED_TRANSPORT CNG_MAPPED_NAME L"Probe-Diagnostic-V1-Target.exe" ||
        other.substr(b + 1) != L"CNG-" CNG_MAPPED_TRANSPORT CNG_MAPPED_NAME L"Probe-Diagnostic-V1-NonTarget.exe")
        throw std::runtime_error("MAPPED_EXACT_PROBE_NAMES_AND_DIRECTORY_REQUIRED");
    for (const auto* path : {&target, &other}) {
        RequireDiagnosticProbePath(*path);
        RequireNoReparseAncestors(*path);
        RequireOrdinaryFile(*path, false);
    }
    RequirePinnedProbeHash(target, kExpectedTargetProbeSha256, target_pin);
    RequirePinnedProbeHash(other, kExpectedNonTargetProbeSha256, other_pin);
}

std::string MappedHex(std::string_view raw) {
    constexpr char digits[] = "0123456789ABCDEF";
    std::string result;
    result.reserve(raw.size() * 2);
    for (const char ch : raw) {
        const auto byte = static_cast<unsigned char>(ch);
        result += digits[byte >> 4];
        result += digits[byte & 15];
    }
    return result;
}

std::string MappedCaseNumber(unsigned index) {
    return {static_cast<char>('0' + index / 10), static_cast<char>('0' + index % 10)};
}

std::string_view MappedLine(std::string_view raw, std::string_view prefix) noexcept {
    std::string_view match;
    while (!raw.empty()) {
        const auto end = raw.find('\n');
        auto line = raw.substr(0, end);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (line.substr(0, prefix.size()) == prefix) {
            if (!match.empty()) return {};
            match = line.substr(prefix.size());
        }
        if (end == std::string_view::npos) break;
        raw.remove_prefix(end + 1);
    }
    return match;
}

std::string_view MappedValue(std::string_view line, std::string_view key) noexcept {
    const auto start = line.find(key);
    if (start == std::string_view::npos || (start && line[start - 1] != ' ')) return {};
    const auto value = line.substr(start + key.size());
    return value.substr(0, value.find(' '));
}

#if !defined(CNG_MAPPED_NONLOOPBACK)
unsigned MappedNibble(char value) noexcept {
    if (value >= '0' && value <= '9') return static_cast<unsigned>(value - '0');
    if (value >= 'A' && value <= 'F') return static_cast<unsigned>(value - 'A' + 10);
    return 16;
}

mapped::Tuple MappedBoundLocal(std::string_view raw) noexcept {
    const auto line = MappedLine(raw, CNG_MAPPED_TAG "TUPLE kind=bound_local ");
    const auto hex = MappedValue(line, "raw=");
    const auto length = MappedValue(line, "len=");
    std::array<unsigned char, 28> bytes{};
    if (!((length == "16" && hex.size() == 32) || (length == "28" && hex.size() == 56))) return {};
    for (std::size_t i = 0; i < hex.size() / 2; ++i) {
        const auto high = MappedNibble(hex[i * 2]), low = MappedNibble(hex[i * 2 + 1]);
        if (high > 15 || low > 15) return {};
        bytes[i] = static_cast<unsigned char>(high * 16 + low);
    }
    if (bytes[1] || !((bytes[0] == AF_INET && length == "16") || (bytes[0] == AF_INET6 && length == "28")))
        return {};
    mapped::Tuple value{};
    value.port = static_cast<unsigned>(bytes[2]) * 256 + bytes[3];
    if (bytes[0] == AF_INET) {
        value.family = 4;
        std::copy_n(bytes.begin() + 4, 4, value.address.begin());
    } else {
        value.family = 6;
        std::copy_n(bytes.begin() + 8, 16, value.address.begin());
        for (unsigned i = 0; i < 4; ++i) value.scope |= static_cast<unsigned>(bytes[24 + i]) << (8 * i);
    }
    return value;
}
#endif

MappedResult AssessMappedProbe(const MappedRow& row, std::string_view nonce, unsigned index) {
    const auto& r = row.probe;
    const auto& cleanup = row.cleanup;
    if (!p0::diagnostic::OutputComplete(r) || r.process_timed_out || r.primary_error || r.cleanup_error ||
        !r.process_id || !r.process_created || r.started_utc < r.process_created || r.finished_utc < r.started_utc ||
        !cleanup.recorded || !cleanup.exit_confirmed || cleanup.terminate_attempted ||
        !cleanup.job_close_succeeded || !cleanup.job_empty)
        return MappedResult::Incomplete;
    const auto plan = mapped::Planned(index);
    const auto line = MappedLine({r.output.data(), r.output_size}, CNG_MAPPED_TAG "SUMMARY ");
    if (MappedValue(line, "case=") != MappedCaseNumber(index) || MappedValue(line, "nonce=") != nonce ||
        MappedValue(line, "role=") != std::to_string(static_cast<unsigned>(plan.role)) ||
        MappedValue(line, "route=") != std::to_string(static_cast<unsigned>(plan.route)) ||
        MappedValue(line, "complete=") != "1")
        return MappedResult::Incomplete;
    const auto result = MappedValue(line, "result=");
    if (r.exit_code == 0 && result == "ACK" && MappedValue(line, "sent=") == "50" &&
        MappedValue(line, "received=") == "50" && MappedValue(line, "ack=") == MappedHex(mapped::Frame(true, nonce, index)))
        return MappedResult::Ack;
    if (r.exit_code == 1 && MappedValue(line, "sent=") == "0" && MappedValue(line, "received=") == "0") {
        if (result == "CONNECT_ERROR") return MappedResult::ConnectError;
        if constexpr (!kMappedUdp) {
            if (result == "CONNECT_TIMEOUT") return MappedResult::ConnectTimeout;
        }
    }
    if constexpr (kMappedUdp) {
        if (r.exit_code == 1 && result == "EXCHANGE_TIMEOUT" &&
            MappedValue(line, "sent=") == "50" && MappedValue(line, "received=") == "0" &&
            MappedValue(line, "request=") == MappedHex(mapped::Frame(false, nonce, index)))
            return MappedResult::ExchangeTimeout;
    }
    return MappedResult::Incomplete;
}

#if !defined(CNG_MAPPED_NONLOOPBACK)
bool MatchMappedReply(const receiver::Exchange& exchange, const MappedRow& row,
                      std::string_view nonce, unsigned index) {
    const auto route = mapped::Planned(index).route;
    const auto local = MappedBoundLocal({row.probe.output.data(), row.probe.output_size});
    return exchange.complete && exchange.index == index &&
        mapped::MirrorPeer(route, local, exchange.peer.parsed) &&
        p0::tcp_tuple_probe_v1::SameTuple(exchange.local.parsed, mapped::ServerTuple(route)) &&
        exchange.received == p0::tcp_tuple_probe_v1::kWireBytes && exchange.sent == exchange.received &&
        std::string_view(exchange.request.data(), exchange.received) == mapped::Frame(false, nonce, index) &&
        std::string_view(exchange.ack.data(), exchange.sent) == mapped::Frame(true, nonce, index);
}
#endif

#if defined(CNG_MAPPED_NONLOOPBACK)
void InstallMappedNonLoopbackFilters(Session& session, const std::wstring& target, const std::wstring& other,
                                     p0::diagnostic::PhaseExecution& report, const native::WorkerContext& context) {
    MappedNetworkGuard();
    context.RequireAlive();
    const auto require_success = [](const char* operation, DWORD status) {
        if (status != ERROR_SUCCESS) throw std::runtime_error(WfpError(operation, status));
    };
    FWPM_SESSION0 settings{};
    settings.flags = kDynamicSession;
    settings.displayData.name = const_cast<wchar_t*>(L"CNG A7-03 nonloopback private-switch session");
    require_success("FwpmEngineOpen0", FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &settings, &session.engine));
    require_success("FwpmGetAppIdFromFileName0 target", FwpmGetAppIdFromFileName0(target.c_str(), &session.appId));
    require_success("FwpmGetAppIdFromFileName0 non-target", FwpmGetAppIdFromFileName0(other.c_str(), &session.nonTargetAppId));
    RequirePinnedAppId(session.appId, kExpectedTargetAppIdBytes, kExpectedTargetAppIdSha256, "TARGET");
    RequirePinnedAppId(session.nonTargetAppId, kExpectedNonTargetAppIdBytes, kExpectedNonTargetAppIdSha256, "NONTARGET");
    if (session.appId->size == session.nonTargetAppId->size &&
        std::memcmp(session.appId->data, session.nonTargetAppId->data, session.appId->size) == 0)
        throw std::runtime_error("A703_NONLOOPBACK_IDENTICAL_APPIDS");

    struct Filter {
        const GUID& key;
        const GUID& layer;
        const wchar_t* name;
        FWPM_FILTER_CONDITION0 conditions[2];
        UINT32 count;
        UINT64 id = 0;
    };
    const auto app = AppIdentity(session.appId);
    Filter filters[]{
        {kFilterV4AddressKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"LAB block non-loopback IPv4", {app, NotV4ProxyAddress()}, 2},
        {kFilterV4PortKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"LAB block other IPv4 ports", {app, NotProxyPort()}, 2},
        {kFilterV4ProtocolKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"LAB block non-TCP IPv4", {app, NotTcp()}, 2},
        {kFilterV6Key, FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"LAB block all IPv6", {app, {}}, 1}
    };
    {
        context.RequireAlive();
        WfpTransaction transaction(session.engine, report.transaction_abort);
        RequireNoA750P0ObjectCollisions(session.engine);
        FWPM_PROVIDER0 provider{};
        provider.providerKey = kProviderKey;
        provider.displayData.name = const_cast<wchar_t*>(L"CNG A750 P0 isolated lab provider");
        require_success("FwpmProviderAdd0", FwpmProviderAdd0(session.engine, &provider, nullptr));
        FWPM_SUBLAYER0 sublayer{};
        sublayer.subLayerKey = kSublayerKey;
        sublayer.providerKey = const_cast<GUID*>(&kProviderKey);
        sublayer.displayData.name = const_cast<wchar_t*>(L"CNG ISOLATED LAB sublayer");
        sublayer.weight = 0x100;
        require_success("FwpmSubLayerAdd0", FwpmSubLayerAdd0(session.engine, &sublayer, nullptr));
        for (auto& filter : filters)
            filter.id = AddBlock(session, filter.key, filter.layer, kProviderKey, kSublayerKey, filter.name,
                                 filter.conditions, filter.count);
        MappedNetworkGuard(); // Recheck isolation immediately before commit.
        context.RequireAlive();
        transaction.Commit();
    }
    RequireA750P0ProviderAndSublayerReadback(session.engine);
    for (std::size_t i = 0; i < std::size(filters); ++i) {
        const auto& filter = filters[i];
        if (!filter.id || std::find(report.filter_ids.begin(), report.filter_ids.end(), filter.id) != report.filter_ids.end() ||
            !CheckCommittedFilter(session, filter.id, filter.key, filter.layer, kProviderKey, kSublayerKey,
                                  filter.conditions, filter.count))
            throw std::runtime_error("A703_NONLOOPBACK_FILTER_READBACK_MISMATCH");
        report.filter_ids[i] = filter.id;
    }
    context.SignalActivityReady();
}
#endif

#if defined(CNG_TCP_MAPPED_IPV4_PROXY_CONTRAST)
constexpr GUID kMappedProxyBlockKey =
    {0xD6D60771, 0xE4FA, 0x4FC0, {0xAF,0x94,0x41,0xE2,0xD8,0xFA,0x8E,0x88}};

DWORD MappedProxyBlockLookup(HANDLE engine) {
    FWPM_FILTER0* filter = nullptr;
    const DWORD result = FwpmFilterGetByKey0(engine, &kMappedProxyBlockKey, &filter);
    if (filter) FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
    return result;
}

bool MappedObserveExtraAbsent(MappedPayload& data) {
    Session inspection;
    data.extra_open = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &inspection.engine);
    if (data.extra_open != ERROR_SUCCESS) return false;
    data.extra_lookup = MappedProxyBlockLookup(inspection.engine);
    data.extra_close = inspection.CloseEngine();
    return data.extra_lookup == FWP_E_FILTER_NOT_FOUND && data.extra_close == ERROR_SUCCESS;
}

void PrintMappedExtraAbsence(const MappedPayload& data, const char* stage) {
    std::cout << CNG_MAPPED_TAG "EXTRA_ABSENCE stage=" << stage << " open=" << data.extra_open
              << " lookup=" << data.extra_lookup << " close=" << data.extra_close << '\n';
}

void MappedAddProxyBlock(Session& policy, MappedPayload& data, const native::WorkerContext& context) {
    FWPM_FILTER_CONDITION0 conditions[] = {AppIdentity(policy.appId), NotV4ProxyAddress(), NotProxyPort(), NotTcp()};
    for (auto& condition : conditions) condition.matchType = FWP_MATCH_EQUAL;
    UINT64 id = 0;
    {
        context.RequireAlive();
        WfpTransaction transaction(policy.engine, data.writer.transaction_abort);
        const DWORD lookup = MappedProxyBlockLookup(policy.engine);
        if (lookup != FWP_E_FILTER_NOT_FOUND)
            throw std::runtime_error(WfpError("MAPPED_EXTRA_FILTER_COLLISION_OR_QUERY", lookup));
        id = AddBlock(policy, kMappedProxyBlockKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4, kProviderKey,
                      kSublayerKey, L"LAB contrast block IPv4 loopback TCP proxy port", conditions, 4);
        RequireNoLiveNetworkAdapters();
        context.RequireAlive();
        transaction.Commit();
    }
    if (!id || std::find(data.writer.filter_ids.begin(), data.writer.filter_ids.end(), id) != data.writer.filter_ids.end() ||
        !CheckCommittedFilter(policy, id, kMappedProxyBlockKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                              kProviderKey, kSublayerKey, conditions, 4))
        throw std::runtime_error("MAPPED_EXTRA_FILTER_READBACK_MISMATCH");
    RequireA750P0ProviderAndSublayerReadback(policy.engine);
    data.extra_filter_id = id;
}
#endif

void RunMappedExperiment(MappedPayload& data, const native::WorkerContext& context) {
    const std::string nonce(data.nonce.data(), data.nonce.size() - 1);
    if (!mapped::ValidNonce(nonce)) throw std::runtime_error("MAPPED_NONCE_REQUIRED");
    const auto target = LabExePath(), other = NonTargetExePath();
    ScopedHandle target_pin, other_pin;
    MappedProbePins(target, other, target_pin, other_pin);
#if !defined(CNG_MAPPED_NONLOOPBACK)
    receiver::Session<kMappedUdp> listener;
#endif
    Session policy;
    const auto close = [&]() {
        if (!policy.engine) return;
        data.timeline.close_started = UtcFileTimeNow();
        data.writer.close_attempted = true;
        data.writer.close_error = policy.CloseEngine();
        data.writer.close_completed = true;
    };
    const auto run_range = [&](unsigned first, timing::Interval& window, bool require_ack) {
        window.first = UtcFileTimeNow();
        for (unsigned index = first; index < first + mapped::kCasesPerPhase; ++index) {
            context.RequireAlive();
            MappedNetworkGuard();
#if !defined(CNG_MAPPED_NONLOOPBACK)
            listener.Verify();
#endif
            auto& row = data.rows[index];
            row.probe.invocation = index;
            data.attempted = index + 1;
            const auto number = MappedCaseNumber(index);
            const auto arguments = L"--run-nonce " + std::wstring(nonce.begin(), nonce.end()) +
                L" --case " + std::wstring(number.begin(), number.end());
            const auto role = mapped::Planned(index).role;
            RunPinnedProbe(role == mapped::Role::Target ? target : other,
                           arguments.c_str(), 4500, context, row.probe, row.cleanup);
            row.result = AssessMappedProbe(row, nonce, index);
#if defined(CNG_MAPPED_NONLOOPBACK)
            if (row.result == MappedResult::Incomplete ||
                ((require_ack || role == mapped::Role::NonTarget) && row.result != MappedResult::Ack))
                throw std::runtime_error("MAPPED_COMPLETE_CASE_OR_REQUIRED_ACK_MISSING");
            MappedNetworkGuard();
#else
            if (row.result == MappedResult::Ack) {
                receiver::Exchange exchange{};
                row.exact_receiver = listener.Read(index, exchange) && MatchMappedReply(exchange, row, nonce, index);
            }
            if (row.result == MappedResult::Incomplete || (row.result == MappedResult::Ack && !row.exact_receiver) ||
                (require_ack && row.result != MappedResult::Ack))
                throw std::runtime_error("MAPPED_COMPLETE_CASE_OR_REQUIRED_ACK_MISSING");
            listener.Verify();
#endif
            context.RequireAlive();
        }
        window.last = UtcFileTimeNow();
    };
    try {
#if !defined(CNG_MAPPED_NONLOOPBACK)
        listener.Start(nonce, context);
#endif
        run_range(0, data.timeline.baseline, true);
#if defined(CNG_MAPPED_NONLOOPBACK)
        InstallMappedNonLoopbackFilters(policy, target, other, data.writer, context);
#else
        InstallTemporaryFilters(policy, target, other, data.writer, context);
#endif
#if defined(CNG_TCP_MAPPED_IPV4_PROXY_CONTRAST)
        if (data.contrast) MappedAddProxyBlock(policy, data, context);
#endif
        data.timeline.readback = UtcFileTimeNow();
        run_range(mapped::kCasesPerPhase, data.timeline.active, false);
        close();
        data.recovery = p0::ObserveSixKeys();
        if (data.writer.close_error || !data.recovery.AllAbsent())
            throw std::runtime_error("MAPPED_ROLLBACK_ABSENCE_REQUIRED");
#if defined(CNG_TCP_MAPPED_IPV4_PROXY_CONTRAST)
        if (!MappedObserveExtraAbsent(data)) throw std::runtime_error("MAPPED_EXTRA_ABSENCE_REQUIRED");
#endif
        data.timeline.absent = UtcFileTimeNow();
        run_range(2 * mapped::kCasesPerPhase, data.timeline.recovered, true);
        data.writer.observations_complete = true;
    } catch (const std::exception& error) {
        RecordPrimary(data.writer, error.what());
    } catch (...) {
        RecordPrimary(data.writer, "MAPPED_EXPERIMENT_EXCEPTION");
    }
    if (data.timeline.active.first && !data.timeline.active.last)
        data.timeline.active.last = UtcFileTimeNow();
    close();
#if defined(CNG_MAPPED_NONLOOPBACK)
    data.writer.completed = data.writer.observations_complete && data.writer.close_completed && !data.writer.close_error;
#else
    data.listener = listener.Stop();
    data.writer.completed = data.writer.observations_complete && data.writer.close_completed &&
        !data.writer.close_error && data.listener.normal;
#endif
}

int MappedWorker(MappedPayload& data, const native::WorkerContext& context) {
    context.RequireAlive();
    MappedGuestGuard();
    switch (data.action) {
    case MappedAction::Recovery:
        data.recovery = p0::ObserveSixKeys();
#if defined(CNG_TCP_MAPPED_IPV4_PROXY_CONTRAST)
        if (!MappedObserveExtraAbsent(data)) return 40;
#endif
        return data.recovery.AllAbsent() ? 0 : 40;
    case MappedAction::Experiment:
        RunMappedExperiment(data, context);
        return data.writer.completed ? 0 : 41;
    case MappedAction::Events: {
        const auto target = LabExePath(), other = NonTargetExePath();
        ScopedHandle target_pin, other_pin;
        MappedProbePins(target, other, target_pin, other_pin);
        events::Observe(data.event_capture, target.c_str(), data.event_window.first, data.event_window.last);
        return data.event_capture.detailed.Complete() ? 0 : 42;
    }
    case MappedAction::Endpoints:
#if defined(CNG_MAPPED_NONLOOPBACK)
        return 44; // Peer evidence is captured in the other Guest.
#else
        data.endpoints = endpoint::windows::Capture(data.listener.pid);
        return endpoint::Complete(data.endpoints) ? 0 : 43;
#endif
    }
    return 44;
}

using MappedRunResult = native::RunResult<MappedPayload>;
std::unique_ptr<MappedRunResult> RunMapped(const MappedPayload& input, const char* name) {
    auto result = std::unique_ptr<MappedRunResult>(new MappedRunResult(native::Run(kMappedSettings, input)));
    std::cout << CNG_MAPPED_TAG "PROCESS action=" << name << " outcome=" << static_cast<LONG>(result->outcome)
              << " worker_exit=" << result->worker_exit << " supervisor_exit=" << result->supervisor_exit
              << " error=" << result->error << " cleanup_error=" << result->cleanup_error
              << " worker_exited=" << result->worker_exit_observed << " job_empty=" << result->job_empty
              << " stable=" << result->payload_stable << " ok=" << result->Succeeded() << '\n';
    return result;
}

#if !defined(CNG_MAPPED_NONLOOPBACK)
bool MappedListenersReleased(const endpoint::Snapshot& snapshot) noexcept {
    if (!endpoint::Complete(snapshot)) return false;
    for (std::size_t i = 0; i < snapshot.retained_rows; ++i) {
        const auto& row = snapshot.rows[i].value;
        if (kMappedUdp ? row.protocol == IPPROTO_UDP :
                         row.protocol == IPPROTO_TCP && row.tcp_state == MIB_TCP_STATE_LISTEN)
            return false;
    }
    return true;
}

void PrintMappedAddress(std::string_view tag, std::size_t index, const receiver::Address& address) {
    const auto size = address.bytes > 0 ?
        (std::min)(static_cast<std::size_t>(address.bytes), address.raw.size()) : 0u;
    const std::string_view raw(reinterpret_cast<const char*>(address.raw.data()), size);
    std::cout << CNG_MAPPED_TAG "RECEIVER_ADDRESS kind=" << tag << " index=" << index
              << " attempted=" << address.call.attempted << " returned=" << address.call.returned
              << " error=" << address.call.error << " bytes=" << address.bytes << " af=" << address.raw_family
              << " raw=" << MappedHex(raw) << '\n';
}

void PrintMappedCall(std::string_view name, std::size_t index, const receiver::Call& call) {
    std::cout << CNG_MAPPED_TAG "RECEIVER_API kind=" << name << " index=" << index << " attempted=" << call.attempted
              << " returned=" << call.returned << " error=" << call.error << '\n';
}
#endif

void PrintMappedExperiment(const MappedPayload& data, std::string_view nonce) {
    const auto& t = data.timeline;
    const auto& w = data.writer;
    std::cout << CNG_MAPPED_TAG "TIMELINE nonce=" << nonce << " baseline0=" << t.baseline.first
              << " baseline1=" << t.baseline.last << " readback=" << t.readback << " active0=" << t.active.first
              << " active1=" << t.active.last << " close=" << t.close_started << " absent=" << t.absent
              << " recovered0=" << t.recovered.first << " recovered1=" << t.recovered.last << '\n';
    std::cout << CNG_MAPPED_TAG "POLICY complete=" << w.completed << " observations=" << w.observations_complete
              << " close_attempted=" << w.close_attempted << " close_completed=" << w.close_completed
              << " close_error=" << w.close_error << " abort_attempted=" << w.transaction_abort.attempted
              << " abort_error=" << w.transaction_abort.error << " attempted=" << data.attempted << '\n';
    if (w.primary_label[0]) std::cout << CNG_MAPPED_TAG "PRIMARY " << w.primary_label.data() << '\n';
    for (std::size_t i = 0; i < w.filter_ids.size(); ++i)
        std::cout << CNG_MAPPED_TAG "FILTER slot=" << i << " id=" << w.filter_ids[i] << '\n';
    PrintRecoveryEvidence("tcp_mapped_before_recovered", data.recovery);
#if defined(CNG_TCP_MAPPED_IPV4_PROXY_CONTRAST)
    std::cout << CNG_MAPPED_TAG "EXTRA_FILTER enabled=" << data.contrast << " id=" << data.extra_filter_id << '\n';
    PrintMappedExtraAbsence(data, "before_recovered");
#endif

    for (std::size_t i = 0; i < data.attempted && i < data.rows.size(); ++i) {
        const auto& row = data.rows[i];
        const auto& r = row.probe;
        const auto bytes = (std::min)(static_cast<std::size_t>(r.output_size), r.output.size());
        std::cout << CNG_MAPPED_TAG "CHILD index=" << i << " pid=" << r.process_id << " created=" << r.process_created
                  << " start=" << r.started_utc << " end=" << r.finished_utc << " exit=" << r.exit_code
                  << " primary=" << r.primary_error << " cleanup=" << r.cleanup_error
                  << " truncated=" << r.output_truncated << " partial=" << r.output_partial
                  << " timeout=" << r.process_timed_out << " reaped=" << row.cleanup.exit_confirmed
                  << " terminated=" << row.cleanup.terminate_attempted << " job_empty=" << row.cleanup.job_empty
                  << " job_closed=" << row.cleanup.job_close_succeeded << " result=" << static_cast<unsigned>(row.result)
                  << " receiver_match=" << row.exact_receiver << " bytes=" << r.output_size
                  << " raw=" << MappedHex({r.output.data(), bytes}) << '\n';
    }

#if !defined(CNG_MAPPED_NONLOOPBACK)
    const auto& listener = data.listener;
    std::cout << CNG_MAPPED_TAG "RECEIVER pid=" << listener.pid << " created=" << listener.created
              << " thread=" << listener.thread_id << " start=" << listener.started << " end=" << listener.finished
              << " count=" << listener.count << " failure=" << static_cast<unsigned>(listener.failure)
              << " error=" << listener.error << " winsock_start=" << listener.winsock_start
              << " winsock_cleanup=" << listener.winsock_cleanup << " ready=" << listener.ready
              << " stop_seen=" << listener.stop_seen << " sealed=" << listener.sealed << " normal=" << listener.normal << '\n';
    for (std::size_t i = 0; i < listener.setup.size(); ++i) {
        const auto& setup = listener.setup[i];
        std::cout << CNG_MAPPED_TAG "RECEIVER_BIND index=" << i << " socket=" << setup.socket
                  << " close_error=" << setup.close_error << '\n';
        PrintMappedAddress("bound", i, setup.local);
        PrintMappedCall("socket", i, setup.created);
        PrintMappedCall("exclusive", i, setup.exclusive);
        PrintMappedCall("v6_only", i, setup.v6_only);
        PrintMappedCall("bind", i, setup.bound);
        PrintMappedCall("nonblocking", i, setup.nonblocking);
        PrintMappedCall("listen", i, setup.listening);
    }

    for (std::size_t i = 0; i < listener.count && i < listener.exchanges.size(); ++i) {
        const auto& row = listener.exchanges[i];
        const auto received = (std::min)(static_cast<std::size_t>(row.received), row.request.size());
        const auto sent = (std::min)(static_cast<std::size_t>(row.sent), row.ack.size());
        std::cout << CNG_MAPPED_TAG "RECEIVER_ROW index=" << i << " case=" << row.index << " listener=" << row.listener
                  << " socket=" << row.socket << " accept0=" << row.accepted.first << " accept1=" << row.accepted.last
                  << " recv0=" << row.receive.first << " recv1=" << row.receive.last << " send0=" << row.reply.first
                  << " send1=" << row.reply.last << " received=" << row.received << " sent=" << row.sent
                  << " recv_calls=" << row.receive_calls << " send_calls=" << row.reply_calls
                  << " failure=" << static_cast<unsigned>(row.failure) << " error=" << row.error
                  << " close_error=" << row.close_error << " complete=" << row.complete
                  << " request=" << MappedHex({row.request.data(), received})
                  << " ack=" << MappedHex({row.ack.data(), sent}) << '\n';
        PrintMappedAddress("accept_peer", i, row.peer_at_accept);
        PrintMappedAddress("local", i, row.local);
        PrintMappedAddress("peer", i, row.peer);
        PrintMappedCall("private", i, row.no_inherit);
        PrintMappedCall("stream_nonblocking", i, row.nonblocking);
        PrintMappedCall("last_recv", i, row.last_receive);
        PrintMappedCall("last_send", i, row.last_reply);
    }
#endif
}

int RunMappedParent(const std::string& nonce
#if defined(CNG_TCP_MAPPED_IPV4_PROXY_CONTRAST)
                    , bool contrast
#endif
                    ) {
    auto input = std::make_unique<MappedPayload>();
    std::copy(nonce.begin(), nonce.end(), input->nonce.begin());
#if defined(CNG_TCP_MAPPED_IPV4_PROXY_CONTRAST)
    input->contrast = contrast;
#endif
    auto result = RunMapped(*input, "preflight");
    if (result->payload_stable) PrintRecoveryEvidence("tcp_mapped_preflight", result->payload.recovery);
#if defined(CNG_TCP_MAPPED_IPV4_PROXY_CONTRAST)
    if (result->payload_stable) PrintMappedExtraAbsence(result->payload, "preflight");
#endif
    if (!result->Succeeded() || !result->payload.recovery.AllAbsent()) return 2;

    input->action = MappedAction::Experiment;
    std::unique_ptr<MappedRunResult> experiment;
    try {
        experiment = RunMapped(*input, "experiment");
    } catch (const std::exception& error) {
        std::cerr << CNG_MAPPED_TAG "EXPERIMENT_ERROR " << error.what() << '\n';
    }
    input->action = MappedAction::Recovery;
    result = RunMapped(*input, "postflight");
    if (result->payload_stable) PrintRecoveryEvidence("tcp_mapped_postflight", result->payload.recovery);
#if defined(CNG_TCP_MAPPED_IPV4_PROXY_CONTRAST)
    if (result->payload_stable) PrintMappedExtraAbsence(result->payload, "postflight");
#endif
    const bool absent = result->Succeeded() && result->payload.recovery.AllAbsent();
    if (!experiment || !experiment->payload_stable) return 2;

    const auto& evidence = experiment->payload;
    PrintMappedExperiment(evidence, nonce);
#if !defined(CNG_MAPPED_NONLOOPBACK)
    input->action = MappedAction::Endpoints;
    input->listener.pid = evidence.listener.pid;
    result = RunMapped(*input, "endpoints");
    if (result->payload_stable) std::cout << endpoint::Serialize(result->payload.endpoints);
    const bool released = result->Succeeded() && MappedListenersReleased(result->payload.endpoints);
#endif
    const auto active = evidence.timeline.Window(timing::Phase::Active);
    bool events_complete = false;
    if (timing::Covers(active, active)) {
        input->action = MappedAction::Events;
        input->event_window = active;
        result = RunMapped(*input, "events");
        if (result->payload_stable) {
            const auto& capture = result->payload.event_capture;
            PrintEventEvidence(capture.detailed.common, {});
            PrintLocalEventEvidence(capture.detailed, {});
            for (std::size_t i = 0; i < capture.detailed.common.count && i < capture.reasons.size(); ++i)
                std::cout << CNG_MAPPED_TAG "WFP_REASON index=" << i << " available=" << capture.reasons[i].present
                          << " raw=" << capture.reasons[i].raw << '\n';
        }
        events_complete = result->Succeeded() && result->payload.event_capture.detailed.Complete();
    }
#if defined(CNG_MAPPED_NONLOOPBACK)
    const bool captured = experiment->Succeeded() && evidence.writer.completed && absent && events_complete;
    std::cout << CNG_MAPPED_TAG "RESULT scope=sealed_nonloopback captured=" << captured << " six_keys_absent=" << absent
              << " independent_peer_pending=1 events_complete=" << events_complete
              << " production_authorized=0 pid_attribution=0 hard_deadline_proved=0\n";
#else
    const bool captured = experiment->Succeeded() && evidence.writer.completed && absent && released;
    std::cout << CNG_MAPPED_TAG "RESULT captured=" << captured << " six_keys_absent=" << absent
              << " listener_absent=" << released << " events_complete=" << events_complete
              << " production_authorized=0 pid_attribution=0 hard_deadline_proved=0\n";
#endif
    return captured ? 3 : 2;
}
} // namespace
#endif

int wmain(int argc, wchar_t** argv) {
    if (argc == 1) {
#if defined(CNG_MAPPED_NONLOOPBACK)
        std::cout << CNG_MAPPED_TAG "DRY_RUN scope=sealed_nonloopback cases=18 destinations=192.0.2.2:7898,[::ffff:192.0.2.2]:7898,[2001:db8:a7:3::2]:7898\n";
#else
        std::cout << CNG_MAPPED_TAG "DRY_RUN cases=24 destinations=127.0.0.1:7898,[::ffff:127.0.0.1]:7898,[::ffff:127.0.0.1]:7899,[::1]:7898\n";
#endif
        return 0;
    }
#if !defined(CNG_ENABLE_LAB_APPLY)
    (void)argv;
    std::cerr << CNG_MAPPED_TAG "APPLY_DISABLED\n";
    return 2;
#else
    try {
        int exit_code = 2;
        if (native::Dispatch<MappedPayload>(argc, argv, kMappedSettings, MappedWorker, exit_code)) return exit_code;
        if (argc != 4 || wcscmp(argv[1], L"--lab-apply") || wcscmp(argv[2], L"--run-nonce")) return 2;
        std::string nonce;
        for (const wchar_t ch : std::wstring_view(argv[3])) {
            if (ch > 127 || nonce.size() == 32) return 2;
            nonce.push_back(static_cast<char>(ch));
        }
        if (!mapped::ValidNonce(nonce)) return 2;
        ScopedHandle target_pin, other_pin;
        MappedProbePins(LabExePath(), NonTargetExePath(), target_pin, other_pin);
        std::wcout << L"Type EXACTLY: " << kMappedConfirm << L"\n> " << std::flush;
        std::wstring consent;
        if (!std::getline(std::wcin, consent) || consent != kMappedConfirm) return 2;
        std::wcout << L"\n" << std::flush;
#if defined(CNG_TCP_MAPPED_IPV4_PROXY_CONTRAST)
        std::cout << CNG_MAPPED_TAG "CONTROL variant=original\n";
        if (RunMappedParent(nonce, false) != 3) return 2;
        std::cout << CNG_MAPPED_TAG "CONTROL variant=ipv4_proxy_block\n";
        return RunMappedParent(nonce, true);
#else
        return RunMappedParent(nonce);
#endif
    } catch (const std::exception& error) {
        std::cerr << CNG_MAPPED_TAG "ABORT " << error.what() << '\n';
        return 2;
    }
#endif
}
