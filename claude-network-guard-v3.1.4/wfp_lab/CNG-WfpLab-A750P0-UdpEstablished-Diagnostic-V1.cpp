// Isolated-only diagnostic for the same connected UDP sockets across a policy change.
#if defined(CNG_ENABLE_LAB_APPLY) && !defined(CNG_ACK_UDP_ESTABLISHED_V1)
#error CNG_ACK_UDP_ESTABLISHED_V1 is required for this isolated Writer.
#endif
#define wmain CngUnusedLegacyV4Entry
#include "CNG-WfpLab-A750P0-Diagnostic-V4.cpp"
#undef wmain

#if defined(CNG_ENABLE_LAB_APPLY)
#include "../a750p0_udp_established_v1.hpp"
#include "../a750p0_udp_established_client_windows_v1.hpp"
#include "../a750p0_udp_tuple_receiver_session_v1_windows.hpp"
#include "../a750p0_tcp_established_events_windows_v1.hpp"

namespace {
namespace p0 = cng::p0;
namespace udp = p0::udp_established_v1;
namespace wire = udp::wire;
namespace client = p0::udp_established_client_v1;
namespace receiver = p0::udp_tuple_receiver_session_v1;
namespace events = p0::tcp_established_events_v1;
namespace endpoint = p0::endpoint_diag;
namespace native = p0::native;

constexpr native::Settings kSettings{L"CNG-A750P0-UdpEstablished-Diagnostic-V1.exe", 45000, 10000};
constexpr wchar_t kUdpEstablishedConfirm[] = L"A750 P0 UDP ESTABLISHED V1 - ISOLATED VM ONLY";
constexpr char kRecord[] = "CNG_UDP_ESTABLISHED_V1_";

enum class Action : DWORD { Recovery, Experiment, Events, Endpoints };
struct Payload {
    Action action = Action::Recovery;
    std::array<char, wire::kNonceBytes> nonce{};
    udp::held::Timeline timeline{};
    std::array<client::Round, wire::kPlan.size()> rounds{};
    std::array<client::CloseReport, udp::kFlowCount> client_stops{};
    receiver::StopReport listener_stop{};
    udp::listener::Snapshot listener{};
    bool listener_snapshot = false;
    p0::diagnostic::PhaseExecution writer{};
    p0::RecoveryReport recovery{};
    events::Observation event_report{};
    endpoint::Snapshot endpoints{};
    DWORD listener_pid = 0;
    udp::held::Interval event_window{};
};
static_assert(std::is_trivially_copyable_v<Payload>);
static_assert(sizeof(Payload) < 384 * 1024);

void GuestGuard() {
    RequireHyperVGuest();
    RequireNoLiveNetworkAdapters();
}

void ProbePins(const std::wstring& target, const std::wstring& other,
               ScopedHandle& target_pin, ScopedHandle& other_pin) {
    GuestGuard();
    wchar_t token[128]{};
    const DWORD length = GetEnvironmentVariableW(kVmEnv, token, 128);
    if (!length || length >= 128 || wcscmp(token, kVmValue) != 0)
        throw std::runtime_error("UDP_ESTABLISHED_GUEST_ACK_REQUIRED");
    if (!p0::tcp_established_client_v1::ExactName(target, client::kTargetName) ||
        !p0::tcp_established_client_v1::ExactName(other, client::kNonTargetName) ||
        target.substr(0, target.find_last_of(L'\\')) != other.substr(0, other.find_last_of(L'\\')))
        throw std::runtime_error("UDP_ESTABLISHED_PROBE_IDENTITY_REQUIRED");
    RequireDiagnosticProbePath(target);
    RequireDiagnosticProbePath(other);
    RequireNoReparseAncestors(target);
    RequireNoReparseAncestors(other);
    RequireOrdinaryFile(target, false);
    RequireOrdinaryFile(other, false);
    RequirePinnedProbeHash(target, kExpectedTargetProbeSha256, target_pin);
    RequirePinnedProbeHash(other, kExpectedNonTargetProbeSha256, other_pin);
}

udp::Socket Socket(const client::Round& round) noexcept {
    return {round.client, round.post_local, round.post_peer, round.socket_value, round.connect_attempts};
}

bool ExactClientAck(const client::Round& round, const std::string& nonce, std::uint32_t index) {
    return round.complete && round.connected && round.case_index == index && !round.call_limit && !round.late &&
        round.outcome == udp::held::Outcome::ExactAck && round.sent == wire::kWireBytes &&
        round.received == wire::kWireBytes && udp::held::Covers(round.call, round.reply_clock) &&
        std::string_view(round.client_request.data(), round.sent) == wire::Request(nonce, index) &&
        std::string_view(round.client_ack.data(), round.received) == wire::Ack(nonce, index);
}

void RunExperiment(Payload& data, const native::WorkerContext& context) {
    const std::string nonce(data.nonce.begin(), data.nonce.end());
    if (!wire::ValidNonce(nonce)) throw std::runtime_error("UDP_ESTABLISHED_NONCE_REQUIRED");
    const auto target = LabExePath(), other = NonTargetExePath();
    ScopedHandle target_pin, other_pin;
    ProbePins(target, other, target_pin, other_pin);
    receiver::Session listener(kSettings);
    std::array<std::unique_ptr<client::Session>, udp::kFlowCount> clients{};
    Session policy;
    const auto close_policy = [&]() {
        if (!policy.engine) return;
        data.timeline.close_started = UtcFileTimeNow();
        data.writer.close_attempted = true;
        data.writer.close_error = policy.CloseEngine();
        data.writer.close_completed = true;
    };
    const auto run_phase = [&](std::uint32_t first, udp::held::Interval& window) {
        window.first = UtcFileTimeNow();
        for (std::uint32_t flow = 0; flow < udp::kFlowCount; ++flow) {
            context.RequireAlive();
            RequireNoLiveNetworkAdapters();
            listener.Verify();
            const auto index = first + flow;
            auto& process = clients[flow];
            if (!first) {
                const bool selected = wire::kPlan[index].identity == wire::Identity::Target;
                process = std::make_unique<client::Session>(context, selected ? target : other,
                    selected ? target_pin.handle : other_pin.handle, nonce, flow);
            }
            if (!process) throw std::runtime_error("UDP_ESTABLISHED_SOCKET_OWNER_MISSING");
            try {
                data.rounds[index] = process->Exchange(index);
            } catch (...) {
                data.client_stops[flow] = process->Close();
                if (process->LastRound().case_index == index) data.rounds[index] = process->LastRound();
                throw;
            }
            RequireNoLiveNetworkAdapters();
            listener.Verify();
            context.RequireAlive();
        }
        window.last = UtcFileTimeNow();
    };
    try {
        listener.Start(nonce);
        data.listener_pid = listener.Identity().pid;
        run_phase(0, data.timeline.baseline);
        for (std::uint32_t index = 0; index < udp::kFlowCount; ++index) {
            const auto& round = data.rounds[index];
            if (!udp::Valid(Socket(round), wire::kPlan[index].destination) ||
                !ExactClientAck(round, nonce, index) || !udp::held::Covers(data.timeline.baseline, round.call) ||
                !udp::held::Covers(data.timeline.baseline, round.handshake) || round.handshake.last > round.call.first)
                throw std::runtime_error("UDP_ESTABLISHED_BASELINE_REQUIRED");
            for (std::uint32_t earlier = 0; earlier < index; ++earlier) {
                const auto& preceding = data.rounds[earlier];
                if (preceding.client.process == round.client.process ||
                    udp::held::tcp::SameTuple(preceding.client.local, round.client.local))
                    throw std::runtime_error("UDP_ESTABLISHED_BASELINE_FLOW_IDENTITY_REUSED");
            }
        }
        InstallTemporaryFilters(policy, target, other, data.writer, context);
        data.timeline.readback = UtcFileTimeNow();
        run_phase(4, data.timeline.active);
        close_policy();
        data.recovery = p0::ObserveSixKeys();
        if (data.writer.close_error || !data.recovery.AllAbsent())
            throw std::runtime_error("UDP_ESTABLISHED_ROLLBACK_ABSENCE_REQUIRED");
        data.timeline.absent = UtcFileTimeNow();
        run_phase(8, data.timeline.recovered);
        data.writer.observations_complete = true;
    } catch (const std::exception& error) {
        RecordPrimary(data.writer, error.what());
    } catch (...) {
        RecordPrimary(data.writer, "UDP_ESTABLISHED_WORKER_EXCEPTION");
    }
    close_policy();
    for (std::size_t index = 0; index < clients.size(); ++index)
        if (clients[index]) data.client_stops[index] = clients[index]->Close();
    data.listener_stop = listener.Stop();
    if (const auto* snapshot = listener.Evidence()) {
        data.listener = *snapshot;
        data.listener_snapshot = true;
    }
    data.writer.completed = data.writer.observations_complete && data.writer.close_completed &&
        !data.writer.close_error && data.listener_snapshot &&
        udp::listener::Complete(data.listener, data.listener_stop.closure, nonce) &&
        std::all_of(data.client_stops.begin(), data.client_stops.end(),
            [](const client::CloseReport& stop) { return stop.Normal(); });
}

int Worker(Payload& data, const native::WorkerContext& context) {
    context.RequireAlive();
    GuestGuard();
    switch (data.action) {
    case Action::Recovery:
        data.recovery = p0::ObserveSixKeys();
        return data.recovery.AllAbsent() ? 0 : 40;
    case Action::Experiment:
        RunExperiment(data, context);
        return data.writer.completed ? 0 : 41;
    case Action::Events: {
        const auto target = LabExePath(), other = NonTargetExePath();
        ScopedHandle target_pin, other_pin;
        ProbePins(target, other, target_pin, other_pin);
        events::Observe(data.event_report, target.c_str(), data.event_window.first, data.event_window.last);
        return data.event_report.detailed.Complete() ? 0 : 42;
    }
    case Action::Endpoints:
        data.endpoints = endpoint::windows::Capture(data.listener_pid);
        return endpoint::Complete(data.endpoints) ? 0 : 43;
    }
    return 44;
}

using RunResult = native::RunResult<Payload>;
std::unique_ptr<RunResult> Run(const Payload& input, const char* name) {
    try {
        auto result = std::unique_ptr<RunResult>(new RunResult(native::Run(kSettings, input)));
        std::cout << kRecord << "PROCESS action=" << name << " outcome=" << static_cast<LONG>(result->outcome)
                  << " worker_exit=" << result->worker_exit << " supervisor_exit=" << result->supervisor_exit
                  << " error=" << result->error << " cleanup_error=" << result->cleanup_error
                  << " worker_exited=" << result->worker_exit_observed << " job_empty=" << result->job_empty
                  << " stable=" << result->payload_stable << " ok=" << result->Succeeded() << '\n';
        return result;
    } catch (const std::exception& error) {
        std::cerr << kRecord << "PROCESS_ERROR action=" << name << " error=" << error.what() << '\n';
        return {};
    }
}

void Hex(std::string_view bytes) {
    constexpr char digits[] = "0123456789ABCDEF";
    if (bytes.empty()) std::cout << '-';
    for (const char value : bytes) {
        const auto byte = static_cast<unsigned char>(value);
        std::cout << digits[byte >> 4] << digits[byte & 15];
    }
}

template<class Tuple>
void PrintTuple(const char* key, const Tuple& tuple) {
    std::cout << ' ' << key << '=' << tuple.family << ':' << tuple.port << ':' << tuple.scope << ':';
    Hex({reinterpret_cast<const char*>(tuple.address.data()), tuple.address.size()});
}

void PrintClock(const char* key, udp::held::Interval clock) {
    std::cout << ' ' << key << "_start=" << clock.first << ' ' << key << "_end=" << clock.last;
}

void PrintRaw(const client::RawCall& row) {
    std::cout << " stage=" << static_cast<unsigned>(row.stage) << " return=" << row.returned << " wsa_error=" << row.wsa_error
              << " tick_start=" << row.tick_first << " tick_end=" << row.tick_last;
    PrintClock("utc", row.clock);
    std::cout << '\n';
}

void PrintReceiver(const Payload& data, std::string_view nonce) {
    const auto& stopped = data.listener_stop;
    const auto& closure = stopped.closure;
    const auto& snapshot = data.listener;
    std::cout << kRecord << "RECEIVER pid=" << closure.held_producer.pid << " created=" << closure.held_producer.created_filetime
              << " started=" << stopped.process_started << " stopped=" << stopped.process_stopped << " forced=" << stopped.forced
              << " exit=" << stopped.exit_code << " held=" << closure.held_delivery_verified << " stable=" << closure.stable_delivery_verified
              << " normal=" << closure.normal_exit_verified << " job_empty=" << closure.job_empty_verified << " cleanup=" << closure.cleanup_verified
              << " complete=" << (data.listener_snapshot && udp::listener::Complete(snapshot, closure, nonce))
              << " signal_error=" << stopped.signal_error << " wait_error=" << stopped.wait_error
              << " terminate_error=" << stopped.terminate_error << " job_error=" << stopped.job_error << " close_error=" << stopped.close_error << '\n';
    for (std::size_t index = 0; index < 3; ++index) {
        const auto& resources = stopped.socket_cleanup;
        const auto& call = index < 2 ? resources.socket_close[index] : resources.winsock_cleanup;
        std::cout << kRecord << "RECEIVER_CLOSE index=" << index << " attempted=" << call.attempted
                  << " return=" << call.returned << " wsa_error=" << call.wsa_error << '\n';
    }
    if (!data.listener_snapshot) return;
    std::cout << kRecord << "SNAPSHOT magic=" << snapshot.magic << " version=" << snapshot.version << " bytes=" << snapshot.bytes
              << " pid=" << snapshot.producer.pid << " created=" << snapshot.producer.created_filetime
              << " count=" << snapshot.count << " observed=" << snapshot.observed_count << " sealed=" << snapshot.sealed
              << " started=" << snapshot.producer_started << " ready=" << snapshot.ready_endpoints_verified
              << " finished=" << snapshot.collection_finished << " overflow=" << snapshot.overflow
              << " service_error=" << snapshot.service_error;
    PrintClock("lifetime", {snapshot.window.started_filetime, snapshot.window.finished_filetime});
    std::cout << " nonce=" << std::string_view(snapshot.run_nonce.data(), snapshot.run_nonce.size()) << '\n';
    for (std::size_t index = 0; index < snapshot.count && index < snapshot.records.size(); ++index) {
        const auto& row = snapshot.records[index];
        std::cout << kRecord << "DATAGRAM index=" << row.sequence << " destination=" << static_cast<unsigned>(row.destination)
                  << " recv_return=" << row.receive.returned << " recv_wsa=" << row.receive.wsa_error;
        PrintClock("recv", {row.receive.window.started_filetime, row.receive.window.finished_filetime});
        PrintTuple("peer", row.peer);
        PrintTuple("local", row.local);
        std::cout << " payload_bytes=" << row.payload_bytes << " payload_hex=";
        Hex({row.payload.data(), (std::min)(static_cast<std::size_t>(row.payload_bytes), row.payload.size())});
        std::cout << " ack_attempted=" << row.ack_attempted << " ack_return=" << row.ack.returned << " ack_wsa=" << row.ack.wsa_error;
        PrintClock("ack", {row.ack.window.started_filetime, row.ack.window.finished_filetime});
        PrintTuple("ack_destination", row.ack_destination);
        std::cout << " ack_bytes=" << row.ack_payload_bytes << " ack_hex=";
        Hex({row.ack_payload.data(), (std::min)(static_cast<std::size_t>(row.ack_payload_bytes), row.ack_payload.size())});
        std::cout << '\n';
    }
}

void PrintExperiment(const Payload& data, const std::string& nonce) {
    std::cout << kRecord << "RUN nonce=" << nonce << '\n';
    const auto& time = data.timeline;
    std::cout << kRecord << "TIMELINE readback=" << time.readback << " close_started=" << time.close_started << " absent=" << time.absent;
    PrintClock("baseline", time.baseline);
    PrintClock("active", time.active);
    PrintClock("recovered", time.recovered);
    std::cout << '\n';
    const auto& writer = data.writer;
    std::cout << kRecord << "WRITER complete=" << writer.completed << " phases_finished=" << writer.observations_complete
              << " close_attempted=" << writer.close_attempted << " close_completed=" << writer.close_completed
              << " close_error=" << writer.close_error << " abort_attempted=" << writer.transaction_abort.attempted
              << " abort_error=" << writer.transaction_abort.error << " primary_hex=";
    Hex(writer.primary_label.data());
    std::cout << '\n';
    for (std::size_t slot = 0; slot < writer.filter_ids.size(); ++slot)
        std::cout << kRecord << "FILTER slot=" << slot << " id=" << writer.filter_ids[slot] << '\n';
    for (std::uint32_t index = 0; index < wire::kPlan.size(); ++index) {
        const auto& step = wire::kPlan[index];
        const auto& row = data.rounds[index];
        const auto socket = Socket(row);
        const auto receive = udp::Correlate(data.listener, data.listener_stop.closure, socket, row.call, nonce, index);
        const bool same = udp::SameFlow(Socket(data.rounds[index % udp::kFlowCount]), socket, step.destination);
        const bool ack = receive.ack_within_binding && ExactClientAck(row, nonce, index);
        std::cout << kRecord << "CASE index=" << index << " observed_index=" << row.case_index << " flow=" << index % udp::kFlowCount
                  << " phase=" << static_cast<unsigned>(step.phase) << " identity=" << static_cast<unsigned>(step.identity)
                  << " destination=" << static_cast<unsigned>(step.destination) << " pid=" << row.client.process
                  << " created=" << row.client.creation << " ordinal=" << row.client.ordinal << " socket=" << row.socket_value
                  << " connects=" << row.connect_attempts << " outcome=" << static_cast<unsigned>(row.outcome)
                  << " connected=" << row.connected << " complete=" << row.complete << " late=" << row.late << " call_limit=" << row.call_limit
                  << " sent=" << row.sent << " received=" << row.received << " wsa_error=" << row.immediate_wsa_error
                  << " datagram_option=" << row.datagram_option_value << " datagram_option_bytes=" << row.datagram_option_bytes
                  << " raw_count=" << row.raw_count << " delayed_count=" << row.delayed_count << " deadline_tick=" << row.deadline_tick
                  << " receive_deadline_tick=" << row.receive_deadline_tick << " end_tick=" << row.end_tick
                  << " same_flow=" << same << " exact_ack=" << ack << " listener_state=" << static_cast<unsigned>(receive.state)
                  << " listener_candidates=" << receive.candidate_count << " listener_tokens=" << receive.exact_token_count
                  << " listener_index=" << (receive.index ? static_cast<int>(*receive.index) : -1);
        PrintClock("handshake", row.handshake);
        PrintClock("call", row.call);
        PrintClock("reply", row.reply_clock);
        PrintTuple("bound", row.bound_local);
        PrintTuple("requested", row.requested_peer);
        PrintTuple("local", row.client.local);
        PrintTuple("peer", row.client.peer);
        PrintTuple("post_local", row.post_local);
        PrintTuple("post_peer", row.post_peer);
        std::cout << " request_hex=";
        Hex({row.client_request.data(), (std::min)(static_cast<std::size_t>(row.sent), row.client_request.size())});
        std::cout << " ack_hex=";
        Hex({row.client_ack.data(), (std::min)(static_cast<std::size_t>(row.received), row.client_ack.size())});
        std::cout << '\n';
        for (std::size_t call = 0; call < row.raw_count && call < row.raw.size(); ++call) {
            std::cout << kRecord << "API case=" << index << " index=" << call;
            PrintRaw(row.raw[call]);
        }
        for (std::size_t index_delayed = 0; index_delayed < row.delayed_count && index_delayed < row.delayed.size(); ++index_delayed) {
            const auto& delayed = row.delayed[index_delayed];
            std::cout << kRecord << "DELAYED case=" << index << " index=" << index_delayed << " previous=" << delayed.case_index;
            PrintClock("utc", delayed.clock);
            std::cout << " bytes_hex=";
            Hex({delayed.bytes.data(), delayed.bytes.size()});
            std::cout << '\n';
        }
    }
    for (std::size_t flow = 0; flow < data.client_stops.size(); ++flow) {
        const auto& stop = data.client_stops[flow];
        std::cout << kRecord << "CLOSE flow=" << flow << " normal=" << stop.Normal() << " reply=" << stop.child_reply
                  << " exited=" << stop.process_exited << " forced=" << stop.forced << " job_empty=" << stop.job_empty
                  << " job_closed=" << stop.job_closed << " exit=" << stop.exit_code << " control_error=" << stop.control_error
                  << " termination_error=" << stop.termination_error << " socket_close=" << stop.socket_close_attempted
                  << " winsock_cleanup=" << stop.winsock_cleanup_attempted << '\n';
        if (stop.socket_close_attempted) {
            std::cout << kRecord << "CLOSE_API flow=" << flow;
            PrintRaw(stop.socket_close);
        }
        if (stop.winsock_cleanup_attempted) {
            std::cout << kRecord << "CLOSE_API flow=" << flow;
            PrintRaw(stop.winsock_cleanup);
        }
    }
    PrintReceiver(data, nonce);
    PrintRecoveryEvidence("udp_established_before_recovered", data.recovery);
}

int RunParent(const std::string& nonce) {
    auto input = std::make_unique<Payload>();
    std::copy(nonce.begin(), nonce.end(), input->nonce.begin());
    auto result = Run(*input, "preflight");
    if (result && result->payload_stable) PrintRecoveryEvidence("udp_established_preflight", result->payload.recovery);
    if (!result || !result->Succeeded() || !result->payload.recovery.AllAbsent()) return 2;

    input->action = Action::Experiment;
    const auto experiment = Run(*input, "experiment");
    input->action = Action::Recovery;
    result = Run(*input, "postflight");
    if (result && result->payload_stable) PrintRecoveryEvidence("udp_established_postflight", result->payload.recovery);
    const bool absent = result && result->Succeeded() && result->payload.recovery.AllAbsent();
    if (!experiment || !experiment->payload_stable) return 2;

    const auto& evidence = experiment->payload;
    PrintExperiment(evidence, nonce);
    input->action = Action::Endpoints;
    input->listener_pid = evidence.listener_pid;
    result = Run(*input, "endpoints");
    if (result && result->payload_stable) std::cout << endpoint::Serialize(result->payload.endpoints);
    const bool released = result && result->Succeeded() && !result->payload.endpoints.tables[2].matched_rows &&
        !result->payload.endpoints.tables[3].matched_rows;

    bool events_complete = false;
    const auto active = evidence.timeline.Window(udp::held::Phase::Active);
    if (udp::held::Covers(active, active)) {
        input->action = Action::Events;
        input->event_window = active;
        result = Run(*input, "events");
        if (result && result->payload_stable) {
            const auto& observed = result->payload.event_report;
            PrintEventEvidence(observed.detailed.common, {});
            PrintLocalEventEvidence(observed.detailed, {});
            for (std::size_t index = 0; index < observed.detailed.common.count && index < observed.reasons.size(); ++index)
                std::cout << kRecord << "REAUTHORIZE index=" << index << " available=" << observed.reasons[index].present
                          << " raw_reason=" << observed.reasons[index].raw << '\n';
        }
        events_complete = result && result->Succeeded() && result->payload.event_report.detailed.Complete();
    }
    bool complete = experiment->Succeeded() && evidence.writer.completed && absent && released;
    for (std::uint32_t index = 0; index < wire::kPlan.size(); ++index) {
        const auto& row = evidence.rounds[index];
        if (row.case_index != index || !row.complete || row.call_limit || row.late) complete = false;
    }
    std::cout << kRecord << "RESULT captured=" << complete << " six_keys_absent=" << absent << " endpoints_absent=" << released
              << " events_complete=" << events_complete << " production_authorized=0 pid_attribution=0 hard_deadline_proved=0\n";
    return complete ? 3 : 2;
}
} // namespace
#endif

int wmain(int argc, wchar_t** argv) {
    if (argc == 1) {
        std::cout << "CNG_UDP_ESTABLISHED_V1 dry_run=1 cases=12 destinations=127.0.0.1:7898,[::1]:7898\n";
        return 0;
    }
#if !defined(CNG_ENABLE_LAB_APPLY)
    (void)argv;
    std::cerr << "CNG_UDP_ESTABLISHED_V1_APPLY_DISABLED\n";
    return 2;
#else
    try {
        int exit_code = 2;
        if (receiver::Session::Dispatch(argc, argv, kSettings, exit_code) ||
            native::Dispatch<Payload>(argc, argv, kSettings, Worker, exit_code)) return exit_code;
        if (argc != 4 || wcscmp(argv[1], L"--lab-apply") || wcscmp(argv[2], L"--run-nonce")) return 2;
        std::string nonce;
        for (const wchar_t value : std::wstring_view(argv[3])) {
            if (value > 127) return 2;
            nonce.push_back(static_cast<char>(value));
        }
        if (!wire::ValidNonce(nonce)) return 2;
        ScopedHandle target_pin, other_pin;
        ProbePins(LabExePath(), NonTargetExePath(), target_pin, other_pin);
        std::wcout << L"Type EXACTLY: " << kUdpEstablishedConfirm << L"\n> " << std::flush;
        std::wstring consent;
        if (!std::getline(std::wcin, consent) || consent != kUdpEstablishedConfirm) return 2;
        std::wcout << L"\n" << std::flush;
        return RunParent(nonce);
    } catch (const std::exception& error) {
        std::cerr << kRecord << "ABORT " << error.what() << '\n';
        return 2;
    }
#endif
}
