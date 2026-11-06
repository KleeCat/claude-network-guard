// Isolated-only diagnostic for the same pre-established TCP sockets across a policy change.
#if defined(CNG_ENABLE_LAB_APPLY) && !defined(CNG_ACK_TCP_ESTABLISHED_V1)
#error CNG_ACK_TCP_ESTABLISHED_V1 is required for this isolated Writer.
#endif
#define wmain CngUnusedLegacyV4Entry
#include "CNG-WfpLab-A750P0-Diagnostic-V4.cpp"
#undef wmain

#if defined(CNG_ENABLE_LAB_APPLY)
#include "../a750p0_tcp_established_client_windows_v1.hpp"
#include "../a750p0_tcp_established_events_windows_v1.hpp"
#include "../a750p0_tcp_established_listener_windows_v1.hpp"

namespace {
namespace p0 = cng::p0;
namespace plan = p0::tcp_established_v1;
namespace client = p0::tcp_established_client_v1;
namespace peer = p0::tcp_established_listener_v1;
namespace observed_events = p0::tcp_established_events_v1;
namespace native = p0::native;
namespace endpoint = p0::endpoint_diag;
constexpr native::Settings kSettings{L"CNG-A750P0-TcpEstablished-Diagnostic-V1.exe", 50000, 10000};
constexpr wchar_t kEstablishedConfirm[] = L"A750 P0 TCP ESTABLISHED V1 - ISOLATED VM ONLY";

enum class Action : DWORD { Recovery, Experiment, Events, Endpoints };
struct Row {
    client::Round round{};
    peer::AcceptRecord accept{};
    peer::FrameRecord frame{};
    bool server_frame = false;
};
struct Payload {
    Action action = Action::Recovery;
    std::array<char, 33> nonce{};
    plan::Timeline timeline{};
    std::array<Row, plan::kPlan.size()> rows{};
    std::array<client::CloseReport, plan::kFlowCount> client_stops{};
    std::array<bool, plan::kFlowCount> client_started{};
    std::array<plan::Pair, plan::kFlowCount> pairs{};
    peer::Snapshot listener{};
    peer::StopResult listener_stop{};
    DWORD listener_pid = 0;
    ULONGLONG listener_created = 0;
    bool listener_snapshot = false;
    p0::diagnostic::PhaseExecution writer{};
    p0::RecoveryReport recovery{};
    observed_events::Observation events{};
    endpoint::Snapshot endpoints{};
    plan::Interval event_window{};
};
static_assert(std::is_trivially_copyable_v<Payload>);
static_assert(sizeof(Payload) < 384 * 1024, "Keep the supervised protocol within its stack budget");

void GuestGuard() {
    RequireHyperVGuest();
    RequireNoLiveNetworkAdapters();
}

void ProbePins(const std::wstring& target, const std::wstring& other,
               ScopedHandle& target_pin, ScopedHandle& other_pin) {
    GuestGuard();
    wchar_t token[128]{};
    const DWORD size = GetEnvironmentVariableW(kVmEnv, token, 128);
    if (!size || size >= 128 || wcscmp(token, kVmValue) != 0)
        throw std::runtime_error("ESTABLISHED_GUEST_ACK_REQUIRED");
    if (!client::ExactName(target, client::kTargetName) ||
        !client::ExactName(other, client::kNonTargetName) ||
        target.substr(0, target.find_last_of(L'\\')) != other.substr(0, other.find_last_of(L'\\')))
        throw std::runtime_error("ESTABLISHED_EXACT_PROBE_NAMES_AND_DIRECTORY_REQUIRED");
    RequireDiagnosticProbePath(target);
    RequireDiagnosticProbePath(other);
    RequireNoReparseAncestors(target);
    RequireNoReparseAncestors(other);
    RequireOrdinaryFile(target, false);
    RequireOrdinaryFile(other, false);
    RequirePinnedProbeHash(target, kExpectedTargetProbeSha256, target_pin);
    RequirePinnedProbeHash(other, kExpectedNonTargetProbeSha256, other_pin);
}

plan::Assessment Assess(const Payload& data, const std::string& nonce, std::uint32_t index) {
    const auto& row = data.rows[index];
    const auto flow = plan::kPlan[index].flow;
    const auto& pair = data.pairs[flow];
    const auto first_index = flow < 4 ? flow : flow + (flow < 8 ? 4u : 8u);
    const auto& frame = row.frame;
    const auto& round = row.round;
    if (!round.complete || !round.connected || round.case_index != index || round.connect_attempts != 1 ||
        round.socket_value == plan::tcp::kInvalidSocket ||
        round.socket_value != data.rows[first_index].round.socket_value) return {};
    const auto received = (std::min)(static_cast<std::size_t>(round.received), round.client_ack.size());
    const auto request = (std::min)(static_cast<std::size_t>(frame.received), frame.request.size());
    const auto ack = (std::min)(static_cast<std::size_t>(frame.sent), frame.ack.size());
    const auto listener_io_end = frame.sent ? frame.reply.last : frame.receive.last;
    auto match = plan::Assess(pair, data.timeline,
        {round.client, row.server_frame ? row.accept.socket : pair.server, round.call, round.outcome, round.sent, round.received,
         round.immediate_wsa_error, {frame.request.data(), request}, {frame.ack.data(), ack},
         {round.client_ack.data(), received}, {frame.receive.first, listener_io_end}}, nonce, index);
    const std::string_view raw_request(round.client_request.data(),
        (std::min)(static_cast<std::size_t>(round.sent), round.client_request.size()));
    if (match.exact_request && raw_request != plan::Frame(false, nonce, index)) match.exact_request = false;
    if (match.exact_ack && (!match.exact_request || !plan::Covers(round.call, round.reply_clock))) {
        match.exact_ack = false;
        match.exchange_observed = false;
    }
    return match;
}

void RunExperiment(Payload& data, const native::WorkerContext& context) {
    const std::string nonce(data.nonce.data(), data.nonce.size() - 1);
    if (!plan::tcp::ValidNonce(nonce)) throw std::runtime_error("ESTABLISHED_RUN_NONCE_REQUIRED");
    const auto target = LabExePath(), other = NonTargetExePath();
    ScopedHandle target_pin, other_pin;
    ProbePins(target, other, target_pin, other_pin);
    peer::Session listener(kSettings);
    std::array<std::unique_ptr<client::Session>, plan::kFlowCount> clients{};
    Session policy;
    const auto close_policy = [&]() {
        if (!policy.engine) return;
        data.timeline.close_started = UtcFileTimeNow();
        data.writer.close_attempted = true;
        data.writer.close_error = policy.CloseEngine();
        data.writer.close_completed = true;
    };
    const auto run_range = [&](std::uint32_t first, std::uint32_t last, plan::Interval& window) {
        window.first = UtcFileTimeNow();
        for (std::uint32_t index = first; index < last; ++index) {
            context.RequireAlive();
            listener.Verify();
            const auto& step = plan::kPlan[index];
            auto& process = clients[step.flow];
            if (step.first_exchange) {
                const bool is_target = step.identity == plan::tcp::Identity::Target;
                process = std::make_unique<client::Session>(context, is_target ? target : other,
                    is_target ? target_pin.handle : other_pin.handle, nonce, step.flow);
                data.client_started[step.flow] = true;
            }
            if (!process) throw std::runtime_error("ESTABLISHED_SOCKET_OWNER_MISSING");
            auto& row = data.rows[index];
            try {
                row.round = process->Exchange(index);
            } catch (...) {
                data.client_stops[step.flow] = process->Close();
                if (process->LastRound().case_index == index) row.round = process->LastRound();
                throw;
            }
            if (row.round.connected) {
                row.server_frame = listener.ReadFrame(index, row.round.client, row.accept, row.frame);
                if (step.first_exchange && row.accept.qualified && row.accept.socket.ordinal &&
                    plan::Covers({window.first, UtcFileTimeNow()}, row.accept.call)) {
                    const auto& connected = row.round.handshake;
                    data.pairs[step.flow] = {row.round.client, row.accept.socket, connected,
                        row.round.connect_attempts, 1};
                }
            }
            if (step.flow >= 4) data.client_stops[step.flow] = process->Close();
            RequireNoLiveNetworkAdapters();
            listener.Verify();
            context.RequireAlive();
        }
        window.last = UtcFileTimeNow();
    };
    try {
        listener.Start(nonce, context);
        const auto identity = listener.Identity();
        data.listener_pid = identity.pid;
        data.listener_created = identity.created;
        run_range(0, 4, data.timeline.baseline);
        for (std::uint32_t index = 0; index < 4; ++index) {
            if (!Assess(data, nonce, index).exact_ack)
                throw std::runtime_error("ESTABLISHED_BASELINE_ACK_AND_SOCKET_IDENTITY_REQUIRED");
        }
        RequireNoLiveNetworkAdapters();
        InstallTemporaryFilters(policy, target, other, data.writer, context);
        data.timeline.readback = UtcFileTimeNow();
        run_range(4, 12, data.timeline.active);
        close_policy();
        data.recovery = p0::ObserveSixKeys();
        if (data.writer.close_error || !data.recovery.AllAbsent())
            throw std::runtime_error("ESTABLISHED_ROLLBACK_ABSENCE_REQUIRED");
        data.timeline.absent = UtcFileTimeNow();
        run_range(12, 20, data.timeline.recovered);
        data.writer.observations_complete = true;
    } catch (const std::exception& error) {
        RecordPrimary(data.writer, error.what());
    } catch (...) {
        RecordPrimary(data.writer, "ESTABLISHED_WORKER_EXCEPTION");
    }
    close_policy();
    for (std::size_t i = 0; i < clients.size(); ++i)
        if (clients[i]) data.client_stops[i] = clients[i]->Close();
    data.listener_stop = listener.Stop();
    if (const auto* stable = listener.Evidence()) {
        data.listener = *stable;
        data.listener_snapshot = true;
    }
    data.writer.completed = data.writer.observations_complete && data.writer.close_completed &&
        !data.writer.close_error && data.listener_stop.normal && data.listener_stop.stable && data.listener_snapshot;
    for (std::size_t i = 0; i < clients.size(); ++i) {
        if (!data.client_started[i] || !data.client_stops[i].Normal()) data.writer.completed = false;
    }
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
        observed_events::Observe(data.events, target.c_str(), data.event_window.first, data.event_window.last);
        return data.events.detailed.Complete() ? 0 : 42;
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
        std::cout << "CNG_TCP_ESTABLISHED_V1_PROCESS action=" << name << " outcome="
                  << static_cast<LONG>(result->outcome) << " worker_exit=" << result->worker_exit
                  << " supervisor_exit=" << result->supervisor_exit << " error=" << result->error
                  << " cleanup_error=" << result->cleanup_error << " worker_exited=" << result->worker_exit_observed
                  << " job_empty=" << result->job_empty << " stable=" << result->payload_stable
                  << " ok=" << result->Succeeded() << '\n';
        return result;
    } catch (const std::exception& error) {
        std::cerr << "CNG_TCP_ESTABLISHED_V1_PROCESS_ERROR action=" << name << " error=" << error.what() << '\n';
        return {};
    }
}

void Hex(const char* bytes, std::size_t length) {
    constexpr char digits[] = "0123456789ABCDEF";
    for (std::size_t i = 0; i < length; ++i) {
        const auto value = static_cast<unsigned char>(bytes[i]);
        std::cout.put(digits[value >> 4]);
        std::cout.put(digits[value & 15]);
    }
}

void PrintTuple(const char* name, const plan::tcp::Tuple& tuple) {
    std::cout << ' ' << name << '=' << tuple.family << '/' << tuple.port << '/' << tuple.scope << '/';
    Hex(reinterpret_cast<const char*>(tuple.address.data()), tuple.address.size());
}

void PrintClock(const char* name, plan::Interval interval) {
    std::cout << ' ' << name << '=' << interval.first << '/' << interval.last;
}

void PrintRaw(const client::RawCall& call) {
    std::cout << " stage=" << static_cast<std::uint32_t>(call.stage) << " result=" << call.returned
              << " wsa_error=" << call.wsa_error << " ticks=" << call.tick_first << '/' << call.tick_last;
    PrintClock("utc", call.clock);
}

void PrintListener(const Payload& data) {
    const auto& status = data.listener_stop;
    const auto& snapshot = data.listener;
    std::cout << "CNG_TCP_ESTABLISHED_V1_LISTENER pid=" << data.listener_pid
              << " created=" << data.listener_created << " exit=" << status.exit_code
              << " normal=" << status.normal << " stable=" << status.stable << " forced=" << status.forced
              << " process_stopped=" << status.process_stopped << " job_empty=" << status.job_empty
              << " error=" << status.signal_error << '/' << status.wait_error << '/' << status.terminate_error
              << '/' << status.job_error << '/' << status.close_error
              << " published=" << data.listener_snapshot << " failure=" << snapshot.failure
              << " wsa_start=" << snapshot.winsock_start_error << " wsa_close=" << snapshot.winsock_close_error
              << " failure_stage=" << snapshot.failure_stage.data() << " overflow=" << snapshot.overflow << " sealed=" << snapshot.sealed
              << " accepts=" << snapshot.accepted_count << " frames=" << snapshot.frame_count;
    PrintClock("lifetime", snapshot.lifetime);
    std::cout << '\n';
    for (std::size_t i = 0; i < snapshot.accepted_count && i < snapshot.accepted.size(); ++i) {
        const auto& row = snapshot.accepted[i];
        const auto& end = snapshot.terminals[i];
        std::cout << "CNG_TCP_ESTABLISHED_V1_ACCEPT ordinal=" << row.socket.ordinal
                  << " pid=" << row.socket.process << " created=" << row.socket.creation
                  << " handle=" << row.handle << " qualified=" << row.qualified
                  << " endpoint=" << row.endpoint << " accepted=" << row.accepted.returned << '/' << row.accepted.error
                  << " local_name=" << row.local_name.returned << '/' << row.local_name.error
                  << " peer_name=" << row.peer_name.returned << '/' << row.peer_name.error
                  << " inherit=" << row.no_inherit.returned << '/' << row.no_inherit.error
                  << " nonblocking=" << row.nonblocking.returned << '/' << row.nonblocking.error;
        PrintClock("utc", row.call);
        PrintTuple("local", row.socket.local);
        PrintTuple("peer", row.socket.peer);
        PrintTuple("accept_peer", row.accept_peer);
        std::cout << " terminal=" << static_cast<std::uint32_t>(end.reason) << " terminal_utc=" << end.time
                  << " terminal_result=" << end.last_io.returned << '/' << end.last_io.error
                  << " close_error=" << end.close_error << '\n';
    }
    const auto print_frame = [](const peer::FrameRecord& row, std::size_t i, bool scratch) {
        std::cout << "CNG_TCP_ESTABLISHED_V1_FRAME row=" << i << " scratch=" << scratch
                  << " invocation=" << row.invocation << " ordinal=" << row.ordinal
                  << " state=" << static_cast<std::uint32_t>(row.state)
                  << " read_calls=" << row.receive_calls << " reply_calls=" << row.reply_calls
                  << " received=" << row.received << " sent=" << row.sent;
        PrintClock("receive", row.receive);
        PrintClock("reply", row.reply);
        std::cout << " request_hex=";
        Hex(row.request.data(), (std::min)(static_cast<std::size_t>(row.received), row.request.size()));
        std::cout << " ack_hex=";
        Hex(row.ack.data(), (std::min)(static_cast<std::size_t>(row.sent), row.ack.size()));
        std::cout << '\n';
        for (std::size_t j = 0; j < row.receive_calls && j < row.reads.size(); ++j)
            std::cout << "CNG_TCP_ESTABLISHED_V1_FRAME_API row=" << i << " scratch=" << scratch << " read=" << j
                      << " result=" << row.reads[j].returned << " wsa_error=" << row.reads[j].error << '\n';
        for (std::size_t j = 0; j < row.reply_calls && j < row.writes.size(); ++j)
            std::cout << "CNG_TCP_ESTABLISHED_V1_FRAME_API row=" << i << " scratch=" << scratch << " write=" << j
                      << " result=" << row.writes[j].returned << " wsa_error=" << row.writes[j].error << '\n';
    };
    for (std::size_t i = 0; i < snapshot.frame_count && i < snapshot.frames.size(); ++i)
        print_frame(snapshot.frames[i], i, false);
    for (std::size_t i = 0; i < snapshot.in_flight.size(); ++i)
        if (snapshot.in_flight[i].receive_calls || snapshot.in_flight[i].reply_calls)
            print_frame(snapshot.in_flight[i], i, true);
}

void PrintExperiment(const Payload& data, const std::string& nonce) {
    const auto& t = data.timeline;
    std::cout << "CNG_TCP_ESTABLISHED_V1_TIMELINE nonce=" << nonce
              << " readback=" << t.readback << " close_started=" << t.close_started << " absent=" << t.absent;
    PrintClock("baseline", t.baseline);
    PrintClock("active", t.active);
    PrintClock("recovered", t.recovered);
    std::cout << '\n';
    std::cout << "CNG_TCP_ESTABLISHED_V1_WRITER complete=" << data.writer.completed
              << " phases_finished=" << data.writer.observations_complete << " close_attempted=" << data.writer.close_attempted
              << " close_completed=" << data.writer.close_completed << " close_error=" << data.writer.close_error
              << " abort_attempted=" << data.writer.transaction_abort.attempted
              << " abort_error=" << data.writer.transaction_abort.error << " primary_hex=";
    Hex(data.writer.primary_label.data(), std::strlen(data.writer.primary_label.data()));
    std::cout << '\n';
    for (std::size_t i = 0; i < data.writer.filter_ids.size(); ++i)
        std::cout << "CNG_TCP_ESTABLISHED_V1_FILTER slot=" << i << " id=" << data.writer.filter_ids[i] << '\n';
    for (std::uint32_t i = 0; i < plan::kPlan.size(); ++i) {
        const auto& item = plan::kPlan[i];
        const auto& row = data.rows[i];
        const auto& round = row.round;
        const auto match = Assess(data, nonce, i);
        std::cout << "CNG_TCP_ESTABLISHED_V1_CASE invocation=" << i << " returned_invocation=" << round.case_index
                  << " flow=" << item.flow
                  << " phase=" << static_cast<std::uint32_t>(item.phase) << " new_socket=" << item.first_exchange
                  << " target=" << (item.identity == plan::tcp::Identity::Target)
                  << " outcome=" << static_cast<std::uint32_t>(round.outcome) << " complete=" << round.complete
                  << " socket=" << round.socket_value << " generation=" << round.client.ordinal
                  << " pid=" << round.client.process << " created=" << round.client.creation
                  << " accept_ordinal=" << data.pairs[item.flow].server.ordinal
                  << " live_accept_ordinal=" << row.accept.socket.ordinal << " live_frame=" << row.server_frame
                  << " connected=" << round.connected << " connect_attempts=" << round.connect_attempts
                  << " same_pair=" << match.same_pair << " exchange_observed=" << match.exchange_observed
                  << " exact_request=" << match.exact_request << " exact_ack=" << match.exact_ack
                  << " wsa_error=" << round.immediate_wsa_error << " option_error=" << round.connect_option_value
                  << " option_bytes=" << round.connect_option_bytes << " framing_lost=" << round.framing_lost
                  << " raw_count=" << round.raw_count << " call_limit=" << round.call_limit
                  << " delayed_count=" << round.delayed_count << " sent=" << round.sent << " received=" << round.received
                  << " deadline_tick=" << round.deadline_tick << " end_tick=" << round.end_tick << " late=" << round.late;
        PrintClock("handshake", round.handshake);
        PrintClock("call", round.call);
        PrintClock("reply", round.reply_clock);
        PrintTuple("bound", round.bound_local);
        PrintTuple("requested", round.requested_peer);
        PrintTuple("local", round.client.local);
        PrintTuple("peer", round.client.peer);
        std::cout << " request_hex=";
        Hex(round.client_request.data(), (std::min)(static_cast<std::size_t>(round.sent), round.client_request.size()));
        std::cout << " ack_hex=";
        Hex(round.client_ack.data(), (std::min)(static_cast<std::size_t>(round.received), round.client_ack.size()));
        std::cout << '\n';
        for (std::size_t j = 0; j < round.raw_count && j < round.raw.size(); ++j) {
            std::cout << "CNG_TCP_ESTABLISHED_V1_CLIENT_API invocation=" << i << " row=" << j;
            PrintRaw(round.raw[j]);
            std::cout << '\n';
        }
        for (std::size_t j = 0; j < round.delayed_count && j < round.delayed.size(); ++j) {
            const auto& delayed = round.delayed[j];
            std::cout << "CNG_TCP_ESTABLISHED_V1_DELAYED invocation=" << i << " prior_invocation=" << delayed.case_index;
            PrintClock("utc", delayed.clock);
            std::cout << " ack_hex=";
            Hex(delayed.bytes.data(), delayed.bytes.size());
            std::cout << '\n';
        }
    }
    for (std::size_t i = 0; i < data.client_stops.size(); ++i) {
        const auto& stop = data.client_stops[i];
        std::cout << "CNG_TCP_ESTABLISHED_V1_CLIENT_STOP flow=" << i << " started=" << data.client_started[i]
                  << " normal=" << stop.Normal() << " reply=" << stop.child_reply << " exited=" << stop.process_exited
                  << " forced=" << stop.forced << " job_empty=" << stop.job_empty << " job_closed=" << stop.job_closed
                  << " exit=" << stop.exit_code << " error=" << stop.control_error
                  << " terminate_error=" << stop.termination_error << " socket_close=" << stop.socket_close_attempted
                  << " winsock_cleanup=" << stop.winsock_cleanup_attempted << '\n';
        if (stop.socket_close_attempted) {
            std::cout << "CNG_TCP_ESTABLISHED_V1_CLOSE_API flow=" << i;
            PrintRaw(stop.socket_close);
            std::cout << '\n';
        }
        if (stop.winsock_cleanup_attempted) {
            std::cout << "CNG_TCP_ESTABLISHED_V1_CLOSE_API flow=" << i;
            PrintRaw(stop.winsock_cleanup);
            std::cout << '\n';
        }
    }
    PrintListener(data);
    PrintRecoveryEvidence("tcp_established_before_recovered", data.recovery);
}

void PrintObservedEvents(const observed_events::Observation& events) {
    PrintEventEvidence(events.detailed.common, {});
    PrintLocalEventEvidence(events.detailed, {});
    for (std::size_t i = 0; i < events.detailed.common.count && i < events.reasons.size(); ++i) {
        const auto& row = events.reasons[i];
        std::cout << "CNG_TCP_ESTABLISHED_V1_REAUTHORIZE index=" << i
                  << " available=" << row.present << " raw_reason=" << row.raw << '\n';
    }
}

bool NoRelevantListener(const endpoint::Snapshot& snapshot) {
    if (!endpoint::Complete(snapshot)) return false;
    for (std::size_t i = 0; i < snapshot.retained_rows; ++i) {
        const auto& row = snapshot.rows[i].value;
        if (row.protocol == IPPROTO_TCP && row.tcp_state == MIB_TCP_STATE_LISTEN &&
            ((row.family == 4 && row.local_port == plan::tcp::Port(plan::tcp::Destination::Tcp4)) ||
             (row.family == 6 && (row.local_port == plan::tcp::Port(plan::tcp::Destination::Tcp6) ||
                (row.local_port == plan::tcp::Port(plan::tcp::Destination::Tcp4) && endpoint::Zero(row.local))))))
            return false;
    }
    return true;
}

int RunParent(const std::string& nonce) {
    auto input = std::make_unique<Payload>();
    std::copy(nonce.begin(), nonce.end(), input->nonce.begin());
    auto result = Run(*input, "preflight");
    if (result && result->payload_stable) PrintRecoveryEvidence("tcp_established_preflight", result->payload.recovery);
    if (!result || !result->Succeeded() || !result->payload.recovery.AllAbsent()) return 2;

    input->action = Action::Experiment;
    const auto experiment = Run(*input, "experiment");

    // Attempt the independent read-only recovery even if the experiment failed.
    input->action = Action::Recovery;
    result = Run(*input, "postflight");
    if (result && result->payload_stable) PrintRecoveryEvidence("tcp_established_postflight", result->payload.recovery);
    const bool recovered = result && result->Succeeded() && result->payload.recovery.AllAbsent();
    if (!experiment || !experiment->payload_stable) return 2;

    const auto& evidence = experiment->payload;
    PrintExperiment(evidence, nonce);
    input->action = Action::Endpoints;
    input->listener_pid = evidence.listener_pid;
    result = Run(*input, "endpoints");
    if (result && result->payload_stable) std::cout << endpoint::Serialize(result->payload.endpoints);
    const bool released = result && result->Succeeded() && NoRelevantListener(result->payload.endpoints);

    bool events_complete = false;
    const auto active = evidence.timeline.Window(plan::Phase::Active);
    if (plan::Covers(active, active)) {
        input->action = Action::Events;
        input->event_window = active;
        result = Run(*input, "events");
        if (result && result->payload_stable) PrintObservedEvents(result->payload.events);
        events_complete = result && result->Succeeded() && result->payload.events.detailed.Complete();
    }
    bool complete = experiment->Succeeded() && evidence.writer.completed && recovered && released;
    for (std::uint32_t i = 0; i < plan::kPlan.size(); ++i)
        if (evidence.rows[i].round.case_index != i || !evidence.rows[i].round.complete ||
            evidence.rows[i].round.call_limit) complete = false;
    std::cout << "CNG_TCP_ESTABLISHED_V1_RESULT captured=" << complete
              << " six_keys_absent=" << recovered << " listener_absent=" << released
              << " events_complete=" << events_complete
              << " production_authorized=0 pid_attribution=0 hard_deadline_proved=0\n";
    return complete ? 3 : 2;
}
} // namespace
#endif

int wmain(int argc, wchar_t** argv) {
    if (argc == 1) {
        std::cout << "CNG_TCP_ESTABLISHED_V1 dry_run=1 cases=20 destinations=127.0.0.1:7899,[::1]:7898\n";
        return 0;
    }
#if !defined(CNG_ENABLE_LAB_APPLY)
    (void)argv;
    std::cerr << "CNG_TCP_ESTABLISHED_V1_APPLY_DISABLED\n";
    return 2;
#else
    try {
        int exit_code = 2;
        if (peer::Dispatch(argc, argv, kSettings, exit_code) ||
            native::Dispatch<Payload>(argc, argv, kSettings, Worker, exit_code)) return exit_code;
        if (argc != 4 || wcscmp(argv[1], L"--lab-apply") || wcscmp(argv[2], L"--run-nonce")) return 2;
        std::string nonce;
        for (const wchar_t c : std::wstring_view(argv[3])) {
            if (c > 127) return 2;
            nonce.push_back(static_cast<char>(c));
        }
        if (!plan::tcp::ValidNonce(nonce)) return 2;
        ScopedHandle target_pin, other_pin;
        ProbePins(LabExePath(), NonTargetExePath(), target_pin, other_pin);
        std::wcout << L"Type EXACTLY: " << kEstablishedConfirm << L"\n> " << std::flush;
        std::wstring consent;
        if (!std::getline(std::wcin, consent) || consent != kEstablishedConfirm) return 2;
        std::wcout << L"\n" << std::flush;
        return RunParent(nonce);
    } catch (const std::exception& error) {
        std::cerr << "CNG_TCP_ESTABLISHED_V1_ABORT " << error.what() << '\n';
        return 2;
    }
#endif
}
