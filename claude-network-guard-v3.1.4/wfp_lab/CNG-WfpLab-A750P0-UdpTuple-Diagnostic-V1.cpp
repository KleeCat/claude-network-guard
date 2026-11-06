// Isolated UDP tuple diagnostics using the frozen V4 supervisor and filter installer.
#define wmain CngUnusedLegacyV4Entry
#include "CNG-WfpLab-A750P0-Diagnostic-V4.cpp"
#undef wmain

#if defined(CNG_ENABLE_LAB_APPLY)
#include "../a750p0_udp_tuple_evidence_v1.hpp"
#include "../a750p0_udp_tuple_receiver_session_v1_windows.hpp"
#include "a750p0_udp_tuple_writer_worker_v1.hpp"
#include <iterator>

namespace {
namespace udp_evidence = cng::p0::udp_tuple_evidence_v1;
namespace udp_listener = cng::p0::udp_tuple_listener_v1;
namespace udp_receiver = cng::p0::udp_tuple_receiver_session_v1;
namespace udp_sequence = cng::p0::udp_tuple_sequence_v1;
namespace udp_wire = cng::p0::udp_tuple_wire_v1;

void UdpHex(const char* data, std::size_t count) {
    constexpr char digits[] = "0123456789ABCDEF";
    if (!count) std::cout.put('-');
    for (std::size_t index = 0; index < count; ++index) {
        const auto byte = static_cast<unsigned char>(data[index]);
        std::cout.put(digits[byte >> 4]);
        std::cout.put(digits[byte & 15]);
    }
}

void PrintUdpTuple(const udp_wire::Tuple& tuple) {
    std::cout << tuple.family << ':' << tuple.port << ':' << tuple.scope << ':';
    UdpHex(reinterpret_cast<const char*>(tuple.address.data()), tuple.address.size());
}

void PrintUdpStatus(const char* tag, std::size_t index, const UdpTuplePhaseStatus& status) {
    std::cout << "CNG_UDP_TUPLE_V1_STATUS tag=" << tag << " index=" << index
              << " error=" << status.error << " label_hex=";
    UdpHex(status.label.data(), status.label.size());
    std::cout.put('\n');
}

void PrintUdpReport(const udp_sequence::Report& report, const std::string& nonce,
                    const UdpTupleBackend& backend) {
    std::cout << "CNG_UDP_TUPLE_V1_RUN nonce=" << nonce << '\n';
    std::cout << "CNG_UDP_TUPLE_V1_SEQUENCE primary=" << static_cast<unsigned>(report.primary)
              << " active_attempted=" << report.active_attempted << " active_worker_contained=" << report.active_worker_contained
              << " close_verified=" << report.dynamic_close_verified << " final_observed=" << report.final_absence_attempted
              << " final_absent=" << report.final_absence_verified << " active_elapsed_observed=" << report.active_elapsed_observed
              << " active_to_absence_ms=" << report.active_to_absence_ms << " recovered_attempted=" << report.recovered_attempted
              << " probe_observations_complete=" << report.probe_observation_set_complete << '\n';
    PrintRecoveryEvidence("udp_tuple_initial", report.initial_absence);
    PrintRecoveryEvidence("udp_tuple_final", report.final_absence);
    PrintUdpStatus("preflight", 0, backend.preflight_status);
    for (std::size_t index = 0; index < report.phases.size(); ++index) {
        const auto& phase = report.phases[index];
        const auto& assessment = report.assessments[index];
        PrintUdpStatus("phase", index, backend.phase_status[index]);
        PrintProcessEvidence(index == 0 ? "udp_baseline" : index == 1 ? "udp_active" : "udp_recovered", phase.process);
        std::cout << "CNG_UDP_TUPLE_V1_PHASE index=" << index << " count=" << phase.count
                  << " complete=" << phase.complete << " delivery=" << assessment.delivery_complete
                  << " observation=" << assessment.observation_complete
                  << " close_attempted=" << phase.dynamic_close.attempted << " close_error=" << phase.dynamic_close.error
                  << " abort_attempted=" << phase.transaction_abort.attempted << " abort_error=" << phase.transaction_abort.error << '\n';
        for (std::size_t filter = 0; filter < phase.filter_ids.size(); ++filter) {
            std::cout << "CNG_UDP_TUPLE_V1_FILTER phase=" << index << " slot=" << filter
                      << " id=" << phase.filter_ids[filter] << '\n';
        }
        for (std::size_t position = 0; position < phase.count && position < phase.probes.size(); ++position) {
            const auto& row = phase.probes[position];
            const auto& clean = backend.probe_cleanup[index][position];
            std::cout << "CNG_UDP_TUPLE_V1_PROBE invocation=" << row.invocation << " process_id=" << row.process_id
                      << " process_created=" << row.process_created << " started_filetime=" << row.started_utc
                      << " finished_filetime=" << row.finished_utc << " exit=" << row.exit_code
                      << " output_bytes=" << row.output_size << " complete=" << cng::p0::diagnostic::OutputComplete(row)
                      << " truncated=" << row.output_truncated << " timed_out=" << row.process_timed_out
                      << " primary_error=" << row.primary_error << " cleanup_error=" << row.cleanup_error << " output_hex=";
            UdpHex(row.output.data(), (std::min)(static_cast<std::size_t>(row.output_size), row.output.size()));
            std::cout << '\n' << "CNG_UDP_TUPLE_V1_PROBE_CLEANUP invocation=" << row.invocation
                      << " recorded=" << clean.recorded << " stop_attempted=" << clean.stop_attempted
                      << " final_wait_attempted=" << clean.final_wait_attempted << " process_present=" << clean.process_present
                      << " exit_confirmed=" << clean.exit_confirmed << " terminate_attempted=" << clean.terminate_attempted
                      << " terminate_succeeded=" << clean.terminate_succeeded << " terminate_error=" << clean.terminate_error
                      << " wait_result=" << clean.wait_result << " wait_error=" << clean.wait_error
                      << " job_present=" << clean.job_present << " job_close_attempted=" << clean.job_close_attempted
                      << " job_close_succeeded=" << clean.job_close_succeeded
                      << " job_empty=" << clean.job_empty << " job_close_error=" << clean.job_close_error
                      << " job_stop_error=" << clean.job_stop_error << " job_query_error=" << clean.job_query_error
                      << " primary_label_hex=";
            UdpHex(row.primary_label.data(), row.primary_label.size());
            std::cout.put('\n');
        }
    }
    std::cout.flush();
}

void PrintUdpEndpoint(const char* tag, const UdpTupleEndpointCapture& capture) {
    std::cout << "CNG_UDP_TUPLE_V1_ENDPOINT tag=" << tag << " present=" << capture.present
              << " complete=" << capture.Complete() << " owned=" << capture.OwnedExactly()
              << " verified_live_listener=" << capture.verified_live_listener
              << " no_matching_udp=" << capture.Released() << " listener_pid=" << capture.listener.pid
              << " listener_created=" << capture.listener.created_filetime
              << " started_filetime=" << capture.started_utc << " finished_filetime=" << capture.finished_utc << '\n';
    PrintProcessEvidence(tag, capture.process);
    if (capture.present) std::cout << cng::p0::endpoint_diag::Serialize(capture.snapshot);
}

void PrintUdpReceiver(const udp_receiver::StopReport& stopped, const udp_listener::Snapshot* snapshot,
                      bool complete) {
    const auto& closure = stopped.closure;
    std::cout << "CNG_UDP_TUPLE_V1_RECEIVER_CLOSURE started=" << stopped.process_started
              << " stopped=" << stopped.process_stopped << " forced=" << stopped.forced << " exit=" << stopped.exit_code
              << " held=" << closure.held_delivery_verified << " stable=" << closure.stable_delivery_verified
              << " held_pid=" << closure.held_producer.pid << " held_created=" << closure.held_producer.created_filetime
              << " normal_exit=" << closure.normal_exit_verified << " job_empty=" << closure.job_empty_verified
              << " cleanup=" << closure.cleanup_verified << " complete=" << complete
              << " signal_error=" << stopped.signal_error << " wait_error=" << stopped.wait_error
              << " terminate_error=" << stopped.terminate_error << " job_error=" << stopped.job_error
              << " close_error=" << stopped.close_error << '\n';
    const auto& cleanup = stopped.socket_cleanup;
    for (std::size_t index = 0; index < 3; ++index) {
        const auto& call = index == 2 ? cleanup.winsock_cleanup : cleanup.socket_close[index];
        std::cout << "CNG_UDP_TUPLE_V1_RECEIVER_RESOURCE index=" << index << " attempted=" << call.attempted
                  << " return=" << call.returned << " wsa_error=" << call.wsa_error << '\n';
    }
    if (!snapshot) return;
    std::cout << "CNG_UDP_TUPLE_V1_RECEIVER magic=" << snapshot->magic
              << " version=" << snapshot->version << " bytes=" << snapshot->bytes << " pid=" << snapshot->producer.pid
              << " created=" << snapshot->producer.created_filetime << " start=" << snapshot->window.started_filetime
              << " end=" << snapshot->window.finished_filetime << " count=" << snapshot->count
              << " observed=" << snapshot->observed_count << " sealed=" << snapshot->sealed
              << " started=" << snapshot->producer_started << " ready=" << snapshot->ready_endpoints_verified
              << " finished=" << snapshot->collection_finished << " overflow=" << snapshot->overflow
              << " service_error=" << snapshot->service_error << " nonce_hex=";
    UdpHex(snapshot->run_nonce.data(), snapshot->run_nonce.size());
    std::cout.put('\n');
    for (std::size_t index = 0; index < snapshot->count && index < snapshot->records.size(); ++index) {
        const auto& row = snapshot->records[index];
        std::cout << "CNG_UDP_TUPLE_V1_RECEIVER_ROW index=" << row.sequence
                  << " destination=" << static_cast<unsigned>(row.destination)
                  << " recv_start=" << row.receive.window.started_filetime << " recv_end=" << row.receive.window.finished_filetime
                  << " recv_return=" << row.receive.returned << " recv_wsa=" << row.receive.wsa_error
                  << " peer=";
        PrintUdpTuple(row.peer);
        std::cout << " local=";
        PrintUdpTuple(row.local);
        std::cout << " payload_bytes=" << row.payload_bytes << " payload_hex=";
        UdpHex(row.payload.data(), (std::min)(static_cast<std::size_t>(row.payload_bytes), row.payload.size()));
        std::cout << " ack_attempted=" << row.ack_attempted << " ack_start=" << row.ack.window.started_filetime
                  << " ack_end=" << row.ack.window.finished_filetime << " ack_return=" << row.ack.returned
                  << " ack_wsa=" << row.ack.wsa_error << " ack_destination=";
        PrintUdpTuple(row.ack_destination);
        std::cout << " ack_bytes=" << row.ack_payload_bytes << " ack_hex=";
        UdpHex(row.ack_payload.data(), (std::min)(static_cast<std::size_t>(row.ack_payload_bytes), row.ack_payload.size()));
        std::cout.put('\n');
    }
}

void PrintUdpEvents(const cng::p0::EventWindow& window, const cng::p0::diagnostic::DetailedEventObservation& events) {
    const auto& common = events.common;
    std::cout << "CNG_UDP_TUPLE_V1_ACTIVE_WINDOW valid=" << window.valid
              << " start_filetime=" << window.start << " end_filetime=" << window.end << '\n';
    std::cout << "CNG_UDP_TUPLE_V1_EVENT_OBSERVATION count=" << common.count
              << " complete=" << (common.process.VerifiedDelivery() && events.Complete())
              << " truncated=" << common.truncated << " timed_out=" << common.timed_out
              << " malformed=" << (common.malformed || events.local_malformed)
              << " collection_enabled=" << common.collection_enabled << " keyword_mask=" << common.keyword_mask
              << " options_typed=" << common.options_typed << " options_unchanged=" << common.options_unchanged
              << " window_start=" << common.window_start << " window_end=" << common.window_end << '\n';
    PrintProcessEvidence("udp_tuple_events", common.process);
    std::cout << "CNG_UDP_TUPLE_V1_EVENT_LAYERS ipv4=" << common.layer_v4 << " ipv6=" << common.layer_v6
              << " same_enumeration=1\n";
    std::cout << "CNG_UDP_TUPLE_V1_EVENT_CAPTURE engine_returned=" << common.engine_returned
              << " enum_returned=" << common.enum_returned << " exhausted=" << common.exhausted
              << " common_malformed=" << common.malformed << " local_malformed=" << events.local_malformed << '\n';
    std::cout << "CNG_UDP_TUPLE_V1_EVENT_TARGET_APPID bytes=" << common.target_app_id.size << " hex=";
    PrintEventAppId(common.target_app_id);
    std::cout.put('\n');
    for (std::size_t index = 0; index < common.count && index < common.records.size(); ++index) {
        const auto& row = common.records[index];
        const auto& local = events.local[index];
        std::cout << "CNG_UDP_TUPLE_V1_EVENT_ROW index=" << index << " type=" << row.raw_type
                  << " kind=" << static_cast<unsigned>(row.kind)
                  << " flags=" << row.raw_flags << " fields=" << row.fields << " timestamp=" << row.timestamp
                  << " filter_id=" << row.filter_id << " layer_id=" << row.layer_id << " direction=" << row.direction
                  << " loopback=" << row.loopback << " ip_version=" << static_cast<unsigned>(row.ip_version)
                  << " protocol=" << static_cast<unsigned>(row.protocol) << " remote_port=" << row.remote_port
                  << " remote_v4_raw=" << row.remote_v4 << " remote_v6_hex=";
        UdpHex(reinterpret_cast<const char*>(row.remote_v6.data()), row.remote_v6.size());
        std::cout << " app_id_bytes=" << row.app_id.size << " app_id_hex=";
        PrintEventAppId(row.app_id);
        std::cout << " local_copied=" << local.copied << " local_source_index=" << local.index
                  << " local_flags=" << local.raw_flags << " address_available=" << local.address_present
                  << " port_available=" << local.port_present << " local_port=" << local.local_port
                  << " local_v4_raw=" << local.local_v4 << " local_v6_hex=";
        UdpHex(reinterpret_cast<const char*>(local.local_v6.data()), local.local_v6.size());
        std::cout << " scope_available=" << local.scope_present << " scope_raw=" << local.scope_id << '\n';
    }
    const cng::p0::ApiStatus* statuses[] = {&common.engine_open, &common.app_id_query,
        &common.collection_query, &common.keyword_query, &common.layer_v4_query, &common.layer_v6_query,
        &common.enum_create, &common.enumeration, &common.collection_after_query, &common.keyword_after_query,
        &common.enum_destroy, &common.engine_close};
    const char* names[] = {"open", "app_id", "collection", "keywords", "layer_v4", "layer_v6",
        "enum_create", "enum", "collection_after", "keywords_after", "enum_destroy", "close"};
    for (std::size_t index = 0; index < std::size(statuses); ++index) {
        std::cout << "CNG_UDP_TUPLE_V1_EVENT_API name=" << names[index] << " attempted=" << statuses[index]->attempted
                  << " error=" << statuses[index]->error << '\n';
    }
}
} // namespace
#endif

int wmain(int argc, wchar_t** argv) {
    if (argc == 1) {
        std::cout << "CNG_UDP_TUPLE_DIAGNOSTIC_V1 dry_run=1 cases=12 destinations=127.0.0.1:7898,[::1]:7898 transport=UDP\n";
        return 0;
    }
#if !defined(CNG_ENABLE_LAB_APPLY)
    (void)argv;
    std::cerr << "CNG_UDP_TUPLE_V1_APPLY_DISABLED\n";
    return 2;
#else
    try {
        int code = 0;
        if (wcscmp(argv[1], udp_receiver::kRole) == 0) {
            RequireHyperVGuest();
            RequireNoLiveNetworkAdapters();
            if (udp_receiver::Session::Dispatch(argc, argv, kUdpTupleSettings, code)) return code;
        }
        if (cng::p0::native::Dispatch<UdpTuplePayload>(argc, argv, kUdpTupleSettings, UdpTupleWorker, code))
            return code;
        if (argc != 4 || wcscmp(argv[1], L"--lab-apply") || wcscmp(argv[2], L"--run-nonce")) return 2;
        const std::wstring_view input(argv[3]);
        if (input.size() != udp_wire::kNonceBytes) return 2;
        std::string nonce;
        for (const wchar_t c : input) {
            if (c > 127) return 2;
            nonce.push_back(static_cast<char>(c));
        }
        if (!udp_wire::ValidNonce(nonce)) return 2;
        auto backend = std::make_unique<UdpTupleBackend>(nonce);
        const auto report = udp_sequence::RunThreePhases(*backend, nonce);
        const auto stopped = backend->listeners.Stop();
        PrintUdpReport(*report, nonce, *backend);
        const auto* snapshot = backend->listeners.Evidence();
        const bool receiver_complete = snapshot && udp_listener::Complete(*snapshot, stopped.closure, nonce);
        PrintUdpReceiver(stopped, snapshot, receiver_complete);
        PrintUdpEndpoint("udp_tuple_ready", backend->ready);
        const auto after = std::make_unique<UdpTupleEndpointCapture>(backend->ObserveEndpoint());
        PrintUdpEndpoint("udp_tuple_stopped", *after);
        const auto window = udp_evidence::ActiveWindow(report->phases[1], nonce);
        const auto events = std::make_unique<cng::p0::diagnostic::DetailedEventObservation>(
            backend->ObserveEvents(report->phases[1]));
        PrintUdpEvents(window, *events);
        const auto& pinned_app_id = backend->PinnedTargetAppId();
        std::cout << "CNG_UDP_TUPLE_V1_PREFLIGHT_TARGET_APPID bytes=" << pinned_app_id.size << " hex=";
        PrintEventAppId(pinned_app_id);
        std::cout.put('\n');
        for (std::uint32_t index = 0; index < udp_wire::kPlan.size(); ++index) {
            udp_evidence::ReceiverCase peer;
            if (snapshot) peer = udp_evidence::ObserveReceiverCase(*report, *snapshot, stopped.closure, nonce, index);
            std::cout << "CNG_UDP_TUPLE_V1_RECEIVER_MATCH invocation=" << index << " state="
                      << static_cast<unsigned>(peer.metadata.state) << " candidates=" << peer.metadata.candidate_count
                      << " token_rows=" << peer.metadata.exact_token_count << " stale=" << peer.metadata.stale_count
                      << " tuple_mismatch=" << peer.metadata.tuple_mismatch_count
                      << " unresolved_tuple=" << peer.metadata.unresolved_tuple_count
                      << " row_index=" << peer.metadata.index.value_or(udp_listener::kCapacity)
                      << " probe_send_attempted=" << peer.probe_send_attempted << " probe_ack=" << peer.probe_ack
                      << " request_observed=" << peer.request_observed << " ack_sent=" << peer.metadata.ack_sent
                      << " ack_within_binding=" << peer.metadata.ack_within_binding
                      << " positive_control=" << peer.positive_control_matched << '\n';
            if (!udp_wire::kPlan[index].active_target) continue;
            const auto match = udp_evidence::ObserveWfpCase(report->phases[1], *events, pinned_app_id, nonce, index);
            std::cout << "CNG_UDP_TUPLE_V1_WFP_MATCH invocation=" << index << " state="
                      << static_cast<unsigned>(match.match.code) << " candidates=" << match.match.matches
                      << " incomplete=" << match.incomplete_candidates << " event_index=" << match.match.event_index
                      << " event_scope_available=" << match.event_scope_available << '\n';
        }
        const bool observed = report->probe_observation_set_complete && receiver_complete &&
            after->Released() && events->common.process.VerifiedDelivery() && events->Complete();
        std::cout << "CNG_UDP_TUPLE_V1_NATIVE_RESULT observations_complete=" << observed
                  << " audit_join_performed=0 process_identity_proved=0 scope_attribution_proved=0"
                     " filter_causality_proved=0 hard_deadline_proved=0 production_authorized=0 legacy_oracle_changed=0\n";
        return observed ? 3 : 2;
    } catch (const std::exception& error) {
        std::cerr << "CNG_UDP_TUPLE_V1_ABORT " << error.what() << '\n';
        return 2;
    }
#endif
}
