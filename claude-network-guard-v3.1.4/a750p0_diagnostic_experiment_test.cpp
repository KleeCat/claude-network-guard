// Constructed data only. No Windows, network, endpoint, WFP or process APIs.
#include "a750p0_diagnostic_experiment.hpp"
#include <algorithm>
#include <iostream>
#include <limits>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace {
namespace p0=cng::p0;
namespace diag=cng::p0::diagnostic;
namespace probe=cng::p0::probe_v2;
std::size_t checks=0;
void Check(bool ok,const char* label) {
    ++checks;
    if(!ok)throw std::runtime_error(label);
}
void Set(probe::Packet& packet,probe::Stage stage,std::int32_t result=0,
         std::uint32_t error=0) {
    probe::At(packet,stage)={true,result,error,1};
}
void Time(probe::Packet& packet) {
    packet.elapsed_ms=3;
    for(const auto& stage:packet.stages)packet.elapsed_ms+=stage.elapsed_ms;
}
probe::Packet Packet(std::size_t endpoint,p0::Identity identity) {
    probe::Packet packet;
    packet.endpoint=static_cast<probe::Endpoint>(endpoint);
    packet.identity=identity==p0::Identity::Target?probe::Identity::Target:probe::Identity::NonTarget;
    packet.socket_raw=0xF123;
    const auto& spec=probe::kEndpoints[endpoint];
    Set(packet,probe::Stage::Startup);Set(packet,probe::Stage::Socket);
    if(spec.family==6)Set(packet,probe::Stage::Ipv6Only);
    Set(packet,spec.udp?probe::Stage::ReceiveTimeout:probe::Stage::Nonblocking);
    Set(packet,probe::Stage::Connect);Set(packet,probe::Stage::LocalName);
    Set(packet,probe::Stage::SocketClose);Set(packet,probe::Stage::WinsockCleanup);
    if(spec.udp) {
        Set(packet,probe::Stage::Send,probe::kPingBytes);
        Set(packet,probe::Stage::Receive,probe::kAckBytes);packet.ack_matches=true;
    }
    packet.local_family=spec.family;packet.local_address=spec.address;packet.local_port=52000;
    Time(packet);return packet;
}
probe::Packet Fail(probe::Packet packet,probe::Stage failed,std::uint32_t error) {
    const auto& spec=probe::kEndpoints[static_cast<std::size_t>(packet.endpoint)];
    const std::array<probe::Stage,7> path{{probe::Stage::Startup,probe::Stage::Socket,
        spec.family==6?probe::Stage::Ipv6Only:probe::Stage::None,
        spec.udp?probe::Stage::ReceiveTimeout:probe::Stage::Nonblocking,
        probe::Stage::Connect,spec.udp?probe::Stage::Send:probe::Stage::None,
        spec.udp?probe::Stage::Receive:probe::Stage::None}};
    bool after=false;
    for(const auto stage:path) {
        if(stage==probe::Stage::None)continue;
        if(after)probe::At(packet,stage)={};
        if(stage==failed) {
            Set(packet,stage,stage==probe::Stage::Startup?static_cast<std::int32_t>(error):-1,error);
            after=true;
        }
    }
    packet.ack_matches=false;
    if(failed==probe::Stage::Startup || failed==probe::Stage::Socket) {
        probe::At(packet,probe::Stage::LocalName)={};
        probe::At(packet,probe::Stage::SocketClose)={};
        packet.local_family=packet.local_port=0;packet.local_address="NONE";
        if(failed==probe::Stage::Startup) {
            probe::At(packet,probe::Stage::WinsockCleanup)={};packet.socket_raw=0;
        } else packet.socket_raw=probe::kInvalidSocketBits;
    }
    Time(packet);return packet;
}
void Store(diag::ProbeRecord& record,const probe::Packet& packet) {
    std::string text;
    Check(probe::Format(packet,text),"constructed packet must format");
    Check(text.size()<=record.output.size(),"fixture output capacity");
    record.output.fill(0);std::copy(text.begin(),text.end(),record.output.begin());
    record.output_size=static_cast<std::uint32_t>(text.size());
    record.exit_code=static_cast<std::uint32_t>(probe::Assess(packet).ExitCode());
}
diag::ProbeRecord Record(const p0::PlannedCase& planned) {
    const auto index=static_cast<std::uint32_t>(planned.phase)*10+
        static_cast<std::uint32_t>(planned.endpoint)*2+static_cast<std::uint32_t>(planned.identity);
    auto packet=Packet(planned.endpoint,planned.identity);
    if(!planned.expect_success)packet=Fail(packet,probe::Stage::Connect,10013);
    diag::ProbeRecord record;record.invocation=index;record.process_id=2000+index;
    record.process_created=10000+static_cast<std::uint64_t>(index)*10;
    record.started_utc=record.process_created+1;record.finished_utc=record.started_utc+1;
    Store(record,packet);return record;
}
diag::PhaseExecution Trace(p0::Phase phase) {
    diag::PhaseExecution trace;trace.phase=phase;trace.completed=trace.process_stopped=trace.job_empty=true;
    trace.close_attempted=trace.close_completed=phase==p0::Phase::Active;trace.count=10;
    if(phase==p0::Phase::Active)trace.filter_ids={101,102,103,104};
    const auto offset=static_cast<std::size_t>(phase)*10;
    for(std::size_t i=0;i<trace.records.size();++i)trace.records[i]=Record(p0::kPlan[offset+i]);
    return trace;
}
std::unique_ptr<diag::PhaseExecution> DeliveredActive(std::uint32_t count=3) {
    auto trace=std::make_unique<diag::PhaseExecution>();
    trace->phase=p0::Phase::Active;trace->count=count;
    trace->process_stopped=trace->job_empty=trace->close_attempted=trace->close_completed=true;
    trace->filter_ids={101,102,103,104};trace->primary_label[0]='P';
    auto& process=trace->process;
    process.attempted=process.payload_stable=process.completed=process.worker_stopped=
        process.job_empty=process.expected_exit=true;
    // A failed phase can be delivered successfully by the worker/supervisor.
    process.worker_exit=42;process.supervisor_exit=33;
    for(std::size_t i=0;i<trace->records.size();++i)trace->records[i]=Record(p0::kPlan[10+i]);
    return trace;
}
std::unique_ptr<p0::EventObservation> ExistingObservation(const p0::EventWindow& window) {
    auto observed=std::make_unique<p0::EventObservation>();
    for(auto* status:{&observed->engine_open,&observed->app_id_query,
            &observed->collection_query,&observed->keyword_query,&observed->layer_v4_query,
            &observed->layer_v6_query,&observed->enum_create,&observed->enumeration,
            &observed->collection_after_query,&observed->keyword_after_query,
            &observed->enum_destroy,&observed->engine_close})*status={true,0};
    observed->engine_returned=observed->enum_returned=observed->options_typed=
        observed->options_unchanged=observed->exhausted=true;
    observed->collection_enabled=1;observed->layer_v4=44;observed->layer_v6=45;
    observed->target_app_id.size=1;observed->target_app_id.bytes[0]=1;
    observed->window_start=window.start;observed->window_end=window.end;
    return observed;
}
p0::RecoveryReport Absent() {
    p0::RecoveryReport report;
    report.engine_open=report.snapshot_begin=report.snapshot_end=report.engine_close={true,0};
    report.engine_returned=true;
    for(std::size_t i=0;i<p0::kSixKeys.size();++i)
        report.keys[i]={p0::kSixKeys[i].kind,p0::kSixKeys[i].suffix,p0::ObjectState::Absent,
            {true,p0::kSixKeys[i].not_found},false};
    return report;
}
struct Fake {
    std::vector<int> calls;
    bool throw_preflight=false,throw_initial=false,throw_baseline=false;
    bool throw_active=false,throw_recovery=false,throw_recovered=false,throw_clock=false;
    bool fail_initial=false;
    int listener_checks=0,fail_listener_check=0,reads=0;
    std::array<diag::PhaseExecution,3> phases{{Trace(p0::Phase::Baseline),Trace(p0::Phase::Active),
        Trace(p0::Phase::Recovered)}};
    p0::RecoveryReport recovery=Absent();
    std::uint64_t elapsed=100;
    void Preflight(){calls.push_back(0);if(throw_preflight)throw 1;}
    void VerifyListeners(){calls.push_back(6);++listener_checks;
        if(listener_checks==fail_listener_check)throw 2;}
    p0::RecoveryReport ObserveRecovery(){calls.push_back(1);++reads;
        if((reads==1 && throw_initial) || (reads==2 && throw_recovery))throw 3;
        return reads==1?(fail_initial?p0::RecoveryReport{}:Absent()):recovery;}
    diag::PhaseExecution RunPhase(p0::Phase phase){calls.push_back(2+static_cast<int>(phase));
        if((phase==p0::Phase::Baseline && throw_baseline) ||
           (phase==p0::Phase::Active && throw_active) ||
           (phase==p0::Phase::Recovered && throw_recovered))throw 4;
        return phases[static_cast<std::size_t>(phase)];}
    std::uint64_t ActiveElapsedMs(){calls.push_back(5);if(throw_clock)throw 5;return elapsed;}
};
void Verified(p0::ProcessEvidence& process) {
    process.attempted=process.payload_stable=process.completed=process.worker_stopped=
        process.job_empty=process.expected_exit=true;
    process.worker_exit=process.supervisor_exit=0;
}
struct ObservationFake : Fake {
    bool verify_initial_delivery=true;
    ObservationFake() {
        for(auto& phase:phases) {Verified(phase.process);phase.observations_complete=true;}
        Verified(recovery.process);
    }
    p0::RecoveryReport ObserveRecovery() {
        auto result=Fake::ObserveRecovery();
        if(reads==1 && verify_initial_delivery && !fail_initial)Verified(result.process);
        return result;
    }
};
void ObservationMismatch(diag::PhaseExecution& phase,std::size_t row,const probe::Packet& packet) {
    Store(phase.records[row],packet);phase.completed=false;
    phase.primary_label.fill(0);
    std::copy(std::begin(diag::kObservationMismatchLabel),std::end(diag::kObservationMismatchLabel),
              phase.primary_label.begin());
}
struct ConstructedPayload {
    diag::PhaseExecution phase{};p0::RecoveryReport recovery{};int completed=1;
};
struct ConstructedRun {
    ConstructedPayload payload{};
    bool payload_stable=true,worker_exit_observed=true,job_empty=true;
    std::uint32_t outcome=1,worker_exit=0,supervisor_exit=0;
    std::uint32_t error=0,worker_error=0,supervisor_error=0,cleanup_error=0;
};
bool Called(const Fake& fake,int call) {
    return std::find(fake.calls.begin(),fake.calls.end(),call)!=fake.calls.end();
}
void CheckFalseClaims(const diag::ExperimentReport& report) {
    Check(!report.attribution_proved && !report.listener_identity_proved &&
          !report.hard_deadline_proved && !report.production_authorized,"diagnostic claim boundary");
}
void CheckPartialCannotCorrelate(const diag::PhaseExecution& trace) {
    const auto window=diag::PartialActiveEventWindow(trace);
    auto observed=ExistingObservation(window);
    Check(window.valid && observed->Complete(),"partial raw event observation is independently complete");
    Check(!p0::ActiveEventWindow(trace).valid,"legacy complete window still rejects partial phase");
    const auto correlation=p0::CorrelateBlockedTargetDrops(trace,*observed);
    for(const auto& match:correlation.cases)
        Check(match.code==p0::EventMatchCode::Unavailable && !match.matches &&
              match.event_index==0xFFFFFFFFu,"partial phase cannot enter complete four-case correlator");
    Check(!correlation.metadata_matched && !correlation.process_identity_proved &&
          !correlation.complete_filter_coverage && !correlation.production_authorized,
          "partial event observation adds no correlation or production claim");
}
void CheckPartialActiveWindows() {
    const auto base=DeliveredActive();
    Check(base->process.VerifiedDelivery() && !base->completed,
          "constructed partial phase has verified failed-phase delivery");
    for(std::uint32_t count=1;count<=10;++count) {
        auto trace=std::make_unique<diag::PhaseExecution>(*base);trace->count=count;
        const auto window=diag::PartialActiveEventWindow(*trace);
        Check(window.valid && window.start==trace->records[0].started_utc &&
              window.end==trace->records[count-1].finished_utc,
              "each nonempty bounded prefix retains its exact observation window");
    }
    {
        auto trace=std::make_unique<diag::PhaseExecution>(*base);
        auto& failed=trace->records[2];failed.output.fill(0);failed.output_size=3;
        failed.output[0]='B';failed.output[1]='A';failed.output[2]='D';failed.exit_code=2;
        const auto verdict=diag::EvaluateProbeRecord(p0::kPlan[12],failed);
        Check(!verdict.matched && !verdict.schema_valid &&
              diag::PartialActiveEventWindow(*trace).valid,
              "three-record protocol rejection retains only a raw event window");
        CheckPartialCannotCorrelate(*trace);
    }
    {
        auto trace=std::make_unique<diag::PhaseExecution>(*base);
        Store(trace->records[2],Packet(1,p0::Identity::Target));
        const auto verdict=diag::EvaluateProbeRecord(p0::kPlan[12],trace->records[2]);
        Check(verdict.schema_valid && verdict.diagnostics_complete && !verdict.matched &&
              diag::PartialActiveEventWindow(*trace).valid,
              "behavior mismatch cannot suppress bounded existing-event evidence");
        CheckPartialCannotCorrelate(*trace);
    }
    {
        auto trace=std::make_unique<diag::PhaseExecution>(*base);trace->count=10;
        auto& failed=trace->records[9];failed.output[0]='X';failed.exit_code=2;
        Check(!diag::EvaluateProbeRecord(p0::kPlan[19],failed).schema_valid &&
              diag::PartialActiveEventWindow(*trace).valid,
              "failure in the tenth record retains a raw window without phase completion");
        CheckPartialCannotCorrelate(*trace);
    }
    for(int failure=0;failure<24;++failure) {
        auto trace=std::make_unique<diag::PhaseExecution>(*base);
        switch(failure) {
            case 0:trace->phase=p0::Phase::Baseline;break;
            case 1:trace->phase=p0::Phase::Recovered;break;
            case 2:trace->phase=static_cast<p0::Phase>(3);break;
            case 3:trace->count=0;break;
            case 4:trace->count=11;break;
            case 5:trace->count=(std::numeric_limits<std::uint32_t>::max)();break;
            case 6:trace->process.attempted=false;break;
            case 7:trace->process.payload_stable=false;break;
            case 8:trace->process.completed=false;break;
            case 9:trace->process.worker_stopped=false;break;
            case 10:trace->process.job_empty=false;break;
            case 11:trace->process.expected_exit=false;break;
            case 12:trace->process.error=1;break;
            case 13:trace->process.worker_error=2;break;
            case 14:trace->process.supervisor_error=3;break;
            case 15:trace->process.cleanup_error=4;break;
            case 16:trace->process_stopped=false;break;
            case 17:trace->job_empty=false;break;
            case 18:trace->worker_error=5;break;
            case 19:trace->supervisor_error=6;break;
            case 20:trace->cleanup_error=7;break;
            case 21:trace->records[2].finished_utc=trace->records[0].started_utc+600000001ULL;break;
            case 22:trace->count=1;trace->records[0].finished_utc=trace->records[0].started_utc;break;
            case 23:trace->records[1].started_utc=trace->records[0].finished_utc;break;
        }
        const auto window=diag::PartialActiveEventWindow(*trace);
        Check(!window.valid && !window.start && !window.end,
              "invalid phase delivery/count/order/duration yields no raw window");
    }
    for(std::size_t index=0;index<10;++index)for(int failure=0;failure<13;++failure) {
        auto trace=std::make_unique<diag::PhaseExecution>(*base);trace->count=10;
        auto& row=trace->records[index];
        switch(failure) {
            case 0:row.invocation=29;break;
            case 1:row.process_id=0;break;
            case 2:row.process_created=0;break;
            case 3:row.started_utc=row.process_created-1;break;
            case 4:row.finished_utc=row.started_utc-1;break;
            case 5:row.output_size=0;break;
            case 6:row.output_size=static_cast<std::uint32_t>(row.output.size()+1);break;
            case 7:row.output_truncated=true;break;
            case 8:row.output_partial=true;break;
            case 9:row.process_timed_out=true;break;
            case 10:row.primary_error=5;break;
            case 11:row.primary_label[0]='P';break;
            case 12:row.cleanup_error=6;break;
        }
        Check(!diag::PartialActiveEventWindow(*trace).valid,
              "every observed row requires complete capture and valid process identity/time");
    }
    for(std::size_t index=1;index<10;++index) {
        auto trace=std::make_unique<diag::PhaseExecution>(*base);trace->count=10;
        trace->records[index].process_id=trace->records[0].process_id;
        trace->records[index].process_created=trace->records[0].process_created;
        Check(!diag::PartialActiveEventWindow(*trace).valid,
              "exact PID and creation-time reuse cannot enter the raw window");
        trace->records[index].process_created=base->records[index].process_created;
        Check(diag::PartialActiveEventWindow(*trace).valid,
              "same PID with distinct creation time remains a distinct identity");
        trace->records[index].process_id=base->records[index].process_id;
        trace->records[index].process_created=trace->records[0].process_created;
        Check(diag::PartialActiveEventWindow(*trace).valid,
              "distinct PIDs may share a creation timestamp");
    }
    {
        auto trace=std::make_unique<diag::PhaseExecution>(*base);
        trace->records[2].finished_utc=trace->records[0].started_utc+600000000ULL;
        Check(diag::PartialActiveEventWindow(*trace).valid,"raw event window includes the sixty-second boundary");
        trace->count=1;
        trace->records[0].started_utc=(std::numeric_limits<std::uint64_t>::max)()-1;
        trace->records[0].finished_utc=(std::numeric_limits<std::uint64_t>::max)();
        Check(diag::PartialActiveEventWindow(*trace).valid,"bounded duration arithmetic does not overflow");
        trace->records[0].finished_utc=0;
        Check(!diag::PartialActiveEventWindow(*trace).valid,"wrapped finish time cannot form a raw window");
    }
    {
        auto trace=std::make_unique<diag::PhaseExecution>(*base);trace->count=10;trace->completed=true;
        const auto window=p0::ActiveEventWindow(*trace);auto observed=ExistingObservation(window);
        const auto correlation=p0::CorrelateBlockedTargetDrops(*trace,*observed);
        Check(window.valid && observed->Complete() && !correlation.metadata_matched,
              "legacy complete-window admission remains available for complete phases");
        for(const auto& match:correlation.cases)
            Check(match.code==p0::EventMatchCode::Missing,"complete phase still follows the complete correlator");
    }
}
void CheckCompleteObservations() {
    {
        auto fake=std::make_unique<ObservationFake>();
        const auto report=std::unique_ptr<diag::ExperimentReport>(
            new diag::ExperimentReport(diag::RunThreePhaseObservations(*fake)));
        Check(report->behavior_matrix_matched && report->primary==diag::PipelineError::None &&
              report->recovery_admissible && report->active_elapsed_verified &&
              !report->observation_safety_failures && !report->cleanup_failures &&
              fake->calls==std::vector<int>({0,1,6,2,6,3,1,5,6,4}),
              "strict complete observations follow the same guarded fixed phase sequence");
        for(std::size_t phase=0;phase<3;++phase)
            Check(diag::PhaseObservationComplete(report->phases[phase],static_cast<p0::Phase>(phase)),
                  "each complete observed phase independently satisfies its evidence gate");
        CheckFalseClaims(*report);
    }
    for(int mismatch=0;mismatch<2;++mismatch) {
        auto fake=std::make_unique<ObservationFake>();
        auto& phase=fake->phases[1];
        if(!mismatch)
            ObservationMismatch(phase,4,Fail(Packet(2,p0::Identity::Target),probe::Stage::Receive,10060));
        else ObservationMismatch(phase,2,Packet(1,p0::Identity::Target));
        const auto& planned=p0::kPlan[mismatch?12:14];
        const auto decision=diag::EvaluateProbeRecord(planned,phase.records[mismatch?2:4]);
        Check(diag::CompleteBehaviorMismatch(decision) && !decision.matched,
              "complete timeout and unexpected transport success remain strict mismatches");
        Check(diag::PhaseObservationComplete(phase,p0::Phase::Active) &&
              !diag::PhaseTraceMatches(phase,p0::Phase::Active),
              "behavior mismatch may complete observations without completing the strict phase");
        const auto report=std::unique_ptr<diag::ExperimentReport>(
            new diag::ExperimentReport(diag::RunThreePhaseObservations(*fake)));
        Check(report->primary==diag::PipelineError::Active && !report->behavior_matrix_matched &&
              !report->phases[1].completed && report->phases[1].observations_complete &&
              report->phases[2].count==10 && report->phases[2].completed && Called(*fake,4) &&
              report->recovery_admissible && report->active_elapsed_verified &&
              !report->observation_safety_failures && !report->cleanup_failures,
              "complete Active mismatch permits guarded recovered observations while preserving strict failure");
        CheckPartialCannotCorrelate(report->phases[1]);
        CheckFalseClaims(*report);
    }
    {
        auto fake=std::make_unique<ObservationFake>();
        ObservationMismatch(fake->phases[1],4,Fail(Packet(2,p0::Identity::Target),probe::Stage::Receive,10060));
        const auto report=std::unique_ptr<diag::ExperimentReport>(
            new diag::ExperimentReport(diag::RunThreePhases(*fake)));
        Check(report->primary==diag::PipelineError::Active && !Called(*fake,4) &&
              !report->behavior_matrix_matched,"default strict pipeline still stops after a complete mismatch phase");
    }
    {
        auto fake=std::make_unique<ObservationFake>();
        ObservationMismatch(fake->phases[0],0,Fail(Packet(0,p0::Identity::Target),probe::Stage::Connect,10060));
        Check(diag::PhaseObservationComplete(fake->phases[0],p0::Phase::Baseline),
              "complete baseline mismatch is observable but is not an Active prerequisite");
        const auto report=std::unique_ptr<diag::ExperimentReport>(
            new diag::ExperimentReport(diag::RunThreePhaseObservations(*fake)));
        Check(report->primary==diag::PipelineError::Baseline && !report->active_attempted &&
              !report->final_observer_attempted && !Called(*fake,3) && !Called(*fake,4) &&
              !report->behavior_matrix_matched,"baseline mismatch never installs the Active rules");
    }
    for(int failure=0;failure<18;++failure) {
        auto fake=std::make_unique<ObservationFake>();auto& active=fake->phases[1];
        ObservationMismatch(active,4,Fail(Packet(2,p0::Identity::Target),probe::Stage::Receive,10060));
        std::uint32_t expected_safety=0;
        switch(failure) {
            case 0:active.close_attempted=false;expected_safety=diag::ObservationCloseFailed;break;
            case 1:active.close_completed=false;expected_safety=diag::ObservationCloseFailed;break;
            case 2:active.close_error=5;expected_safety=diag::ObservationCloseFailed;break;
            case 3:fake->throw_recovery=true;expected_safety=diag::ObservationAbsenceFailed;break;
            case 4:fake->recovery.keys[0].state=p0::ObjectState::Present;
                expected_safety=diag::ObservationAbsenceFailed;break;
            case 5:fake->recovery.engine_close.error=6;expected_safety=diag::ObservationAbsenceFailed;break;
            case 6:fake->recovery.process.cleanup_error=7;expected_safety=diag::ObservationAbsenceFailed;break;
            case 7:fake->recovery.process.attempted=false;expected_safety=diag::ObservationAbsenceFailed;break;
            case 8:fake->throw_clock=true;expected_safety=diag::ObservationClockUnverified;break;
            case 9:fake->elapsed=60000;expected_safety=diag::ObservationDeadlineExceeded;break;
            case 10:fake->elapsed=(std::numeric_limits<std::uint64_t>::max)();
                expected_safety=diag::ObservationDeadlineExceeded;break;
            case 11:fake->fail_listener_check=3;expected_safety=diag::ObservationListenerFailed;break;
            case 12:active.process_stopped=false;expected_safety=diag::ObservationEvidenceRejected;break;
            case 13:active.job_empty=false;expected_safety=diag::ObservationEvidenceRejected;break;
            case 14:active.cleanup_error=8;expected_safety=diag::ObservationEvidenceRejected;break;
            case 15:active.transaction_abort={true,0};expected_safety=diag::ObservationEvidenceRejected;break;
            case 16:active.observations_complete=false;expected_safety=diag::ObservationEvidenceRejected;break;
            case 17:active.process.payload_stable=false;expected_safety=diag::ObservationEvidenceRejected;break;
        }
        const auto report=std::unique_ptr<diag::ExperimentReport>(
            new diag::ExperimentReport(diag::RunThreePhaseObservations(*fake)));
        Check(report->primary==diag::PipelineError::Active && report->final_observer_attempted &&
              fake->reads==2 && !report->recovery_admissible && !Called(*fake,4) &&
              !report->behavior_matrix_matched && (report->observation_safety_failures&expected_safety),
              "an earlier behavior error cannot hide or bypass a later independent safety failure");
        Check(report->active_elapsed_verified==(failure!=8),
              "clock observation status remains distinct from the retained zero or late elapsed value");
        CheckFalseClaims(*report);
    }
    for(int failure=0;failure<20;++failure) {
        auto fake=std::make_unique<ObservationFake>();auto& phase=fake->phases[1];
        ObservationMismatch(phase,4,Fail(Packet(2,p0::Identity::Target),probe::Stage::Receive,10060));
        switch(failure) {
            case 0:phase.count=9;break;
            case 1:phase.count=11;break;
            case 2:phase.observations_complete=false;break;
            case 3:phase.completed=true;break;
            case 4:phase.primary_label[0]=0;break;
            case 5:phase.primary_label[0]='X';break;
            case 6:phase.process.expected_exit=false;break;
            case 7:phase.process.error=1;break;
            case 8:phase.worker_error=2;break;
            case 9:phase.supervisor_error=3;break;
            case 10:phase.filter_ids[0]=0;break;
            case 11:phase.filter_ids[1]=phase.filter_ids[0];break;
            case 12:phase.records[1].started_utc=phase.records[0].finished_utc;break;
            case 13:phase.records[1].process_id=phase.records[0].process_id;
                phase.records[1].process_created=phase.records[0].process_created;break;
            case 14:phase.records[9].finished_utc=phase.records[0].started_utc+600000001ULL;break;
            case 15:phase.phase=p0::Phase::Baseline;break;
            case 16:phase.transaction_abort={false,5};break;
            case 17:phase.primary_label.fill('A');break;
            case 18:phase.process.completed=false;break;
            case 19:phase.records[9].invocation=20;break;
        }
        Check(!diag::PhaseObservationComplete(phase,p0::Phase::Active),
              "a fabricated full-observation flag never replaces exact independent phase evidence");
    }
    {
        auto fake=std::make_unique<ObservationFake>();auto& phase=fake->phases[1];
        Check(!diag::ObservationRowFollowsPrefix(phase,10),"prefix validation rejects an out-of-bounds row");
        phase.count=9;
        Check(!diag::ObservationRowFollowsPrefix(phase,9),"prefix validation rejects a row not actually counted");
        phase.count=10;phase.records[9].started_utc=phase.records[8].finished_utc;
        Check(!diag::ObservationRowFollowsPrefix(phase,9),"last-row time overlap stops before observation completion");
        phase.records[9].started_utc=phase.records[9].process_created+1;
        phase.records[9].process_id=phase.records[0].process_id;
        phase.records[9].process_created=phase.records[0].process_created;
        Check(!diag::ObservationRowFollowsPrefix(phase,9),"last-row duplicate exact identity stops before completion");
    }
    for(std::size_t index=0;index<10;++index)for(int failure=0;failure<18;++failure) {
        auto fake=std::make_unique<ObservationFake>();auto& phase=fake->phases[1];auto& row=phase.records[index];
        switch(failure) {
            case 0:row.output_size=0;break;
            case 1:row.output_size=4097;break;
            case 2:row.output_partial=true;break;
            case 3:row.output_truncated=true;break;
            case 4:row.process_timed_out=true;break;
            case 5:row.primary_error=5;break;
            case 6:row.cleanup_error=6;break;
            case 7:row.primary_label[0]='P';break;
            case 8:row.exit_code=99;break;
            case 9:row.process_id=0;break;
            case 10:row.process_created=0;break;
            case 11:row.started_utc=row.process_created-1;break;
            case 12:row.finished_utc=row.started_utc-1;break;
            case 13:row.invocation=30;break;
            case 14:row.output[0]='X';break;
            case 15:Store(row,Packet((p0::kPlan[10+index].endpoint+1)%5,
                p0::kPlan[10+index].identity));break;
            case 16:Store(row,Packet(p0::kPlan[10+index].endpoint,
                p0::kPlan[10+index].identity==p0::Identity::Target?p0::Identity::NonTarget:p0::Identity::Target));break;
            case 17: {
                auto packet=Packet(p0::kPlan[10+index].endpoint,p0::kPlan[10+index].identity);
                Set(packet,probe::Stage::SocketClose,-1,10060);Time(packet);Store(row,packet);break;
            }
        }
        const auto decision=diag::EvaluateProbeRecord(p0::kPlan[10+index],row);
        Check(!decision.matched && !diag::CompleteBehaviorMismatch(decision) &&
              !diag::PhaseObservationComplete(phase,p0::Phase::Active),
              "every invalid row stops observation admission rather than becoming a continuable mismatch");
    }
    {
        auto fake=std::make_unique<ObservationFake>();
        ObservationMismatch(fake->phases[2],4,Fail(Packet(2,p0::Identity::Target),probe::Stage::Receive,10060));
        const auto report=std::unique_ptr<diag::ExperimentReport>(
            new diag::ExperimentReport(diag::RunThreePhaseObservations(*fake)));
        Check(report->primary==diag::PipelineError::Recovered && report->recovery_admissible &&
              report->phases[2].count==10 && report->phases[2].observations_complete &&
              !report->phases[2].completed && !report->behavior_matrix_matched,
              "complete recovered mismatch retains its ten fixed observations and strict failure");
        CheckFalseClaims(*report);
    }
    for(int failure=0;failure<6;++failure) {
        auto fake=std::make_unique<ObservationFake>();
        switch(failure) {
            case 0:fake->throw_preflight=true;break;
            case 1:fake->throw_initial=true;break;
            case 2:fake->fail_initial=true;break;
            case 3:fake->verify_initial_delivery=false;break;
            case 4:fake->throw_baseline=true;break;
            case 5:fake->phases[0].observations_complete=false;break;
        }
        const auto report=std::unique_ptr<diag::ExperimentReport>(
            new diag::ExperimentReport(diag::RunThreePhaseObservations(*fake)));
        Check(!report->active_attempted && !report->final_observer_attempted &&
              !report->behavior_matrix_matched && !Called(*fake,3) && !Called(*fake,4),
              "observation mode preserves all initial and baseline prerequisites");
    }
    {
        auto fake=std::make_unique<ObservationFake>();fake->elapsed=59999;
        const auto report=std::unique_ptr<diag::ExperimentReport>(
            new diag::ExperimentReport(diag::RunThreePhaseObservations(*fake)));
        Check(report->recovery_admissible && report->behavior_matrix_matched &&
              report->active_elapsed_verified && !report->observation_safety_failures,
              "recovery admission keeps the original strict sixty-second boundary");
        auto trace=std::make_unique<diag::PhaseExecution>(fake->phases[1]);
        trace->completed=false;
        Check(!diag::PhaseObservationComplete(*trace,p0::Phase::Active),
              "strictly matching rows cannot fabricate a mismatched completion state");
        Check(!diag::PhaseObservationComplete(*trace,static_cast<p0::Phase>(3)),
              "observation admission rejects an invalid expected phase");
    }
    {
        auto fake=std::make_unique<ObservationFake>();auto& phase=fake->phases[1];
        Check(!diag::RetainObservationStop(phase,"listener_failed") && !phase.observation_stop_label[0],
              "ordinary first errors remain in the existing primary path");
        ObservationMismatch(phase,4,Fail(Packet(2,p0::Identity::Target),probe::Stage::Receive,10060));
        const auto primary=phase.primary_label;
        const std::string stopped="listener_postcheck_failed:"+std::string(200,'X');
        Check(diag::RetainObservationStop(phase,stopped.c_str()) &&
              phase.primary_label==primary && phase.observation_stop_label.back()==0 &&
              std::string(phase.observation_stop_label.data())==stopped.substr(0,127),
              "a later post-check failure is bounded and retained separately from the first mismatch");
        const auto first_stop=phase.observation_stop_label;
        Check(diag::RetainObservationStop(phase,"later_failure") &&
              phase.observation_stop_label==first_stop,"the first independent stop reason is not overwritten");
        Check(!diag::PhaseObservationComplete(phase,p0::Phase::Active) &&
              !diag::PartialActiveEventWindow(phase).valid,
              "a retained safety stop cannot admit complete observations or a partial event window");
        const auto report=std::unique_ptr<diag::ExperimentReport>(
            new diag::ExperimentReport(diag::RunThreePhaseObservations(*fake)));
        Check(!report->recovery_admissible && !Called(*fake,4) &&
              report->primary==diag::PipelineError::Active &&
              (report->observation_safety_failures&diag::ObservationEvidenceRejected),
              "an independent worker stop remains visible and blocks recovered observations");
        phase.observation_stop_label.fill(0);
        Check(diag::RetainObservationStop(phase,nullptr) && phase.observation_stop_label[0],
              "an empty stop description still leaves an explicit failure marker");
    }
}
std::unique_ptr<diag::UdpListenerObservation> UdpEvidence(bool v6=false) {
    auto out=std::make_unique<diag::UdpListenerObservation>();
    out->parent_pid=71;out->parent_created=1000;out->listener_pid=72;out->listener_created=1001;
    out->producer_started=true;out->sealed=true;out->started=1002;out->finished=2000;
    out->receive_attempts=1;out->count=1;
    auto& row=out->records[0];row.endpoint=v6?4:2;row.local_source=1;row.socket_raw=256;
    row.recv_started=1100;row.recv_finished=1110;row.ack_started=1111;row.ack_finished=1120;
    row.recv_result=probe::kPingBytes;row.ack_result=probe::kAckBytes;
    row.peer_parsed=true;row.ping_matches=true;row.ack_attempted=true;
    row.peer_family=v6?6:4;row.peer_port=52000;row.peer_size=v6?28:16;
    row.peer_raw[0]=v6?23:2;row.peer_raw[2]=static_cast<unsigned char>(row.peer_port>>8);
    row.peer_raw[3]=static_cast<unsigned char>(row.peer_port&255);
    row.peer_address[v6?15:0]=v6?1:127;
    if(!v6)row.peer_address[3]=1;
    for(std::size_t i=0;i<(v6?16u:4u);++i)row.peer_raw[(v6?8:4)+i]=row.peer_address[i];
    constexpr char ping[]="CNG_LAB_PING_001";
    row.payload_bytes=static_cast<std::uint32_t>(sizeof(ping)-1);std::memcpy(row.payload.data(),ping,sizeof(ping)-1);
    return out;
}
bool UdpComplete(const diag::UdpListenerObservation& out,bool stable=true) {
    return diag::UdpListenerObservationComplete(out,71,1000,72,1001,stable);
}
void RunUdpListenerChecks() {
    for(bool v6:{false,true}) {
        auto good=UdpEvidence(v6);
        Check(UdpComplete(*good),"complete stable passive UDP evidence accepted");
        Check(!UdpComplete(*good,false),"UDP evidence never accepts unverified delivery");
        for(int failure=0;failure<39;++failure) {
            auto out=std::make_unique<diag::UdpListenerObservation>(*good);auto& row=out->records[0];
            switch(failure) {
                case 0:out->magic=0;break;
                case 1:out->version=2;break;
                case 2:out->bytes--;break;
                case 3:out->capacity++;break;
                case 4:out->parent_pid++;break;
                case 5:out->parent_created++;break;
                case 6:out->listener_pid++;break;
                case 7:out->listener_created++;break;
                case 8:out->producer_started=false;break;
                case 9:out->sealed=false;break;
                case 10:out->started=1000;break;
                case 11:out->finished=out->started-1;break;
                case 12:out->finished=out->started+1800000001ULL;break;
                case 13:out->overflow=true;break;
                case 14:out->dropped_records=1;break;
                case 15:out->count=33;break;
                case 16:out->receive_attempts=0;break;
                case 17:out->would_block=2;break;
                case 18:out->service_error=5;break;
                case 19:out->socket_close_error=6;break;
                case 20:out->winsock_cleanup_error=7;break;
                case 21:row.sequence=1;break;
                case 22:row.endpoint=3;break;
                case 23:row.local_source=0;break;
                case 24:row.socket_raw=~std::uint64_t{0};break;
                case 25:row.recv_started=0;break;
                case 26:row.recv_finished=row.recv_started-1;break;
                case 27:row.recv_result=-1;row.recv_error=10013;break;
                case 28:row.payload_bytes=129;break;
                case 29:row.payload[0]^=1;break;
                case 30:row.peer_parsed=false;break;
                case 31:row.ping_matches=false;break;
                case 32:row.ack_attempted=false;break;
                case 33:row.ack_started=row.recv_finished-1;break;
                case 34:row.ack_finished=row.ack_started-1;break;
                case 35:row.ack_result=-1;row.ack_error=10060;break;
                case 36:row.peer_port=0;break;
                case 37:row.peer_scope=1;break;
                case 38:row.ack_finished=out->finished+1;break;
            }
            Check(!UdpComplete(*out),"bad UDP producer identity, capture, timing or ACK cannot be complete");
        }
        for(int failure=0;failure<10;++failure) {
            auto out=std::make_unique<diag::UdpListenerObservation>(*good);auto& row=out->records[0];
            switch(failure) {
                case 0:row.peer_size=129;break;
                case 1:row.peer_size=-1;break;
                case 2:row.peer_family=v6?4:6;break;
                case 3:row.peer_raw[0]^=1;break;
                case 4:row.peer_raw[1]=1;break;
                case 5:row.peer_raw[2]^=1;break;
                case 6:row.peer_address[v6?15:3]^=1;break;
                case 7:row.peer_raw[v6?23:7]^=1;break;
                case 8:row.recv_error=5;break;
                case 9:row.ack_error=6;break;
            }
            Check(!UdpComplete(*out),"raw sockaddr, decoded tuple and result metadata must agree");
        }
        auto second=std::make_unique<diag::UdpListenerObservation>(*good);
        second->count=2;second->receive_attempts=2;second->records[1]=second->records[0];
        second->records[1].sequence=1;second->records[1].recv_started=1121;
        second->records[1].recv_finished=1122;second->records[1].ack_started=1123;second->records[1].ack_finished=1124;
        Check(UdpComplete(*second),"two ordered datagrams retained without overwriting");
        second->records[1].recv_started=1119;
        Check(!UdpComplete(*second),"overlapping datagram time cannot imply complete log");
        auto idle=std::make_unique<diag::UdpListenerObservation>(*good);
        idle->receive_attempts+=7;idle->would_block=7;
        Check(UdpComplete(*idle),"counted would-block observations need no datagram rows");
        idle->count=0;
        Check(!UdpComplete(*idle),"missing published datagram cannot become a complete zero log");
        std::ostringstream text;diag::WriteUdpListenerObservation(text,*good,true,true);
        Check(text.str().find("complete=1")!=std::string::npos &&
              text.str().find("client_pid_attribution=0")!=std::string::npos &&
              text.str().find("payload_hex=434E475F4C41425F50494E475F303031")!=std::string::npos,
              "UDP raw payload and interpretation limits retained in text");
        auto malformed=std::make_unique<diag::UdpListenerObservation>(*good);
        malformed->count=~std::uint32_t{0};malformed->records[0].peer_size=10000;
        malformed->records[0].payload_bytes=~std::uint32_t{0};
        std::ostringstream bounded;diag::WriteUdpListenerObservation(bounded,*malformed,true,false);
        Check(bounded.str().size()<32768,"malformed shared lengths remain bounded raw output");
    }
    auto full=UdpEvidence();const auto row=full->records[0];full->count=0;full->receive_attempts=0;
    for(std::size_t i=0;i<diag::kUdpListenerCapacity+2;++i) {
        ++full->receive_attempts;diag::AppendUdpListenerRecord(*full,row);
    }
    Check(full->count==diag::kUdpListenerCapacity && full->overflow && full->dropped_records==2 &&
          full->records[0].sequence==0 && full->records.back().sequence==diag::kUdpListenerCapacity-1,
          "append-only UDP log never overwrites oldest evidence on overflow");
    Check(!UdpComplete(*full),"overflowed UDP log never supports complete absence claims");
    auto scope=UdpEvidence(true);scope->records[0].peer_raw[24]=1;
    Check(!UdpComplete(*scope),"raw IPv6 scope must agree with loopback scope zero");
}

void CheckLocalEventTuples() {
    auto trace=DeliveredActive(10);trace->observations_complete=true;trace->completed=false;
    for(const auto endpoint:{2u,4u})
        Store(trace->records[endpoint*2],Fail(Packet(endpoint,p0::Identity::Target),probe::Stage::Receive,10060));
    for(const auto endpoint:{1u,3u}) {
        auto packet=Fail(Packet(endpoint,p0::Identity::Target),probe::Stage::Connect,10013);
        packet.local_address=endpoint==1?"0.0.0.0":"::";packet.local_port=0;
        Store(trace->records[endpoint*2],packet);
    }
    const auto window=diag::PartialActiveEventWindow(*trace);
    auto base=std::make_unique<diag::DetailedEventObservation>();
    base->common=*ExistingObservation(window);base->common.count=2;
    base->common.process={true,true,true,true,true,true,0,0,0,0,0,0,0};
    for(std::size_t i=0;i<2;++i) {
        const std::size_t endpoint=i?4:2;auto& event=base->common.records[i];auto& local=base->local[i];
        event.kind=p0::EventKind::ClassifyDrop;event.raw_type=3;event.raw_flags=0x57F;
        event.fields=p0::kRequiredEventFields;event.direction=0x3901;event.loopback=true;
        event.timestamp=trace->records[endpoint*2].started_utc;
        event.filter_id=trace->filter_ids[i?3:2];event.layer_id=i?45:44;
        event.ip_version=i?6:4;event.protocol=17;event.remote_port=7898;
        if(i)event.remote_v6[15]=1;else event.remote_v4=0x7F000001u;
        event.app_id=base->common.target_app_id;
        local.index=static_cast<std::uint32_t>(i);local.raw_flags=event.raw_flags;
        local.copied=local.address_present=local.port_present=true;local.local_port=52000;
        if(i)local.local_v6[15]=1;else local.local_v4=0x7F000001u;
    }
    const auto correlate=[&](const diag::DetailedEventObservation& evidence) {
        return diag::CorrelateObservedLocalTuples(*trace,evidence);
    };
    auto result=correlate(*base);
    Check(base->Complete() && result.cases[1].code==p0::EventMatchCode::Matched &&
          result.cases[3].code==p0::EventMatchCode::Matched,"exact UDP local and remote tuples correlate independently");
    Check(!result.cases[1].event_scope_available && !result.process_identity_proved &&
          !result.production_authorized,"absent scope and PID are never invented");
    Check(result.cases[0].code==p0::EventMatchCode::Unavailable &&
          result.cases[2].code==p0::EventMatchCode::Unavailable,"TCP wildcard remains incomplete");
    Check(!diag::EvaluateProbeRecord(p0::kPlan[14],trace->records[4]).matched &&
          !p0::CorrelateBlockedTargetDrops(*trace,base->common).metadata_matched,
          "tuple evidence neither accepts timeout nor opens legacy completed-phase gate");
    for(int fault=0;fault<24;++fault) {
        auto changed=std::make_unique<diag::DetailedEventObservation>(*base);
        auto& local=changed->local[0];auto& event=changed->common.records[0];
        switch(fault) {
        case 0:local.copied=false;break;case 1:local.index=1;break;
        case 2:local.raw_flags^=2;break;case 3:local.address_present=false;break;
        case 4:local.port_present=false;break;case 5:changed->local_malformed=true;break;
        case 6:local.local_v4=0x0100007Fu;break;case 7:local.local_port=0x20CB;break;
        case 8:event.filter_id++;break;case 9:event.layer_id++;break;
        case 10:event.timestamp=trace->records[4].started_utc-1;break;
        case 11:event.app_id.bytes[0]++;break;case 12:event.direction=0x3900;break;
        case 13:event.loopback=false;break;case 14:event.remote_port++;break;
        case 15:event.protocol=6;break;case 16:changed->common.options_unchanged=false;break;
        case 17:changed->common.process.attempted=false;break;
        case 18:event.kind=p0::EventKind::ClassifyAllow;break;
        case 19:changed->common.layer_v4=0;break;
        case 20:changed->common.process={};break;case 21:changed->common.process.cleanup_error=1;break;
        case 22:changed->common.process.payload_stable=false;break;
        case 23:changed->common.process.expected_exit=false;break;
        }
        Check(correlate(*changed).cases[1].code!=p0::EventMatchCode::Matched,
              "missing, unbound, swapped or wrong tuple and event evidence cannot match");
    }
    for(const auto flag:{diag::kEventLocalAddressFlag,diag::kEventLocalPortFlag}) {
        auto changed=std::make_unique<diag::DetailedEventObservation>(*base);
        changed->common.records[0].raw_flags&=~flag;changed->local[0].raw_flags&=~flag;
        if(flag==diag::kEventLocalAddressFlag)changed->local[0].address_present=false;
        else changed->local[0].port_present=false;
        Check(changed->Complete() && correlate(*changed).cases[1].code==p0::EventMatchCode::Missing,
              "genuinely absent local field remains a complete observation but no tuple match");
    }
    auto scoped=std::make_unique<diag::DetailedEventObservation>(*base);
    scoped->common.records[1].raw_flags|=diag::kEventScopeFlag;
    scoped->local[1].raw_flags|=diag::kEventScopeFlag;scoped->local[1].scope_present=true;
    Check(correlate(*scoped).cases[3].code==p0::EventMatchCode::Matched &&
          correlate(*scoped).cases[3].event_scope_available,"provided zero scope is explicitly available");
    scoped->local[1].scope_id=1;
    Check(correlate(*scoped).cases[3].code==p0::EventMatchCode::Missing,"provided wrong scope cannot match");
    auto duplicate=std::make_unique<diag::DetailedEventObservation>(*base);
    duplicate->common.count=3;duplicate->common.records[2]=duplicate->common.records[0];
    duplicate->local[2]=duplicate->local[0];duplicate->local[2].index=2;
    result=correlate(*duplicate);
    Check(result.cases[1].code==p0::EventMatchCode::Ambiguous && result.cases[1].matches==2 &&
          result.cases[1].event_index==0xFFFFFFFFu,"duplicate exact tuple events remain ambiguous");
    auto wrong6=std::make_unique<diag::DetailedEventObservation>(*base);wrong6->local[1].local_v6[0]=1;
    Check(correlate(*wrong6).cases[3].code==p0::EventMatchCode::Missing,"IPv6 comparison checks every byte");
    trace->observations_complete=false;
    Check(correlate(*base).cases[1].code==p0::EventMatchCode::Unavailable,"incomplete phase cannot open tuple correlator");
}

void Run() {
    CheckPartialActiveWindows();
    CheckLocalEventTuples();
    CheckCompleteObservations();
    for(const auto& planned:p0::kPlan) {
        const auto record=Record(planned);
        const auto verdict=diag::EvaluateProbeRecord(planned,record);
        Check(verdict.matched && verdict.schema_valid && verdict.diagnostics_complete &&
              !verdict.attribution_proved,"all fixed planned diagnostic rows");
        Check(!p0::EvaluateProbe(planned,record.exit_code,
            std::string(record.output.data(),record.output_size)).matched,
            "independent protocol never enters legacy oracle");
    }
    for(const auto endpoint:{std::size_t{1},std::size_t{2},std::size_t{3},std::size_t{4}}) {
        const auto& planned=p0::kPlan[10+endpoint*2];
        for(const auto error:{10013u,10060u}) {
            auto record=Record(planned);
            Store(record,Fail(Packet(endpoint,p0::Identity::Target),probe::Stage::Connect,error));
            const auto verdict=diag::EvaluateProbeRecord(planned,record);
            Check(verdict.schema_valid && verdict.diagnostics_complete && verdict.wsa_error==error &&
                  verdict.matched==(error==10013),"only access denied matches expected block");
        }
    }
    const auto& udp_block=p0::kPlan[14];
    for(const auto stage:{probe::Stage::Startup,probe::Stage::Socket,probe::Stage::ReceiveTimeout,
                          probe::Stage::Connect,probe::Stage::Send,probe::Stage::Receive}) {
        auto record=Record(udp_block);Store(record,Fail(Packet(2,p0::Identity::Target),stage,10013));
        const auto verdict=diag::EvaluateProbeRecord(udp_block,record);
        const bool transport_stage=stage==probe::Stage::Connect || stage==probe::Stage::Send ||
            stage==probe::Stage::Receive;
        Check(verdict.schema_valid && verdict.matched==transport_stage,
            "startup/socket/option denial is not transport block evidence");
    }
    for(int failure=0;failure<17;++failure) {
        auto record=Record(udp_block);
        switch(failure) {
            case 0:record.output_size=0;break;
            case 1:record.output_size=4097;break;
            case 2:record.output_truncated=true;break;
            case 3:record.output_partial=true;break;
            case 4:record.process_timed_out=true;break;
            case 5:record.primary_error=5;break;
            case 6:record.cleanup_error=6;break;
            case 7:record.primary_label[0]='P';break;
            case 8:record.exit_code=0;break;
            case 9:record.process_id=0;break;
            case 10:record.process_created=0;break;
            case 11:record.started_utc=record.process_created-1;break;
            case 12:record.finished_utc=record.started_utc-1;break;
            case 13:record.invocation=15;break;
            case 14:Store(record,Fail(Packet(2,p0::Identity::NonTarget),probe::Stage::Connect,10013));break;
            case 15:Store(record,Fail(Packet(4,p0::Identity::Target),probe::Stage::Connect,10013));break;
            case 16:record.output[0]='X';break;
        }
        Check(!diag::EvaluateProbeRecord(udp_block,record).matched,"invalid diagnostic row rejected");
    }
    for(const auto stage:{probe::Stage::LocalName,probe::Stage::SocketClose,probe::Stage::WinsockCleanup}) {
        const auto& planned=p0::kPlan[4];auto record=Record(planned);
        auto packet=Packet(2,p0::Identity::Target);Set(packet,stage,-1,10060);
        if(stage==probe::Stage::LocalName) {
            packet.local_family=packet.local_port=0;packet.local_address="NONE";
        }
        Time(packet);Store(record,packet);
        const auto verdict=diag::EvaluateProbeRecord(planned,record);
        Check(record.exit_code==3 && verdict.schema_valid && !verdict.diagnostics_complete && !verdict.matched,
            "successful transport cannot hide failed diagnostic cleanup");
    }
    {
        auto record=Record(udp_block);auto packet=Packet(2,p0::Identity::Target);
        Set(packet,probe::Stage::Send,0);probe::At(packet,probe::Stage::Receive)={};
        packet.ack_matches=false;Time(packet);Store(record,packet);
        Check(!diag::EvaluateProbeRecord(udp_block,record).matched,"short write is never access denial");
        packet=Packet(2,p0::Identity::Target);packet.ack_matches=false;Time(packet);Store(record,packet);
        Check(!diag::EvaluateProbeRecord(udp_block,record).matched,"bad ACK is never access denial");
    }
    for(int example=0;example<7;++example) {
        diag::ProbeRecord record;record.invocation=14;record.process_id=99;
        record.primary_error=1;record.cleanup_error=2;record.primary_label={'P','\r','\n'};
        record.output.fill(static_cast<char>(0xFF));
        const char raw[]={'A','\r','\n','\0',static_cast<char>(0x80)};
        if(example==0){std::copy(std::begin(raw),std::end(raw),record.output.begin());record.output_size=5;}
        if(example==1)record.output_size=4096;
        if(example==2)record.output_size=4097;
        if(example==3)record.output_size=0;
        if(example==4){record.output_size=5;record.output_partial=true;}
        if(example==5){record.output_size=5;record.output_truncated=true;}
        if(example==6)record.output_size=std::numeric_limits<std::uint32_t>::max();
        std::ostringstream out;const bool complete=diag::WriteProbeRecord(out,1,record);
        const auto text=out.str();
        Check(complete==(example==0 || example==1),"capture completeness separate from process outcome");
        Check(text.size()<=diag::kMaximumRecordTextBytes && text.back()=='\n' &&
              std::count(text.begin(),text.end(),'\n')==1,"record text bounded without raw control injection");
        Check(text.find(" primary_label_hex=500D0A ")!=std::string::npos,"primary label raw bytes retained");
        const auto marker=text.find(" output_hex=");Check(marker!=std::string::npos,"hex record marker");
        const auto hex=text.substr(marker+12,text.size()-marker-13);
        const auto stored=std::min<std::size_t>(record.output_size,record.output.size());
        Check(hex.size()==stored*2,"invalid length clamps serialized bytes");
        for(std::size_t i=0;i<stored;++i)
            Check(std::stoul(hex.substr(i*2,2),nullptr,16)==static_cast<unsigned char>(record.output[i]),
                  "hex bytes round trip");
        if(example==0)Check(hex=="410D0A0080","embedded raw bytes retained");
        if(example==4 || example==5)
            Check(text.find(" output_length_valid=1 output_complete=0")!=std::string::npos,
                "partial/truncated capture retains independent length validity");
    }
    {
        auto record=Record(udp_block);std::ostringstream bad;bad.setstate(std::ios::badbit);
        Check(!diag::WriteProbeRecord(bad,1,record),"failed transcript stream cannot report success");
        std::ostringstream invalid_phase;
        Check(!diag::WriteProbeRecord(invalid_phase,3,record),"invalid phase cannot report complete record");
        std::ostringstream boolalpha;boolalpha << std::boolalpha;
        Check(diag::WriteProbeRecord(boolalpha,1,record) &&
              boolalpha.str().find(" output_length_valid=1 output_complete=1")!=std::string::npos,
              "record flags remain canonical despite caller boolalpha");
    }
    {
        diag::ProbeRecord record;
        record.invocation=record.exit_code=record.output_size=record.process_id=
            record.primary_error=record.cleanup_error=std::numeric_limits<std::uint32_t>::max();
        record.process_created=record.started_utc=record.finished_utc=
            std::numeric_limits<std::uint64_t>::max();
        record.output_truncated=record.output_partial=record.process_timed_out=true;
        record.primary_label.fill(static_cast<char>(0xFF));record.output.fill(static_cast<char>(0xFF));
        std::ostringstream out;
        Check(!diag::WriteProbeRecord(out,std::numeric_limits<std::uint32_t>::max(),record) &&
              out.str().size()<=diag::kMaximumRecordTextBytes,"maximum metadata and payload respect text bound");
    }
    for(int failure=0;failure<10;++failure) {
        ConstructedRun observed;observed.payload.phase=Trace(p0::Phase::Active);
        observed.payload.recovery=Absent();bool expected_exit=true;
        switch(failure) {
            case 0:observed.payload.completed=0;break;
            case 1:observed.worker_exit=29;expected_exit=false;break;
            case 2:observed.supervisor_exit=97;expected_exit=false;break;
            case 3:observed.worker_error=123;break;
            case 4:observed.supervisor_error=456;break;
            case 5:observed.cleanup_error=789;break;
            case 6:observed.error=13;break;
            case 7:observed.payload_stable=false;break;
            case 8:observed.worker_exit_observed=false;break;
            case 9:observed.job_empty=false;break;
        }
        const auto phase=diag::BindPhaseEvidence(p0::Phase::Active,observed,expected_exit);
        const auto recovery=diag::BindRecoveryEvidence(observed,expected_exit);
        Check(!diag::PhaseTraceMatches(phase,p0::Phase::Active) && !recovery.AllAbsent(),
            "invalid process delivery cannot pass phase/recovery");
        Check(phase.count==(observed.payload_stable?10u:0u) &&
              recovery.keys[3].query.attempted==observed.payload_stable,"only stable partial payload retained");
        Check(phase.process.worker_exit==observed.worker_exit &&
              phase.process.supervisor_exit==observed.supervisor_exit &&
              phase.process.error==observed.error && phase.process.cleanup_error==observed.cleanup_error,
              "raw delivery errors and exits retained");
    }
    {
        ConstructedRun observed;observed.payload.phase=Trace(p0::Phase::Active);
        observed.payload.phase.count=5;observed.payload.phase.completed=false;
        observed.payload.phase.close_error=5;observed.payload.phase.transaction_abort={true,6};
        observed.payload.phase.primary_label[0]='P';observed.payload.phase.cleanup_error=7;
        observed.payload.phase.worker_error=8;observed.payload.phase.supervisor_error=9;
        observed.cleanup_error=70;observed.worker_error=80;observed.supervisor_error=90;
        auto& row=observed.payload.phase.records[4];
        Store(row,Fail(Packet(2,p0::Identity::Target),probe::Stage::Receive,10060));
        row.primary_error=11;row.cleanup_error=12;
        observed.payload.completed=0;
        const auto phase=diag::BindPhaseEvidence(p0::Phase::Active,observed,false);
        Check(phase.count==5 && phase.close_error==5 && phase.transaction_abort.error==6 &&
              phase.filter_ids[2]==103 && phase.primary_label[0]=='P' && !phase.completed,
              "stable failed phase keeps every observed row and independent close evidence");
        Check(phase.records[4].output==row.output && phase.records[4].primary_error==11 &&
              phase.records[4].cleanup_error==12,"failed probe raw/primary/cleanup preserved");
        Check(phase.cleanup_error==7 && phase.worker_error==8 && phase.supervisor_error==9 &&
              phase.process.cleanup_error==70 && phase.process.worker_error==80 &&
              phase.process.supervisor_error==90,"payload first errors not overwritten by delivery errors");
    }
    {
        ConstructedRun observed;observed.payload.phase=Trace(p0::Phase::Active);observed.payload.recovery=Absent();
        Check(diag::PhaseTraceMatches(diag::BindPhaseEvidence(p0::Phase::Active,observed,true),p0::Phase::Active) &&
              diag::BindRecoveryEvidence(observed,true).AllAbsent(),"valid constructed process delivery");
    }
    {
        Fake fake;const auto report=diag::RunThreePhases(fake);
        Check(report.behavior_matrix_matched && report.primary==diag::PipelineError::None &&
              !report.cleanup_failures && report.listener_checks_passed==3 &&
              fake.calls==std::vector<int>({0,1,6,2,6,3,1,5,6,4}),"complete diagnostic phase sequence");
        CheckFalseClaims(report);
    }
    {
        Fake fake;auto& phase=fake.phases[1];phase.count=5;phase.completed=false;phase.primary_label[0]='U';
        Store(phase.records[4],Fail(Packet(2,p0::Identity::Target),probe::Stage::Receive,10060));
        for(std::size_t i=5;i<phase.records.size();++i)phase.records[i]={};
        const auto report=diag::RunThreePhases(fake);
        Check(report.primary==diag::PipelineError::Active && report.phases[1].count==5 &&
              report.final_observer_attempted && fake.reads==2 && !Called(fake,4) &&
              !report.behavior_matrix_matched,"UDP timeout stops behavior but not independent recovery");
        Check(diag::EvaluateProbeRecord(udp_block,report.phases[1].records[4]).wsa_error==10060 &&
              report.phases[1].records[4].output==phase.records[4].output,"first failed diagnostic row survives");
        CheckFalseClaims(report);
    }
    for(int failure=0;failure<15;++failure) {
        Fake fake;
        switch(failure) {
            case 0:fake.throw_active=true;break;
            case 1:fake.phases[1].close_error=5;break;
            case 2:fake.phases[1].close_attempted=false;break;
            case 3:fake.phases[1].process_stopped=false;break;
            case 4:fake.phases[1].job_empty=false;break;
            case 5:fake.phases[1].worker_error=5;break;
            case 6:fake.phases[1].cleanup_error=6;break;
            case 7:fake.throw_recovery=true;break;
            case 8:fake.recovery.keys[3].state=p0::ObjectState::Present;break;
            case 9:fake.recovery.engine_close.error=7;break;
            case 10:fake.elapsed=60000;break;
            case 11:fake.throw_clock=true;break;
            case 12:fake.phases[1].transaction_abort={true,8};break;
            case 13:fake.phases[1].close_completed=false;break;
            case 14:fake.phases[1].supervisor_error=9;break;
        }
        const auto report=diag::RunThreePhases(fake);
        Check(report.active_attempted && report.final_observer_attempted && fake.reads==2 &&
              !report.behavior_matrix_matched && report.primary!=diag::PipelineError::None && !Called(fake,4),
              "every active failure observes six keys and skips recovered probes");
        CheckFalseClaims(report);
    }
    {
        Fake fake;fake.throw_active=true;fake.recovery.engine_close.error=8;fake.elapsed=60000;
        const auto report=diag::RunThreePhases(fake);
        Check(report.primary==diag::PipelineError::Active &&
              (report.cleanup_failures&diag::WorkerStopUnverified) &&
              (report.cleanup_failures&diag::WriterCloseFailed) &&
              (report.cleanup_failures&diag::RecoveryObservationFailed),
              "first active failure and independent cleanup failures all retained");
    }
    for(int point=1;point<=3;++point) {
        Fake fake;fake.fail_listener_check=point;const auto report=diag::RunThreePhases(fake);
        Check(report.primary==diag::PipelineError::Listener && !report.behavior_matrix_matched &&
              report.listener_checks_passed==static_cast<std::uint32_t>(point-1) &&
              report.active_attempted==(point==3) && report.final_observer_attempted==(point==3) &&
              !Called(fake,4),"listener checks remain independent phase admission gates");
    }
    for(int failure=0;failure<7;++failure) {
        Fake fake;auto& phase=fake.phases[1];
        if(failure==0)phase.filter_ids[0]=0;
        if(failure==1)phase.filter_ids[0]=phase.filter_ids[1];
        if(failure==2)phase.count=9;
        if(failure==3)phase.count=11;
        if(failure==4)phase.phase=p0::Phase::Baseline;
        if(failure==5)phase.records[0].finished_utc=phase.records[0].started_utc-1;
        if(failure==6) {
            phase.records[1].process_id=phase.records[0].process_id;
            phase.records[1].process_created=phase.records[0].process_created;
        }
        const auto report=diag::RunThreePhases(fake);
        Check(report.primary==diag::PipelineError::Active && report.final_observer_attempted &&
              !report.behavior_matrix_matched && !Called(fake,4),"invalid phase trace cannot pass admission");
    }
    for(std::size_t phase=0;phase<3;++phase)for(std::size_t cell=0;cell<10;++cell) {
        Fake fake;fake.phases[phase].records[cell].exit_code=29;
        const auto report=diag::RunThreePhases(fake);
        Check(!report.behavior_matrix_matched && report.primary!=diag::PipelineError::None &&
              fake.reads==(phase==0?1:2),"each actual process exit must match its diagnostic assessment");
    }
    for(int failure=0;failure<6;++failure) {
        Fake fake;
        if(failure==0)fake.throw_preflight=true;
        if(failure==1)fake.throw_initial=true;
        if(failure==2)fake.fail_initial=true;
        if(failure==3)fake.throw_baseline=true;
        if(failure==4)fake.phases[0].records[0].output_partial=true;
        if(failure==5)fake.phases[0].count=0;
        const auto report=diag::RunThreePhases(fake);
        Check(!report.active_attempted && !report.final_observer_attempted &&
              !report.behavior_matrix_matched && !Called(fake,3),"failed prerequisites cannot start active writer");
    }
    {
        Fake fake;fake.throw_recovered=true;const auto report=diag::RunThreePhases(fake);
        Check(report.primary==diag::PipelineError::Recovered && report.final_observer_attempted &&
              !report.behavior_matrix_matched,"recovered exception remains a failed experiment");
        diag::PhaseExecution phase;
        Check(!diag::PhaseTraceMatches(phase,static_cast<p0::Phase>(3)),"invalid phase index rejected");
        auto planned=p0::kPlan[0];planned.endpoint=5;
        Check(!diag::EvaluateProbeRecord(planned,Record(p0::kPlan[0])).matched,"invalid planned endpoint rejected");
        phase=Trace(p0::Phase::Baseline);phase.transaction_abort={false,5};
        Check(!diag::PhaseTraceMatches(phase,p0::Phase::Baseline),"unattempted API status cannot hide an error");
    }
}
} // namespace

int main() {
    try {
        RunUdpListenerChecks();Run();std::cout << "A750P0_DIAGNOSTIC_EXPERIMENT_CONSTRUCTED_CHECKS=" << checks << '\n';
        std::cout << "A750P0_DIAGNOSTIC_EXPERIMENT_REAL_NETWORK_EXECUTED=False\n"
                     "A750P0_DIAGNOSTIC_EXPERIMENT_REAL_WFP_EXECUTED=False\n";
        return 0;
    } catch(const std::exception& error) {
        std::cerr << "DIAGNOSTIC_EXPERIMENT_FAILURE: " << error.what() << '\n';return 1;
    }
}
