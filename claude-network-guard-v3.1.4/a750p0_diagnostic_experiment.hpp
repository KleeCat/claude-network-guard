#pragma once
// Independent diagnostic sequencing. The V3 records and legacy oracle are not
// changed or used to accept this versioned protocol. Stored payloads contain
// only fixed arrays and scalars; parsing strings stay local to the observer.
#include "a750p0_matrix.hpp"
#include "a750p0_event_attribution.hpp"
#include "a750p0_probe_diagnostics_v2.hpp"
#include "a750p0_sixkey_recovery.hpp"
#include <cstring>
#include <ostream>
#include <type_traits>

namespace cng::p0::diagnostic {
inline constexpr std::size_t kMaximumProbeOutputBytes=probe_v2::kMaximumOutputBytes;
// Includes the maximum hex payload and bounded metadata/label fields. This is
// per-record admission arithmetic, not the complete experiment log budget.
inline constexpr std::size_t kMaximumRecordTextBytes=kMaximumProbeOutputBytes*2+1024;

struct ProbeRecord {
    std::uint32_t invocation=0,exit_code=0xFFFFFFFFu,output_size=0;
    std::uint32_t process_id=0;
    std::uint64_t process_created=0,started_utc=0,finished_utc=0;
    bool output_truncated=false,output_partial=false,process_timed_out=false;
    std::uint32_t primary_error=0,cleanup_error=0;
    std::array<char,128> primary_label{};
    std::array<char,kMaximumProbeOutputBytes> output{};
};
static_assert(std::is_trivially_copyable_v<ProbeRecord> &&
              std::is_standard_layout_v<ProbeRecord>);

inline bool OutputLengthValid(const ProbeRecord& row) noexcept {
    return row.output_size>0 && row.output_size<=row.output.size();
}
inline bool OutputComplete(const ProbeRecord& row) noexcept {
    return OutputLengthValid(row) && !row.output_truncated && !row.output_partial;
}

struct ProbeVerdict {
    bool matched=false,schema_valid=false,diagnostics_complete=false;
    const char* reason="INVALID_CASE";
    std::uint32_t wsa_error=0;
    probe_v2::Stage failure_stage=probe_v2::Stage::None;
    bool attribution_proved=false;
};

inline constexpr char kObservationMismatchLabel[]="A750P0_OBSERVATION_BEHAVIOR_MISMATCH";
inline bool CompleteBehaviorMismatch(const ProbeVerdict& verdict) noexcept {
    return !verdict.matched && verdict.schema_valid && verdict.diagnostics_complete &&
        verdict.reason && std::strcmp(verdict.reason,"EXPECTED_BEHAVIOR_MISMATCH")==0;
}

inline ProbeVerdict EvaluateProbeRecord(const PlannedCase& planned,
                                       const ProbeRecord& row) noexcept {
    ProbeVerdict verdict;
    if(!ValidCase(planned))return verdict;
    const auto invocation=static_cast<std::size_t>(planned.phase)*10+
        planned.endpoint*2+static_cast<std::size_t>(planned.identity);
    if(row.invocation!=invocation){verdict.reason="INVOCATION_MISMATCH";return verdict;}
    if(!OutputLengthValid(row)){verdict.reason="OUTPUT_LENGTH_INVALID";return verdict;}
    if(!OutputComplete(row)){verdict.reason="OUTPUT_PARTIAL_OR_TRUNCATED";return verdict;}
    try {
        probe_v2::Packet packet;
        if(!probe_v2::Parse(std::string(row.output.data(),row.output_size),packet)) {
            verdict.reason="DIAGNOSTIC_PROTOCOL_INVALID";return verdict;
        }
        verdict.schema_valid=true;
        const auto assessment=probe_v2::Assess(packet);
        verdict.diagnostics_complete=assessment.diagnostics_complete;
        verdict.wsa_error=assessment.wsa_error;
        verdict.failure_stage=assessment.failure_stage;
        const auto identity=planned.identity==Identity::Target?
            probe_v2::Identity::Target:probe_v2::Identity::NonTarget;
        if(packet.identity!=identity || static_cast<std::size_t>(packet.endpoint)!=planned.endpoint) {
            verdict.reason="DIAGNOSTIC_IDENTITY_OR_ENDPOINT_MISMATCH";return verdict;
        }
        if(!row.process_id || !row.process_created || row.started_utc<row.process_created ||
           row.finished_utc<row.started_utc) {
            verdict.reason="PROCESS_IDENTITY_OR_TIME_INVALID";return verdict;
        }
        if(row.process_timed_out){verdict.reason="PROCESS_TIMEOUT";return verdict;}
        if(row.primary_error || row.primary_label[0]) {
            verdict.reason="PROBE_PROCESS_PRIMARY_ERROR";return verdict;
        }
        if(row.cleanup_error){verdict.reason="PROBE_PROCESS_CLEANUP_ERROR";return verdict;}
        if(!assessment.valid || row.exit_code!=static_cast<std::uint32_t>(assessment.ExitCode())) {
            verdict.reason="DIAGNOSTIC_EXIT_MISMATCH";return verdict;
        }
        if(!assessment.diagnostics_complete) {
            verdict.reason="DIAGNOSTIC_CLEANUP_INCOMPLETE";return verdict;
        }
        verdict.matched=planned.expect_success?assessment.TransportSucceeded():
            assessment.ConsistentWithExpectedBlock();
        verdict.reason=verdict.matched?(planned.expect_success?"SUCCESS_CONSISTENT":
            "ACCESS_DENIED_CONSISTENT_BUT_UNATTRIBUTED"):"EXPECTED_BEHAVIOR_MISMATCH";
    } catch(...) {verdict.reason="DIAGNOSTIC_REVIEW_EXCEPTION";}
    return verdict;
}

// Always preserve the bounded bytes, even for a failed/partial record. The
// length and capture flags are independent; clamping an invalid shared length
// never makes the record complete or eligible for a successful verdict.
inline bool WriteProbeRecord(std::ostream& out,std::uint32_t phase,
                             const ProbeRecord& row) {
    const bool length_valid=OutputLengthValid(row);
    const bool complete=phase<3 && OutputComplete(row);
    out << "A750P0_DIAGNOSTIC_V4_PROBE phase=" << phase
        << " invocation=" << row.invocation << " pid=" << row.process_id
        << " creation_filetime=" << row.process_created
        << " started_filetime=" << row.started_utc << " finished_filetime=" << row.finished_utc
        << " exit=" << row.exit_code << " output_bytes=" << row.output_size
        << " output_length_valid=" << (length_valid?1:0) << " output_complete=" << (complete?1:0)
        << " output_truncated=" << (row.output_truncated?1:0) << " output_partial=" << (row.output_partial?1:0)
        << " process_timed_out=" << (row.process_timed_out?1:0)
        << " primary_error=" << row.primary_error << " cleanup_error=" << row.cleanup_error
        << " primary_label_hex=";
    constexpr char digits[]="0123456789ABCDEF";
    for(const char ch:row.primary_label) {
        if(!ch)break;
        const auto value=static_cast<unsigned char>(ch);
        out << digits[value>>4] << digits[value&15];
    }
    out << " output_hex=";
    const std::size_t stored=row.output_size<row.output.size()?row.output_size:row.output.size();
    for(std::size_t i=0;i<stored;++i) {
        const auto value=static_cast<unsigned char>(row.output[i]);
        out << digits[value>>4] << digits[value&15];
    }
    out << '\n';
    return complete && out.good();
}

struct PhaseExecution {
    ProcessEvidence process{};
    Phase phase=Phase::Baseline;
    bool completed=false,process_stopped=false,job_empty=false;
    // Full observation is distinct from strict behavioral completion. Keeping
    // completed false after any mismatch also excludes the legacy correlator.
    bool observations_complete=false;
    bool close_attempted=false,close_completed=false;
    std::uint32_t close_error=0,worker_error=0,supervisor_error=0,cleanup_error=0;
    ApiStatus transaction_abort{};
    std::array<std::uint64_t,4> filter_ids{};
    std::uint32_t count=0;
    std::array<ProbeRecord,10> records{};
    std::array<char,256> primary_label{};
    std::array<char,128> observation_stop_label{};
};
static_assert(std::is_trivially_copyable_v<PhaseExecution> &&
              std::is_standard_layout_v<PhaseExecution>);

// Keep the first behavior mismatch and the subsequent reason observation had
// to stop independently. The latter is bounded and never authorizes progress.
inline bool RetainObservationStop(PhaseExecution& trace,const char* text) noexcept {
    if(std::strncmp(trace.primary_label.data(),kObservationMismatchLabel,trace.primary_label.size())!=0)
        return false;
    if(trace.observation_stop_label[0])return true;
    if(!text || !text[0])text="A750P0_UNSPECIFIED_OBSERVATION_STOP";
    std::size_t i=0;
    for(;i+1<trace.observation_stop_label.size() && text[i];++i)
        trace.observation_stop_label[i]=text[i];
    trace.observation_stop_label[i]='\0';
    return true;
}

inline bool ObservationRowFollowsPrefix(const PhaseExecution& trace,std::size_t index) noexcept {
    if(index>=trace.records.size() || index>=trace.count)return false;
    const auto& row=trace.records[index];
    if(index && row.started_utc<=trace.records[index-1].finished_utc)return false;
    for(std::size_t j=0;j<index;++j)
        if(row.process_id==trace.records[j].process_id &&
           row.process_created==trace.records[j].process_created)return false;
    return true;
}

// An incomplete diagnostic phase may still provide a bounded window for raw
// existing-event reads. Delivery, capture and identity/time checks remain
// mandatory, while protocol/behavior verdicts do not admit or reject this raw
// observation. The complete four-case correlator still uses ActiveEventWindow.
inline EventWindow PartialActiveEventWindow(const PhaseExecution& trace) noexcept {
    EventWindow window;
    if(trace.phase!=Phase::Active || !trace.process.VerifiedDelivery() ||
       !trace.process_stopped || !trace.job_empty || trace.worker_error ||
       trace.supervisor_error || trace.cleanup_error || trace.observation_stop_label[0] ||
       !trace.count || trace.count>trace.records.size())return window;
    for(std::size_t i=0;i<trace.count;++i) {
        const auto& row=trace.records[i];
        if(row.invocation!=10+i || !row.process_id || !row.process_created ||
           row.started_utc<row.process_created || row.finished_utc<row.started_utc ||
           !OutputComplete(row) || row.process_timed_out || row.primary_error ||
           row.primary_label[0] || row.cleanup_error ||
           (i && row.started_utc<=trace.records[i-1].finished_utc))return window;
        for(std::size_t j=0;j<i;++j)
            if(row.process_id==trace.records[j].process_id &&
               row.process_created==trace.records[j].process_created)return window;
    }
    const auto start=trace.records[0].started_utc;
    const auto end=trace.records[trace.count-1].finished_utc;
    if(!start || end<=start || end-start>600000000ULL)return window;
    window.start=start;window.end=end;window.valid=true;
    return window;
}

template<class Observed> PhaseExecution BindPhaseEvidence(Phase expected,
        const Observed& observed,bool expected_exit) noexcept {
    PhaseExecution result;
    result.phase=expected;
    if(observed.payload_stable)result=observed.payload.phase;
    result.process=BindProcessEvidence(observed,
        observed.payload_stable && observed.payload.completed!=0,expected_exit);
    result.process_stopped=observed.worker_exit_observed;
    result.job_empty=observed.job_empty;
    // Keep payload-side errors if already set. Delivery-side errors are also
    // retained independently in process, including when both sides fail.
    if(!result.worker_error)result.worker_error=observed.worker_error;
    if(!result.supervisor_error)result.supervisor_error=observed.supervisor_error;
    if(!result.cleanup_error)result.cleanup_error=observed.cleanup_error;
    if(!result.process.VerifiedDelivery()) {
        result.completed=false;result.observations_complete=false;
    }
    return result;
}
template<class Observed> RecoveryReport BindRecoveryEvidence(const Observed& observed,
        bool expected_exit) noexcept {
    RecoveryReport result;
    if(observed.payload_stable)result=observed.payload.recovery;
    result.process=BindProcessEvidence(observed,
        observed.payload_stable && observed.payload.completed!=0,expected_exit);
    return result;
}

enum class PipelineError : std::uint32_t {
    None,Preflight,InitialAbsence,Baseline,Active,Close,Recovery,Deadline,Recovered,Listener
};
enum CleanupFailure : std::uint32_t {
    NoCleanupFailure=0,WorkerStopUnverified=1,WriterCloseFailed=2,
    RecoveryObservationFailed=4,ActiveCleanupFailed=8
};
enum ObservationSafetyFailure : std::uint32_t {
    NoObservationSafetyFailure=0,ObservationEvidenceRejected=1,ObservationCloseFailed=2,
    ObservationAbsenceFailed=4,ObservationClockUnverified=8,
    ObservationDeadlineExceeded=16,ObservationListenerFailed=32
};
struct ExperimentReport {
    PipelineError primary=PipelineError::None;
    std::uint32_t cleanup_failures=0;
    std::uint32_t observation_safety_failures=0;
    RecoveryReport initial_absence{},final_absence{};
    std::array<PhaseExecution,3> phases{};
    bool active_attempted=false,final_observer_attempted=false;
    bool recovery_admissible=false,active_elapsed_verified=false;
    bool behavior_matrix_matched=false;
    bool attribution_proved=false,listener_identity_proved=false;
    bool hard_deadline_proved=false,production_authorized=false;
    std::uint32_t listener_checks_passed=0;
    std::uint64_t active_to_absence_ms=0;
    void Latch(PipelineError error) noexcept {
        if(primary==PipelineError::None)primary=error;
    }
};
static_assert(std::is_trivially_copyable_v<ExperimentReport> &&
              std::is_standard_layout_v<ExperimentReport>);

inline bool PhaseTraceMatches(const PhaseExecution& trace,Phase expected) noexcept {
    if(static_cast<std::uint32_t>(expected)>=3 || trace.phase!=expected || trace.primary_label[0] ||
       (trace.process.attempted && !trace.process.VerifiedDelivery()) ||
       !trace.completed || !trace.process_stopped || !trace.job_empty ||
       trace.worker_error || trace.supervisor_error || trace.cleanup_error ||
       trace.transaction_abort.attempted || trace.transaction_abort.error ||
       trace.count!=trace.records.size())return false;
    const auto offset=static_cast<std::size_t>(expected)*10;
    if(expected==Phase::Active) {
        for(std::size_t i=0;i<trace.filter_ids.size();++i) {
            if(!trace.filter_ids[i])return false;
            for(std::size_t j=0;j<i;++j)if(trace.filter_ids[i]==trace.filter_ids[j])return false;
        }
    }
    for(std::size_t i=0;i<trace.records.size();++i) {
        const auto& row=trace.records[i];
        if(!EvaluateProbeRecord(kPlan[offset+i],row).matched)return false;
        for(std::size_t j=0;j<i;++j)
            if(row.process_id==trace.records[j].process_id &&
               row.process_created==trace.records[j].process_created)return false;
    }
    return true;
}

// Admission for the separate observation mode. A fully captured behavior
// mismatch may supply further diagnostic observations, but remains a mismatch.
// Never substitute this gate for PhaseTraceMatches or ActiveEventWindow.
inline bool PhaseObservationComplete(const PhaseExecution& trace,Phase expected) noexcept {
    if(static_cast<std::uint32_t>(expected)>=3 || trace.phase!=expected ||
       !trace.observations_complete || trace.observation_stop_label[0] ||
       !trace.process.VerifiedDelivery() ||
       !trace.process_stopped || !trace.job_empty || trace.worker_error ||
       trace.supervisor_error || trace.cleanup_error || trace.close_error ||
       trace.transaction_abort.attempted || trace.transaction_abort.error ||
       trace.count!=trace.records.size())return false;
    if(expected==Phase::Active) {
        for(std::size_t i=0;i<trace.filter_ids.size();++i) {
            if(!trace.filter_ids[i])return false;
            for(std::size_t j=0;j<i;++j)if(trace.filter_ids[i]==trace.filter_ids[j])return false;
        }
    }
    bool all_matched=true;
    const auto offset=static_cast<std::size_t>(expected)*10;
    for(std::size_t i=0;i<trace.records.size();++i) {
        const auto& row=trace.records[i];
        const auto decision=EvaluateProbeRecord(kPlan[offset+i],row);
        if(!decision.matched) {
            if(!CompleteBehaviorMismatch(decision))return false;
            all_matched=false;
        }
        if(!ObservationRowFollowsPrefix(trace,i))return false;
    }
    const auto start=trace.records[0].started_utc;
    const auto end=trace.records.back().finished_utc;
    if(!start || end<=start || end-start>600000000ULL || trace.completed!=all_matched)return false;
    return all_matched?!trace.primary_label[0]:
        std::strncmp(trace.primary_label.data(),kObservationMismatchLabel,trace.primary_label.size())==0;
}

// The backend must return stable partial phase evidence rather than throw it
// away. Regardless of active-phase success, the independent six-key observer
// runs before any recovered probe; no timeout is accepted as a block.
template<class Backend> ExperimentReport RunThreePhases(Backend& api) noexcept {
    ExperimentReport report;
    report.phases[1].phase=Phase::Active;
    report.phases[2].phase=Phase::Recovered;
    try {api.Preflight();}
    catch(...) {report.Latch(PipelineError::Preflight);return report;}
    try {report.initial_absence=api.ObserveRecovery();}
    catch(...) {report.Latch(PipelineError::InitialAbsence);return report;}
    if(!report.initial_absence.AllAbsent()) {
        report.Latch(PipelineError::InitialAbsence);return report;
    }
    try {api.VerifyListeners();++report.listener_checks_passed;}
    catch(...) {report.Latch(PipelineError::Listener);return report;}
    try {report.phases[0]=api.RunPhase(Phase::Baseline);}
    catch(...) {report.Latch(PipelineError::Baseline);return report;}
    if(!PhaseTraceMatches(report.phases[0],Phase::Baseline)) {
        report.Latch(PipelineError::Baseline);return report;
    }
    try {api.VerifyListeners();++report.listener_checks_passed;}
    catch(...) {report.Latch(PipelineError::Listener);return report;}
    report.active_attempted=true;
    try {report.phases[1]=api.RunPhase(Phase::Active);}
    catch(...) {report.Latch(PipelineError::Active);}
    const auto& active=report.phases[1];
    if(!PhaseTraceMatches(active,Phase::Active))report.Latch(PipelineError::Active);
    if(!active.process_stopped || !active.job_empty)report.cleanup_failures|=WorkerStopUnverified;
    if(active.cleanup_error || active.transaction_abort.error)report.cleanup_failures|=ActiveCleanupFailed;
    if(!active.close_attempted || !active.close_completed || active.close_error) {
        report.cleanup_failures|=WriterCloseFailed;report.Latch(PipelineError::Close);
    }
    report.final_observer_attempted=true;
    try {report.final_absence=api.ObserveRecovery();}
    catch(...) {
        report.cleanup_failures|=RecoveryObservationFailed;report.Latch(PipelineError::Recovery);
    }
    if(!report.final_absence.AllAbsent()) {
        report.cleanup_failures|=RecoveryObservationFailed;report.Latch(PipelineError::Recovery);
    }
    try {
        report.active_to_absence_ms=api.ActiveElapsedMs();
        if(report.active_to_absence_ms>=60000)report.Latch(PipelineError::Deadline);
    } catch(...) {report.Latch(PipelineError::Deadline);}
    if(report.primary!=PipelineError::None || report.cleanup_failures)return report;
    try {api.VerifyListeners();++report.listener_checks_passed;}
    catch(...) {report.Latch(PipelineError::Listener);return report;}
    try {report.phases[2]=api.RunPhase(Phase::Recovered);}
    catch(...) {report.Latch(PipelineError::Recovered);return report;}
    if(!PhaseTraceMatches(report.phases[2],Phase::Recovered)) {
        report.Latch(PipelineError::Recovered);return report;
    }
    report.behavior_matrix_matched=true;
    return report;
}

// Explicit diagnostic-only alternative. Baseline still must strictly match.
// Complete Active observations may continue to recovered observations only
// after every independent close/recovery/clock/listener safety gate passes.
// A latched behavior error never authorizes or masks a failed safety gate.
template<class Backend> ExperimentReport RunThreePhaseObservations(Backend& api) noexcept {
    ExperimentReport report;
    report.phases[1].phase=Phase::Active;
    report.phases[2].phase=Phase::Recovered;
    try {api.Preflight();}
    catch(...) {report.Latch(PipelineError::Preflight);return report;}
    try {report.initial_absence=api.ObserveRecovery();}
    catch(...) {report.Latch(PipelineError::InitialAbsence);return report;}
    if(!report.initial_absence.process.VerifiedDelivery() || !report.initial_absence.AllAbsent()) {
        report.Latch(PipelineError::InitialAbsence);return report;
    }
    try {api.VerifyListeners();++report.listener_checks_passed;}
    catch(...) {report.Latch(PipelineError::Listener);return report;}
    try {report.phases[0]=api.RunPhase(Phase::Baseline);}
    catch(...) {report.Latch(PipelineError::Baseline);return report;}
    if(!PhaseObservationComplete(report.phases[0],Phase::Baseline) ||
       !PhaseTraceMatches(report.phases[0],Phase::Baseline)) {
        report.Latch(PipelineError::Baseline);return report;
    }
    try {api.VerifyListeners();++report.listener_checks_passed;}
    catch(...) {report.Latch(PipelineError::Listener);return report;}
    report.active_attempted=true;
    try {report.phases[1]=api.RunPhase(Phase::Active);}
    catch(...) {report.Latch(PipelineError::Active);}
    const auto& active=report.phases[1];
    bool recovery_admissible=PhaseObservationComplete(active,Phase::Active);
    if(!recovery_admissible)report.observation_safety_failures|=ObservationEvidenceRejected;
    const bool active_matched=PhaseTraceMatches(active,Phase::Active);
    if(!active_matched)report.Latch(PipelineError::Active);
    if(!active.process_stopped || !active.job_empty)report.cleanup_failures|=WorkerStopUnverified;
    if(active.cleanup_error || active.transaction_abort.error)report.cleanup_failures|=ActiveCleanupFailed;
    if(!active.close_attempted || !active.close_completed || active.close_error) {
        recovery_admissible=false;
        report.observation_safety_failures|=ObservationCloseFailed;
        report.cleanup_failures|=WriterCloseFailed;report.Latch(PipelineError::Close);
    }
    report.final_observer_attempted=true;
    try {report.final_absence=api.ObserveRecovery();}
    catch(...) {
        recovery_admissible=false;
        report.observation_safety_failures|=ObservationAbsenceFailed;
        report.cleanup_failures|=RecoveryObservationFailed;report.Latch(PipelineError::Recovery);
    }
    if(!report.final_absence.process.VerifiedDelivery() || !report.final_absence.AllAbsent()) {
        recovery_admissible=false;
        report.observation_safety_failures|=ObservationAbsenceFailed;
        report.cleanup_failures|=RecoveryObservationFailed;report.Latch(PipelineError::Recovery);
    }
    try {
        report.active_to_absence_ms=api.ActiveElapsedMs();
        report.active_elapsed_verified=true;
        if(report.active_to_absence_ms>=60000) {
            report.observation_safety_failures|=ObservationDeadlineExceeded;
            recovery_admissible=false;report.Latch(PipelineError::Deadline);
        }
    } catch(...) {
        report.observation_safety_failures|=ObservationClockUnverified;
        recovery_admissible=false;report.Latch(PipelineError::Deadline);
    }
    if(!recovery_admissible || report.cleanup_failures)return report;
    try {api.VerifyListeners();++report.listener_checks_passed;}
    catch(...) {
        report.observation_safety_failures|=ObservationListenerFailed;
        report.Latch(PipelineError::Listener);return report;
    }
    report.recovery_admissible=true;
    try {report.phases[2]=api.RunPhase(Phase::Recovered);}
    catch(...) {report.Latch(PipelineError::Recovered);return report;}
    if(!PhaseObservationComplete(report.phases[2],Phase::Recovered) ||
       !PhaseTraceMatches(report.phases[2],Phase::Recovered)) {
        report.Latch(PipelineError::Recovered);return report;
    }
    report.behavior_matrix_matched=active_matched;
    return report;
}
} // namespace cng::p0::diagnostic
