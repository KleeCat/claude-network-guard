#pragma once
// Actual parent sequencing shared by V3 and the in-memory backend tests.
#include "a750p0_matrix.hpp"
#include "a750p0_sixkey_recovery.hpp"
#include <ostream>

namespace cng::p0 {
struct ProbeRecord {
    std::uint32_t invocation=0,exit_code=0xFFFFFFFFu,output_size=0;
    std::uint32_t process_id=0;
    std::uint64_t process_created=0,started_utc=0,finished_utc=0;
    std::array<char,1024> output{};
};
// A detached worker has no inherited output stream. Preserve its exact bounded
// bytes in the parent transcript, including CR/LF and malformed control data.
// Do not let an invalid shared length read past the fixed payload or look valid.
inline bool WriteProbeRecord(std::ostream& out, std::uint32_t phase,
                             const ProbeRecord& probe) {
    const bool complete = probe.output_size > 0 && probe.output_size <= probe.output.size();
    out << "A750P0_V3_PROBE phase=" << phase << " invocation=" << probe.invocation
        << " pid=" << probe.process_id << " creation_filetime=" << probe.process_created
        << " started_filetime=" << probe.started_utc << " finished_filetime=" << probe.finished_utc
        << " exit=" << probe.exit_code << " output_bytes=" << probe.output_size
        << " output_complete=" << complete << " output_hex=";
    constexpr char digits[] = "0123456789ABCDEF";
    const std::size_t size = probe.output_size < probe.output.size()
        ? probe.output_size : probe.output.size();
    for (std::size_t i = 0; i < size; ++i) {
        const auto value = static_cast<unsigned char>(probe.output[i]);
        out << digits[value >> 4] << digits[value & 15];
    }
    out << '\n';
    return complete;
}
struct PhaseExecution {
    ProcessEvidence process{};
    Phase phase=Phase::Baseline;
    bool completed=false,process_stopped=false,job_empty=false;
    bool close_attempted=false,close_completed=false;
    std::uint32_t close_error=0,worker_error=0,supervisor_error=0,cleanup_error=0;
    ApiStatus transaction_abort{};
    std::array<std::uint64_t,4> filter_ids{};
    std::uint32_t count=0;
    std::array<ProbeRecord,10> records{};
    std::array<char,256> primary_label{};
};
// Copy only independently stable payloads, including incomplete ones. Never
// turn an abnormal exit into an exception that erases prior API/probe evidence.
template<class Observed> PhaseExecution BindPhaseEvidence(Phase expected,
        const Observed& observed,bool expected_exit) noexcept {
    PhaseExecution result;
    result.phase=expected;
    if(observed.payload_stable) result=observed.payload.phase;
    result.process=BindProcessEvidence(observed,
        observed.payload_stable && observed.payload.completed!=0,expected_exit);
    result.process_stopped=observed.worker_exit_observed;
    result.job_empty=observed.job_empty;
    result.worker_error=observed.worker_error;
    result.supervisor_error=observed.supervisor_error;
    result.cleanup_error=observed.cleanup_error;
    if(!result.process.VerifiedDelivery()) result.completed=false;
    return result;
}
template<class Observed> RecoveryReport BindRecoveryEvidence(const Observed& observed,
        bool expected_exit) noexcept {
    RecoveryReport result;
    if(observed.payload_stable) result=observed.payload.recovery;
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
struct ExperimentReport {
    PipelineError primary=PipelineError::None;
    std::uint32_t cleanup_failures=0;
    RecoveryReport initial_absence{},final_absence{};
    std::array<PhaseExecution,3> phases{};
    bool active_attempted=false,final_observer_attempted=false;
    bool behavior_matrix_matched=false;
    bool attribution_proved=false,listener_identity_proved=false;
    bool hard_deadline_proved=false,production_authorized=false;
    std::uint32_t listener_checks_passed=0;
    std::uint64_t active_to_absence_ms=0;
    void Latch(PipelineError error) noexcept {if(primary==PipelineError::None) primary=error;}
};
inline bool PhaseTraceMatches(const PhaseExecution& trace,Phase expected) noexcept {
    if(static_cast<std::uint32_t>(expected)>=3 || trace.phase!=expected || trace.primary_label[0] ||
       (trace.process.attempted && !trace.process.VerifiedDelivery()) ||
       !trace.completed || !trace.process_stopped || !trace.job_empty ||
       trace.worker_error || trace.supervisor_error || trace.cleanup_error ||
       trace.transaction_abort.attempted || trace.count!=10) return false;
    const auto offset=static_cast<std::size_t>(expected)*10;
    if(offset>=kPlan.size()) return false;
    if(expected==Phase::Active) {
        for(std::size_t i=0;i<trace.filter_ids.size();++i) {
            if(!trace.filter_ids[i]) return false;
            for(std::size_t j=0;j<i;++j) if(trace.filter_ids[i]==trace.filter_ids[j]) return false;
        }
    }
    try {
        for(std::size_t i=0;i<10;++i) {
            const auto& row=trace.records[i];
            if(row.invocation!=offset+i || row.output_size==0 || row.output_size>row.output.size()) return false;
            if(!row.process_id || !row.process_created || row.started_utc<row.process_created ||
               row.finished_utc<row.started_utc) return false;
            for(std::size_t j=0;j<i;++j)
                if(row.process_id==trace.records[j].process_id &&
                   row.process_created==trace.records[j].process_created) return false;
            if(!EvaluateProbe(kPlan[offset+i],row.exit_code,
                    std::string(row.output.data(),row.output_size)).matched) return false;
        }
    } catch(...) {return false;}
    return true;
}
// Backend owns process details. Every attempted active call, including one that
// throws, reaches a separate recovery observation before any recovered probes.
template<class Backend> ExperimentReport RunThreePhases(Backend& api) noexcept {
    ExperimentReport report;
    try {api.Preflight();} catch(...) {report.Latch(PipelineError::Preflight);return report;}
    try {report.initial_absence=api.ObserveRecovery();}
    catch(...) {report.Latch(PipelineError::InitialAbsence);return report;}
    if(!report.initial_absence.AllAbsent()) {report.Latch(PipelineError::InitialAbsence);return report;}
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
    if(!PhaseTraceMatches(active,Phase::Active)) report.Latch(PipelineError::Active);
    if(!active.process_stopped || !active.job_empty) report.cleanup_failures|=WorkerStopUnverified;
    if(active.cleanup_error || active.transaction_abort.error) report.cleanup_failures|=ActiveCleanupFailed;
    if(!active.close_attempted || !active.close_completed || active.close_error) {
        report.cleanup_failures|=WriterCloseFailed;report.Latch(PipelineError::Close);
    }
    report.final_observer_attempted=true;
    try {report.final_absence=api.ObserveRecovery();}
    catch(...) {report.cleanup_failures|=RecoveryObservationFailed;report.Latch(PipelineError::Recovery);}
    if(!report.final_absence.AllAbsent()) {
        report.cleanup_failures|=RecoveryObservationFailed;report.Latch(PipelineError::Recovery);
    }
    try {
        report.active_to_absence_ms=api.ActiveElapsedMs();
        if(report.active_to_absence_ms>=60000) report.Latch(PipelineError::Deadline);
    } catch(...) {report.Latch(PipelineError::Deadline);}
    if(report.primary!=PipelineError::None || report.cleanup_failures) return report;
    try {api.VerifyListeners();++report.listener_checks_passed;}
    catch(...) {report.Latch(PipelineError::Listener);return report;}
    try {report.phases[2]=api.RunPhase(Phase::Recovered);}
    catch(...) {report.Latch(PipelineError::Recovered);return report;}
    if(!PhaseTraceMatches(report.phases[2],Phase::Recovered)) {
        report.Latch(PipelineError::Recovered);return report;
    }
    report.behavior_matrix_matched=true;
    // Consistent process output is not independent filter/listener attribution.
    return report;
}
} // namespace cng::p0
