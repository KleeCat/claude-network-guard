#pragma once
// Separate twelve-case dual-family explicit TCP tuple experiment. Pure sequencing; no OS APIs.
#include "a750p0_tcp_tuple_probe_v1.hpp"
#include "a750p0_sixkey_recovery.hpp"
#include "a750p0_tcp_tuple_listener_v1.hpp"
#include "a750p0_diagnostic_experiment.hpp"
#include <memory>
#include <type_traits>
namespace cng::p0::tcp_tuple_experiment_v1 {
namespace probe=tcp_tuple_probe_v1;
enum class Phase:std::uint32_t {Baseline,Active,Recovered};
struct Case {Phase phase;probe::Identity identity;probe::Destination destination;bool block;};
inline constexpr std::array<Case,12> kPlan{{
 {Phase::Baseline,probe::Identity::Target,probe::Destination::Tcp4,false},{Phase::Baseline,probe::Identity::NonTarget,probe::Destination::Tcp4,false},{Phase::Baseline,probe::Identity::Target,probe::Destination::Tcp6,false},{Phase::Baseline,probe::Identity::NonTarget,probe::Destination::Tcp6,false},
 {Phase::Active,probe::Identity::Target,probe::Destination::Tcp4,true},{Phase::Active,probe::Identity::NonTarget,probe::Destination::Tcp4,false},{Phase::Active,probe::Identity::Target,probe::Destination::Tcp6,true},{Phase::Active,probe::Identity::NonTarget,probe::Destination::Tcp6,false},
 {Phase::Recovered,probe::Identity::Target,probe::Destination::Tcp4,false},{Phase::Recovered,probe::Identity::NonTarget,probe::Destination::Tcp4,false},{Phase::Recovered,probe::Identity::Target,probe::Destination::Tcp6,false},{Phase::Recovered,probe::Identity::NonTarget,probe::Destination::Tcp6,false}}};
struct FixedRawProbeRecord {
 std::uint32_t invocation=0,process_id=0,exit_code=0xffffffffu,output_size=0;
 std::uint64_t process_created=0,started_utc=0,finished_utc=0;
 bool output_complete=false,output_truncated=false,output_partial=false,process_timed_out=false;
 std::uint32_t primary_error=0,cleanup_error=0;
 std::array<char,128> primary_label{};
 std::array<char,probe::kMaximumOutputBytes> output{};
};
struct PhaseExecution {
 Phase phase=Phase::Baseline;ProcessEvidence process{};
 // completed means all four invocations ended and were delivered. Behavioral
 // success is computed below, never supplied by the native adapter.
 bool completed=false,observations_complete=false,process_stopped=false,job_empty=false;
 bool close_attempted=false,close_completed=false;
 std::uint32_t count=0,close_error=0,worker_error=0,supervisor_error=0,cleanup_error=0;
 std::array<char,128> primary_label{};
 ApiStatus transaction_abort{};std::array<std::uint64_t,4> filter_ids{};
 std::array<FixedRawProbeRecord,4> records{};
};
static_assert(std::is_trivially_copyable_v<FixedRawProbeRecord> && std::is_trivially_copyable_v<PhaseExecution>);
struct PhaseAssessment {bool complete=false,behavior_matched=false;std::uint32_t matches=0;};
inline PhaseAssessment AssessPhase(const PhaseExecution& phase,Phase expected,const std::string& nonce) noexcept {
 PhaseAssessment out;
 if(static_cast<unsigned>(expected)>2 || phase.phase!=expected || !probe::ValidNonce(nonce) || !phase.process.VerifiedDelivery() || !phase.completed || !phase.observations_complete || !phase.process_stopped || !phase.job_empty || phase.worker_error || phase.supervisor_error || phase.cleanup_error || phase.primary_label[0] || phase.transaction_abort.attempted || phase.transaction_abort.error || phase.count!=4)return out;
 if(expected==Phase::Active)for(std::size_t i=0;i<4;++i){if(!phase.filter_ids[i])return out;for(std::size_t j=0;j<i;++j)if(phase.filter_ids[i]==phase.filter_ids[j])return out;}
 else {if(phase.close_attempted||phase.close_completed||phase.close_error)return out;for(auto id:phase.filter_ids)if(id)return out;}
 try {for(std::size_t i=0;i<4;++i){const auto& r=phase.records[i];const auto index=static_cast<std::size_t>(expected)*4+i;const auto& planned=kPlan[index];
  if(r.invocation!=index || !r.process_id || !r.process_created || r.started_utc<r.process_created || r.finished_utc<r.started_utc || r.finished_utc-r.started_utc>600000000 || !r.output_size || r.output_size>r.output.size() || !r.output_complete || r.output_truncated || r.output_partial || r.process_timed_out || r.primary_error || r.cleanup_error || r.primary_label[0])return {};
  if(i && r.started_utc<phase.records[i-1].finished_utc)return {};
  for(std::size_t j=0;j<i;++j)if(r.process_id==phase.records[j].process_id && r.process_created==phase.records[j].process_created)return {};
  probe::Packet packet;if(!probe::Parse(std::string(r.output.data(),r.output_size),packet) || packet.run_nonce!=nonce || packet.invocation!=index || packet.identity!=planned.identity || packet.destination!=planned.destination)return {};
  const auto a=probe::Assess(packet);if(!a.valid || !a.diagnostics_complete || !a.tuple_complete || r.exit_code!=static_cast<std::uint32_t>(a.ExitCode()))return {};
  if(planned.block?a.ConsistentWithExpectedBlock():a.result==probe::Result::Success)++out.matches;
 }}catch(...){return {};}
 out.complete=true;out.behavior_matched=out.matches==4;return out;
}
enum class Error:std::uint32_t {None,InvalidNonce,Preflight,InitialAbsence,Baseline,Active,Close,Recovery,Deadline,Recovered,Listener};
enum Cleanup:std::uint32_t {WorkerUnverified=1,CloseUnverified=2,RecoveryUnverified=4,ActiveCleanup=8};
struct Report {
 Error primary=Error::None;std::uint32_t cleanup_failures=0,listener_checks_passed=0;
 std::array<PhaseExecution,3> phases{};std::array<PhaseAssessment,3> assessments{};
 RecoveryReport initial_absence{},final_absence{};
 bool active_attempted=false,final_observer_attempted=false,active_elapsed_verified=false,recovery_admissible=false,behavior_matrix_matched=false;
 bool process_identity_proved=false,filter_attribution_proved=false,scope_attribution_proved=false,hard_deadline_proved=false,production_authorized=false;
 std::uint64_t active_to_absence_ms=0;
 void Latch(Error e) noexcept {if(primary==Error::None)primary=e;}
};
inline bool VerifiedAbsence(const RecoveryReport& r) noexcept{return r.process.VerifiedDelivery()&&r.AllAbsent();}
inline bool DistinctOrderedPhases(const PhaseExecution& earlier,const PhaseExecution& later) noexcept {
 if(earlier.count!=4||later.count!=4||earlier.records[3].finished_utc>later.records[0].started_utc)return false;
 for(const auto& a:earlier.records)for(const auto& b:later.records)
  if(a.process_id==b.process_id&&a.process_created==b.process_created)return false;
 return true;
}
// Backend: Preflight(), VerifyListeners(), ObserveRecovery(),
// RunPhase(Phase,const string& nonce), ActiveElapsedMs(). All evidence is copied.
template<class Backend>
#if defined(_MSC_VER)
__declspec(noinline)
#endif
std::unique_ptr<Report> RunThreePhases(Backend& api,const std::string& nonce) {
 auto r=std::make_unique<Report>();if(!probe::ValidNonce(nonce)){r->Latch(Error::InvalidNonce);return r;}
 try{api.Preflight();}catch(...){r->Latch(Error::Preflight);return r;}
 try{r->initial_absence=api.ObserveRecovery();}catch(...){r->Latch(Error::InitialAbsence);return r;}
 if(!VerifiedAbsence(r->initial_absence)){r->Latch(Error::InitialAbsence);return r;}
 try{api.VerifyListeners();++r->listener_checks_passed;}catch(...){r->Latch(Error::Listener);return r;}
 try{r->phases[0]=api.RunPhase(Phase::Baseline,nonce);}catch(...){r->Latch(Error::Baseline);return r;}
 r->assessments[0]=AssessPhase(r->phases[0],Phase::Baseline,nonce);if(!r->assessments[0].behavior_matched){r->Latch(Error::Baseline);return r;}
 try{api.VerifyListeners();++r->listener_checks_passed;}catch(...){r->Latch(Error::Listener);return r;}
 r->active_attempted=true;try{r->phases[1]=api.RunPhase(Phase::Active,nonce);}catch(...){r->Latch(Error::Active);}
 auto& active=r->phases[1];r->assessments[1]=AssessPhase(active,Phase::Active,nonce);
 if(r->assessments[1].complete&&!DistinctOrderedPhases(r->phases[0],active))r->assessments[1]={};
 if(!r->assessments[1].behavior_matched)r->Latch(Error::Active);
 if(!active.process_stopped||!active.job_empty||!active.process.VerifiedDelivery())r->cleanup_failures|=WorkerUnverified;
 if(active.cleanup_error||active.transaction_abort.attempted||active.transaction_abort.error)r->cleanup_failures|=ActiveCleanup;
 if(!active.close_attempted||!active.close_completed||active.close_error){r->cleanup_failures|=CloseUnverified;r->Latch(Error::Close);}
 r->final_observer_attempted=true;try{r->final_absence=api.ObserveRecovery();}catch(...){r->Latch(Error::Recovery);r->cleanup_failures|=RecoveryUnverified;}
 if(!VerifiedAbsence(r->final_absence)){r->Latch(Error::Recovery);r->cleanup_failures|=RecoveryUnverified;}
 try{r->active_to_absence_ms=api.ActiveElapsedMs();r->active_elapsed_verified=r->active_to_absence_ms<60000;}catch(...){}
 if(!r->active_elapsed_verified)r->Latch(Error::Deadline);
 r->recovery_admissible=r->assessments[1].complete&&!r->cleanup_failures&&r->active_elapsed_verified;
 if(!r->recovery_admissible)return r;
 try{api.VerifyListeners();++r->listener_checks_passed;}catch(...){r->Latch(Error::Listener);r->recovery_admissible=false;return r;}
 try{r->phases[2]=api.RunPhase(Phase::Recovered,nonce);}catch(...){r->Latch(Error::Recovered);return r;}
 r->assessments[2]=AssessPhase(r->phases[2],Phase::Recovered,nonce);
 if(r->assessments[2].complete&&(!DistinctOrderedPhases(r->phases[0],r->phases[2])||!DistinctOrderedPhases(active,r->phases[2])))r->assessments[2]={};
 if(!r->assessments[2].behavior_matched)r->Latch(Error::Recovered);
 r->behavior_matrix_matched=r->assessments[0].behavior_matched&&r->assessments[1].behavior_matched&&r->assessments[2].behavior_matched;
 return r;
}
} // namespace cng::p0::tcp_tuple_experiment_v1

// Pure conservative evidence joins for this separately named diagnostic.
namespace cng::p0::tcp_tuple_evidence_v1 {
namespace experiment=tcp_tuple_experiment_v1;
namespace probe=tcp_tuple_probe_v1;
namespace listener=tcp_tuple_listener_v1;
enum class MatchCode : std::uint32_t {Unavailable,Missing,Ambiguous,Matched,NotPositiveControl};
inline constexpr std::array<const char*,5> kMatchNames{{"UNAVAILABLE","MISSING","AMBIGUOUS","MATCHED","NOT_POSITIVE_CONTROL"}};
struct CaseMatch {
    std::uint32_t invocation=0,matches=0,evidence_index=0xFFFFFFFFu;
    MatchCode code=MatchCode::Unavailable;
};
struct ListenerDelivery {
    std::uint32_t parent_pid=0,listener_pid=0;
    std::uint64_t parent_created=0,listener_created=0;
    bool held_identity_verified=false,payload_stable=false,process_stopped=false,job_empty=false,expected_exit=false;
    std::uint32_t error=0,cleanup_error=0;
    bool Verified() const noexcept {
        return parent_pid&&listener_pid&&parent_pid!=listener_pid&&parent_created&&listener_created>=parent_created&&
            held_identity_verified&&payload_stable&&process_stopped&&job_empty&&expected_exit&&!error&&!cleanup_error;
    }
};
struct ListenerCorrelation {
    std::array<CaseMatch,12> cases{};
    bool delivery_verified=false,collector_complete=false,probe_report_complete=false;
    bool unexpected_block_invocation_seen=false,all_positive_controls_matched=false;
    bool no_receive_proves_block=false,process_identity_proved=false,hard_deadline_proved=false,production_authorized=false;
};
struct DropCorrelation {
    CaseMatch match{};
    bool probe_complete=false,event_observation_complete=false,app_id_binding_agrees=false,event_scope_available=false;
    bool process_identity_proved=false,filter_attribution_proved=false,hard_deadline_proved=false,production_authorized=false;
};
namespace detail {
inline bool RawPacket(const experiment::FixedRawProbeRecord& r,std::uint32_t invocation,
                      const std::string& nonce,probe::Packet& packet) {
    if(invocation>=experiment::kPlan.size()||r.invocation!=invocation||!r.process_id||!r.process_created||
       r.started_utc<r.process_created||r.finished_utc<r.started_utc||r.finished_utc-r.started_utc>600000000ULL||
       !r.output_size||r.output_size>r.output.size()||!r.output_complete||r.output_truncated||r.output_partial||
       r.process_timed_out||r.primary_error||r.primary_label[0]||r.cleanup_error)return false;
    const auto& planned=experiment::kPlan[invocation];
    if(!probe::Parse(std::string(r.output.data(),r.output_size),packet)||packet.run_nonce!=nonce||
       packet.invocation!=invocation||packet.identity!=planned.identity||packet.destination!=planned.destination)return false;
    const auto assessment=probe::Assess(packet);
    return assessment.valid&&assessment.diagnostics_complete&&assessment.tuple_complete&&
        r.exit_code==static_cast<std::uint32_t>(assessment.ExitCode());
}
inline bool PhaseComplete(const experiment::PhaseExecution& phase,experiment::Phase expected,
                          const std::string& nonce) {
    if(!experiment::AssessPhase(phase,expected,nonce).behavior_matched)return false;
    for(std::size_t i=0;i<phase.records.size();++i) {
        probe::Packet packet;
        if(!RawPacket(phase.records[i],static_cast<std::uint32_t>(expected)*4+static_cast<std::uint32_t>(i),nonce,packet))return false;
    }
    return true;
}
inline bool ReportComplete(const experiment::Report& report,const std::string& nonce) {
    const auto& active=report.phases[1];
    if(!active.close_attempted||!active.close_completed||active.close_error)return false;
    for(std::size_t p=0;p<report.phases.size();++p)
        if(!PhaseComplete(report.phases[p],static_cast<experiment::Phase>(p),nonce))return false;
    return experiment::DistinctOrderedPhases(report.phases[0],report.phases[1])&&
        experiment::DistinctOrderedPhases(report.phases[0],report.phases[2])&&
        experiment::DistinctOrderedPhases(report.phases[1],report.phases[2]);
}
inline bool SameTuple(const listener::Tuple& a,const probe::Tuple& b) noexcept {
    return a.family==b.family&&a.scope==b.scope&&a.port==b.port&&a.address==b.address;
}
inline void Count(CaseMatch& result,std::size_t index) noexcept {
    ++result.matches;result.evidence_index=static_cast<std::uint32_t>(index);
}
inline void Finish(CaseMatch& result) noexcept {
    result.code=result.matches==1?MatchCode::Matched:result.matches?MatchCode::Ambiguous:MatchCode::Missing;
    if(result.matches!=1)result.evidence_index=0xFFFFFFFFu;
}
// A duplicate-invalid collector cannot supply any MATCHED case. Retain its
// ambiguity as a rejection reason without admitting any positive observation.
inline void RetainDuplicateRejections(const listener::Snapshot& snapshot,ListenerCorrelation& out) noexcept {
    if(snapshot.count>snapshot.records.size())return;
    std::array<std::uint32_t,12> counts{};
    std::array<bool,12> flagged{};
    for(std::size_t i=0;i<snapshot.count;++i) {
        const auto& row=snapshot.records[i];
        if(row.invocation>=counts.size())continue;
        ++counts[row.invocation];flagged[row.invocation]=flagged[row.invocation]||row.duplicate;
    }
    for(std::size_t i=0;i<counts.size();++i)
        if(!experiment::kPlan[i].block&&(counts[i]>1||flagged[i]))out.cases[i].code=MatchCode::Ambiguous;
}
} // namespace detail

inline ListenerCorrelation CorrelateListener(const experiment::Report& report,const listener::Snapshot& snapshot,
        const ListenerDelivery& delivery,const std::string& nonce) noexcept {
    ListenerCorrelation out;
    for(std::size_t i=0;i<out.cases.size();++i) {
        out.cases[i].invocation=static_cast<std::uint32_t>(i);
        if(experiment::kPlan[i].block)out.cases[i].code=MatchCode::NotPositiveControl;
    }
    try {
        if(!probe::ValidNonce(nonce)||!delivery.Verified()||snapshot.parent_pid!=delivery.parent_pid||
           snapshot.parent_created!=delivery.parent_created||snapshot.listener_pid!=delivery.listener_pid||
           snapshot.listener_created!=delivery.listener_created||listener::Nonce(snapshot.run_nonce)!=nonce)return out;
        out.delivery_verified=true;
        out.collector_complete=listener::Complete(snapshot);
        if(!out.collector_complete){detail::RetainDuplicateRejections(snapshot,out);return out;}
        out.probe_report_complete=detail::ReportComplete(report,nonce);
        for(const auto& phase:report.phases)for(const auto& raw:phase.records)
            if(raw.process_id==delivery.parent_pid||raw.process_id==delivery.listener_pid||
               raw.process_created<delivery.listener_created)out.probe_report_complete=false;
        if(!out.probe_report_complete)return out;
        for(std::size_t i=0;i<snapshot.count;++i)
            if(experiment::kPlan[snapshot.records[i].invocation].block)out.unexpected_block_invocation_seen=true;
        bool all=!out.unexpected_block_invocation_seen;
        for(std::size_t invocation=0;invocation<out.cases.size();++invocation) {
            if(experiment::kPlan[invocation].block)continue;
            auto& match=out.cases[invocation];
            const auto& raw=report.phases[invocation/4].records[invocation%4];
            probe::Packet packet;
            if(!detail::RawPacket(raw,static_cast<std::uint32_t>(invocation),nonce,packet)||
               probe::Assess(packet).result!=probe::Result::Success){all=false;continue;}
            for(std::size_t i=0;i<snapshot.count;++i) {
                const auto& exchange=snapshot.records[i];
                if(exchange.invocation!=invocation||exchange.endpoint!=static_cast<std::uint32_t>(packet.destination)||
                   exchange.started_filetime<raw.started_utc||exchange.finished_filetime>raw.finished_utc||
                   !detail::SameTuple(exchange.peer,packet.before)||!detail::SameTuple(exchange.peer,packet.after)||
                   !listener::SameTuple(exchange.local,listener::Destination(exchange.endpoint))||
                   !listener::SuccessfulExchange(exchange,nonce))continue;
                detail::Count(match,i);
            }
            detail::Finish(match);all=all&&match.code==MatchCode::Matched;
        }
        out.all_positive_controls_matched=all;
    } catch(...) {
        out.collector_complete=false;out.probe_report_complete=false;out.all_positive_controls_matched=false;
        for(auto& match:out.cases)if(match.code!=MatchCode::NotPositiveControl) {
            match.code=MatchCode::Unavailable;match.matches=0;match.evidence_index=0xFFFFFFFFu;
        }
    }
    return out;
}

// Joins never supply a missing Probe source address from event bytes. The event
// local and remote tuples must independently equal that invocation's bound tuple.
inline DropCorrelation CorrelateTcpDrop(const experiment::PhaseExecution& active,
        const diagnostic::DetailedEventObservation& observed,const std::string& nonce,
        const EventAppId& externally_pinned_target_app_id,std::uint32_t invocation) noexcept {
    DropCorrelation out;out.match.invocation=invocation;
    try {
        if((invocation!=4&&invocation!=6)||!probe::ValidNonce(nonce)||
           !detail::PhaseComplete(active,experiment::Phase::Active,nonce)||
           !active.close_attempted||!active.close_completed||active.close_error)return out;
        const auto& raw=active.records[invocation-4];probe::Packet packet;
        if(!detail::RawPacket(raw,invocation,nonce,packet)||!probe::Assess(packet).ConsistentWithExpectedBlock())return out;
        out.probe_complete=true;
        if(!observed.common.process.VerifiedDelivery()||!observed.Complete())return out;
        const auto start=active.records[0].started_utc,end=active.records[3].finished_utc;
        if(!start||end<start||end-start>600000000ULL||observed.common.window_start!=start||observed.common.window_end!=end)return out;
        out.event_observation_complete=true;
        if(!externally_pinned_target_app_id.Valid()||!SameEventAppId(externally_pinned_target_app_id,observed.common.target_app_id))return out;
        out.app_id_binding_agrees=true;
        const bool v6=invocation==6;const auto filter_index=v6?3u:1u;
        for(std::size_t i=0;i<observed.common.count;++i) {
            const auto& event=observed.common.records[i];const auto& local=observed.local[i];
            if(event.kind!=EventKind::ClassifyDrop||(event.fields&kRequiredEventFields)!=kRequiredEventFields||
               event.timestamp<raw.started_utc||event.timestamp>raw.finished_utc||event.filter_id!=active.filter_ids[filter_index]||
               event.layer_id!=(v6?observed.common.layer_v6:observed.common.layer_v4)||event.direction!=0x3901u||!event.loopback||
               !SameEventAppId(event.app_id,externally_pinned_target_app_id)||event.ip_version!=(v6?6:4)||event.protocol!=6||
               event.remote_port!=probe::Port(packet.destination)||!local.address_present||!local.port_present||
               local.local_port!=packet.before.port||(local.scope_present&&local.scope_id!=packet.before.scope))continue;
            if(v6) {
                if(event.remote_v6!=packet.before.address||local.local_v6!=packet.before.address)continue;
            } else if(event.remote_v4!=0x7F000001u||local.local_v4!=0x7F000001u)continue;
            detail::Count(out.match,i);out.event_scope_available=local.scope_present;
        }
        detail::Finish(out.match);
        if(out.match.code!=MatchCode::Matched)out.event_scope_available=false;
    } catch(...) {out.match={invocation,0,0xFFFFFFFFu,MatchCode::Unavailable};out.event_scope_available=false;}
    return out;
}
// Exact one-line adapter contract. Times come only from the real bounded event
// observer, whose window is pinned to the actual four Active Probe invocations.
inline std::string EventObservationSummary(const diagnostic::DetailedEventObservation& observed) {
    const auto& report=observed.common;std::ostringstream out;
    out<<"A750P0_TCP_TUPLE_DIAGNOSTIC_V1_EVENT_OBSERVATION count="<<report.count
       <<" complete="<<(report.process.VerifiedDelivery()&&observed.Complete())<<" truncated="<<report.truncated
       <<" timed_out="<<report.timed_out<<" malformed="<<(report.malformed||observed.local_malformed)
       <<" collection_enabled="<<report.collection_enabled<<" keyword_mask="<<report.keyword_mask
       <<" options_typed="<<report.options_typed<<" options_unchanged="<<report.options_unchanged
       <<" window_start="<<report.window_start<<" window_end="<<report.window_end<<'\n';
    return out.str();
}
} // namespace cng::p0::tcp_tuple_evidence_v1
