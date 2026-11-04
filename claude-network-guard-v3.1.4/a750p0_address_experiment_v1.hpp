#pragma once
// Separate twelve-case address experiment. Pure sequencing; no OS APIs.
#include "a750p0_address_probe_v1.hpp"
#include "a750p0_sixkey_recovery.hpp"
#include <memory>
#include <type_traits>
namespace cng::p0::address_experiment_v1 {
namespace probe=address_probe_v1;
enum class Phase:std::uint32_t {Baseline,Active,Recovered};
struct Case {Phase phase;probe::Identity identity;probe::Destination destination;bool block;};
inline constexpr std::array<Case,12> kPlan{{
 {Phase::Baseline,probe::Identity::Target,probe::Destination::Proxy,false},{Phase::Baseline,probe::Identity::Target,probe::Destination::Other,false},{Phase::Baseline,probe::Identity::NonTarget,probe::Destination::Proxy,false},{Phase::Baseline,probe::Identity::NonTarget,probe::Destination::Other,false},
 {Phase::Active,probe::Identity::Target,probe::Destination::Proxy,false},{Phase::Active,probe::Identity::Target,probe::Destination::Other,true},{Phase::Active,probe::Identity::NonTarget,probe::Destination::Proxy,false},{Phase::Active,probe::Identity::NonTarget,probe::Destination::Other,false},
 {Phase::Recovered,probe::Identity::Target,probe::Destination::Proxy,false},{Phase::Recovered,probe::Identity::Target,probe::Destination::Other,false},{Phase::Recovered,probe::Identity::NonTarget,probe::Destination::Proxy,false},{Phase::Recovered,probe::Identity::NonTarget,probe::Destination::Other,false}}};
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
 bool process_identity_proved=false,filter_attribution_proved=false,hard_deadline_proved=false,production_authorized=false;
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
} // namespace cng::p0::address_experiment_v1
