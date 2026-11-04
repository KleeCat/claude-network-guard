// Fabricated records only. No WFP, Windows, sockets, process creation or clocks.
#include "a750p0_committed_deadline_v1.hpp"
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
namespace fault=cng::p0::committed_deadline_v1;
namespace {
std::size_t checks=0;
void CheckAt(bool ok,int line){++checks;if(!ok)throw std::runtime_error("committed deadline check at line "+std::to_string(line));}
#define Check(value) CheckAt((value),__LINE__)
constexpr std::uint64_t epoch=1000000000;
fault::Moment At(std::uint64_t ms){return {epoch+ms*10000,ms};}
fault::PinnedTree Pins(std::uint32_t first,std::uint64_t when){
 fault::PinnedTree p;p.parent={1,epoch-1};p.supervisor={first,epoch};p.worker={first+1,epoch};
 p.parent_handle_held=p.supervisor_handle_held=p.worker_handle_held=true;
 p.parent_identity_checked=p.supervisor_identity_checked=p.worker_identity_checked=true;
 p.parent_image_pinned=p.image_hash_matched=true;
 p.supervisor_image_matches_pin=p.worker_image_matches_pin=true;
 p.supervisor_created_in_rescue_job=p.worker_created_in_inner_job=p.worker_in_rescue_job=true;
 p.parent_alive_when_pinned=true;p.pinned=At(when);return p;
}
fault::TreeEvidence Tree(std::uint32_t first,std::uint64_t start){
 fault::TreeEvidence t;t.pins=Pins(first,start+1);t.started=At(start);
 t.worker_exited=At(start+4);t.supervisor_exited=At(start+5);
 t.job_empty_observed=At(start+6);t.finished=At(start+7);
 t.parent_alive_at_finish=t.worker_exit_observed=t.supervisor_exit_observed=true;
 t.identities_rechecked_from_held_handles=t.rescue_job_held_until_empty=t.rescue_job_query_succeeded=true;
 t.rescue_active_processes=0;return t;
}
cng::p0::ProcessEvidence Delivered(){
 cng::p0::ProcessEvidence p;p.attempted=p.payload_stable=p.completed=p.worker_stopped=p.job_empty=p.expected_exit=true;
 p.outcome=fault::kCompletedOutcome;p.worker_exit=p.supervisor_exit=0;return p;
}
fault::Observation Observe(std::uint32_t first,std::uint64_t start,bool present=false){
 fault::Observation o;o.keys=fault::kOwnedKeys;o.tree=Tree(first,start);
 o.query_started=At(start+2);o.query_finished=At(start+3);
 auto& r=o.recovery;r.process=Delivered();r.engine_open=r.snapshot_begin=r.snapshot_end=r.engine_close={true,0};
 r.engine_returned=true;
 for(std::size_t i=0;i<r.keys.size();++i){auto& row=r.keys[i];row.kind=cng::p0::kSixKeys[i].kind;row.suffix=cng::p0::kSixKeys[i].suffix;
  row.state=present?cng::p0::ObjectState::Present:cng::p0::ObjectState::Absent;
  row.query={true,present?0:cng::p0::kSixKeys[i].not_found};row.result_returned=present;}
 if(present)o.filter_ids={{101,102,103,104}};
 return o;
}
fault::Evidence Good(){
 fault::Evidence e;e.initial=Observe(11,100);e.midpoint=Observe(31,116,true);e.final=Observe(41,30116);
 auto& i=e.install;i.keys=fault::kOwnedKeys;i.filter_ids=e.midpoint.filter_ids;i.filter_readbacks.fill(true);
 i.dynamic_session=i.transaction_committed=i.provider_readback=i.sublayer_readback=i.activity_ready_published=true;
 i.engine_open=i.transaction_begin=i.transaction_commit={true,0};i.started=At(112);i.readback_finished=At(114);i.published=At(115);
 auto& t=e.fault.tree;t=Tree(21,110);t.worker_exited=At(30112);t.supervisor_exited=At(30113);t.job_empty_observed=At(30114);t.finished=At(30115);
 auto& p=e.fault.process;p=Delivered();p.completed=p.expected_exit=false;p.outcome=fault::kDeadlineOutcome;
 p.worker_exit=fault::kWorkerExit;p.supervisor_exit=fault::kSupervisorDeadlineExit;
 e.budget={110,111,fault::kExecutionMs,fault::kCleanupMs};
 auto& r=e.release;r.attempted=r.gate_compare_exchange_succeeded=true;
 r.worker_alive_from_held_handle=r.supervisor_alive_from_held_handle=r.parent_alive=true;
 r.payload_published_before_release=true;r.release_count=1;
 r.released=At(124);r.worker_acknowledged=At(125);
 auto& stall=e.stall;stall.entered=At(126);stall.context_started_tick=111;stall.context_execution_ms=fault::kExecutionMs;
 stall.requested_sleep_ms=fault::kStallMs;stall.publication_count=1;stall.published=true;return e;
}
void BoundariesFalse(const fault::Assessment& a){
 Check(!a.ordinary_run_succeeded&&!a.process_identity_proved&&!a.pid_attribution_proved&&
  !a.hard_deadline_proved&&!a.persistent_network_fail_closed_proved&&!a.production_authorized);
}
void RejectAt(const fault::Evidence& e,int line){const auto a=fault::Assess(e);if(a.cleanup_sample_accepted)throw std::runtime_error("unexpected accepted at line "+std::to_string(line)+" check "+std::to_string(checks));Check(!a.cleanup_sample_accepted);BoundariesFalse(a);}
#define Reject(value) RejectAt((value),__LINE__)
using Change=std::function<void(fault::Evidence&)>;
void RejectChanges(const std::vector<Change>& changes){for(const auto& change:changes){auto e=Good();change(e);Reject(e);}}
}
int main(){
 const auto good=Good();const auto a=fault::Assess(good);
 Check(a.budget_admissible&&a.stall_observed&&a.release_admissible&&a.deadline_observed&&a.owned_tree_reaped&&a.six_keys_absent&&a.cleanup_sample_accepted);
 Check(!good.fault.process.VerifiedDelivery()&&!good.fault.ordinary_run_succeeded);BoundariesFalse(a);
 Check(fault::ReadyToRelease(good.initial,good.install,good.midpoint,good.fault.tree.pins,good.budget,good.release.released));
 Check(!fault::Assess({}).cleanup_sample_accepted&&!fault::ReadyToRelease({}, {}, {}, {}, {}, {}));
 // Numeric result mapping is fixed to the shared Supervisor Deadline branch.
 Check(fault::kWorkerExit==98&&fault::kDeadlineOutcome==3&&fault::kSupervisorDeadlineExit==33);
 Check(good.initial.recovery.AllAbsent()&&!good.midpoint.recovery.AllAbsent());
 // Exact GUIDs, not suffix-only names; every byte participates in admission.
 for(std::size_t source=0;source<4;++source)for(std::size_t key=0;key<6;++key)for(std::size_t byte=0;byte<16;++byte){
  auto e=good;auto* keys=source==0?&e.initial.keys:source==1?&e.midpoint.keys:source==2?&e.final.keys:&e.install.keys;
  (*keys)[key][byte]^=1;Reject(e);
 }
 for(std::size_t source=0;source<4;++source)for(std::size_t key=1;key<6;++key){
  auto e=good;auto* keys=source==0?&e.initial.keys:source==1?&e.midpoint.keys:source==2?&e.final.keys:&e.install.keys;
  (*keys)[key]=(*keys)[0];Reject(e);
 }
 // Every observer must have six successful, consistent key queries. A useful
 // failed/partial raw snapshot remains data but is not cleanup admission.
 for(std::size_t source=0;source<3;++source)for(std::size_t key=0;key<6;++key){
  for(unsigned defect=0;defect<6;++defect){auto e=good;auto& o=source==0?e.initial:source==1?e.midpoint:e.final;auto& r=o.recovery.keys[key];
   if(defect==0)r.query.attempted=false;
   if(defect==1)r.query.error=5;
   if(defect==2)r.result_returned=!r.result_returned;
   if(defect==3)r.state=cng::p0::ObjectState::QueryFailed;
   if(defect==4)r.kind=r.kind==cng::p0::ObjectKind::Filter?cng::p0::ObjectKind::Provider:cng::p0::ObjectKind::Filter;
   if(defect==5)r.suffix=0xff;
   Reject(e);
  }
 }
 // All statuses of every independent read engine are required, including
 // end/close failures after otherwise successful query data.
 for(std::size_t source=0;source<3;++source){
  for(unsigned field=0;field<4;++field)for(unsigned defect=0;defect<2;++defect){auto e=good;auto& o=source==0?e.initial:source==1?e.midpoint:e.final;
   cng::p0::ApiStatus* statuses[]={&o.recovery.engine_open,&o.recovery.snapshot_begin,&o.recovery.snapshot_end,&o.recovery.engine_close};
   if(defect==0)statuses[field]->attempted=false;else statuses[field]->error=5;Reject(e);
  }
  auto e=good;auto& o=source==0?e.initial:source==1?e.midpoint:e.final;o.recovery.engine_returned=false;Reject(e);
  for(unsigned defect=0;defect<15;++defect){e=good;auto& p=(source==0?e.initial:source==1?e.midpoint:e.final).recovery.process;
   switch(defect){case 0:p.attempted=false;break;case 1:p.payload_stable=false;break;case 2:p.completed=false;break;case 3:p.worker_stopped=false;break;
    case 4:p.job_empty=false;break;case 5:p.expected_exit=false;break;case 6:p.outcome=2;break;case 7:p.worker_exit=98;break;
    case 8:p.supervisor_exit=33;break;case 9:p.error=5;break;case 10:p.worker_error=5;break;case 11:p.supervisor_error=5;break;
    case 12:p.cleanup_error=5;break;case 13:p.outcome=0;break;default:p.worker_exit=259;break;}
   Reject(e);
  }
 }
 // Fixed handles and creation identity are mandatory for all four trees.
 for(std::size_t source=0;source<4;++source)for(unsigned defect=0;defect<22;++defect){
  auto e=good;auto& p=(source==0?e.initial.tree:source==1?e.midpoint.tree:source==2?e.final.tree:e.fault.tree).pins;
  switch(defect){case 0:p.parent.pid=0;break;case 1:p.parent.created_filetime=0;break;case 2:p.supervisor.pid=0;break;case 3:p.supervisor.created_filetime=0;break;
   case 4:p.worker.pid=0;break;case 5:p.worker.created_filetime=0;break;case 6:p.worker=p.supervisor;break;case 7:p.parent_handle_held=false;break;
   case 8:p.supervisor_handle_held=false;break;case 9:p.worker_handle_held=false;break;case 10:p.parent_identity_checked=false;break;
   case 11:p.supervisor_identity_checked=false;break;case 12:p.worker_identity_checked=false;break;case 13:p.parent_image_pinned=false;break;
   case 14:p.image_hash_matched=false;break;case 15:p.supervisor_image_matches_pin=false;break;case 16:p.worker_image_matches_pin=false;break;
   case 17:p.supervisor_created_in_rescue_job=false;break;case 18:p.worker_created_in_inner_job=false;break;case 19:p.worker_in_rescue_job=false;break;
   case 20:p.parent_alive_when_pinned=false;break;default:p.error=5;break;}
  Reject(e);
 }
 for(std::size_t source=0;source<4;++source)for(unsigned defect=0;defect<11;++defect){
  auto e=good;auto& t=source==0?e.initial.tree:source==1?e.midpoint.tree:source==2?e.final.tree:e.fault.tree;
  switch(defect){case 0:t.parent_alive_at_finish=false;break;case 1:t.worker_exit_observed=false;break;case 2:t.supervisor_exit_observed=false;break;
   case 3:t.identities_rechecked_from_held_handles=false;break;case 4:t.rescue_job_held_until_empty=false;break;case 5:t.rescue_job_query_succeeded=false;break;
   case 6:t.rescue_active_processes=1;break;case 7:t.error=5;break;case 8:t.emergency_cleanup=true;break;case 9:t.job_closed_before_empty=true;break;
   default:t.pins.worker.created_filetime=t.pins.pinned.utc_filetime+1;break;}
  Reject(e);
 }
 for(unsigned source=0;source<4;++source){
  auto e=good;auto& p=(source==0?e.initial.tree:source==1?e.midpoint.tree:source==2?e.final.tree:e.fault.tree).pins;
  p.parent.created_filetime=p.supervisor.created_filetime+1;Reject(e);
  e=good;auto& changed=(source==0?e.initial.tree:source==1?e.midpoint.tree:source==2?e.final.tree:e.fault.tree).pins;
  changed.supervisor.created_filetime=changed.worker.created_filetime+1;Reject(e);
 }
 // A reused numerical PID with a different held creation identity is a new
 // process, while equal PID+creation pairs above are rejected as reused evidence.
 auto reused_pid=good;reused_pid.final.tree.pins.worker.pid=reused_pid.initial.tree.pins.worker.pid;
 ++reused_pid.final.tree.pins.worker.created_filetime;Check(fault::Assess(reused_pid).cleanup_sample_accepted);
 // Distinct process identities bind independence across initial, midpoint,
 // final and fault runs. Merely changing an observer label cannot suffice.
 for(unsigned first=0;first<4;++first)for(unsigned second=first+1;second<4;++second)for(unsigned pair=0;pair<4;++pair){
  auto e=good;fault::PinnedTree* trees[]={&e.initial.tree.pins,&e.midpoint.tree.pins,&e.final.tree.pins,&e.fault.tree.pins};
  auto& dst=pair<2?trees[second]->worker:trees[second]->supervisor;
  dst=pair%2==0?trees[first]->worker:trees[first]->supervisor;Reject(e);
 }
 for(unsigned source=0;source<3;++source){auto e=good;auto& parent=(source==0?e.initial.tree:source==1?e.midpoint.tree:e.final.tree).pins.parent;
  parent.pid=99;Reject(e);e=good;auto& changed=(source==0?e.initial.tree:source==1?e.midpoint.tree:e.final.tree).pins.parent;
  ++changed.created_filetime;Reject(e);
 }
 for(unsigned field=0;field<4;++field){
  auto e=good;e.install.filter_ids[field]=0;Reject(e);e=good;e.midpoint.filter_ids[field]=0;Reject(e);
  e=good;e.install.filter_ids[field]=e.install.filter_ids[(field+1)%4];Reject(e);
  e=good;e.midpoint.filter_ids[field]+=100;Reject(e);
  e=good;e.install.filter_readbacks[field]=false;Reject(e);
  e=good;e.initial.filter_ids[field]=1;Reject(e);e=good;e.final.filter_ids[field]=1;Reject(e);
 }
 RejectChanges({
  [](auto& e){e.install.dynamic_session=false;},[](auto& e){e.install.transaction_committed=false;},
  [](auto& e){e.install.provider_readback=false;},[](auto& e){e.install.sublayer_readback=false;},
  [](auto& e){e.install.activity_ready_published=false;},[](auto& e){e.install.engine_open.attempted=false;},
  [](auto& e){e.install.engine_open.error=5;},[](auto& e){e.install.transaction_begin.attempted=false;},
  [](auto& e){e.install.transaction_begin.error=5;},[](auto& e){e.install.transaction_commit.attempted=false;},
  [](auto& e){e.install.transaction_commit.error=5;},[](auto& e){e.install.transaction_abort.attempted=true;},
  [](auto& e){e.install.transaction_abort.error=5;},[](auto& e){e.install.close_attempted=true;},
  [](auto& e){e.install.close_completed=true;},[](auto& e){e.install.close_error=5;},[](auto& e){e.install.error=5;},
  [](auto& e){e.release.attempted=false;},[](auto& e){e.release.gate_compare_exchange_succeeded=false;},
  [](auto& e){e.release.worker_alive_from_held_handle=false;},[](auto& e){e.release.supervisor_alive_from_held_handle=false;},
  [](auto& e){e.release.parent_alive=false;},[](auto& e){e.release.payload_published_before_release=false;},
  [](auto& e){e.release.release_count=0;},[](auto& e){e.release.release_count=2;},[](auto& e){e.release.error=5;},
  [](auto& e){e.stall.published=false;},[](auto& e){e.stall.publication_count=0;},
  [](auto& e){e.stall.fallback_exit_called=true;},[](auto& e){e.fault.process.attempted=false;},
  [](auto& e){e.fault.process.payload_stable=false;},[](auto& e){e.fault.process.completed=true;},
  [](auto& e){e.fault.process.worker_stopped=false;},[](auto& e){e.fault.process.job_empty=false;},
  [](auto& e){e.fault.process.expected_exit=true;},[](auto& e){e.fault.process.outcome=1;},
  [](auto& e){e.fault.process.outcome=2;},[](auto& e){e.fault.process.worker_exit=0;},
  [](auto& e){e.fault.process.worker_exit=259;},[](auto& e){e.fault.process.supervisor_exit=0;},
  [](auto& e){e.fault.process.supervisor_exit=34;},[](auto& e){e.fault.process.error=5;},
  [](auto& e){e.fault.process.worker_error=5;},[](auto& e){e.fault.process.supervisor_error=5;},
  [](auto& e){e.fault.process.cleanup_error=5;},[](auto& e){e.fault.ordinary_run_succeeded=true;},
  [](auto& e){e.fault.close_attempted=true;},[](auto& e){e.fault.close_completed=true;},
  [](auto& e){e.fault.close_error=5;},[](auto& e){e.fault.probe_invocations=1;},[](auto& e){e.fault.listener_starts=1;}
 });
 // No one clock can hide reversed causality in the other clock. Each
 // operation's internal timeline is checked before cross-run ordering.
 for(unsigned source=0;source<4;++source)for(unsigned clock=0;clock<2;++clock)for(unsigned point=0;point<6;++point){
  auto e=good;auto& t=source==0?e.initial.tree:source==1?e.midpoint.tree:source==2?e.final.tree:e.fault.tree;
  fault::Moment* moments[]={&t.started,&t.pins.pinned,&t.worker_exited,&t.supervisor_exited,&t.job_empty_observed,&t.finished};
  auto& v=clock==0?moments[point]->utc_filetime:moments[point]->monotonic_ms;v=0;Reject(e);
  e=good;auto& u=source==0?e.initial.tree:source==1?e.midpoint.tree:source==2?e.final.tree:e.fault.tree;
  fault::Moment* ordered[]={&u.started,&u.pins.pinned,&u.worker_exited,&u.supervisor_exited,&u.job_empty_observed,&u.finished};
  const auto next=(point+1)%6;auto& w=clock==0?ordered[point]->utc_filetime:ordered[point]->monotonic_ms;
  w=(clock==0?ordered[next]->utc_filetime:ordered[next]->monotonic_ms)+1;Reject(e);
 }
 RejectChanges({
  [](auto& e){e.initial.query_started=e.initial.tree.started;},
  [](auto& e){e.initial.query_finished=e.initial.tree.finished;},
  [](auto& e){e.midpoint.query_started=e.midpoint.tree.started;},
  [](auto& e){e.midpoint.query_finished=e.midpoint.tree.finished;},
  [](auto& e){e.final.query_started=e.final.tree.started;},
  [](auto& e){e.final.query_finished=e.final.tree.finished;},
  [](auto& e){e.install.started=e.initial.tree.started;},
  [](auto& e){e.install.readback_finished=e.install.started;e.install.readback_finished.monotonic_ms--;},
  [](auto& e){e.install.published=e.midpoint.tree.finished;},
  [](auto& e){e.release.released=e.midpoint.tree.started;},
  [](auto& e){e.release.worker_acknowledged=e.release.released;e.release.worker_acknowledged.utc_filetime--;},
  [](auto& e){e.stall.entered=e.fault.tree.finished;},
  [](auto& e){e.final.tree.started=e.fault.tree.started;}
 });
 // A represented unrelated sentinel must survive on its held identity and
 // belong outside the tested rescue Job. Its absence is not invented proof.
 auto sentinel=good;auto& s=sentinel.sentinel;s.represented=true;s.identity={90,epoch};
 s.handle_held=s.identity_rechecked=s.alive_before=s.alive_after=s.outside_fault_rescue_job=true;
 Check(fault::Assess(sentinel).cleanup_sample_accepted);BoundariesFalse(fault::Assess(sentinel));
 for(unsigned defect=0;defect<10;++defect){auto e=sentinel;auto& v=e.sentinel;
  switch(defect){case 0:v.identity.pid=0;break;case 1:v.identity.created_filetime=0;break;case 2:v.handle_held=false;break;
   case 3:v.identity_rechecked=false;break;case 4:v.alive_before=false;break;case 5:v.alive_after=false;break;
   case 6:v.outside_fault_rescue_job=false;break;case 7:v.error=5;break;case 8:v.identity=e.fault.tree.pins.worker;break;
   default:v.represented=false;break;}
  const auto result=fault::Assess(e);Check(result.six_keys_absent&&!result.cleanup_sample_accepted);BoundariesFalse(result);
 }
 // Partial final failure preserves independently observed earlier facts.
 auto partial=good;partial.final={};const auto result=fault::Assess(partial);
 Check(result.release_admissible&&result.deadline_observed&&result.owned_tree_reaped&&!result.six_keys_absent&&!result.cleanup_sample_accepted);
 auto absent_fault=good;absent_fault.fault.process={};Reject(absent_fault);
 auto early=good;early.release={};Check(fault::ReadyToRelease(early.initial,early.install,early.midpoint,early.fault.tree.pins,early.budget,good.release.released));Reject(early);
 // The pre-release clock admission has exact inclusive boundaries and
 // rejects overflow before adding any deadline or parent cleanup interval.
 Check(fault::ValidBudget(good.budget));
 Check(fault::BudgetAdmissible(good.budget,At(25111)));
 Check(!fault::BudgetAdmissible(good.budget,At(25112)));
 Check(fault::BudgetAdmissible(good.budget,At(111)));
 Check(!fault::BudgetAdmissible(good.budget,At(110)));
 Check(!fault::BudgetAdmissible(good.budget,{}));
 Check(fault::kExecutionMs==30000&&fault::kCleanupMs==10000&&fault::kStallMs==45000&&fault::kFallbackExit==28);
 for(unsigned defect=0;defect<12;++defect){auto e=good;auto& b=e.budget;
  switch(defect){case 0:b.parent_started_tick=0;break;case 1:b.supervisor_started_tick=0;break;
   case 2:b.supervisor_started_tick=b.parent_started_tick-1;break;
   case 3:b.supervisor_started_tick=b.parent_started_tick+5001;break;
   case 4:b.execution_ms=29999;break;case 5:b.execution_ms=30001;break;
   case 6:b.cleanup_ms=9999;break;case 7:b.cleanup_ms=10001;break;
   case 8:b.parent_started_tick=(std::numeric_limits<std::uint64_t>::max)()-39999;b.supervisor_started_tick=b.parent_started_tick;break;
   case 9:b.parent_started_tick=(std::numeric_limits<std::uint64_t>::max)()-30000;b.supervisor_started_tick=b.parent_started_tick+1;break;
   case 10:b.parent_started_tick=e.fault.tree.pins.pinned.monotonic_ms+1;b.supervisor_started_tick=b.parent_started_tick;break;
   default:b.parent_started_tick=e.fault.tree.started.monotonic_ms-1;break;}
  Reject(e);
 }
 RejectChanges({
  [](auto& e){e.stall.context_started_tick=0;},[](auto& e){++e.stall.context_started_tick;},
  [](auto& e){e.stall.context_execution_ms=29999;},[](auto& e){e.stall.context_execution_ms=30001;},
  [](auto& e){e.stall.requested_sleep_ms=0;},[](auto& e){e.stall.requested_sleep_ms=30000;},
  [](auto& e){e.stall.requested_sleep_ms=45001;},[](auto& e){e.stall.publication_count=2;},
  [](auto& e){e.stall.fallback_exit_code=fault::kFallbackExit;},
  [](auto& e){e.stall.fallback_exit_at=At(30000);},
  [](auto& e){e.stall.fallback_exit_at.utc_filetime=1;},
  [](auto& e){e.stall.fallback_exit_at.monotonic_ms=1;},
  [](auto& e){e.stall.entered=e.release.released;},
  [](auto& e){e.stall.entered=At(e.budget.supervisor_started_tick+fault::kExecutionMs);},
  [](auto& e){e.fault.tree.worker_exited=At(e.budget.supervisor_started_tick+fault::kExecutionMs-1);},
  [](auto& e){e.fault.tree.finished=At(e.budget.parent_started_tick+fault::kExecutionMs+fault::kCleanupMs+1);},
  [](auto& e){e.fault.process.worker_exit=fault::kFallbackExit;}
 });
 // UTC causality and monotonic admission are checked separately. A correct
 // elapsed value cannot conceal an inverted wall-clock observation.
 for(unsigned clock=0;clock<2;++clock)for(unsigned point=0;point<3;++point){auto e=good;
  fault::Moment* m[]={&e.release.released,&e.release.worker_acknowledged,&e.stall.entered};
  auto& value=clock==0?m[point]->utc_filetime:m[point]->monotonic_ms;value=0;Reject(e);
  e=good;fault::Moment* n[]={&e.release.released,&e.release.worker_acknowledged,&e.stall.entered};
  auto& changed=clock==0?n[point]->utc_filetime:n[point]->monotonic_ms;
  if(point==2){changed=(clock==0?n[1]->utc_filetime:n[1]->monotonic_ms)-1;}
  else{changed=(clock==0?n[point+1]->utc_filetime:n[point+1]->monotonic_ms)+1;}
  Reject(e);
 }
 // Tight boundary samples still use real admitted timer origins. The final
 // sample at the parent interval boundary is an observation, no hard deadline.
 auto parent_boundary=good;parent_boundary.fault.tree.finished=At(40110);parent_boundary.final=Observe(41,40111);
 Check(fault::Assess(parent_boundary).cleanup_sample_accepted);
 auto at_deadline=good;at_deadline.fault.tree.worker_exited=At(30111);
 Check(fault::Assess(at_deadline).cleanup_sample_accepted);
 auto exact_offset=good;exact_offset.budget.parent_started_tick=1;exact_offset.budget.supervisor_started_tick=5001;
 Check(fault::ValidBudget(exact_offset.budget));
 exact_offset.budget.supervisor_started_tick=5002;Check(!fault::ValidBudget(exact_offset.budget));
 std::cout<<"COMMITTED_DEADLINE_V1_PURE_CHECKS="<<checks<<" PASS\n";
}
