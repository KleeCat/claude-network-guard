// Fabricated portable records only: no Windows, WFP, process creation, network,
// native clocks, or runtime cleanup claims. All fixtures fit a 1 MiB stack.
#include "a750p0_committed_supervisor_death_v1.hpp"
#include <functional>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>
namespace fault=cng::p0::committed_supervisor_death_v1;
namespace {
std::size_t checks=0;
void CheckAt(bool ok,int line){++checks;if(!ok)throw std::runtime_error("committed supervisor death check at line "+std::to_string(line));}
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
 fault::Evidence e;e.initial=Observe(11,100);e.midpoint=Observe(31,116,true);e.final=Observe(41,137);
 auto& i=e.install;i.keys=fault::kOwnedKeys;i.filter_ids=e.midpoint.filter_ids;i.filter_readbacks.fill(true);
 i.dynamic_session=i.transaction_committed=i.provider_readback=i.sublayer_readback=i.activity_ready_published=true;
 i.engine_open=i.transaction_begin=i.transaction_commit={true,0};i.started=At(112);i.readback_finished=At(114);i.published=At(115);
 auto& t=e.fault.tree;t=Tree(21,110);t.supervisor_exited=At(132);t.worker_exited=At(133);
 t.job_empty_observed=At(134);t.finished=At(135);
 auto& p=e.fault.process;p=Delivered();p.completed=p.expected_exit=false;p.outcome=fault::kPendingOutcome;
 p.worker_exit=0;p.supervisor_exit=fault::kSupervisorKillExit;
 e.budget={110,111,fault::kExecutionMs,fault::kCleanupMs};
 auto& r=e.release;r.attempted=r.gate_compare_exchange_succeeded=true;
 r.worker_alive_from_held_handle=r.supervisor_alive_from_held_handle=r.parent_alive=true;
 r.payload_published_before_release=true;r.release_count=1;r.released=At(124);r.worker_acknowledged=At(125);
 auto& park=e.park;park.entered=At(126);park.context_started_tick=111;park.context_execution_ms=fault::kExecutionMs;
 park.requested_sleep_ms=fault::kParkMs;park.publication_count=1;park.published=true;
 auto& k=e.kill;k.parent_identity=t.pins.parent;k.target=t.pins.supervisor;
 k.parent_owned_call=k.held_target_handle=k.exact_pinned_supervisor_handle=true;
 k.supervisor_alive_from_held_handle=k.worker_alive_from_held_handle=k.parent_alive=true;
 k.attempted=k.terminate_process_returned_success=true;k.kill_count=1;k.requested_exit_code=fault::kSupervisorKillExit;
 k.before=At(129);k.called=At(130);k.returned=At(131);
 k.raw_shared_outcome_before=k.raw_shared_outcome_after=fault::kPendingOutcome;
 k.shared_worker_exit_before=k.shared_worker_exit_after=fault::kSharedWorkerExitPending;
 k.raw_shared_payload_stable_before=k.raw_shared_payload_stable_after=true;
 e.fault_rescue_job_cookie=10;
 auto& s=e.sentinel;s.represented=true;s.identity={90,epoch};s.parent_identity=t.pins.parent;
 s.own_job_cookie=20;s.private_stop_event_cookie=s.signaled_stop_event_cookie=30;
 s.before_fault_job_cookie=s.at_empty_fault_job_cookie=e.fault_rescue_job_cookie;
 s.handle_held=s.identity_checked_before=s.identity_checked_after=true;
 s.image_matches_pin_before=s.image_matches_pin_after=s.parent_created=true;
 s.own_job_created_by_parent=s.own_job_held_until_empty=s.created_in_own_job=true;
 s.own_job_membership_confirmed=s.private_stop_event_created_by_parent=s.private_stop_event_held=true;
 s.alive_before=s.alive_at_fault_job_empty=s.alive_after=true;
 s.before_membership_from_held_handle=s.at_empty_membership_from_held_handle=true;
 s.stopped_by_private_event=s.exit_observed=true;
 s.own_job_membership_query=s.before_membership_query=s.at_empty_membership_query=s.stop_signal=s.own_job_empty_query={true,0};
 s.stop_count=1;s.exit_code=s.own_job_active_processes=0;
 s.started=At(108);s.alive_before_at=At(128);s.at_fault_job_empty=At(136);s.alive_after_at=At(145);
 s.stop_at=At(146);s.exited_at=At(147);s.own_job_empty_at=At(148);s.finished_at=At(149);return e;
}
void BoundariesFalse(const fault::Assessment& a){
 Check(!a.ordinary_run_succeeded&&!a.process_identity_proved&&!a.pid_attribution_proved&&
  !a.hard_deadline_proved&&!a.persistent_network_fail_closed_proved&&!a.production_authorized);
}
void RejectAt(const fault::Evidence& e,int line){const auto a=fault::Assess(e);
 if(a.cleanup_sample_accepted)throw std::runtime_error("unexpected accepted at line "+std::to_string(line)+" check "+std::to_string(checks));
 Check(!a.cleanup_sample_accepted);BoundariesFalse(a);
}
#define Reject(value) RejectAt((value),__LINE__)
using Change=std::function<void(fault::Evidence&)>;
void RejectChanges(const std::vector<Change>& changes){for(const auto& change:changes){auto e=Good();change(e);Reject(e);}}
fault::TreeEvidence& SelectTree(fault::Evidence& e,unsigned source){
 return source==0?e.initial.tree:source==1?e.midpoint.tree:source==2?e.final.tree:e.fault.tree;
}
fault::Observation& SelectObservation(fault::Evidence& e,unsigned source){return source==0?e.initial:source==1?e.midpoint:e.final;}
}
int main(){
 const auto good=Good();const auto a=fault::Assess(good);
 static_assert(std::is_trivially_copyable_v<fault::Evidence>);
 static_assert(std::is_trivially_copyable_v<fault::Assessment>);
 static_assert(sizeof(fault::Evidence)<65536);
 Check(a.release_admissible&&a.budget_admissible&&a.park_observed&&a.kill_admissible&&a.supervisor_death_observed&&
  a.owned_tree_reaped&&a.six_keys_absent&&a.sentinel_survived&&a.sentinel_reaped&&a.cleanup_sample_accepted);
 BoundariesFalse(a);Check(!good.fault.process.VerifiedDelivery()&&!good.fault.ordinary_run_succeeded);
 Check(fault::ReadyToRelease(good.initial,good.install,good.midpoint,good.fault.tree.pins,good.budget,good.release.released));
 Check(fault::ReadyToKill(good,good.kill.before));Check(fault::CleanFaultTree(good.fault.tree));
 Check(!fault::base::CleanTree(good.fault.tree));
 Check(!fault::Assess({}).cleanup_sample_accepted&&!fault::ReadyToKill({},{}));
 Check(!fault::ReadyToRelease({}, {}, {}, {}, {}, {}));
 Check(fault::kPendingOutcome==0&&fault::kSupervisorKillExit==97&&fault::kSharedWorkerExitPending==259);
 Check(fault::kExecutionMs==30000&&fault::kCleanupMs==10000&&fault::kParkMs==45000&&fault::kFallbackExit==28);
 // Only the raw held-handle Worker exit is unrestricted. Shared Pending is
 // never rewritten, and no WorkerError or Deadline mapping is borrowed.
 for(std::uint32_t value:{0u,1u,28u,29u,97u,98u,259u,0xffffffffu}){
  auto e=good;e.fault.process.worker_exit=value;Check(fault::Assess(e).cleanup_sample_accepted);BoundariesFalse(fault::Assess(e));
 }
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
  [](auto& e){e.fault.process.attempted=false;},
  [](auto& e){e.fault.process.payload_stable=false;},[](auto& e){e.fault.process.completed=true;},
  [](auto& e){e.fault.process.worker_stopped=false;},[](auto& e){e.fault.process.job_empty=false;},
  [](auto& e){e.fault.process.expected_exit=true;},[](auto& e){e.fault.process.outcome=1;},
  [](auto& e){e.fault.process.outcome=2;},[](auto& e){e.fault.process.supervisor_exit=0;},
  [](auto& e){e.fault.process.supervisor_exit=33;},[](auto& e){e.fault.process.error=5;},
  [](auto& e){e.fault.process.worker_error=5;},[](auto& e){e.fault.process.supervisor_error=5;},
  [](auto& e){e.fault.process.cleanup_error=5;},[](auto& e){e.fault.ordinary_run_succeeded=true;},
  [](auto& e){e.fault.close_attempted=true;},[](auto& e){e.fault.close_completed=true;},
  [](auto& e){e.fault.close_error=5;},[](auto& e){e.fault.probe_invocations=1;},[](auto& e){e.fault.listener_starts=1;}
 });
 // Every new release, park, kill, membership, and sentinel fact participates.
 bool fault::ParkEvidence::* park_true[]={&fault::ParkEvidence::published};
 for(auto member:park_true){auto e=good;e.park.*member=false;Reject(e);}
 bool fault::SupervisorKillEvidence::* kill_true[]={
  &fault::SupervisorKillEvidence::parent_owned_call,&fault::SupervisorKillEvidence::held_target_handle,
  &fault::SupervisorKillEvidence::exact_pinned_supervisor_handle,&fault::SupervisorKillEvidence::supervisor_alive_from_held_handle,
  &fault::SupervisorKillEvidence::worker_alive_from_held_handle,&fault::SupervisorKillEvidence::parent_alive,
  &fault::SupervisorKillEvidence::attempted,&fault::SupervisorKillEvidence::terminate_process_returned_success,
  &fault::SupervisorKillEvidence::raw_shared_payload_stable_before,&fault::SupervisorKillEvidence::raw_shared_payload_stable_after};
 for(auto member:kill_true){auto e=good;e.kill.*member=false;Reject(e);}
 bool fault::SentinelEvidence::* sentinel_true[]={
  &fault::SentinelEvidence::represented,&fault::SentinelEvidence::handle_held,&fault::SentinelEvidence::identity_checked_before,
  &fault::SentinelEvidence::identity_checked_after,&fault::SentinelEvidence::image_matches_pin_before,
  &fault::SentinelEvidence::image_matches_pin_after,&fault::SentinelEvidence::parent_created,
  &fault::SentinelEvidence::own_job_created_by_parent,&fault::SentinelEvidence::own_job_held_until_empty,
  &fault::SentinelEvidence::created_in_own_job,&fault::SentinelEvidence::own_job_membership_confirmed,
  &fault::SentinelEvidence::private_stop_event_created_by_parent,&fault::SentinelEvidence::private_stop_event_held,
  &fault::SentinelEvidence::alive_before,&fault::SentinelEvidence::alive_at_fault_job_empty,&fault::SentinelEvidence::alive_after,
  &fault::SentinelEvidence::before_membership_from_held_handle,&fault::SentinelEvidence::at_empty_membership_from_held_handle,
  &fault::SentinelEvidence::stopped_by_private_event,&fault::SentinelEvidence::exit_observed};
 for(auto member:sentinel_true){auto e=good;e.sentinel.*member=false;Reject(e);}
 bool fault::SentinelEvidence::* sentinel_false[]={
  &fault::SentinelEvidence::before_is_in_fault_rescue_job,&fault::SentinelEvidence::at_empty_is_in_fault_rescue_job,
  &fault::SentinelEvidence::emergency_cleanup,&fault::SentinelEvidence::own_job_closed_before_empty};
 for(auto member:sentinel_false){auto e=good;e.sentinel.*member=true;Reject(e);}
 cng::p0::ApiStatus fault::SentinelEvidence::* sentinel_status[]={
  &fault::SentinelEvidence::own_job_membership_query,&fault::SentinelEvidence::before_membership_query,
  &fault::SentinelEvidence::at_empty_membership_query,&fault::SentinelEvidence::stop_signal,&fault::SentinelEvidence::own_job_empty_query};
 for(auto member:sentinel_status)for(unsigned defect=0;defect<2;++defect){auto e=good;auto& status=e.sentinel.*member;
  if(defect==0)status.attempted=false;else status.error=5;Reject(e);}
 std::uint64_t fault::SentinelEvidence::* sentinel_cookies[]={
  &fault::SentinelEvidence::own_job_cookie,&fault::SentinelEvidence::private_stop_event_cookie,
  &fault::SentinelEvidence::signaled_stop_event_cookie,&fault::SentinelEvidence::before_fault_job_cookie,
  &fault::SentinelEvidence::at_empty_fault_job_cookie};
 for(auto member:sentinel_cookies){auto e=good;e.sentinel.*member=0;Reject(e);}
 RejectChanges({
  [](auto& e){e.fault_rescue_job_cookie=0;},[](auto& e){++e.fault_rescue_job_cookie;},
  [](auto& e){e.kill.parent_identity={};},[](auto& e){e.kill.target={};},
  [](auto& e){e.kill.target=e.fault.tree.pins.worker;},[](auto& e){e.kill.target=e.fault.tree.pins.parent;},
  [](auto& e){e.kill.target=e.midpoint.tree.pins.supervisor;},[](auto& e){++e.kill.target.created_filetime;},
  [](auto& e){++e.kill.parent_identity.created_filetime;},[](auto& e){e.kill.kill_count=0;},
  [](auto& e){e.kill.kill_count=2;},[](auto& e){e.kill.requested_exit_code=0;},
  [](auto& e){e.kill.requested_exit_code=98;},[](auto& e){e.kill.requested_exit_code=29;},
  [](auto& e){e.kill.error=5;},[](auto& e){e.kill.raw_shared_outcome_before=1;},
  [](auto& e){e.kill.raw_shared_outcome_after=2;},[](auto& e){e.kill.raw_shared_outcome_after=3;},
  [](auto& e){e.kill.shared_worker_exit_before=0;},[](auto& e){e.kill.shared_worker_exit_after=98;},
  [](auto& e){e.fault.process.outcome=3;},[](auto& e){e.fault.process.outcome=4;},
  [](auto& e){e.fault.process.outcome=5;},[](auto& e){e.fault.process.supervisor_exit=98;},
  [](auto& e){e.park.context_started_tick=0;},[](auto& e){++e.park.context_started_tick;},
  [](auto& e){e.park.context_execution_ms=29999;},[](auto& e){e.park.context_execution_ms=30001;},
  [](auto& e){e.park.requested_sleep_ms=0;},[](auto& e){e.park.requested_sleep_ms=30000;},
  [](auto& e){e.park.requested_sleep_ms=45001;},[](auto& e){e.park.publication_count=0;},
  [](auto& e){e.park.publication_count=2;},[](auto& e){e.park.fallback_exit_called=true;},
  [](auto& e){e.park.fallback_exit_code=fault::kFallbackExit;},
  [](auto& e){e.park.fallback_exit_at.utc_filetime=1;},[](auto& e){e.park.fallback_exit_at.monotonic_ms=1;},
  [](auto& e){e.sentinel={};},[](auto& e){e.sentinel.identity.pid=0;},
  [](auto& e){e.sentinel.identity.created_filetime=0;},[](auto& e){e.sentinel.parent_identity={};},
  [](auto& e){++e.sentinel.parent_identity.created_filetime;},
  [](auto& e){e.sentinel.identity.created_filetime=e.sentinel.started.utc_filetime+1;},
  [](auto& e){e.sentinel.identity.created_filetime=e.sentinel.parent_identity.created_filetime-1;},
  [](auto& e){e.sentinel.own_job_cookie=e.fault_rescue_job_cookie;},
  [](auto& e){++e.sentinel.before_fault_job_cookie;},[](auto& e){++e.sentinel.at_empty_fault_job_cookie;},
  [](auto& e){++e.sentinel.signaled_stop_event_cookie;},[](auto& e){e.sentinel.stop_count=0;},
  [](auto& e){e.sentinel.stop_count=2;},[](auto& e){e.sentinel.exit_code=1;},
  [](auto& e){e.sentinel.exit_code=97;},[](auto& e){e.sentinel.own_job_active_processes=1;},
  [](auto& e){e.sentinel.error=5;}
 });
 // Identity reuse cannot turn a participant or observer into an unrelated
 // sentinel. Equality is held PID+creation identity, never just PID inference.
 for(unsigned source=0;source<4;++source)for(unsigned member=0;member<3;++member){auto e=good;
  const auto& pins=SelectTree(e,source).pins;
  e.sentinel.identity=member==0?pins.parent:member==1?pins.supervisor:pins.worker;Reject(e);}
 auto reused_pid_sentinel=good;reused_pid_sentinel.sentinel.identity.pid=good.fault.tree.pins.worker.pid;
 ++reused_pid_sentinel.sentinel.identity.created_filetime;
 Check(fault::Assess(reused_pid_sentinel).cleanup_sample_accepted);
 // Every timestamp is required on both clocks. Serial observations can tie
 // at real clock granularity, but either clock reversing the protocol fails.
 for(unsigned source=0;source<4;++source)for(unsigned clock=0;clock<2;++clock)for(unsigned point=0;point<6;++point){
  auto e=good;auto& t=SelectTree(e,source);
  fault::Moment* moments[]={&t.started,&t.pins.pinned,source==3?&t.supervisor_exited:&t.worker_exited,
   source==3?&t.worker_exited:&t.supervisor_exited,&t.job_empty_observed,&t.finished};
  auto& value=clock==0?moments[point]->utc_filetime:moments[point]->monotonic_ms;value=0;Reject(e);
  e=good;auto& u=SelectTree(e,source);
  fault::Moment* ordered[]={&u.started,&u.pins.pinned,source==3?&u.supervisor_exited:&u.worker_exited,
   source==3?&u.worker_exited:&u.supervisor_exited,&u.job_empty_observed,&u.finished};
  auto& changed=clock==0?ordered[point]->utc_filetime:ordered[point]->monotonic_ms;
  if(point+1<6)changed=(clock==0?ordered[point+1]->utc_filetime:ordered[point+1]->monotonic_ms)+1;
  else changed=(clock==0?ordered[point-1]->utc_filetime:ordered[point-1]->monotonic_ms)-1;
  Reject(e);
 }
 for(unsigned source=0;source<3;++source)for(unsigned clock=0;clock<2;++clock)for(unsigned point=0;point<2;++point){
  auto e=good;auto& o=SelectObservation(e,source);auto& stamp=point==0?o.query_started:o.query_finished;
  (clock==0?stamp.utc_filetime:stamp.monotonic_ms)=0;Reject(e);
 }
 fault::Moment fault::InstallReadback::* install_moments[]={
  &fault::InstallReadback::started,&fault::InstallReadback::readback_finished,&fault::InstallReadback::published};
 for(auto member:install_moments)for(unsigned clock=0;clock<2;++clock){auto e=good;auto& m=e.install.*member;
  (clock==0?m.utc_filetime:m.monotonic_ms)=0;Reject(e);}
 fault::Moment fault::SupervisorKillEvidence::* kill_moments[]={
  &fault::SupervisorKillEvidence::before,&fault::SupervisorKillEvidence::called,&fault::SupervisorKillEvidence::returned};
 for(auto member:kill_moments)for(unsigned clock=0;clock<2;++clock){auto e=good;auto& m=e.kill.*member;
  (clock==0?m.utc_filetime:m.monotonic_ms)=0;Reject(e);}
 fault::Moment fault::SentinelEvidence::* sentinel_moments[]={
  &fault::SentinelEvidence::started,&fault::SentinelEvidence::alive_before_at,&fault::SentinelEvidence::at_fault_job_empty,
  &fault::SentinelEvidence::alive_after_at,&fault::SentinelEvidence::stop_at,&fault::SentinelEvidence::exited_at,
  &fault::SentinelEvidence::own_job_empty_at,&fault::SentinelEvidence::finished_at};
 for(auto member:sentinel_moments)for(unsigned clock=0;clock<2;++clock){auto e=good;auto& m=e.sentinel.*member;
  (clock==0?m.utc_filetime:m.monotonic_ms)=0;Reject(e);}
 for(unsigned clock=0;clock<2;++clock)for(unsigned point=0;point<3;++point){auto e=good;
  fault::Moment* moments[]={&e.release.released,&e.release.worker_acknowledged,&e.park.entered};
  (clock==0?moments[point]->utc_filetime:moments[point]->monotonic_ms)=0;Reject(e);}
 RejectChanges({
  [](auto& e){e.initial.query_started=e.initial.tree.started;},
  [](auto& e){e.initial.query_finished=e.initial.tree.finished;},
  [](auto& e){e.midpoint.query_started=e.midpoint.tree.started;},
  [](auto& e){e.midpoint.query_finished=e.midpoint.tree.finished;},
  [](auto& e){e.final.query_started=e.final.tree.started;},
  [](auto& e){e.final.query_finished=e.final.tree.finished;},
  [](auto& e){e.install.started=e.initial.tree.started;},
  [](auto& e){e.install.readback_finished=e.install.started;--e.install.readback_finished.monotonic_ms;},
  [](auto& e){e.install.published=e.midpoint.tree.finished;},
  [](auto& e){e.release.released=e.midpoint.tree.started;},
  [](auto& e){e.release.worker_acknowledged=e.release.released;--e.release.worker_acknowledged.utc_filetime;},
  [](auto& e){e.park.entered=e.release.released;},
  [](auto& e){e.park.entered=e.kill.called;++e.park.entered.monotonic_ms;},
  [](auto& e){e.kill.before=e.park.entered;--e.kill.before.utc_filetime;},
  [](auto& e){e.kill.called=e.kill.before;--e.kill.called.monotonic_ms;},
  [](auto& e){e.kill.returned=e.kill.called;--e.kill.returned.utc_filetime;},
  [](auto& e){e.kill.returned=e.fault.tree.supervisor_exited;++e.kill.returned.monotonic_ms;},
  [](auto& e){e.sentinel.alive_before_at=e.park.entered;--e.sentinel.alive_before_at.utc_filetime;},
  [](auto& e){e.sentinel.alive_before_at=e.kill.called;++e.sentinel.alive_before_at.monotonic_ms;},
  [](auto& e){e.sentinel.at_fault_job_empty=e.fault.tree.job_empty_observed;--e.sentinel.at_fault_job_empty.utc_filetime;},
  [](auto& e){e.sentinel.at_fault_job_empty=e.final.tree.started;++e.sentinel.at_fault_job_empty.monotonic_ms;},
  [](auto& e){e.sentinel.alive_after_at=e.final.tree.finished;--e.sentinel.alive_after_at.utc_filetime;},
  [](auto& e){e.sentinel.stop_at=e.sentinel.alive_after_at;--e.sentinel.stop_at.monotonic_ms;},
  [](auto& e){e.sentinel.exited_at=e.sentinel.stop_at;--e.sentinel.exited_at.utc_filetime;},
  [](auto& e){e.sentinel.own_job_empty_at=e.sentinel.exited_at;--e.sentinel.own_job_empty_at.monotonic_ms;},
  [](auto& e){e.sentinel.finished_at=e.sentinel.own_job_empty_at;--e.sentinel.finished_at.utc_filetime;},
  [](auto& e){e.final.tree.started=e.fault.tree.started;}
 });
 // Reverse each adjacent point on each clock separately, preserving the
 // other clock. A second valid clock never conceals inverted observations.
 for(unsigned clock=0;clock<2;++clock)for(unsigned point=0;point<16;++point){auto e=good;
  fault::Moment* chain[]={&e.release.released,&e.release.worker_acknowledged,&e.park.entered,
   &e.sentinel.alive_before_at,&e.kill.before,&e.kill.called,&e.kill.returned,
   &e.fault.tree.supervisor_exited,&e.fault.tree.worker_exited,&e.fault.tree.job_empty_observed,
   &e.sentinel.at_fault_job_empty,&e.final.tree.started,&e.final.tree.finished,&e.sentinel.alive_after_at,
   &e.sentinel.stop_at,&e.sentinel.exited_at,&e.sentinel.own_job_empty_at};
  auto& next=clock==0?chain[point+1]->utc_filetime:chain[point+1]->monotonic_ms;
  next=(clock==0?chain[point]->utc_filetime:chain[point]->monotonic_ms)-1;Reject(e);
 }
 auto tied=good;tied.release.worker_acknowledged=tied.release.released;
 tied.park.entered=tied.sentinel.alive_before_at=tied.kill.before=tied.kill.called=tied.kill.returned=tied.release.released;
 tied.fault.tree.supervisor_exited=tied.fault.tree.worker_exited=tied.fault.tree.job_empty_observed=tied.fault.tree.finished=tied.release.released;
 tied.sentinel.at_fault_job_empty=tied.final.tree.started;
 tied.sentinel.alive_after_at=tied.sentinel.stop_at=tied.sentinel.exited_at=tied.sentinel.own_job_empty_at=tied.sentinel.finished_at=tied.final.tree.finished;
 Check(fault::Assess(tied).cleanup_sample_accepted);
 // Exact independent timer bounds reject invalid origins and all additions
 // that would overflow before computing deadlines or the parent interval.
 Check(fault::ValidBudget(good.budget));Check(fault::BudgetAdmissible(good.budget,At(25111)));
 Check(!fault::BudgetAdmissible(good.budget,At(25112)));Check(fault::BudgetAdmissible(good.budget,At(111)));
 Check(!fault::BudgetAdmissible(good.budget,At(110)));Check(!fault::BudgetAdmissible(good.budget,{}));
 Check(fault::ReadyToKill(good,At(25111)));Check(!fault::ReadyToKill(good,At(25112)));
 // A timely pre-call stamp alone cannot admit a TerminateProcess that runs
 // after a scheduling delay. Keep every later observation valid so only
 // the post-call budget closes the actual-call interval.
 const auto post_call=[](std::uint64_t returned){
  auto e=Good();e.kill.before=At(25110);e.kill.called=At(25111);e.kill.returned=At(returned);
  e.fault.tree.supervisor_exited=At(returned+1);e.fault.tree.worker_exited=At(returned+2);
  e.fault.tree.job_empty_observed=At(returned+3);e.fault.tree.finished=At(returned+4);
  e.sentinel.at_fault_job_empty=At(returned+5);e.final=Observe(41,returned+6);
  e.sentinel.alive_after_at=At(returned+14);e.sentinel.stop_at=At(returned+15);
  e.sentinel.exited_at=At(returned+16);e.sentinel.own_job_empty_at=At(returned+17);
  e.sentinel.finished_at=At(returned+18);return e;
 };
 Check(fault::Assess(post_call(25111)).cleanup_sample_accepted);
 Reject(post_call(25112));Reject(post_call(30112));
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
  [](auto& e){e.kill.called=At(e.budget.supervisor_started_tick+fault::kExecutionMs-fault::kMinimumKillRemainingMs+1);},
  [](auto& e){e.kill.before=At(e.budget.supervisor_started_tick+fault::kExecutionMs-fault::kMinimumKillRemainingMs+1);},
  [](auto& e){e.park.entered=At(e.budget.supervisor_started_tick+fault::kExecutionMs);},
  [](auto& e){e.fault.tree.finished=At(e.budget.parent_started_tick+fault::kExecutionMs+fault::kCleanupMs+1);}
 });
 const auto maximum=(std::numeric_limits<std::uint64_t>::max)();
 fault::Budget overflow_boundary{maximum-40000,maximum-35000,30000,10000};
 Check(fault::ValidBudget(overflow_boundary));Check(fault::BudgetAdmissible(overflow_boundary,{maximum,maximum-10000}));
 ++overflow_boundary.parent_started_tick;Check(!fault::ValidBudget(overflow_boundary));
 fault::Budget offset_boundary{1,5001,30000,10000};Check(fault::ValidBudget(offset_boundary));
 ++offset_boundary.supervisor_started_tick;Check(!fault::ValidBudget(offset_boundary));
 // Post-release or final failures retain earlier independent facts without
 // converting them into a passing cleanup or sentinel-survival assertion.
 auto partial=good;partial.final={};auto result=fault::Assess(partial);
 Check(result.release_admissible&&result.park_observed&&result.supervisor_death_observed&&result.owned_tree_reaped&&
  !result.six_keys_absent&&!result.sentinel_survived&&!result.cleanup_sample_accepted);BoundariesFalse(result);
 auto dead_sentinel=good;dead_sentinel.sentinel.alive_after=false;result=fault::Assess(dead_sentinel);
 Check(result.six_keys_absent&&!result.sentinel_survived&&!result.cleanup_sample_accepted);BoundariesFalse(result);
 auto cleanup_failed=good;cleanup_failed.sentinel.own_job_active_processes=1;result=fault::Assess(cleanup_failed);
 Check(result.six_keys_absent&&result.sentinel_survived&&!result.sentinel_reaped&&!result.cleanup_sample_accepted);BoundariesFalse(result);
 auto prekill=good;prekill.kill={};prekill.fault.process={};prekill.final={};
 prekill.sentinel.identity_checked_after=prekill.sentinel.image_matches_pin_after=prekill.sentinel.alive_after=false;
 prekill.sentinel.own_job_held_until_empty=prekill.sentinel.stopped_by_private_event=prekill.sentinel.exit_observed=false;
 Check(fault::ReadyToKill(prekill,good.kill.before));Reject(prekill);
 auto early=good;early.release={};
 Check(fault::ReadyToRelease(early.initial,early.install,early.midpoint,early.fault.tree.pins,early.budget,good.release.released));Reject(early);
 std::cout<<"COMMITTED_SUPERVISOR_DEATH_V1_PURE_CHECKS="<<checks<<" PASS\n";
}
