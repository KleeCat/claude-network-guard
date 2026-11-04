// Synthetic portable records only: no Windows, WFP, process creation or clocks.
// Counts below are constructed assertions and mutations, never runtime scenarios.
#include "a750p0_committed_parent_death_v1.hpp"
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
namespace fault=cng::p0::committed_parent_death_v1;
namespace base=fault::base;
namespace {
std::size_t checks=0,mutation_cases=0,accepted_constructions=0;
void CheckAt(bool ok,int line){++checks;if(!ok)throw std::runtime_error("parent-death fixture line "+std::to_string(line));}
#define Check(value) CheckAt((value),__LINE__)
constexpr std::uint64_t epoch=1000000000;
fault::Moment At(std::uint64_t ms){return {epoch+ms*10000,ms};}
const fault::Identity outer_id{1,epoch-100},parent_id{2,epoch-50};
fault::PinnedTree Pins(std::uint32_t first,std::uint64_t when,fault::Identity parent=parent_id){
 fault::PinnedTree p;p.parent=parent;p.supervisor={first,epoch};p.worker={first+1,epoch};
 p.parent_handle_held=p.supervisor_handle_held=p.worker_handle_held=true;
 p.parent_identity_checked=p.supervisor_identity_checked=p.worker_identity_checked=true;
 p.parent_image_pinned=p.image_hash_matched=true;
 p.supervisor_image_matches_pin=p.worker_image_matches_pin=true;
 p.supervisor_created_in_rescue_job=p.worker_created_in_inner_job=p.worker_in_rescue_job=true;
 p.parent_alive_when_pinned=true;p.pinned=At(when);return p;
}
base::TreeEvidence Tree(std::uint32_t first,std::uint64_t start,fault::Identity parent=parent_id){
 base::TreeEvidence t;t.pins=Pins(first,start+1,parent);t.started=At(start);
 t.worker_exited=At(start+4);t.supervisor_exited=At(start+5);
 t.job_empty_observed=At(start+6);t.finished=At(start+7);
 t.parent_alive_at_finish=t.worker_exit_observed=t.supervisor_exit_observed=true;
 t.identities_rechecked_from_held_handles=t.rescue_job_held_until_empty=t.rescue_job_query_succeeded=true;
 t.rescue_active_processes=0;return t;
}
cng::p0::ProcessEvidence Delivered(){
 cng::p0::ProcessEvidence p;p.attempted=p.payload_stable=p.completed=p.worker_stopped=p.job_empty=p.expected_exit=true;
 p.outcome=base::kCompletedOutcome;p.worker_exit=p.supervisor_exit=0;return p;
}
fault::Observation Observe(std::uint32_t first,std::uint64_t start,bool present=false,fault::Identity parent=parent_id){
 fault::Observation o;o.keys=fault::kOwnedKeys;o.tree=Tree(first,start,parent);
 o.query_started=At(start+2);o.query_finished=At(start+3);auto& r=o.recovery;r.process=Delivered();
 r.engine_open=r.snapshot_begin=r.snapshot_end=r.engine_close={true,0};r.engine_returned=true;
 for(std::size_t i=0;i<r.keys.size();++i){auto& row=r.keys[i];row.kind=cng::p0::kSixKeys[i].kind;row.suffix=cng::p0::kSixKeys[i].suffix;
  row.state=present?cng::p0::ObjectState::Present:cng::p0::ObjectState::Absent;
  row.query={true,present?0:cng::p0::kSixKeys[i].not_found};row.result_returned=present;}
 if(present)o.filter_ids={{101,102,103,104}};
 return o;
}
fault::Evidence Good(){
 fault::Evidence e;e.initial=Observe(11,100);e.midpoint=Observe(31,120,true);e.final=Observe(41,150,false,outer_id);
 auto& i=e.install;i.keys=fault::kOwnedKeys;i.filter_ids=e.midpoint.filter_ids;i.filter_readbacks.fill(true);
 i.dynamic_session=i.transaction_committed=i.provider_readback=i.sublayer_readback=i.activity_ready_published=true;
 i.engine_open=i.transaction_begin=i.transaction_commit={true,0};i.started=At(115);i.readback_finished=At(116);i.published=At(117);
 e.budget={110,111,fault::kExecutionMs,fault::kCleanupMs};
 auto& r=e.release;r.attempted=r.gate_compare_exchange_succeeded=true;
 r.worker_alive_from_held_handle=r.supervisor_alive_from_held_handle=r.parent_alive=true;
 r.payload_published_before_release=true;r.release_count=1;r.released=At(128);r.worker_acknowledged=At(129);
 auto& p=e.park;p.entered=At(130);p.context_started_tick=111;p.context_execution_ms=fault::kExecutionMs;
 p.requested_sleep_ms=fault::kParkMs;p.publication_count=1;p.published=true;
 auto& c=e.control;c.publisher=parent_id;c.supervisor_source_handle=1010;c.worker_source_handle=1011;
 c.mapping_created_by_outer=c.mapping_passed_only_to_parent=true;
 c.protocol_magic_valid=c.protocol_bytes_valid=c.protocol_version_valid=c.nonce_matches=true;
 c.publisher_identity_matches_held_parent=c.parent_records_match_snapshot=true;
 c.snapshot_copied_once=c.snapshot_stable=c.immutable_after_publication=true;
 c.ready_compare_exchange_succeeded=c.ready_event_observed=true;c.publication_count=1;
 c.parent_held_fault_job_at_publication=c.fault_job_membership_rechecked=true;
 c.fault_job_active_query={true,0};c.fault_job_active_processes=2;
 c.sentinel_identity={90,epoch};c.sentinel_wait_parent=outer_id;c.sentinel_fault_membership_query={true,0};
 c.sentinel_membership_from_held_handle=c.sentinel_identity_checked=c.sentinel_alive=true;
 c.sentinel_checked=At(131);c.published=At(132);c.observed=At(133);
 auto& t=e.transfer;t.source_parent=parent_id;t.supervisor={21,epoch};t.worker={22,epoch};
 t.supervisor_source_handle=c.supervisor_source_handle;t.worker_source_handle=c.worker_source_handle;
 t.held_created_parent_used=t.only_process_handles_requested=true;
 t.supervisor_duplicate_succeeded=t.worker_duplicate_succeeded=true;
 t.restricted_synchronize_query_only=t.duplicates_noninheritable=true;t.duplicate_call_count=2;
 t.supervisor_handle_held=t.worker_handle_held=true;
 t.supervisor_process_id_queried=t.worker_process_id_queried=true;
 t.supervisor_creation_time_queried=t.worker_creation_time_queried=true;
 t.supervisor_image_queried=t.worker_image_queried=true;
 t.supervisor_image_matches_pin=t.worker_image_matches_pin=true;
 t.native_shared_identities_match=t.control_identities_match=true;
 t.supervisor_alive_from_held_handle=t.worker_alive_from_held_handle=true;t.started=At(134);t.finished=At(135);
 auto& o=e.outer;o.identity=outer_id;o.created_parent=parent_id;
 o.own_handle_held=o.identity_checked=o.image_pinned=o.image_hash_matched=true;
 o.alive_before_kill=o.alive_after_final=true;
 o.parent_created_by_outer=o.parent_created_in_observer_job=o.parent_handle_held=o.parent_identity_checked=o.parent_image_matches_pin=true;
 o.observer_job_cookie=2000;o.observer_job_created_by_outer=o.observer_job_handle_held=o.observer_job_held_until_empty=true;
 o.parent_membership_from_held_handle=o.supervisor_membership_from_held_handle=o.worker_membership_from_held_handle=true;
 o.parent_membership_query=o.supervisor_membership_query=o.worker_membership_query={true,0};
 o.parent_in_observer_job=o.supervisor_in_observer_job=o.worker_in_observer_job=true;
 o.observer_before_query=o.observer_empty_query={true,0};o.observer_active_before=3;o.observer_active_after=0;
 o.final_observation_attempted=true;o.started=At(90);o.memberships_checked=At(136);o.observer_empty_observed=At(147);o.finished=At(164);
 auto& k=e.kill;k.caller=outer_id;k.target=parent_id;k.outer_owned_call=k.held_created_parent_handle=k.exact_pinned_parent_handle=true;
 k.parent_alive_from_held_handle=k.supervisor_alive_from_held_handle=k.worker_alive_from_held_handle=true;
 k.attempted=k.terminate_process_returned_success=true;k.kill_count=1;k.requested_exit_code=fault::kParentKillExit;
 k.before=At(138);k.called=At(139);k.returned=At(140);
 k.raw_shared_outcome_before=k.raw_shared_outcome_after=fault::kPendingOutcome;
 k.shared_worker_exit_before=k.shared_worker_exit_after=fault::kSharedWorkerExitPending;
 k.raw_shared_payload_stable_before=k.raw_shared_payload_stable_after=true;
 auto& f=e.fault;f.tree.pins=Pins(21,112);f.tree.started=At(110);f.tree.parent_exited=At(141);
 f.tree.supervisor_exited=At(142);f.tree.worker_exited=At(143);f.tree.finished=At(148);
 f.tree.parent_exit_observed=f.tree.supervisor_exit_observed=f.tree.worker_exit_observed=true;
 f.tree.identities_rechecked_from_held_handles=true;f.tree.parent_exit=fault::kParentKillExit;
 f.process.attempted=f.process.payload_stable=f.process.worker_stopped=f.process.job_empty=true;
 f.process.outcome=fault::kPendingOutcome;f.process.worker_exit=0;f.process.supervisor_exit=0;
 auto& j=f.tested_job;j.created_by_parent_only=j.not_inherited_by_outer=j.not_duplicated_to_outer=true;
 j.not_opened_by_outer=j.no_retained_outer_handle=j.source_ownership_premise_reviewed=true;
 j.unavailable_reason=fault::TestedJobUnavailableReason::OWNER_TERMINATED_NO_RETAINED_HANDLE;
 auto& s=e.sentinel;s.represented=true;s.identity=c.sentinel_identity;s.parent_identity=outer_id;
 s.own_job_cookie=3000;s.private_stop_event_cookie=s.signaled_stop_event_cookie=3001;
 s.before_observer_job_cookie=s.at_empty_observer_job_cookie=o.observer_job_cookie;
 s.handle_held=s.identity_checked_before=s.identity_checked_after=true;
 s.image_matches_pin_before=s.image_matches_pin_after=s.outer_created=true;
 s.own_job_created_by_outer=s.own_job_held_until_empty=s.created_in_own_job=true;
 s.own_job_membership_confirmed=s.private_stop_event_created_by_outer=s.private_stop_event_held=true;
 s.alive_before=s.alive_at_observer_job_empty=s.alive_after=true;
 s.before_membership_from_held_handle=s.at_empty_membership_from_held_handle=true;
 s.stopped_by_private_event=s.exit_observed=true;
 s.own_job_membership_query=s.before_membership_query=s.at_empty_membership_query={true,0};
 s.stop_signal=s.own_job_empty_query={true,0};s.stop_count=1;s.exit_code=0;s.own_job_active_processes=0;
 s.started=At(95);s.alive_before_at=At(137);s.at_observer_job_empty=At(149);s.alive_after_at=At(158);
 s.stop_at=At(159);s.exited_at=At(160);s.own_job_empty_at=At(161);s.finished_at=At(162);
 return e;
}
void BroadClaimsFalse(const fault::Assessment& a){
 Check(!a.ordinary_run_succeeded&&!a.process_identity_proved&&!a.pid_attribution_proved&&
  !a.hard_deadline_proved&&!a.persistent_network_fail_closed_proved&&!a.production_authorized&&
  !a.exclusive_kill_on_close_causality_proved);
}
void Accept(const fault::Evidence& e){++accepted_constructions;const auto a=fault::Assess(e);
 if(!a.cleanup_sample_accepted){throw std::runtime_error("accept construction "+std::to_string(accepted_constructions));}
 Check(a.cleanup_sample_accepted);BroadClaimsFalse(a);}
void Reject(const fault::Evidence& e){++mutation_cases;const auto a=fault::Assess(e);
 Check(!a.cleanup_sample_accepted);BroadClaimsFalse(a);}
using Change=std::function<void(fault::Evidence&)>;
void RejectChanges(const std::vector<Change>& changes){for(const auto& change:changes){auto e=Good();change(e);Reject(e);}}
void BoolMutations();
}
int main(){
 const auto good=Good();Accept(good);const auto a=fault::Assess(good);
 Check(a.release_admissible&&a.budget_admissible&&a.park_observed&&a.control_admissible&&a.transfer_admissible&&
  a.kill_admissible&&a.parent_death_observed&&a.outer_job_empty&&a.six_keys_absent&&
  a.sentinel_survived&&a.sentinel_reaped&&a.source_ownership_premise);
 Check(!good.fault.process.VerifiedDelivery());Check(fault::ReadyToKill(good,good.kill.before));
 Check(!fault::Assess({}).cleanup_sample_accepted&&!fault::ReadyToKill({},{}));
 Check(fault::kParentKillExit==96&&fault::kParentExitedOutcome==4&&fault::kParkMs==45000);
 BoolMutations();
 // All canonical GUID bytes participate, including provider and sublayer bytes.
 for(unsigned source=0;source<4;++source)for(std::size_t key=0;key<6;++key)for(std::size_t byte=0;byte<16;++byte){
  auto e=good;auto& keys=source==0?e.initial.keys:source==1?e.midpoint.keys:source==2?e.final.keys:e.install.keys;
  keys[key][byte]^=1;Reject(e);
 }
 for(unsigned source=0;source<3;++source)for(std::size_t key=0;key<6;++key)for(unsigned defect=0;defect<6;++defect){
  auto e=good;auto& o=source==0?e.initial:source==1?e.midpoint:e.final;auto& row=o.recovery.keys[key];
  switch(defect){case 0:row.query.attempted=false;break;case 1:row.query.error=5;break;
   case 2:row.result_returned=!row.result_returned;break;case 3:row.state=cng::p0::ObjectState::QueryFailed;break;
   case 4:row.kind=row.kind==cng::p0::ObjectKind::Filter?cng::p0::ObjectKind::Provider:cng::p0::ObjectKind::Filter;break;
   default:row.suffix=0xff;break;}Reject(e);
 }
 for(unsigned source=0;source<3;++source){
  for(unsigned field=0;field<4;++field)for(unsigned defect=0;defect<2;++defect){auto e=good;auto& o=source==0?e.initial:source==1?e.midpoint:e.final;
   cng::p0::ApiStatus* statuses[]={&o.recovery.engine_open,&o.recovery.snapshot_begin,&o.recovery.snapshot_end,&o.recovery.engine_close};
   if(defect==0)statuses[field]->attempted=false;else statuses[field]->error=5;Reject(e);}
  auto e=good;auto& o=source==0?e.initial:source==1?e.midpoint:e.final;o.recovery.engine_returned=false;Reject(e);
  for(unsigned defect=0;defect<15;++defect){e=good;auto& p=(source==0?e.initial:source==1?e.midpoint:e.final).recovery.process;
   switch(defect){case 0:p.attempted=false;break;case 1:p.payload_stable=false;break;case 2:p.completed=false;break;
    case 3:p.worker_stopped=false;break;case 4:p.job_empty=false;break;case 5:p.expected_exit=false;break;
    case 6:p.outcome=0;break;case 7:p.worker_exit=1;break;case 8:p.supervisor_exit=1;break;
    case 9:p.error=5;break;case 10:p.worker_error=5;break;case 11:p.supervisor_error=5;break;
    case 12:p.cleanup_error=5;break;case 13:p.outcome=4;break;default:p.worker_exit=259;break;}Reject(e);}
 }
 // Every pin and observation tree uses already-held handles and exact images.
 for(unsigned source=0;source<4;++source)for(unsigned defect=0;defect<22;++defect){
  auto e=good;auto& p=source==0?e.initial.tree.pins:source==1?e.midpoint.tree.pins:source==2?e.final.tree.pins:e.fault.tree.pins;
  switch(defect){case 0:p.parent.pid=0;break;case 1:p.parent.created_filetime=0;break;case 2:p.supervisor.pid=0;break;
   case 3:p.supervisor.created_filetime=0;break;case 4:p.worker.pid=0;break;case 5:p.worker.created_filetime=0;break;
   case 6:p.worker=p.supervisor;break;case 7:p.parent_handle_held=false;break;case 8:p.supervisor_handle_held=false;break;
   case 9:p.worker_handle_held=false;break;case 10:p.parent_identity_checked=false;break;case 11:p.supervisor_identity_checked=false;break;
   case 12:p.worker_identity_checked=false;break;case 13:p.parent_image_pinned=false;break;case 14:p.image_hash_matched=false;break;
   case 15:p.supervisor_image_matches_pin=false;break;case 16:p.worker_image_matches_pin=false;break;
   case 17:p.supervisor_created_in_rescue_job=false;break;case 18:p.worker_created_in_inner_job=false;break;
   case 19:p.worker_in_rescue_job=false;break;case 20:p.parent_alive_when_pinned=false;break;default:p.error=5;break;}
  Reject(e);
 }
 for(unsigned source=0;source<3;++source)for(unsigned defect=0;defect<11;++defect){auto e=good;auto& t=source==0?e.initial.tree:source==1?e.midpoint.tree:e.final.tree;
  switch(defect){case 0:t.parent_alive_at_finish=false;break;case 1:t.worker_exit_observed=false;break;case 2:t.supervisor_exit_observed=false;break;
   case 3:t.identities_rechecked_from_held_handles=false;break;case 4:t.rescue_job_held_until_empty=false;break;
   case 5:t.rescue_job_query_succeeded=false;break;case 6:t.rescue_active_processes=1;break;case 7:t.error=5;break;
   case 8:t.emergency_cleanup=true;break;case 9:t.job_closed_before_empty=true;break;
   default:t.pins.worker.created_filetime=t.pins.pinned.utc_filetime+1;break;}Reject(e);}
 for(unsigned first=0;first<4;++first)for(unsigned second=first+1;second<4;++second)for(unsigned pair=0;pair<4;++pair){
  auto e=good;fault::PinnedTree* trees[]={&e.initial.tree.pins,&e.midpoint.tree.pins,&e.final.tree.pins,&e.fault.tree.pins};
  (pair<2?trees[second]->worker:trees[second]->supervisor)=pair%2==0?trees[first]->worker:trees[first]->supervisor;Reject(e);}
 // Every independently transferred identity must match the immutable pins.
 for(unsigned source=0;source<9;++source)for(unsigned member=0;member<2;++member){auto e=good;
  fault::Identity* ids[]={&e.control.publisher,&e.transfer.source_parent,&e.transfer.supervisor,&e.transfer.worker,
   &e.outer.created_parent,&e.kill.caller,&e.kill.target,&e.control.sentinel_identity,&e.control.sentinel_wait_parent};
  if(member==0)++ids[source]->pid;else ++ids[source]->created_filetime;Reject(e);}
 for(unsigned source=0;source<4;++source)for(unsigned role=0;role<3;++role){auto e=good;
  const fault::PinnedTree* trees[]={&e.initial.tree.pins,&e.midpoint.tree.pins,&e.final.tree.pins,&e.fault.tree.pins};
  e.sentinel.identity=role==0?trees[source]->parent:role==1?trees[source]->supervisor:trees[source]->worker;
  e.control.sentinel_identity=e.sentinel.identity;Reject(e);}
 for(unsigned field=0;field<4;++field){auto e=good;e.install.filter_ids[field]=0;Reject(e);
  e=good;e.midpoint.filter_ids[field]+=100;Reject(e);e=good;e.install.filter_readbacks[field]=false;Reject(e);
  e=good;e.install.filter_ids[field]=e.install.filter_ids[(field+1)%4];Reject(e);
  e=good;e.initial.filter_ids[field]=1;Reject(e);e=good;e.final.filter_ids[field]=1;Reject(e);}
 RejectChanges({
  [](auto& e){e.install.dynamic_session=false;},[](auto& e){e.install.transaction_committed=false;},
  [](auto& e){e.install.provider_readback=false;},[](auto& e){e.install.sublayer_readback=false;},
  [](auto& e){e.install.activity_ready_published=false;},[](auto& e){e.install.error=5;},
  [](auto& e){e.install.engine_open.attempted=false;},[](auto& e){e.install.engine_open.error=5;},
  [](auto& e){e.install.transaction_begin.attempted=false;},[](auto& e){e.install.transaction_begin.error=5;},
  [](auto& e){e.install.transaction_commit.attempted=false;},[](auto& e){e.install.transaction_commit.error=5;},
  [](auto& e){e.install.transaction_abort.attempted=true;},[](auto& e){e.install.transaction_abort.error=5;},
  [](auto& e){e.install.close_attempted=true;},[](auto& e){e.install.close_completed=true;},[](auto& e){e.install.close_error=5;},
  [](auto& e){e.budget.parent_started_tick=0;},[](auto& e){e.budget.supervisor_started_tick=0;},
  [](auto& e){e.budget.execution_ms--;},[](auto& e){e.budget.cleanup_ms--;},
  [](auto& e){e.budget.supervisor_started_tick=e.budget.parent_started_tick-1;},
  [](auto& e){e.budget.supervisor_started_tick=e.budget.parent_started_tick+fault::kMaximumStartupOffsetMs+1;},
  [](auto& e){e.budget.parent_started_tick=(std::numeric_limits<std::uint64_t>::max)();},
  [](auto& e){e.budget.supervisor_started_tick=(std::numeric_limits<std::uint64_t>::max)();},
  [](auto& e){e.release.release_count=0;},[](auto& e){e.release.release_count=2;},[](auto& e){e.release.error=5;},
  [](auto& e){e.park.context_started_tick++;},[](auto& e){e.park.context_execution_ms--;},
  [](auto& e){e.park.requested_sleep_ms--;},[](auto& e){e.park.publication_count=0;},
  [](auto& e){e.park.publication_count=2;},[](auto& e){e.park.fallback_exit_code=28;},[](auto& e){e.park.fallback_exit_at=At(132);},
  [](auto& e){e.control.publisher.pid++;},[](auto& e){e.control.supervisor_source_handle=0;},
  [](auto& e){e.control.worker_source_handle=e.control.supervisor_source_handle;},
  [](auto& e){e.control.publication_count=0;},[](auto& e){e.control.publication_count=2;},
  [](auto& e){e.control.error=5;},[](auto& e){e.control.protocol_error=5;},[](auto& e){e.control.transport_error=5;},
  [](auto& e){e.control.fault_job_active_processes=0;},[](auto& e){e.control.fault_job_active_processes=3;},
  [](auto& e){e.control.sentinel_identity.pid++;},[](auto& e){e.control.sentinel_wait_parent=parent_id;},
  [](auto& e){e.transfer.source_parent.pid++;},[](auto& e){e.transfer.supervisor.pid++;},
  [](auto& e){e.transfer.worker.created_filetime++;},[](auto& e){e.transfer.supervisor_source_handle++;},
  [](auto& e){e.transfer.worker_source_handle++;},[](auto& e){e.transfer.duplicate_call_count=1;},
  [](auto& e){e.transfer.duplicate_call_count=3;},[](auto& e){e.transfer.error=5;},
  [](auto& e){e.outer.identity=parent_id;},[](auto& e){e.outer.created_parent.created_filetime++;},
  [](auto& e){e.outer.observer_job_cookie=0;},[](auto& e){e.outer.observer_active_before=2;},
  [](auto& e){e.outer.observer_active_after=1;},[](auto& e){e.outer.error=5;},
  [](auto& e){e.outer.cleanup_error=5;},[](auto& e){e.outer.protocol_error=5;},[](auto& e){e.outer.transport_error=5;},
  [](auto& e){e.kill.caller=parent_id;},[](auto& e){e.kill.target=e.fault.tree.pins.supervisor;},
  [](auto& e){e.kill.kill_count=0;},[](auto& e){e.kill.kill_count=2;},
  [](auto& e){e.kill.requested_exit_code=97;},[](auto& e){e.kill.error=5;},
  [](auto& e){e.kill.raw_shared_outcome_before=4;},[](auto& e){e.kill.shared_worker_exit_before=0;},
  [](auto& e){e.kill.raw_shared_outcome_after=1;},[](auto& e){e.kill.raw_shared_outcome_after=2;},
  [](auto& e){e.kill.raw_shared_outcome_after=3;},[](auto& e){e.kill.raw_shared_outcome_after=5;},
  [](auto& e){e.kill.shared_worker_exit_after=123;},
  [](auto& e){e.kill.raw_shared_outcome_after=4;e.fault.process.outcome=4;e.kill.shared_worker_exit_after=0;},
  [](auto& e){e.fault.tree.parent_exit=0;},[](auto& e){e.fault.tree.parent_exit=97;},[](auto& e){e.fault.tree.error=5;},
  [](auto& e){e.fault.process.outcome=4;},[](auto& e){e.fault.process.error=5;},
  [](auto& e){e.fault.process.worker_error=5;},[](auto& e){e.fault.process.supervisor_error=5;},
  [](auto& e){e.fault.process.cleanup_error=5;},[](auto& e){e.fault.close_error=5;},
  [](auto& e){e.fault.probe_invocations=1;},[](auto& e){e.fault.listener_starts=1;},
  [](auto& e){e.fault.tested_job.active_processes=0;},
  [](auto& e){e.fault.tested_job.unavailable_reason=fault::TestedJobUnavailableReason::Unset;},
  [](auto& e){e.fault.tested_job.error=5;},
  [](auto& e){e.sentinel.identity.pid=0;},[](auto& e){e.sentinel.identity.created_filetime=0;},
  [](auto& e){e.sentinel.parent_identity=parent_id;},[](auto& e){e.sentinel.own_job_cookie=0;},
  [](auto& e){e.sentinel.own_job_cookie=e.outer.observer_job_cookie;},
  [](auto& e){e.sentinel.private_stop_event_cookie=0;},
  [](auto& e){e.sentinel.private_stop_event_cookie=e.sentinel.own_job_cookie;e.sentinel.signaled_stop_event_cookie=e.sentinel.own_job_cookie;},
  [](auto& e){e.sentinel.private_stop_event_cookie=e.outer.observer_job_cookie;e.sentinel.signaled_stop_event_cookie=e.outer.observer_job_cookie;},[](auto& e){e.sentinel.signaled_stop_event_cookie++;},
  [](auto& e){e.sentinel.before_observer_job_cookie++;},[](auto& e){e.sentinel.at_empty_observer_job_cookie++;},
  [](auto& e){e.sentinel.stop_count=0;},[](auto& e){e.sentinel.stop_count=2;},
  [](auto& e){e.sentinel.exit_code=86;},[](auto& e){e.sentinel.own_job_active_processes=1;},[](auto& e){e.sentinel.error=5;},
  [](auto& e){e.final.tree.pins.parent=parent_id;},
  [](auto& e){e.fault.tree.started=At(e.initial.tree.finished.monotonic_ms-1);},
  [](auto& e){e.kill.returned=At(e.budget.supervisor_started_tick+fault::kExecutionMs-fault::kMinimumKillRemainingMs+1);},
  [](auto& e){e.kill.returned=At(e.outer.started.monotonic_ms+fault::kOuterTotalMs-fault::kOuterMinimumKillRemainingMs+1);},
  [](auto& e){e.outer.finished=At(e.outer.started.monotonic_ms+fault::kOuterTotalMs+1);},
  [](auto& e){e.outer.started.monotonic_ms=(std::numeric_limits<std::uint64_t>::max)();},
  [](auto& e){e.final={};},[](auto& e){e.control={};},[](auto& e){e.transfer={};},[](auto& e){e.sentinel={};}
 });
 // Every required API status is separately mutated for omission and error.
 using StatusPick=std::function<cng::p0::ApiStatus&(fault::Evidence&)>;
 const std::vector<StatusPick> statuses={
  [](auto& e)->auto&{return e.control.fault_job_active_query;},
  [](auto& e)->auto&{return e.control.sentinel_fault_membership_query;},
  [](auto& e)->auto&{return e.outer.parent_membership_query;},
  [](auto& e)->auto&{return e.outer.supervisor_membership_query;},
  [](auto& e)->auto&{return e.outer.worker_membership_query;},
  [](auto& e)->auto&{return e.outer.observer_before_query;},
  [](auto& e)->auto&{return e.outer.observer_empty_query;},
  [](auto& e)->auto&{return e.sentinel.own_job_membership_query;},
  [](auto& e)->auto&{return e.sentinel.before_membership_query;},
  [](auto& e)->auto&{return e.sentinel.at_empty_membership_query;},
  [](auto& e)->auto&{return e.sentinel.stop_signal;},
  [](auto& e)->auto&{return e.sentinel.own_job_empty_query;}
 };
 for(const auto& pick:statuses)for(unsigned defect=0;defect<2;++defect){auto e=good;
  if(defect==0)pick(e).attempted=false;else pick(e).error=5;Reject(e);}
 // Both clocks are required, and ties remain admissible. Every required moment
 // is checked independently; reversed operation pairs are checked below.
 using MomentPick=std::function<fault::Moment&(fault::Evidence&)>;
 const std::vector<MomentPick> moments={
  [](auto& e)->auto&{return e.initial.tree.started;},
  [](auto& e)->auto&{return e.initial.tree.pins.pinned;},
  [](auto& e)->auto&{return e.initial.tree.worker_exited;},
  [](auto& e)->auto&{return e.initial.tree.supervisor_exited;},
  [](auto& e)->auto&{return e.initial.tree.job_empty_observed;},
  [](auto& e)->auto&{return e.initial.tree.finished;},
  [](auto& e)->auto&{return e.initial.query_started;},
  [](auto& e)->auto&{return e.initial.query_finished;},
  [](auto& e)->auto&{return e.midpoint.tree.started;},
  [](auto& e)->auto&{return e.midpoint.tree.pins.pinned;},
  [](auto& e)->auto&{return e.midpoint.tree.worker_exited;},
  [](auto& e)->auto&{return e.midpoint.tree.supervisor_exited;},
  [](auto& e)->auto&{return e.midpoint.tree.job_empty_observed;},
  [](auto& e)->auto&{return e.midpoint.tree.finished;},
  [](auto& e)->auto&{return e.midpoint.query_started;},
  [](auto& e)->auto&{return e.midpoint.query_finished;},
  [](auto& e)->auto&{return e.final.tree.started;},
  [](auto& e)->auto&{return e.final.tree.pins.pinned;},
  [](auto& e)->auto&{return e.final.tree.worker_exited;},
  [](auto& e)->auto&{return e.final.tree.supervisor_exited;},
  [](auto& e)->auto&{return e.final.tree.job_empty_observed;},
  [](auto& e)->auto&{return e.final.tree.finished;},
  [](auto& e)->auto&{return e.final.query_started;},
  [](auto& e)->auto&{return e.final.query_finished;},
  [](auto& e)->auto&{return e.install.started;},
  [](auto& e)->auto&{return e.install.readback_finished;},
  [](auto& e)->auto&{return e.install.published;},
  [](auto& e)->auto&{return e.release.released;},
  [](auto& e)->auto&{return e.release.worker_acknowledged;},
  [](auto& e)->auto&{return e.park.entered;},
  [](auto& e)->auto&{return e.control.sentinel_checked;},
  [](auto& e)->auto&{return e.control.published;},
  [](auto& e)->auto&{return e.control.observed;},
  [](auto& e)->auto&{return e.transfer.started;},
  [](auto& e)->auto&{return e.transfer.finished;},
  [](auto& e)->auto&{return e.outer.started;},
  [](auto& e)->auto&{return e.outer.memberships_checked;},
  [](auto& e)->auto&{return e.outer.observer_empty_observed;},
  [](auto& e)->auto&{return e.outer.finished;},
  [](auto& e)->auto&{return e.kill.before;},
  [](auto& e)->auto&{return e.kill.called;},
  [](auto& e)->auto&{return e.kill.returned;},
  [](auto& e)->auto&{return e.fault.tree.started;},
  [](auto& e)->auto&{return e.fault.tree.pins.pinned;},
  [](auto& e)->auto&{return e.fault.tree.parent_exited;},
  [](auto& e)->auto&{return e.fault.tree.supervisor_exited;},
  [](auto& e)->auto&{return e.fault.tree.worker_exited;},
  [](auto& e)->auto&{return e.fault.tree.finished;},
  [](auto& e)->auto&{return e.sentinel.started;},
  [](auto& e)->auto&{return e.sentinel.alive_before_at;},
  [](auto& e)->auto&{return e.sentinel.at_observer_job_empty;},
  [](auto& e)->auto&{return e.sentinel.alive_after_at;},
  [](auto& e)->auto&{return e.sentinel.stop_at;},
  [](auto& e)->auto&{return e.sentinel.exited_at;},
  [](auto& e)->auto&{return e.sentinel.own_job_empty_at;},
  [](auto& e)->auto&{return e.sentinel.finished_at;}
 };
 for(const auto& pick:moments)for(unsigned clock=0;clock<2;++clock){auto e=good;
  (clock==0?pick(e).utc_filetime:pick(e).monotonic_ms)=0;Reject(e);}
 const std::vector<Change> tie_pairs={
  [](auto& e){e.fault.tree.started=e.initial.tree.finished;},
  [](auto& e){e.release.worker_acknowledged=e.release.released;},
  [](auto& e){e.control.published=e.control.sentinel_checked;},
  [](auto& e){e.control.observed=e.control.published;},
  [](auto& e){e.transfer.started=e.control.observed;},
  [](auto& e){e.outer.memberships_checked=e.transfer.finished;},
  [](auto& e){e.kill.called=e.kill.before;},
  [](auto& e){e.kill.returned=e.kill.called;},
  [](auto& e){e.fault.tree.parent_exited=e.kill.returned;},
  [](auto& e){e.outer.observer_empty_observed=e.fault.tree.worker_exited;},
  [](auto& e){e.final.tree.started=e.sentinel.at_observer_job_empty;},
  [](auto& e){e.sentinel.alive_after_at=e.final.tree.finished;},
  [](auto& e){e.sentinel.stop_at=e.sentinel.alive_after_at;}
 };
 // Start with ties (valid) for a single pair where possible; use one-clock
 // reversal from the preceding causal point for explicit rejection instead.
 RejectChanges({
  [](auto& e){e.release.worker_acknowledged.utc_filetime=e.release.released.utc_filetime-1;},
  [](auto& e){e.release.worker_acknowledged.monotonic_ms=e.release.released.monotonic_ms-1;},
  [](auto& e){e.control.published.utc_filetime=e.control.sentinel_checked.utc_filetime-1;},
  [](auto& e){e.control.observed.monotonic_ms=e.control.published.monotonic_ms-1;},
  [](auto& e){e.transfer.started.utc_filetime=e.control.observed.utc_filetime-1;},
  [](auto& e){e.outer.memberships_checked.monotonic_ms=e.transfer.finished.monotonic_ms-1;},
  [](auto& e){e.kill.called.utc_filetime=e.kill.before.utc_filetime-1;},
  [](auto& e){e.kill.returned.monotonic_ms=e.kill.called.monotonic_ms-1;},
  [](auto& e){e.fault.tree.parent_exited.utc_filetime=e.kill.returned.utc_filetime-1;},
  [](auto& e){e.outer.observer_empty_observed.monotonic_ms=e.fault.tree.worker_exited.monotonic_ms-1;},
  [](auto& e){e.final.tree.started.utc_filetime=e.outer.observer_empty_observed.utc_filetime-1;},
  [](auto& e){e.sentinel.alive_after_at.monotonic_ms=e.final.tree.finished.monotonic_ms-1;},
  [](auto& e){e.sentinel.stop_at.utc_filetime=e.sentinel.alive_after_at.utc_filetime-1;}
 });
 for(std::size_t n=0;n<tie_pairs.size();++n){auto e=good;tie_pairs[n](e);Accept(e);}
 // All actual signalled-handle DWORD exits remain representable, including259.
 const std::uint32_t actual_exits[]={0,1,28,33,98,259,0xffffffffu};
 for(auto value:actual_exits){auto e=good;e.fault.process.worker_exit=value;e.fault.process.supervisor_exit=value;Accept(e);
  e.kill.shared_worker_exit_after=value;Accept(e);}
 auto parent_observed=good;parent_observed.kill.raw_shared_outcome_after=fault::kParentExitedOutcome;
 parent_observed.fault.process.outcome=fault::kParentExitedOutcome;Accept(parent_observed);
 // Numerical PID reuse with a distinct held creation identity is independent.
 auto reused=good;reused.final.tree.pins.worker.pid=reused.initial.tree.pins.worker.pid;
 reused.final.tree.pins.worker.created_filetime++;Accept(reused);
 // Missing final data and death after commit/before ready preserve earlier
 // records. Neither partial path may become a successful cleanup sample.
 auto partial=good;partial.final={};const auto p=fault::Assess(partial);
 Check(p.release_admissible&&p.kill_admissible&&p.parent_death_observed&&p.outer_job_empty&&!p.six_keys_absent);
 Reject(partial);auto before_ready=good;before_ready.control={};before_ready.kill={};before_ready.final={};
 Check(base::Installed(before_ready.install)&&base::Present(before_ready.midpoint,before_ready.install.filter_ids));Reject(before_ready);
 // Inclusive software-budget edges; these predicates make no hard deadline claim.
 const auto& b=good.budget;
 Check(fault::BudgetAdmissible(b,At(b.supervisor_started_tick+fault::kExecutionMs-fault::kMinimumKillRemainingMs)));
 Check(!fault::BudgetAdmissible(b,At(b.supervisor_started_tick+fault::kExecutionMs-fault::kMinimumKillRemainingMs+1)));
 Check(fault::OuterBudgetAdmissible(good.outer,At(good.outer.started.monotonic_ms+fault::kOuterTotalMs-fault::kOuterMinimumKillRemainingMs)));
 Check(!fault::OuterBudgetAdmissible(good.outer,At(good.outer.started.monotonic_ms+fault::kOuterTotalMs-fault::kOuterMinimumKillRemainingMs+1)));
 std::cout<<"COMMITTED_PARENT_DEATH_V1_PURE_CHECKS="<<checks<<" PASS\n"
  <<"MUTATION_CASES="<<mutation_cases<<" ACCEPTED_CONSTRUCTIONS="<<accepted_constructions<<"\n";
}
namespace {
void BoolMutations(){
 {auto e=Good();e.release.attempted=!e.release.attempted;Reject(e);}
 {auto e=Good();e.release.gate_compare_exchange_succeeded=!e.release.gate_compare_exchange_succeeded;Reject(e);}
 {auto e=Good();e.release.worker_alive_from_held_handle=!e.release.worker_alive_from_held_handle;Reject(e);}
 {auto e=Good();e.release.supervisor_alive_from_held_handle=!e.release.supervisor_alive_from_held_handle;Reject(e);}
 {auto e=Good();e.release.parent_alive=!e.release.parent_alive;Reject(e);}
 {auto e=Good();e.release.payload_published_before_release=!e.release.payload_published_before_release;Reject(e);}
 {auto e=Good();e.park.published=!e.park.published;Reject(e);}
 {auto e=Good();e.park.fallback_exit_called=!e.park.fallback_exit_called;Reject(e);}
 {auto e=Good();e.park.alive_check_after_acknowledgement=!e.park.alive_check_after_acknowledgement;Reject(e);}
 {auto e=Good();e.control.mapping_created_by_outer=!e.control.mapping_created_by_outer;Reject(e);}
 {auto e=Good();e.control.mapping_passed_only_to_parent=!e.control.mapping_passed_only_to_parent;Reject(e);}
 {auto e=Good();e.control.protocol_magic_valid=!e.control.protocol_magic_valid;Reject(e);}
 {auto e=Good();e.control.protocol_bytes_valid=!e.control.protocol_bytes_valid;Reject(e);}
 {auto e=Good();e.control.protocol_version_valid=!e.control.protocol_version_valid;Reject(e);}
 {auto e=Good();e.control.nonce_matches=!e.control.nonce_matches;Reject(e);}
 {auto e=Good();e.control.publisher_identity_matches_held_parent=!e.control.publisher_identity_matches_held_parent;Reject(e);}
 {auto e=Good();e.control.parent_records_match_snapshot=!e.control.parent_records_match_snapshot;Reject(e);}
 {auto e=Good();e.control.snapshot_copied_once=!e.control.snapshot_copied_once;Reject(e);}
 {auto e=Good();e.control.snapshot_stable=!e.control.snapshot_stable;Reject(e);}
 {auto e=Good();e.control.immutable_after_publication=!e.control.immutable_after_publication;Reject(e);}
 {auto e=Good();e.control.ready_compare_exchange_succeeded=!e.control.ready_compare_exchange_succeeded;Reject(e);}
 {auto e=Good();e.control.ready_event_observed=!e.control.ready_event_observed;Reject(e);}
 {auto e=Good();e.control.parent_held_fault_job_at_publication=!e.control.parent_held_fault_job_at_publication;Reject(e);}
 {auto e=Good();e.control.fault_job_membership_rechecked=!e.control.fault_job_membership_rechecked;Reject(e);}
 {auto e=Good();e.control.sentinel_membership_from_held_handle=!e.control.sentinel_membership_from_held_handle;Reject(e);}
 {auto e=Good();e.control.sentinel_is_in_fault_job=!e.control.sentinel_is_in_fault_job;Reject(e);}
 {auto e=Good();e.control.sentinel_identity_checked=!e.control.sentinel_identity_checked;Reject(e);}
 {auto e=Good();e.control.sentinel_alive=!e.control.sentinel_alive;Reject(e);}
 {auto e=Good();e.transfer.held_created_parent_used=!e.transfer.held_created_parent_used;Reject(e);}
 {auto e=Good();e.transfer.only_process_handles_requested=!e.transfer.only_process_handles_requested;Reject(e);}
 {auto e=Good();e.transfer.supervisor_duplicate_succeeded=!e.transfer.supervisor_duplicate_succeeded;Reject(e);}
 {auto e=Good();e.transfer.worker_duplicate_succeeded=!e.transfer.worker_duplicate_succeeded;Reject(e);}
 {auto e=Good();e.transfer.restricted_synchronize_query_only=!e.transfer.restricted_synchronize_query_only;Reject(e);}
 {auto e=Good();e.transfer.duplicates_noninheritable=!e.transfer.duplicates_noninheritable;Reject(e);}
 {auto e=Good();e.transfer.supervisor_handle_held=!e.transfer.supervisor_handle_held;Reject(e);}
 {auto e=Good();e.transfer.worker_handle_held=!e.transfer.worker_handle_held;Reject(e);}
 {auto e=Good();e.transfer.supervisor_process_id_queried=!e.transfer.supervisor_process_id_queried;Reject(e);}
 {auto e=Good();e.transfer.worker_process_id_queried=!e.transfer.worker_process_id_queried;Reject(e);}
 {auto e=Good();e.transfer.supervisor_creation_time_queried=!e.transfer.supervisor_creation_time_queried;Reject(e);}
 {auto e=Good();e.transfer.worker_creation_time_queried=!e.transfer.worker_creation_time_queried;Reject(e);}
 {auto e=Good();e.transfer.supervisor_image_queried=!e.transfer.supervisor_image_queried;Reject(e);}
 {auto e=Good();e.transfer.worker_image_queried=!e.transfer.worker_image_queried;Reject(e);}
 {auto e=Good();e.transfer.supervisor_image_matches_pin=!e.transfer.supervisor_image_matches_pin;Reject(e);}
 {auto e=Good();e.transfer.worker_image_matches_pin=!e.transfer.worker_image_matches_pin;Reject(e);}
 {auto e=Good();e.transfer.native_shared_identities_match=!e.transfer.native_shared_identities_match;Reject(e);}
 {auto e=Good();e.transfer.control_identities_match=!e.transfer.control_identities_match;Reject(e);}
 {auto e=Good();e.transfer.supervisor_alive_from_held_handle=!e.transfer.supervisor_alive_from_held_handle;Reject(e);}
 {auto e=Good();e.transfer.worker_alive_from_held_handle=!e.transfer.worker_alive_from_held_handle;Reject(e);}
 {auto e=Good();e.fault.tested_job.created_by_parent_only=!e.fault.tested_job.created_by_parent_only;Reject(e);}
 {auto e=Good();e.fault.tested_job.not_inherited_by_outer=!e.fault.tested_job.not_inherited_by_outer;Reject(e);}
 {auto e=Good();e.fault.tested_job.not_duplicated_to_outer=!e.fault.tested_job.not_duplicated_to_outer;Reject(e);}
 {auto e=Good();e.fault.tested_job.not_opened_by_outer=!e.fault.tested_job.not_opened_by_outer;Reject(e);}
 {auto e=Good();e.fault.tested_job.no_retained_outer_handle=!e.fault.tested_job.no_retained_outer_handle;Reject(e);}
 {auto e=Good();e.fault.tested_job.source_ownership_premise_reviewed=!e.fault.tested_job.source_ownership_premise_reviewed;Reject(e);}
 {auto e=Good();e.fault.tested_job.empty_query_attempted=!e.fault.tested_job.empty_query_attempted;Reject(e);}
 {auto e=Good();e.fault.tested_job.active_available=!e.fault.tested_job.active_available;Reject(e);}
 {auto e=Good();e.outer.own_handle_held=!e.outer.own_handle_held;Reject(e);}
 {auto e=Good();e.outer.identity_checked=!e.outer.identity_checked;Reject(e);}
 {auto e=Good();e.outer.image_pinned=!e.outer.image_pinned;Reject(e);}
 {auto e=Good();e.outer.image_hash_matched=!e.outer.image_hash_matched;Reject(e);}
 {auto e=Good();e.outer.alive_before_kill=!e.outer.alive_before_kill;Reject(e);}
 {auto e=Good();e.outer.alive_after_final=!e.outer.alive_after_final;Reject(e);}
 {auto e=Good();e.outer.parent_created_by_outer=!e.outer.parent_created_by_outer;Reject(e);}
 {auto e=Good();e.outer.parent_created_in_observer_job=!e.outer.parent_created_in_observer_job;Reject(e);}
 {auto e=Good();e.outer.parent_handle_held=!e.outer.parent_handle_held;Reject(e);}
 {auto e=Good();e.outer.parent_identity_checked=!e.outer.parent_identity_checked;Reject(e);}
 {auto e=Good();e.outer.parent_image_matches_pin=!e.outer.parent_image_matches_pin;Reject(e);}
 {auto e=Good();e.outer.observer_job_created_by_outer=!e.outer.observer_job_created_by_outer;Reject(e);}
 {auto e=Good();e.outer.observer_job_handle_held=!e.outer.observer_job_handle_held;Reject(e);}
 {auto e=Good();e.outer.observer_job_held_until_empty=!e.outer.observer_job_held_until_empty;Reject(e);}
 {auto e=Good();e.outer.parent_membership_from_held_handle=!e.outer.parent_membership_from_held_handle;Reject(e);}
 {auto e=Good();e.outer.supervisor_membership_from_held_handle=!e.outer.supervisor_membership_from_held_handle;Reject(e);}
 {auto e=Good();e.outer.worker_membership_from_held_handle=!e.outer.worker_membership_from_held_handle;Reject(e);}
 {auto e=Good();e.outer.parent_in_observer_job=!e.outer.parent_in_observer_job;Reject(e);}
 {auto e=Good();e.outer.supervisor_in_observer_job=!e.outer.supervisor_in_observer_job;Reject(e);}
 {auto e=Good();e.outer.worker_in_observer_job=!e.outer.worker_in_observer_job;Reject(e);}
 {auto e=Good();e.outer.observer_job_closed_before_empty=!e.outer.observer_job_closed_before_empty;Reject(e);}
 {auto e=Good();e.outer.emergency_cleanup=!e.outer.emergency_cleanup;Reject(e);}
 {auto e=Good();e.outer.final_observation_attempted=!e.outer.final_observation_attempted;Reject(e);}
 {auto e=Good();e.kill.outer_owned_call=!e.kill.outer_owned_call;Reject(e);}
 {auto e=Good();e.kill.held_created_parent_handle=!e.kill.held_created_parent_handle;Reject(e);}
 {auto e=Good();e.kill.exact_pinned_parent_handle=!e.kill.exact_pinned_parent_handle;Reject(e);}
 {auto e=Good();e.kill.parent_alive_from_held_handle=!e.kill.parent_alive_from_held_handle;Reject(e);}
 {auto e=Good();e.kill.supervisor_alive_from_held_handle=!e.kill.supervisor_alive_from_held_handle;Reject(e);}
 {auto e=Good();e.kill.worker_alive_from_held_handle=!e.kill.worker_alive_from_held_handle;Reject(e);}
 {auto e=Good();e.kill.attempted=!e.kill.attempted;Reject(e);}
 {auto e=Good();e.kill.terminate_process_returned_success=!e.kill.terminate_process_returned_success;Reject(e);}
 {auto e=Good();e.kill.raw_shared_payload_stable_before=!e.kill.raw_shared_payload_stable_before;Reject(e);}
 {auto e=Good();e.kill.raw_shared_payload_stable_after=!e.kill.raw_shared_payload_stable_after;Reject(e);}
 {auto e=Good();e.fault.tree.parent_exit_observed=!e.fault.tree.parent_exit_observed;Reject(e);}
 {auto e=Good();e.fault.tree.supervisor_exit_observed=!e.fault.tree.supervisor_exit_observed;Reject(e);}
 {auto e=Good();e.fault.tree.worker_exit_observed=!e.fault.tree.worker_exit_observed;Reject(e);}
 {auto e=Good();e.fault.tree.identities_rechecked_from_held_handles=!e.fault.tree.identities_rechecked_from_held_handles;Reject(e);}
 {auto e=Good();e.fault.ordinary_run_succeeded=!e.fault.ordinary_run_succeeded;Reject(e);}
 {auto e=Good();e.fault.close_attempted=!e.fault.close_attempted;Reject(e);}
 {auto e=Good();e.fault.close_completed=!e.fault.close_completed;Reject(e);}
 {auto e=Good();e.sentinel.represented=!e.sentinel.represented;Reject(e);}
 {auto e=Good();e.sentinel.handle_held=!e.sentinel.handle_held;Reject(e);}
 {auto e=Good();e.sentinel.identity_checked_before=!e.sentinel.identity_checked_before;Reject(e);}
 {auto e=Good();e.sentinel.identity_checked_after=!e.sentinel.identity_checked_after;Reject(e);}
 {auto e=Good();e.sentinel.image_matches_pin_before=!e.sentinel.image_matches_pin_before;Reject(e);}
 {auto e=Good();e.sentinel.image_matches_pin_after=!e.sentinel.image_matches_pin_after;Reject(e);}
 {auto e=Good();e.sentinel.outer_created=!e.sentinel.outer_created;Reject(e);}
 {auto e=Good();e.sentinel.own_job_created_by_outer=!e.sentinel.own_job_created_by_outer;Reject(e);}
 {auto e=Good();e.sentinel.own_job_held_until_empty=!e.sentinel.own_job_held_until_empty;Reject(e);}
 {auto e=Good();e.sentinel.created_in_own_job=!e.sentinel.created_in_own_job;Reject(e);}
 {auto e=Good();e.sentinel.own_job_membership_confirmed=!e.sentinel.own_job_membership_confirmed;Reject(e);}
 {auto e=Good();e.sentinel.private_stop_event_created_by_outer=!e.sentinel.private_stop_event_created_by_outer;Reject(e);}
 {auto e=Good();e.sentinel.private_stop_event_held=!e.sentinel.private_stop_event_held;Reject(e);}
 {auto e=Good();e.sentinel.alive_before=!e.sentinel.alive_before;Reject(e);}
 {auto e=Good();e.sentinel.alive_at_observer_job_empty=!e.sentinel.alive_at_observer_job_empty;Reject(e);}
 {auto e=Good();e.sentinel.alive_after=!e.sentinel.alive_after;Reject(e);}
 {auto e=Good();e.sentinel.before_membership_from_held_handle=!e.sentinel.before_membership_from_held_handle;Reject(e);}
 {auto e=Good();e.sentinel.at_empty_membership_from_held_handle=!e.sentinel.at_empty_membership_from_held_handle;Reject(e);}
 {auto e=Good();e.sentinel.before_is_in_observer_job=!e.sentinel.before_is_in_observer_job;Reject(e);}
 {auto e=Good();e.sentinel.at_empty_is_in_observer_job=!e.sentinel.at_empty_is_in_observer_job;Reject(e);}
 {auto e=Good();e.sentinel.stopped_by_private_event=!e.sentinel.stopped_by_private_event;Reject(e);}
 {auto e=Good();e.sentinel.exit_observed=!e.sentinel.exit_observed;Reject(e);}
 {auto e=Good();e.sentinel.emergency_cleanup=!e.sentinel.emergency_cleanup;Reject(e);}
 {auto e=Good();e.sentinel.own_job_closed_before_empty=!e.sentinel.own_job_closed_before_empty;Reject(e);}
 // Native ProcessEvidence flags are deliberately not upgraded to delivery.
 {auto e=Good();e.fault.process.attempted=!e.fault.process.attempted;Reject(e);}
 {auto e=Good();e.fault.process.payload_stable=!e.fault.process.payload_stable;Reject(e);}
 {auto e=Good();e.fault.process.completed=!e.fault.process.completed;Reject(e);}
 {auto e=Good();e.fault.process.worker_stopped=!e.fault.process.worker_stopped;Reject(e);}
 {auto e=Good();e.fault.process.job_empty=!e.fault.process.job_empty;Reject(e);}
 {auto e=Good();e.fault.process.expected_exit=!e.fault.process.expected_exit;Reject(e);}
}
}
