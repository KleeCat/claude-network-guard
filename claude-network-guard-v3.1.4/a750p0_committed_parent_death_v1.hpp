#pragma once
// Portable admission for a finite committed Parent-death cleanup sample.
// This file performs no I/O; fabricated records are fixtures, never native proof.
#include "a750p0_committed_worker_exit_v1.hpp"
#include <limits>

namespace cng::p0::committed_parent_death_v1 {
namespace base=committed_worker_exit_v1;
using base::Identity;using base::Keys;using base::Moment;using base::Observation;
using base::InstallReadback;using base::PinnedTree;
inline constexpr auto kOwnedKeys=base::kOwnedKeys;
inline constexpr std::uint32_t kPendingOutcome=0,kParentExitedOutcome=4;
inline constexpr std::uint32_t kSharedWorkerExitPending=259,kParentKillExit=96,kFallbackExit=28;
inline constexpr std::uint32_t kExecutionMs=30000,kCleanupMs=10000,kParkMs=45000;
inline constexpr std::uint32_t kMaximumStartupOffsetMs=5000,kMinimumKillRemainingMs=5000;
inline constexpr std::uint32_t kOuterTotalMs=60000,kOuterMinimumKillRemainingMs=30000;
inline constexpr std::uint32_t kUnavailableActive=(std::numeric_limits<std::uint32_t>::max)();
inline bool Succeeded(ApiStatus s) noexcept{return s.attempted&&!s.error;}
struct Budget {
 std::uint64_t parent_started_tick=0,supervisor_started_tick=0;
 std::uint32_t execution_ms=0,cleanup_ms=0;
};
struct FaultRelease {
 bool attempted=false,gate_compare_exchange_succeeded=false;
 bool worker_alive_from_held_handle=false,supervisor_alive_from_held_handle=false,parent_alive=false;
 bool payload_published_before_release=false;
 std::uint32_t release_count=0,error=0;
 Moment released{},worker_acknowledged{};
};
struct ParkEvidence {
 Moment entered{};
 std::uint64_t context_started_tick=0;
 std::uint32_t context_execution_ms=0,requested_sleep_ms=0,publication_count=0;
 bool published=false,fallback_exit_called=false,alive_check_after_acknowledgement=false;
 std::uint32_t fallback_exit_code=0;Moment fallback_exit_at{};
};
// The Parent publishes one immutable control record. These facts describe
// validation performed by the native adapter, not a portable proof of IPC.
struct ParentReadyControl {
 Identity publisher{};
 std::uint64_t supervisor_source_handle=0,worker_source_handle=0;
 bool mapping_created_by_outer=false,mapping_passed_only_to_parent=false;
 bool protocol_magic_valid=false,protocol_bytes_valid=false,protocol_version_valid=false,nonce_matches=false;
 bool publisher_identity_matches_held_parent=false,parent_records_match_snapshot=false;
 bool snapshot_copied_once=false,snapshot_stable=false,immutable_after_publication=false;
 bool ready_compare_exchange_succeeded=false,ready_event_observed=false;
 std::uint32_t publication_count=0,error=0,protocol_error=0,transport_error=0;
 bool parent_held_fault_job_at_publication=false,fault_job_membership_rechecked=false;
 ApiStatus fault_job_active_query{};std::uint32_t fault_job_active_processes=kUnavailableActive;
 // Parent actually queried the held Outer-owned Sentinel while its Job lived.
 Identity sentinel_identity{},sentinel_wait_parent{};
 ApiStatus sentinel_fault_membership_query{};
 bool sentinel_membership_from_held_handle=false,sentinel_is_in_fault_job=false;
 bool sentinel_identity_checked=false,sentinel_alive=false;
 Moment sentinel_checked{},published{},observed{};
};
struct OuterTransfer {
 Identity source_parent{},supervisor{},worker{};
 std::uint64_t supervisor_source_handle=0,worker_source_handle=0;
 bool held_created_parent_used=false,only_process_handles_requested=false;
 bool supervisor_duplicate_succeeded=false,worker_duplicate_succeeded=false;
 bool restricted_synchronize_query_only=false,duplicates_noninheritable=false;
 std::uint32_t duplicate_call_count=0,error=0;
 bool supervisor_handle_held=false,worker_handle_held=false;
 bool supervisor_process_id_queried=false,worker_process_id_queried=false;
 bool supervisor_creation_time_queried=false,worker_creation_time_queried=false;
 bool supervisor_image_queried=false,worker_image_queried=false;
 bool supervisor_image_matches_pin=false,worker_image_matches_pin=false;
 bool native_shared_identities_match=false,control_identities_match=false;
 bool supervisor_alive_from_held_handle=false,worker_alive_from_held_handle=false;
 Moment started{},finished{};
};
enum class TestedJobUnavailableReason:std::uint32_t {
 Unset=0,OWNER_TERMINATED_NO_RETAINED_HANDLE=1
};
struct TestedJobEvidence {
 // A source-ownership premise is deliberately narrower than causality proof.
 bool created_by_parent_only=false,not_inherited_by_outer=false;
 bool not_duplicated_to_outer=false,not_opened_by_outer=false,no_retained_outer_handle=false;
 bool source_ownership_premise_reviewed=false;
 bool empty_query_attempted=false,active_available=false;
 std::uint32_t active_processes=kUnavailableActive;
 TestedJobUnavailableReason unavailable_reason=TestedJobUnavailableReason::Unset;
 std::uint32_t error=0;
};
struct OuterEvidence {
 Identity identity{},created_parent{};
 bool own_handle_held=false,identity_checked=false,image_pinned=false,image_hash_matched=false;
 bool alive_before_kill=false,alive_after_final=false;
 bool parent_created_by_outer=false,parent_created_in_observer_job=false;
 bool parent_handle_held=false,parent_identity_checked=false,parent_image_matches_pin=false;
 std::uint64_t observer_job_cookie=0;
 bool observer_job_created_by_outer=false,observer_job_handle_held=false,observer_job_held_until_empty=false;
 bool parent_membership_from_held_handle=false,supervisor_membership_from_held_handle=false,worker_membership_from_held_handle=false;
 ApiStatus parent_membership_query{},supervisor_membership_query{},worker_membership_query{};
 bool parent_in_observer_job=false,supervisor_in_observer_job=false,worker_in_observer_job=false;
 ApiStatus observer_before_query{},observer_empty_query{};
 std::uint32_t observer_active_before=kUnavailableActive,observer_active_after=kUnavailableActive;
 bool observer_job_closed_before_empty=false,emergency_cleanup=false;
 bool final_observation_attempted=false;
 std::uint32_t error=0,cleanup_error=0,protocol_error=0,transport_error=0;
 Moment started{},memberships_checked{},observer_empty_observed{},finished{};
};
struct ParentKillEvidence {
 Identity caller{},target{};
 bool outer_owned_call=false,held_created_parent_handle=false,exact_pinned_parent_handle=false;
 bool parent_alive_from_held_handle=false,supervisor_alive_from_held_handle=false,worker_alive_from_held_handle=false;
 bool attempted=false,terminate_process_returned_success=false;
 std::uint32_t kill_count=0,requested_exit_code=0,error=0;
 Moment before{},called{},returned{};
 std::uint32_t raw_shared_outcome_before=kUnavailableActive,raw_shared_outcome_after=kUnavailableActive;
 std::uint32_t shared_worker_exit_before=kUnavailableActive,shared_worker_exit_after=kUnavailableActive;
 bool raw_shared_payload_stable_before=false,raw_shared_payload_stable_after=false;
};
struct ParentDeathTree {
 PinnedTree pins{};
 Moment started{},parent_exited{},supervisor_exited{},worker_exited{},finished{};
 bool parent_exit_observed=false,supervisor_exit_observed=false,worker_exit_observed=false;
 bool identities_rechecked_from_held_handles=false;
 std::uint32_t parent_exit=kUnavailableActive,error=0;
};
struct ParentDeathEvidence {
 ParentDeathTree tree{};ProcessEvidence process{};
 TestedJobEvidence tested_job{};
 bool ordinary_run_succeeded=false,close_attempted=false,close_completed=false;
 std::uint32_t close_error=0,probe_invocations=0,listener_starts=0;
};
struct OuterSentinelEvidence {
 bool represented=false;
 Identity identity{},parent_identity{};
 std::uint64_t own_job_cookie=0,private_stop_event_cookie=0,signaled_stop_event_cookie=0;
 std::uint64_t before_observer_job_cookie=0,at_empty_observer_job_cookie=0;
 bool handle_held=false,identity_checked_before=false,identity_checked_after=false;
 bool image_matches_pin_before=false,image_matches_pin_after=false,outer_created=false;
 bool own_job_created_by_outer=false,own_job_held_until_empty=false,created_in_own_job=false;
 bool own_job_membership_confirmed=false,private_stop_event_created_by_outer=false,private_stop_event_held=false;
 bool alive_before=false,alive_at_observer_job_empty=false,alive_after=false;
 bool before_membership_from_held_handle=false,at_empty_membership_from_held_handle=false;
 bool before_is_in_observer_job=false,at_empty_is_in_observer_job=false;
 bool stopped_by_private_event=false,exit_observed=false,emergency_cleanup=false,own_job_closed_before_empty=false;
 ApiStatus own_job_membership_query{},before_membership_query{},at_empty_membership_query{};
 ApiStatus stop_signal{},own_job_empty_query{};
 std::uint32_t stop_count=0,exit_code=kUnavailableActive,own_job_active_processes=kUnavailableActive,error=0;
 Moment started{},alive_before_at{},at_observer_job_empty{},alive_after_at{};
 Moment stop_at{},exited_at{},own_job_empty_at{},finished_at{};
};
struct Evidence {
 Observation initial{},midpoint{},final{};InstallReadback install{};Budget budget{};
 FaultRelease release{};ParkEvidence park{};ParentReadyControl control{};
 OuterTransfer transfer{};OuterEvidence outer{};ParentKillEvidence kill{};
 ParentDeathEvidence fault{};OuterSentinelEvidence sentinel{};
};
struct Assessment {
 bool release_admissible=false,budget_admissible=false,park_observed=false;
 bool control_admissible=false,transfer_admissible=false,kill_admissible=false;
 bool parent_death_observed=false,outer_job_empty=false,six_keys_absent=false;
 bool sentinel_survived=false,sentinel_reaped=false,cleanup_sample_accepted=false;
 bool source_ownership_premise=false;
 bool ordinary_run_succeeded=false,process_identity_proved=false,pid_attribution_proved=false;
 bool hard_deadline_proved=false,persistent_network_fail_closed_proved=false,production_authorized=false;
 bool exclusive_kill_on_close_causality_proved=false;
};
inline bool ValidBudget(const Budget& b) noexcept {
 const auto maximum=(std::numeric_limits<std::uint64_t>::max)();
 return b.parent_started_tick&&b.supervisor_started_tick&&b.execution_ms==kExecutionMs&&
  b.cleanup_ms==kCleanupMs&&b.supervisor_started_tick>=b.parent_started_tick&&
  b.supervisor_started_tick-b.parent_started_tick<=kMaximumStartupOffsetMs&&
  b.supervisor_started_tick<=maximum-kExecutionMs&&
  b.parent_started_tick<=maximum-(kExecutionMs+kCleanupMs);
}
inline bool BudgetAdmissible(const Budget& b,Moment at) noexcept {
 return ValidBudget(b)&&base::Valid(at)&&at.monotonic_ms>=b.supervisor_started_tick&&
  at.monotonic_ms<=b.supervisor_started_tick+kExecutionMs-kMinimumKillRemainingMs;
}
inline bool OuterBudgetAdmissible(const OuterEvidence& o,Moment at) noexcept {
 const auto maximum=(std::numeric_limits<std::uint64_t>::max)();
 return base::Before(o.started,at)&&o.started.monotonic_ms<=maximum-kOuterTotalMs&&
  at.monotonic_ms-o.started.monotonic_ms<=kOuterTotalMs-kOuterMinimumKillRemainingMs;
}
inline bool ReadyToRelease(const Observation& initial,const InstallReadback& install,
 const Observation& midpoint,const PinnedTree& fault,const Budget& budget,Moment at) noexcept {
 return base::ReadyToRelease(initial,install,midpoint,fault)&&BudgetAdmissible(budget,at)&&
  budget.parent_started_tick<=fault.pinned.monotonic_ms&&
  budget.supervisor_started_tick<=fault.pinned.monotonic_ms;
}
inline bool ReleaseObserved(const Evidence& e) noexcept {
 const auto& r=e.release;
 return ReadyToRelease(e.initial,e.install,e.midpoint,e.fault.tree.pins,e.budget,r.released)&&
  base::Before(e.initial.tree.finished,e.fault.tree.started)&&
  base::Before(e.fault.tree.started,e.fault.tree.pins.pinned)&&
  e.fault.tree.started.monotonic_ms<=e.budget.parent_started_tick&&
  r.attempted&&r.gate_compare_exchange_succeeded&&r.worker_alive_from_held_handle&&
  r.supervisor_alive_from_held_handle&&r.parent_alive&&r.payload_published_before_release&&
  r.release_count==1&&!r.error&&base::Before(e.midpoint.tree.finished,r.released)&&
  base::Before(r.released,r.worker_acknowledged);
}
inline bool ParkObserved(const Evidence& e) noexcept {
 const auto& p=e.park;
 return ReleaseObserved(e)&&p.published&&p.publication_count==1&&
  p.context_started_tick==e.budget.supervisor_started_tick&&p.context_execution_ms==kExecutionMs&&
  p.requested_sleep_ms==kParkMs&&!p.alive_check_after_acknowledgement&&!p.fallback_exit_called&&
  !p.fallback_exit_code&&!p.fallback_exit_at.utc_filetime&&!p.fallback_exit_at.monotonic_ms&&
  base::Before(e.release.worker_acknowledged,p.entered)&&BudgetAdmissible(e.budget,p.entered);
}
inline bool SourceOwnershipPremise(const TestedJobEvidence& j) noexcept {
 return j.created_by_parent_only&&j.not_inherited_by_outer&&j.not_duplicated_to_outer&&
  j.not_opened_by_outer&&j.no_retained_outer_handle&&j.source_ownership_premise_reviewed&&!j.error;
}
inline bool TestedJobUnavailable(const TestedJobEvidence& j) noexcept {
 return SourceOwnershipPremise(j)&&!j.empty_query_attempted&&!j.active_available&&
  j.active_processes==kUnavailableActive&&
  j.unavailable_reason==TestedJobUnavailableReason::OWNER_TERMINATED_NO_RETAINED_HANDLE;
}
inline bool SentinelIndependent(const Evidence& e) noexcept {
 const auto& s=e.sentinel;
 if(!s.identity.Valid()||!base::Same(s.parent_identity,e.outer.identity)||
  base::Same(s.identity,e.outer.identity))return false;
 const PinnedTree* trees[]={&e.initial.tree.pins,&e.midpoint.tree.pins,&e.final.tree.pins,&e.fault.tree.pins};
 for(const auto* t:trees)if(base::Same(s.identity,t->parent)||base::Same(s.identity,t->supervisor)||
  base::Same(s.identity,t->worker))return false;
 return true;
}
inline bool ControlAdmissible(const Evidence& e) noexcept {
 const auto& c=e.control;
 return ParkObserved(e)&&SourceOwnershipPremise(e.fault.tested_job)&&
  base::Same(c.publisher,e.fault.tree.pins.parent)&&c.supervisor_source_handle&&c.worker_source_handle&&
  c.supervisor_source_handle!=c.worker_source_handle&&c.mapping_created_by_outer&&
  c.mapping_passed_only_to_parent&&c.protocol_magic_valid&&c.protocol_bytes_valid&&c.protocol_version_valid&&c.nonce_matches&&
  c.publisher_identity_matches_held_parent&&c.parent_records_match_snapshot&&c.snapshot_copied_once&&
  c.snapshot_stable&&c.immutable_after_publication&&c.ready_compare_exchange_succeeded&&
  c.ready_event_observed&&c.publication_count==1&&!c.error&&!c.protocol_error&&!c.transport_error&&
  c.parent_held_fault_job_at_publication&&c.fault_job_membership_rechecked&&
  Succeeded(c.fault_job_active_query)&&c.fault_job_active_processes==2&&
  SentinelIndependent(e)&&base::Same(c.sentinel_identity,e.sentinel.identity)&&
  base::Same(c.sentinel_wait_parent,e.outer.identity)&&Succeeded(c.sentinel_fault_membership_query)&&
  c.sentinel_membership_from_held_handle&&!c.sentinel_is_in_fault_job&&c.sentinel_identity_checked&&
  c.sentinel_alive&&base::Before(e.park.entered,c.sentinel_checked)&&
  base::Before(c.sentinel_checked,c.published)&&base::Before(c.published,c.observed);
}
inline bool TransferAdmissible(const Evidence& e) noexcept {
 const auto& t=e.transfer;const auto& p=e.fault.tree.pins;
 return ControlAdmissible(e)&&base::Same(t.source_parent,p.parent)&&
  base::Same(t.supervisor,p.supervisor)&&base::Same(t.worker,p.worker)&&
  t.supervisor_source_handle==e.control.supervisor_source_handle&&
  t.worker_source_handle==e.control.worker_source_handle&&t.held_created_parent_used&&
  t.only_process_handles_requested&&t.supervisor_duplicate_succeeded&&t.worker_duplicate_succeeded&&
  t.restricted_synchronize_query_only&&t.duplicates_noninheritable&&t.duplicate_call_count==2&&!t.error&&
  t.supervisor_handle_held&&t.worker_handle_held&&t.supervisor_process_id_queried&&t.worker_process_id_queried&&
  t.supervisor_creation_time_queried&&t.worker_creation_time_queried&&
  t.supervisor_image_queried&&t.worker_image_queried&&
  t.supervisor_image_matches_pin&&t.worker_image_matches_pin&&
  t.native_shared_identities_match&&t.control_identities_match&&
  t.supervisor_alive_from_held_handle&&t.worker_alive_from_held_handle&&
  base::Before(e.control.observed,t.started)&&base::Before(t.started,t.finished);
}
inline bool OuterBeforeValid(const Evidence& e,Moment at) noexcept {
 const auto& o=e.outer;const auto& p=e.fault.tree.pins;
 return TransferAdmissible(e)&&o.identity.Valid()&&!base::Same(o.identity,p.parent)&&
  !base::Same(o.identity,p.supervisor)&&!base::Same(o.identity,p.worker)&&
  base::Same(o.created_parent,p.parent)&&o.own_handle_held&&o.identity_checked&&
  o.image_pinned&&o.image_hash_matched&&o.alive_before_kill&&o.parent_created_by_outer&&
  o.parent_created_in_observer_job&&o.parent_handle_held&&o.parent_identity_checked&&
  o.parent_image_matches_pin&&o.observer_job_cookie&&o.observer_job_created_by_outer&&
  o.observer_job_handle_held&&o.parent_membership_from_held_handle&&
  o.supervisor_membership_from_held_handle&&o.worker_membership_from_held_handle&&
  Succeeded(o.parent_membership_query)&&Succeeded(o.supervisor_membership_query)&&
  Succeeded(o.worker_membership_query)&&o.parent_in_observer_job&&o.supervisor_in_observer_job&&
  o.worker_in_observer_job&&Succeeded(o.observer_before_query)&&o.observer_active_before==3&&
  !o.observer_job_closed_before_empty&&!o.emergency_cleanup&&!o.error&&!o.cleanup_error&&
  !o.protocol_error&&!o.transport_error&&o.identity.created_filetime<=o.started.utc_filetime&&
  o.identity.created_filetime<=p.parent.created_filetime&&
  base::Before(o.started,e.initial.tree.started)&&
  base::Before(e.transfer.finished,o.memberships_checked)&&base::Before(o.memberships_checked,at);
}
inline bool SentinelBeforeValid(const Evidence& e,Moment at) noexcept {
 const auto& s=e.sentinel;
 return SentinelIndependent(e)&&s.represented&&s.handle_held&&s.identity_checked_before&&
  s.image_matches_pin_before&&s.outer_created&&s.own_job_created_by_outer&&s.created_in_own_job&&
  Succeeded(s.own_job_membership_query)&&s.own_job_membership_confirmed&&
  s.private_stop_event_created_by_outer&&s.private_stop_event_held&&s.private_stop_event_cookie&&
  s.own_job_cookie&&s.own_job_cookie!=e.outer.observer_job_cookie&&
  s.private_stop_event_cookie!=s.own_job_cookie&&
  s.private_stop_event_cookie!=e.outer.observer_job_cookie&&
  s.before_observer_job_cookie==e.outer.observer_job_cookie&&Succeeded(s.before_membership_query)&&
  s.before_membership_from_held_handle&&!s.before_is_in_observer_job&&s.alive_before&&!s.error&&
  s.parent_identity.created_filetime<=s.identity.created_filetime&&
  s.identity.created_filetime<=s.started.utc_filetime&&base::Before(e.outer.started,s.started)&&
  base::Before(s.started,e.control.sentinel_checked)&&base::Before(e.control.observed,s.alive_before_at)&&
  base::Before(s.alive_before_at,at);
}
inline bool ReadyToKill(const Evidence& e,Moment at) noexcept {
 return OuterBeforeValid(e,at)&&SentinelBeforeValid(e,at)&&
  BudgetAdmissible(e.budget,at)&&OuterBudgetAdmissible(e.outer,at);
}
// ParentExited's frozen Supervisor branch never assigns worker_exit. Pending
// can retain 259 or an actual publication interrupted before the outcome write.
// The held Worker/Supervisor DWORD exits are never normalized to 98, 33 or 0.
inline bool RawPostAdmissible(const Evidence& e) noexcept {
 const auto& k=e.kill;
 return (k.raw_shared_outcome_after==kPendingOutcome&&
   (k.shared_worker_exit_after==kSharedWorkerExitPending||k.shared_worker_exit_after==e.fault.process.worker_exit))||
  (k.raw_shared_outcome_after==kParentExitedOutcome&&k.shared_worker_exit_after==kSharedWorkerExitPending);
}
inline bool KillObserved(const Evidence& e) noexcept {
 const auto& k=e.kill;
 return ReadyToKill(e,k.before)&&BudgetAdmissible(e.budget,k.called)&&BudgetAdmissible(e.budget,k.returned)&&
  OuterBudgetAdmissible(e.outer,k.called)&&OuterBudgetAdmissible(e.outer,k.returned)&&
  base::Same(k.caller,e.outer.identity)&&base::Same(k.target,e.fault.tree.pins.parent)&&
  k.outer_owned_call&&k.held_created_parent_handle&&k.exact_pinned_parent_handle&&
  k.parent_alive_from_held_handle&&k.supervisor_alive_from_held_handle&&k.worker_alive_from_held_handle&&
  k.attempted&&k.terminate_process_returned_success&&k.kill_count==1&&k.requested_exit_code==kParentKillExit&&
  !k.error&&base::Before(k.before,k.called)&&base::Before(k.called,k.returned)&&
  k.raw_shared_payload_stable_before&&k.raw_shared_payload_stable_after&&
  k.raw_shared_outcome_before==kPendingOutcome&&k.shared_worker_exit_before==kSharedWorkerExitPending&&
  RawPostAdmissible(e);
}
inline bool ParentDeathObserved(const Evidence& e) noexcept {
 const auto& t=e.fault.tree;const auto& p=e.fault.process;
 return KillObserved(e)&&base::ValidPins(t.pins)&&
  t.pins.parent.created_filetime<=t.started.utc_filetime&&t.parent_exit_observed&&t.parent_exit==kParentKillExit&&
  t.supervisor_exit_observed&&t.worker_exit_observed&&t.identities_rechecked_from_held_handles&&!t.error&&
  base::Before(e.kill.returned,t.parent_exited)&&base::Before(t.parent_exited,t.supervisor_exited)&&
  base::Before(t.parent_exited,t.worker_exited)&&base::Before(t.supervisor_exited,t.finished)&&
  base::Before(t.worker_exited,t.finished)&&p.attempted&&p.payload_stable&&!p.completed&&p.worker_stopped&&
  p.job_empty&&!p.expected_exit&&!p.VerifiedDelivery()&&p.outcome==e.kill.raw_shared_outcome_after&&
  !p.error&&!p.worker_error&&!p.supervisor_error&&!p.cleanup_error&&
  !e.fault.ordinary_run_succeeded&&!e.fault.close_attempted&&!e.fault.close_completed&&!e.fault.close_error&&
  !e.fault.probe_invocations&&!e.fault.listener_starts;
}
inline bool OuterJobEmpty(const Evidence& e) noexcept {
 const auto& o=e.outer;
 return ParentDeathObserved(e)&&TestedJobUnavailable(e.fault.tested_job)&&
  o.observer_job_held_until_empty&&Succeeded(o.observer_empty_query)&&o.observer_active_after==0&&
  !o.observer_job_closed_before_empty&&!o.emergency_cleanup&&
  base::Before(e.fault.tree.supervisor_exited,o.observer_empty_observed)&&
  base::Before(e.fault.tree.worker_exited,o.observer_empty_observed)&&
  base::Before(o.observer_empty_observed,e.fault.tree.finished);
}
inline bool FinalAbsent(const Evidence& e) noexcept {
 return OuterJobEmpty(e)&&e.outer.final_observation_attempted&&base::Absent(e.final)&&
  base::Same(e.final.tree.pins.parent,e.outer.identity)&&
  !base::Same(e.final.tree.pins.parent,e.fault.tree.pins.parent)&&
  base::DifferentChildren(e.final.tree.pins,e.initial.tree.pins)&&
  base::DifferentChildren(e.final.tree.pins,e.midpoint.tree.pins)&&
  base::DifferentChildren(e.final.tree.pins,e.fault.tree.pins)&&
  !base::Same(e.final.tree.pins.supervisor,e.fault.tree.pins.parent)&&
  !base::Same(e.final.tree.pins.worker,e.fault.tree.pins.parent)&&
  !base::Same(e.initial.tree.pins.supervisor,e.outer.identity)&&
  !base::Same(e.initial.tree.pins.worker,e.outer.identity)&&
  !base::Same(e.midpoint.tree.pins.supervisor,e.outer.identity)&&
  !base::Same(e.midpoint.tree.pins.worker,e.outer.identity)&&
  base::Before(e.outer.observer_empty_observed,e.final.tree.started)&&
  base::Before(e.fault.tree.finished,e.final.tree.started);
}
inline bool SentinelSurvived(const Evidence& e) noexcept {
 const auto& s=e.sentinel;
 return SentinelBeforeValid(e,e.kill.before)&&s.identity_checked_after&&s.image_matches_pin_after&&
  s.alive_at_observer_job_empty&&s.alive_after&&Succeeded(s.at_empty_membership_query)&&
  s.at_empty_membership_from_held_handle&&!s.at_empty_is_in_observer_job&&
  s.at_empty_observer_job_cookie==e.outer.observer_job_cookie&&
  base::Before(e.outer.observer_empty_observed,s.at_observer_job_empty)&&
  base::Before(s.at_observer_job_empty,e.final.tree.started)&&base::Before(e.final.tree.finished,s.alive_after_at);
}
inline bool SentinelReaped(const Evidence& e) noexcept {
 const auto& s=e.sentinel;
 return SentinelSurvived(e)&&s.own_job_held_until_empty&&s.stopped_by_private_event&&
  s.signaled_stop_event_cookie==s.private_stop_event_cookie&&Succeeded(s.stop_signal)&&s.stop_count==1&&
  s.exit_observed&&s.exit_code==0&&Succeeded(s.own_job_empty_query)&&s.own_job_active_processes==0&&
  !s.emergency_cleanup&&!s.own_job_closed_before_empty&&base::Before(s.alive_after_at,s.stop_at)&&
  base::Before(s.stop_at,s.exited_at)&&base::Before(s.exited_at,s.own_job_empty_at)&&
  base::Before(s.own_job_empty_at,s.finished_at);
}
inline Assessment Assess(const Evidence& e) noexcept {
 Assessment out;
 out.source_ownership_premise=SourceOwnershipPremise(e.fault.tested_job);
 out.budget_admissible=BudgetAdmissible(e.budget,e.release.released);
 out.release_admissible=ReadyToRelease(e.initial,e.install,e.midpoint,e.fault.tree.pins,e.budget,e.release.released);
 out.park_observed=ParkObserved(e);out.control_admissible=ControlAdmissible(e);
 out.transfer_admissible=TransferAdmissible(e);out.kill_admissible=KillObserved(e);
 out.parent_death_observed=ParentDeathObserved(e);out.outer_job_empty=OuterJobEmpty(e);
 out.six_keys_absent=FinalAbsent(e);out.sentinel_survived=out.six_keys_absent&&SentinelSurvived(e);
 out.sentinel_reaped=out.sentinel_survived&&SentinelReaped(e);
 out.cleanup_sample_accepted=out.sentinel_reaped&&e.outer.alive_after_final&&
  base::Before(e.sentinel.finished_at,e.outer.finished)&&base::Before(e.final.tree.finished,e.outer.finished)&&
  base::Before(e.outer.started,e.outer.finished)&&
  e.outer.finished.monotonic_ms-e.outer.started.monotonic_ms<=kOuterTotalMs;
 return out;
}
static_assert(std::is_trivially_copyable_v<Evidence>);
static_assert(std::is_trivially_copyable_v<Assessment>);
static_assert(kParkMs>kExecutionMs&&kExecutionMs+kCleanupMs<=kOuterTotalMs);
} // namespace cng::p0::committed_parent_death_v1
