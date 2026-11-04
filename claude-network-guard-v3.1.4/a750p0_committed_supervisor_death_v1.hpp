#pragma once
// Portable admission for one intentional held-Supervisor TerminateProcess(97)
// after committed WFP readback and a released, parked Worker. No I/O or native
// operation occurs here. Fabricated records are fixtures, never runtime proof.
#include "a750p0_committed_worker_exit_v1.hpp"
#include <limits>

namespace cng::p0::committed_supervisor_death_v1 {
namespace base = committed_worker_exit_v1;
using base::Identity;
using base::Keys;
using base::Moment;
using base::Observation;
using base::InstallReadback;
using base::PinnedTree;
using base::TreeEvidence;
using base::WorkerExitEvidence;
inline constexpr auto kOwnedKeys = base::kOwnedKeys;
inline constexpr std::uint32_t kCompletedOutcome = base::kCompletedOutcome;
// The entry must bind Pending to the frozen native enum. This sample never
// converts a raw Pending record into Completed, WorkerError, or Deadline.
inline constexpr std::uint32_t kPendingOutcome = 0;
inline constexpr std::uint32_t kSharedWorkerExitPending = 259;
inline constexpr std::uint32_t kSupervisorKillExit = 97;
inline constexpr std::uint32_t kFallbackExit = 28;
inline constexpr std::uint32_t kExecutionMs = 30000;
inline constexpr std::uint32_t kCleanupMs = 10000;
inline constexpr std::uint32_t kParkMs = 45000;
inline constexpr std::uint32_t kMaximumStartupOffsetMs = 5000;
inline constexpr std::uint32_t kMinimumKillRemainingMs = 5000;
static_assert(kParkMs > kExecutionMs && kExecutionMs + kCleanupMs <= 60000);

inline bool Succeeded(ApiStatus s) noexcept {return s.attempted&&!s.error;}
struct Budget {
 // Independently sampled actual GetTickCount64 origins, not UTC conversions.
 std::uint64_t parent_started_tick=0,supervisor_started_tick=0;
 std::uint32_t execution_ms=0,cleanup_ms=0;
};
inline bool ValidBudget(const Budget& b) noexcept {
 const auto maximum=(std::numeric_limits<std::uint64_t>::max)();
 return b.parent_started_tick&&b.supervisor_started_tick&&
  b.execution_ms==kExecutionMs&&b.cleanup_ms==kCleanupMs&&
  b.supervisor_started_tick>=b.parent_started_tick&&
  b.supervisor_started_tick-b.parent_started_tick<=kMaximumStartupOffsetMs&&
  b.supervisor_started_tick<=maximum-kExecutionMs&&
  b.parent_started_tick<=maximum-(kExecutionMs+kCleanupMs);
}
inline bool BudgetAdmissible(const Budget& b,Moment at) noexcept {
 return ValidBudget(b)&&base::Valid(at)&&at.monotonic_ms>=b.supervisor_started_tick&&
  at.monotonic_ms<=b.supervisor_started_tick+kExecutionMs-kMinimumKillRemainingMs;
}
inline bool ReadyToRelease(const Observation& initial,const InstallReadback& install,
 const Observation& midpoint,const PinnedTree& fault,const Budget& budget,Moment release) noexcept {
 return base::ReadyToRelease(initial,install,midpoint,fault)&&BudgetAdmissible(budget,release)&&
  budget.parent_started_tick<=fault.pinned.monotonic_ms&&
  budget.supervisor_started_tick<=fault.pinned.monotonic_ms;
}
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
 bool published=false,fallback_exit_called=false;
 std::uint32_t fallback_exit_code=0;
 Moment fallback_exit_at{};
};
struct SupervisorKillEvidence {
 Identity parent_identity{},target{};
 bool parent_owned_call=false,held_target_handle=false,exact_pinned_supervisor_handle=false;
 bool supervisor_alive_from_held_handle=false,worker_alive_from_held_handle=false,parent_alive=false;
 bool attempted=false,terminate_process_returned_success=false;
 std::uint32_t kill_count=0,requested_exit_code=0,error=0;
 Moment before{},called{},returned{};
 std::uint32_t raw_shared_outcome_before=0xffffffffu,raw_shared_outcome_after=0xffffffffu;
 std::uint32_t shared_worker_exit_before=0xffffffffu,shared_worker_exit_after=0xffffffffu;
 bool raw_shared_payload_stable_before=false,raw_shared_payload_stable_after=false;
};
struct SentinelEvidence {
 // Mandatory actual process. Cookies identify already-held parent-owned
 // handles; they are not PIDs, image guesses, or invented Job membership.
 bool represented=false;
 Identity identity{},parent_identity{};
 std::uint64_t own_job_cookie=0,private_stop_event_cookie=0,signaled_stop_event_cookie=0;
 std::uint64_t before_fault_job_cookie=0,at_empty_fault_job_cookie=0;
 bool handle_held=false,identity_checked_before=false,identity_checked_after=false;
 bool image_matches_pin_before=false,image_matches_pin_after=false,parent_created=false;
 bool own_job_created_by_parent=false,own_job_held_until_empty=false,created_in_own_job=false;
 bool own_job_membership_confirmed=false,private_stop_event_created_by_parent=false,private_stop_event_held=false;
 bool alive_before=false,alive_at_fault_job_empty=false,alive_after=false;
 bool before_membership_from_held_handle=false,at_empty_membership_from_held_handle=false;
 bool before_is_in_fault_rescue_job=false,at_empty_is_in_fault_rescue_job=false;
 bool stopped_by_private_event=false,exit_observed=false,emergency_cleanup=false,own_job_closed_before_empty=false;
 ApiStatus own_job_membership_query{},before_membership_query{},at_empty_membership_query{};
 ApiStatus stop_signal{},own_job_empty_query{};
 std::uint32_t stop_count=0,exit_code=0xffffffffu,own_job_active_processes=0xffffffffu,error=0;
 Moment started{},alive_before_at{},at_fault_job_empty{},alive_after_at{};
 Moment stop_at{},exited_at{},own_job_empty_at{},finished_at{};
};
struct Evidence {
 Observation initial{},midpoint{},final{};
 InstallReadback install{};
 Budget budget{};
 FaultRelease release{};
 ParkEvidence park{};
 SupervisorKillEvidence kill{};
 WorkerExitEvidence fault{};
 SentinelEvidence sentinel{};
 std::uint64_t fault_rescue_job_cookie=0;
};
struct Assessment {
 bool release_admissible=false,budget_admissible=false,park_observed=false,kill_admissible=false;
 bool supervisor_death_observed=false,owned_tree_reaped=false,six_keys_absent=false;
 bool sentinel_survived=false,sentinel_reaped=false,cleanup_sample_accepted=false;
 // A single destructive sample cannot authorize or establish broader claims.
 bool ordinary_run_succeeded=false,process_identity_proved=false,pid_attribution_proved=false;
 bool hard_deadline_proved=false,persistent_network_fail_closed_proved=false,production_authorized=false;
};
inline bool CleanFaultTree(const TreeEvidence& t) noexcept {
 return base::ValidPins(t.pins)&&t.parent_alive_at_finish&&t.worker_exit_observed&&t.supervisor_exit_observed&&
  t.identities_rechecked_from_held_handles&&t.rescue_job_held_until_empty&&t.rescue_job_query_succeeded&&
  t.rescue_active_processes==0&&!t.error&&!t.emergency_cleanup&&!t.job_closed_before_empty&&
  t.pins.parent.created_filetime<=t.started.utc_filetime&&base::Before(t.started,t.pins.pinned)&&
  base::Before(t.pins.pinned,t.supervisor_exited)&&base::Before(t.supervisor_exited,t.worker_exited)&&
  base::Before(t.worker_exited,t.job_empty_observed)&&base::Before(t.job_empty_observed,t.finished);
}
inline bool ReleaseObserved(const Evidence& e) noexcept {
 const auto& t=e.fault.tree;const auto& b=e.budget;const auto& r=e.release;
 return ReadyToRelease(e.initial,e.install,e.midpoint,t.pins,b,r.released)&&
  t.started.monotonic_ms<=b.parent_started_tick&&r.attempted&&r.gate_compare_exchange_succeeded&&
  r.worker_alive_from_held_handle&&r.supervisor_alive_from_held_handle&&r.parent_alive&&
  r.payload_published_before_release&&r.release_count==1&&!r.error&&
  base::Before(e.midpoint.tree.finished,r.released)&&base::Before(r.released,r.worker_acknowledged);
}
inline bool ParkObserved(const Evidence& e) noexcept {
 const auto& p=e.park;
 return ReleaseObserved(e)&&p.published&&p.publication_count==1&&
  p.context_started_tick==e.budget.supervisor_started_tick&&p.context_execution_ms==kExecutionMs&&
  p.requested_sleep_ms==kParkMs&&!p.fallback_exit_called&&!p.fallback_exit_code&&
  !p.fallback_exit_at.utc_filetime&&!p.fallback_exit_at.monotonic_ms&&
  base::Before(e.release.worker_acknowledged,p.entered)&&
  p.entered.monotonic_ms<e.budget.supervisor_started_tick+kExecutionMs;
}
inline bool SentinelIndependent(const SentinelEvidence& s,const Evidence& e) noexcept {
 if(!s.identity.Valid()||!base::Same(s.parent_identity,e.fault.tree.pins.parent))return false;
 const PinnedTree* trees[]={&e.initial.tree.pins,&e.midpoint.tree.pins,&e.final.tree.pins,&e.fault.tree.pins};
 for(const auto* t:trees)if(base::Same(s.identity,t->parent)||base::Same(s.identity,t->supervisor)||
  base::Same(s.identity,t->worker))return false;
 return true;
}
inline bool SentinelBeforeValid(const Evidence& e,Moment at) noexcept {
 const auto& s=e.sentinel;
 return s.represented&&SentinelIndependent(s,e)&&s.handle_held&&s.identity_checked_before&&
  s.image_matches_pin_before&&s.parent_created&&s.own_job_created_by_parent&&s.created_in_own_job&&
  Succeeded(s.own_job_membership_query)&&s.own_job_membership_confirmed&&
  s.private_stop_event_created_by_parent&&s.private_stop_event_held&&s.private_stop_event_cookie&&
  e.fault_rescue_job_cookie&&s.own_job_cookie&&s.own_job_cookie!=e.fault_rescue_job_cookie&&
  s.before_fault_job_cookie==e.fault_rescue_job_cookie&&Succeeded(s.before_membership_query)&&
  s.before_membership_from_held_handle&&!s.before_is_in_fault_rescue_job&&s.alive_before&&!s.error&&
  s.parent_identity.created_filetime<=s.identity.created_filetime&&
  s.identity.created_filetime<=s.started.utc_filetime&&base::Before(s.started,s.alive_before_at)&&
  base::Before(e.park.entered,s.alive_before_at)&&base::Before(s.alive_before_at,at);
}
// Admission before the actual parent-owned call. All later evidence remains
// unset here; the adapter must resample live held handles and the call clock.
inline bool ReadyToKill(const Evidence& e,Moment intended_kill) noexcept {
 return ParkObserved(e)&&BudgetAdmissible(e.budget,intended_kill)&&
  base::Before(e.park.entered,intended_kill)&&SentinelBeforeValid(e,intended_kill);
}
inline bool SentinelSurvived(const Evidence& e) noexcept {
 const auto& s=e.sentinel;
 return SentinelBeforeValid(e,e.kill.before)&&s.identity_checked_after&&s.image_matches_pin_after&&
  s.alive_at_fault_job_empty&&s.alive_after&&Succeeded(s.at_empty_membership_query)&&
  s.at_empty_membership_from_held_handle&&!s.at_empty_is_in_fault_rescue_job&&
  s.at_empty_fault_job_cookie==e.fault_rescue_job_cookie&&
  base::Before(e.fault.tree.job_empty_observed,s.at_fault_job_empty)&&
  base::Before(s.at_fault_job_empty,e.final.tree.started)&&
  base::Before(e.final.tree.finished,s.alive_after_at);
}
inline bool SentinelReaped(const Evidence& e) noexcept {
 const auto& s=e.sentinel;
 return SentinelSurvived(e)&&s.own_job_held_until_empty&&s.stopped_by_private_event&&
  s.signaled_stop_event_cookie==s.private_stop_event_cookie&&Succeeded(s.stop_signal)&&s.stop_count==1&&
  s.exit_observed&&!s.exit_code&&Succeeded(s.own_job_empty_query)&&!s.own_job_active_processes&&
  !s.emergency_cleanup&&!s.own_job_closed_before_empty&&base::Before(s.alive_after_at,s.stop_at)&&
  base::Before(s.stop_at,s.exited_at)&&base::Before(s.exited_at,s.own_job_empty_at)&&
  base::Before(s.own_job_empty_at,s.finished_at);
}
inline Assessment Assess(const Evidence& e) noexcept {
 Assessment out;const auto& t=e.fault.tree;const auto& k=e.kill;const auto& p=e.fault.process;
 out.budget_admissible=BudgetAdmissible(e.budget,e.release.released)&&
  t.started.monotonic_ms<=e.budget.parent_started_tick&&
  e.budget.parent_started_tick<=t.pins.pinned.monotonic_ms&&
  e.budget.supervisor_started_tick<=t.pins.pinned.monotonic_ms;
 out.release_admissible=out.budget_admissible&&
  base::ReadyToRelease(e.initial,e.install,e.midpoint,t.pins);
 out.park_observed=ParkObserved(e);
 // Both ends bracket the actual native call, including any scheduling delay.
 out.kill_admissible=ReadyToKill(e,k.before)&&BudgetAdmissible(e.budget,k.called)&&
  BudgetAdmissible(e.budget,k.returned)&&
  base::Same(k.parent_identity,t.pins.parent)&&base::Same(k.target,t.pins.supervisor)&&
  k.parent_owned_call&&k.held_target_handle&&k.exact_pinned_supervisor_handle&&
  k.supervisor_alive_from_held_handle&&k.worker_alive_from_held_handle&&k.parent_alive&&
  k.attempted&&k.terminate_process_returned_success&&k.kill_count==1&&
  k.requested_exit_code==kSupervisorKillExit&&!k.error&&base::Before(k.before,k.called)&&
  base::Before(k.called,k.returned)&&base::Before(e.park.entered,k.called)&&
  base::Before(e.sentinel.alive_before_at,k.called)&&
  k.raw_shared_payload_stable_before&&k.raw_shared_payload_stable_after&&
  k.raw_shared_outcome_before==kPendingOutcome&&k.raw_shared_outcome_after==kPendingOutcome&&
  k.shared_worker_exit_before==kSharedWorkerExitPending&&k.shared_worker_exit_after==kSharedWorkerExitPending;
 // p.worker_exit is the *actual* GetExitCodeProcess result on the held Worker
 // after its wait signalled. Every uint32 value is retained, including zero.
 out.supervisor_death_observed=out.kill_admissible&&p.attempted&&p.payload_stable&&!p.completed&&
  p.worker_stopped&&p.job_empty&&!p.expected_exit&&!p.VerifiedDelivery()&&p.outcome==kPendingOutcome&&
  p.supervisor_exit==kSupervisorKillExit&&!p.error&&!p.worker_error&&!p.supervisor_error&&!p.cleanup_error&&
  !e.fault.ordinary_run_succeeded&&!e.fault.close_attempted&&!e.fault.close_completed&&!e.fault.close_error&&
  !e.fault.probe_invocations&&!e.fault.listener_starts&&
  base::Before(k.called,t.supervisor_exited)&&base::Before(k.returned,t.supervisor_exited);
 out.owned_tree_reaped=out.supervisor_death_observed&&CleanFaultTree(t)&&ValidBudget(e.budget)&&
  t.finished.monotonic_ms<=e.budget.parent_started_tick+kExecutionMs+kCleanupMs;
 out.six_keys_absent=out.owned_tree_reaped&&base::Absent(e.final)&&
  base::Same(e.final.tree.pins.parent,t.pins.parent)&&
  base::DifferentChildren(e.final.tree.pins,e.initial.tree.pins)&&
  base::DifferentChildren(e.final.tree.pins,e.midpoint.tree.pins)&&
  base::DifferentChildren(e.final.tree.pins,t.pins)&&base::Before(t.finished,e.final.tree.started);
 out.sentinel_survived=out.six_keys_absent&&SentinelSurvived(e);
 out.sentinel_reaped=out.sentinel_survived&&SentinelReaped(e);
 out.cleanup_sample_accepted=out.sentinel_reaped;
 return out;
}
static_assert(std::is_trivially_copyable_v<Evidence>);
static_assert(std::is_trivially_copyable_v<Assessment>);
} // namespace cng::p0::committed_supervisor_death_v1
