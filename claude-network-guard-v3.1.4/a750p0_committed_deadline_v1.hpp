#pragma once
// Portable admission for one committed-WFP stalled-Worker Deadline sample.
// Records are supplied by an adapter. This header performs no I/O or WFP work.
// Fabricated passing evidence is a fixture result, never a real cleanup result.
#include "a750p0_committed_worker_exit_v1.hpp"
#include <limits>

namespace cng::p0::committed_deadline_v1 {
namespace base = committed_worker_exit_v1;
using base::Identity;
using base::Keys;
using base::Moment;
using base::Observation;
using base::InstallReadback;
using base::PinnedTree;
using base::TreeEvidence;
using base::WorkerExitEvidence;
using base::SentinelEvidence;
inline constexpr auto kOwnedKeys = base::kOwnedKeys;
inline constexpr std::uint32_t kCompletedOutcome = base::kCompletedOutcome;
// The Windows entry must static_assert this against native::Outcome::Deadline.
inline constexpr std::uint32_t kDeadlineOutcome = 3;
inline constexpr std::uint32_t kWorkerExit = 98;
inline constexpr std::uint32_t kSupervisorDeadlineExit = 33;
inline constexpr std::uint32_t kFallbackExit = 28;
inline constexpr std::uint32_t kExecutionMs = 30000;
inline constexpr std::uint32_t kCleanupMs = 10000;
inline constexpr std::uint32_t kStallMs = 45000;
inline constexpr std::uint32_t kMaximumStartupOffsetMs = 5000;
inline constexpr std::uint32_t kMinimumReleaseRemainingMs = 5000;
static_assert(kStallMs > kExecutionMs && kExecutionMs + kCleanupMs <= 60000);

struct Budget {
 // Different actual GetTickCount64 origins: parent before Spawn, Supervisor
 // before Worker creation. Neither is synthesized from a recorded UTC stamp.
 std::uint64_t parent_started_tick=0,supervisor_started_tick=0;
 std::uint32_t execution_ms=0,cleanup_ms=0;
};
inline bool ValidBudget(const Budget& b) noexcept {
 const auto maximum=(std::numeric_limits<std::uint64_t>::max)();
 return b.parent_started_tick && b.supervisor_started_tick &&
  b.execution_ms==kExecutionMs && b.cleanup_ms==kCleanupMs &&
  b.supervisor_started_tick>=b.parent_started_tick &&
  b.supervisor_started_tick-b.parent_started_tick<=kMaximumStartupOffsetMs &&
  b.supervisor_started_tick<=maximum-kExecutionMs &&
  b.parent_started_tick<=maximum-(kExecutionMs+kCleanupMs);
}
inline bool BudgetAdmissible(const Budget& b,Moment release) noexcept {
 return ValidBudget(b) && base::Valid(release) &&
  release.monotonic_ms>=b.supervisor_started_tick &&
  release.monotonic_ms<=b.supervisor_started_tick+kExecutionMs-kMinimumReleaseRemainingMs;
}
inline bool ReadyToRelease(const Observation& initial,const InstallReadback& install,
 const Observation& midpoint,const PinnedTree& fault,const Budget& budget,Moment release) noexcept {
 return base::ReadyToRelease(initial,install,midpoint,fault) && BudgetAdmissible(budget,release) &&
  budget.parent_started_tick<=fault.pinned.monotonic_ms &&
  budget.supervisor_started_tick<=fault.pinned.monotonic_ms;
}
struct FaultRelease {
 bool attempted=false,gate_compare_exchange_succeeded=false;
 bool worker_alive_from_held_handle=false,supervisor_alive_from_held_handle=false,parent_alive=false;
 bool payload_published_before_release=false;
 std::uint32_t release_count=0,error=0;
 Moment released{},worker_acknowledged{};
};
struct StallEvidence {
 Moment entered{};
 std::uint64_t context_started_tick=0;
 std::uint32_t context_execution_ms=0,requested_sleep_ms=0,publication_count=0;
 bool published=false,fallback_exit_called=false;
 std::uint32_t fallback_exit_code=0;
 Moment fallback_exit_at{};
};
struct Evidence {
 Observation initial{},midpoint{},final{};
 InstallReadback install{};
 Budget budget{};
 FaultRelease release{};
 StallEvidence stall{};
 WorkerExitEvidence fault{};
 SentinelEvidence sentinel{};
};
struct Assessment {
 bool release_admissible=false,budget_admissible=false,stall_observed=false,deadline_observed=false;
 bool owned_tree_reaped=false,six_keys_absent=false,cleanup_sample_accepted=false;
 // A finite Deadline observation cannot establish any of these broader claims.
 bool ordinary_run_succeeded=false,process_identity_proved=false,pid_attribution_proved=false;
 bool hard_deadline_proved=false,persistent_network_fail_closed_proved=false,production_authorized=false;
};
inline bool SentinelValid(const SentinelEvidence& s,const Evidence& e) noexcept {
 if(!s.represented)return !s.identity.pid&&!s.identity.created_filetime&&!s.handle_held&&
  !s.identity_rechecked&&!s.alive_before&&!s.alive_after&&!s.outside_fault_rescue_job&&!s.error;
 if(!s.identity.Valid()||!s.handle_held||!s.identity_rechecked||!s.alive_before||!s.alive_after||
  !s.outside_fault_rescue_job||s.error||base::Same(s.identity,e.fault.tree.pins.parent))return false;
 const PinnedTree* trees[]={&e.initial.tree.pins,&e.midpoint.tree.pins,&e.final.tree.pins,&e.fault.tree.pins};
 for(const auto* t:trees)if(base::Same(s.identity,t->worker)||base::Same(s.identity,t->supervisor))return false;
 return true;
}
inline Assessment Assess(const Evidence& e) noexcept {
 Assessment out;
 const auto& b=e.budget;const auto& r=e.release;const auto& s=e.stall;const auto& t=e.fault.tree;
 out.budget_admissible=BudgetAdmissible(b,r.released) &&
  t.started.monotonic_ms<=b.parent_started_tick &&
  b.parent_started_tick<=t.pins.pinned.monotonic_ms &&
  b.supervisor_started_tick<=t.pins.pinned.monotonic_ms;
 out.release_admissible=out.budget_admissible &&
  base::ReadyToRelease(e.initial,e.install,e.midpoint,t.pins);
 const bool release=out.release_admissible && r.attempted && r.gate_compare_exchange_succeeded &&
  r.worker_alive_from_held_handle && r.supervisor_alive_from_held_handle && r.parent_alive &&
  r.payload_published_before_release && r.release_count==1 && !r.error &&
  base::Before(e.midpoint.tree.finished,r.released) && base::Before(r.released,r.worker_acknowledged);
 out.stall_observed=release && s.published && s.publication_count==1 &&
  s.context_started_tick==b.supervisor_started_tick && s.context_execution_ms==kExecutionMs &&
  s.requested_sleep_ms==kStallMs && !s.fallback_exit_called && !s.fallback_exit_code &&
  !s.fallback_exit_at.utc_filetime && !s.fallback_exit_at.monotonic_ms &&
  base::Before(r.worker_acknowledged,s.entered) &&
  s.entered.monotonic_ms<b.supervisor_started_tick+kExecutionMs &&
  base::Before(s.entered,t.worker_exited);
 const auto& p=e.fault.process;
 // worker_exit is the adapter's held-handle GetExitCodeProcess observation.
 // The legacy shared worker_exit is not updated on Deadline and is not used.
 out.deadline_observed=out.stall_observed && p.attempted && p.payload_stable && !p.completed &&
  p.worker_stopped && p.job_empty && !p.expected_exit && !p.VerifiedDelivery() &&
  p.outcome==kDeadlineOutcome && p.worker_exit==kWorkerExit && p.supervisor_exit==kSupervisorDeadlineExit &&
  !p.error && !p.worker_error && !p.supervisor_error && !p.cleanup_error &&
  !e.fault.ordinary_run_succeeded && !e.fault.close_attempted && !e.fault.close_completed &&
  !e.fault.close_error && !e.fault.probe_invocations && !e.fault.listener_starts &&
  t.worker_exited.monotonic_ms>=b.supervisor_started_tick+kExecutionMs;
 out.owned_tree_reaped=out.deadline_observed && base::CleanTree(t) &&
  t.finished.monotonic_ms<=b.parent_started_tick+kExecutionMs+kCleanupMs;
 out.six_keys_absent=out.owned_tree_reaped && base::Absent(e.final) &&
  base::Same(e.final.tree.pins.parent,t.pins.parent) &&
  base::DifferentChildren(e.final.tree.pins,e.initial.tree.pins) &&
  base::DifferentChildren(e.final.tree.pins,e.midpoint.tree.pins) &&
  base::DifferentChildren(e.final.tree.pins,t.pins) && base::Before(t.finished,e.final.tree.started);
 out.cleanup_sample_accepted=out.six_keys_absent && SentinelValid(e.sentinel,e);
 return out;
}
static_assert(std::is_trivially_copyable_v<Evidence>);
} // namespace cng::p0::committed_deadline_v1
