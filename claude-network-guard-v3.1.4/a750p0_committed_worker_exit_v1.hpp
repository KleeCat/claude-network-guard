#pragma once
// Portable evidence admission for one deliberate ExitProcess(29) after real
// WFP commit/readback. This module neither performs nor simulates a WFP write.
// Passing fabricated records is a fixture result, never a real cleanup result.
#include "a750p0_sixkey_recovery.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <type_traits>

namespace cng::p0::committed_worker_exit_v1 {
inline constexpr std::uint32_t kWorkerExit = 29;
// Numeric values are the existing native::Outcome::Completed / WorkerError.
// The Windows entry must static_assert these values against the native enum.
inline constexpr std::uint32_t kCompletedOutcome = 1;
inline constexpr std::uint32_t kWorkerErrorOutcome = 2;
inline constexpr std::uint32_t kSupervisorWorkerErrorExit = 33;
using GuidBytes = std::array<std::uint8_t, 16>;
using Keys = std::array<GuidBytes, 6>;
// Canonical GUID field order, NOT an in-memory little-endian GUID memcpy.
inline constexpr Keys kOwnedKeys{{
 {{0xa7,0x50,0x32,0x20,0x7a,0x32,0x4d,0x00,0x80,0,0,0,0,0,0,0x01}},
 {{0xa7,0x50,0x32,0x20,0x7a,0x32,0x4d,0x00,0x80,0,0,0,0,0,0,0x02}},
 {{0xa7,0x50,0x32,0x20,0x7a,0x32,0x4d,0x00,0x80,0,0,0,0,0,0,0x11}},
 {{0xa7,0x50,0x32,0x20,0x7a,0x32,0x4d,0x00,0x80,0,0,0,0,0,0,0x12}},
 {{0xa7,0x50,0x32,0x20,0x7a,0x32,0x4d,0x00,0x80,0,0,0,0,0,0,0x13}},
 {{0xa7,0x50,0x32,0x20,0x7a,0x32,0x4d,0x00,0x80,0,0,0,0,0,0,0x14}},
}};
struct Identity {
 std::uint32_t pid=0;
 std::uint64_t created_filetime=0;
 bool Valid() const noexcept {return pid!=0 && created_filetime!=0;}
};
inline bool Same(const Identity& a,const Identity& b) noexcept {
 return a.pid==b.pid && a.created_filetime==b.created_filetime;
}
struct Moment {std::uint64_t utc_filetime=0,monotonic_ms=0;};
inline bool Valid(Moment t) noexcept {return t.utc_filetime!=0 && t.monotonic_ms!=0;}
inline bool Before(Moment a,Moment b) noexcept {
 return Valid(a)&&Valid(b)&&a.utc_filetime<=b.utc_filetime&&a.monotonic_ms<=b.monotonic_ms;
}
struct PinnedTree {
 Identity parent{},supervisor{},worker{};
 // Facts from already-held process handles, not a fresh PID-only lookup.
 bool parent_handle_held=false,supervisor_handle_held=false,worker_handle_held=false;
 bool parent_identity_checked=false,supervisor_identity_checked=false,worker_identity_checked=false;
 bool parent_image_pinned=false,image_hash_matched=false;
 bool supervisor_image_matches_pin=false,worker_image_matches_pin=false;
 // worker_created_in_inner_job is the exact pinned Supervisor ready
 // protocol after its successful creation-time inner-Job membership check.
 // The parent separately queries worker_in_rescue_job on its held handle.
 bool supervisor_created_in_rescue_job=false,worker_created_in_inner_job=false;
 bool worker_in_rescue_job=false,parent_alive_when_pinned=false;
 std::uint32_t error=0;
 Moment pinned{};
};
inline bool ValidPins(const PinnedTree& p) noexcept {
 return p.parent.Valid()&&p.supervisor.Valid()&&p.worker.Valid()&&
  p.parent.pid!=p.supervisor.pid&&p.parent.pid!=p.worker.pid&&p.supervisor.pid!=p.worker.pid&&
  p.parent_handle_held&&p.supervisor_handle_held&&p.worker_handle_held&&
  p.parent_identity_checked&&p.supervisor_identity_checked&&p.worker_identity_checked&&
  p.parent_image_pinned&&p.image_hash_matched&&p.supervisor_image_matches_pin&&p.worker_image_matches_pin&&
  p.supervisor_created_in_rescue_job&&p.worker_created_in_inner_job&&p.worker_in_rescue_job&&
  p.parent_alive_when_pinned&&!p.error&&Valid(p.pinned)&&
  p.parent.created_filetime<=p.supervisor.created_filetime&&
  p.supervisor.created_filetime<=p.worker.created_filetime&&p.worker.created_filetime<=p.pinned.utc_filetime;
}
struct TreeEvidence {
 PinnedTree pins{};
 Moment started{},worker_exited{},supervisor_exited{},job_empty_observed{},finished{};
 bool parent_alive_at_finish=false,worker_exit_observed=false,supervisor_exit_observed=false;
 bool identities_rechecked_from_held_handles=false;
 bool rescue_job_held_until_empty=false,rescue_job_query_succeeded=false;
 std::uint32_t rescue_active_processes=0xffffffffu,error=0;
 // Rescue via closing the Job or emergency outer termination cannot pass.
 bool emergency_cleanup=false,job_closed_before_empty=false;
};
inline bool CleanTree(const TreeEvidence& t) noexcept {
 return ValidPins(t.pins)&&t.parent_alive_at_finish&&t.worker_exit_observed&&t.supervisor_exit_observed&&
  t.identities_rechecked_from_held_handles&&t.rescue_job_held_until_empty&&t.rescue_job_query_succeeded&&
  t.rescue_active_processes==0&&!t.error&&!t.emergency_cleanup&&!t.job_closed_before_empty&&
  t.pins.parent.created_filetime<=t.started.utc_filetime&&
  Before(t.started,t.pins.pinned)&&Before(t.pins.pinned,t.worker_exited)&&
  Before(t.worker_exited,t.supervisor_exited)&&Before(t.supervisor_exited,t.job_empty_observed)&&
  Before(t.job_empty_observed,t.finished);
}
struct Observation {
 RecoveryReport recovery{};
 Keys keys{};
 std::array<std::uint64_t,4> filter_ids{};
 TreeEvidence tree{};
 Moment query_started{},query_finished{};
};
inline bool CleanDelivery(const ProcessEvidence& p) noexcept {
 return p.VerifiedDelivery()&&p.outcome==kCompletedOutcome&&p.worker_exit==0&&p.supervisor_exit==0;
}
inline bool CompleteObservation(const Observation& o) noexcept {
 return o.keys==kOwnedKeys&&CleanDelivery(o.recovery.process)&&CleanTree(o.tree)&&
  Before(o.tree.pins.pinned,o.query_started)&&Before(o.query_started,o.query_finished)&&
  Before(o.query_finished,o.tree.worker_exited)&&
  o.recovery.engine_open.attempted&&!o.recovery.engine_open.error&&o.recovery.engine_returned&&
  o.recovery.snapshot_begin.attempted&&!o.recovery.snapshot_begin.error&&
  o.recovery.snapshot_end.attempted&&!o.recovery.snapshot_end.error&&
  o.recovery.engine_close.attempted&&!o.recovery.engine_close.error;
}
inline bool Absent(const Observation& o) noexcept {
 if(!CompleteObservation(o)||!o.recovery.AllAbsent())return false;
 for(auto id:o.filter_ids)if(id)return false;
 return true;
}
inline bool UniqueIds(const std::array<std::uint64_t,4>& ids) noexcept {
 for(std::size_t i=0;i<ids.size();++i){if(!ids[i])return false;
  for(std::size_t j=0;j<i;++j)if(ids[i]==ids[j])return false;}
 return true;
}
inline bool Present(const Observation& o,const std::array<std::uint64_t,4>& ids) noexcept {
 if(!CompleteObservation(o)||!UniqueIds(ids)||o.filter_ids!=ids)return false;
 for(std::size_t i=0;i<kSixKeys.size();++i){const auto& row=o.recovery.keys[i];
  if(row.kind!=kSixKeys[i].kind||row.suffix!=kSixKeys[i].suffix||
   !row.query.attempted||row.query.error||!row.result_returned||row.state!=ObjectState::Present)return false;}
 return true;
}
struct InstallReadback {
 Keys keys{};
 std::array<std::uint64_t,4> filter_ids{};
 std::array<bool,4> filter_readbacks{};
 bool dynamic_session=false,transaction_committed=false;
 bool provider_readback=false,sublayer_readback=false,activity_ready_published=false;
 ApiStatus engine_open{},transaction_begin{},transaction_commit{},transaction_abort{};
 bool close_attempted=false,close_completed=false;
 std::uint32_t error=0,close_error=0;
 Moment started{},readback_finished{},published{};
};
inline bool Installed(const InstallReadback& i) noexcept {
 if(i.keys!=kOwnedKeys||!UniqueIds(i.filter_ids)||!i.dynamic_session||!i.transaction_committed||
  !i.provider_readback||!i.sublayer_readback||!i.activity_ready_published||
  !i.engine_open.attempted||i.engine_open.error||!i.transaction_begin.attempted||i.transaction_begin.error||
  !i.transaction_commit.attempted||i.transaction_commit.error||i.transaction_abort.attempted||i.transaction_abort.error||
  i.close_attempted||i.close_completed||i.close_error||i.error||
  !Before(i.started,i.readback_finished)||!Before(i.readback_finished,i.published))return false;
 for(bool matched:i.filter_readbacks)if(!matched)return false;
 return true;
}
inline bool DifferentChildren(const PinnedTree& a,const PinnedTree& b) noexcept {
 return !Same(a.worker,b.worker)&&!Same(a.worker,b.supervisor)&&
  !Same(a.supervisor,b.worker)&&!Same(a.supervisor,b.supervisor);
}
// Pure admission before SetEvent/CAS. The adapter must ALSO recheck that the
// actual pinned Worker and Supervisor are alive immediately before release.
inline bool ReadyToRelease(const Observation& initial,const InstallReadback& install,
 const Observation& midpoint,const PinnedTree& fault) noexcept {
 return ValidPins(fault)&&Absent(initial)&&Installed(install)&&Present(midpoint,install.filter_ids)&&
  Same(initial.tree.pins.parent,fault.parent)&&Same(midpoint.tree.pins.parent,fault.parent)&&
  DifferentChildren(initial.tree.pins,midpoint.tree.pins)&&
  DifferentChildren(initial.tree.pins,fault)&&DifferentChildren(midpoint.tree.pins,fault)&&
  Before(initial.tree.finished,fault.pinned)&&Before(fault.pinned,install.started)&&
  Before(install.published,midpoint.tree.started);
}
struct FaultRelease {
 bool attempted=false,gate_compare_exchange_succeeded=false;
 bool worker_alive_from_held_handle=false,supervisor_alive_from_held_handle=false,parent_alive=false;
 bool payload_published_before_release=false;
 std::uint32_t release_count=0,error=0;
 Moment released{},worker_acknowledged{},worker_exit_called{};
 // Only this fixed failure action is admitted; no Probe/listener calls occur.
 bool exit_process_called=false;
 std::uint32_t requested_exit_code=0;
};
struct WorkerExitEvidence {
 TreeEvidence tree{};
 ProcessEvidence process{};
 bool ordinary_run_succeeded=false;
 bool close_attempted=false,close_completed=false;
 std::uint32_t close_error=0,probe_invocations=0,listener_starts=0;
};
struct SentinelEvidence {
 // Optional scope. If represented, all facts are mandatory and its identity
 // must differ from the exact tested tree and the observer children.
 bool represented=false;
 Identity identity{};
 bool handle_held=false,identity_rechecked=false,alive_before=false,alive_after=false;
 bool outside_fault_rescue_job=false;
 std::uint32_t error=0;
};
struct Evidence {
 Observation initial{},midpoint{},final{};
 InstallReadback install{};
 FaultRelease release{};
 WorkerExitEvidence fault{};
 SentinelEvidence sentinel{};
};
struct Assessment {
 bool release_admissible=false,fault_observed=false,owned_tree_reaped=false,six_keys_absent=false;
 bool cleanup_sample_accepted=false;
 // These broader claims are never supplied by an adapter or promoted here.
 bool ordinary_run_succeeded=false,process_identity_proved=false,pid_attribution_proved=false;
 bool hard_deadline_proved=false,persistent_network_fail_closed_proved=false,production_authorized=false;
};
inline bool SentinelValid(const SentinelEvidence& s,const Evidence& e) noexcept {
 if(!s.represented)return !s.identity.pid&&!s.identity.created_filetime&&!s.handle_held&&
  !s.identity_rechecked&&!s.alive_before&&!s.alive_after&&!s.outside_fault_rescue_job&&!s.error;
 if(!s.identity.Valid()||!s.handle_held||!s.identity_rechecked||!s.alive_before||!s.alive_after||
  !s.outside_fault_rescue_job||s.error||Same(s.identity,e.fault.tree.pins.parent))return false;
 const PinnedTree* trees[]={&e.initial.tree.pins,&e.midpoint.tree.pins,&e.final.tree.pins,&e.fault.tree.pins};
 for(const auto* t:trees)if(Same(s.identity,t->worker)||Same(s.identity,t->supervisor))return false;
 return true;
}
inline Assessment Assess(const Evidence& e) noexcept {
 Assessment out;
 out.release_admissible=ReadyToRelease(e.initial,e.install,e.midpoint,e.fault.tree.pins);
 const auto& r=e.release;const auto& p=e.fault.process;
 const bool release=out.release_admissible&&r.attempted&&r.gate_compare_exchange_succeeded&&
  r.worker_alive_from_held_handle&&r.supervisor_alive_from_held_handle&&r.parent_alive&&
  r.payload_published_before_release&&r.release_count==1&&!r.error&&r.exit_process_called&&
  r.requested_exit_code==kWorkerExit&&Before(e.midpoint.tree.finished,r.released)&&
  Before(r.released,r.worker_acknowledged)&&Before(r.worker_acknowledged,r.worker_exit_called)&&
  Before(r.worker_exit_called,e.fault.tree.worker_exited);
 out.fault_observed=release&&p.attempted&&p.payload_stable&&!p.completed&&p.worker_stopped&&p.job_empty&&
  !p.expected_exit&&!p.VerifiedDelivery()&&p.outcome==kWorkerErrorOutcome&&p.worker_exit==kWorkerExit&&
  p.supervisor_exit==kSupervisorWorkerErrorExit&&!p.error&&!p.worker_error&&!p.supervisor_error&&!p.cleanup_error&&
  !e.fault.ordinary_run_succeeded&&!e.fault.close_attempted&&!e.fault.close_completed&&!e.fault.close_error&&
  !e.fault.probe_invocations&&!e.fault.listener_starts;
 out.owned_tree_reaped=out.fault_observed&&CleanTree(e.fault.tree)&&
  Before(e.fault.tree.started,e.fault.tree.pins.pinned);
 out.six_keys_absent=out.owned_tree_reaped&&Absent(e.final)&&
  Same(e.final.tree.pins.parent,e.fault.tree.pins.parent)&&
  DifferentChildren(e.final.tree.pins,e.initial.tree.pins)&&
  DifferentChildren(e.final.tree.pins,e.midpoint.tree.pins)&&
  DifferentChildren(e.final.tree.pins,e.fault.tree.pins)&&
  Before(e.fault.tree.finished,e.final.tree.started);
 out.cleanup_sample_accepted=out.six_keys_absent&&SentinelValid(e.sentinel,e);
 return out;
}
static_assert(std::is_trivially_copyable_v<Evidence>);
} // namespace cng::p0::committed_worker_exit_v1
