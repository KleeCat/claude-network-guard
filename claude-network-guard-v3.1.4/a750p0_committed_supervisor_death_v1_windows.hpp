#pragma once
// Isolated fault adapter. Frozen Shared/Spawn/Supervisor/Worker and the frozen
// reader RunObserved stay unchanged. The extra hook borrows, never inherits or
// duplicates, the fault rescue Job handle solely for actual membership queries.
#include "a750p0_committed_supervisor_death_v1.hpp"
#include "a750p0_committed_worker_exit_v1_windows.hpp"
#include <memory>

namespace cng::p0::committed_supervisor_death_v1::windows {
namespace native = cng::p0::native;
namespace prior = cng::p0::committed_worker_exit_v1::windows;
using prior::Now;
using prior::Alive;
using prior::HeldIdentity;
using prior::Recheck;
inline std::uint64_t Cookie(HANDLE h) noexcept {return static_cast<std::uint64_t>(reinterpret_cast<ULONG_PTR>(h));}
inline bool QueryMembership(HANDLE process,HANDLE job,ApiStatus& status,bool& member) noexcept {
 status.attempted=true;BOOL found=FALSE;
 if(!IsProcessInJob(process,job,&found)){status.error=GetLastError();if(!status.error)status.error=ERROR_GEN_FAILURE;return false;}
 status.error=0;member=found!=FALSE;return true;
}
inline constexpr wchar_t kSentinelRole[]=L"--p0-supervisor-death-sentinel";
inline constexpr DWORD kSentinelSafetyMs=60000;

// This fixed self role has only a private stop event, a ready event and a
// read-only parent observation handle. In particular it has no WFP mapping,
// worker gate, tested rescue Job or inner Job handle.
#if defined(_MSC_VER)
__declspec(noinline)
#endif
inline bool DispatchSentinel(int argc,wchar_t** argv,const native::Settings& settings,int& code) {
 if(argc<2||wcscmp(argv[1],kSentinelRole))return false;
 (void)native::OwnExe(settings);native::Require(argc==5,"supervisor_death_sentinel_fixed_argc");
 const HANDLE stop=native::ParseHandle(argv[2]),ready=native::ParseHandle(argv[3]),parent=native::ParseHandle(argv[4]);
 native::Require(stop!=ready&&stop!=parent&&ready!=parent,"supervisor_death_sentinel_distinct_handles");
 for(HANDLE h:{stop,ready,parent}){DWORD flags=0;native::Require(GetHandleInformation(h,&flags)!=FALSE,"supervisor_death_sentinel_valid_handle");}
 native::Require(GetProcessId(parent)!=0&&GetProcessId(parent)!=GetCurrentProcessId()&&native::Created(parent)!=0&&Alive(parent),"supervisor_death_sentinel_live_parent");
 native::Require(WaitForSingleObject(stop,0)==WAIT_TIMEOUT&&WaitForSingleObject(ready,0)==WAIT_TIMEOUT,"supervisor_death_sentinel_private_events_initial");
 native::Require(SetEvent(ready)!=FALSE,"supervisor_death_sentinel_ready");
 HANDLE waiting[]={parent,stop};const auto wait=WaitForMultipleObjects(2,waiting,FALSE,kSentinelSafetyMs);
 code=wait==WAIT_OBJECT_0+1?0:wait==WAIT_OBJECT_0?86:wait==WAIT_TIMEOUT?87:88;return true;
}

class Sentinel {
 const native::Settings settings_;
 const std::string expected_hash_;
 SentinelEvidence& evidence_;
 native::Job job_;
 native::Handle stop_,ready_,parent_,image_pin_,process_;
 bool cleaned_=false;
public:
 Sentinel(const native::Settings& settings,const std::string& expected,SentinelEvidence& evidence)
  :settings_(settings),expected_hash_(expected),evidence_(evidence) {
  auto& s=evidence_;s.represented=true;s.started=Now();
  s.parent_created=true;s.parent_identity=HeldIdentity(GetCurrentProcess());
  s.own_job_created_by_parent=true;s.own_job_cookie=Cookie(job_.handle.value);
  stop_=native::Event();ready_=native::Event();parent_=native::SelfObservation();
  s.private_stop_event_created_by_parent=true;s.private_stop_event_held=stop_.Valid();s.private_stop_event_cookie=Cookie(stop_.value);
  try{SpawnSentinel();}
  catch(const native::Error& e){s.error=e.code?e.code:ERROR_GEN_FAILURE;s.emergency_cleanup=true;s.own_job_closed_before_empty=true;throw;}
  catch(...){s.error=ERROR_UNHANDLED_EXCEPTION;s.emergency_cleanup=true;s.own_job_closed_before_empty=true;throw;}
 }
#if defined(_MSC_VER)
 __declspec(noinline)
#endif
 void SpawnSentinel() {
  auto& s=evidence_;
  const auto exe=native::OwnExe(settings_);
  image_pin_=native::Handle(CreateFileW(exe.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));
  native::Require(image_pin_.Valid()&&prior::HashPinnedImage(image_pin_.value)==expected_hash_,"supervisor_death_sentinel_reviewed_image_pin");
  SIZE_T bytes=0;native::Require(!InitializeProcThreadAttributeList(nullptr,2,0,&bytes)&&GetLastError()==ERROR_INSUFFICIENT_BUFFER&&bytes>0,"supervisor_death_sentinel_attribute_size");
  std::vector<std::max_align_t> storage((bytes+sizeof(std::max_align_t)-1)/sizeof(std::max_align_t));
  auto* list=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
  native::Require(InitializeProcThreadAttributeList(list,2,0,&bytes)!=FALSE,"supervisor_death_sentinel_attribute_initialize");
  struct DeleteList{LPPROC_THREAD_ATTRIBUTE_LIST value;~DeleteList(){DeleteProcThreadAttributeList(value);}} cleanup{list};
  HANDLE allowed[]={stop_.value,ready_.value,parent_.value};
  for(HANDLE h:allowed){DWORD flags=0;native::Require(GetHandleInformation(h,&flags)!=FALSE&&(flags&HANDLE_FLAG_INHERIT),"supervisor_death_sentinel_allowlist_flags");}
  native::Require(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,allowed,sizeof(allowed),nullptr,nullptr)!=FALSE,"supervisor_death_sentinel_exact_allowlist");
  native::Require(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job_.handle.value,sizeof(HANDLE),nullptr,nullptr)!=FALSE,"supervisor_death_sentinel_creation_time_job");
  std::wstring command=L"\""+exe+L"\" "+kSentinelRole;
  for(HANDLE h:allowed)command+=L" "+std::to_wstring(reinterpret_cast<ULONG_PTR>(h));
  std::vector<wchar_t> text(command.begin(),command.end());text.push_back(L'\0');
  STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.lpAttributeList=list;PROCESS_INFORMATION pi{};
  native::Require(CreateProcessW(exe.c_str(),text.data(),nullptr,nullptr,TRUE,CREATE_SUSPENDED|DETACHED_PROCESS|EXTENDED_STARTUPINFO_PRESENT,nullptr,nullptr,&si.StartupInfo,&pi)!=FALSE,"supervisor_death_sentinel_create");
  // Plain held Handles deliberately have no native::Child exit-99 fallback.
  process_=native::Handle(pi.hProcess);native::Handle thread(pi.hThread);
  s.handle_held=process_.Valid();s.identity=HeldIdentity(process_.value);s.started=Now();
  native::Require(s.identity.pid==pi.dwProcessId&&s.identity.pid!=GetCurrentProcessId(),"supervisor_death_sentinel_exact_created_identity");
  native::VerifyImage(process_.value,settings_);
  bool member=false;native::Require(QueryMembership(process_.value,job_.handle.value,s.own_job_membership_query,member)&&member,"supervisor_death_sentinel_own_job_membership");
  s.created_in_own_job=true;s.own_job_membership_confirmed=member;
  native::Require(ResumeThread(thread.value)==1,"supervisor_death_sentinel_resume_once");
  native::Require(thread.Close(),"supervisor_death_sentinel_thread_close");
  HANDLE waiting[]={process_.value,ready_.value};native::Require(WaitForMultipleObjects(2,waiting,FALSE,5000)==WAIT_OBJECT_0+1,"supervisor_death_sentinel_ready_before_fault");
  native::Require(Alive(process_.value)&&job_.Active()==1,"supervisor_death_sentinel_single_live_process");
 }
 Sentinel(const Sentinel&)=delete;Sentinel& operator=(const Sentinel&)=delete;
 ~Sentinel(){if(!cleaned_){evidence_.emergency_cleanup=true;evidence_.own_job_closed_before_empty=true;(void)job_.handle.Close();}}
 void BeforeKill(HANDLE borrowed_fault_job) {
  auto& s=evidence_;s.before_fault_job_cookie=Cookie(borrowed_fault_job);
  Recheck(process_.value,s.identity);Recheck(parent_.value,s.parent_identity);s.identity_checked_before=true;
  native::VerifyImage(process_.value,settings_);s.image_matches_pin_before=prior::HashPinnedImage(image_pin_.value)==expected_hash_;
  bool member=false;s.before_membership_from_held_handle=true;
  const bool queried=QueryMembership(process_.value,borrowed_fault_job,s.before_membership_query,member);
  s.before_is_in_fault_rescue_job=member;s.alive_before=Alive(process_.value);s.alive_before_at=Now();
  native::Require(queried&&!member&&s.alive_before&&s.image_matches_pin_before,"supervisor_death_sentinel_alive_outside_before_kill");
 }
 void AtFaultJobEmpty(HANDLE borrowed_fault_job) {
  auto& s=evidence_;s.at_empty_fault_job_cookie=Cookie(borrowed_fault_job);Recheck(process_.value,s.identity);
  bool member=false;s.at_empty_membership_from_held_handle=true;
  const bool queried=QueryMembership(process_.value,borrowed_fault_job,s.at_empty_membership_query,member);
  s.at_empty_is_in_fault_rescue_job=member;s.alive_at_fault_job_empty=Alive(process_.value);s.at_fault_job_empty=Now();
  native::Require(queried&&!member&&s.alive_at_fault_job_empty,"supervisor_death_sentinel_survives_fault_job_empty");
 }
 void AfterFinal() {
  auto& s=evidence_;Recheck(process_.value,s.identity);Recheck(parent_.value,s.parent_identity);s.identity_checked_after=true;
  native::VerifyImage(process_.value,settings_);s.image_matches_pin_after=prior::HashPinnedImage(image_pin_.value)==expected_hash_;
  s.alive_after=Alive(process_.value);s.alive_after_at=Now();
  native::Require(s.alive_after&&s.image_matches_pin_after,"supervisor_death_sentinel_survives_fresh_final");
 }
 void Cleanup() noexcept {
  auto& s=evidence_;
  auto fail=[&](DWORD e){if(!s.error)s.error=e?e:ERROR_GEN_FAILURE;};
  try {
   Recheck(process_.value,s.identity);Recheck(parent_.value,s.parent_identity);
   s.stop_at=Now();s.signaled_stop_event_cookie=Cookie(stop_.value);s.stop_count=1;s.stop_signal.attempted=true;
   if(!SetEvent(stop_.value)){s.stop_signal.error=GetLastError();fail(s.stop_signal.error);}
   else {s.stopped_by_private_event=true;s.stop_signal.error=0;}
   const auto started=GetTickCount64();
   if(WaitForSingleObject(process_.value,5000)==WAIT_OBJECT_0){s.exit_observed=true;s.exited_at=Now();DWORD code=STILL_ACTIVE;if(!GetExitCodeProcess(process_.value,&code))fail(GetLastError());else s.exit_code=code;}
   else fail(WAIT_TIMEOUT);
   s.own_job_empty_query.attempted=true;
   while((s.own_job_active_processes=job_.Active())!=0){if(!native::Remaining(started,5000)){s.own_job_empty_query.error=WAIT_TIMEOUT;fail(WAIT_TIMEOUT);break;}Sleep(1);}
   s.own_job_held_until_empty=job_.handle.Valid()&&s.own_job_active_processes==0;
   if(s.own_job_held_until_empty)s.own_job_empty_at=Now();
   Recheck(process_.value,s.identity);Recheck(parent_.value,s.parent_identity);
   if(s.exit_code!=0)fail(ERROR_INVALID_DATA);
  }catch(const native::Error& e){if(s.own_job_empty_query.attempted&&!s.own_job_held_until_empty)s.own_job_empty_query.error=e.code?e.code:ERROR_GEN_FAILURE;fail(e.code);}
   catch(...){fail(ERROR_UNHANDLED_EXCEPTION);}
  s.own_job_closed_before_empty=!s.own_job_held_until_empty;
  if(s.own_job_closed_before_empty)s.emergency_cleanup=true;
  if(!job_.handle.Close())fail(GetLastError());s.finished_at=Now();cleaned_=true;
 }
};

template<class Payload> struct FaultRun : native::RunResult<Payload> {
 TreeEvidence tree{};
 DWORD raw_shared_magic=0,raw_shared_bytes=0,raw_shared_worker_error=0,raw_shared_supervisor_error=0,raw_shared_cleanup_error=0;
 DWORD raw_shared_parent_pid=0,raw_shared_supervisor_pid=0,raw_shared_worker_pid=0;
 ULONGLONG raw_shared_parent_created=0,raw_shared_supervisor_created=0,raw_shared_worker_created=0,raw_shared_started=0;
 DWORD raw_shared_execution_ms=0,raw_shared_cleanup_ms=0;
 bool emergency_terminate_job_attempted=false,emergency_terminate_job_succeeded=false;
 DWORD emergency_terminate_job_error=0;
};
template<class Payload,class Hook>
#if defined(_MSC_VER)
__declspec(noinline)
#endif
FaultRun<Payload> RunFault(const native::Settings& settings,const Payload& initial,const std::string& hash,
                         Evidence& evidence,Sentinel& sentinel,Hook hook) {
 static_assert(std::is_trivially_copyable_v<Payload>);
 native::Require(settings.execution_ms==kExecutionMs&&settings.cleanup_ms==kCleanupMs&&prior::UpperHash(hash),"supervisor_death_fixed_bounded_settings");
 FaultRun<Payload> result;result.tree.started=Now();
 const auto own=native::OwnExe(settings);
 native::Handle image_pin(CreateFileW(own.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));
 native::Require(image_pin.Valid()&&prior::HashPinnedImage(image_pin.value)==hash,"supervisor_death_exact_reviewed_image_pin");
 SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
 native::Handle mapping(CreateFileMappingW(INVALID_HANDLE_VALUE,&sa,PAGE_READWRITE,0,static_cast<DWORD>(sizeof(native::Shared<Payload>)),nullptr));
 native::Require(mapping.Valid(),"supervisor_death_shared_mapping");native::View<Payload> view(mapping.value);
 auto& shared=*new(view.data) native::Shared<Payload>{};shared.payload=initial;
 shared.execution_ms=settings.execution_ms;shared.cleanup_ms=settings.cleanup_ms;
 shared.parent_pid=GetCurrentProcessId();shared.parent_created=native::Created(GetCurrentProcess());
 native::Handle worker_ready=native::Event(),supervisor_ready=native::Event(),parent_release=native::Event(),worker_release=native::Event();
 native::Handle activity=native::Event(),parent=native::SelfObservation();native::Job rescue;
 native::Handle supervisor,worker;const auto started=GetTickCount64();const DWORD limit=settings.execution_ms+settings.cleanup_ms;
 evidence.fault_rescue_job_cookie=Cookie(rescue.handle.value);
 auto fail=[&](DWORD e) noexcept {if(!result.error)result.error=e?e:ERROR_GEN_FAILURE;if(!result.tree.error)result.tree.error=result.error;result.tree.emergency_cleanup=true;};
 try {
  auto made=native::Spawn(settings,L"--p0-supervisor",{mapping.value,worker_ready.value,supervisor_ready.value,parent_release.value,worker_release.value,parent.value,activity.value},rescue,
   [&](DWORD pid,ULONGLONG created){shared.supervisor_pid=pid;shared.supervisor_created=created;});
  supervisor=std::move(made.process);native::Require(made.thread.Close(),"supervisor_death_spawn_thread_closed");
  HANDLE ready[]={supervisor.value,supervisor_ready.value};
  native::Require(WaitForMultipleObjects(2,ready,FALSE,native::Remaining(started,settings.execution_ms))==WAIT_OBJECT_0+1,"supervisor_death_supervisor_ready");
  worker=native::Handle(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,shared.worker_pid));
  native::Require(worker.Valid(),"supervisor_death_hold_worker");
  auto& p=result.tree.pins;p.parent=HeldIdentity(parent.value);p.supervisor=HeldIdentity(supervisor.value);p.worker=HeldIdentity(worker.value);
  p.parent_handle_held=parent.Valid();p.supervisor_handle_held=supervisor.Valid();p.worker_handle_held=worker.Valid();
  Recheck(parent.value,{shared.parent_pid,shared.parent_created});p.parent_identity_checked=true;
  Recheck(supervisor.value,{shared.supervisor_pid,shared.supervisor_created});p.supervisor_identity_checked=true;
  Recheck(worker.value,{shared.worker_pid,shared.worker_created});p.worker_identity_checked=true;
  p.parent_image_pinned=image_pin.Valid();p.image_hash_matched=true;
  native::VerifyImage(supervisor.value,settings);p.supervisor_image_matches_pin=true;native::VerifyImage(worker.value,settings);p.worker_image_matches_pin=true;
  native::Require(native::InJob(supervisor.value,rescue.handle.value),"supervisor_death_supervisor_rescue_membership");p.supervisor_created_in_rescue_job=true;
  p.worker_created_in_inner_job=true; // Exact unchanged Supervisor-ready after its creation-time check.
  p.worker_in_rescue_job=native::InJob(worker.value,rescue.handle.value);p.parent_alive_when_pinned=Alive(parent.value);
  native::Require(p.worker_in_rescue_job&&p.parent_alive_when_pinned&&Alive(worker.value)&&Alive(supervisor.value)&&rescue.Active()==2,"supervisor_death_exact_live_pair");
  p.pinned=Now();native::Require(committed_worker_exit_v1::ValidPins(p),"supervisor_death_complete_pins");
  evidence.fault.tree=result.tree;native::Require(SetEvent(parent_release.value)!=FALSE,"supervisor_death_start_worker");
  hook(shared,p,worker.value,supervisor.value,parent.value,activity.value,rescue.handle.value,started);
  // The actual wait order is deliberate: observe Supervisor 97, then obtain
  // the Worker's actual held-handle code (even zero), then the open rescue Job.
  native::Require(WaitForSingleObject(supervisor.value,native::Remaining(started,limit))==WAIT_OBJECT_0,"supervisor_death_supervisor_wait");
  result.tree.supervisor_exit_observed=true;result.tree.supervisor_exited=Now();
  native::Require(GetExitCodeProcess(supervisor.value,&result.supervisor_exit)!=FALSE,"supervisor_death_supervisor_exit_code");
  native::Require(WaitForSingleObject(worker.value,native::Remaining(started,limit))==WAIT_OBJECT_0,"supervisor_death_worker_wait");
  result.worker_exit_observed=true;result.tree.worker_exit_observed=true;result.tree.worker_exited=Now();
  native::Require(GetExitCodeProcess(worker.value,&result.worker_exit)!=FALSE,"supervisor_death_worker_exit_code");
  result.job_empty=rescue.EmptyBefore(started,limit);native::Require(result.job_empty,"supervisor_death_rescue_empty_while_held");
 }catch(const native::Error& e){fail(e.code);}catch(...){fail(ERROR_UNHANDLED_EXCEPTION);}
 if(result.tree.emergency_cleanup){
  const auto cleanup_started=GetTickCount64();result.emergency_terminate_job_attempted=true;
  result.emergency_terminate_job_succeeded=TerminateJobObject(rescue.handle.value,98)!=FALSE;
  if(!result.emergency_terminate_job_succeeded){result.emergency_terminate_job_error=GetLastError();result.cleanup_error=result.emergency_terminate_job_error;}
  if(supervisor.Valid()&&WaitForSingleObject(supervisor.value,native::Remaining(cleanup_started,settings.cleanup_ms))==WAIT_OBJECT_0){result.tree.supervisor_exit_observed=true;result.tree.supervisor_exited=Now();if(!GetExitCodeProcess(supervisor.value,&result.supervisor_exit)&&!result.cleanup_error)result.cleanup_error=GetLastError();}
  if(worker.Valid()&&WaitForSingleObject(worker.value,native::Remaining(cleanup_started,settings.cleanup_ms))==WAIT_OBJECT_0){result.worker_exit_observed=true;result.tree.worker_exit_observed=true;result.tree.worker_exited=Now();if(!GetExitCodeProcess(worker.value,&result.worker_exit)&&!result.cleanup_error)result.cleanup_error=GetLastError();}
  try{result.job_empty=rescue.EmptyBefore(cleanup_started,settings.cleanup_ms);}catch(const native::Error& e){if(!result.cleanup_error)result.cleanup_error=e.code;}
 }
 try {
  result.tree.rescue_active_processes=rescue.Active();result.tree.rescue_job_query_succeeded=true;
  result.tree.rescue_job_held_until_empty=rescue.handle.Valid()&&result.job_empty&&result.tree.rescue_active_processes==0;
  if(result.tree.rescue_job_held_until_empty){result.tree.job_empty_observed=Now();sentinel.AtFaultJobEmpty(rescue.handle.value);}
  result.tree.parent_alive_at_finish=Alive(parent.value);
  if(worker.Valid()&&supervisor.Valid()){Recheck(parent.value,result.tree.pins.parent);Recheck(supervisor.value,result.tree.pins.supervisor);Recheck(worker.value,result.tree.pins.worker);result.tree.identities_rechecked_from_held_handles=true;}
 }catch(const native::Error& e){fail(e.code);}catch(...){fail(ERROR_UNHANDLED_EXCEPTION);}
 result.payload_stable=result.worker_exit_observed&&result.job_empty;
 if(result.payload_stable)result.payload=shared.payload;
 result.outcome=static_cast<native::Outcome>(InterlockedCompareExchange(&shared.outcome,0,0)); // Raw Pending remains Pending.
 evidence.kill.raw_shared_outcome_after=static_cast<std::uint32_t>(result.outcome);
 evidence.kill.shared_worker_exit_after=shared.worker_exit;evidence.kill.raw_shared_payload_stable_after=result.payload_stable;
 result.worker_error=shared.worker_error;result.supervisor_error=shared.supervisor_error;
 result.raw_shared_magic=shared.magic;result.raw_shared_bytes=shared.bytes;
 result.raw_shared_parent_pid=shared.parent_pid;result.raw_shared_supervisor_pid=shared.supervisor_pid;result.raw_shared_worker_pid=shared.worker_pid;
 result.raw_shared_parent_created=shared.parent_created;result.raw_shared_supervisor_created=shared.supervisor_created;result.raw_shared_worker_created=shared.worker_created;
 result.raw_shared_started=shared.started;result.raw_shared_execution_ms=shared.execution_ms;result.raw_shared_cleanup_ms=shared.cleanup_ms;
 result.raw_shared_worker_error=shared.worker_error;result.raw_shared_supervisor_error=shared.supervisor_error;result.raw_shared_cleanup_error=shared.cleanup_error;
 if(!result.error)result.error=shared.supervisor_error?shared.supervisor_error:shared.worker_error;
 if(!result.cleanup_error)result.cleanup_error=shared.cleanup_error;if(!result.payload_stable&&!result.cleanup_error)result.cleanup_error=WAIT_TIMEOUT;
 result.tree.job_closed_before_empty=!result.tree.rescue_job_held_until_empty;
 if(!rescue.handle.Close()&&!result.cleanup_error)result.cleanup_error=GetLastError();
 if((result.error||result.cleanup_error)&&!result.tree.error)result.tree.error=result.error?result.error:result.cleanup_error;
 result.tree.finished=Now();return result;
}
} // namespace cng::p0::committed_supervisor_death_v1::windows
