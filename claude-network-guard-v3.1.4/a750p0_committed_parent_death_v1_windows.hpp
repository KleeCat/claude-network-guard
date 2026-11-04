#pragma once
// Isolated Windows adapter. The frozen native Shared/Spawn/Supervisor/Worker
// and committed-exit reader remain unchanged. The tested rescue Job exists
// only in Parent; its numerical source tag is never a usable Outer handle.
#include "a750p0_committed_parent_death_v1.hpp"
#include "a750p0_committed_worker_exit_v1_windows.hpp"
#include <memory>
#include <cstring>

namespace cng::p0::committed_parent_death_v1::windows {
namespace native=cng::p0::native;
namespace prior=cng::p0::committed_worker_exit_v1::windows;
using prior::Now;using prior::Alive;using prior::HeldIdentity;using prior::Recheck;
inline constexpr wchar_t kParentRole[]=L"--p0-committed-parent-death-parent";
inline constexpr wchar_t kSentinelRole[]=L"--p0-committed-parent-death-sentinel";
inline constexpr DWORD kSentinelSafetyMs=60000;
inline constexpr DWORD kControlMagic=0xA750CD01,kControlVersion=1;
inline std::uint64_t Cookie(HANDLE h) noexcept {return static_cast<std::uint64_t>(reinterpret_cast<ULONG_PTR>(h));}
inline bool QueryMembership(HANDLE process,HANDLE job,ApiStatus& status,bool& member) noexcept {
 status.attempted=true;BOOL found=FALSE;
 if(!IsProcessInJob(process,job,&found)){status.error=GetLastError();if(!status.error)status.error=ERROR_GEN_FAILURE;return false;}
 status.error=0;member=found!=FALSE;return true;
}
inline bool QueryActive(HANDLE job,ApiStatus& status,std::uint32_t& active) noexcept {
 status.attempted=true;JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a{};
 if(!QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&a,sizeof(a),nullptr)){status.error=GetLastError();if(!status.error)status.error=ERROR_GEN_FAILURE;return false;}
 status.error=0;active=a.ActiveProcesses;return true;
}
inline void ValidateHandles(const std::vector<HANDLE>& handles) {
 for(std::size_t i=0;i<handles.size();++i){DWORD flags=0;native::Require(GetHandleInformation(handles[i],&flags)!=FALSE,"parent_death_valid_inherited_handle");
  for(std::size_t j=0;j<i;++j)native::Require(handles[i]!=handles[j],"parent_death_distinct_inherited_handles");}
}
struct CreatedProcess {native::Handle process,thread;DWORD pid=0;};
// New roles cannot enter frozen native::Spawn. This helper gives only its
// explicit allowlist and creation-time Job assignment, never a Job handle.
template<class BeforeResume>
#if defined(_MSC_VER)
__declspec(noinline)
#endif
CreatedProcess SpawnNewRole(const native::Settings& settings,const wchar_t* role,
 const std::vector<HANDLE>& allowed,native::Job& job,const std::wstring& tail,BeforeResume before_resume) {
 native::Require(!wcscmp(role,kParentRole)||!wcscmp(role,kSentinelRole),"parent_death_only_new_roles");
 ValidateHandles(allowed);SIZE_T bytes=0;
 native::Require(!InitializeProcThreadAttributeList(nullptr,2,0,&bytes)&&GetLastError()==ERROR_INSUFFICIENT_BUFFER&&bytes>0,"parent_death_attribute_size");
 std::vector<std::max_align_t> storage((bytes+sizeof(std::max_align_t)-1)/sizeof(std::max_align_t));
 auto* list=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
 native::Require(InitializeProcThreadAttributeList(list,2,0,&bytes)!=FALSE,"parent_death_attribute_initialize");
 struct DeleteList{LPPROC_THREAD_ATTRIBUTE_LIST value;~DeleteList(){DeleteProcThreadAttributeList(value);}} cleanup{list};
 for(HANDLE h:allowed){DWORD flags=0;native::Require(GetHandleInformation(h,&flags)!=FALSE&&(flags&HANDLE_FLAG_INHERIT),"parent_death_allowlist_flags");}
 native::Require(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,const_cast<HANDLE*>(allowed.data()),allowed.size()*sizeof(HANDLE),nullptr,nullptr)!=FALSE,"parent_death_exact_handle_allowlist");
 native::Require(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job.handle.value,sizeof(HANDLE),nullptr,nullptr)!=FALSE,"parent_death_creation_time_job");
 const auto exe=native::OwnExe(settings);std::wstring command=L"\""+exe+L"\" "+role;
 for(HANDLE h:allowed)command+=L" "+std::to_wstring(reinterpret_cast<ULONG_PTR>(h));command+=tail;
 std::vector<wchar_t> text(command.begin(),command.end());text.push_back(L'\0');
 STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.lpAttributeList=list;PROCESS_INFORMATION pi{};
 native::Require(CreateProcessW(exe.c_str(),text.data(),nullptr,nullptr,TRUE,CREATE_SUSPENDED|DETACHED_PROCESS|EXTENDED_STARTUPINFO_PRESENT,nullptr,nullptr,&si.StartupInfo,&pi)!=FALSE,"parent_death_create_new_role");
 // Plain held Handles deliberately have no Child/exit-99 fallback.
 CreatedProcess child;child.process=native::Handle(pi.hProcess);child.thread=native::Handle(pi.hThread);child.pid=pi.dwProcessId;
 before_resume(child.process.value,child.pid);
 native::VerifyImage(child.process.value,settings);native::Require(GetProcessId(child.process.value)==child.pid&&child.pid!=GetCurrentProcessId(),"parent_death_exact_created_identity");
 native::Require(native::InJob(child.process.value,job.handle.value),"parent_death_created_in_owned_job");
 native::Require(ResumeThread(child.thread.value)==1,"parent_death_resume_once");native::Require(child.thread.Close(),"parent_death_thread_close");return child;
}
struct ReaderDiagnostics {
 bool payload_stable=false;DWORD validation_error=0,worker_primary_error=0;
 std::array<char,128> worker_primary_label{};
};
struct Control {
 DWORD magic=kControlMagic,bytes=sizeof(Control),version=kControlVersion;
 std::array<char,33> nonce{};std::array<char,65> expected_hash{};
 Identity outer{},parent{},sentinel{};
 volatile LONG published=0,parent_error=0;
 std::uint64_t supervisor_source_handle=0,worker_source_handle=0,parent_source_fault_job_tag=0;
 ReaderDiagnostics initial_reader{},midpoint_reader{};
 Evidence evidence{};
};
static_assert(std::is_trivially_copyable_v<Control>);
struct ControlView {
 Control* data=nullptr;
 explicit ControlView(HANDLE mapping):data(static_cast<Control*>(MapViewOfFile(mapping,FILE_MAP_READ|FILE_MAP_WRITE,0,0,sizeof(Control)))){native::Require(data!=nullptr,"parent_death_control_mapping");}
 ~ControlView(){if(data)UnmapViewOfFile(data);}
};
#if defined(_MSC_VER)
__declspec(noinline)
#endif
inline bool DispatchSentinel(int argc,wchar_t** argv,const native::Settings& settings,int& code) {
 if(argc<2||wcscmp(argv[1],kSentinelRole))return false;(void)native::OwnExe(settings);
 native::Require(argc==5,"parent_death_sentinel_fixed_argc");
 const std::vector<HANDLE> h{native::ParseHandle(argv[2]),native::ParseHandle(argv[3]),native::ParseHandle(argv[4])};ValidateHandles(h);
 native::Require(GetProcessId(h[2])!=0&&GetProcessId(h[2])!=GetCurrentProcessId()&&native::Created(h[2])!=0&&Alive(h[2]),"parent_death_sentinel_live_outer");
 native::VerifyImage(h[2],settings);native::Require(WaitForSingleObject(h[0],0)==WAIT_TIMEOUT&&WaitForSingleObject(h[1],0)==WAIT_TIMEOUT,"parent_death_sentinel_private_events_initial");
 native::Require(SetEvent(h[1])!=FALSE,"parent_death_sentinel_ready");HANDLE waiting[]={h[2],h[0]};
 const auto wait=WaitForMultipleObjects(2,waiting,FALSE,kSentinelSafetyMs);
 code=wait==WAIT_OBJECT_0+1?0:wait==WAIT_OBJECT_0?86:wait==WAIT_TIMEOUT?87:88;return true;
}
class Sentinel {
 const native::Settings settings_;
 const std::string expected_hash_;
 OuterSentinelEvidence& evidence_;
 native::Job job_;
 native::Handle stop_,ready_,parent_,image_pin_,process_;
 bool cleaned_=false;
public:
 Sentinel(const native::Settings& settings,const std::string& expected,OuterSentinelEvidence& evidence)
  :settings_(settings),expected_hash_(expected),evidence_(evidence) {
  auto& s=evidence_;s.represented=true;s.started=Now();
  s.outer_created=true;s.parent_identity=HeldIdentity(GetCurrentProcess());
  s.own_job_created_by_outer=true;s.own_job_cookie=Cookie(job_.handle.value);
  stop_=native::Event();ready_=native::Event();parent_=native::SelfObservation();
  s.private_stop_event_created_by_outer=true;s.private_stop_event_held=stop_.Valid();s.private_stop_event_cookie=Cookie(stop_.value);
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
  native::Require(image_pin_.Valid()&&prior::HashPinnedImage(image_pin_.value)==expected_hash_,"parent_death_sentinel_reviewed_image_pin");
  auto made=SpawnNewRole(settings_,kSentinelRole,{stop_.value,ready_.value,parent_.value},job_,L"",[](HANDLE,DWORD){});
  process_=std::move(made.process);
  s.handle_held=process_.Valid();s.identity=HeldIdentity(process_.value);s.started=Now();
  native::Require(s.identity.pid==made.pid&&s.identity.pid!=GetCurrentProcessId(),"parent_death_sentinel_exact_created_identity");
  native::VerifyImage(process_.value,settings_);
  bool member=false;native::Require(QueryMembership(process_.value,job_.handle.value,s.own_job_membership_query,member)&&member,"parent_death_sentinel_own_job_membership");
  s.created_in_own_job=true;s.own_job_membership_confirmed=member;
  HANDLE waiting[]={process_.value,ready_.value};native::Require(WaitForMultipleObjects(2,waiting,FALSE,5000)==WAIT_OBJECT_0+1,"parent_death_sentinel_ready_before_fault");
  native::Require(Alive(process_.value)&&job_.Active()==1,"parent_death_sentinel_single_live_process");
 }
 Sentinel(const Sentinel&)=delete;Sentinel& operator=(const Sentinel&)=delete;
 ~Sentinel(){if(!cleaned_){evidence_.emergency_cleanup=true;evidence_.own_job_closed_before_empty=true;(void)job_.handle.Close();}}
 HANDLE HeldProcess() const noexcept {return process_.value;}
 native::Handle ParentObservation(ApiStatus& status) {
  HANDLE observation=nullptr;status.attempted=true;
  if(!DuplicateHandle(GetCurrentProcess(),process_.value,GetCurrentProcess(),&observation,SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,TRUE,0)){status.error=GetLastError();throw native::Error("parent_death_local_readonly_sentinel_duplicate",status.error);}
  status.error=0;return native::Handle(observation);
 }
 void BeforeKill(HANDLE observer_job) {
  auto& s=evidence_;s.before_observer_job_cookie=Cookie(observer_job);
  Recheck(process_.value,s.identity);Recheck(parent_.value,s.parent_identity);s.identity_checked_before=true;
  native::VerifyImage(process_.value,settings_);s.image_matches_pin_before=prior::HashPinnedImage(image_pin_.value)==expected_hash_;
  bool member=false;s.before_membership_from_held_handle=true;
  const bool queried=QueryMembership(process_.value,observer_job,s.before_membership_query,member);
  s.before_is_in_observer_job=member;s.alive_before=Alive(process_.value);s.alive_before_at=Now();
  native::Require(queried&&!member&&s.alive_before&&s.image_matches_pin_before,"parent_death_sentinel_alive_outside_before_kill");
 }
 void AtObserverJobEmpty(HANDLE observer_job) {
  auto& s=evidence_;s.at_empty_observer_job_cookie=Cookie(observer_job);Recheck(process_.value,s.identity);
  bool member=false;s.at_empty_membership_from_held_handle=true;
  const bool queried=QueryMembership(process_.value,observer_job,s.at_empty_membership_query,member);
  s.at_empty_is_in_observer_job=member;s.alive_at_observer_job_empty=Alive(process_.value);s.at_observer_job_empty=Now();
  native::Require(queried&&!member&&s.alive_at_observer_job_empty,"parent_death_sentinel_survives_fault_job_empty");
 }
 void AfterFinal() {
  auto& s=evidence_;Recheck(process_.value,s.identity);Recheck(parent_.value,s.parent_identity);s.identity_checked_after=true;
  native::VerifyImage(process_.value,settings_);s.image_matches_pin_after=prior::HashPinnedImage(image_pin_.value)==expected_hash_;
  s.alive_after=Alive(process_.value);s.alive_after_at=Now();
  native::Require(s.alive_after&&s.image_matches_pin_after,"parent_death_sentinel_survives_fresh_final");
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

struct RawNativeMetadata {
 DWORD magic=0,bytes=0,parent_pid=0,supervisor_pid=0,worker_pid=0,execution_ms=0,cleanup_ms=0;
 ULONGLONG parent_created=0,supervisor_created=0,worker_created=0,started=0;
 LONG outcome=-1;DWORD worker_error=0,supervisor_error=0,cleanup_error=0,worker_exit=STILL_ACTIVE;
};
template<class Payload> inline RawNativeMetadata Raw(const native::Shared<Payload>& s) noexcept {
 RawNativeMetadata r;r.magic=s.magic;r.bytes=s.bytes;r.parent_pid=s.parent_pid;r.supervisor_pid=s.supervisor_pid;r.worker_pid=s.worker_pid;
 r.execution_ms=s.execution_ms;r.cleanup_ms=s.cleanup_ms;r.parent_created=s.parent_created;r.supervisor_created=s.supervisor_created;r.worker_created=s.worker_created;r.started=s.started;
 r.outcome=InterlockedCompareExchange(const_cast<volatile LONG*>(&s.outcome),0,0);r.worker_error=s.worker_error;r.supervisor_error=s.supervisor_error;r.cleanup_error=s.cleanup_error;r.worker_exit=s.worker_exit;return r;
}
struct AdapterEvidence {
 RawNativeMetadata before{},after{};ApiStatus sentinel_local_duplicate{};
 ReaderDiagnostics initial_reader{},midpoint_reader{},final_reader{};
 bool final_payload_stable=false;LONG install_published=0,fault_gate=0,park_published=0;
 DWORD worker_primary_error=0;std::array<char,128> worker_primary_label{};
 bool parent_created=false,control_copied=false,partial_control_copied_after_settled=false;
 bool emergency_terminate_observer_attempted=false,emergency_terminate_observer_succeeded=false;
 DWORD emergency_terminate_observer_error=0,parent_control_error=0,primary_error=0;
 DWORD control_magic=0,control_bytes=0,control_version=0;
 bool protocol_version_valid=false;std::uint32_t sentinel_local_duplicate_count=0;
 std::uint64_t parent_source_fault_job_tag=0; // Local source tag only; never interpreted as HANDLE by Outer.
};
inline std::string NarrowNonce(const wchar_t* value) {
 std::string n;for(const wchar_t c:std::wstring(value)){native::Require(c<=127,"parent_death_nonce_ascii");n.push_back(static_cast<char>(c));}
 native::Require(n.size()==32,"parent_death_nonce_length");for(char c:n)native::Require((c>='0'&&c<='9')||(c>='a'&&c<='f'),"parent_death_nonce_lower_hex");return n;
}
// The control mapping is never in a native Supervisor/Worker allowlist.
template<class Payload,class Reader>
#if defined(_MSC_VER)
__declspec(noinline)
#endif
int RunParent(int argc,wchar_t** argv,const native::Settings& settings,Reader observe) {
 native::Require(argc==9,"parent_death_parent_fixed_argc");
 const std::vector<HANDLE> h{native::ParseHandle(argv[2]),native::ParseHandle(argv[3]),native::ParseHandle(argv[4]),native::ParseHandle(argv[5]),native::ParseHandle(argv[6]),native::ParseHandle(argv[7])};ValidateHandles(h);
 const auto nonce=NarrowNonce(argv[8]);ControlView cv(h[1]);auto& c=*cv.data;native::View<Payload> view(h[0]);auto& shared=*view.data;
 native::Require(c.magic==kControlMagic&&c.bytes==sizeof(Control)&&c.version==kControlVersion,"parent_death_control_protocol");
 native::Require(std::memcmp(c.nonce.data(),nonce.c_str(),33)==0&&c.nonce[32]=='\0'&&c.expected_hash[64]=='\0',"parent_death_control_nonce_hash_termination");
 const auto hash=prior::ExpectedImageHash();native::Require(std::memcmp(c.expected_hash.data(),hash.c_str(),65)==0,"parent_death_control_expected_hash");
 Recheck(GetCurrentProcess(),c.parent);Recheck(h[2],c.outer);Recheck(h[5],c.sentinel);
 native::Require(!base::Same(c.outer,c.parent)&&!base::Same(c.sentinel,c.parent)&&!base::Same(c.sentinel,c.outer)&&Alive(h[2])&&Alive(h[5]),"parent_death_exact_outer_parent_sentinel");
 native::VerifyImage(h[2],settings);native::VerifyImage(h[5],settings);
 native::Require(WaitForSingleObject(h[3],0)==WAIT_TIMEOUT&&WaitForSingleObject(h[4],0)==WAIT_TIMEOUT&&InterlockedCompareExchange(&c.published,0,0)==0,"parent_death_control_unpublished_events");
 native::Require(shared.magic==0xC7505003&&shared.bytes==sizeof(native::Shared<Payload>)&&shared.execution_ms==kExecutionMs&&shared.cleanup_ms==kCleanupMs&&!shared.parent_pid&&!shared.parent_created,"parent_death_native_initial_protocol");
 shared.parent_pid=GetCurrentProcessId();shared.parent_created=native::Created(GetCurrentProcess());native::Validate(shared,GetCurrentProcess());
 auto& e=c.evidence;e.control.publisher=HeldIdentity(GetCurrentProcess());e.control.mapping_created_by_outer=true;e.control.mapping_passed_only_to_parent=true;
 e.control.protocol_magic_valid=true;e.control.protocol_bytes_valid=true;e.control.protocol_version_valid=true;e.control.nonce_matches=true;
 e.control.publisher_identity_matches_held_parent=base::Same(e.control.publisher,c.parent);
 const auto exe=native::OwnExe(settings);native::Handle pin(CreateFileW(exe.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));
 native::Require(pin.Valid()&&prior::HashPinnedImage(pin.value)==hash,"parent_death_parent_reviewed_image_pin");
 native::Handle supervisor,worker;std::unique_ptr<native::Job> rescue;
 try {
  e.initial=observe(false,hash,10000,c.initial_reader);native::Require(base::Absent(e.initial),"parent_death_initial_absence_required");
  e.fault.tree.started=Now();rescue=std::make_unique<native::Job>();
  c.parent_source_fault_job_tag=Cookie(rescue->handle.value);auto& ownership=e.fault.tested_job;
  ownership.created_by_parent_only=true;ownership.not_inherited_by_outer=true;ownership.not_duplicated_to_outer=true;
  ownership.not_opened_by_outer=true;ownership.no_retained_outer_handle=true;ownership.source_ownership_premise_reviewed=true;
  native::Handle worker_ready=native::Event(),supervisor_ready=native::Event(),parent_release=native::Event(),worker_release=native::Event(),activity=native::Event(),parent=native::SelfObservation();
  const auto started=GetTickCount64();e.budget.parent_started_tick=started;
  auto made=native::Spawn(settings,L"--p0-supervisor",{h[0],worker_ready.value,supervisor_ready.value,parent_release.value,worker_release.value,parent.value,activity.value},*rescue,
   [&](DWORD pid,ULONGLONG created){shared.supervisor_pid=pid;shared.supervisor_created=created;});
  supervisor=std::move(made.process);native::Require(made.thread.Close(),"parent_death_frozen_spawn_thread_close");
  HANDLE ready[]={h[2],h[4],supervisor.value,supervisor_ready.value};
  native::Require(WaitForMultipleObjects(4,ready,FALSE,native::Remaining(started,kExecutionMs))==WAIT_OBJECT_0+3,"parent_death_supervisor_ready");
  worker=native::Handle(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,shared.worker_pid));native::Require(worker.Valid(),"parent_death_parent_hold_worker");
  auto& p=e.fault.tree.pins;p.parent=HeldIdentity(parent.value);p.supervisor=HeldIdentity(supervisor.value);p.worker=HeldIdentity(worker.value);
  p.parent_handle_held=parent.Valid();p.supervisor_handle_held=supervisor.Valid();p.worker_handle_held=worker.Valid();
  Recheck(parent.value,{shared.parent_pid,shared.parent_created});p.parent_identity_checked=true;Recheck(supervisor.value,{shared.supervisor_pid,shared.supervisor_created});p.supervisor_identity_checked=true;Recheck(worker.value,{shared.worker_pid,shared.worker_created});p.worker_identity_checked=true;
  p.parent_image_pinned=pin.Valid();p.image_hash_matched=true;native::VerifyImage(supervisor.value,settings);p.supervisor_image_matches_pin=true;native::VerifyImage(worker.value,settings);p.worker_image_matches_pin=true;
  native::Require(native::InJob(supervisor.value,rescue->handle.value),"parent_death_supervisor_tested_membership");p.supervisor_created_in_rescue_job=true;
  p.worker_created_in_inner_job=true;p.worker_in_rescue_job=native::InJob(worker.value,rescue->handle.value);p.parent_alive_when_pinned=Alive(parent.value);
  native::Require(p.worker_in_rescue_job&&p.parent_alive_when_pinned&&Alive(supervisor.value)&&Alive(worker.value)&&rescue->Active()==2,"parent_death_exact_live_fault_pair");p.pinned=Now();native::Require(base::ValidPins(p),"parent_death_complete_parent_pins");
  e.budget.supervisor_started_tick=shared.started;e.budget.execution_ms=shared.execution_ms;e.budget.cleanup_ms=shared.cleanup_ms;
  native::Require(ValidBudget(e.budget),"parent_death_actual_budget_origins");native::Require(SetEvent(parent_release.value)!=FALSE,"parent_death_worker_release");
  HANDLE active[]={h[2],h[4],supervisor.value,worker.value,activity.value};native::Require(WaitForMultipleObjects(5,active,FALSE,native::Remaining(started,kExecutionMs))==WAIT_OBJECT_0+4,"parent_death_activity_ready");
  while(InterlockedCompareExchange(&shared.payload.install_published,0,0)!=1){native::Require(Alive(worker.value)&&Alive(supervisor.value)&&Alive(h[2])&&native::Remaining(shared.started,kExecutionMs)>0,"parent_death_wait_install_alive");Sleep(1);}
  e.install=shared.payload.install;const auto remaining=native::Remaining(shared.started,kExecutionMs);native::Require(remaining>6000,"parent_death_midpoint_budget");
  e.midpoint=observe(true,hash,(std::min)(remaining-5000,10000UL),c.midpoint_reader);
  Recheck(worker.value,p.worker);Recheck(supervisor.value,p.supervisor);auto& r=shared.payload.release;
  r.attempted=true;r.worker_alive_from_held_handle=Alive(worker.value);r.supervisor_alive_from_held_handle=Alive(supervisor.value);r.parent_alive=Alive(parent.value);r.payload_published_before_release=InterlockedCompareExchange(&shared.payload.install_published,0,0)==1;
  r.released=Now();r.release_count=1;e.release=r;native::Require(r.worker_alive_from_held_handle&&r.supervisor_alive_from_held_handle&&r.parent_alive&&r.payload_published_before_release&&ReadyToRelease(e.initial,e.install,e.midpoint,p,e.budget,r.released),"parent_death_unique_release_admission");
  r.gate_compare_exchange_succeeded=InterlockedCompareExchange(&shared.payload.fault_gate,1,0)==0;e.release=r;native::Require(r.gate_compare_exchange_succeeded,"parent_death_release_gate_once");
  while(InterlockedCompareExchange(&shared.payload.park_published,0,0)==0){native::Require(Alive(worker.value)&&Alive(supervisor.value)&&Alive(h[2])&&native::Remaining(shared.started,kExecutionMs)>0,"parent_death_wait_park_alive");Sleep(1);}
  native::Require(InterlockedCompareExchange(&shared.payload.park_published,0,0)==1,"parent_death_exact_park_marker");e.release=shared.payload.release;e.park=shared.payload.park;
  auto& pc=e.control;Recheck(h[5],c.sentinel);native::VerifyImage(h[5],settings);pc.sentinel_identity=HeldIdentity(h[5]);pc.sentinel_wait_parent=HeldIdentity(h[2]);pc.sentinel_identity_checked=true;pc.sentinel_membership_from_held_handle=true;
  native::Require(QueryMembership(h[5],rescue->handle.value,pc.sentinel_fault_membership_query,pc.sentinel_is_in_fault_job)&&!pc.sentinel_is_in_fault_job,"parent_death_sentinel_actually_outside_tested_job");pc.sentinel_alive=Alive(h[5]);pc.sentinel_checked=Now();native::Require(pc.sentinel_alive,"parent_death_sentinel_live_at_parent_publication");
  Recheck(worker.value,p.worker);Recheck(supervisor.value,p.supervisor);Recheck(parent.value,p.parent);native::VerifyImage(worker.value,settings);native::VerifyImage(supervisor.value,settings);
  pc.fault_job_membership_rechecked=native::InJob(worker.value,rescue->handle.value)&&native::InJob(supervisor.value,rescue->handle.value);
  native::Require(QueryActive(rescue->handle.value,pc.fault_job_active_query,pc.fault_job_active_processes)&&pc.fault_job_active_processes==2&&pc.fault_job_membership_rechecked,"parent_death_tested_pair_rechecked_before_publication");pc.parent_held_fault_job_at_publication=rescue->handle.Valid();
  c.supervisor_source_handle=Cookie(supervisor.value);c.worker_source_handle=Cookie(worker.value);pc.supervisor_source_handle=c.supervisor_source_handle;pc.worker_source_handle=c.worker_source_handle;pc.parent_records_match_snapshot=base::Same(p.parent,c.parent)&&base::Same(p.parent,{shared.parent_pid,shared.parent_created})&&base::Same(p.supervisor,{shared.supervisor_pid,shared.supervisor_created})&&base::Same(p.worker,{shared.worker_pid,shared.worker_created});pc.immutable_after_publication=true;pc.publication_count=1;pc.ready_compare_exchange_succeeded=true;pc.published=Now();
  native::Require(ParkObserved(e)&&BudgetAdmissible(e.budget,pc.published),"parent_death_complete_control_admission");
  native::Require(InterlockedCompareExchange(&c.published,1,0)==0,"parent_death_control_publish_once");native::Require(SetEvent(h[3])!=FALSE,"parent_death_control_ready_event");
  // All evidence above is immutable after release publication. This Parent
  // holds its private Job until Outer kills it. Normal return is rejection.
  HANDLE waiters[]={h[2],h[4]};(void)WaitForMultipleObjects(2,waiters,FALSE,native::Remaining(started,kExecutionMs+kCleanupMs));
  InterlockedCompareExchange(&c.parent_error,WAIT_TIMEOUT,0);
 }catch(const native::Error& error){InterlockedCompareExchange(&c.parent_error,error.code?error.code:ERROR_GEN_FAILURE,0);}
 catch(...){InterlockedCompareExchange(&c.parent_error,ERROR_UNHANDLED_EXCEPTION,0);}
 if(rescue){(void)TerminateJobObject(rescue->handle.value,98);const auto cleanup=GetTickCount64();try{(void)rescue->EmptyBefore(cleanup,kCleanupMs);}catch(...){}(void)rescue->handle.Close();}
 return kFallbackExit;
}
template<class Payload,class Reader>
#if defined(_MSC_VER)
__declspec(noinline)
#endif
bool DispatchParent(int argc,wchar_t** argv,const native::Settings& settings,Reader observe,int& code) {
 if(argc<2||wcscmp(argv[1],kParentRole))return false;code=RunParent<Payload>(argc,argv,settings,observe);return true;
}
// Only Parent-owned evidence is adopted, including settled partial evidence.
#if defined(_MSC_VER)
__declspec(noinline)
#endif
inline void CopyParentDeathControlFields(Evidence& destination,const Control& source) {
 destination.initial=source.evidence.initial;destination.midpoint=source.evidence.midpoint;
 destination.install=source.evidence.install;destination.budget=source.evidence.budget;
 destination.release=source.evidence.release;destination.park=source.evidence.park;
 destination.control=source.evidence.control;destination.fault=source.evidence.fault;
}
// The post-call volatile access prevents a tail jump. The strict COFF review
// must measure this real caller frame; the fields helper may remain a leaf.
#if defined(_MSC_VER)
__declspec(noinline)
#endif
inline void CopyParentDeathControl(Evidence& destination,const Control& source) {
 CopyParentDeathControlFields(destination,source);
 volatile bool completed=true;(void)completed;
}
template<class Payload,class Reader>
#if defined(_MSC_VER)
__declspec(noinline)
#endif
DWORD RunOuter(const native::Settings& settings,const Payload& initial,const std::string& hash,const std::string& nonce,
 Evidence& e,AdapterEvidence& a,Reader observe) {
 static_assert(std::is_trivially_copyable_v<Payload>);
 auto& o=e.outer;o.started=Now();o.identity=HeldIdentity(GetCurrentProcess());
 native::Handle own=native::SelfObservation();o.own_handle_held=own.Valid();Recheck(own.value,o.identity);o.identity_checked=true;
 const auto exe=native::OwnExe(settings);native::Handle pin(CreateFileW(exe.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));
 native::Require(pin.Valid()&&prior::HashPinnedImage(pin.value)==hash,"parent_death_outer_reviewed_image_pin");o.image_pinned=true;o.image_hash_matched=true;
 native::Job observer;o.observer_job_cookie=Cookie(observer.handle.value);o.observer_job_created_by_outer=true;o.observer_job_handle_held=true;
 SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
 native::Handle mapping(CreateFileMappingW(INVALID_HANDLE_VALUE,&sa,PAGE_READWRITE,0,static_cast<DWORD>(sizeof(native::Shared<Payload>)),nullptr));native::Require(mapping.Valid(),"parent_death_outer_native_mapping");
 native::View<Payload> view(mapping.value);auto& shared=*new(view.data) native::Shared<Payload>{};shared.payload=initial;shared.execution_ms=kExecutionMs;shared.cleanup_ms=kCleanupMs;
 native::Handle control_mapping(CreateFileMappingW(INVALID_HANDLE_VALUE,&sa,PAGE_READWRITE,0,static_cast<DWORD>(sizeof(Control)),nullptr));native::Require(control_mapping.Valid(),"parent_death_outer_control_mapping");
 ControlView cv(control_mapping.value);auto& c=*new(cv.data) Control{};std::memcpy(c.nonce.data(),nonce.c_str(),33);std::memcpy(c.expected_hash.data(),hash.c_str(),65);c.outer=o.identity;
 native::Handle ready=native::Event(),abort=native::Event(),parent,supervisor,worker;
 std::unique_ptr<Sentinel> sentinel;bool settled=false;
 auto fail=[&](DWORD code){const DWORD error=code?code:ERROR_GEN_FAILURE;if(!a.primary_error)a.primary_error=error;if(!o.error)o.error=error;};
 auto wait_exit=[&](native::Handle& held,bool& observed,Moment& at,std::uint32_t& code,const char* label){native::Require(held.Valid()&&WaitForSingleObject(held.value,native::Remaining(o.started.monotonic_ms,kOuterTotalMs))==WAIT_OBJECT_0,label);observed=true;at=Now();DWORD actual=STILL_ACTIVE;native::Require(GetExitCodeProcess(held.value,&actual)!=FALSE,"parent_death_actual_held_exit_code");code=actual;};
 auto empty=[&](){o.observer_empty_query.attempted=true;while(true){if(!QueryActive(observer.handle.value,o.observer_empty_query,o.observer_active_after))throw native::Error("parent_death_observer_empty_query",o.observer_empty_query.error);if(o.observer_active_after==0)break;native::Require(native::Remaining(o.started.monotonic_ms,kOuterTotalMs)>0,"parent_death_observer_empty_bounded");Sleep(1);}o.observer_job_held_until_empty=observer.handle.Valid();o.observer_empty_observed=Now();settled=true;};
 try {
  sentinel=std::make_unique<Sentinel>(settings,hash,e.sentinel);native::Handle sentinel_for_parent=sentinel->ParentObservation(a.sentinel_local_duplicate);a.sentinel_local_duplicate_count=1;
  c.sentinel=e.sentinel.identity;c.evidence.outer=o;c.evidence.sentinel=e.sentinel;
  const std::wstring tail=L" "+std::wstring(nonce.begin(),nonce.end());
  auto made=SpawnNewRole(settings,kParentRole,{mapping.value,control_mapping.value,own.value,ready.value,abort.value,sentinel_for_parent.value},observer,tail,
   [&](HANDLE held,DWORD pid){a.parent_created=true;o.created_parent={pid,native::Created(held)};c.parent=o.created_parent;c.evidence.outer.created_parent=o.created_parent;
    o.parent_created_by_outer=true;o.parent_created_in_observer_job=native::InJob(held,observer.handle.value);});
  parent=std::move(made.process);o.parent_handle_held=parent.Valid();Recheck(parent.value,o.created_parent);o.parent_identity_checked=true;native::VerifyImage(parent.value,settings);o.parent_image_matches_pin=true;
  native::Require(sentinel_for_parent.Close(),"parent_death_close_outer_inheritable_sentinel_copy");
  HANDLE waiting[]={parent.value,ready.value};native::Require(WaitForMultipleObjects(2,waiting,FALSE,native::Remaining(o.started.monotonic_ms,kOuterTotalMs-kOuterMinimumKillRemainingMs))==WAIT_OBJECT_0+1,"parent_death_outer_complete_ready");
  native::Require(InterlockedCompareExchange(&c.published,0,0)==1&&InterlockedCompareExchange(&c.parent_error,0,0)==0,"parent_death_ready_published_no_error");
  a.control_magic=c.magic;a.control_bytes=c.bytes;a.control_version=c.version;a.protocol_version_valid=c.version==kControlVersion;
  native::Require(c.magic==kControlMagic&&c.bytes==sizeof(Control)&&a.protocol_version_valid&&std::memcmp(c.nonce.data(),nonce.c_str(),33)==0&&std::memcmp(c.expected_hash.data(),hash.c_str(),65)==0,"parent_death_outer_control_protocol");
  Recheck(parent.value,c.parent);native::Require(base::Same(c.outer,o.identity)&&base::Same(c.sentinel,e.sentinel.identity),"parent_death_outer_exact_control_identities");
  CopyParentDeathControl(e,c);a.initial_reader=c.initial_reader;a.midpoint_reader=c.midpoint_reader;a.control_copied=true;e.control.snapshot_copied_once=true;
  MemoryBarrier();native::Require(InterlockedCompareExchange(&c.published,0,0)==1&&InterlockedCompareExchange(&c.parent_error,0,0)==0&&c.evidence.control.publication_count==1,"parent_death_control_stable_after_copy");
  e.control.snapshot_stable=true;e.control.ready_event_observed=true;e.control.observed=Now();a.parent_source_fault_job_tag=c.parent_source_fault_job_tag;
  auto& t=e.transfer;t.started=Now();t.source_parent=HeldIdentity(parent.value);t.supervisor_source_handle=c.supervisor_source_handle;t.worker_source_handle=c.worker_source_handle;t.held_created_parent_used=true;t.only_process_handles_requested=true;t.restricted_synchronize_query_only=true;t.duplicates_noninheritable=true;
  native::Require(t.supervisor_source_handle&&t.worker_source_handle&&t.supervisor_source_handle!=t.worker_source_handle,"parent_death_distinct_source_process_handles");
  HANDLE copied=nullptr;++t.duplicate_call_count;
  t.supervisor_duplicate_succeeded=DuplicateHandle(parent.value,reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(t.supervisor_source_handle)),GetCurrentProcess(),&copied,SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,0)!=FALSE;
  if(!t.supervisor_duplicate_succeeded){t.error=GetLastError();o.transport_error=t.error?t.error:ERROR_GEN_FAILURE;throw native::Error("parent_death_duplicate_held_supervisor",t.error);}supervisor=native::Handle(copied);copied=nullptr;++t.duplicate_call_count;
  t.worker_duplicate_succeeded=DuplicateHandle(parent.value,reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(t.worker_source_handle)),GetCurrentProcess(),&copied,SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,0)!=FALSE;
  if(!t.worker_duplicate_succeeded){t.error=GetLastError();o.transport_error=t.error?t.error:ERROR_GEN_FAILURE;throw native::Error("parent_death_duplicate_held_worker",t.error);}worker=native::Handle(copied);
  t.supervisor_handle_held=supervisor.Valid();t.worker_handle_held=worker.Valid();t.supervisor=HeldIdentity(supervisor.value);t.worker=HeldIdentity(worker.value);
  t.supervisor_process_id_queried=true;t.worker_process_id_queried=true;t.supervisor_creation_time_queried=true;t.worker_creation_time_queried=true;
  Recheck(supervisor.value,e.fault.tree.pins.supervisor);Recheck(worker.value,e.fault.tree.pins.worker);Recheck(parent.value,e.fault.tree.pins.parent);
  t.native_shared_identities_match=base::Same(t.source_parent,{shared.parent_pid,shared.parent_created})&&base::Same(t.supervisor,{shared.supervisor_pid,shared.supervisor_created})&&base::Same(t.worker,{shared.worker_pid,shared.worker_created});
  t.control_identities_match=base::Same(t.source_parent,c.evidence.fault.tree.pins.parent)&&base::Same(t.supervisor,c.evidence.fault.tree.pins.supervisor)&&base::Same(t.worker,c.evidence.fault.tree.pins.worker);
  native::VerifyImage(supervisor.value,settings);t.supervisor_image_queried=true;t.supervisor_image_matches_pin=prior::HashPinnedImage(pin.value)==hash;
  native::VerifyImage(worker.value,settings);t.worker_image_queried=true;t.worker_image_matches_pin=prior::HashPinnedImage(pin.value)==hash;
  t.supervisor_alive_from_held_handle=Alive(supervisor.value);t.worker_alive_from_held_handle=Alive(worker.value);t.finished=Now();native::Require(TransferAdmissible(e),"parent_death_exact_transfer_admission");
  o.parent_membership_from_held_handle=true;o.supervisor_membership_from_held_handle=true;o.worker_membership_from_held_handle=true;
  native::Require(QueryMembership(parent.value,observer.handle.value,o.parent_membership_query,o.parent_in_observer_job)&&QueryMembership(supervisor.value,observer.handle.value,o.supervisor_membership_query,o.supervisor_in_observer_job)&&QueryMembership(worker.value,observer.handle.value,o.worker_membership_query,o.worker_in_observer_job),"parent_death_outer_actual_memberships");
  native::Require(QueryActive(observer.handle.value,o.observer_before_query,o.observer_active_before)&&o.observer_active_before==3,"parent_death_observer_exact_three_after_readers");o.memberships_checked=Now();o.alive_before_kill=Alive(own.value);
  sentinel->BeforeKill(observer.handle.value);
  auto& k=e.kill;k.caller=HeldIdentity(own.value);k.target=HeldIdentity(parent.value);k.outer_owned_call=GetCurrentProcessId()==o.identity.pid;k.held_created_parent_handle=parent.Valid();k.exact_pinned_parent_handle=base::Same(k.target,e.fault.tree.pins.parent);
  k.parent_alive_from_held_handle=Alive(parent.value);k.supervisor_alive_from_held_handle=Alive(supervisor.value);k.worker_alive_from_held_handle=Alive(worker.value);
  a.before=Raw(shared);k.raw_shared_outcome_before=static_cast<std::uint32_t>(a.before.outcome);k.shared_worker_exit_before=a.before.worker_exit;
  k.raw_shared_payload_stable_before=InterlockedCompareExchange(&shared.payload.park_published,0,0)==1&&InterlockedCompareExchange(&shared.payload.fault_gate,0,0)==1;
  k.before=Now();native::Require(ReadyToKill(e,k.before)&&k.parent_alive_from_held_handle&&k.supervisor_alive_from_held_handle&&k.worker_alive_from_held_handle&&k.raw_shared_payload_stable_before&&k.raw_shared_outcome_before==kPendingOutcome&&k.shared_worker_exit_before==kSharedWorkerExitPending&&!a.before.worker_error&&!a.before.supervisor_error&&!a.before.cleanup_error,"parent_death_outer_kill_admission");
  Recheck(parent.value,e.fault.tree.pins.parent);Recheck(supervisor.value,e.fault.tree.pins.supervisor);Recheck(worker.value,e.fault.tree.pins.worker);
  native::Require(Alive(parent.value)&&Alive(supervisor.value)&&Alive(worker.value),"parent_death_exact_call_live_handles");
  k.called=Now();native::Require(BudgetAdmissible(e.budget,k.called)&&OuterBudgetAdmissible(o,k.called),"parent_death_exact_call_budget");
  k.attempted=true;k.kill_count=1;k.requested_exit_code=kParentKillExit;k.terminate_process_returned_success=TerminateProcess(parent.value,kParentKillExit)!=FALSE;
  if(!k.terminate_process_returned_success){k.error=GetLastError();if(!k.error)k.error=ERROR_GEN_FAILURE;}k.returned=Now();native::Require(k.terminate_process_returned_success&&BudgetAdmissible(e.budget,k.returned)&&OuterBudgetAdmissible(o,k.returned),"parent_death_terminate_parent_once_return_budget");
  auto& ft=e.fault.tree;wait_exit(parent,ft.parent_exit_observed,ft.parent_exited,ft.parent_exit,"parent_death_parent96_observed");
  wait_exit(supervisor,ft.supervisor_exit_observed,ft.supervisor_exited,e.fault.process.supervisor_exit,"parent_death_actual_supervisor_exit");wait_exit(worker,ft.worker_exit_observed,ft.worker_exited,e.fault.process.worker_exit,"parent_death_actual_worker_exit");
  empty();Recheck(parent.value,ft.pins.parent);Recheck(supervisor.value,ft.pins.supervisor);Recheck(worker.value,ft.pins.worker);ft.identities_rechecked_from_held_handles=true;ft.finished=Now();
  auto& p=e.fault.process;p.attempted=true;p.payload_stable=true;p.worker_stopped=true;p.job_empty=true;
  a.after=Raw(shared);p.outcome=static_cast<std::uint32_t>(a.after.outcome);p.worker_error=a.after.worker_error;p.supervisor_error=a.after.supervisor_error;p.cleanup_error=a.after.cleanup_error;
  k.raw_shared_outcome_after=p.outcome;k.shared_worker_exit_after=a.after.worker_exit;k.raw_shared_payload_stable_after=true;
  e.fault.tested_job.unavailable_reason=TestedJobUnavailableReason::OWNER_TERMINATED_NO_RETAINED_HANDLE;
  sentinel->AtObserverJobEmpty(observer.handle.value);
 }catch(const native::Error& error){fail(error.code);}catch(...){fail(ERROR_UNHANDLED_EXCEPTION);}
 if(a.primary_error&&a.parent_created){
  o.emergency_cleanup=true;a.emergency_terminate_observer_attempted=true;
  a.emergency_terminate_observer_succeeded=TerminateJobObject(observer.handle.value,98)!=FALSE;
  if(!a.emergency_terminate_observer_succeeded){a.emergency_terminate_observer_error=GetLastError();o.cleanup_error=a.emergency_terminate_observer_error;}
  try{empty();}catch(const native::Error& error){if(!o.cleanup_error)o.cleanup_error=error.code?error.code:ERROR_GEN_FAILURE;}catch(...){if(!o.cleanup_error)o.cleanup_error=ERROR_UNHANDLED_EXCEPTION;}
  if(settled&&!a.control_copied){CopyParentDeathControl(e,c);a.initial_reader=c.initial_reader;a.midpoint_reader=c.midpoint_reader;a.control_copied=true;a.partial_control_copied_after_settled=true;}
  if(settled){
   auto& ft=e.fault.tree;auto& p=e.fault.process;
   auto capture=[&](native::Handle& held,bool& observed,Moment& stamp,std::uint32_t& code){if(!held.Valid()||WaitForSingleObject(held.value,0)!=WAIT_OBJECT_0)return;DWORD actual=STILL_ACTIVE;if(GetExitCodeProcess(held.value,&actual)){if(!observed)stamp=Now();observed=true;code=actual;}};
   capture(parent,ft.parent_exit_observed,ft.parent_exited,ft.parent_exit);capture(supervisor,ft.supervisor_exit_observed,ft.supervisor_exited,p.supervisor_exit);capture(worker,ft.worker_exit_observed,ft.worker_exited,p.worker_exit);
   ft.error=a.primary_error;ft.finished=Now();p.attempted=true;p.payload_stable=true;p.worker_stopped=ft.worker_exit_observed;p.job_empty=true;p.error=a.primary_error;
   a.after=Raw(shared);p.outcome=static_cast<std::uint32_t>(a.after.outcome);p.worker_error=a.after.worker_error;p.supervisor_error=a.after.supervisor_error;p.cleanup_error=a.after.cleanup_error;
   if(ft.parent_exit_observed)e.fault.tested_job.unavailable_reason=TestedJobUnavailableReason::OWNER_TERMINATED_NO_RETAINED_HANDLE;
   e.kill.raw_shared_outcome_after=static_cast<std::uint32_t>(a.after.outcome);e.kill.shared_worker_exit_after=a.after.worker_exit;e.kill.raw_shared_payload_stable_after=true;}
 }
 if(settled){a.final_payload_stable=true;a.install_published=InterlockedCompareExchange(&shared.payload.install_published,0,0);a.fault_gate=InterlockedCompareExchange(&shared.payload.fault_gate,0,0);a.park_published=InterlockedCompareExchange(&shared.payload.park_published,0,0);a.worker_primary_error=shared.payload.worker_primary_error;a.worker_primary_label=shared.payload.worker_primary_label;
  a.control_magic=c.magic;a.control_bytes=c.bytes;a.control_version=c.version;a.protocol_version_valid=c.version==kControlVersion;a.parent_source_fault_job_tag=c.parent_source_fault_job_tag;}
 a.parent_control_error=static_cast<DWORD>(InterlockedCompareExchange(&c.parent_error,0,0));if(a.parent_control_error)fail(a.parent_control_error);
 // A Parent may commit before publishing ready; every created Parent triggers
 // a fresh six-key reader once the observer tree has explicitly settled.
 if(a.parent_created){o.final_observation_attempted=true;try{e.final=observe(false,hash,10000,a.final_reader);}catch(const native::Error& error){fail(error.code);}catch(...){fail(ERROR_UNHANDLED_EXCEPTION);}}
 if(sentinel){try{sentinel->AfterFinal();}catch(const native::Error& error){fail(error.code);if(!e.sentinel.error)e.sentinel.error=error.code?error.code:ERROR_GEN_FAILURE;}catch(...){fail(ERROR_UNHANDLED_EXCEPTION);if(!e.sentinel.error)e.sentinel.error=ERROR_UNHANDLED_EXCEPTION;}sentinel->Cleanup();if(e.sentinel.error)fail(e.sentinel.error);sentinel.reset();}
 o.alive_after_final=Alive(own.value);o.observer_job_closed_before_empty=!o.observer_job_held_until_empty;
 o.observer_job_handle_held=observer.handle.Valid();o.finished=Now();
 // The held observer Job closes by RAII only after this final observation.
 return a.primary_error;
}
} // namespace cng::p0::committed_parent_death_v1::windows
