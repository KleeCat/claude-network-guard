// One finite committed-WFP intentional held-Supervisor death cleanup experiment. Frozen sources remain untouched.
#define wmain CngUnusedLegacyV4Entry
#include "CNG-WfpLab-A750P0-Diagnostic-V4.cpp"
#undef wmain
#include "../a750p0_committed_worker_exit_v1_windows.hpp"
#include "../a750p0_committed_supervisor_death_v1_windows.hpp"

#if defined(CNG_ENABLE_LAB_APPLY)
namespace {
namespace committed=cng::p0::committed_worker_exit_v1;
namespace death=cng::p0::committed_supervisor_death_v1;
namespace death_windows=death::windows;
namespace committed_windows=committed::windows;
namespace native=cng::p0::native;
static_assert(static_cast<unsigned>(native::Outcome::Completed)==committed::kCompletedOutcome);
static_assert(static_cast<unsigned>(native::Outcome::Pending)==death::kPendingOutcome);
constexpr native::Settings kSupervisorDeathSettings{L"CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.exe",death::kExecutionMs,death::kCleanupMs};
constexpr wchar_t kSupervisorDeathConfirm[]=L"A750 P0 COMMITTED SUPERVISOR DEATH V1 - ISOLATED VM ONLY";
enum class SupervisorDeathAction:std::uint32_t {AbsentReader,PresentReader,SupervisorDeathPark};
struct SupervisorDeathPayload {
 SupervisorDeathAction action=SupervisorDeathAction::AbsentReader;
 committed::Observation observation{};
 committed::InstallReadback install{};
 death::Budget budget{};
 death::FaultRelease release{};
 death::ParkEvidence park{};
 volatile LONG install_published=0,fault_gate=0,park_published=0;
 bool shared_worker_exit_observed_at_park=false;
 DWORD shared_worker_exit_at_park=STILL_ACTIVE;
 LONG parent_observed_park_marker=0;
 committed::Moment shared_worker_exit_sampled{};
 DWORD reader_validation_error=0,worker_primary_error=0;
 std::array<char,128> worker_primary_label{};
};
static_assert(std::is_trivially_copyable_v<SupervisorDeathPayload>);
void RequireSupervisorDeathEnvironment() {
 RequireHyperVGuest();RequireNoLiveNetworkAdapters();
 wchar_t token[128]{};const auto n=GetEnvironmentVariableW(kVmEnv,token,128);
 if(!n||n>=128||wcscmp(token,kVmValue))throw std::runtime_error("COMMITTED_SUPERVISOR_DEATH_VM_ACK_MISSING");
}
struct SupervisorDeathReader:cng::p0::WindowsReadOnlyRecovery {
 std::array<std::uint64_t,4> ids{};DWORD validation_error=0;
 std::uint32_t GetByKey(void* engine,const cng::p0::KeySpec& spec,void*& object) noexcept {
  const auto code=WindowsReadOnlyRecovery::GetByKey(engine,spec,object);
  if(code==0&&object){
   const GUID expected{0xA7503220,0x7A32,0x4D00,{0x80,0,0,0,0,0,0,spec.suffix}};
   if(spec.kind==cng::p0::ObjectKind::Provider){
    if(!IsEqualGUID(static_cast<FWPM_PROVIDER0*>(object)->providerKey,expected))validation_error=ERROR_INVALID_DATA;
   }else if(spec.kind==cng::p0::ObjectKind::Sublayer){
    if(!IsEqualGUID(static_cast<FWPM_SUBLAYER0*>(object)->subLayerKey,expected))validation_error=ERROR_INVALID_DATA;
   }else{
    const auto* filter=static_cast<FWPM_FILTER0*>(object);
    if(!IsEqualGUID(filter->filterKey,expected))validation_error=ERROR_INVALID_DATA;
    if(spec.suffix>=0x11&&spec.suffix<=0x14)ids[spec.suffix-0x11]=filter->filterId;
    else validation_error=ERROR_INVALID_DATA;
   }
  }
  return code; // Preserve the actual API code; content validation is separate.
 }
};
int SupervisorDeathWorkerBody(SupervisorDeathPayload& p,const native::WorkerContext& context) {
 RequireSupervisorDeathEnvironment();context.RequireAlive();
 if(p.action==SupervisorDeathAction::AbsentReader||p.action==SupervisorDeathAction::PresentReader){
  p.observation.keys=committed::kOwnedKeys;
  p.observation.query_started=committed_windows::Now();
  SupervisorDeathReader reader;p.observation.recovery=cng::p0::ObserveSixKeys(reader);
  p.observation.filter_ids=reader.ids;p.reader_validation_error=reader.validation_error;
  p.observation.query_finished=committed_windows::Now();context.RequireAlive();
  return p.reader_validation_error?1:0;
 }
 if(p.action!=SupervisorDeathAction::SupervisorDeathPark)throw std::runtime_error("COMMITTED_SUPERVISOR_DEATH_UNKNOWN_ACTION");
 ScopedHandle target_pin,other_pin;
 const std::wstring target=cng::p0::diagnostic_binding::kTargetPath;
 const std::wstring other=cng::p0::diagnostic_binding::kNonTargetPath;
 VerifyLabOnlyPreconditions(target,other,target_pin,other_pin,false);context.RequireAlive();
 Session session;auto phase=std::make_unique<cng::p0::diagnostic::PhaseExecution>();
 p.install.keys=committed::kOwnedKeys;p.install.started=committed_windows::Now();
 try {
  InstallTemporaryFilters(session,target,other,*phase,context);
  // Return from the unchanged function entails successful actual dynamic
  // engine open, transaction begin/commit, four full filter readbacks and
  // provider/sublayer readbacks. Partial failures never receive these facts.
  p.install.engine_open={true,0};p.install.transaction_begin={true,0};p.install.transaction_commit={true,0};
  p.install.dynamic_session=true;p.install.transaction_committed=true;
  p.install.filter_ids=phase->filter_ids;p.install.filter_readbacks.fill(true);
  p.install.provider_readback=true;p.install.sublayer_readback=true;
  p.install.transaction_abort=phase->transaction_abort;
  p.install.readback_finished=committed_windows::Now();
  p.install.activity_ready_published=true;p.install.published=committed_windows::Now();
  native::Require(InterlockedCompareExchange(&p.install_published,1,0)==0,"committed_supervisor_death_publish_once");
  while(InterlockedCompareExchange(&p.fault_gate,0,0)==0){context.RequireAlive();Sleep(1);}
  native::Require(InterlockedCompareExchange(&p.fault_gate,0,0)==1,"committed_supervisor_death_fixed_gate_value");
  context.RequireAlive();p.release.worker_acknowledged=committed_windows::Now();
  p.park.context_started_tick=context.started;p.park.context_execution_ms=context.execution_ms;
  p.park.requested_sleep_ms=death::kParkMs;p.park.entered=committed_windows::Now();
  p.park.publication_count=1;p.park.published=true;
  native::Require(InterlockedCompareExchange(&p.park_published,1,0)==0,"committed_supervisor_death_park_publish_once");
  // This exact committed Worker stops cooperating only after the independent
  // presence snapshot and unique release gate. The parent kills only its held
  // Supervisor; closure of that Supervisor's private inner Job reaps Worker.
  Sleep(death::kParkMs);
  // Finite fallback is raw failure data, never an accepted Supervisor-death sample.
  p.park.fallback_exit_called=true;p.park.fallback_exit_code=death::kFallbackExit;
  p.park.fallback_exit_at=committed_windows::Now();
  ExitProcess(death::kFallbackExit);
 }catch(...){
  p.install.transaction_abort=phase->transaction_abort;p.install.error=ERROR_UNHANDLED_EXCEPTION;
  if(session.engine){p.install.close_attempted=true;p.install.close_error=session.CloseEngine();p.install.close_completed=p.install.close_error==0;}
  throw;
 }
}
void RecordSupervisorDeathWorkerError(SupervisorDeathPayload& p,const char* label,DWORD error) noexcept {
 if(p.worker_primary_label[0])return;p.worker_primary_error=error?error:ERROR_GEN_FAILURE;
 std::size_t n=0;for(;n+1<p.worker_primary_label.size()&&label[n];++n)p.worker_primary_label[n]=label[n];
 p.worker_primary_label[n]='\0';
}
__declspec(noinline) int SupervisorDeathWorker(SupervisorDeathPayload& p,const native::WorkerContext& context) {
 try{return SupervisorDeathWorkerBody(p,context);}
 catch(const native::Error& e){RecordSupervisorDeathWorkerError(p,e.what(),e.code);throw;}
 catch(const std::exception& e){RecordSupervisorDeathWorkerError(p,e.what(),ERROR_UNHANDLED_EXCEPTION);throw;}
 catch(...){RecordSupervisorDeathWorkerError(p,"COMMITTED_SUPERVISOR_DEATH_NONSTANDARD_WORKER_EXCEPTION",ERROR_UNHANDLED_EXCEPTION);throw;}
}
std::string SupervisorDeathHex(const char* data,std::size_t size) {
 const char digits[]="0123456789ABCDEF";std::string out;out.reserve(size*2);
 for(std::size_t i=0;i<size;++i){const auto b=static_cast<unsigned char>(data[i]);out.push_back(digits[b>>4]);out.push_back(digits[b&15]);}return out;
}
struct SupervisorDeathObserverHook {
 __declspec(noinline) void operator()(native::Shared<SupervisorDeathPayload>&,const committed::PinnedTree&,
                 HANDLE,HANDLE,HANDLE,HANDLE,ULONGLONG) const noexcept {}
};
__declspec(noinline) committed::Observation ObserveSupervisorDeath(SupervisorDeathAction action,const std::string& hash,
                                     DWORD execution_ms=10000) {
 SupervisorDeathPayload initial;initial.action=action;
 const native::Settings settings{kSupervisorDeathSettings.executable_name,execution_ms,5000};
 auto result=std::make_unique<committed_windows::ObservedRun<SupervisorDeathPayload>>(
  committed_windows::RunObserved(settings,initial,hash,SupervisorDeathObserverHook{}));
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_READER_DATA action="<<static_cast<unsigned>(action)
  <<" payload_stable="<<result->payload_stable<<" validation_error="<<result->payload.reader_validation_error
  <<" worker_primary_error="<<result->payload.worker_primary_error<<" worker_primary_label_hex="
  <<SupervisorDeathHex(result->payload.worker_primary_label.data(),result->payload.worker_primary_label.size())<<'\n';
 auto observation=result->payload.observation;observation.tree=result->tree;
 observation.recovery.process=cng::p0::BindProcessEvidence(*result,result->Succeeded(),result->Succeeded());
 return observation;
}
struct SupervisorDeathFaultHook {
 death::Evidence* evidence=nullptr;
 const std::string* image_hash=nullptr;
 death_windows::Sentinel* sentinel=nullptr;
 __declspec(noinline) void operator()(native::Shared<SupervisorDeathPayload>& shared,
  const committed::PinnedTree& pins,HANDLE worker,HANDLE supervisor,HANDLE parent,
  HANDLE activity,HANDLE borrowed_fault_job,ULONGLONG parent_started) const {
  native::Require(evidence&&image_hash&&sentinel,"committed_supervisor_death_hook_context");
  HANDLE waiting[]={supervisor,worker,activity};
  native::Require(WaitForMultipleObjects(3,waiting,FALSE,native::Remaining(parent_started,kSupervisorDeathSettings.execution_ms))==WAIT_OBJECT_0+2,"committed_supervisor_death_activity_before_fault");
  while(InterlockedCompareExchange(&shared.payload.install_published,0,0)!=1){
   native::Require(committed_windows::Alive(worker)&&committed_windows::Alive(supervisor)&&committed_windows::Alive(parent)&&native::Remaining(parent_started,kSupervisorDeathSettings.execution_ms)>0,"committed_supervisor_death_wait_install_alive");Sleep(1);}
  evidence->install=shared.payload.install;
  auto& budget=shared.payload.budget;budget.parent_started_tick=parent_started;budget.supervisor_started_tick=shared.started;
  budget.execution_ms=shared.execution_ms;budget.cleanup_ms=shared.cleanup_ms;evidence->budget=budget;
  native::Require(death::BudgetAdmissible(budget,committed_windows::Now()),"committed_supervisor_death_actual_timer_origins");
  const auto remaining=native::Remaining(shared.started,shared.execution_ms);
  native::Require(remaining>6000,"committed_supervisor_death_midpoint_budget_required");
  evidence->midpoint=ObserveSupervisorDeath(SupervisorDeathAction::PresentReader,*image_hash,(std::min)(remaining-5000,10000UL));
  committed_windows::Recheck(worker,pins.worker);committed_windows::Recheck(supervisor,pins.supervisor);committed_windows::Recheck(parent,pins.parent);
  auto& release=shared.payload.release;release.attempted=true;
  release.worker_alive_from_held_handle=committed_windows::Alive(worker);release.supervisor_alive_from_held_handle=committed_windows::Alive(supervisor);release.parent_alive=committed_windows::Alive(parent);
  release.payload_published_before_release=InterlockedCompareExchange(&shared.payload.install_published,0,0)==1;
  native::Require(release.worker_alive_from_held_handle&&release.supervisor_alive_from_held_handle&&release.parent_alive&&release.payload_published_before_release,"committed_supervisor_death_live_gate");
  release.released=committed_windows::Now();release.release_count=1;evidence->release=release;
  native::Require(death::ReadyToRelease(evidence->initial,evidence->install,evidence->midpoint,pins,budget,release.released),"committed_supervisor_death_midpoint_release_admission");
  release.gate_compare_exchange_succeeded=InterlockedCompareExchange(&shared.payload.fault_gate,1,0)==0;evidence->release=release;
  native::Require(release.gate_compare_exchange_succeeded,"committed_supervisor_death_gate_once");
  while(InterlockedCompareExchange(&shared.payload.park_published,0,0)==0){
   native::Require(committed_windows::Alive(worker)&&committed_windows::Alive(supervisor)&&committed_windows::Alive(parent)&&native::Remaining(shared.started,shared.execution_ms)>0&&native::Remaining(parent_started,kSupervisorDeathSettings.execution_ms+kSupervisorDeathSettings.cleanup_ms)>0,"committed_supervisor_death_wait_park_alive");Sleep(1);}
  shared.payload.parent_observed_park_marker=InterlockedCompareExchange(&shared.payload.park_published,0,0);
  native::Require(shared.payload.parent_observed_park_marker==1,"committed_supervisor_death_fixed_park_publication");
  shared.payload.shared_worker_exit_at_park=shared.worker_exit;shared.payload.shared_worker_exit_sampled=committed_windows::Now();shared.payload.shared_worker_exit_observed_at_park=true;
  evidence->release=shared.payload.release;evidence->park=shared.payload.park;
  // The borrowed handle is the actual still-open fault rescue Job. No
  // ownership, duplication or inheritance is transferred to this sentinel.
  sentinel->BeforeKill(borrowed_fault_job);
  committed_windows::Recheck(worker,pins.worker);committed_windows::Recheck(supervisor,pins.supervisor);committed_windows::Recheck(parent,pins.parent);
  native::VerifyImage(worker,kSupervisorDeathSettings);native::VerifyImage(supervisor,kSupervisorDeathSettings);
  native::Require(native::InJob(worker,borrowed_fault_job)&&native::InJob(supervisor,borrowed_fault_job),"committed_supervisor_death_pre_kill_membership");
  JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};
  native::Require(QueryInformationJobObject(borrowed_fault_job,JobObjectBasicAccountingInformation,&accounting,sizeof(accounting),nullptr)!=FALSE&&accounting.ActiveProcesses==2,"committed_supervisor_death_exact_pair_before_kill");
  auto& kill=evidence->kill;kill.parent_identity=committed_windows::HeldIdentity(parent);kill.target=committed_windows::HeldIdentity(supervisor);
  kill.parent_owned_call=GetCurrentProcessId()==pins.parent.pid;kill.held_target_handle=true;
  kill.exact_pinned_supervisor_handle=committed::Same(kill.target,pins.supervisor);
  kill.supervisor_alive_from_held_handle=committed_windows::Alive(supervisor);kill.worker_alive_from_held_handle=committed_windows::Alive(worker);kill.parent_alive=committed_windows::Alive(parent);
  kill.raw_shared_outcome_before=static_cast<std::uint32_t>(InterlockedCompareExchange(&shared.outcome,0,0));kill.shared_worker_exit_before=shared.worker_exit;
  kill.raw_shared_payload_stable_before=InterlockedCompareExchange(&shared.payload.park_published,0,0)==1&&InterlockedCompareExchange(&shared.payload.fault_gate,0,0)==1;
  kill.before=committed_windows::Now();
  native::Require(kill.parent_owned_call&&kill.exact_pinned_supervisor_handle&&kill.supervisor_alive_from_held_handle&&kill.worker_alive_from_held_handle&&kill.parent_alive&&kill.raw_shared_payload_stable_before&&kill.raw_shared_outcome_before==death::kPendingOutcome&&kill.shared_worker_exit_before==death::kSharedWorkerExitPending&&!shared.worker_error&&!shared.supervisor_error&&!shared.cleanup_error,"committed_supervisor_death_live_pending_before_kill");
  native::Require(death::ReadyToKill(*evidence,kill.before),"committed_supervisor_death_kill_admission");
  kill.called=committed_windows::Now();
  native::Require(death::BudgetAdmissible(budget,kill.called)&&native::Remaining(shared.started,shared.execution_ms)>=death::kMinimumKillRemainingMs&&native::Remaining(parent_started,kSupervisorDeathSettings.execution_ms+kSupervisorDeathSettings.cleanup_ms)>0,"committed_supervisor_death_actual_call_budget");
  kill.attempted=true;kill.kill_count=1;kill.requested_exit_code=death::kSupervisorKillExit;
  kill.terminate_process_returned_success=TerminateProcess(supervisor,death::kSupervisorKillExit)!=FALSE;
  if(!kill.terminate_process_returned_success){kill.error=GetLastError();if(!kill.error)kill.error=ERROR_GEN_FAILURE;}
  kill.returned=committed_windows::Now();if(!kill.terminate_process_returned_success)throw native::Error("committed_supervisor_death_terminate_held_supervisor_once",kill.error);
  native::Require(death::BudgetAdmissible(budget,kill.returned),"committed_supervisor_death_returned_call_budget");
 }
};
void PrintSupervisorDeathMoment(const char* scope,const char* name,committed::Moment m) {
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_MOMENT scope="<<scope<<" name="<<name
  <<" utc="<<m.utc_filetime<<" monotonic_ms="<<m.monotonic_ms<<'\n';
}
void PrintSupervisorDeathKeys(const char* scope,const committed::Keys& keys) {
 const char digits[]="0123456789ABCDEF";
 for(std::size_t i=0;i<keys.size();++i){
  std::string hex;hex.reserve(32);for(auto b:keys[i]){hex.push_back(digits[b>>4]);hex.push_back(digits[b&15]);}
  std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_KEY scope="<<scope<<" index="<<i<<" canonical_guid_hex="<<hex<<'\n';
 }
}
void PrintSupervisorDeathProcess(const char* name,const cng::p0::ProcessEvidence& p) {
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_PROCESS name="<<name<<" attempted="<<p.attempted
  <<" payload_stable="<<p.payload_stable<<" completed="<<p.completed<<" worker_stopped="<<p.worker_stopped
  <<" job_empty="<<p.job_empty<<" expected_exit="<<p.expected_exit<<" outcome="<<p.outcome
  <<" worker_exit="<<p.worker_exit<<" supervisor_exit="<<p.supervisor_exit<<" error="<<p.error
  <<" worker_error="<<p.worker_error<<" supervisor_error="<<p.supervisor_error<<" cleanup_error="<<p.cleanup_error
  <<" verified_delivery="<<p.VerifiedDelivery()<<" exit_code_source=HELD_PROCESS_HANDLES\n";
}
void PrintSupervisorDeathRecovery(const char* name,const cng::p0::RecoveryReport& report) {
 PrintSupervisorDeathProcess(name,report.process);
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_RECOVERY_SUMMARY name="<<name<<" engine_returned="<<report.engine_returned<<'\n';
 for(std::size_t index=0;index<report.keys.size();++index){const auto& key=report.keys[index];
  std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_RECOVERY_KEY name="<<name<<" index="<<index
   <<" kind="<<static_cast<unsigned>(key.kind)<<" suffix="<<static_cast<unsigned>(key.suffix)
   <<" attempted="<<key.query.attempted<<" error="<<key.query.error
   <<" result_returned="<<key.result_returned<<" state="<<static_cast<unsigned>(key.state)<<'\n';
 }
 const cng::p0::ApiStatus statuses[]={report.engine_open,report.snapshot_begin,report.snapshot_end,report.engine_close};
 const char* names[]={"engine_open","snapshot_begin","snapshot_end","engine_close"};
 for(std::size_t index=0;index<4;++index)
  std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_RECOVERY_API name="<<name<<" api="<<names[index]
   <<" attempted="<<statuses[index].attempted<<" error="<<statuses[index].error<<'\n';
}
void PrintSupervisorDeathTree(const char* name,const committed::TreeEvidence& t) {
 const auto& p=t.pins;
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_TREE name="<<name<<" parent_pid="<<p.parent.pid<<" parent_created="<<p.parent.created_filetime
  <<" supervisor_pid="<<p.supervisor.pid<<" supervisor_created="<<p.supervisor.created_filetime
  <<" worker_pid="<<p.worker.pid<<" worker_created="<<p.worker.created_filetime
  <<" parent_held="<<p.parent_handle_held<<" supervisor_held="<<p.supervisor_handle_held<<" worker_held="<<p.worker_handle_held
  <<" parent_checked="<<p.parent_identity_checked<<" supervisor_checked="<<p.supervisor_identity_checked<<" worker_checked="<<p.worker_identity_checked
  <<" image_pinned="<<p.parent_image_pinned<<" image_hash_matched="<<p.image_hash_matched
  <<" supervisor_image_matches="<<p.supervisor_image_matches_pin<<" worker_image_matches="<<p.worker_image_matches_pin
  <<" supervisor_created_in_rescue="<<p.supervisor_created_in_rescue_job<<" worker_created_in_inner="<<p.worker_created_in_inner_job
  <<" worker_in_rescue="<<p.worker_in_rescue_job<<" parent_alive_when_pinned="<<p.parent_alive_when_pinned<<" pin_error="<<p.error
  <<" parent_alive_at_finish="<<t.parent_alive_at_finish<<" worker_exit_observed="<<t.worker_exit_observed<<" supervisor_exit_observed="<<t.supervisor_exit_observed
  <<" identities_rechecked="<<t.identities_rechecked_from_held_handles<<" rescue_held_until_empty="<<t.rescue_job_held_until_empty
  <<" rescue_query_succeeded="<<t.rescue_job_query_succeeded<<" rescue_active="<<t.rescue_active_processes
  <<" error="<<t.error<<" emergency_cleanup="<<t.emergency_cleanup<<" job_closed_before_empty="<<t.job_closed_before_empty
  <<" inner_membership_source=SUPERVISOR_READY_AFTER_CREATION_CHECK\n";
 PrintSupervisorDeathMoment(name,"tree_started",t.started);PrintSupervisorDeathMoment(name,"pins",p.pinned);
 PrintSupervisorDeathMoment(name,"worker_exit_observed",t.worker_exited);PrintSupervisorDeathMoment(name,"supervisor_exit_observed",t.supervisor_exited);
 PrintSupervisorDeathMoment(name,"job_empty_observed",t.job_empty_observed);PrintSupervisorDeathMoment(name,"tree_finished",t.finished);
}
void PrintSupervisorDeathObservation(const char* name,const committed::Observation& o) {
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_OBSERVATION name="<<name<<" complete="<<committed::CompleteObservation(o)<<" absent="<<committed::Absent(o)<<'\n';
 PrintSupervisorDeathRecovery(name,o.recovery);PrintSupervisorDeathTree(name,o.tree);
 PrintSupervisorDeathMoment(name,"query_started",o.query_started);PrintSupervisorDeathMoment(name,"query_finished",o.query_finished);
 PrintSupervisorDeathKeys(name,o.keys);
 for(std::size_t index=0;index<o.filter_ids.size();++index)
  std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_OBSERVER_FILTER name="<<name<<" index="<<index<<" id="<<o.filter_ids[index]<<'\n';
}
void PrintSupervisorDeathApi(const char* scope,const char* name,const cng::p0::ApiStatus& a) {
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_API scope="<<scope<<" name="<<name<<" attempted="<<a.attempted<<" error="<<a.error<<'\n';
}
void PrintSupervisorDeath(const death::Evidence& e,const std::string& nonce,DWORD primary,bool fault_attempted,bool final_attempted) {
 const auto a=death::Assess(e);const auto& i=e.install;const auto& b=e.budget;const auto& r=e.release;const auto& p=e.park;const auto& k=e.kill;const auto& s=e.sentinel;
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_V1 nonce="<<nonce<<" primary_error="<<primary<<" fault_attempted="<<fault_attempted<<" final_attempted="<<final_attempted
  <<" release_admissible="<<a.release_admissible
  <<" budget_admissible="<<a.budget_admissible
  <<" park_observed="<<a.park_observed
  <<" kill_admissible="<<a.kill_admissible
  <<" supervisor_death_observed="<<a.supervisor_death_observed
  <<" owned_tree_reaped="<<a.owned_tree_reaped
  <<" six_keys_absent="<<a.six_keys_absent
  <<" sentinel_survived="<<a.sentinel_survived
  <<" sentinel_reaped="<<a.sentinel_reaped
  <<" cleanup_sample_accepted="<<(a.cleanup_sample_accepted&&!primary)
  <<" raw_cleanup_sample_accepted="<<a.cleanup_sample_accepted
  <<" ordinary_run_succeeded="<<a.ordinary_run_succeeded
  <<" process_identity_proved="<<a.process_identity_proved
  <<" pid_attribution_proved="<<a.pid_attribution_proved
  <<" hard_deadline_proved="<<a.hard_deadline_proved
  <<" persistent_network_fail_closed_proved="<<a.persistent_network_fail_closed_proved
  <<" production_authorized="<<a.production_authorized
  <<" accepted_with_primary="<<(a.cleanup_sample_accepted&&!primary)<<'\n';
 PrintSupervisorDeathObservation("supervisor_death_initial",e.initial);PrintSupervisorDeathObservation("supervisor_death_midpoint",e.midpoint);PrintSupervisorDeathObservation("supervisor_death_final",e.final);
 PrintSupervisorDeathTree("supervisor_death_fault",e.fault.tree);PrintSupervisorDeathProcess("supervisor_death_fault",e.fault.process);
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_INSTALL installed="<<committed::Installed(i)
  <<" dynamic_session="<<i.dynamic_session
  <<" transaction_committed="<<i.transaction_committed
  <<" provider_readback="<<i.provider_readback
  <<" sublayer_readback="<<i.sublayer_readback
  <<" activity_ready_published="<<i.activity_ready_published
  <<" close_attempted="<<i.close_attempted
  <<" close_completed="<<i.close_completed
  <<" error="<<i.error
  <<" close_error="<<i.close_error
  <<" api_status_source=SUCCESSFUL_UNCHANGED_INSTALL_RETURN\n";
 PrintSupervisorDeathKeys("install",i.keys);
 for(std::size_t index=0;index<i.filter_ids.size();++index)std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_INSTALL_FILTER index="<<index<<" id="<<i.filter_ids[index]<<" readback="<<i.filter_readbacks[index]<<'\n';
 PrintSupervisorDeathApi("install","engine_open",i.engine_open);PrintSupervisorDeathApi("install","transaction_begin",i.transaction_begin);PrintSupervisorDeathApi("install","transaction_commit",i.transaction_commit);PrintSupervisorDeathApi("install","transaction_abort",i.transaction_abort);
 PrintSupervisorDeathMoment("install","started",i.started);PrintSupervisorDeathMoment("install","readback_finished",i.readback_finished);PrintSupervisorDeathMoment("install","published",i.published);
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_BUDGET parent_started_tick="<<b.parent_started_tick<<" supervisor_started_tick="<<b.supervisor_started_tick<<" execution_ms="<<b.execution_ms<<" cleanup_ms="<<b.cleanup_ms
  <<" maximum_startup_offset_ms="<<death::kMaximumStartupOffsetMs<<" minimum_kill_remaining_ms="<<death::kMinimumKillRemainingMs
  <<" parent_origin=RUNFAULT_PRESPAWN_TICK supervisor_origin=ACTUAL_SHARED_STARTED\n";
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_RELEASE"
  <<" attempted="<<r.attempted
  <<" gate_compare_exchange_succeeded="<<r.gate_compare_exchange_succeeded
  <<" worker_alive_from_held_handle="<<r.worker_alive_from_held_handle
  <<" supervisor_alive_from_held_handle="<<r.supervisor_alive_from_held_handle
  <<" parent_alive="<<r.parent_alive
  <<" payload_published_before_release="<<r.payload_published_before_release
  <<" release_count="<<r.release_count
  <<" error="<<r.error
  <<'\n';
 PrintSupervisorDeathMoment("release","released",r.released);PrintSupervisorDeathMoment("release","worker_acknowledged",r.worker_acknowledged);
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_PARK"
  <<" context_started_tick="<<p.context_started_tick
  <<" context_execution_ms="<<p.context_execution_ms
  <<" requested_sleep_ms="<<p.requested_sleep_ms
  <<" publication_count="<<p.publication_count
  <<" published="<<p.published
  <<" fallback_exit_called="<<p.fallback_exit_called
  <<" fallback_exit_code="<<p.fallback_exit_code
  <<" cooperation_after_publish=FIXED_SLEEP_WITHOUT_REQUIRE_ALIVE\n";
 PrintSupervisorDeathMoment("park","entered",p.entered);PrintSupervisorDeathMoment("park","fallback_exit_at",p.fallback_exit_at);
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_KILL parent_pid="<<k.parent_identity.pid<<" parent_created="<<k.parent_identity.created_filetime<<" target_pid="<<k.target.pid<<" target_created="<<k.target.created_filetime
  <<" parent_owned_call="<<k.parent_owned_call
  <<" held_target_handle="<<k.held_target_handle
  <<" exact_pinned_supervisor_handle="<<k.exact_pinned_supervisor_handle
  <<" supervisor_alive_from_held_handle="<<k.supervisor_alive_from_held_handle
  <<" worker_alive_from_held_handle="<<k.worker_alive_from_held_handle
  <<" parent_alive="<<k.parent_alive
  <<" attempted="<<k.attempted
  <<" terminate_process_returned_success="<<k.terminate_process_returned_success
  <<" kill_count="<<k.kill_count
  <<" requested_exit_code="<<k.requested_exit_code
  <<" error="<<k.error
  <<" raw_shared_outcome_before="<<k.raw_shared_outcome_before
  <<" raw_shared_outcome_after="<<k.raw_shared_outcome_after
  <<" shared_worker_exit_before="<<k.shared_worker_exit_before
  <<" shared_worker_exit_after="<<k.shared_worker_exit_after
  <<" raw_shared_payload_stable_before="<<k.raw_shared_payload_stable_before
  <<" raw_shared_payload_stable_after="<<k.raw_shared_payload_stable_after
  <<" target_source=HELD_PINNED_SUPERVISOR shared_exit_source=RAW_SHARED_METADATA actual_worker_exit_source=HELD_WORKER_AFTER_SIGNALED_WAIT\n";
 PrintSupervisorDeathMoment("kill","before",k.before);PrintSupervisorDeathMoment("kill","called",k.called);PrintSupervisorDeathMoment("kill","returned",k.returned);
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_FAULT fault_rescue_job_cookie="<<e.fault_rescue_job_cookie
  <<" ordinary_run_succeeded="<<e.fault.ordinary_run_succeeded
  <<" close_attempted="<<e.fault.close_attempted
  <<" close_completed="<<e.fault.close_completed
  <<" close_error="<<e.fault.close_error
  <<" probe_invocations="<<e.fault.probe_invocations
  <<" listener_starts="<<e.fault.listener_starts
  <<'\n';
 std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_SENTINEL pid="<<s.identity.pid<<" created="<<s.identity.created_filetime<<" parent_pid="<<s.parent_identity.pid<<" parent_created_filetime="<<s.parent_identity.created_filetime
  <<" represented="<<s.represented
  <<" own_job_cookie="<<s.own_job_cookie
  <<" private_stop_event_cookie="<<s.private_stop_event_cookie
  <<" signaled_stop_event_cookie="<<s.signaled_stop_event_cookie
  <<" before_fault_job_cookie="<<s.before_fault_job_cookie
  <<" at_empty_fault_job_cookie="<<s.at_empty_fault_job_cookie
  <<" handle_held="<<s.handle_held
  <<" identity_checked_before="<<s.identity_checked_before
  <<" identity_checked_after="<<s.identity_checked_after
  <<" image_matches_pin_before="<<s.image_matches_pin_before
  <<" image_matches_pin_after="<<s.image_matches_pin_after
  <<" parent_created="<<s.parent_created
  <<" own_job_created_by_parent="<<s.own_job_created_by_parent
  <<" own_job_held_until_empty="<<s.own_job_held_until_empty
  <<" created_in_own_job="<<s.created_in_own_job
  <<" own_job_membership_confirmed="<<s.own_job_membership_confirmed
  <<" private_stop_event_created_by_parent="<<s.private_stop_event_created_by_parent
  <<" private_stop_event_held="<<s.private_stop_event_held
  <<" alive_before="<<s.alive_before
  <<" alive_at_fault_job_empty="<<s.alive_at_fault_job_empty
  <<" alive_after="<<s.alive_after
  <<" before_membership_from_held_handle="<<s.before_membership_from_held_handle
  <<" at_empty_membership_from_held_handle="<<s.at_empty_membership_from_held_handle
  <<" before_is_in_fault_rescue_job="<<s.before_is_in_fault_rescue_job
  <<" at_empty_is_in_fault_rescue_job="<<s.at_empty_is_in_fault_rescue_job
  <<" stopped_by_private_event="<<s.stopped_by_private_event
  <<" exit_observed="<<s.exit_observed
  <<" emergency_cleanup="<<s.emergency_cleanup
  <<" own_job_closed_before_empty="<<s.own_job_closed_before_empty
  <<" stop_count="<<s.stop_count
  <<" exit_code="<<s.exit_code
  <<" own_job_active_processes="<<s.own_job_active_processes
  <<" error="<<s.error
  <<" safety_lifetime_ms="<<death_windows::kSentinelSafetyMs<<" inherited_handles=PRIVATE_STOP_PRIVATE_READY_READONLY_PARENT own_job_policy=KILL_ON_JOB_CLOSE source=HELD_SELF_IMAGE_PROCESS\n";
 PrintSupervisorDeathApi("sentinel","own_job_membership_query",s.own_job_membership_query);
 PrintSupervisorDeathApi("sentinel","before_membership_query",s.before_membership_query);
 PrintSupervisorDeathApi("sentinel","at_empty_membership_query",s.at_empty_membership_query);
 PrintSupervisorDeathApi("sentinel","stop_signal",s.stop_signal);
 PrintSupervisorDeathApi("sentinel","own_job_empty_query",s.own_job_empty_query);
 PrintSupervisorDeathMoment("sentinel","started",s.started);
 PrintSupervisorDeathMoment("sentinel","alive_before_at",s.alive_before_at);
 PrintSupervisorDeathMoment("sentinel","at_fault_job_empty",s.at_fault_job_empty);
 PrintSupervisorDeathMoment("sentinel","alive_after_at",s.alive_after_at);
 PrintSupervisorDeathMoment("sentinel","stop_at",s.stop_at);
 PrintSupervisorDeathMoment("sentinel","exited_at",s.exited_at);
 PrintSupervisorDeathMoment("sentinel","own_job_empty_at",s.own_job_empty_at);
 PrintSupervisorDeathMoment("sentinel","finished_at",s.finished_at);
 std::cout<<"END CNG_COMMITTED_SUPERVISOR_DEATH_V1 process_identity_proved="<<a.process_identity_proved<<" pid_attribution_proved="<<a.pid_attribution_proved<<" hard_deadline_proved="<<a.hard_deadline_proved<<" persistent_network_fail_closed_proved="<<a.persistent_network_fail_closed_proved<<" production_authorized="<<a.production_authorized<<" legacy_oracle_changed=0\n";
}
bool ValidSupervisorDeathNonce(const std::string& value) noexcept {
 if(value.size()!=32)return false;for(char c:value)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;return true;
}
} // namespace
#endif
int wmain(int argc,wchar_t** argv) {
#if defined(CNG_ENABLE_LAB_APPLY)
 try{int code=0;if(death_windows::DispatchSentinel(argc,argv,kSupervisorDeathSettings,code))return code;
  if(native::Dispatch<SupervisorDeathPayload>(argc,argv,kSupervisorDeathSettings,SupervisorDeathWorker,code))return code;}
 catch(const std::exception& e){std::cerr<<"COMMITTED_SUPERVISOR_DEATH_INTERNAL_ABORT: "<<e.what()<<'\n';return 12;}
#endif
 if(argc==1){std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_V1 dry_run=1 scenario=SupervisorDeathAfterReadback probe_invocations=0 listener_starts=0\n";return 0;}
 if(argc!=4||wcscmp(argv[1],L"--lab-apply")||wcscmp(argv[2],L"--run-nonce"))return 2;
 std::string nonce;for(const auto c:std::wstring(argv[3])){if(c>127)return 2;nonce.push_back(static_cast<char>(c));}
#if !defined(CNG_ENABLE_LAB_APPLY)
 std::cerr<<"COMMITTED_SUPERVISOR_DEATH_APPLY_DISABLED_IN_BUILD\n";return 2;
#else
 if(!ValidSupervisorDeathNonce(nonce))return 2;
 auto evidence=std::make_unique<death::Evidence>();DWORD primary=0;bool fault_attempted=false,final_attempted=false;std::string image_hash;
 std::unique_ptr<death_windows::Sentinel> sentinel;
 try {
  RequireSupervisorDeathEnvironment();image_hash=committed_windows::ExpectedImageHash();
  std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_IMAGE expected_sha256="<<image_hash<<" source=CNG_COMMITTED_EXIT_EXE_SHA256 sharing=READ_ONLY_UNTIL_HELD_PINS_FINISH\n";
  evidence->initial=ObserveSupervisorDeath(SupervisorDeathAction::AbsentReader,image_hash);
  native::Require(committed::Absent(evidence->initial),"committed_supervisor_death_initial_absence_required");
  ScopedHandle target_pin,other_pin;
  VerifyLabOnlyPreconditions(cng::p0::diagnostic_binding::kTargetPath,cng::p0::diagnostic_binding::kNonTargetPath,target_pin,other_pin,false);
  std::wcout<<L"Type EXACTLY: "<<kSupervisorDeathConfirm<<L"\n> "<<std::flush;
  std::wstring confirmation;if(!std::getline(std::wcin,confirmation)||confirmation!=kSupervisorDeathConfirm)throw std::runtime_error("COMMITTED_SUPERVISOR_DEATH_OPERATOR_ACK_MISSING");
  RequireNoLiveNetworkAdapters();sentinel=std::make_unique<death_windows::Sentinel>(kSupervisorDeathSettings,image_hash,evidence->sentinel);
  SupervisorDeathPayload initial;initial.action=SupervisorDeathAction::SupervisorDeathPark;fault_attempted=true;
  auto result=std::make_unique<death_windows::FaultRun<SupervisorDeathPayload>>(
   death_windows::RunFault(kSupervisorDeathSettings,initial,image_hash,*evidence,*sentinel,SupervisorDeathFaultHook{evidence.get(),&image_hash,sentinel.get()}));
  evidence->fault.tree=result->tree;evidence->fault.process=cng::p0::BindProcessEvidence(*result,false,false);
  std::cout<<"CNG_COMMITTED_SUPERVISOR_DEATH_FAULT_DATA payload_stable="<<result->payload_stable
   <<" worker_primary_error="<<result->payload.worker_primary_error<<" worker_primary_label_hex="<<SupervisorDeathHex(result->payload.worker_primary_label.data(),result->payload.worker_primary_label.size())
   <<" parent_observed_park_marker="<<result->payload.parent_observed_park_marker<<" shared_worker_exit_observed_at_park="<<result->payload.shared_worker_exit_observed_at_park<<" shared_worker_exit_at_park="<<result->payload.shared_worker_exit_at_park
   <<" install_published="<<result->payload.install_published<<" fault_gate="<<result->payload.fault_gate<<" park_published="<<result->payload.park_published
   <<" raw_shared_magic="<<result->raw_shared_magic<<" raw_shared_bytes="<<result->raw_shared_bytes
   <<" raw_shared_parent_pid="<<result->raw_shared_parent_pid<<" raw_shared_supervisor_pid="<<result->raw_shared_supervisor_pid<<" raw_shared_worker_pid="<<result->raw_shared_worker_pid
   <<" raw_shared_parent_created="<<result->raw_shared_parent_created<<" raw_shared_supervisor_created="<<result->raw_shared_supervisor_created<<" raw_shared_worker_created="<<result->raw_shared_worker_created
   <<" raw_shared_started="<<result->raw_shared_started<<" raw_shared_execution_ms="<<result->raw_shared_execution_ms<<" raw_shared_cleanup_ms="<<result->raw_shared_cleanup_ms
   <<" raw_shared_worker_error="<<result->raw_shared_worker_error<<" raw_shared_supervisor_error="<<result->raw_shared_supervisor_error<<" raw_shared_cleanup_error="<<result->raw_shared_cleanup_error
   <<" emergency_terminate_job_attempted="<<result->emergency_terminate_job_attempted<<" emergency_terminate_job_succeeded="<<result->emergency_terminate_job_succeeded<<" emergency_terminate_job_error="<<result->emergency_terminate_job_error
   <<" shared_worker_exit_source=AT_PARK_PUBLICATION_METADATA final_worker_exit_source=HELD_WORKER_HANDLE\n";
  PrintSupervisorDeathMoment("fault_metadata","shared_worker_exit_sampled",result->payload.shared_worker_exit_sampled);
  evidence->fault.ordinary_run_succeeded=result->Succeeded();
  if(result->payload_stable){evidence->install=result->payload.install;evidence->budget=result->payload.budget;evidence->release=result->payload.release;evidence->park=result->payload.park;
   evidence->fault.close_attempted=result->payload.install.close_attempted;evidence->fault.close_completed=result->payload.install.close_completed;evidence->fault.close_error=result->payload.install.close_error;}
  if(result->error||result->cleanup_error)primary=result->error?result->error:result->cleanup_error;
 }catch(const native::Error& e){primary=e.code?e.code:ERROR_GEN_FAILURE;std::cerr<<"COMMITTED_SUPERVISOR_DEATH_ABORT: "<<e.what()<<" code="<<primary<<'\n';}
 catch(const std::exception& e){primary=ERROR_UNHANDLED_EXCEPTION;std::cerr<<"COMMITTED_SUPERVISOR_DEATH_ABORT: "<<e.what()<<'\n';}
 // Always attempt a new independent six-key observer after a fault run was
 // attempted, including failure and emergency cleanup. Every result is printed.
 if(fault_attempted){final_attempted=true;try{evidence->final=ObserveSupervisorDeath(SupervisorDeathAction::AbsentReader,image_hash);}
  catch(const native::Error& e){if(!primary)primary=e.code?e.code:ERROR_GEN_FAILURE;std::cerr<<"COMMITTED_SUPERVISOR_DEATH_FINAL_ABORT: "<<e.what()<<'\n';}
  catch(const std::exception& e){if(!primary)primary=ERROR_UNHANDLED_EXCEPTION;std::cerr<<"COMMITTED_SUPERVISOR_DEATH_FINAL_ABORT: "<<e.what()<<'\n';}}
 if(sentinel){
  try{sentinel->AfterFinal();}
  catch(const native::Error& e){if(!evidence->sentinel.error)evidence->sentinel.error=e.code?e.code:ERROR_GEN_FAILURE;if(!primary)primary=evidence->sentinel.error;}
  catch(...){if(!evidence->sentinel.error)evidence->sentinel.error=ERROR_UNHANDLED_EXCEPTION;if(!primary)primary=evidence->sentinel.error;}
  sentinel->Cleanup();if(!primary&&evidence->sentinel.error)primary=evidence->sentinel.error;sentinel.reset();
 }
 PrintSupervisorDeath(*evidence,nonce,primary,fault_attempted,final_attempted);
 return !primary&&death::Assess(*evidence).cleanup_sample_accepted?3:2;
#endif
}
