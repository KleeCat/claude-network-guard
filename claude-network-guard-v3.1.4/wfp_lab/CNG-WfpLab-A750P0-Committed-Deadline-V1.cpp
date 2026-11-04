// One finite independent-Supervisor deadline cleanup experiment. Frozen sources remain untouched.
#define wmain CngUnusedLegacyV4Entry
#include "CNG-WfpLab-A750P0-Diagnostic-V4.cpp"
#undef wmain
#include "../a750p0_committed_worker_exit_v1_windows.hpp"
#include "../a750p0_committed_deadline_v1.hpp"

#if defined(CNG_ENABLE_LAB_APPLY)
namespace {
namespace committed=cng::p0::committed_worker_exit_v1;
namespace deadline=cng::p0::committed_deadline_v1;
namespace committed_windows=committed::windows;
namespace native=cng::p0::native;
static_assert(static_cast<unsigned>(native::Outcome::Completed)==committed::kCompletedOutcome);
static_assert(static_cast<unsigned>(native::Outcome::Deadline)==deadline::kDeadlineOutcome);
constexpr native::Settings kDeadlineSettings{L"CNG-WfpLab-A750P0-Committed-Deadline-V1.exe",deadline::kExecutionMs,deadline::kCleanupMs};
constexpr wchar_t kDeadlineConfirm[]=L"A750 P0 COMMITTED DEADLINE V1 - ISOLATED VM ONLY";
enum class DeadlineAction:std::uint32_t {AbsentReader,PresentReader,DeadlineStall};
struct DeadlinePayload {
 DeadlineAction action=DeadlineAction::AbsentReader;
 committed::Observation observation{};
 committed::InstallReadback install{};
 deadline::Budget budget{};
 deadline::FaultRelease release{};
 deadline::StallEvidence stall{};
 volatile LONG install_published=0,fault_gate=0,stall_published=0;
 bool shared_worker_exit_observed_at_stall=false;
 DWORD shared_worker_exit_at_stall=STILL_ACTIVE;
 LONG parent_observed_stall_marker=0;
 committed::Moment shared_worker_exit_sampled{};
 DWORD reader_validation_error=0,worker_primary_error=0;
 std::array<char,128> worker_primary_label{};
};
static_assert(std::is_trivially_copyable_v<DeadlinePayload>);
void RequireDeadlineEnvironment() {
 RequireHyperVGuest();RequireNoLiveNetworkAdapters();
 wchar_t token[128]{};const auto n=GetEnvironmentVariableW(kVmEnv,token,128);
 if(!n||n>=128||wcscmp(token,kVmValue))throw std::runtime_error("COMMITTED_DEADLINE_VM_ACK_MISSING");
}
struct DeadlineReader:cng::p0::WindowsReadOnlyRecovery {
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
int DeadlineWorkerBody(DeadlinePayload& p,const native::WorkerContext& context) {
 RequireDeadlineEnvironment();context.RequireAlive();
 if(p.action==DeadlineAction::AbsentReader||p.action==DeadlineAction::PresentReader){
  p.observation.keys=committed::kOwnedKeys;
  p.observation.query_started=committed_windows::Now();
  DeadlineReader reader;p.observation.recovery=cng::p0::ObserveSixKeys(reader);
  p.observation.filter_ids=reader.ids;p.reader_validation_error=reader.validation_error;
  p.observation.query_finished=committed_windows::Now();context.RequireAlive();
  return p.reader_validation_error?1:0;
 }
 if(p.action!=DeadlineAction::DeadlineStall)throw std::runtime_error("COMMITTED_DEADLINE_UNKNOWN_ACTION");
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
  native::Require(InterlockedCompareExchange(&p.install_published,1,0)==0,"committed_deadline_publish_once");
  while(InterlockedCompareExchange(&p.fault_gate,0,0)==0){context.RequireAlive();Sleep(1);}
  native::Require(InterlockedCompareExchange(&p.fault_gate,0,0)==1,"committed_deadline_fixed_gate_value");
  context.RequireAlive();p.release.worker_acknowledged=committed_windows::Now();
  p.stall.context_started_tick=context.started;p.stall.context_execution_ms=context.execution_ms;
  p.stall.requested_sleep_ms=deadline::kStallMs;p.stall.entered=committed_windows::Now();
  p.stall.publication_count=1;p.stall.published=true;
  native::Require(InterlockedCompareExchange(&p.stall_published,1,0)==0,"committed_deadline_stall_publish_once");
  // Deliberately stop checking parent, Supervisor and budget only after the
  // independent presence check and exact parent release gate. The Supervisor
  // remains responsible for its real Deadline path and inner-Job termination.
  Sleep(deadline::kStallMs);
  // Finite fallback is raw failure data, never a deadline-cleanup sample.
  p.stall.fallback_exit_called=true;p.stall.fallback_exit_code=deadline::kFallbackExit;
  p.stall.fallback_exit_at=committed_windows::Now();
  ExitProcess(deadline::kFallbackExit);
 }catch(...){
  p.install.transaction_abort=phase->transaction_abort;p.install.error=ERROR_UNHANDLED_EXCEPTION;
  if(session.engine){p.install.close_attempted=true;p.install.close_error=session.CloseEngine();p.install.close_completed=p.install.close_error==0;}
  throw;
 }
}
void RecordDeadlineWorkerError(DeadlinePayload& p,const char* label,DWORD error) noexcept {
 if(p.worker_primary_label[0])return;p.worker_primary_error=error?error:ERROR_GEN_FAILURE;
 std::size_t n=0;for(;n+1<p.worker_primary_label.size()&&label[n];++n)p.worker_primary_label[n]=label[n];
 p.worker_primary_label[n]='\0';
}
__declspec(noinline) int DeadlineWorker(DeadlinePayload& p,const native::WorkerContext& context) {
 try{return DeadlineWorkerBody(p,context);}
 catch(const native::Error& e){RecordDeadlineWorkerError(p,e.what(),e.code);throw;}
 catch(const std::exception& e){RecordDeadlineWorkerError(p,e.what(),ERROR_UNHANDLED_EXCEPTION);throw;}
 catch(...){RecordDeadlineWorkerError(p,"COMMITTED_DEADLINE_NONSTANDARD_WORKER_EXCEPTION",ERROR_UNHANDLED_EXCEPTION);throw;}
}
std::string DeadlineHex(const char* data,std::size_t size) {
 const char digits[]="0123456789ABCDEF";std::string out;out.reserve(size*2);
 for(std::size_t i=0;i<size;++i){const auto b=static_cast<unsigned char>(data[i]);out.push_back(digits[b>>4]);out.push_back(digits[b&15]);}return out;
}
struct DeadlineObserverHook {
 void operator()(native::Shared<DeadlinePayload>&,const committed::PinnedTree&,
                 HANDLE,HANDLE,HANDLE,HANDLE,ULONGLONG) const noexcept {}
};
__declspec(noinline) committed::Observation ObserveDeadline(DeadlineAction action,const std::string& hash,
                                     DWORD execution_ms=10000) {
 DeadlinePayload initial;initial.action=action;
 const native::Settings settings{kDeadlineSettings.executable_name,execution_ms,5000};
 auto result=std::make_unique<committed_windows::ObservedRun<DeadlinePayload>>(
  committed_windows::RunObserved(settings,initial,hash,DeadlineObserverHook{}));
 std::cout<<"CNG_COMMITTED_DEADLINE_READER_DATA action="<<static_cast<unsigned>(action)
  <<" payload_stable="<<result->payload_stable<<" validation_error="<<result->payload.reader_validation_error
  <<" worker_primary_error="<<result->payload.worker_primary_error<<" worker_primary_label_hex="
  <<DeadlineHex(result->payload.worker_primary_label.data(),result->payload.worker_primary_label.size())<<'\n';
 auto observation=result->payload.observation;observation.tree=result->tree;
 observation.recovery.process=cng::p0::BindProcessEvidence(*result,result->Succeeded(),result->Succeeded());
 return observation;
}
struct DeadlineFaultHook {
 deadline::Evidence* evidence=nullptr;
 const std::string* image_hash=nullptr;
 __declspec(noinline) void operator()(native::Shared<DeadlinePayload>& shared,
  const committed::PinnedTree& pins,HANDLE worker,HANDLE supervisor,HANDLE parent,
  HANDLE activity,ULONGLONG parent_started) const {
  native::Require(evidence&&image_hash,"committed_deadline_hook_context");
  HANDLE waiting[]={supervisor,worker,activity};
  native::Require(WaitForMultipleObjects(3,waiting,FALSE,native::Remaining(parent_started,kDeadlineSettings.execution_ms))==WAIT_OBJECT_0+2,"committed_deadline_activity_before_fault");
  while(InterlockedCompareExchange(&shared.payload.install_published,0,0)!=1){
   native::Require(committed_windows::Alive(worker)&&committed_windows::Alive(supervisor)&&committed_windows::Alive(parent)&&native::Remaining(parent_started,kDeadlineSettings.execution_ms)>0,"committed_deadline_wait_published_alive");Sleep(1);}
  evidence->install=shared.payload.install;
  auto& budget=shared.payload.budget;
  budget.parent_started_tick=parent_started;budget.supervisor_started_tick=shared.started;
  budget.execution_ms=shared.execution_ms;budget.cleanup_ms=shared.cleanup_ms;evidence->budget=budget;
  native::Require(deadline::BudgetAdmissible(budget,committed_windows::Now()),"committed_deadline_actual_timer_origins_required");
  const auto remaining=native::Remaining(shared.started,shared.execution_ms);
  native::Require(remaining>6000,"committed_deadline_midpoint_budget_required");
  evidence->midpoint=ObserveDeadline(DeadlineAction::PresentReader,*image_hash,(std::min)(remaining-5000,10000UL));
  committed_windows::Recheck(worker,pins.worker);committed_windows::Recheck(supervisor,pins.supervisor);committed_windows::Recheck(parent,pins.parent);
  auto& release=shared.payload.release;release.attempted=true;
  release.worker_alive_from_held_handle=committed_windows::Alive(worker);release.supervisor_alive_from_held_handle=committed_windows::Alive(supervisor);release.parent_alive=committed_windows::Alive(parent);
  release.payload_published_before_release=InterlockedCompareExchange(&shared.payload.install_published,0,0)==1;
  native::Require(release.worker_alive_from_held_handle&&release.supervisor_alive_from_held_handle&&release.parent_alive&&release.payload_published_before_release,"committed_deadline_live_release_gate");
  release.released=committed_windows::Now();release.release_count=1;
  native::Require(deadline::ReadyToRelease(evidence->initial,evidence->install,evidence->midpoint,pins,budget,release.released),"committed_deadline_midpoint_and_budget_release_admission");
  release.gate_compare_exchange_succeeded=InterlockedCompareExchange(&shared.payload.fault_gate,1,0)==0;
  native::Require(release.gate_compare_exchange_succeeded,"committed_deadline_gate_must_release_once");
  while(InterlockedCompareExchange(&shared.payload.stall_published,0,0)==0){
   native::Require(committed_windows::Alive(worker)&&committed_windows::Alive(supervisor)&&committed_windows::Alive(parent)&&native::Remaining(shared.started,shared.execution_ms)>0&&native::Remaining(parent_started,kDeadlineSettings.execution_ms+kDeadlineSettings.cleanup_ms)>0,"committed_deadline_wait_stall_publication_alive");Sleep(1);}
  shared.payload.parent_observed_stall_marker=InterlockedCompareExchange(&shared.payload.stall_published,0,0);
  native::Require(shared.payload.parent_observed_stall_marker==1,"committed_deadline_fixed_stall_publication");
  // This is the actual shared slot at stall publication, not the final held
  // Worker exit code. Legacy Deadline need not update the shared slot.
  shared.payload.shared_worker_exit_at_stall=shared.worker_exit;
  shared.payload.shared_worker_exit_sampled=committed_windows::Now();
  shared.payload.shared_worker_exit_observed_at_stall=true;
 }
};
void PrintDeadlineMoment(const char* scope,const char* name,committed::Moment m) {
 std::cout<<"CNG_COMMITTED_DEADLINE_MOMENT scope="<<scope<<" name="<<name
  <<" utc="<<m.utc_filetime<<" monotonic_ms="<<m.monotonic_ms<<'\n';
}
void PrintDeadlineKeys(const char* scope,const committed::Keys& keys) {
 const char digits[]="0123456789ABCDEF";
 for(std::size_t i=0;i<keys.size();++i){
  std::string hex;hex.reserve(32);for(auto b:keys[i]){hex.push_back(digits[b>>4]);hex.push_back(digits[b&15]);}
  std::cout<<"CNG_COMMITTED_DEADLINE_KEY scope="<<scope<<" index="<<i<<" canonical_guid_hex="<<hex<<'\n';
 }
}
void PrintDeadlineProcess(const char* name,const cng::p0::ProcessEvidence& p) {
 std::cout<<"CNG_COMMITTED_DEADLINE_PROCESS name="<<name<<" attempted="<<p.attempted
  <<" payload_stable="<<p.payload_stable<<" completed="<<p.completed<<" worker_stopped="<<p.worker_stopped
  <<" job_empty="<<p.job_empty<<" expected_exit="<<p.expected_exit<<" outcome="<<p.outcome
  <<" worker_exit="<<p.worker_exit<<" supervisor_exit="<<p.supervisor_exit<<" error="<<p.error
  <<" worker_error="<<p.worker_error<<" supervisor_error="<<p.supervisor_error<<" cleanup_error="<<p.cleanup_error
  <<" verified_delivery="<<p.VerifiedDelivery()<<" exit_code_source=HELD_PROCESS_HANDLES\n";
}
void PrintDeadlineRecovery(const char* name,const cng::p0::RecoveryReport& report) {
 PrintDeadlineProcess(name,report.process);
 std::cout<<"CNG_COMMITTED_DEADLINE_RECOVERY_SUMMARY name="<<name<<" engine_returned="<<report.engine_returned<<'\n';
 for(std::size_t index=0;index<report.keys.size();++index){const auto& key=report.keys[index];
  std::cout<<"CNG_COMMITTED_DEADLINE_RECOVERY_KEY name="<<name<<" index="<<index
   <<" kind="<<static_cast<unsigned>(key.kind)<<" suffix="<<static_cast<unsigned>(key.suffix)
   <<" attempted="<<key.query.attempted<<" error="<<key.query.error
   <<" result_returned="<<key.result_returned<<" state="<<static_cast<unsigned>(key.state)<<'\n';
 }
 const cng::p0::ApiStatus statuses[]={report.engine_open,report.snapshot_begin,report.snapshot_end,report.engine_close};
 const char* names[]={"engine_open","snapshot_begin","snapshot_end","engine_close"};
 for(std::size_t index=0;index<4;++index)
  std::cout<<"CNG_COMMITTED_DEADLINE_RECOVERY_API name="<<name<<" api="<<names[index]
   <<" attempted="<<statuses[index].attempted<<" error="<<statuses[index].error<<'\n';
}
void PrintDeadlineTree(const char* name,const committed::TreeEvidence& t) {
 const auto& p=t.pins;
 std::cout<<"CNG_COMMITTED_DEADLINE_TREE name="<<name<<" parent_pid="<<p.parent.pid<<" parent_created="<<p.parent.created_filetime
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
 PrintDeadlineMoment(name,"tree_started",t.started);PrintDeadlineMoment(name,"pins",p.pinned);
 PrintDeadlineMoment(name,"worker_exit_observed",t.worker_exited);PrintDeadlineMoment(name,"supervisor_exit_observed",t.supervisor_exited);
 PrintDeadlineMoment(name,"job_empty_observed",t.job_empty_observed);PrintDeadlineMoment(name,"tree_finished",t.finished);
}
void PrintDeadlineObservation(const char* name,const committed::Observation& o) {
 std::cout<<"CNG_COMMITTED_DEADLINE_OBSERVATION name="<<name<<" complete="<<committed::CompleteObservation(o)<<" absent="<<committed::Absent(o)<<'\n';
 PrintDeadlineRecovery(name,o.recovery);PrintDeadlineTree(name,o.tree);
 PrintDeadlineMoment(name,"query_started",o.query_started);PrintDeadlineMoment(name,"query_finished",o.query_finished);
 PrintDeadlineKeys(name,o.keys);
 for(std::size_t index=0;index<o.filter_ids.size();++index)
  std::cout<<"CNG_COMMITTED_DEADLINE_OBSERVER_FILTER name="<<name<<" index="<<index<<" id="<<o.filter_ids[index]<<'\n';
}
void PrintDeadline(const deadline::Evidence& e,const std::string& nonce,DWORD primary,bool fault_attempted) {
 const auto a=deadline::Assess(e);const auto& i=e.install;const auto& r=e.release;const auto& b=e.budget;const auto& s=e.stall;const auto& sentinel=e.sentinel;
 std::cout<<"CNG_COMMITTED_DEADLINE_V1 nonce="<<nonce<<" primary_error="<<primary<<" fault_attempted="<<fault_attempted
  <<" release_admissible="<<a.release_admissible<<" budget_admissible="<<a.budget_admissible
  <<" stall_observed="<<a.stall_observed<<" deadline_observed="<<a.deadline_observed
  <<" owned_tree_reaped="<<a.owned_tree_reaped<<" six_keys_absent="<<a.six_keys_absent
  <<" cleanup_sample_accepted="<<(a.cleanup_sample_accepted&&!primary)<<" ordinary_run_succeeded="<<a.ordinary_run_succeeded<<'\n';
 PrintDeadlineObservation("deadline_initial",e.initial);PrintDeadlineObservation("deadline_midpoint",e.midpoint);PrintDeadlineObservation("deadline_final",e.final);
 PrintDeadlineTree("deadline_fault",e.fault.tree);PrintDeadlineProcess("deadline_fault",e.fault.process);
 std::cout<<"CNG_COMMITTED_DEADLINE_INSTALL installed="<<committed::Installed(i)<<" dynamic="<<i.dynamic_session<<" committed="<<i.transaction_committed
  <<" provider_readback="<<i.provider_readback<<" sublayer_readback="<<i.sublayer_readback<<" activity_ready="<<i.activity_ready_published
  <<" engine_open_attempted="<<i.engine_open.attempted<<" engine_open_error="<<i.engine_open.error
  <<" begin_attempted="<<i.transaction_begin.attempted<<" begin_error="<<i.transaction_begin.error
  <<" commit_attempted="<<i.transaction_commit.attempted<<" commit_error="<<i.transaction_commit.error
  <<" abort_attempted="<<i.transaction_abort.attempted<<" abort_error="<<i.transaction_abort.error
  <<" close_attempted="<<i.close_attempted<<" close_completed="<<i.close_completed<<" close_error="<<i.close_error<<" error="<<i.error
  <<" api_status_source=SUCCESSFUL_UNCHANGED_INSTALL_RETURN\n";
 PrintDeadlineKeys("install",i.keys);
 for(std::size_t index=0;index<i.filter_ids.size();++index)
  std::cout<<"CNG_COMMITTED_DEADLINE_INSTALL_FILTER index="<<index<<" id="<<i.filter_ids[index]<<" readback="<<i.filter_readbacks[index]<<'\n';
 PrintDeadlineMoment("install","started",i.started);PrintDeadlineMoment("install","readback_finished",i.readback_finished);PrintDeadlineMoment("install","published",i.published);
 std::cout<<"CNG_COMMITTED_DEADLINE_BUDGET parent_started_tick="<<b.parent_started_tick
  <<" supervisor_started_tick="<<b.supervisor_started_tick<<" execution_ms="<<b.execution_ms<<" cleanup_ms="<<b.cleanup_ms
  <<" maximum_startup_offset_ms="<<deadline::kMaximumStartupOffsetMs<<" minimum_release_remaining_ms="<<deadline::kMinimumReleaseRemainingMs
  <<" parent_origin=RUNOBSERVED_HOOK_ARGUMENT supervisor_origin=ACTUAL_SHARED_STARTED\n";
 std::cout<<"CNG_COMMITTED_DEADLINE_RELEASE attempted="<<r.attempted<<" cas_succeeded="<<r.gate_compare_exchange_succeeded
  <<" worker_alive="<<r.worker_alive_from_held_handle<<" supervisor_alive="<<r.supervisor_alive_from_held_handle<<" parent_alive="<<r.parent_alive
  <<" payload_published="<<r.payload_published_before_release<<" release_count="<<r.release_count<<" error="<<r.error<<'\n';
 PrintDeadlineMoment("release","released",r.released);PrintDeadlineMoment("release","worker_acknowledged",r.worker_acknowledged);
 std::cout<<"CNG_COMMITTED_DEADLINE_STALL published="<<s.published<<" publication_count="<<s.publication_count
  <<" context_started_tick="<<s.context_started_tick<<" context_execution_ms="<<s.context_execution_ms<<" requested_sleep_ms="<<s.requested_sleep_ms
  <<" fallback_exit_called="<<s.fallback_exit_called<<" fallback_exit_code="<<s.fallback_exit_code
  <<" cooperation_after_publish=FIXED_SLEEP_WITHOUT_REQUIRE_ALIVE\n";
 PrintDeadlineMoment("stall","entered",s.entered);PrintDeadlineMoment("stall","fallback_exit_at",s.fallback_exit_at);
 std::cout<<"CNG_COMMITTED_DEADLINE_FAULT ordinary_run_succeeded="<<e.fault.ordinary_run_succeeded
  <<" close_attempted="<<e.fault.close_attempted<<" close_completed="<<e.fault.close_completed<<" close_error="<<e.fault.close_error
  <<" probe_invocations="<<e.fault.probe_invocations<<" listener_starts="<<e.fault.listener_starts
  <<" supervisor_termination_api_status_source=SUCCESSFUL_UNCHANGED_DEADLINE_PATH\n";
 std::cout<<"CNG_COMMITTED_DEADLINE_SENTINEL represented="<<sentinel.represented<<" pid="<<sentinel.identity.pid
  <<" created="<<sentinel.identity.created_filetime<<" handle_held="<<sentinel.handle_held<<" identity_rechecked="<<sentinel.identity_rechecked
  <<" alive_before="<<sentinel.alive_before<<" alive_after="<<sentinel.alive_after
  <<" outside_fault_rescue_job="<<sentinel.outside_fault_rescue_job<<" error="<<sentinel.error<<'\n';
 std::cout<<"END CNG_COMMITTED_DEADLINE_V1 process_identity_proved="<<a.process_identity_proved<<" pid_attribution_proved="<<a.pid_attribution_proved
  <<" hard_deadline_proved="<<a.hard_deadline_proved<<" persistent_network_fail_closed_proved="<<a.persistent_network_fail_closed_proved
  <<" production_authorized="<<a.production_authorized<<" legacy_oracle_changed=0\n";
}
bool ValidDeadlineNonce(const std::string& value) noexcept {
 if(value.size()!=32)return false;for(char c:value)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;return true;
}
} // namespace
#endif
int wmain(int argc,wchar_t** argv) {
#if defined(CNG_ENABLE_LAB_APPLY)
 try{int code=0;if(native::Dispatch<DeadlinePayload>(argc,argv,kDeadlineSettings,DeadlineWorker,code))return code;}
 catch(const std::exception& e){std::cerr<<"COMMITTED_DEADLINE_INTERNAL_ABORT: "<<e.what()<<'\n';return 12;}
#endif
 if(argc==1){std::cout<<"CNG_COMMITTED_DEADLINE_V1 dry_run=1 scenario=StalledWorkerAfterReadback probe_invocations=0 listener_starts=0\n";return 0;}
 if(argc!=4||wcscmp(argv[1],L"--lab-apply")||wcscmp(argv[2],L"--run-nonce"))return 2;
 std::string nonce;for(const auto c:std::wstring(argv[3])){if(c>127)return 2;nonce.push_back(static_cast<char>(c));}
#if !defined(CNG_ENABLE_LAB_APPLY)
 std::cerr<<"COMMITTED_DEADLINE_APPLY_DISABLED_IN_BUILD\n";return 2;
#else
 if(!ValidDeadlineNonce(nonce))return 2;
 auto evidence=std::make_unique<deadline::Evidence>();DWORD primary=0;bool fault_attempted=false;std::string image_hash;
 try {
  RequireDeadlineEnvironment();image_hash=committed_windows::ExpectedImageHash();
  evidence->initial=ObserveDeadline(DeadlineAction::AbsentReader,image_hash);
  native::Require(committed::Absent(evidence->initial),"committed_deadline_initial_absence_required");
  ScopedHandle target_pin,other_pin;
  VerifyLabOnlyPreconditions(cng::p0::diagnostic_binding::kTargetPath,cng::p0::diagnostic_binding::kNonTargetPath,target_pin,other_pin,false);
  std::wcout<<L"Type EXACTLY: "<<kDeadlineConfirm<<L"\n> "<<std::flush;
  std::wstring confirmation;if(!std::getline(std::wcin,confirmation)||confirmation!=kDeadlineConfirm)throw std::runtime_error("COMMITTED_DEADLINE_OPERATOR_ACK_MISSING");
  RequireNoLiveNetworkAdapters();DeadlinePayload initial;initial.action=DeadlineAction::DeadlineStall;fault_attempted=true;
  auto result=std::make_unique<committed_windows::ObservedRun<DeadlinePayload>>(
   committed_windows::RunObserved(kDeadlineSettings,initial,image_hash,DeadlineFaultHook{evidence.get(),&image_hash}));
  evidence->fault.tree=result->tree;evidence->fault.process=cng::p0::BindProcessEvidence(*result,false,false);
  std::cout<<"CNG_COMMITTED_DEADLINE_FAULT_DATA payload_stable="<<result->payload_stable
   <<" worker_primary_error="<<result->payload.worker_primary_error<<" worker_primary_label_hex="
   <<DeadlineHex(result->payload.worker_primary_label.data(),result->payload.worker_primary_label.size())
   <<" parent_observed_stall_marker="<<result->payload.parent_observed_stall_marker
   <<" shared_worker_exit_observed_at_stall="<<result->payload.shared_worker_exit_observed_at_stall
   <<" shared_worker_exit_at_stall="<<result->payload.shared_worker_exit_at_stall
   <<" shared_worker_exit_source=AT_STALL_PUBLICATION_METADATA final_worker_exit_source=HELD_WORKER_HANDLE"<<'\n';
  PrintDeadlineMoment("fault_metadata","shared_worker_exit_sampled",result->payload.shared_worker_exit_sampled);
  evidence->fault.ordinary_run_succeeded=result->Succeeded();
  if(result->payload_stable){evidence->install=result->payload.install;evidence->budget=result->payload.budget;evidence->release=result->payload.release;evidence->stall=result->payload.stall;
   evidence->fault.close_attempted=result->payload.install.close_attempted;evidence->fault.close_completed=result->payload.install.close_completed;evidence->fault.close_error=result->payload.install.close_error;}
  if(result->error||result->cleanup_error)primary=result->error?result->error:result->cleanup_error;
 }catch(const native::Error& e){primary=e.code?e.code:ERROR_GEN_FAILURE;std::cerr<<"COMMITTED_DEADLINE_ABORT: "<<e.what()<<" code="<<primary<<'\n';}
 catch(const std::exception& e){primary=ERROR_UNHANDLED_EXCEPTION;std::cerr<<"COMMITTED_DEADLINE_ABORT: "<<e.what()<<'\n';}
 // A new independent observer is attempted after every attempted mutation,
 // including explicit failed/emergency tree cleanup. It does not require tools.
 if(fault_attempted){try{evidence->final=ObserveDeadline(DeadlineAction::AbsentReader,image_hash);}
  catch(const native::Error& e){if(!primary)primary=e.code?e.code:ERROR_GEN_FAILURE;std::cerr<<"COMMITTED_DEADLINE_FINAL_ABORT: "<<e.what()<<'\n';}
  catch(const std::exception& e){if(!primary)primary=ERROR_UNHANDLED_EXCEPTION;std::cerr<<"COMMITTED_DEADLINE_FINAL_ABORT: "<<e.what()<<'\n';}}
 PrintDeadline(*evidence,nonce,primary,fault_attempted);
 return !primary&&deadline::Assess(*evidence).cleanup_sample_accepted?3:2;
#endif
}
