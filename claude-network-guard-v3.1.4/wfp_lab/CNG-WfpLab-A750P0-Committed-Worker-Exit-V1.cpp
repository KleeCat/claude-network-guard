// One finite crash-cleanup experiment. Legacy entry/oracles remain untouched.
#define wmain CngUnusedLegacyV4Entry
#include "CNG-WfpLab-A750P0-Diagnostic-V4.cpp"
#undef wmain
#include "../a750p0_committed_worker_exit_v1_windows.hpp"

#if defined(CNG_ENABLE_LAB_APPLY)
namespace {
namespace committed=cng::p0::committed_worker_exit_v1;
namespace committed_windows=committed::windows;
namespace native=cng::p0::native;
static_assert(static_cast<unsigned>(native::Outcome::Completed)==committed::kCompletedOutcome);
static_assert(static_cast<unsigned>(native::Outcome::WorkerError)==committed::kWorkerErrorOutcome);
constexpr native::Settings kCommittedSettings{L"CNG-WfpLab-A750P0-Committed-Worker-Exit-V1.exe",40000,10000};
constexpr wchar_t kCommittedConfirm[]=L"A750 P0 COMMITTED WORKER EXIT V1 - ISOLATED VM ONLY";
enum class CommittedAction:std::uint32_t {AbsentReader,PresentReader,CommittedExit};
struct CommittedPayload {
 CommittedAction action=CommittedAction::AbsentReader;
 committed::Observation observation{};
 committed::InstallReadback install{};
 committed::FaultRelease release{};
 volatile LONG install_published=0,fault_gate=0;
 DWORD reader_validation_error=0,worker_primary_error=0;
 std::array<char,128> worker_primary_label{};
};
static_assert(std::is_trivially_copyable_v<CommittedPayload>);
void RequireCommittedEnvironment() {
 RequireHyperVGuest();RequireNoLiveNetworkAdapters();
 wchar_t token[128]{};const auto n=GetEnvironmentVariableW(kVmEnv,token,128);
 if(!n||n>=128||wcscmp(token,kVmValue))throw std::runtime_error("COMMITTED_EXIT_VM_ACK_MISSING");
}
struct CommittedReader:cng::p0::WindowsReadOnlyRecovery {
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
int CommittedWorkerBody(CommittedPayload& p,const native::WorkerContext& context) {
 RequireCommittedEnvironment();context.RequireAlive();
 if(p.action==CommittedAction::AbsentReader||p.action==CommittedAction::PresentReader){
  p.observation.keys=committed::kOwnedKeys;
  p.observation.query_started=committed_windows::Now();
  CommittedReader reader;p.observation.recovery=cng::p0::ObserveSixKeys(reader);
  p.observation.filter_ids=reader.ids;p.reader_validation_error=reader.validation_error;
  p.observation.query_finished=committed_windows::Now();context.RequireAlive();
  return p.reader_validation_error?1:0;
 }
 if(p.action!=CommittedAction::CommittedExit)throw std::runtime_error("COMMITTED_EXIT_UNKNOWN_ACTION");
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
  native::Require(InterlockedCompareExchange(&p.install_published,1,0)==0,"committed_exit_publish_once");
  while(InterlockedCompareExchange(&p.fault_gate,0,0)==0){context.RequireAlive();Sleep(1);}
  native::Require(InterlockedCompareExchange(&p.fault_gate,0,0)==1,"committed_exit_fixed_gate_value");
  context.RequireAlive();p.release.worker_acknowledged=committed_windows::Now();
  p.release.requested_exit_code=committed::kWorkerExit;p.release.exit_process_called=true;
  p.release.worker_exit_called=committed_windows::Now();
  ExitProcess(committed::kWorkerExit); // Deliberately bypass Session and C++ destructors.
 }catch(...){
  p.install.transaction_abort=phase->transaction_abort;p.install.error=ERROR_UNHANDLED_EXCEPTION;
  if(session.engine){p.install.close_attempted=true;p.install.close_error=session.CloseEngine();p.install.close_completed=p.install.close_error==0;}
  throw;
 }
}
void RecordCommittedWorkerError(CommittedPayload& p,const char* label,DWORD error) noexcept {
 if(p.worker_primary_label[0])return;p.worker_primary_error=error?error:ERROR_GEN_FAILURE;
 std::size_t n=0;for(;n+1<p.worker_primary_label.size()&&label[n];++n)p.worker_primary_label[n]=label[n];
 p.worker_primary_label[n]='\0';
}
__declspec(noinline) int CommittedWorker(CommittedPayload& p,const native::WorkerContext& context) {
 try{return CommittedWorkerBody(p,context);}
 catch(const native::Error& e){RecordCommittedWorkerError(p,e.what(),e.code);throw;}
 catch(const std::exception& e){RecordCommittedWorkerError(p,e.what(),ERROR_UNHANDLED_EXCEPTION);throw;}
 catch(...){RecordCommittedWorkerError(p,"COMMITTED_EXIT_NONSTANDARD_WORKER_EXCEPTION",ERROR_UNHANDLED_EXCEPTION);throw;}
}
std::string CommittedHex(const char* data,std::size_t size) {
 const char digits[]="0123456789ABCDEF";std::string out;out.reserve(size*2);
 for(std::size_t i=0;i<size;++i){const auto b=static_cast<unsigned char>(data[i]);out.push_back(digits[b>>4]);out.push_back(digits[b&15]);}return out;
}
struct CommittedObserverHook {
 void operator()(native::Shared<CommittedPayload>&,const committed::PinnedTree&,
                 HANDLE,HANDLE,HANDLE,HANDLE,ULONGLONG) const noexcept {}
};
__declspec(noinline) committed::Observation ObserveCommitted(CommittedAction action,const std::string& hash,
                                     DWORD execution_ms=10000) {
 CommittedPayload initial;initial.action=action;
 const native::Settings settings{kCommittedSettings.executable_name,execution_ms,5000};
 auto result=std::make_unique<committed_windows::ObservedRun<CommittedPayload>>(
  committed_windows::RunObserved(settings,initial,hash,CommittedObserverHook{}));
 std::cout<<"CNG_COMMITTED_EXIT_READER_DATA action="<<static_cast<unsigned>(action)
  <<" payload_stable="<<result->payload_stable<<" validation_error="<<result->payload.reader_validation_error
  <<" worker_primary_error="<<result->payload.worker_primary_error<<" worker_primary_label_hex="
  <<CommittedHex(result->payload.worker_primary_label.data(),result->payload.worker_primary_label.size())<<'\n';
 auto observation=result->payload.observation;observation.tree=result->tree;
 observation.recovery.process=cng::p0::BindProcessEvidence(*result,result->Succeeded(),result->Succeeded());
 return observation;
}
struct CommittedFaultHook {
 committed::Evidence* evidence=nullptr;
 const std::string* image_hash=nullptr;
 __declspec(noinline) void operator()(native::Shared<CommittedPayload>& shared,
  const committed::PinnedTree& pins,HANDLE worker,HANDLE supervisor,HANDLE parent,
  HANDLE activity,ULONGLONG started) const {
  native::Require(evidence&&image_hash,"committed_exit_hook_context");
  HANDLE waiting[]={supervisor,worker,activity};
  native::Require(WaitForMultipleObjects(3,waiting,FALSE,native::Remaining(started,kCommittedSettings.execution_ms))==WAIT_OBJECT_0+2,"committed_exit_activity_before_fault");
  while(InterlockedCompareExchange(&shared.payload.install_published,0,0)!=1){
   native::Require(committed_windows::Alive(worker)&&committed_windows::Alive(supervisor)&&committed_windows::Alive(parent)&&native::Remaining(started,kCommittedSettings.execution_ms)>0,"committed_exit_wait_published_alive");Sleep(1);}
  evidence->install=shared.payload.install;
  const auto remaining=native::Remaining(started,kCommittedSettings.execution_ms);
  native::Require(remaining>6000,"committed_exit_midpoint_budget_required");
  evidence->midpoint=ObserveCommitted(CommittedAction::PresentReader,*image_hash,(std::min)(remaining-5000,10000UL));
  native::Require(committed::ReadyToRelease(evidence->initial,evidence->install,evidence->midpoint,pins),"committed_exit_midpoint_release_admission");
  committed_windows::Recheck(worker,pins.worker);committed_windows::Recheck(supervisor,pins.supervisor);committed_windows::Recheck(parent,pins.parent);
  auto& release=shared.payload.release;release.attempted=true;
  release.worker_alive_from_held_handle=committed_windows::Alive(worker);release.supervisor_alive_from_held_handle=committed_windows::Alive(supervisor);release.parent_alive=committed_windows::Alive(parent);
  release.payload_published_before_release=InterlockedCompareExchange(&shared.payload.install_published,0,0)==1;
  native::Require(release.worker_alive_from_held_handle&&release.supervisor_alive_from_held_handle&&release.parent_alive&&release.payload_published_before_release&&native::Remaining(started,kCommittedSettings.execution_ms)>0,"committed_exit_live_release_gate");
  release.released=committed_windows::Now();release.release_count=1;
  release.gate_compare_exchange_succeeded=InterlockedCompareExchange(&shared.payload.fault_gate,1,0)==0;
  native::Require(release.gate_compare_exchange_succeeded,"committed_exit_gate_must_release_once");
 }
};
void PrintMoment(const char* name,committed::Moment m) {
 std::cout<<"CNG_COMMITTED_EXIT_MOMENT name="<<name<<" utc="<<m.utc_filetime<<" monotonic_ms="<<m.monotonic_ms<<'\n';
}
void PrintTree(const char* name,const committed::TreeEvidence& t) {
 const auto& p=t.pins;
 std::cout<<"CNG_COMMITTED_EXIT_TREE name="<<name<<" parent_pid="<<p.parent.pid<<" parent_created="<<p.parent.created_filetime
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
 PrintMoment("tree_started",t.started);PrintMoment("pins",p.pinned);PrintMoment("worker_exit_observed",t.worker_exited);
 PrintMoment("supervisor_exit_observed",t.supervisor_exited);PrintMoment("job_empty_observed",t.job_empty_observed);PrintMoment("tree_finished",t.finished);
}
void PrintObservation(const char* name,const committed::Observation& o) {
 std::cout<<"CNG_COMMITTED_EXIT_OBSERVATION name="<<name<<" complete="<<committed::CompleteObservation(o)<<" absent="<<committed::Absent(o)<<'\n';
 PrintRecoveryEvidence(name,o.recovery);PrintTree(name,o.tree);
 PrintMoment("query_started",o.query_started);PrintMoment("query_finished",o.query_finished);
 const char digits[]="0123456789ABCDEF";
 for(std::size_t i=0;i<o.keys.size();++i){
  std::string hex;hex.reserve(32);for(auto b:o.keys[i]){hex.push_back(digits[b>>4]);hex.push_back(digits[b&15]);}
  std::cout<<"CNG_COMMITTED_EXIT_OBSERVER_KEY name="<<name<<" index="<<i<<" canonical_guid_hex="<<hex<<'\n';
 }
 for(std::size_t i=0;i<o.filter_ids.size();++i)std::cout<<"CNG_COMMITTED_EXIT_OBSERVER_FILTER name="<<name<<" index="<<i<<" id="<<o.filter_ids[i]<<'\n';
}
void PrintCommitted(const committed::Evidence& e,const std::string& nonce,DWORD primary) {
 const auto a=committed::Assess(e);const auto& i=e.install;const auto& r=e.release;
 std::cout<<"CNG_COMMITTED_WORKER_EXIT_V1 nonce="<<nonce<<" primary_error="<<primary<<" release_admissible="<<a.release_admissible
  <<" fault_observed="<<a.fault_observed<<" owned_tree_reaped="<<a.owned_tree_reaped<<" six_keys_absent="<<a.six_keys_absent
  <<" cleanup_sample_accepted="<<(a.cleanup_sample_accepted&&!primary)<<" ordinary_run_succeeded="<<a.ordinary_run_succeeded<<'\n';
 PrintObservation("committed_initial",e.initial);PrintObservation("committed_midpoint",e.midpoint);PrintObservation("committed_final",e.final);
 PrintTree("committed_fault",e.fault.tree);PrintProcessEvidence("committed_fault",e.fault.process);
 std::cout<<"CNG_COMMITTED_EXIT_INSTALL installed="<<committed::Installed(i)<<" dynamic="<<i.dynamic_session<<" committed="<<i.transaction_committed
  <<" provider_readback="<<i.provider_readback<<" sublayer_readback="<<i.sublayer_readback<<" activity_ready="<<i.activity_ready_published
  <<" engine_open_attempted="<<i.engine_open.attempted<<" engine_open_error="<<i.engine_open.error
  <<" begin_attempted="<<i.transaction_begin.attempted<<" begin_error="<<i.transaction_begin.error
  <<" commit_attempted="<<i.transaction_commit.attempted<<" commit_error="<<i.transaction_commit.error
  <<" abort_attempted="<<i.transaction_abort.attempted<<" abort_error="<<i.transaction_abort.error
  <<" close_attempted="<<i.close_attempted<<" close_completed="<<i.close_completed<<" close_error="<<i.close_error<<" error="<<i.error
  <<" api_status_source=SUCCESSFUL_UNCHANGED_INSTALL_RETURN\n";
 for(std::size_t n=0;n<i.filter_ids.size();++n)std::cout<<"CNG_COMMITTED_EXIT_INSTALL_FILTER index="<<n<<" id="<<i.filter_ids[n]<<" readback="<<i.filter_readbacks[n]<<'\n';
 PrintMoment("install_started",i.started);PrintMoment("install_readback_finished",i.readback_finished);PrintMoment("install_published",i.published);
 std::cout<<"CNG_COMMITTED_EXIT_RELEASE attempted="<<r.attempted<<" cas_succeeded="<<r.gate_compare_exchange_succeeded
  <<" worker_alive="<<r.worker_alive_from_held_handle<<" supervisor_alive="<<r.supervisor_alive_from_held_handle<<" parent_alive="<<r.parent_alive
  <<" payload_published="<<r.payload_published_before_release<<" release_count="<<r.release_count<<" error="<<r.error
  <<" exit_process_called="<<r.exit_process_called<<" requested_exit_code="<<r.requested_exit_code
  <<" close_attempted="<<e.fault.close_attempted<<" close_completed="<<e.fault.close_completed<<" close_error="<<e.fault.close_error
  <<" probe_invocations="<<e.fault.probe_invocations<<" listener_starts="<<e.fault.listener_starts
  <<" sentinel_represented="<<e.sentinel.represented<<'\n';
 PrintMoment("fault_released",r.released);PrintMoment("worker_acknowledged",r.worker_acknowledged);PrintMoment("worker_exit_called",r.worker_exit_called);
 std::cout<<"END CNG_COMMITTED_WORKER_EXIT_V1 process_identity_proved=0 pid_attribution_proved=0 hard_deadline_proved=0 persistent_network_fail_closed_proved=0 production_authorized=0 legacy_oracle_changed=0\n";
}
bool ValidCommittedNonce(const std::string& value) noexcept {
 if(value.size()!=32)return false;for(char c:value)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;return true;
}
} // namespace
#endif
int wmain(int argc,wchar_t** argv) {
#if defined(CNG_ENABLE_LAB_APPLY)
 try{int code=0;if(native::Dispatch<CommittedPayload>(argc,argv,kCommittedSettings,CommittedWorker,code))return code;}
 catch(const std::exception& e){std::cerr<<"COMMITTED_EXIT_INTERNAL_ABORT: "<<e.what()<<'\n';return 12;}
#endif
 if(argc==1){std::cout<<"CNG_COMMITTED_WORKER_EXIT_V1 dry_run=1 scenario=WorkerExitAfterReadback probe_invocations=0 listener_starts=0\n";return 0;}
 if(argc!=4||wcscmp(argv[1],L"--lab-apply")||wcscmp(argv[2],L"--run-nonce"))return 2;
 std::string nonce;for(const auto c:std::wstring(argv[3])){if(c>127)return 2;nonce.push_back(static_cast<char>(c));}
#if !defined(CNG_ENABLE_LAB_APPLY)
 std::cerr<<"COMMITTED_EXIT_APPLY_DISABLED_IN_BUILD\n";return 2;
#else
 if(!ValidCommittedNonce(nonce))return 2;
 auto evidence=std::make_unique<committed::Evidence>();DWORD primary=0;bool fault_attempted=false;std::string image_hash;
 try {
  RequireCommittedEnvironment();image_hash=committed_windows::ExpectedImageHash();
  evidence->initial=ObserveCommitted(CommittedAction::AbsentReader,image_hash);
  native::Require(committed::Absent(evidence->initial),"committed_exit_initial_absence_required");
  ScopedHandle target_pin,other_pin;
  VerifyLabOnlyPreconditions(cng::p0::diagnostic_binding::kTargetPath,cng::p0::diagnostic_binding::kNonTargetPath,target_pin,other_pin,false);
  std::wcout<<L"Type EXACTLY: "<<kCommittedConfirm<<L"\n> "<<std::flush;
  std::wstring confirmation;if(!std::getline(std::wcin,confirmation)||confirmation!=kCommittedConfirm)throw std::runtime_error("COMMITTED_EXIT_OPERATOR_ACK_MISSING");
  RequireNoLiveNetworkAdapters();CommittedPayload initial;initial.action=CommittedAction::CommittedExit;fault_attempted=true;
  auto result=std::make_unique<committed_windows::ObservedRun<CommittedPayload>>(
   committed_windows::RunObserved(kCommittedSettings,initial,image_hash,CommittedFaultHook{evidence.get(),&image_hash}));
  evidence->fault.tree=result->tree;evidence->fault.process=cng::p0::BindProcessEvidence(*result,false,false);
  std::cout<<"CNG_COMMITTED_EXIT_FAULT_DATA payload_stable="<<result->payload_stable
   <<" worker_primary_error="<<result->payload.worker_primary_error<<" worker_primary_label_hex="
   <<CommittedHex(result->payload.worker_primary_label.data(),result->payload.worker_primary_label.size())<<'\n';
  evidence->fault.ordinary_run_succeeded=result->Succeeded();
  if(result->payload_stable){evidence->install=result->payload.install;evidence->release=result->payload.release;
   evidence->fault.close_attempted=result->payload.install.close_attempted;evidence->fault.close_completed=result->payload.install.close_completed;evidence->fault.close_error=result->payload.install.close_error;}
  if(result->error||result->cleanup_error)primary=result->error?result->error:result->cleanup_error;
 }catch(const native::Error& e){primary=e.code?e.code:ERROR_GEN_FAILURE;std::cerr<<"COMMITTED_EXIT_ABORT: "<<e.what()<<" code="<<primary<<'\n';}
 catch(const std::exception& e){primary=ERROR_UNHANDLED_EXCEPTION;std::cerr<<"COMMITTED_EXIT_ABORT: "<<e.what()<<'\n';}
 // A new independent observer is attempted after every attempted mutation,
 // including explicit failed/emergency tree cleanup. It does not require tools.
 if(fault_attempted){try{evidence->final=ObserveCommitted(CommittedAction::AbsentReader,image_hash);}
  catch(const native::Error& e){if(!primary)primary=e.code?e.code:ERROR_GEN_FAILURE;std::cerr<<"COMMITTED_EXIT_FINAL_ABORT: "<<e.what()<<'\n';}
  catch(const std::exception& e){if(!primary)primary=ERROR_UNHANDLED_EXCEPTION;std::cerr<<"COMMITTED_EXIT_FINAL_ABORT: "<<e.what()<<'\n';}}
 PrintCommitted(*evidence,nonce,primary);
 return !primary&&committed::Assess(*evidence).cleanup_sample_accepted?3:2;
#endif
}
