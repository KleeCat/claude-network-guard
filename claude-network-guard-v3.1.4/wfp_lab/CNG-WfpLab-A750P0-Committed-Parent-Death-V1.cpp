// One finite committed-WFP intentional held-Parent death cleanup sample. Frozen sources remain untouched.
// Give only the unused renamed entry internal linkage, so its legacy listener
// subtree can be discarded without changing the shared frozen install helpers.
[[maybe_unused]] static int CngUnusedLegacyV4Entry(int,wchar_t**);
#define wmain CngUnusedLegacyV4Entry
#include "CNG-WfpLab-A750P0-Diagnostic-V4.cpp"
#undef wmain
#include "../a750p0_committed_worker_exit_v1_windows.hpp"
#if defined(CNG_ENABLE_LAB_APPLY)
#include "../a750p0_committed_parent_death_v1_windows.hpp"
#endif

#if defined(CNG_ENABLE_LAB_APPLY)
namespace {
namespace committed=cng::p0::committed_worker_exit_v1;
namespace death=cng::p0::committed_parent_death_v1;
namespace death_windows=death::windows;
namespace committed_windows=committed::windows;
namespace native=cng::p0::native;
static_assert(static_cast<unsigned>(native::Outcome::Completed)==committed::kCompletedOutcome);
static_assert(static_cast<unsigned>(native::Outcome::Pending)==death::kPendingOutcome);
static_assert(static_cast<unsigned>(native::Outcome::ParentExited)==death::kParentExitedOutcome);
constexpr native::Settings kParentDeathSettings{L"CNG-WfpLab-A750P0-Committed-Parent-Death-V1.exe",death::kExecutionMs,death::kCleanupMs};
constexpr wchar_t kParentDeathConfirm[]=L"A750 P0 COMMITTED PARENT DEATH V1 - ISOLATED VM ONLY";
enum class ParentDeathAction:std::uint32_t {AbsentReader,PresentReader,ParentDeathPark};
struct ParentDeathPayload {
 ParentDeathAction action=ParentDeathAction::AbsentReader;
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
static_assert(std::is_trivially_copyable_v<ParentDeathPayload>);
void RequireParentDeathEnvironment() {
 RequireHyperVGuest();RequireNoLiveNetworkAdapters();
 wchar_t token[128]{};const auto n=GetEnvironmentVariableW(kVmEnv,token,128);
 if(!n||n>=128||wcscmp(token,kVmValue))throw std::runtime_error("COMMITTED_PARENT_DEATH_VM_ACK_MISSING");
}
struct ParentDeathReader:cng::p0::WindowsReadOnlyRecovery {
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
int ParentDeathWorkerBody(ParentDeathPayload& p,const native::WorkerContext& context) {
 RequireParentDeathEnvironment();context.RequireAlive();
 if(p.action==ParentDeathAction::AbsentReader||p.action==ParentDeathAction::PresentReader){
  p.observation.keys=committed::kOwnedKeys;
  p.observation.query_started=committed_windows::Now();
  ParentDeathReader reader;p.observation.recovery=cng::p0::ObserveSixKeys(reader);
  p.observation.filter_ids=reader.ids;p.reader_validation_error=reader.validation_error;
  p.observation.query_finished=committed_windows::Now();context.RequireAlive();
  return p.reader_validation_error?1:0;
 }
 if(p.action!=ParentDeathAction::ParentDeathPark)throw std::runtime_error("COMMITTED_PARENT_DEATH_UNKNOWN_ACTION");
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
  native::Require(InterlockedCompareExchange(&p.install_published,1,0)==0,"committed_parent_death_publish_once");
  while(InterlockedCompareExchange(&p.fault_gate,0,0)==0){context.RequireAlive();Sleep(1);}
  native::Require(InterlockedCompareExchange(&p.fault_gate,0,0)==1,"committed_parent_death_fixed_gate_value");
  context.RequireAlive();p.release.worker_acknowledged=committed_windows::Now();
  p.park.context_started_tick=context.started;p.park.context_execution_ms=context.execution_ms;
  p.park.requested_sleep_ms=death::kParkMs;p.park.entered=committed_windows::Now();
  p.park.publication_count=1;p.park.published=true;
  native::Require(InterlockedCompareExchange(&p.park_published,1,0)==0,"committed_parent_death_park_publish_once");
  // After the acknowledgement and park marker this Worker performs only
  // fixed Sleep(45000). It makes no further liveness/cooperation call.
  Sleep(death::kParkMs);
  // Finite fallback is raw failure data, never an accepted Parent-death sample.
  p.park.fallback_exit_called=true;p.park.fallback_exit_code=death::kFallbackExit;
  p.park.fallback_exit_at=committed_windows::Now();
  ExitProcess(death::kFallbackExit);
 }catch(...){
  p.install.transaction_abort=phase->transaction_abort;p.install.error=ERROR_UNHANDLED_EXCEPTION;
  if(session.engine){p.install.close_attempted=true;p.install.close_error=session.CloseEngine();p.install.close_completed=p.install.close_error==0;}
  throw;
 }
}
void RecordParentDeathWorkerError(ParentDeathPayload& p,const char* label,DWORD error) noexcept {
 if(p.worker_primary_label[0])return;p.worker_primary_error=error?error:ERROR_GEN_FAILURE;
 std::size_t n=0;for(;n+1<p.worker_primary_label.size()&&label[n];++n)p.worker_primary_label[n]=label[n];
 p.worker_primary_label[n]='\0';
}
__declspec(noinline) int ParentDeathWorker(ParentDeathPayload& p,const native::WorkerContext& context) {
 try{return ParentDeathWorkerBody(p,context);}
 catch(const native::Error& e){RecordParentDeathWorkerError(p,e.what(),e.code);throw;}
 catch(const std::exception& e){RecordParentDeathWorkerError(p,e.what(),ERROR_UNHANDLED_EXCEPTION);throw;}
 catch(...){RecordParentDeathWorkerError(p,"COMMITTED_PARENT_DEATH_NONSTANDARD_WORKER_EXCEPTION",ERROR_UNHANDLED_EXCEPTION);throw;}
}
std::string ParentDeathHex(const char* data,std::size_t size) {
 const char digits[]="0123456789ABCDEF";std::string out;out.reserve(size*2);
 for(std::size_t i=0;i<size;++i){const auto b=static_cast<unsigned char>(data[i]);out.push_back(digits[b>>4]);out.push_back(digits[b&15]);}return out;
}
struct ParentDeathObserverHook {
 __declspec(noinline) void operator()(native::Shared<ParentDeathPayload>&,const committed::PinnedTree&,
                 HANDLE,HANDLE,HANDLE,HANDLE,ULONGLONG) const noexcept {}
};
__declspec(noinline) committed::Observation ObserveParentDeath(ParentDeathAction action,const std::string& hash,
                                     DWORD execution_ms,death_windows::ReaderDiagnostics& diagnostics) {
 ParentDeathPayload initial;initial.action=action;
 const native::Settings settings{kParentDeathSettings.executable_name,execution_ms,5000};
 auto result=std::make_unique<committed_windows::ObservedRun<ParentDeathPayload>>(
  committed_windows::RunObserved(settings,initial,hash,ParentDeathObserverHook{}));
 diagnostics.payload_stable=result->payload_stable;diagnostics.validation_error=result->payload.reader_validation_error;
 diagnostics.worker_primary_error=result->payload.worker_primary_error;diagnostics.worker_primary_label=result->payload.worker_primary_label;
 auto observation=result->payload.observation;observation.tree=result->tree;
 observation.recovery.process=cng::p0::BindProcessEvidence(*result,result->Succeeded(),result->Succeeded());
 return observation;
}
struct ParentDeathReaderCall {
 __declspec(noinline) committed::Observation operator()(bool present,const std::string& hash,DWORD budget,death_windows::ReaderDiagnostics& diagnostics) const {
  return ObserveParentDeath(present?ParentDeathAction::PresentReader:ParentDeathAction::AbsentReader,hash,budget,diagnostics);
 }
};
__declspec(noinline) bool ParentDeathParentRole(int argc,wchar_t** argv,int& code) {
 return death_windows::DispatchParent<ParentDeathPayload>(argc,argv,kParentDeathSettings,ParentDeathReaderCall{},code);
}
__declspec(noinline) DWORD ParentDeathOuterRole(const std::string& hash,const std::string& nonce,death::Evidence& evidence,death_windows::AdapterEvidence& adapter) {
 auto payload=std::make_unique<ParentDeathPayload>();payload->action=ParentDeathAction::ParentDeathPark;
 return death_windows::RunOuter(kParentDeathSettings,*payload,hash,nonce,evidence,adapter,ParentDeathReaderCall{});
}
// Stable scalar records cover every portable field, including failures.
template<class T> void ParentDeathScalar(const std::string& scope,const char* field,T value) {
 std::cout<<"CNG_COMMITTED_PARENT_DEATH_FIELD scope="<<scope<<" field="<<field<<" value=";
 if constexpr(std::is_enum_v<T>)std::cout<<static_cast<std::uint64_t>(value);
 else if constexpr(std::is_same_v<T,std::uint8_t>)std::cout<<static_cast<unsigned>(value);
 else std::cout<<value;
 std::cout<<'\n';
}
void ParentDeathKeys(const std::string& scope,const committed::Keys& keys) {
 const char digits[]="0123456789ABCDEF";
 for(std::size_t index=0;index<keys.size();++index){std::string hex;hex.reserve(32);
  for(const auto byte:keys[index]){hex.push_back(digits[byte>>4]);hex.push_back(digits[byte&15]);}
  std::cout<<"CNG_COMMITTED_PARENT_DEATH_KEY scope="<<scope<<" index="<<index<<" canonical_guid_hex="<<hex<<'\n';}
}
void SerializeParentDeath(const std::string& scope,const committed::Identity& v);
void SerializeParentDeath(const std::string& scope,const committed::Moment& v);
void SerializeParentDeath(const std::string& scope,const cng::p0::ApiStatus& v);
void SerializeParentDeath(const std::string& scope,const cng::p0::ProcessEvidence& v);
void SerializeParentDeath(const std::string& scope,const cng::p0::KeyObservation& v);
void SerializeParentDeath(const std::string& scope,const cng::p0::RecoveryReport& v);
void SerializeParentDeath(const std::string& scope,const committed::PinnedTree& v);
void SerializeParentDeath(const std::string& scope,const committed::TreeEvidence& v);
void SerializeParentDeath(const std::string& scope,const committed::Observation& v);
void SerializeParentDeath(const std::string& scope,const committed::InstallReadback& v);
void SerializeParentDeath(const std::string& scope,const death::Budget& v);
void SerializeParentDeath(const std::string& scope,const death::FaultRelease& v);
void SerializeParentDeath(const std::string& scope,const death::ParkEvidence& v);
void SerializeParentDeath(const std::string& scope,const death::ParentReadyControl& v);
void SerializeParentDeath(const std::string& scope,const death::OuterTransfer& v);
void SerializeParentDeath(const std::string& scope,const death::TestedJobEvidence& v);
void SerializeParentDeath(const std::string& scope,const death::OuterEvidence& v);
void SerializeParentDeath(const std::string& scope,const death::ParentKillEvidence& v);
void SerializeParentDeath(const std::string& scope,const death::ParentDeathTree& v);
void SerializeParentDeath(const std::string& scope,const death::ParentDeathEvidence& v);
void SerializeParentDeath(const std::string& scope,const death::OuterSentinelEvidence& v);
void SerializeParentDeath(const std::string& scope,const death::Evidence& v);
void SerializeParentDeath(const std::string& scope,const death::Assessment& v);
void SerializeParentDeath(const std::string& scope,const committed::Identity& v) {
 ParentDeathScalar(scope,"pid",v.pid);
 ParentDeathScalar(scope,"created_filetime",v.created_filetime);
}
void SerializeParentDeath(const std::string& scope,const committed::Moment& v) {
 ParentDeathScalar(scope,"utc_filetime",v.utc_filetime);
 ParentDeathScalar(scope,"monotonic_ms",v.monotonic_ms);
}
void SerializeParentDeath(const std::string& scope,const cng::p0::ApiStatus& v) {
 ParentDeathScalar(scope,"attempted",v.attempted);
 ParentDeathScalar(scope,"error",v.error);
}
void SerializeParentDeath(const std::string& scope,const cng::p0::ProcessEvidence& v) {
 ParentDeathScalar(scope,"attempted",v.attempted);
 ParentDeathScalar(scope,"payload_stable",v.payload_stable);
 ParentDeathScalar(scope,"completed",v.completed);
 ParentDeathScalar(scope,"worker_stopped",v.worker_stopped);
 ParentDeathScalar(scope,"job_empty",v.job_empty);
 ParentDeathScalar(scope,"expected_exit",v.expected_exit);
 ParentDeathScalar(scope,"outcome",v.outcome);
 ParentDeathScalar(scope,"worker_exit",v.worker_exit);
 ParentDeathScalar(scope,"supervisor_exit",v.supervisor_exit);
 ParentDeathScalar(scope,"error",v.error);
 ParentDeathScalar(scope,"worker_error",v.worker_error);
 ParentDeathScalar(scope,"supervisor_error",v.supervisor_error);
 ParentDeathScalar(scope,"cleanup_error",v.cleanup_error);
}
void SerializeParentDeath(const std::string& scope,const cng::p0::KeyObservation& v) {
 ParentDeathScalar(scope,"kind",v.kind);
 ParentDeathScalar(scope,"suffix",v.suffix);
 ParentDeathScalar(scope,"state",v.state);
 SerializeParentDeath(scope+".query",v.query);
 ParentDeathScalar(scope,"result_returned",v.result_returned);
}
void SerializeParentDeath(const std::string& scope,const cng::p0::RecoveryReport& v) {
 SerializeParentDeath(scope+".process",v.process);
 SerializeParentDeath(scope+".engine_open",v.engine_open);
 SerializeParentDeath(scope+".snapshot_begin",v.snapshot_begin);
 SerializeParentDeath(scope+".snapshot_end",v.snapshot_end);
 SerializeParentDeath(scope+".engine_close",v.engine_close);
 ParentDeathScalar(scope,"engine_returned",v.engine_returned);
 for(std::size_t index=0;index<v.keys.size();++index)SerializeParentDeath(scope+".keys["+std::to_string(index)+"]",v.keys[index]);
}
void SerializeParentDeath(const std::string& scope,const committed::PinnedTree& v) {
 SerializeParentDeath(scope+".parent",v.parent);
 SerializeParentDeath(scope+".supervisor",v.supervisor);
 SerializeParentDeath(scope+".worker",v.worker);
 ParentDeathScalar(scope,"parent_handle_held",v.parent_handle_held);
 ParentDeathScalar(scope,"supervisor_handle_held",v.supervisor_handle_held);
 ParentDeathScalar(scope,"worker_handle_held",v.worker_handle_held);
 ParentDeathScalar(scope,"parent_identity_checked",v.parent_identity_checked);
 ParentDeathScalar(scope,"supervisor_identity_checked",v.supervisor_identity_checked);
 ParentDeathScalar(scope,"worker_identity_checked",v.worker_identity_checked);
 ParentDeathScalar(scope,"parent_image_pinned",v.parent_image_pinned);
 ParentDeathScalar(scope,"image_hash_matched",v.image_hash_matched);
 ParentDeathScalar(scope,"supervisor_image_matches_pin",v.supervisor_image_matches_pin);
 ParentDeathScalar(scope,"worker_image_matches_pin",v.worker_image_matches_pin);
 ParentDeathScalar(scope,"supervisor_created_in_rescue_job",v.supervisor_created_in_rescue_job);
 ParentDeathScalar(scope,"worker_created_in_inner_job",v.worker_created_in_inner_job);
 ParentDeathScalar(scope,"worker_in_rescue_job",v.worker_in_rescue_job);
 ParentDeathScalar(scope,"parent_alive_when_pinned",v.parent_alive_when_pinned);
 ParentDeathScalar(scope,"error",v.error);
 SerializeParentDeath(scope+".pinned",v.pinned);
}
void SerializeParentDeath(const std::string& scope,const committed::TreeEvidence& v) {
 SerializeParentDeath(scope+".pins",v.pins);
 SerializeParentDeath(scope+".started",v.started);
 SerializeParentDeath(scope+".worker_exited",v.worker_exited);
 SerializeParentDeath(scope+".supervisor_exited",v.supervisor_exited);
 SerializeParentDeath(scope+".job_empty_observed",v.job_empty_observed);
 SerializeParentDeath(scope+".finished",v.finished);
 ParentDeathScalar(scope,"parent_alive_at_finish",v.parent_alive_at_finish);
 ParentDeathScalar(scope,"worker_exit_observed",v.worker_exit_observed);
 ParentDeathScalar(scope,"supervisor_exit_observed",v.supervisor_exit_observed);
 ParentDeathScalar(scope,"identities_rechecked_from_held_handles",v.identities_rechecked_from_held_handles);
 ParentDeathScalar(scope,"rescue_job_held_until_empty",v.rescue_job_held_until_empty);
 ParentDeathScalar(scope,"rescue_job_query_succeeded",v.rescue_job_query_succeeded);
 ParentDeathScalar(scope,"rescue_active_processes",v.rescue_active_processes);
 ParentDeathScalar(scope,"error",v.error);
 ParentDeathScalar(scope,"emergency_cleanup",v.emergency_cleanup);
 ParentDeathScalar(scope,"job_closed_before_empty",v.job_closed_before_empty);
}
void SerializeParentDeath(const std::string& scope,const committed::Observation& v) {
 SerializeParentDeath(scope+".recovery",v.recovery);
 ParentDeathKeys(scope+".keys",v.keys);
 for(std::size_t index=0;index<v.filter_ids.size();++index)ParentDeathScalar(scope+".filter_ids["+std::to_string(index)+"]","value",v.filter_ids[index]);
 SerializeParentDeath(scope+".tree",v.tree);
 SerializeParentDeath(scope+".query_started",v.query_started);
 SerializeParentDeath(scope+".query_finished",v.query_finished);
}
void SerializeParentDeath(const std::string& scope,const committed::InstallReadback& v) {
 ParentDeathKeys(scope+".keys",v.keys);
 for(std::size_t index=0;index<v.filter_ids.size();++index)ParentDeathScalar(scope+".filter_ids["+std::to_string(index)+"]","value",v.filter_ids[index]);
 for(std::size_t index=0;index<v.filter_readbacks.size();++index)ParentDeathScalar(scope+".filter_readbacks["+std::to_string(index)+"]","value",v.filter_readbacks[index]);
 ParentDeathScalar(scope,"dynamic_session",v.dynamic_session);
 ParentDeathScalar(scope,"transaction_committed",v.transaction_committed);
 ParentDeathScalar(scope,"provider_readback",v.provider_readback);
 ParentDeathScalar(scope,"sublayer_readback",v.sublayer_readback);
 ParentDeathScalar(scope,"activity_ready_published",v.activity_ready_published);
 SerializeParentDeath(scope+".engine_open",v.engine_open);
 SerializeParentDeath(scope+".transaction_begin",v.transaction_begin);
 SerializeParentDeath(scope+".transaction_commit",v.transaction_commit);
 SerializeParentDeath(scope+".transaction_abort",v.transaction_abort);
 ParentDeathScalar(scope,"close_attempted",v.close_attempted);
 ParentDeathScalar(scope,"close_completed",v.close_completed);
 ParentDeathScalar(scope,"error",v.error);
 ParentDeathScalar(scope,"close_error",v.close_error);
 SerializeParentDeath(scope+".started",v.started);
 SerializeParentDeath(scope+".readback_finished",v.readback_finished);
 SerializeParentDeath(scope+".published",v.published);
}
void SerializeParentDeath(const std::string& scope,const death::Budget& v) {
 ParentDeathScalar(scope,"parent_started_tick",v.parent_started_tick);
 ParentDeathScalar(scope,"supervisor_started_tick",v.supervisor_started_tick);
 ParentDeathScalar(scope,"execution_ms",v.execution_ms);
 ParentDeathScalar(scope,"cleanup_ms",v.cleanup_ms);
}
void SerializeParentDeath(const std::string& scope,const death::FaultRelease& v) {
 ParentDeathScalar(scope,"attempted",v.attempted);
 ParentDeathScalar(scope,"gate_compare_exchange_succeeded",v.gate_compare_exchange_succeeded);
 ParentDeathScalar(scope,"worker_alive_from_held_handle",v.worker_alive_from_held_handle);
 ParentDeathScalar(scope,"supervisor_alive_from_held_handle",v.supervisor_alive_from_held_handle);
 ParentDeathScalar(scope,"parent_alive",v.parent_alive);
 ParentDeathScalar(scope,"payload_published_before_release",v.payload_published_before_release);
 ParentDeathScalar(scope,"release_count",v.release_count);
 ParentDeathScalar(scope,"error",v.error);
 SerializeParentDeath(scope+".released",v.released);
 SerializeParentDeath(scope+".worker_acknowledged",v.worker_acknowledged);
}
void SerializeParentDeath(const std::string& scope,const death::ParkEvidence& v) {
 SerializeParentDeath(scope+".entered",v.entered);
 ParentDeathScalar(scope,"context_started_tick",v.context_started_tick);
 ParentDeathScalar(scope,"context_execution_ms",v.context_execution_ms);
 ParentDeathScalar(scope,"requested_sleep_ms",v.requested_sleep_ms);
 ParentDeathScalar(scope,"publication_count",v.publication_count);
 ParentDeathScalar(scope,"published",v.published);
 ParentDeathScalar(scope,"fallback_exit_called",v.fallback_exit_called);
 ParentDeathScalar(scope,"alive_check_after_acknowledgement",v.alive_check_after_acknowledgement);
 ParentDeathScalar(scope,"fallback_exit_code",v.fallback_exit_code);
 SerializeParentDeath(scope+".fallback_exit_at",v.fallback_exit_at);
}
void SerializeParentDeath(const std::string& scope,const death::ParentReadyControl& v) {
 SerializeParentDeath(scope+".publisher",v.publisher);
 ParentDeathScalar(scope,"supervisor_source_handle",v.supervisor_source_handle);
 ParentDeathScalar(scope,"worker_source_handle",v.worker_source_handle);
 ParentDeathScalar(scope,"mapping_created_by_outer",v.mapping_created_by_outer);
 ParentDeathScalar(scope,"mapping_passed_only_to_parent",v.mapping_passed_only_to_parent);
 ParentDeathScalar(scope,"protocol_magic_valid",v.protocol_magic_valid);
 ParentDeathScalar(scope,"protocol_bytes_valid",v.protocol_bytes_valid);
 ParentDeathScalar(scope,"protocol_version_valid",v.protocol_version_valid);
 ParentDeathScalar(scope,"nonce_matches",v.nonce_matches);
 ParentDeathScalar(scope,"publisher_identity_matches_held_parent",v.publisher_identity_matches_held_parent);
 ParentDeathScalar(scope,"parent_records_match_snapshot",v.parent_records_match_snapshot);
 ParentDeathScalar(scope,"snapshot_copied_once",v.snapshot_copied_once);
 ParentDeathScalar(scope,"snapshot_stable",v.snapshot_stable);
 ParentDeathScalar(scope,"immutable_after_publication",v.immutable_after_publication);
 ParentDeathScalar(scope,"ready_compare_exchange_succeeded",v.ready_compare_exchange_succeeded);
 ParentDeathScalar(scope,"ready_event_observed",v.ready_event_observed);
 ParentDeathScalar(scope,"publication_count",v.publication_count);
 ParentDeathScalar(scope,"error",v.error);
 ParentDeathScalar(scope,"protocol_error",v.protocol_error);
 ParentDeathScalar(scope,"transport_error",v.transport_error);
 ParentDeathScalar(scope,"parent_held_fault_job_at_publication",v.parent_held_fault_job_at_publication);
 ParentDeathScalar(scope,"fault_job_membership_rechecked",v.fault_job_membership_rechecked);
 SerializeParentDeath(scope+".fault_job_active_query",v.fault_job_active_query);
 ParentDeathScalar(scope,"fault_job_active_processes",v.fault_job_active_processes);
 SerializeParentDeath(scope+".sentinel_identity",v.sentinel_identity);
 SerializeParentDeath(scope+".sentinel_wait_parent",v.sentinel_wait_parent);
 SerializeParentDeath(scope+".sentinel_fault_membership_query",v.sentinel_fault_membership_query);
 ParentDeathScalar(scope,"sentinel_membership_from_held_handle",v.sentinel_membership_from_held_handle);
 ParentDeathScalar(scope,"sentinel_is_in_fault_job",v.sentinel_is_in_fault_job);
 ParentDeathScalar(scope,"sentinel_identity_checked",v.sentinel_identity_checked);
 ParentDeathScalar(scope,"sentinel_alive",v.sentinel_alive);
 SerializeParentDeath(scope+".sentinel_checked",v.sentinel_checked);
 SerializeParentDeath(scope+".published",v.published);
 SerializeParentDeath(scope+".observed",v.observed);
}
void SerializeParentDeath(const std::string& scope,const death::OuterTransfer& v) {
 SerializeParentDeath(scope+".source_parent",v.source_parent);
 SerializeParentDeath(scope+".supervisor",v.supervisor);
 SerializeParentDeath(scope+".worker",v.worker);
 ParentDeathScalar(scope,"supervisor_source_handle",v.supervisor_source_handle);
 ParentDeathScalar(scope,"worker_source_handle",v.worker_source_handle);
 ParentDeathScalar(scope,"held_created_parent_used",v.held_created_parent_used);
 ParentDeathScalar(scope,"only_process_handles_requested",v.only_process_handles_requested);
 ParentDeathScalar(scope,"supervisor_duplicate_succeeded",v.supervisor_duplicate_succeeded);
 ParentDeathScalar(scope,"worker_duplicate_succeeded",v.worker_duplicate_succeeded);
 ParentDeathScalar(scope,"restricted_synchronize_query_only",v.restricted_synchronize_query_only);
 ParentDeathScalar(scope,"duplicates_noninheritable",v.duplicates_noninheritable);
 ParentDeathScalar(scope,"duplicate_call_count",v.duplicate_call_count);
 ParentDeathScalar(scope,"error",v.error);
 ParentDeathScalar(scope,"supervisor_handle_held",v.supervisor_handle_held);
 ParentDeathScalar(scope,"worker_handle_held",v.worker_handle_held);
 ParentDeathScalar(scope,"supervisor_process_id_queried",v.supervisor_process_id_queried);
 ParentDeathScalar(scope,"worker_process_id_queried",v.worker_process_id_queried);
 ParentDeathScalar(scope,"supervisor_creation_time_queried",v.supervisor_creation_time_queried);
 ParentDeathScalar(scope,"worker_creation_time_queried",v.worker_creation_time_queried);
 ParentDeathScalar(scope,"supervisor_image_queried",v.supervisor_image_queried);
 ParentDeathScalar(scope,"worker_image_queried",v.worker_image_queried);
 ParentDeathScalar(scope,"supervisor_image_matches_pin",v.supervisor_image_matches_pin);
 ParentDeathScalar(scope,"worker_image_matches_pin",v.worker_image_matches_pin);
 ParentDeathScalar(scope,"native_shared_identities_match",v.native_shared_identities_match);
 ParentDeathScalar(scope,"control_identities_match",v.control_identities_match);
 ParentDeathScalar(scope,"supervisor_alive_from_held_handle",v.supervisor_alive_from_held_handle);
 ParentDeathScalar(scope,"worker_alive_from_held_handle",v.worker_alive_from_held_handle);
 SerializeParentDeath(scope+".started",v.started);
 SerializeParentDeath(scope+".finished",v.finished);
}
void SerializeParentDeath(const std::string& scope,const death::TestedJobEvidence& v) {
 ParentDeathScalar(scope,"created_by_parent_only",v.created_by_parent_only);
 ParentDeathScalar(scope,"not_inherited_by_outer",v.not_inherited_by_outer);
 ParentDeathScalar(scope,"not_duplicated_to_outer",v.not_duplicated_to_outer);
 ParentDeathScalar(scope,"not_opened_by_outer",v.not_opened_by_outer);
 ParentDeathScalar(scope,"no_retained_outer_handle",v.no_retained_outer_handle);
 ParentDeathScalar(scope,"source_ownership_premise_reviewed",v.source_ownership_premise_reviewed);
 ParentDeathScalar(scope,"empty_query_attempted",v.empty_query_attempted);
 ParentDeathScalar(scope,"active_available",v.active_available);
 ParentDeathScalar(scope,"active_processes",v.active_processes);
 ParentDeathScalar(scope,"unavailable_reason",v.unavailable_reason);
 ParentDeathScalar(scope,"error",v.error);
}
void SerializeParentDeath(const std::string& scope,const death::OuterEvidence& v) {
 SerializeParentDeath(scope+".identity",v.identity);
 SerializeParentDeath(scope+".created_parent",v.created_parent);
 ParentDeathScalar(scope,"own_handle_held",v.own_handle_held);
 ParentDeathScalar(scope,"identity_checked",v.identity_checked);
 ParentDeathScalar(scope,"image_pinned",v.image_pinned);
 ParentDeathScalar(scope,"image_hash_matched",v.image_hash_matched);
 ParentDeathScalar(scope,"alive_before_kill",v.alive_before_kill);
 ParentDeathScalar(scope,"alive_after_final",v.alive_after_final);
 ParentDeathScalar(scope,"parent_created_by_outer",v.parent_created_by_outer);
 ParentDeathScalar(scope,"parent_created_in_observer_job",v.parent_created_in_observer_job);
 ParentDeathScalar(scope,"parent_handle_held",v.parent_handle_held);
 ParentDeathScalar(scope,"parent_identity_checked",v.parent_identity_checked);
 ParentDeathScalar(scope,"parent_image_matches_pin",v.parent_image_matches_pin);
 ParentDeathScalar(scope,"observer_job_cookie",v.observer_job_cookie);
 ParentDeathScalar(scope,"observer_job_created_by_outer",v.observer_job_created_by_outer);
 ParentDeathScalar(scope,"observer_job_handle_held",v.observer_job_handle_held);
 ParentDeathScalar(scope,"observer_job_held_until_empty",v.observer_job_held_until_empty);
 ParentDeathScalar(scope,"parent_membership_from_held_handle",v.parent_membership_from_held_handle);
 ParentDeathScalar(scope,"supervisor_membership_from_held_handle",v.supervisor_membership_from_held_handle);
 ParentDeathScalar(scope,"worker_membership_from_held_handle",v.worker_membership_from_held_handle);
 SerializeParentDeath(scope+".parent_membership_query",v.parent_membership_query);
 SerializeParentDeath(scope+".supervisor_membership_query",v.supervisor_membership_query);
 SerializeParentDeath(scope+".worker_membership_query",v.worker_membership_query);
 ParentDeathScalar(scope,"parent_in_observer_job",v.parent_in_observer_job);
 ParentDeathScalar(scope,"supervisor_in_observer_job",v.supervisor_in_observer_job);
 ParentDeathScalar(scope,"worker_in_observer_job",v.worker_in_observer_job);
 SerializeParentDeath(scope+".observer_before_query",v.observer_before_query);
 SerializeParentDeath(scope+".observer_empty_query",v.observer_empty_query);
 ParentDeathScalar(scope,"observer_active_before",v.observer_active_before);
 ParentDeathScalar(scope,"observer_active_after",v.observer_active_after);
 ParentDeathScalar(scope,"observer_job_closed_before_empty",v.observer_job_closed_before_empty);
 ParentDeathScalar(scope,"emergency_cleanup",v.emergency_cleanup);
 ParentDeathScalar(scope,"final_observation_attempted",v.final_observation_attempted);
 ParentDeathScalar(scope,"error",v.error);
 ParentDeathScalar(scope,"cleanup_error",v.cleanup_error);
 ParentDeathScalar(scope,"protocol_error",v.protocol_error);
 ParentDeathScalar(scope,"transport_error",v.transport_error);
 SerializeParentDeath(scope+".started",v.started);
 SerializeParentDeath(scope+".memberships_checked",v.memberships_checked);
 SerializeParentDeath(scope+".observer_empty_observed",v.observer_empty_observed);
 SerializeParentDeath(scope+".finished",v.finished);
}
void SerializeParentDeath(const std::string& scope,const death::ParentKillEvidence& v) {
 SerializeParentDeath(scope+".caller",v.caller);
 SerializeParentDeath(scope+".target",v.target);
 ParentDeathScalar(scope,"outer_owned_call",v.outer_owned_call);
 ParentDeathScalar(scope,"held_created_parent_handle",v.held_created_parent_handle);
 ParentDeathScalar(scope,"exact_pinned_parent_handle",v.exact_pinned_parent_handle);
 ParentDeathScalar(scope,"parent_alive_from_held_handle",v.parent_alive_from_held_handle);
 ParentDeathScalar(scope,"supervisor_alive_from_held_handle",v.supervisor_alive_from_held_handle);
 ParentDeathScalar(scope,"worker_alive_from_held_handle",v.worker_alive_from_held_handle);
 ParentDeathScalar(scope,"attempted",v.attempted);
 ParentDeathScalar(scope,"terminate_process_returned_success",v.terminate_process_returned_success);
 ParentDeathScalar(scope,"kill_count",v.kill_count);
 ParentDeathScalar(scope,"requested_exit_code",v.requested_exit_code);
 ParentDeathScalar(scope,"error",v.error);
 SerializeParentDeath(scope+".before",v.before);
 SerializeParentDeath(scope+".called",v.called);
 SerializeParentDeath(scope+".returned",v.returned);
 ParentDeathScalar(scope,"raw_shared_outcome_before",v.raw_shared_outcome_before);
 ParentDeathScalar(scope,"raw_shared_outcome_after",v.raw_shared_outcome_after);
 ParentDeathScalar(scope,"shared_worker_exit_before",v.shared_worker_exit_before);
 ParentDeathScalar(scope,"shared_worker_exit_after",v.shared_worker_exit_after);
 ParentDeathScalar(scope,"raw_shared_payload_stable_before",v.raw_shared_payload_stable_before);
 ParentDeathScalar(scope,"raw_shared_payload_stable_after",v.raw_shared_payload_stable_after);
}
void SerializeParentDeath(const std::string& scope,const death::ParentDeathTree& v) {
 SerializeParentDeath(scope+".pins",v.pins);
 SerializeParentDeath(scope+".started",v.started);
 SerializeParentDeath(scope+".parent_exited",v.parent_exited);
 SerializeParentDeath(scope+".supervisor_exited",v.supervisor_exited);
 SerializeParentDeath(scope+".worker_exited",v.worker_exited);
 SerializeParentDeath(scope+".finished",v.finished);
 ParentDeathScalar(scope,"parent_exit_observed",v.parent_exit_observed);
 ParentDeathScalar(scope,"supervisor_exit_observed",v.supervisor_exit_observed);
 ParentDeathScalar(scope,"worker_exit_observed",v.worker_exit_observed);
 ParentDeathScalar(scope,"identities_rechecked_from_held_handles",v.identities_rechecked_from_held_handles);
 ParentDeathScalar(scope,"parent_exit",v.parent_exit);
 ParentDeathScalar(scope,"error",v.error);
}
void SerializeParentDeath(const std::string& scope,const death::ParentDeathEvidence& v) {
 SerializeParentDeath(scope+".tree",v.tree);
 SerializeParentDeath(scope+".process",v.process);
 SerializeParentDeath(scope+".tested_job",v.tested_job);
 ParentDeathScalar(scope,"ordinary_run_succeeded",v.ordinary_run_succeeded);
 ParentDeathScalar(scope,"close_attempted",v.close_attempted);
 ParentDeathScalar(scope,"close_completed",v.close_completed);
 ParentDeathScalar(scope,"close_error",v.close_error);
 ParentDeathScalar(scope,"probe_invocations",v.probe_invocations);
 ParentDeathScalar(scope,"listener_starts",v.listener_starts);
}
void SerializeParentDeath(const std::string& scope,const death::OuterSentinelEvidence& v) {
 ParentDeathScalar(scope,"represented",v.represented);
 SerializeParentDeath(scope+".identity",v.identity);
 SerializeParentDeath(scope+".parent_identity",v.parent_identity);
 ParentDeathScalar(scope,"own_job_cookie",v.own_job_cookie);
 ParentDeathScalar(scope,"private_stop_event_cookie",v.private_stop_event_cookie);
 ParentDeathScalar(scope,"signaled_stop_event_cookie",v.signaled_stop_event_cookie);
 ParentDeathScalar(scope,"before_observer_job_cookie",v.before_observer_job_cookie);
 ParentDeathScalar(scope,"at_empty_observer_job_cookie",v.at_empty_observer_job_cookie);
 ParentDeathScalar(scope,"handle_held",v.handle_held);
 ParentDeathScalar(scope,"identity_checked_before",v.identity_checked_before);
 ParentDeathScalar(scope,"identity_checked_after",v.identity_checked_after);
 ParentDeathScalar(scope,"image_matches_pin_before",v.image_matches_pin_before);
 ParentDeathScalar(scope,"image_matches_pin_after",v.image_matches_pin_after);
 ParentDeathScalar(scope,"outer_created",v.outer_created);
 ParentDeathScalar(scope,"own_job_created_by_outer",v.own_job_created_by_outer);
 ParentDeathScalar(scope,"own_job_held_until_empty",v.own_job_held_until_empty);
 ParentDeathScalar(scope,"created_in_own_job",v.created_in_own_job);
 ParentDeathScalar(scope,"own_job_membership_confirmed",v.own_job_membership_confirmed);
 ParentDeathScalar(scope,"private_stop_event_created_by_outer",v.private_stop_event_created_by_outer);
 ParentDeathScalar(scope,"private_stop_event_held",v.private_stop_event_held);
 ParentDeathScalar(scope,"alive_before",v.alive_before);
 ParentDeathScalar(scope,"alive_at_observer_job_empty",v.alive_at_observer_job_empty);
 ParentDeathScalar(scope,"alive_after",v.alive_after);
 ParentDeathScalar(scope,"before_membership_from_held_handle",v.before_membership_from_held_handle);
 ParentDeathScalar(scope,"at_empty_membership_from_held_handle",v.at_empty_membership_from_held_handle);
 ParentDeathScalar(scope,"before_is_in_observer_job",v.before_is_in_observer_job);
 ParentDeathScalar(scope,"at_empty_is_in_observer_job",v.at_empty_is_in_observer_job);
 ParentDeathScalar(scope,"stopped_by_private_event",v.stopped_by_private_event);
 ParentDeathScalar(scope,"exit_observed",v.exit_observed);
 ParentDeathScalar(scope,"emergency_cleanup",v.emergency_cleanup);
 ParentDeathScalar(scope,"own_job_closed_before_empty",v.own_job_closed_before_empty);
 SerializeParentDeath(scope+".own_job_membership_query",v.own_job_membership_query);
 SerializeParentDeath(scope+".before_membership_query",v.before_membership_query);
 SerializeParentDeath(scope+".at_empty_membership_query",v.at_empty_membership_query);
 SerializeParentDeath(scope+".stop_signal",v.stop_signal);
 SerializeParentDeath(scope+".own_job_empty_query",v.own_job_empty_query);
 ParentDeathScalar(scope,"stop_count",v.stop_count);
 ParentDeathScalar(scope,"exit_code",v.exit_code);
 ParentDeathScalar(scope,"own_job_active_processes",v.own_job_active_processes);
 ParentDeathScalar(scope,"error",v.error);
 SerializeParentDeath(scope+".started",v.started);
 SerializeParentDeath(scope+".alive_before_at",v.alive_before_at);
 SerializeParentDeath(scope+".at_observer_job_empty",v.at_observer_job_empty);
 SerializeParentDeath(scope+".alive_after_at",v.alive_after_at);
 SerializeParentDeath(scope+".stop_at",v.stop_at);
 SerializeParentDeath(scope+".exited_at",v.exited_at);
 SerializeParentDeath(scope+".own_job_empty_at",v.own_job_empty_at);
 SerializeParentDeath(scope+".finished_at",v.finished_at);
}
void SerializeParentDeath(const std::string& scope,const death::Evidence& v) {
 SerializeParentDeath(scope+".initial",v.initial);
 SerializeParentDeath(scope+".midpoint",v.midpoint);
 SerializeParentDeath(scope+".final",v.final);
 SerializeParentDeath(scope+".install",v.install);
 SerializeParentDeath(scope+".budget",v.budget);
 SerializeParentDeath(scope+".release",v.release);
 SerializeParentDeath(scope+".park",v.park);
 SerializeParentDeath(scope+".control",v.control);
 SerializeParentDeath(scope+".transfer",v.transfer);
 SerializeParentDeath(scope+".outer",v.outer);
 SerializeParentDeath(scope+".kill",v.kill);
 SerializeParentDeath(scope+".fault",v.fault);
 SerializeParentDeath(scope+".sentinel",v.sentinel);
}
void SerializeParentDeath(const std::string& scope,const death::Assessment& v) {
 ParentDeathScalar(scope,"release_admissible",v.release_admissible);
 ParentDeathScalar(scope,"budget_admissible",v.budget_admissible);
 ParentDeathScalar(scope,"park_observed",v.park_observed);
 ParentDeathScalar(scope,"control_admissible",v.control_admissible);
 ParentDeathScalar(scope,"transfer_admissible",v.transfer_admissible);
 ParentDeathScalar(scope,"kill_admissible",v.kill_admissible);
 ParentDeathScalar(scope,"parent_death_observed",v.parent_death_observed);
 ParentDeathScalar(scope,"outer_job_empty",v.outer_job_empty);
 ParentDeathScalar(scope,"six_keys_absent",v.six_keys_absent);
 ParentDeathScalar(scope,"sentinel_survived",v.sentinel_survived);
 ParentDeathScalar(scope,"sentinel_reaped",v.sentinel_reaped);
 ParentDeathScalar(scope,"cleanup_sample_accepted",v.cleanup_sample_accepted);
 ParentDeathScalar(scope,"source_ownership_premise",v.source_ownership_premise);
 ParentDeathScalar(scope,"ordinary_run_succeeded",v.ordinary_run_succeeded);
 ParentDeathScalar(scope,"process_identity_proved",v.process_identity_proved);
 ParentDeathScalar(scope,"pid_attribution_proved",v.pid_attribution_proved);
 ParentDeathScalar(scope,"hard_deadline_proved",v.hard_deadline_proved);
 ParentDeathScalar(scope,"persistent_network_fail_closed_proved",v.persistent_network_fail_closed_proved);
 ParentDeathScalar(scope,"production_authorized",v.production_authorized);
 ParentDeathScalar(scope,"exclusive_kill_on_close_causality_proved",v.exclusive_kill_on_close_causality_proved);
}
void PrintParentDeathRaw(const char* scope,const death_windows::RawNativeMetadata& r) {
 std::cout<<"CNG_COMMITTED_PARENT_DEATH_RAW_NATIVE scope="<<scope
  <<" magic="<<r.magic<<" bytes="<<r.bytes<<" parent_pid="<<r.parent_pid<<" parent_created="<<r.parent_created
  <<" supervisor_pid="<<r.supervisor_pid<<" supervisor_created="<<r.supervisor_created
  <<" worker_pid="<<r.worker_pid<<" worker_created="<<r.worker_created
  <<" execution_ms="<<r.execution_ms<<" cleanup_ms="<<r.cleanup_ms<<" started="<<r.started
  <<" outcome="<<r.outcome<<" worker_error="<<r.worker_error<<" supervisor_error="<<r.supervisor_error
  <<" cleanup_error="<<r.cleanup_error<<" worker_exit="<<r.worker_exit<<'\n';
}
void PrintParentDeathReaderDiagnostics(const char* scope,const death_windows::ReaderDiagnostics& d) {
 std::cout<<"CNG_COMMITTED_PARENT_DEATH_READER_DATA scope="<<scope<<" payload_stable="<<d.payload_stable
  <<" validation_error="<<d.validation_error<<" worker_primary_error="<<d.worker_primary_error
  <<" worker_primary_label_hex="<<ParentDeathHex(d.worker_primary_label.data(),d.worker_primary_label.size())<<'\n';
}
__declspec(noinline) void PrintParentDeath(const death::Evidence& e,const death_windows::AdapterEvidence& adapter,const std::string& nonce,DWORD primary) {
 const auto a=death::Assess(e);const bool accepted=a.cleanup_sample_accepted&&!primary;
 std::cout<<"CNG_COMMITTED_PARENT_DEATH_V1 nonce="<<nonce<<" primary_error="<<primary
  <<" cleanup_sample_accepted="<<accepted<<" raw_cleanup_sample_accepted="<<a.cleanup_sample_accepted
  <<" ordinary_run_succeeded="<<a.ordinary_run_succeeded<<" process_identity_proved="<<a.process_identity_proved
  <<" pid_attribution_proved="<<a.pid_attribution_proved<<" hard_deadline_proved="<<a.hard_deadline_proved
  <<" persistent_network_fail_closed_proved="<<a.persistent_network_fail_closed_proved
  <<" production_authorized="<<a.production_authorized
  <<" exclusive_kill_on_close_causality_proved="<<a.exclusive_kill_on_close_causality_proved<<'\n';
 SerializeParentDeath("evidence",e);SerializeParentDeath("assessment",a);
 PrintParentDeathRaw("before",adapter.before);PrintParentDeathRaw("after",adapter.after);
 PrintParentDeathReaderDiagnostics("initial",adapter.initial_reader);PrintParentDeathReaderDiagnostics("midpoint",adapter.midpoint_reader);PrintParentDeathReaderDiagnostics("final",adapter.final_reader);
 std::cout<<"CNG_COMMITTED_PARENT_DEATH_PAYLOAD final_payload_stable="<<adapter.final_payload_stable
  <<" install_published="<<adapter.install_published<<" fault_gate="<<adapter.fault_gate<<" park_published="<<adapter.park_published
  <<" worker_primary_error="<<adapter.worker_primary_error<<" worker_primary_label_hex="<<ParentDeathHex(adapter.worker_primary_label.data(),adapter.worker_primary_label.size())<<'\n';
 std::cout<<"CNG_COMMITTED_PARENT_DEATH_ADAPTER parent_created="<<adapter.parent_created
  <<" control_copied="<<adapter.control_copied<<" partial_control_copied_after_settled="<<adapter.partial_control_copied_after_settled
  <<" parent_control_error="<<adapter.parent_control_error<<" primary_error="<<adapter.primary_error
  <<" control_magic="<<adapter.control_magic<<" control_bytes="<<adapter.control_bytes<<" control_version="<<adapter.control_version
  <<" protocol_version_valid="<<adapter.protocol_version_valid
  <<" emergency_terminate_observer_attempted="<<adapter.emergency_terminate_observer_attempted
  <<" emergency_terminate_observer_succeeded="<<adapter.emergency_terminate_observer_succeeded
  <<" emergency_terminate_observer_error="<<adapter.emergency_terminate_observer_error
  <<" sentinel_local_duplicate_count="<<adapter.sentinel_local_duplicate_count
  <<" parent_source_fault_job_tag="<<adapter.parent_source_fault_job_tag
  <<" source_tag_semantics=PARENT_LOCAL_SOURCE_TAG_NEVER_INTERPRETED_AS_OUTER_HANDLE\n";
 SerializeParentDeath("adapter.sentinel_local_duplicate",adapter.sentinel_local_duplicate);
 std::cout<<"CNG_COMMITTED_PARENT_DEATH_SCOPE tested_fault_job_after_parent_death="
  <<(e.fault.tested_job.unavailable_reason==death::TestedJobUnavailableReason::OWNER_TERMINATED_NO_RETAINED_HANDLE?"UNAVAILABLE_OWNER_TERMINATED_NO_RETAINED_HANDLE":"NOT_ESTABLISHED")
  <<" generic_fault_process_job_empty_scope=OUTER_OBSERVER_JOB"
  <<" outer_total_ms_scope=SUCCESS_ADMISSION_BUDGET_NOT_HARD_RUNTIME_BOUND"
  <<" tested_fault_job_query_performed="<<e.fault.tested_job.empty_query_attempted
  <<" tested_fault_job_active_available="<<e.fault.tested_job.active_available
  <<" tested_fault_job_active="<<e.fault.tested_job.active_processes
  <<" source_ownership_premise_source=REVIEWED_ALLOWLIST_AND_HANDLE_LIFETIME_SOURCE"
  <<" parent_source_process_transfer_count="<<e.transfer.duplicate_call_count
  <<" local_sentinel_duplicate_count="<<adapter.sentinel_local_duplicate_count
  <<" actual_exit_source=GET_EXIT_CODE_PROCESS_AFTER_SIGNALED_HELD_PROCESS_WAIT"
  <<" inner_membership_source=FROZEN_SUPERVISOR_READY_AFTER_CREATION_TIME_CHECK"
  <<" install_api_status_source=SUCCESSFUL_UNCHANGED_INSTALL_RETURN"
  <<" worker_after_acknowledgement=FIXED_SLEEP_45000_WITHOUT_COOPERATION"
  <<" sentinel_safety_ms="<<death_windows::kSentinelSafetyMs
  <<" sentinel_allowlist=PRIVATE_STOP_PRIVATE_READY_READONLY_OUTER"
  <<" parent_allowlist=NATIVE_MAPPING_CONTROL_MAPPING_READONLY_OUTER_READY_ABORT_READONLY_SENTINEL"
  <<" legacy_oracle_changed=0\n";
 std::cout<<"END CNG_COMMITTED_PARENT_DEATH_V1 result="<<(accepted?"EXPECTED_PARENT_DEATH_CLEANUP_SAMPLE":"PARENT_DEATH_CLEANUP_NOT_ESTABLISHED")
  <<" cleanup_sample_accepted="<<accepted<<" process_identity_proved=0 pid_attribution_proved=0 hard_deadline_proved=0 persistent_network_fail_closed_proved=0 production_authorized=0 exclusive_kill_on_close_causality_proved=0 legacy_oracle_changed=0\n";
}
bool ValidParentDeathNonce(const std::string& value) noexcept {
 if(value.size()!=32)return false;for(char c:value)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;return true;
}
} // namespace
#endif
int wmain(int argc,wchar_t** argv) {
#if defined(CNG_ENABLE_LAB_APPLY)
 try{int code=0;if(death_windows::DispatchSentinel(argc,argv,kParentDeathSettings,code))return code;
  if(ParentDeathParentRole(argc,argv,code))return code;
  if(native::Dispatch<ParentDeathPayload>(argc,argv,kParentDeathSettings,ParentDeathWorker,code))return code;}
 catch(const std::exception& e){std::cerr<<"COMMITTED_PARENT_DEATH_INTERNAL_ABORT: "<<e.what()<<'\n';return 12;}
#endif
 if(argc==1){std::cout<<"CNG_COMMITTED_PARENT_DEATH_V1 dry_run=1 scenario=ParentDeathAfterReadback probe_invocations=0 listener_starts=0\n";return 0;}
 if(argc!=4||wcscmp(argv[1],L"--lab-apply")||wcscmp(argv[2],L"--run-nonce"))return 2;
 std::string nonce;for(const auto c:std::wstring(argv[3])){if(c>127)return 2;nonce.push_back(static_cast<char>(c));}
#if !defined(CNG_ENABLE_LAB_APPLY)
 std::cerr<<"COMMITTED_PARENT_DEATH_APPLY_DISABLED_IN_BUILD\n";return 2;
#else
 if(!ValidParentDeathNonce(nonce))return 2;
 auto evidence=std::make_unique<death::Evidence>();auto adapter=std::make_unique<death_windows::AdapterEvidence>();DWORD primary=0;
 try {
  RequireParentDeathEnvironment();const auto image_hash=committed_windows::ExpectedImageHash();
  std::cout<<"CNG_COMMITTED_PARENT_DEATH_IMAGE expected_sha256="<<image_hash<<" source=CNG_COMMITTED_EXIT_EXE_SHA256 sharing=READ_ONLY_UNTIL_HELD_PINS_FINISH\n";
  ScopedHandle target_pin,other_pin;
  VerifyLabOnlyPreconditions(cng::p0::diagnostic_binding::kTargetPath,cng::p0::diagnostic_binding::kNonTargetPath,target_pin,other_pin,false);
  std::wcout<<L"Type EXACTLY: "<<kParentDeathConfirm<<L"\n> "<<std::flush;
  std::wstring confirmation;if(!std::getline(std::wcin,confirmation)||confirmation!=kParentDeathConfirm)throw std::runtime_error("COMMITTED_PARENT_DEATH_OPERATOR_ACK_MISSING");
  RequireNoLiveNetworkAdapters();primary=ParentDeathOuterRole(image_hash,nonce,*evidence,*adapter);
 }catch(const native::Error& e){primary=e.code?e.code:ERROR_GEN_FAILURE;std::cerr<<"COMMITTED_PARENT_DEATH_ABORT: "<<e.what()<<" code="<<primary<<'\n';}
 catch(const std::exception& e){primary=ERROR_UNHANDLED_EXCEPTION;std::cerr<<"COMMITTED_PARENT_DEATH_ABORT: "<<e.what()<<'\n';}
 PrintParentDeath(*evidence,*adapter,nonce,primary);
 return !primary&&death::Assess(*evidence).cleanup_sample_accepted?3:2;
#endif
}
