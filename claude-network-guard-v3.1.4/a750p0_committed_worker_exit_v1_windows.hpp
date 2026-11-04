#pragma once
// New, isolated parent adapter. Shared/Spawn/Supervisor/Worker remain the exact
// legacy implementation; this adapter adds held-handle facts and one parent hook.
#include "a750p0_committed_worker_exit_v1.hpp"
#include "a750p0_supervised_worker_windows.hpp"
#include <wincrypt.h>
#include <exception>

namespace cng::p0::committed_worker_exit_v1::windows {
namespace native = cng::p0::native;
inline Moment Now() noexcept {
 FILETIME t{};GetSystemTimePreciseAsFileTime(&t);
 return {(static_cast<std::uint64_t>(t.dwHighDateTime)<<32)|t.dwLowDateTime,GetTickCount64()};
}
inline Identity HeldIdentity(HANDLE h) {
 const auto pid=GetProcessId(h);native::Require(pid!=0,"committed_exit_held_process_id");
 return {pid,native::Created(h)};
}
inline bool Alive(HANDLE h) noexcept {return WaitForSingleObject(h,0)==WAIT_TIMEOUT;}
inline void Recheck(HANDLE h,const Identity& expected) {
 native::Require(Same(HeldIdentity(h),expected),"committed_exit_held_identity_changed");
}
inline bool UpperHash(const std::string& s) noexcept {
 if(s.size()!=64)return false;
 for(char c:s)if(!((c>='0'&&c<='9')||(c>='A'&&c<='F')))return false;
 return true;
}
inline std::string HashPinnedImage(HANDLE image) {
 LARGE_INTEGER zero{};native::Require(SetFilePointerEx(image,zero,nullptr,FILE_BEGIN)!=FALSE,"committed_exit_image_seek");
 struct Crypto {
  HCRYPTPROV provider=0;HCRYPTHASH hash=0;
  ~Crypto(){if(hash)CryptDestroyHash(hash);if(provider)CryptReleaseContext(provider,0);}
 } c;
 native::Require(CryptAcquireContextW(&c.provider,nullptr,nullptr,PROV_RSA_AES,CRYPT_VERIFYCONTEXT)!=FALSE,"committed_exit_crypto_provider");
 native::Require(CryptCreateHash(c.provider,CALG_SHA_256,0,0,&c.hash)!=FALSE,"committed_exit_crypto_hash");
 std::array<BYTE,16384> buffer{};
 for(;;){DWORD count=0;native::Require(ReadFile(image,buffer.data(),static_cast<DWORD>(buffer.size()),&count,nullptr)!=FALSE,"committed_exit_image_read");
  if(!count)break;native::Require(CryptHashData(c.hash,buffer.data(),count,0)!=FALSE,"committed_exit_image_hash");}
 std::array<BYTE,32> bytes{};DWORD count=static_cast<DWORD>(bytes.size());
 native::Require(CryptGetHashParam(c.hash,HP_HASHVAL,bytes.data(),&count,0)!=FALSE&&count==bytes.size(),"committed_exit_image_digest");
 const char digits[]="0123456789ABCDEF";std::string value;value.reserve(64);
 for(auto b:bytes){value.push_back(digits[b>>4]);value.push_back(digits[b&15]);}return value;
}
inline std::string ExpectedImageHash() {
 std::array<wchar_t,65> value{};
 const auto n=GetEnvironmentVariableW(L"CNG_COMMITTED_EXIT_EXE_SHA256",value.data(),static_cast<DWORD>(value.size()));
 native::Require(n==64,"committed_exit_expected_image_hash_required");
 std::string s;s.reserve(64);for(DWORD i=0;i<n;++i){native::Require(value[i]<=127,"committed_exit_expected_hash_ascii");s.push_back(static_cast<char>(value[i]));}
 native::Require(UpperHash(s),"committed_exit_expected_hash_shape");return s;
}
template<class Payload> struct ObservedRun : native::RunResult<Payload> {
 TreeEvidence tree{};
};
// Hook runs only after the parent has fixed both child identities and granted
// the normal Worker start. It may observe activity, run an independent reader,
// and release the new payload gate. A failed hook is an explicit failed run.
template<class Payload,class Hook>
#if defined(_MSC_VER)
__declspec(noinline)
#endif
ObservedRun<Payload> RunObserved(const native::Settings& settings,const Payload& initial,
                               const std::string& expected_image_hash,Hook hook) {
 static_assert(std::is_trivially_copyable_v<Payload>);
 native::Require(settings.execution_ms>0&&settings.cleanup_ms>0&&settings.cleanup_ms<=10000&&
  settings.execution_ms<=60000-settings.cleanup_ms,"committed_exit_bounded_settings");
 native::Require(UpperHash(expected_image_hash),"committed_exit_expected_hash_invalid");
 ObservedRun<Payload> result;result.tree.started=Now();
 const auto own=native::OwnExe(settings);
 native::Handle image_pin(CreateFileW(own.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));
 native::Require(image_pin.Valid(),"committed_exit_pin_self_image");
 native::Require(HashPinnedImage(image_pin.value)==expected_image_hash,"committed_exit_exact_reviewed_image_hash");
 SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
 native::Handle mapping(CreateFileMappingW(INVALID_HANDLE_VALUE,&sa,PAGE_READWRITE,0,static_cast<DWORD>(sizeof(native::Shared<Payload>)),nullptr));
 native::Require(mapping.Valid(),"committed_exit_shared_mapping");native::View<Payload> view(mapping.value);
 auto& s=*new(view.data) native::Shared<Payload>{};s.payload=initial;
 s.execution_ms=settings.execution_ms;s.cleanup_ms=settings.cleanup_ms;
 s.parent_pid=GetCurrentProcessId();s.parent_created=native::Created(GetCurrentProcess());
 native::Handle worker_ready=native::Event(),supervisor_ready=native::Event();
 native::Handle parent_release=native::Event(),worker_release=native::Event();
 native::Handle activity=native::Event(),parent=native::SelfObservation();native::Job rescue;
 native::Child supervisor;native::Handle worker;
 const auto started=GetTickCount64();const DWORD limit=settings.execution_ms+settings.cleanup_ms;
 auto record_failure=[&](DWORD error) noexcept {
  if(!result.error)result.error=error?error:ERROR_GEN_FAILURE;
  if(!result.tree.error)result.tree.error=result.error;
  result.tree.emergency_cleanup=true;
 };
 try {
  auto made=native::Spawn(settings,L"--p0-supervisor",
   {mapping.value,worker_ready.value,supervisor_ready.value,parent_release.value,worker_release.value,parent.value,activity.value},
   rescue,[&](DWORD pid,ULONGLONG created){s.supervisor_pid=pid;s.supervisor_created=created;});
  supervisor.process=std::move(made.process);supervisor.thread=std::move(made.thread);supervisor.pid=made.pid;
  HANDLE ready[]={supervisor.process.value,supervisor_ready.value};
  native::Require(WaitForMultipleObjects(2,ready,FALSE,native::Remaining(started,settings.execution_ms))==WAIT_OBJECT_0+1,"committed_exit_supervisor_ready");
  worker=native::Handle(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,s.worker_pid));
  native::Require(worker.Valid(),"committed_exit_hold_worker");
  auto& p=result.tree.pins;
  p.parent=HeldIdentity(parent.value);p.supervisor=HeldIdentity(supervisor.process.value);p.worker=HeldIdentity(worker.value);
  p.parent_handle_held=parent.Valid();p.supervisor_handle_held=supervisor.process.Valid();p.worker_handle_held=worker.Valid();
  Recheck(parent.value,{s.parent_pid,s.parent_created});p.parent_identity_checked=true;
  Recheck(supervisor.process.value,{s.supervisor_pid,s.supervisor_created});p.supervisor_identity_checked=true;
  Recheck(worker.value,{s.worker_pid,s.worker_created});p.worker_identity_checked=true;
  p.parent_image_pinned=image_pin.Valid();p.image_hash_matched=true;
  native::VerifyImage(supervisor.process.value,settings);p.supervisor_image_matches_pin=true;
  native::VerifyImage(worker.value,settings);p.worker_image_matches_pin=true;
  native::Require(native::InJob(supervisor.process.value,rescue.handle.value),"committed_exit_supervisor_rescue_membership");
  p.supervisor_created_in_rescue_job=true;
  // Supervisor-ready is published only after legacy Spawn has successfully
  // checked the Worker's creation-time inner Job assignment, before callback.
  p.worker_created_in_inner_job=true;
  p.worker_in_rescue_job=native::InJob(worker.value,rescue.handle.value);
  p.parent_alive_when_pinned=Alive(parent.value);
  native::Require(p.worker_in_rescue_job&&p.parent_alive_when_pinned&&Alive(worker.value)&&Alive(supervisor.process.value)&&rescue.Active()==2,"committed_exit_exact_live_pair");
  p.pinned=Now();native::Require(ValidPins(p),"committed_exit_complete_pins");
  native::Require(SetEvent(parent_release.value)!=FALSE,"committed_exit_start_worker");
  hook(s,p,worker.value,supervisor.process.value,parent.value,activity.value,started);
  // Observe the Worker first so recorded observation stamps preserve the
  // causal Worker-exit -> Supervisor-exit ordering without inventing times.
  native::Require(WaitForSingleObject(worker.value,native::Remaining(started,limit))==WAIT_OBJECT_0,"committed_exit_worker_wait");
  result.worker_exit_observed=true;result.tree.worker_exit_observed=true;result.tree.worker_exited=Now();
  native::Require(GetExitCodeProcess(worker.value,&result.worker_exit)!=FALSE,"committed_exit_worker_exit_code");
  native::Require(WaitForSingleObject(supervisor.process.value,native::Remaining(started,limit))==WAIT_OBJECT_0,"committed_exit_supervisor_wait");
  result.tree.supervisor_exit_observed=true;result.tree.supervisor_exited=Now();
  native::Require(GetExitCodeProcess(supervisor.process.value,&result.supervisor_exit)!=FALSE,"committed_exit_supervisor_exit_code");
  result.job_empty=rescue.EmptyBefore(started,limit);
  native::Require(result.job_empty,"committed_exit_rescue_empty_before_close");
 } catch(const native::Error& e){record_failure(e.code);}
 catch(const std::exception&){record_failure(ERROR_UNHANDLED_EXCEPTION);}
 catch(...){record_failure(ERROR_UNHANDLED_EXCEPTION);}
 if(result.tree.emergency_cleanup){
  // This is an explicit failed cleanup route, never the tested success path.
  const auto cleanup_started=GetTickCount64();
  if(!TerminateJobObject(rescue.handle.value,98)&&!result.cleanup_error)result.cleanup_error=GetLastError();
  if(worker.Valid()&&WaitForSingleObject(worker.value,native::Remaining(cleanup_started,settings.cleanup_ms))==WAIT_OBJECT_0){
   result.worker_exit_observed=true;result.tree.worker_exit_observed=true;result.tree.worker_exited=Now();
   if(!GetExitCodeProcess(worker.value,&result.worker_exit)&&!result.cleanup_error)result.cleanup_error=GetLastError();}
  if(supervisor.process.Valid()&&WaitForSingleObject(supervisor.process.value,native::Remaining(cleanup_started,settings.cleanup_ms))==WAIT_OBJECT_0){
   result.tree.supervisor_exit_observed=true;result.tree.supervisor_exited=Now();
   if(!GetExitCodeProcess(supervisor.process.value,&result.supervisor_exit)&&!result.cleanup_error)result.cleanup_error=GetLastError();}
  try{result.job_empty=rescue.EmptyBefore(cleanup_started,settings.cleanup_ms);}catch(const native::Error& e){if(!result.cleanup_error)result.cleanup_error=e.code;}
 }
 try {
  result.tree.rescue_active_processes=rescue.Active();result.tree.rescue_job_query_succeeded=true;
  result.tree.rescue_job_held_until_empty=rescue.handle.Valid()&&result.job_empty&&result.tree.rescue_active_processes==0;
  if(result.tree.rescue_job_held_until_empty)result.tree.job_empty_observed=Now();
  result.tree.parent_alive_at_finish=Alive(parent.value);
  if(worker.Valid()&&supervisor.process.Valid()){
   Recheck(parent.value,result.tree.pins.parent);Recheck(supervisor.process.value,result.tree.pins.supervisor);Recheck(worker.value,result.tree.pins.worker);
   result.tree.identities_rechecked_from_held_handles=true;}
 }catch(const native::Error& e){record_failure(e.code);}
 result.payload_stable=result.worker_exit_observed&&result.job_empty;
 if(result.payload_stable)result.payload=s.payload;
 result.outcome=static_cast<native::Outcome>(InterlockedCompareExchange(&s.outcome,0,0));
 result.worker_error=s.worker_error;result.supervisor_error=s.supervisor_error;
 if(!result.error)result.error=s.supervisor_error?s.supervisor_error:s.worker_error;
 if(!result.cleanup_error)result.cleanup_error=s.cleanup_error;
 if(!result.payload_stable&&!result.cleanup_error)result.cleanup_error=WAIT_TIMEOUT;
 if(result.outcome==native::Outcome::Completed&&result.worker_exit!=s.worker_exit&&!result.error)result.error=ERROR_INVALID_DATA;
 result.tree.job_closed_before_empty=!result.tree.rescue_job_held_until_empty;
 if(!rescue.handle.Close()&&!result.cleanup_error)result.cleanup_error=GetLastError();
 if((result.error||result.cleanup_error)&&!result.tree.error)result.tree.error=result.error?result.error:result.cleanup_error;
 result.tree.finished=Now();return result;
}
} // namespace cng::p0::committed_worker_exit_v1::windows
