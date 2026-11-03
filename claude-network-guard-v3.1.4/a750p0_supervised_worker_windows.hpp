#pragma once
// Reusable real Win32 containment. No WFP/network/policy API is used here.
// A successful result is process evidence, NEVER a hard wall-clock/WFP claim.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <array>
#include <cstddef>
#include <cwchar>
#include <limits>
#include <new>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace cng::p0::native {
struct Settings {
    const wchar_t* executable_name;
    DWORD execution_ms=50000;
    DWORD cleanup_ms=10000;
};
enum class Outcome : LONG { Pending, Completed, WorkerError, Deadline, ParentExited, InternalError };
enum class Injection { None, SupervisorDeath, SupervisorDeathAfterActivity }; // Disposable fixture only.
struct Error : std::runtime_error {
    DWORD code;
    explicit Error(const char* label,DWORD value=GetLastError()):std::runtime_error(label),code(value){}
};
inline void Require(bool ok,const char* label) {if (!ok) throw Error(label);}
struct Handle {
    HANDLE value=nullptr;
    Handle()=default; explicit Handle(HANDLE h):value(h){}
    Handle(const Handle&)=delete; Handle& operator=(const Handle&)=delete;
    Handle(Handle&& h) noexcept:value(h.value){h.value=nullptr;}
    Handle& operator=(Handle&& h) noexcept {
        if (this!=&h) {Close();value=h.value;h.value=nullptr;} return *this;
    }
    ~Handle(){Close();}
    bool Valid() const noexcept {return value && value!=INVALID_HANDLE_VALUE;}
    bool Close() noexcept {const bool ok=!Valid() || CloseHandle(value)!=FALSE;value=nullptr;return ok;}
};
inline ULONGLONG Created(HANDLE process) {
    FILETIME c{},e{},k{},u{};
    Require(GetProcessTimes(process,&c,&e,&k,&u)!=FALSE,"process_creation_time");
    return (static_cast<ULONGLONG>(c.dwHighDateTime)<<32)|c.dwLowDateTime;
}
inline DWORD Remaining(ULONGLONG start,DWORD limit) noexcept {
    const auto now=GetTickCount64();
    if (now<start || now-start>=limit) return 0;
    return limit-static_cast<DWORD>(now-start);
}
inline std::wstring OwnExe(const Settings& settings) {
    std::array<wchar_t,32768> path{};
    const DWORD n=GetModuleFileNameW(nullptr,path.data(),static_cast<DWORD>(path.size()));
    Require(n>0 && n<path.size(),"self_image_path");
    std::wstring value(path.data(),n);
    const auto slash=value.find_last_of(L"\\/");
    Require(value.substr(slash==std::wstring::npos?0:slash+1)==settings.executable_name,
            "fixed_self_executable_name");
    return value;
}
inline void VerifyImage(HANDLE process,const Settings& settings) {
    std::array<wchar_t,32768> image{}; DWORD n=static_cast<DWORD>(image.size());
    Require(QueryFullProcessImageNameW(process,0,image.data(),&n)!=FALSE &&
            _wcsicmp(image.data(),OwnExe(settings).c_str())==0,"exact_self_image");
}
inline bool InJob(HANDLE process,HANDLE job) {
    BOOL member=FALSE;Require(IsProcessInJob(process,job,&member)!=FALSE,"job_membership_query");
    return member!=FALSE;
}
struct Job {
    Handle handle{CreateJobObjectW(nullptr,nullptr)};
    Job() {
        Require(handle.Valid(),"private_job_create");
        DWORD flags=0;
        Require(GetHandleInformation(handle.value,&flags)!=FALSE && !(flags&HANDLE_FLAG_INHERIT),
                "private_job_not_inherited");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
        info.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        Require(SetInformationJobObject(handle.value,JobObjectExtendedLimitInformation,
                    &info,sizeof(info))!=FALSE,"private_job_kill_on_close");
    }
    DWORD Active() const {
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
        Require(QueryInformationJobObject(handle.value,JobObjectBasicAccountingInformation,
                    &info,sizeof(info),nullptr)!=FALSE,"job_accounting_query");
        return info.ActiveProcesses;
    }
    bool EmptyBefore(ULONGLONG start,DWORD limit) const {
        while (Active()!=0) {if (!Remaining(start,limit)) return false;Sleep(1);} return true;
    }
};
struct Child {
    Handle process,thread; DWORD pid=0;
    Child()=default;Child(const Child&)=delete;Child& operator=(const Child&)=delete;
    Child(Child&&)=default;Child& operator=(Child&&)=delete;
    ~Child() {
        if (process.Valid() && WaitForSingleObject(process.value,0)==WAIT_TIMEOUT) {
            (void)TerminateProcess(process.value,99);
            (void)WaitForSingleObject(process.value,6000);
        }
    }
};
inline Handle Event() {
    SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
    Handle value(CreateEventW(&sa,TRUE,FALSE,nullptr));
    Require(value.Valid(),"anonymous_event_create");return value;
}
inline Handle SelfObservation() {
    Handle process(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,TRUE,GetCurrentProcessId()));
    Require(process.Valid(),"read_only_self_process_handle");return process;
}
template<class BeforeResume> Child Spawn(const Settings& settings,const wchar_t* role,
        std::vector<HANDLE> allowed,Job& job,BeforeResume before_resume) {
    Require(wcscmp(role,L"--p0-supervisor")==0 || wcscmp(role,L"--p0-worker")==0,
            "only_fixed_internal_roles");
    SIZE_T bytes=0;
    Require(!InitializeProcThreadAttributeList(nullptr,2,0,&bytes) &&
            GetLastError()==ERROR_INSUFFICIENT_BUFFER && bytes>0,"handle_list_size");
    std::vector<std::max_align_t> storage((bytes+sizeof(std::max_align_t)-1)/sizeof(std::max_align_t));
    auto* list=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    Require(InitializeProcThreadAttributeList(list,2,0,&bytes)!=FALSE,"handle_list_initialize");
    struct DeleteList {LPPROC_THREAD_ATTRIBUTE_LIST value;~DeleteList(){DeleteProcThreadAttributeList(value);}} cleanup{list};
    for (HANDLE h:allowed) {
        DWORD flags=0;
        Require(GetHandleInformation(h,&flags)!=FALSE && (flags&HANDLE_FLAG_INHERIT),"allowlisted_handle_flag");
    }
    Require(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                allowed.data(),allowed.size()*sizeof(HANDLE),nullptr,nullptr)!=FALSE,"exact_handle_allowlist");
    // Creation-time assignment closes the documented crash window between
    // CreateProcess and a later AssignProcessToJobObject call. This does not
    // give the child a Job handle; only the explicit allowlist is inherited.
    Require(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,
                &job.handle.value,sizeof(HANDLE),nullptr,nullptr)!=FALSE,"job_assigned_at_creation");
    const auto exe=OwnExe(settings);
    std::wstring command=L"\""+exe+L"\" "+role;
    for(HANDLE h:allowed) command+=L" "+std::to_wstring(reinterpret_cast<ULONG_PTR>(h));
    std::vector<wchar_t> text(command.begin(),command.end());text.push_back(L'\0');
    STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.lpAttributeList=list;
    PROCESS_INFORMATION pi{};
    Require(CreateProcessW(exe.c_str(),text.data(),nullptr,nullptr,TRUE,
        CREATE_SUSPENDED|DETACHED_PROCESS|EXTENDED_STARTUPINFO_PRESENT,
        nullptr,nullptr,&si.StartupInfo,&pi)!=FALSE,"create_suspended_exact_self");
    Child child;child.process=Handle(pi.hProcess);child.thread=Handle(pi.hThread);child.pid=pi.dwProcessId;
    VerifyImage(child.process.value,settings);
    Require(GetProcessId(child.process.value)==child.pid && child.pid!=GetCurrentProcessId(),"created_child_identity");
    Require(InJob(child.process.value,job.handle.value),"created_in_owned_job_before_resume");
    before_resume(child.pid,Created(child.process.value));
    Require(ResumeThread(child.thread.value)==1,"resume_suspended_child_once");
    Require(child.thread.Close(),"child_thread_close");return child;
}
template<class Payload> struct Shared {
    DWORD magic=0xC7505003,bytes=static_cast<DWORD>(sizeof(Shared));
    DWORD parent_pid=0,supervisor_pid=0,worker_pid=0;
    DWORD execution_ms=0,cleanup_ms=0;
    ULONGLONG parent_created=0,supervisor_created=0,worker_created=0,started=0;
    volatile LONG outcome=static_cast<LONG>(Outcome::Pending);
    DWORD worker_error=0,supervisor_error=0,cleanup_error=0,worker_exit=STILL_ACTIVE;
    Payload payload{};
};
template<class Payload> struct View {
    Shared<Payload>* data;
    explicit View(HANDLE mapping):data(static_cast<Shared<Payload>*>(
        MapViewOfFile(mapping,FILE_MAP_READ|FILE_MAP_WRITE,0,0,sizeof(Shared<Payload>)))) {
        Require(data!=nullptr,"shared_protocol_mapping");
    }
    ~View(){UnmapViewOfFile(data);}
};
template<class Payload> void Validate(const Shared<Payload>& s,HANDLE parent) {
    Require(s.magic==0xC7505003 && s.bytes==sizeof(Shared<Payload>) &&
            s.parent_pid==GetProcessId(parent) && s.parent_created==Created(parent),"protocol_parent_identity");
}
template<class Payload> Settings EffectiveSettings(const Settings& limits,const Shared<Payload>& s) {
    Require(s.execution_ms>0 && s.cleanup_ms>0 && s.execution_ms<=limits.execution_ms &&
        s.cleanup_ms<=limits.cleanup_ms && s.cleanup_ms<=10000 &&
        s.execution_ms<=60000-s.cleanup_ms,"protocol_can_only_reduce_compiled_budgets");
    return {limits.executable_name,s.execution_ms,s.cleanup_ms};
}
struct WorkerContext {
    HANDLE parent,supervisor,activity_ready;ULONGLONG started;DWORD execution_ms;
    bool Alive() const noexcept {
        return WaitForSingleObject(parent,0)==WAIT_TIMEOUT &&
               WaitForSingleObject(supervisor,0)==WAIT_TIMEOUT && Remaining(started,execution_ms)>0;
    }
    void RequireAlive() const {Require(Alive(),"worker_parent_supervisor_and_budget_alive");}
    void SignalActivityReady() const {
        RequireAlive();Require(SetEvent(activity_ready)!=FALSE,"worker_activity_ready");
    }
};
template<class Payload,class Callback> int Worker(const Settings& limits,
        const std::vector<HANDLE>& h,Callback callback) {
    Require(h.size()==6,"fixed_worker_handles");View<Payload> view(h[0]);auto& s=*view.data;
    Validate(s,h[3]);
    const auto settings=EffectiveSettings(limits,s);
    Require(s.worker_pid==GetCurrentProcessId() && s.worker_created==Created(GetCurrentProcess()) &&
            s.supervisor_pid==GetProcessId(h[4]) && s.supervisor_created==Created(h[4]),"worker_and_supervisor_identity");
    Require(SetEvent(h[1])!=FALSE,"worker_ready");
    HANDLE waiters[]={h[3],h[4],h[2]};
    const DWORD wait=WaitForMultipleObjects(3,waiters,FALSE,Remaining(s.started,settings.execution_ms));
    WorkerContext context{h[3],h[4],h[5],s.started,settings.execution_ms};
    if (wait!=WAIT_OBJECT_0+2 || !context.Alive()) return 30;
    try {return callback(s.payload,context);}
    catch (const Error& error) {s.worker_error=error.code;return 31;}
    catch (...) {s.worker_error=ERROR_UNHANDLED_EXCEPTION;return 32;}
}
template<class Payload> int Supervisor(const Settings& limits,const std::vector<HANDLE>& h) {
    Require(h.size()==7,"fixed_supervisor_handles");View<Payload> view(h[0]);auto& s=*view.data;
    Validate(s,h[5]);
    const auto settings=EffectiveSettings(limits,s);
    Require(s.supervisor_pid==GetCurrentProcessId() && s.supervisor_created==Created(GetCurrentProcess()),
            "supervisor_identity");
    try {
        Job inner;Handle self=SelfObservation();
        s.started=GetTickCount64(); // Armed before worker resume and any callback/write.
        Child worker=Spawn(settings,L"--p0-worker",{h[0],h[1],h[4],h[5],self.value,h[6]},inner,
            [&](DWORD pid,ULONGLONG created){s.worker_pid=pid;s.worker_created=created;});
        HANDLE startup[]={h[5],worker.process.value,h[1]};
        DWORD wait=WaitForMultipleObjects(3,startup,FALSE,Remaining(s.started,settings.execution_ms));
        Require(wait==WAIT_OBJECT_0+2 && WaitForSingleObject(h[5],0)==WAIT_TIMEOUT &&
                Remaining(s.started,settings.execution_ms)>0,"worker_ready_before_deadline");
        Require(inner.Active()==1,"only_worker_before_callback");
        Require(SetEvent(h[2])!=FALSE,"supervisor_ready");
        HANDLE armed[]={h[5],worker.process.value,h[3]};
        wait=WaitForMultipleObjects(3,armed,FALSE,Remaining(s.started,settings.execution_ms));
        Require(wait==WAIT_OBJECT_0+2 && WaitForSingleObject(h[5],0)==WAIT_TIMEOUT &&
                Remaining(s.started,settings.execution_ms)>0,"parent_armed_before_deadline");
        Require(SetEvent(h[4])!=FALSE,"release_pinned_worker");
        HANDLE running[]={h[5],worker.process.value};
        wait=WaitForMultipleObjects(2,running,FALSE,Remaining(s.started,settings.execution_ms));
        Outcome outcome=Outcome::InternalError;
        if (WaitForSingleObject(h[5],0)!=WAIT_TIMEOUT) outcome=Outcome::ParentExited;
        else if (!Remaining(s.started,settings.execution_ms) || wait==WAIT_TIMEOUT) outcome=Outcome::Deadline;
        else if (wait==WAIT_OBJECT_0+1) {
            Require(GetExitCodeProcess(worker.process.value,&s.worker_exit)!=FALSE,"worker_exit_status");
            outcome=s.worker_exit==0?Outcome::Completed:Outcome::WorkerError;
        } else s.supervisor_error=GetLastError();
        InterlockedExchange(&s.outcome,static_cast<LONG>(outcome));
        const auto cleanup_started=GetTickCount64();
        if (inner.Active()!=0 && !TerminateJobObject(inner.handle.value,98)) s.cleanup_error=GetLastError();
        if (!inner.EmptyBefore(cleanup_started,settings.cleanup_ms) && !s.cleanup_error)
            s.cleanup_error=WAIT_TIMEOUT;
        if (WaitForSingleObject(worker.process.value,Remaining(cleanup_started,settings.cleanup_ms))!=WAIT_OBJECT_0 && !s.cleanup_error)
            s.cleanup_error=WAIT_TIMEOUT;
        if (!inner.handle.Close() && !s.cleanup_error) s.cleanup_error=GetLastError();
        return s.cleanup_error?34:outcome==Outcome::Completed?0:33;
    } catch (const Error& error) {
        if (!s.supervisor_error) s.supervisor_error=error.code;
        InterlockedCompareExchange(&s.outcome,static_cast<LONG>(Outcome::InternalError),
                                   static_cast<LONG>(Outcome::Pending));
        return 35;
    } catch (...) {
        if (!s.supervisor_error) s.supervisor_error=ERROR_UNHANDLED_EXCEPTION;
        InterlockedCompareExchange(&s.outcome,static_cast<LONG>(Outcome::InternalError),
                                   static_cast<LONG>(Outcome::Pending));return 36;
    }
}
template<class Payload> struct RunResult {
    Payload payload{};Outcome outcome=Outcome::InternalError;
    DWORD worker_exit=STILL_ACTIVE,supervisor_exit=STILL_ACTIVE,error=0,cleanup_error=0;
    DWORD worker_error=0,supervisor_error=0;
    bool worker_exit_observed=false,job_empty=false,payload_stable=false;
    bool Succeeded() const noexcept {
        return outcome==Outcome::Completed && !worker_exit && !supervisor_exit && !error &&
               !cleanup_error && worker_exit_observed && job_empty && payload_stable;
    }
};
template<class Payload> RunResult<Payload> Run(const Settings& settings,const Payload& initial,
                                              Injection injection=Injection::None) {
    static_assert(std::is_trivially_copyable_v<Payload>);
    Require(settings.execution_ms>0 && settings.cleanup_ms>0 &&
            settings.cleanup_ms<=10000 && settings.execution_ms<=60000-settings.cleanup_ms,"bounded_compiled_settings");
    const auto own_exe=OwnExe(settings);
    Handle image_pin(CreateFileW(own_exe.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,
                                 OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));
    Require(image_pin.Valid(),"pin_self_image_without_write_or_delete_sharing");
    SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
    Handle mapping(CreateFileMappingW(INVALID_HANDLE_VALUE,&sa,PAGE_READWRITE,0,static_cast<DWORD>(sizeof(Shared<Payload>)),nullptr));
    Require(mapping.Valid(),"anonymous_protocol_create");View<Payload> view(mapping.value);
    auto& s=*new(view.data) Shared<Payload>{};s.payload=initial;
    s.execution_ms=settings.execution_ms;s.cleanup_ms=settings.cleanup_ms;
    s.parent_pid=GetCurrentProcessId();s.parent_created=Created(GetCurrentProcess());
    Handle worker_ready=Event(),supervisor_ready=Event(),parent_release=Event(),worker_release=Event();
    Handle activity_ready=Event(),parent=SelfObservation();Job rescue;
    const auto parent_started=GetTickCount64();
    Child supervisor=Spawn(settings,L"--p0-supervisor",
        {mapping.value,worker_ready.value,supervisor_ready.value,parent_release.value,worker_release.value,parent.value,activity_ready.value},
        rescue,[&](DWORD pid,ULONGLONG created){s.supervisor_pid=pid;s.supervisor_created=created;});
    HANDLE readiness[]={supervisor.process.value,supervisor_ready.value};
    Require(WaitForMultipleObjects(2,readiness,FALSE,settings.execution_ms)==WAIT_OBJECT_0+1,
            "parent_observed_supervisor_ready");
    Handle worker(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,s.worker_pid));
    Require(worker.Valid() && GetProcessId(worker.value)==s.worker_pid && Created(worker.value)==s.worker_created &&
            InJob(worker.value,rescue.handle.value),"parent_pins_exact_worker");VerifyImage(worker.value,settings);
    Require(s.worker_pid!=s.supervisor_pid && s.worker_pid!=s.parent_pid && rescue.Active()==2 &&
            WaitForSingleObject(worker.value,0)==WAIT_TIMEOUT,"parent_observes_owned_pair");
    if (injection==Injection::SupervisorDeath)
        Require(TerminateProcess(supervisor.process.value,97)!=FALSE,"terminate_exact_fixture_supervisor");
    else Require(SetEvent(parent_release.value)!=FALSE,"parent_grants_worker_start");
    if (injection==Injection::SupervisorDeathAfterActivity) {
        HANDLE activity[]={supervisor.process.value,activity_ready.value};
        Require(WaitForMultipleObjects(2,activity,FALSE,Remaining(parent_started,settings.execution_ms))==WAIT_OBJECT_0+1,
                "fixture_observes_callback_activity");
        Require(TerminateProcess(supervisor.process.value,97)!=FALSE,"terminate_exact_active_fixture_supervisor");
    }
    const DWORD limit=settings.execution_ms+settings.cleanup_ms;
    Require(WaitForSingleObject(supervisor.process.value,Remaining(parent_started,limit))==WAIT_OBJECT_0,
            "parent_bounded_supervisor_wait");
    RunResult<Payload> result;
    Require(GetExitCodeProcess(supervisor.process.value,&result.supervisor_exit)!=FALSE,"supervisor_exit_status");
    result.worker_exit_observed=WaitForSingleObject(worker.value,Remaining(parent_started,limit))==WAIT_OBJECT_0;
    result.job_empty=rescue.EmptyBefore(parent_started,limit); // Keep rescue open until observed empty.
    result.payload_stable=result.worker_exit_observed && result.job_empty;
    if (result.payload_stable) result.payload=s.payload;
    result.outcome=static_cast<Outcome>(s.outcome);
    if (result.worker_exit_observed)
        Require(GetExitCodeProcess(worker.value,&result.worker_exit)!=FALSE,"parent_observes_worker_exit_code");
    result.worker_error=s.worker_error;result.supervisor_error=s.supervisor_error;
    result.error=s.supervisor_error?s.supervisor_error:s.worker_error;
    result.cleanup_error=s.cleanup_error;
    if (!result.payload_stable && !result.cleanup_error) result.cleanup_error=WAIT_TIMEOUT;
    if (result.outcome==Outcome::Completed && result.worker_exit!=s.worker_exit && !result.error)
        result.error=ERROR_INVALID_DATA;
    if (injection!=Injection::None && result.outcome==Outcome::Pending)
        result.outcome=Outcome::InternalError;
    Require(rescue.handle.Close(),"observed_rescue_job_close");return result;
}
inline HANDLE ParseHandle(const wchar_t* arg) {
    const std::wstring value(arg);Require(!value.empty(),"empty_handle");
    for(wchar_t c:value) Require(c>=L'0' && c<=L'9',"decimal_handle_only");
    std::size_t used=0;const auto n=std::stoull(value,&used);
    Require(used==value.size() && n>0 && n<=(std::numeric_limits<ULONG_PTR>::max)(),"handle_value_range");
    return reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(n));
}
// Returns false for normal parent arguments; caller must reject unknown args.
template<class Payload,class Callback> bool Dispatch(int argc,wchar_t** argv,const Settings& settings,
                                                    Callback callback,int& exit_code) {
    if(argc<2) return false;
    const bool supervisor=wcscmp(argv[1],L"--p0-supervisor")==0;
    const bool worker=wcscmp(argv[1],L"--p0-worker")==0;
    if(!supervisor && !worker) return false;
    (void)OwnExe(settings);
    Require(argc==(supervisor?9:8),"fixed_internal_argument_count");
    std::vector<HANDLE> h;for(int i=2;i<argc;++i) h.push_back(ParseHandle(argv[i]));
    exit_code=supervisor?Supervisor<Payload>(settings,h):Worker<Payload>(settings,h,callback);
    return true;
}
} // namespace cng::p0::native
