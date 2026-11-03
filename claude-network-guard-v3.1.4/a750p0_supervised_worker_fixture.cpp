// Executes only disposable self roles; no WFP, audit, network or VM APIs.
#include "a750p0_supervised_worker_windows.hpp"
#include <iostream>
using namespace cng::p0::native;
constexpr Settings kFixtureSettings{L"CNG-A750P0-shared-supervisor-fixture.exe",2000,3000};
struct Payload {DWORD mode=0;LONG entered=0;DWORD descendant_pid=0;DWORD observed_budget=0;};

// Fixture-only fixed self descendant. Its 15s lifetime exceeds every test wait.
Child SpawnFixtureRole(const wchar_t* role,HANDLE stop=nullptr,Job* assign=nullptr) {
    const std::wstring exe=OwnExe(kFixtureSettings);
    Require(wcscmp(role,L"--fixture-descendant")==0 || wcscmp(role,L"--fixture-sentinel")==0 ||
            wcscmp(role,L"--fixture-parent")==0 || wcscmp(role,L"--fixture-suspended-parent")==0,
            "fixed_fixture_role");
    std::wstring command=L"\""+exe+L"\" "+role;
    if(stop) command+=L" "+std::to_wstring(reinterpret_cast<ULONG_PTR>(stop));
    std::vector<wchar_t> buffer(command.begin(),command.end());buffer.push_back(L'\0');
    STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);
    std::vector<std::max_align_t> storage;
    LPPROC_THREAD_ATTRIBUTE_LIST list=nullptr;
    struct Cleanup {LPPROC_THREAD_ATTRIBUTE_LIST& list;~Cleanup(){if(list)DeleteProcThreadAttributeList(list);}} cleanup{list};
    if(stop || assign) {
        SIZE_T bytes=0;
        const DWORD attributes=(stop?1u:0u)+(assign?1u:0u);
        Require(!InitializeProcThreadAttributeList(nullptr,attributes,0,&bytes) &&
                GetLastError()==ERROR_INSUFFICIENT_BUFFER,"fixture_handle_list_size");
        storage.resize((bytes+sizeof(std::max_align_t)-1)/sizeof(std::max_align_t));
        auto* prepared=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        Require(InitializeProcThreadAttributeList(prepared,attributes,0,&bytes)!=FALSE,"fixture_handle_list_init");list=prepared;
        if(stop) Require(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,&stop,sizeof(stop),nullptr,nullptr)!=FALSE,
                "fixture_only_stop_handle");
        if(assign) Require(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,
                &assign->handle.value,sizeof(HANDLE),nullptr,nullptr)!=FALSE,"fixture_creation_job");
        si.lpAttributeList=list;
    }
    PROCESS_INFORMATION pi{};
    const DWORD flags=DETACHED_PROCESS|CREATE_SUSPENDED|((stop||assign)?EXTENDED_STARTUPINFO_PRESENT:0u);
    if(!stop && !assign) si.StartupInfo.cb=sizeof(STARTUPINFOW);
    Require(CreateProcessW(exe.c_str(),buffer.data(),nullptr,nullptr,stop?TRUE:FALSE,flags,
                          nullptr,nullptr,&si.StartupInfo,&pi)!=FALSE,"fixture_self_role_create");
    Child child;child.process=Handle(pi.hProcess);child.thread=Handle(pi.hThread);child.pid=pi.dwProcessId;
    VerifyImage(child.process.value,kFixtureSettings);
    if(assign) Require(InJob(child.process.value,assign->handle.value),"fixture_parent_created_in_job");
    Require(ResumeThread(child.thread.value)==1,"fixture_role_resume");return child;
}
int Callback(Payload& payload,const WorkerContext& context) {
    context.RequireAlive();InterlockedExchange(&payload.entered,1);
    payload.observed_budget=context.execution_ms;
    if(payload.mode==0 || payload.mode==7) return 0;
    if(payload.mode==4) throw Error("injected_worker_failure",4321);
    Child descendant=SpawnFixtureRole(L"--fixture-descendant");
    payload.descendant_pid=descendant.pid;
    context.SignalActivityReady();
    if(payload.mode==1) ExitProcess(29); // Bypass destructor, leave descendant alive.
    Sleep(15000);return 81;
}
void ParentDeathCase(bool suspended=false) {
    Job observer;
    Child parent=SpawnFixtureRole(suspended?L"--fixture-suspended-parent":L"--fixture-parent",nullptr,&observer);
    const DWORD expected=suspended?2u:4u;
    const auto started=GetTickCount64();
    while(observer.Active()!=expected) {
        Require(Remaining(started,kFixtureSettings.execution_ms)>0 &&
                WaitForSingleObject(parent.process.value,0)==WAIT_TIMEOUT,"parent_active_tree_ready");
        Sleep(1);
    }
    struct List {DWORD assigned,listed;ULONG_PTR pids[8];} list{};
    Require(QueryInformationJobObject(observer.handle.value,JobObjectBasicProcessIdList,
        &list,sizeof(list),nullptr)!=FALSE && list.listed==expected,"exact_parent_tree_list");
    std::vector<Handle> pinned;
    bool parent_seen=false;
    for(DWORD i=0;i<list.listed;++i) {
        const DWORD pid=static_cast<DWORD>(list.pids[i]);
        Handle process(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid));
        Require(process.Valid() && GetProcessId(process.value)==pid &&
            Created(process.value)!=0 && InJob(process.value,observer.handle.value) &&
            WaitForSingleObject(process.value,0)==WAIT_TIMEOUT,"pin_parent_tree_identity");
        VerifyImage(process.value,kFixtureSettings);
        parent_seen=parent_seen || pid==parent.pid;
        pinned.push_back(std::move(process));
    }
    Require(parent_seen,"exact_owned_parent_in_tree");
    Require(TerminateProcess(parent.process.value,96)!=FALSE,"kill_exact_synthetic_parent");
    const auto cleanup_started=GetTickCount64();
    for(const auto& process:pinned)
        Require(WaitForSingleObject(process.value,Remaining(cleanup_started,kFixtureSettings.cleanup_ms))==WAIT_OBJECT_0,
                "parent_death_pinned_process_exit");
    Require(observer.EmptyBefore(cleanup_started,kFixtureSettings.cleanup_ms),"parent_death_observer_empty_while_open");
    Require(observer.handle.Close(),"parent_death_empty_observer_close");
}
int wmain(int argc,wchar_t** argv) {
    try {
        (void)OwnExe(kFixtureSettings);
        if(argc==2 && wcscmp(argv[1],L"--fixture-descendant")==0) {Sleep(15000);return 80;}
        if(argc==3 && wcscmp(argv[1],L"--fixture-sentinel")==0) {
            Require(WaitForSingleObject(ParseHandle(argv[2]),15000)==WAIT_OBJECT_0,"sentinel_stop");return 0;
        }
        if(argc==2 && wcscmp(argv[1],L"--fixture-parent")==0) {
            (void)Run(kFixtureSettings,Payload{6,0,0});return 91;
        }
        if(argc==2 && wcscmp(argv[1],L"--fixture-suspended-parent")==0) {
            Job inner;Handle event=Event();
            // Pause the real shared Spawn after creation/identity checks and
            // before ResumeThread. Parent death must reap the suspended child.
            (void)Spawn(kFixtureSettings,L"--p0-worker",{event.value},inner,
                        [](DWORD,ULONGLONG){Sleep(15000);});
            return 92;
        }
        int code=0;if(Dispatch<Payload>(argc,argv,kFixtureSettings,Callback,code)) return code;
        Require(argc==1,"no_external_arguments");
        Handle stop=Event();Child sentinel=SpawnFixtureRole(L"--fixture-sentinel",stop.value);
        for(DWORD mode=0;mode<6;++mode) {
            const auto injection=mode==3?Injection::SupervisorDeath:
                                 mode==5?Injection::SupervisorDeathAfterActivity:Injection::None;
            const auto result=Run(kFixtureSettings,Payload{mode,0,0},injection);
            Require(result.worker_exit_observed && result.job_empty,"independent_owned_tree_exit");
            if(mode==0) Require(result.Succeeded() && result.payload.entered==1,"normal_callback");
            if(mode==1) Require(!result.Succeeded() && result.outcome==Outcome::WorkerError &&
                result.worker_exit==29 && result.payload.descendant_pid!=0,"abrupt_worker_descendant_reaped");
            if(mode==2) Require(!result.Succeeded() && result.outcome==Outcome::Deadline &&
                result.payload.descendant_pid!=0,"hung_worker_descendant_reaped");
            if(mode==3) Require(!result.Succeeded() && result.supervisor_exit==97 &&
                result.payload.entered==0,"supervisor_death_before_callback");
            if(mode==4) Require(!result.Succeeded() && result.outcome==Outcome::WorkerError &&
                result.error==4321 && result.payload.entered==1,"worker_error_preserved");
            if(mode==5) Require(!result.Succeeded() && result.supervisor_exit==97 &&
                result.payload.entered==1 && result.payload.descendant_pid!=0,"active_supervisor_death_descendant_reaped");
            Require(WaitForSingleObject(sentinel.process.value,0)==WAIT_TIMEOUT,"unrelated_sentinel_survived");
            std::cout<<"SHARED_SUPERVISOR_CASE_PASSED="<<mode<<"\n"<<std::flush;
        }
        ParentDeathCase();
        Require(WaitForSingleObject(sentinel.process.value,0)==WAIT_TIMEOUT,"sentinel_survived_parent_death");
        std::cout<<"SHARED_SUPERVISOR_CASE_PASSED=6\n"<<std::flush;
        auto reduced=kFixtureSettings;reduced.execution_ms=1000;reduced.cleanup_ms=1000;
        const auto reduced_result=Run(reduced,Payload{7,0,0});
        Require(reduced_result.Succeeded() && reduced_result.payload.observed_budget==1000,
                "compiled_child_limits_accept_only_reduced_budget");
        std::cout<<"SHARED_SUPERVISOR_CASE_PASSED=7\n"<<std::flush;
        ParentDeathCase(true);
        Require(WaitForSingleObject(sentinel.process.value,0)==WAIT_TIMEOUT,"sentinel_survived_suspended_parent_death");
        std::cout<<"SHARED_SUPERVISOR_CASE_PASSED=8\n"<<std::flush;
        Require(SetEvent(stop.value)!=FALSE && WaitForSingleObject(sentinel.process.value,3000)==WAIT_OBJECT_0,
                "sentinel_graceful_exit");
        std::cout<<"SHARED_SUPERVISOR_CASE_COUNT=9\nREAL_WFP_EXECUTED=False\nHARD_DEADLINE_PROVED=False\n";
        return 0;
    } catch(const Error& error) {
        std::cerr<<"SHARED_SUPERVISOR_FAILED "<<error.what()<<" win32="<<error.code<<"\n";return 12;
    } catch(const std::exception& error) {
        std::cerr<<"SHARED_SUPERVISOR_FAILED "<<error.what()<<"\n";return 13;
    }
}
