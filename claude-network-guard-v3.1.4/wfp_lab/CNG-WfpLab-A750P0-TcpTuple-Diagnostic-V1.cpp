// Separate twelve-cell explicit TCP tuple diagnostic. Frozen V4 remains unchanged.
// Shared VM guards, filter readback and containment helpers are compiled from V4.
// The renamed legacy entry is never dispatched by this image's entry point.
#define wmain CngUnusedLegacyV4Entry
#include "CNG-WfpLab-A750P0-Diagnostic-V4.cpp"
#undef wmain
#include "../a750p0_tcp_tuple_experiment_v1.hpp"
#if defined(CNG_ENABLE_LAB_APPLY)
#include "../a750p0_tcp_tuple_listener_windows_v1.hpp"
namespace {
namespace tcp_tuple=cng::p0::tcp_tuple_experiment_v1;
namespace tcp_tuple_probe=cng::p0::tcp_tuple_probe_v1;
namespace tcp_tuple_listener=cng::p0::tcp_tuple_listener_v1;
namespace tcp_tuple_evidence=cng::p0::tcp_tuple_evidence_v1;
constexpr cng::p0::native::Settings kTcpTupleSettings{L"CNG-A750P0-TcpTuple-Diagnostic-V1.exe",40000,10000};
constexpr wchar_t kTcpTupleConfirm[]=L"A750 P0 TCP TUPLE DIAGNOSTIC V1 - ISOLATED VM ONLY";

void RecordProbePrimary(tcp_tuple::FixedRawProbeRecord& record,const char* text,DWORD error) noexcept {
    if(record.primary_label[0])return;
    record.primary_error=error?error:ERROR_GEN_FAILURE;
    std::size_t i=0;for(;i+1<record.primary_label.size()&&text[i];++i)record.primary_label[i]=text[i];
    record.primary_label[i]='\0';
}
void TcpTuplePreconditions(const std::wstring& target,const std::wstring& other,
        ScopedHandle& targetPin,ScopedHandle& otherPin,bool requireOperator) {
    RequireHyperVGuest();RequireNoLiveNetworkAdapters();
    wchar_t token[128]{};const DWORD n=GetEnvironmentVariableW(kVmEnv,token,128);
    if(!n||n>=128||wcscmp(token,kVmValue))throw std::runtime_error("TCP_TUPLE_VM_ACK_MISSING");
    const auto a=target.find_last_of(L'\\'),b=other.find_last_of(L'\\');
    if(a==std::wstring::npos||b==std::wstring::npos||target.substr(0,a)!=other.substr(0,b)||
       target.substr(a+1)!=L"CNG-TcpTupleProbe-Diagnostic-V1-Target.exe"||
       other.substr(b+1)!=L"CNG-TcpTupleProbe-Diagnostic-V1-NonTarget.exe"||target==other)
        throw std::runtime_error("TCP_TUPLE_FIXED_DISTINCT_PROBE_PATHS_REQUIRED");
    for(const auto* path:{&target,&other}) {
        RequireDiagnosticProbePath(*path);RequireNoReparseAncestors(*path);
        const auto pos=path->find_last_of(L'\\');RequireOrdinaryFile(path->substr(0,pos),true);
        RequireOrdinaryFile(*path,false);
    }
    RequirePinnedProbeHash(target,kExpectedTargetProbeSha256,targetPin);
    RequirePinnedProbeHash(other,kExpectedNonTargetProbeSha256,otherPin);
    if(requireOperator) {
        std::wcout<<L"Type EXACTLY: "<<kTcpTupleConfirm<<L"\n> "<<std::flush;
        std::wstring input;if(!std::getline(std::wcin,input)||input!=kTcpTupleConfirm)
            throw std::runtime_error("TCP_TUPLE_OPERATOR_ACK_MISSING");
    }
    RequireNoLiveNetworkAdapters();
}
__declspec(noinline) void RunTcpTuplePinnedProbe(const std::wstring& path, const wchar_t* arguments, DWORD timeoutMs,
                    const cng::p0::native::WorkerContext& context,
                    tcp_tuple::FixedRawProbeRecord& record, ProbeCleanupRecord& cleanup) {
    record.output_partial = true;
    context.RequireAlive();
    if (!timeoutMs || timeoutMs > kProbeTimeoutMs)
        throw std::runtime_error("A750P0_INVALID_PROBE_BUDGET");
    const ULONGLONG started = GetTickCount64();
    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;
    HANDLE readHandle = nullptr;
    HANDLE writeHandle = nullptr;
    if (!CreatePipe(&readHandle, &writeHandle, &security, 0))
        throw std::runtime_error(WfpError("CreatePipe for lab probe", GetLastError()));
    ScopedHandle reader(readHandle), writer(writeHandle);
    if (!SetHandleInformation(reader.handle, HANDLE_FLAG_INHERIT, 0))
        throw std::runtime_error(WfpError("SetHandleInformation", GetLastError()));
    ScopedHandle nullInput(CreateFileW(L"NUL", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, &security, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr));
    if (nullInput.handle == INVALID_HANDLE_VALUE)
        throw std::runtime_error(WfpError("Open NUL stdin", GetLastError()));

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = nullInput.handle;
    startup.StartupInfo.hStdOutput = writer.handle;
    startup.StartupInfo.hStdError = writer.handle;

    // A.7.30 proved that bInheritHandles=TRUE without an explicit handle list
    // exposes every inheritable parent handle to the child. Keep the read end
    // private and pass only stdin plus the shared stdout/stderr writer.
    DWORD readerFlags = 0;
    DWORD writerFlags = 0;
    DWORD inputFlags = 0;
    if (!GetHandleInformation(reader.handle, &readerFlags) ||
        (readerFlags & HANDLE_FLAG_INHERIT) != 0)
        throw std::runtime_error("LAB_ONLY: probe pipe reader must remain non-inheritable");
    if (!GetHandleInformation(writer.handle, &writerFlags) ||
        (writerFlags & HANDLE_FLAG_INHERIT) == 0)
        throw std::runtime_error("LAB_ONLY: probe pipe writer must be inheritable");
    if (!GetHandleInformation(nullInput.handle, &inputFlags) ||
        (inputFlags & HANDLE_FLAG_INHERIT) == 0)
        throw std::runtime_error("LAB_ONLY: probe stdin must be inheritable");

    HANDLE inheritedHandles[] = {nullInput.handle, writer.handle};
    SIZE_T attributeBytes = 0;
    SetLastError(ERROR_SUCCESS);
    if (InitializeProcThreadAttributeList(nullptr, 1, 0, &attributeBytes) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || attributeBytes == 0)
        throw std::runtime_error("LAB_ONLY: STARTUPINFOEX attribute-list sizing failed");
    std::vector<std::max_align_t> attributeStorage(
        (attributeBytes + sizeof(std::max_align_t) - 1) / sizeof(std::max_align_t));
    auto* attributeList =
        reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributeStorage.data());
    if (!InitializeProcThreadAttributeList(attributeList, 1, 0, &attributeBytes))
        throw std::runtime_error(WfpError("InitializeProcThreadAttributeList", GetLastError()));
    struct AttributeListCleanup {
        LPPROC_THREAD_ATTRIBUTE_LIST value;
        ~AttributeListCleanup() { if (value) DeleteProcThreadAttributeList(value); }
    } attributeListCleanup{attributeList};
    if (!UpdateProcThreadAttribute(attributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   inheritedHandles, sizeof(inheritedHandles),
                                   nullptr, nullptr))
        throw std::runtime_error(WfpError("UpdateProcThreadAttribute HANDLE_LIST", GetLastError()));
    startup.lpAttributeList = attributeList;

    PROCESS_INFORMATION processInfo{};

    const std::wstring command = L"\"" + path + L"\" " + arguments;
    std::vector<wchar_t> commandLine(command.begin(), command.end());
    commandLine.push_back(L'\0');
    ScopedPinnedJob scopedJob;
    ScopedHandle child, thread;
    ScopedPinnedProbeTerminator stopOnlyThisProbe;
    try {
        scopedJob.Initialize();
        if (!CreateProcessW(path.c_str(), commandLine.data(), nullptr, nullptr,
                            TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS,
                            nullptr, nullptr, &startup.StartupInfo, &processInfo))
            throw std::runtime_error(WfpError("CreateProcessW suspended pinned probe", GetLastError()));
        child.reset(processInfo.hProcess);
        thread.reset(processInfo.hThread);
        stopOnlyThisProbe.process = child.handle;
        record.process_id = GetProcessId(child.handle);
        record.process_created = cng::p0::native::Created(child.handle);
        if (record.process_id != processInfo.dwProcessId || !record.process_created)
            throw std::runtime_error("A750P0_PROBE_CREATION_IDENTITY_MISMATCH");
        // On assignment/resume failure, the child has never run. The scoped
        // terminator first kills that precise child; closing Job also applies.
        if (!AssignProcessToJobObject(scopedJob.handle, child.handle))
            throw std::runtime_error(WfpError("AssignProcessToJobObject pinned probe", GetLastError()));
        context.RequireAlive();
        record.started_utc = UtcFileTimeNow();
        const DWORD resumed = ResumeThread(thread.handle);
        if (resumed == static_cast<DWORD>(-1))
            throw std::runtime_error(WfpError("ResumeThread pinned probe", GetLastError()));
        std::cerr << "LAB_PINNED_JOB_ASSIGNED_BEFORE_RESUME\n";
        writer.reset();

        // FIX10: bounded single-loop child + pipe pump. Waiting for child BEFORE
        // draining a pipe may deadlock when stdout fills the anonymous pipe.
        // After child exit, an inherited writer must not hang ReadFile forever.
        bool childExited = false;
        bool pipeClosed = false;
        while (!childExited || !pipeClosed) {
            context.RequireAlive();
            if (GetTickCount64() - started >= timeoutMs) {
                if (childExited)
                    throw std::runtime_error(
                        "LAB_ONLY: probe output pipe lingered after child exit");
                record.process_timed_out = true;
                throw std::runtime_error(
                    "LAB_ONLY: pinned probe deadline exceeded; scoped cleanup required");
            }
            if (!pipeClosed) {
                DWORD available = 0;
                if (!PeekNamedPipe(reader.handle, nullptr, 0, nullptr,
                                   &available, nullptr)) {
                    const DWORD err = GetLastError();
                    if (err == ERROR_BROKEN_PIPE) {
                        pipeClosed = true;
                    } else {
                        throw std::runtime_error(WfpError("PeekNamedPipe pinned probe", err));
                    }
                } else if (available > 0) {
                    char buffer[1024]{};
                    const DWORD ask = (std::min)(available, static_cast<DWORD>(sizeof(buffer)));
                    DWORD count = 0;
                    if (!ReadFile(reader.handle, buffer, ask, &count, nullptr)) {
                        const DWORD err = GetLastError();
                        if (err == ERROR_BROKEN_PIPE)
                            pipeClosed = true;
                        else
                            throw std::runtime_error(WfpError("Read pinned probe output", err));
                    } else {
                        if (count == 0)
                            throw std::runtime_error("LAB_ONLY: zero-byte pipe read after peek");
                        const std::size_t room = record.output.size() - record.output_size;
                        const std::size_t retained = (std::min)(room, static_cast<std::size_t>(count));
                        std::copy(buffer, buffer + retained, record.output.begin() + record.output_size);
                        record.output_size += static_cast<std::uint32_t>(retained);
                        if (retained != count) {
                            record.output_truncated = true;
                            throw std::runtime_error("LAB_ONLY: probe output exceeded safety cap");
                        }
                    }
                }
            }
            const DWORD wait = WaitForSingleObject(child.handle, 0);
            if (wait == WAIT_OBJECT_0)
                childExited = true;
            else if (wait != WAIT_TIMEOUT)
                throw std::runtime_error(WfpError("WaitForSingleObject pinned probe", GetLastError()));
            if (!childExited || !pipeClosed)
                Sleep(10);
        }
        record.output_partial = false; // Exact EOF and child exit were both observed.
        record.output_complete = true;
        // FIX11: post-I/O completion gate; NOT an absolute wall-clock timeout.
        // A synchronous PeekNamedPipe/ReadFile may outlast the earlier loop check.
        // Refuse a late success after the pipe and child both became ready.
        if (GetTickCount64() - started >= timeoutMs)
            throw std::runtime_error(
                "LAB_ONLY: pinned probe deadline exceeded after pipe I/O; scoped cleanup required");
        DWORD exitCode = 0;
        if (!GetExitCodeProcess(child.handle, &exitCode))
            throw std::runtime_error(WfpError("GetExitCodeProcess", GetLastError()));
        record.exit_code = exitCode;
    } catch (const cng::p0::native::Error& primary) {
        RecordProbePrimary(record, primary.what(), primary.code);
    } catch (const std::exception& primary) {
        // std::runtime_error labels retain exact API error text when present;
        // this scalar is an orchestration failure code, not a Winsock error.
        RecordProbePrimary(record, primary.what(), ERROR_GEN_FAILURE);
    } catch (...) {
        RecordProbePrimary(record, "A750P0_DIAGNOSTIC_NONSTANDARD_PROBE_EXCEPTION", ERROR_UNHANDLED_EXCEPTION);
    }
    // Cleanup is an explicit return gate, not an unobserved destructor side effect.
    FinalizePinnedProbe(stopOnlyThisProbe, scopedJob);
    cleanup.recorded = true;
    cleanup.stop_attempted = stopOnlyThisProbe.stopAttempted;
    cleanup.final_wait_attempted = stopOnlyThisProbe.finalWaitAttempted;
    cleanup.process_present = stopOnlyThisProbe.processPresent;
    cleanup.exit_confirmed = stopOnlyThisProbe.exitConfirmed;
    cleanup.terminate_attempted = stopOnlyThisProbe.terminateAttempted;
    cleanup.terminate_succeeded = stopOnlyThisProbe.terminateSucceeded;
    cleanup.terminate_error = stopOnlyThisProbe.terminateError;
    cleanup.wait_result = stopOnlyThisProbe.waitResult;
    cleanup.wait_error = stopOnlyThisProbe.waitError;
    cleanup.job_present = scopedJob.jobPresent;
    cleanup.job_close_attempted = scopedJob.closeAttempted;
    cleanup.job_close_succeeded = scopedJob.closeSucceeded;
    cleanup.job_empty = scopedJob.treeEmpty;
    cleanup.job_close_error = scopedJob.closeError;
    cleanup.job_stop_error = scopedJob.treeStopError;
    cleanup.job_query_error = scopedJob.treeQueryError;
    if (PinnedCleanupHasErrors(stopOnlyThisProbe, scopedJob)) {
        const DWORD errors[] = {stopOnlyThisProbe.terminateError, stopOnlyThisProbe.waitError,
            scopedJob.closeError, scopedJob.treeStopError, scopedJob.treeQueryError};
        for (DWORD error : errors) if (error && !record.cleanup_error) record.cleanup_error = error;
        if (!record.cleanup_error) record.cleanup_error = ERROR_GEN_FAILURE;
    }
    if (child.handle && child.handle != INVALID_HANDLE_VALUE && stopOnlyThisProbe.exitConfirmed) {
        DWORD code = 0;
        if (GetExitCodeProcess(child.handle, &code)) record.exit_code = code;
        else if (!record.cleanup_error) record.cleanup_error = GetLastError();
    }
    record.finished_utc = UtcFileTimeNow();
    context.RequireAlive();
    if (GetTickCount64() - started >= timeoutMs)
        RecordProbePrimary(record, "A750P0_DIAGNOSTIC_PROBE_AND_CLEANUP_BUDGET_EXCEEDED", WAIT_TIMEOUT);
}

// The union keeps bounded raw Probe bytes and event rows off concurrent stack paths.
// Only the member selected by action is constructed, copied and accessed.
struct TcpTuplePayload {
    DWORD action=0;LONG completed=0;
    tcp_tuple_listener::ListenerIdentity listener{};
    std::array<char,33> nonce{};
    std::array<ProbeCleanupRecord,4> probe_cleanup{};
    cng::p0::EventWindow window{};
    bool verify_live=false;
    ULONGLONG started_utc=0,finished_utc=0;
    union {
        tcp_tuple::PhaseExecution phase;
        cng::p0::RecoveryReport recovery;
        cng::p0::diagnostic::DetailedEventObservation events;
        tcp_tuple_listener::EndpointSnapshot endpoint;
    };
    TcpTuplePayload():phase{}{}
};
static_assert(std::is_trivially_copyable_v<TcpTuplePayload>);
void PrepareTcpTuplePayload(TcpTuplePayload& payload,DWORD action) {
    payload.action=action;
    if(action==3)new(&payload.recovery)cng::p0::RecoveryReport{};
    else if(action==4)new(&payload.events)cng::p0::diagnostic::DetailedEventObservation{};
    else if(action==5)new(&payload.endpoint)tcp_tuple_listener::EndpointSnapshot{};
    else payload.phase.phase=static_cast<tcp_tuple::Phase>(action);
}
bool ExpectedTcpTupleExit(const cng::p0::native::RunResult<TcpTuplePayload>& r,DWORD incomplete) noexcept {
    return (r.outcome==cng::p0::native::Outcome::Completed&&r.worker_exit==0&&r.supervisor_exit==0)||
        (r.outcome==cng::p0::native::Outcome::WorkerError&&r.worker_exit==incomplete&&r.supervisor_exit==33);
}
std::string TcpTupleNonce(const std::array<char,33>& bytes) {
    if(bytes.back())return {};return std::string(bytes.data(),32);
}
__declspec(noinline) void TcpTupleWorkerMatrix(TcpTuplePayload& payload,const cng::p0::native::WorkerContext& context) {
    auto& phase=payload.phase;const auto offset=static_cast<std::size_t>(phase.phase)*4;
    const auto nonce=TcpTupleNonce(payload.nonce);
    if(offset>=12||!tcp_tuple_probe::ValidNonce(nonce))throw std::runtime_error("TCP_TUPLE_FIXED_PLAN_INVALID");
    for(std::size_t i=0;i<4;++i) {
        context.RequireAlive();RequireNoLiveNetworkAdapters();
        tcp_tuple_listener::VerifyOwnedListener(payload.listener,kTcpTupleSettings.executable_name);
        const auto invocation=offset+i;const auto& planned=tcp_tuple::kPlan[invocation];
        auto& row=phase.records[i];row.invocation=static_cast<std::uint32_t>(invocation);
        row.output_partial=true;phase.count=static_cast<std::uint32_t>(i+1);
        const auto& path=planned.identity==tcp_tuple_probe::Identity::Target?LabExePath():NonTargetExePath();
        const auto destination=planned.destination==tcp_tuple_probe::Destination::Tcp4?L"127.0.0.1":L"::1";
        const auto port=planned.destination==tcp_tuple_probe::Destination::Tcp4?L" 7899 ":L" 7898 ";
        const std::wstring args=std::wstring(L"--tcp ")+destination+port+
            std::wstring(nonce.begin(),nonce.end())+L" "+std::to_wstring(invocation);
        const DWORD remaining=cng::p0::native::Remaining(context.started,context.execution_ms);
        if(remaining<=2000)throw std::runtime_error("TCP_TUPLE_PHASE_CLEANUP_RESERVE_EXHAUSTED");
        const DWORD budget=(std::min)(kProbeTimeoutMs,remaining-2000);
        try {RunTcpTuplePinnedProbe(path,args.c_str(),budget,context,row,payload.probe_cleanup[i]);}
        catch(const cng::p0::native::Error& e){RecordProbePrimary(row,e.what(),e.code);}
        catch(const std::exception& e){RecordProbePrimary(row,e.what(),ERROR_GEN_FAILURE);}
        catch(...){RecordProbePrimary(row,"TCP_TUPLE_PROBE_EXCEPTION",ERROR_UNHANDLED_EXCEPTION);}
        if(!row.finished_utc)row.finished_utc=UtcFileTimeNow();
        tcp_tuple_probe::Packet packet;
        if(!row.process_id||!row.process_created||row.started_utc<row.process_created||
           row.finished_utc<row.started_utc||!row.output_complete||row.output_partial||row.output_truncated||
           row.output_size>row.output.size()||row.primary_error||row.primary_label[0]||row.cleanup_error||
           row.process_timed_out||!tcp_tuple_probe::Parse(std::string(row.output.data(),row.output_size),packet))
            throw std::runtime_error("TCP_TUPLE_PROBE_OBSERVATION_INCOMPLETE");
        const auto a=tcp_tuple_probe::Assess(packet);
        if(!a.valid||!a.diagnostics_complete||!a.tuple_complete||packet.run_nonce!=nonce||
           packet.invocation!=invocation||packet.identity!=planned.identity||packet.destination!=planned.destination||
           row.exit_code!=static_cast<std::uint32_t>(a.ExitCode()))
            throw std::runtime_error("TCP_TUPLE_PROBE_SCHEMA_OR_IDENTITY_INVALID");
        if(i&&row.started_utc<=phase.records[i-1].finished_utc)
            throw std::runtime_error("TCP_TUPLE_PROBE_TIME_OVERLAP");
        for(std::size_t j=0;j<i;++j)if(row.process_id==phase.records[j].process_id&&row.process_created==phase.records[j].process_created)
            throw std::runtime_error("TCP_TUPLE_DUPLICATE_PROCESS_METADATA");
        tcp_tuple_listener::VerifyOwnedListener(payload.listener,kTcpTupleSettings.executable_name);
        RequireNoLiveNetworkAdapters();context.RequireAlive();
    }
    phase.observations_complete=true;phase.completed=true;
}
__declspec(noinline) int TcpTupleWorker(TcpTuplePayload& payload,const cng::p0::native::WorkerContext& context) {
    context.RequireAlive();RequireHyperVGuest();RequireNoLiveNetworkAdapters();
    if(payload.action==3) {
        payload.recovery=cng::p0::ObserveSixKeys();InterlockedExchange(&payload.completed,1);
        return payload.recovery.AllAbsent()?0:40;
    }
    if(payload.action==4) {
        if(!payload.window.valid)return 43;
        const auto target=LabExePath();ScopedHandle targetPin;
        RequireDiagnosticProbePath(target);RequireNoReparseAncestors(target);
        RequirePinnedProbeHash(target,kExpectedTargetProbeSha256,targetPin);
        payload.events=ObserveDetailedEvents(target.c_str(),payload.window.start,payload.window.end);
        auto& common=payload.events.common;
        // Hash the exact typed AppID returned by this same observer before delivery.
        if(common.target_app_id.Valid()) {
            FWP_BYTE_BLOB blob{};blob.size=common.target_app_id.size;blob.data=common.target_app_id.bytes.data();
            try{RequirePinnedAppId(&blob,kExpectedTargetAppIdBytes,kExpectedTargetAppIdSha256,"TCP_TUPLE_EVENT_TARGET");}
            catch(...){common.malformed=true;}
        } else common.malformed=true;
        InterlockedExchange(&payload.completed,1);return payload.events.Complete()?0:43;
    }
    if(payload.action==5) {
        payload.started_utc=UtcFileTimeNow();
        if(payload.verify_live)tcp_tuple_listener::VerifyOwnedListener(payload.listener,kTcpTupleSettings.executable_name);
        payload.endpoint=tcp_tuple_listener::ObserveEndpoints(payload.listener.pid,true);
        payload.finished_utc=UtcFileTimeNow();InterlockedExchange(&payload.completed,1);
        return tcp_tuple_listener::EndpointComplete(payload.endpoint)?0:45;
    }
    if(payload.action>2)return 41;
    auto& phase=payload.phase;Session session;
    try {
        const auto target=LabExePath(),other=NonTargetExePath();ScopedHandle targetPin,otherPin;
        TcpTuplePreconditions(target,other,targetPin,otherPin,false);
        context.RequireAlive();tcp_tuple_listener::VerifyOwnedListener(payload.listener,kTcpTupleSettings.executable_name);
        if(phase.phase==tcp_tuple::Phase::Active) {
            auto installation=std::make_unique<cng::p0::diagnostic::PhaseExecution>();
            try{InstallTemporaryFilters(session,target,other,*installation,context);}
            catch(...){phase.transaction_abort=installation->transaction_abort;phase.filter_ids=installation->filter_ids;throw;}
            phase.transaction_abort=installation->transaction_abort;phase.filter_ids=installation->filter_ids;
        }
        TcpTupleWorkerMatrix(payload,context);
    } catch(const cng::p0::native::Error& e) {
        if(!phase.worker_error)phase.worker_error=e.code?e.code:ERROR_GEN_FAILURE;
        std::size_t i=0;for(;i+1<phase.primary_label.size()&&e.what()[i];++i)phase.primary_label[i]=e.what()[i];
        phase.primary_label[i]='\0';
    } catch(const std::exception& e) {
        if(!phase.worker_error)phase.worker_error=ERROR_GEN_FAILURE;
        std::size_t i=0;for(;i+1<phase.primary_label.size()&&e.what()[i];++i)phase.primary_label[i]=e.what()[i];
        phase.primary_label[i]='\0';
    } catch(...) {phase.worker_error=ERROR_UNHANDLED_EXCEPTION;}
    if(session.engine) {phase.close_attempted=true;phase.close_error=session.CloseEngine();phase.close_completed=true;}
    InterlockedExchange(&payload.completed,1);return phase.completed&&!phase.worker_error&&!phase.close_error?0:42;
}
struct TcpTupleEndpointCapture {
    cng::p0::ProcessEvidence process{};tcp_tuple_listener::ListenerIdentity listener{};
    tcp_tuple_listener::EndpointSnapshot snapshot{};ULONGLONG started_utc=0,finished_utc=0;
    bool present=false;
    bool Complete() const noexcept {return process.VerifiedDelivery()&&present&&listener.pid&&listener.created&&
        started_utc&&finished_utc>=started_utc&&snapshot.expected_pid==listener.pid&&tcp_tuple_listener::EndpointComplete(snapshot);}
    bool Released()const noexcept{return Complete()&&tcp_tuple_listener::Released(snapshot);}
    bool NoLiveListeners()const noexcept{return Complete()&&tcp_tuple_listener::NoLiveListeners(snapshot);}
};
class TcpTupleBackend {
    std::wstring target_=LabExePath(),other_=NonTargetExePath();
    ScopedHandle target_pin_,other_pin_;ULONGLONG active_started_=0;
    std::string nonce_;
public:
    tcp_tuple_listener::ListenerSession listeners{kTcpTupleSettings.executable_name};
    TcpTupleEndpointCapture ready{};
    std::array<std::array<ProbeCleanupRecord,4>,3> probe_cleanup{};
    explicit TcpTupleBackend(std::string nonce):nonce_(std::move(nonce)){}
    __declspec(noinline) void Preflight() {
        TcpTuplePreconditions(target_,other_,target_pin_,other_pin_,true);listeners.Start(nonce_);
        ready=ObserveEndpoint(true);
        if(!ready.Complete()||!tcp_tuple_listener::OwnedExactly(ready.snapshot))throw std::runtime_error("TCP_TUPLE_LISTENER_OWNERS_UNVERIFIED");
        listeners.Verify();
    }
    void VerifyListeners()const{listeners.Verify();}
    __declspec(noinline) TcpTupleEndpointCapture ObserveEndpoint(bool verify=false) noexcept {
        TcpTupleEndpointCapture report;report.listener=listeners.Identity();
        try {
            auto initial=std::make_unique<TcpTuplePayload>();PrepareTcpTuplePayload(*initial,5);
            initial->listener=report.listener;initial->verify_live=verify;
            auto limits=kTcpTupleSettings;limits.execution_ms=5000;limits.cleanup_ms=1000;
            const auto r=std::unique_ptr<cng::p0::native::RunResult<TcpTuplePayload>>(
                new cng::p0::native::RunResult<TcpTuplePayload>(cng::p0::native::Run(limits,*initial)));
            if(r->payload_stable&&r->payload.action==5&&r->payload.listener.pid==report.listener.pid&&r->payload.listener.created==report.listener.created) {
                report.present=r->payload.completed==1;report.snapshot=r->payload.endpoint;
                report.started_utc=r->payload.started_utc;report.finished_utc=r->payload.finished_utc;
            }
            report.process=cng::p0::BindProcessEvidence(*r,report.present,ExpectedTcpTupleExit(*r,45));
        }catch(const cng::p0::native::Error& e){report.process.attempted=true;report.process.error=e.code?e.code:ERROR_INVALID_DATA;}
        catch(...){report.process.attempted=true;report.process.error=ERROR_UNHANDLED_EXCEPTION;}
        return report;
    }
    __declspec(noinline) tcp_tuple::PhaseExecution RunPhase(tcp_tuple::Phase phase,const std::string& nonce) {
        auto initial=std::make_unique<TcpTuplePayload>();PrepareTcpTuplePayload(*initial,static_cast<DWORD>(phase));
        initial->listener=listeners.Identity();std::copy(nonce.begin(),nonce.end(),initial->nonce.begin());
        if(phase==tcp_tuple::Phase::Active)active_started_=GetTickCount64();
        const auto r=std::unique_ptr<cng::p0::native::RunResult<TcpTuplePayload>>(
            new cng::p0::native::RunResult<TcpTuplePayload>(cng::p0::native::Run(kTcpTupleSettings,*initial)));
        tcp_tuple::PhaseExecution report;report.phase=phase;
        const bool same=r->payload_stable&&r->payload.action==static_cast<DWORD>(phase)&&
            TcpTupleNonce(r->payload.nonce)==nonce&&r->payload.listener.pid==initial->listener.pid&&
            r->payload.listener.created==initial->listener.created;
        if(same){report=r->payload.phase;probe_cleanup[static_cast<std::size_t>(phase)]=r->payload.probe_cleanup;}
        report.process=cng::p0::BindProcessEvidence(*r,same&&r->payload.completed==1,ExpectedTcpTupleExit(*r,42));
        report.process_stopped=r->worker_exit_observed;report.job_empty=r->job_empty;
        if(!report.worker_error)report.worker_error=r->worker_error;
        if(!report.supervisor_error)report.supervisor_error=r->supervisor_error;
        if(!report.cleanup_error)report.cleanup_error=r->cleanup_error;
        if(!report.process.VerifiedDelivery()){report.completed=false;report.observations_complete=false;}
        return report;
    }
    __declspec(noinline) cng::p0::RecoveryReport ObserveRecovery() {
        auto initial=std::make_unique<TcpTuplePayload>();PrepareTcpTuplePayload(*initial,3);
        auto limits=kTcpTupleSettings;limits.execution_ms=5000;limits.cleanup_ms=1000;
        const auto r=std::unique_ptr<cng::p0::native::RunResult<TcpTuplePayload>>(
            new cng::p0::native::RunResult<TcpTuplePayload>(cng::p0::native::Run(limits,*initial)));
        cng::p0::RecoveryReport report;
        const bool present=r->payload_stable&&r->payload.action==3&&r->payload.completed==1;
        if(present)report=r->payload.recovery;
        report.process=cng::p0::BindProcessEvidence(*r,present,ExpectedTcpTupleExit(*r,40));return report;
    }
    std::uint64_t ActiveElapsedMs()const {
        const auto now=GetTickCount64();if(!active_started_||now<active_started_)throw std::runtime_error("TCP_TUPLE_ACTIVE_CLOCK_UNVERIFIED");
        return now-active_started_;
    }
    __declspec(noinline) cng::p0::diagnostic::DetailedEventObservation ObserveEvents(const tcp_tuple::PhaseExecution& active) noexcept {
        cng::p0::diagnostic::DetailedEventObservation report;
        try {
            auto initial=std::make_unique<TcpTuplePayload>();PrepareTcpTuplePayload(*initial,4);
            if(active.phase==tcp_tuple::Phase::Active&&active.count==4&&tcp_tuple::AssessPhase(active,tcp_tuple::Phase::Active,nonce_).complete&&active.process.VerifiedDelivery()) {
                initial->window.start=active.records[0].started_utc;initial->window.end=active.records[active.count-1].finished_utc;
                initial->window.valid=initial->window.start&&initial->window.end>=initial->window.start&&
                    initial->window.end-initial->window.start<=600000000ULL;
            }
            std::cout<<"CNG_TCP_TUPLE_EVENT_WINDOW valid="<<initial->window.valid<<" count="<<active.count
                <<" started_filetime="<<initial->window.start<<" finished_filetime="<<initial->window.end<<'\n';
            if(!initial->window.valid)return report;
            auto limits=kTcpTupleSettings;limits.execution_ms=5000;limits.cleanup_ms=1000;
            const auto r=std::unique_ptr<cng::p0::native::RunResult<TcpTuplePayload>>(
                new cng::p0::native::RunResult<TcpTuplePayload>(cng::p0::native::Run(limits,*initial)));
            const bool present=r->payload_stable&&r->payload.action==4&&r->payload.completed==1&&
                r->payload.window.start==initial->window.start&&r->payload.window.end==initial->window.end;
            if(present)report=r->payload.events;
            report.common.process=cng::p0::BindProcessEvidence(*r,present,ExpectedTcpTupleExit(*r,43));
        }catch(const cng::p0::native::Error& e){report.common.process.attempted=true;report.common.process.error=e.code?e.code:ERROR_INVALID_DATA;}
        catch(...){report.common.process.attempted=true;report.common.process.error=ERROR_UNHANDLED_EXCEPTION;}
        return report;
    }
};
void PrintTcpTupleLocalEvents(const cng::p0::diagnostic::DetailedEventObservation& report) {
    std::cout << "A750P0_TCP_TUPLE_DIAGNOSTIC_V1_LOCAL_EVENTS complete=" << report.Complete()
              << " malformed=" << report.local_malformed << " count=" << report.common.count
              << " layer_v4=" << report.common.layer_v4 << " layer_v6=" << report.common.layer_v6
              << " same_enumeration=1 pid_attribution=0\n";
    for(std::size_t i=0;i<report.common.count && i<report.local.size();++i) {
        const auto& row=report.local[i];
        std::cout << "A750P0_TCP_TUPLE_DIAGNOSTIC_V1_EVENT_LOCAL index=" << i << " copied=" << row.copied
                  << " source_index=" << row.index << " flags=" << row.raw_flags
                  << " address_available=" << row.address_present << " port_available=" << row.port_present
                  << " local_port=" << row.local_port << " local_v4_raw=" << row.local_v4
                  << " local_v6_raw=";
        for(const auto byte:row.local_v6)std::cout << static_cast<unsigned>(byte) << ':';
        std::cout << " scope_available=" << row.scope_present << " scope_raw=" << row.scope_id << '\n';
    }
}
void PrintTcpTupleEvents(const cng::p0::diagnostic::DetailedEventObservation& observed) {
    const auto& report=observed.common;
    PrintProcessEvidence("existing_events", report.process);
    std::cout << tcp_tuple_evidence::EventObservationSummary(observed);
    std::cout << "A750P0_TCP_TUPLE_DIAGNOSTIC_V1_EVENT_TARGET_APPID bytes=" << report.target_app_id.size << " hex=";
    PrintEventAppId(report.target_app_id); std::cout << '\n';
    for (std::size_t i = 0; i < report.count && i < report.records.size(); ++i) {
        const auto& event = report.records[i];
        std::cout << "A750P0_TCP_TUPLE_DIAGNOSTIC_V1_EVENT_RECORD index=" << i << " type=" << event.raw_type
                  << " flags=" << event.raw_flags << " fields=" << event.fields
                  << " timestamp=" << event.timestamp << " filter_id=" << event.filter_id
                  << " layer_id=" << event.layer_id << " direction=" << event.direction
                  << " loopback=" << event.loopback << " ip_version=" << static_cast<unsigned>(event.ip_version)
                  << " protocol=" << static_cast<unsigned>(event.protocol) << " remote_port=" << event.remote_port
                  << " remote_v4=" << event.remote_v4 << " remote_v6=";
        for (const auto value : event.remote_v6) std::cout << static_cast<unsigned>(value) << ':';
        std::cout << " app_id_bytes=" << event.app_id.size << " app_id_hex=";
        PrintEventAppId(event.app_id); std::cout << '\n';
    }
    const cng::p0::ApiStatus* statuses[] = {&report.engine_open, &report.app_id_query,
        &report.collection_query, &report.keyword_query, &report.layer_v4_query, &report.layer_v6_query,
        &report.enum_create, &report.enumeration, &report.collection_after_query, &report.keyword_after_query,
        &report.enum_destroy, &report.engine_close};
    const char* names[] = {"open", "app_id", "collection", "keywords", "layer_v4", "layer_v6",
        "enum_create", "enum", "collection_after", "keywords_after", "enum_destroy", "close"};
    for (std::size_t i = 0; i < 12; ++i)
        std::cout << "A750P0_TCP_TUPLE_DIAGNOSTIC_V1_EVENT_API=" << names[i] << " attempted=" << statuses[i]->attempted
                  << " error=" << statuses[i]->error << '\n';
    PrintTcpTupleLocalEvents(observed);
}
void PrintTcpTupleProbeCleanup(const tcp_tuple::Report& report,
        const std::array<std::array<ProbeCleanupRecord,4>,3>& records) {
    for (std::size_t p = 0; p < records.size(); ++p) {
        for (std::size_t i = 0; i < report.phases[p].count && i < records[p].size(); ++i) {
            const auto& record = records[p][i];
            std::cout << "CNG_TCP_TUPLE_PROBE_CLEANUP phase=" << p
                      << " invocation=" << report.phases[p].records[i].invocation
                      << " recorded=" << record.recorded << " stop_attempted=" << record.stop_attempted
                      << " final_wait_attempted=" << record.final_wait_attempted
                      << " process_present=" << record.process_present << " exit_confirmed=" << record.exit_confirmed
                      << " terminate_attempted=" << record.terminate_attempted
                      << " terminate_succeeded=" << record.terminate_succeeded
                      << " terminate_error=" << record.terminate_error << " wait_result=" << record.wait_result
                      << " wait_error=" << record.wait_error << " job_present=" << record.job_present
                      << " job_close_attempted=" << record.job_close_attempted
                      << " job_close_succeeded=" << record.job_close_succeeded << " job_empty=" << record.job_empty
                      << " job_close_error=" << record.job_close_error << " job_stop_error=" << record.job_stop_error
                      << " job_query_error=" << record.job_query_error << '\n';
        }
    }
}
void PrintTcpTupleEndpoint(const char* name,const TcpTupleEndpointCapture& capture) {
    std::cout<<"CNG_TCP_TUPLE_ENDPOINT_CAPTURE name="<<name<<" present="<<capture.present<<" complete="<<capture.Complete()
        <<" released="<<capture.Released()<<" no_live_listeners="<<capture.NoLiveListeners()<<" listener_pid="<<capture.listener.pid<<" listener_created="<<capture.listener.created
        <<" started_filetime="<<capture.started_utc<<" finished_filetime="<<capture.finished_utc<<'\n';
    PrintProcessEvidence(name,capture.process);std::cout<<tcp_tuple_listener::Serialize(capture.snapshot);
}
void PrintTcpTupleReport(const tcp_tuple::Report& report,const std::string& nonce) {
    std::cout<<"CNG_TCP_TUPLE_REPORT_V1 nonce="<<nonce<<" primary="<<static_cast<unsigned>(report.primary)
        <<" cleanup_failures="<<report.cleanup_failures<<" active_attempted="<<report.active_attempted
        <<" final_observer_attempted="<<report.final_observer_attempted<<" active_elapsed_verified="<<report.active_elapsed_verified
        <<" active_to_absence_ms="<<report.active_to_absence_ms<<" recovery_admissible="<<report.recovery_admissible
        <<" behavior_matrix_matched="<<report.behavior_matrix_matched<<" listener_checks="<<report.listener_checks_passed<<'\n';
    PrintRecoveryEvidence("tcp_tuple_initial",report.initial_absence);PrintRecoveryEvidence("tcp_tuple_final",report.final_absence);
    for(std::size_t p=0;p<3;++p) {
        const auto& phase=report.phases[p];const auto& a=report.assessments[p];
        PrintProcessEvidence(p==0?"tcp_tuple_baseline":p==1?"tcp_tuple_active":"tcp_tuple_recovered",phase.process);
        std::cout<<"CNG_TCP_TUPLE_PHASE index="<<p<<" phase="<<static_cast<unsigned>(phase.phase)<<" count="<<phase.count
            <<" completed="<<phase.completed<<" observations_complete="<<phase.observations_complete
            <<" matches="<<a.matches<<" assessment_complete="<<a.complete<<" behavior_matched="<<a.behavior_matched
            <<" worker_error="<<phase.worker_error<<" supervisor_error="<<phase.supervisor_error<<" cleanup_error="<<phase.cleanup_error
            <<" close_attempted="<<phase.close_attempted<<" close_completed="<<phase.close_completed<<" close_error="<<phase.close_error
            <<" transaction_abort_attempted="<<phase.transaction_abort.attempted<<" transaction_abort_error="<<phase.transaction_abort.error
            <<" primary_label_hex="<<tcp_tuple_listener::Hex(phase.primary_label.data(),phase.primary_label.size())<<'\n';
        for(std::size_t i=0;i<4;++i)std::cout<<"CNG_TCP_TUPLE_FILTER phase="<<p<<" index="<<i<<" id="<<phase.filter_ids[i]<<'\n';
        for(std::size_t i=0;i<phase.count&&i<4;++i) {
            const auto& r=phase.records[i];
            std::cout<<"CNG_TCP_TUPLE_PROBE invocation="<<r.invocation<<" process_id="<<r.process_id<<" process_created="<<r.process_created
                <<" started_filetime="<<r.started_utc<<" finished_filetime="<<r.finished_utc<<" exit="<<r.exit_code
                <<" output_size="<<r.output_size<<" output_complete="<<r.output_complete<<" output_partial="<<r.output_partial
                <<" output_truncated="<<r.output_truncated<<" timed_out="<<r.process_timed_out<<" primary_error="<<r.primary_error
                <<" cleanup_error="<<r.cleanup_error<<" primary_label_hex="<<tcp_tuple_listener::Hex(r.primary_label.data(),r.primary_label.size())<<'\n'
                <<"CNG_TCP_TUPLE_PROBE_RAW invocation="<<r.invocation<<" bytes="<<r.output_size<<" hex="
                <<tcp_tuple_listener::Hex(r.output.data(),(std::min)(static_cast<std::size_t>(r.output_size),r.output.size()))<<'\n';
        }
    }
    std::cout<<"END CNG_TCP_TUPLE_REPORT_V1 process_identity_proved=0 filter_attribution_proved=0 scope_attribution_proved=0 hard_deadline_proved=0 production_authorized=0 legacy_oracle_changed=0\n";
}
} // namespace
#endif
int wmain(int argc,wchar_t** argv) {
#if defined(CNG_ENABLE_LAB_APPLY)
    try {
        int code=0;
        if(argc>1&&wcscmp(argv[1],L"--p0-tcp-tuple-listener")==0) {
            RequireHyperVGuest();RequireNoLiveNetworkAdapters();
            if(tcp_tuple_listener::ListenerSession::Dispatch(argc,argv,kTcpTupleSettings.executable_name,code))return code;
        }
        if(cng::p0::native::Dispatch<TcpTuplePayload>(argc,argv,kTcpTupleSettings,TcpTupleWorker,code))return code;
    }catch(const std::exception& e){std::cerr<<"CNG_TCP_TUPLE_INTERNAL_ABORT: "<<e.what()<<'\n';return 12;}
#endif
    if(argc==1) {
        std::cout<<"CNG_TCP_TUPLE_DIAGNOSTIC_V1 dry_run=1 cases=12 destinations=127.0.0.1:7899,[::1]:7898 transport=TCP\n"
            <<"No WFP writes or Probe executions performed.\n";return 0;
    }
    if(argc!=4||wcscmp(argv[1],L"--lab-apply")||wcscmp(argv[2],L"--run-nonce"))return 2;
    const std::wstring wide(argv[3]);std::string nonce;
    for(const auto c:wide){if(c>127)return 2;nonce.push_back(static_cast<char>(c));}
    if(!cng::p0::tcp_tuple_probe_v1::ValidNonce(nonce))return 2;
#if !defined(CNG_ENABLE_LAB_APPLY)
    std::cerr<<"TCP_TUPLE_APPLY_DISABLED_IN_BUILD\n";return 2;
#else
    try {
        auto backend=std::make_unique<TcpTupleBackend>(nonce);
        const auto report=tcp_tuple::RunThreePhases(*backend,nonce);
        const auto parentIdentity=backend->listeners.ParentIdentity();
        const auto listenerIdentity=backend->listeners.Identity();
        const auto stopped=backend->listeners.Stop();
        const auto after=std::make_unique<TcpTupleEndpointCapture>(backend->ObserveEndpoint());
        const auto events=std::unique_ptr<cng::p0::diagnostic::DetailedEventObservation>(
            new cng::p0::diagnostic::DetailedEventObservation(backend->ObserveEvents(report->phases[1])));
        PrintTcpTupleReport(*report,nonce);PrintTcpTupleProbeCleanup(*report,backend->probe_cleanup);PrintTcpTupleEndpoint("tcp_tuple_ready",backend->ready);PrintTcpTupleEndpoint("tcp_tuple_stopped",*after);
        // Emit this experiment's canonical summary and raw bounded event/local rows.
        PrintTcpTupleEvents(*events);
        std::cout<<"CNG_TCP_TUPLE_LISTENER_CLEANUP attempted="<<stopped.attempted<<" identity_verified="<<stopped.identity_verified
            <<" evidence_captured="<<stopped.evidence_captured<<" evidence_complete="<<stopped.evidence_complete<<" evidence_error="<<stopped.evidence_error<<" stopped="<<stopped.process_stopped
            <<" job_empty="<<stopped.job_empty<<" forced="<<stopped.forced_termination<<" exit="<<stopped.exit_code
            <<" signal_error="<<stopped.signal_error<<" terminate_error="<<stopped.terminate_error<<" wait_error="<<stopped.wait_error
            <<" job_error="<<stopped.job_error<<" close_error="<<stopped.close_error<<" service_error="<<stopped.service_error
            <<" socket_close_error="<<stopped.socket_close_error<<" winsock_cleanup_error="<<stopped.winsock_cleanup_error
            <<" endpoints_immediately_released="<<after->Released()<<" no_live_listeners="<<after->NoLiveListeners()
            <<" endpoint_cleanup_contract=NORMAL_HELD_LISTENER_EXIT_ZERO_JOB_ZERO_NO_LIVE_LISTEN time_wait_preserved=1 drain_attempted=0 parent_endpoint_query_attempted=0\n";
        tcp_tuple_evidence::ListenerDelivery delivery;
        delivery.parent_pid=parentIdentity.pid;delivery.parent_created=parentIdentity.created;
        delivery.listener_pid=listenerIdentity.pid;delivery.listener_created=listenerIdentity.created;
        delivery.held_identity_verified=stopped.identity_verified;
        delivery.payload_stable=stopped.evidence_captured&&stopped.process_stopped&&stopped.job_empty;
        delivery.process_stopped=stopped.process_stopped;delivery.job_empty=stopped.job_empty;
        delivery.expected_exit=!stopped.forced_termination&&stopped.exit_code==0;
        const DWORD errors[]={stopped.signal_error,stopped.terminate_error,stopped.wait_error,
            stopped.job_error,stopped.close_error,stopped.service_error,stopped.socket_close_error,
            stopped.winsock_cleanup_error,stopped.evidence_error};
        for(auto error:errors)if(error&&!delivery.cleanup_error)delivery.cleanup_error=error;
        tcp_tuple_evidence::ListenerCorrelation positive;
        const auto* receiver=backend->listeners.Evidence();
        if(receiver) {
            std::cout<<tcp_tuple_listener::Serialize(*receiver);
            positive=tcp_tuple_evidence::CorrelateListener(*report,*receiver,delivery,nonce);
        }
        std::cout<<"CNG_TCP_TUPLE_POSITIVE_CONTROLS delivery_verified="<<positive.delivery_verified
            <<" collector_complete="<<positive.collector_complete<<" probe_report_complete="<<positive.probe_report_complete
            <<" unexpected_block_invocation_seen="<<positive.unexpected_block_invocation_seen
            <<" all_matched="<<positive.all_positive_controls_matched<<'\n';
        for(const auto& match:positive.cases)
            std::cout<<"CNG_TCP_TUPLE_LISTENER_MATCH invocation="<<match.invocation<<" matches="<<match.matches
                <<" code="<<static_cast<unsigned>(match.code)<<" evidence_index="<<match.evidence_index<<'\n';
        bool dropsMatched=true;
        for(const auto invocation:{4u,6u}) {
            const auto drop=tcp_tuple_evidence::CorrelateTcpDrop(report->phases[1],*events,nonce,events->common.target_app_id,invocation);
            std::cout<<"CNG_TCP_TUPLE_DROP_MATCH invocation="<<drop.match.invocation<<" matches="<<drop.match.matches
                <<" code="<<static_cast<unsigned>(drop.match.code)<<" evidence_index="<<drop.match.evidence_index
                <<" probe_complete="<<drop.probe_complete<<" event_observation_complete="<<drop.event_observation_complete
                <<" app_id_binding_agrees="<<drop.app_id_binding_agrees<<" event_scope_available="<<drop.event_scope_available
                <<" process_identity_proved=0 filter_attribution_proved=0 scope_attribution_proved=0 hard_deadline_proved=0 production_authorized=0\n";
            dropsMatched=dropsMatched&&drop.match.code==tcp_tuple_evidence::MatchCode::Matched;
        }
        const bool nativeEvidenceComplete=report->behavior_matrix_matched&&stopped.Succeeded()&&after->NoLiveListeners()&&
            positive.all_positive_controls_matched&&dropsMatched;
        std::cout<<"CNG_TCP_TUPLE_NATIVE_RESULT complete="<<nativeEvidenceComplete
            <<" status="<<(nativeEvidenceComplete?"NATIVE_DIAGNOSTIC_COMPLETE_AUDIT_JOIN_PENDING":"INCOMPLETE")
            <<" immediate_all_state_release_required=0 time_wait_preserved=1 drain_attempted=0 security5157_join_performed=0"
            <<" process_identity_proved=0 filter_attribution_proved=0 scope_attribution_proved=0 hard_deadline_proved=0 production_authorized=0 legacy_oracle_changed=0\n";
        // Exit 3 retains the diagnostic's inconclusive process/scope verdict.
        // Security5157 acceptance is a separate offline lease-adapter join.
        return nativeEvidenceComplete?3:2;
    }catch(const std::exception& e){std::cerr<<"CNG_TCP_TUPLE_ABORT: "<<e.what()<<'\n';return 2;}
#endif
}
