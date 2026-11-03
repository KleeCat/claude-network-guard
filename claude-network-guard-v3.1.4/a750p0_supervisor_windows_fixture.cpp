// Disposable Windows CI mechanism rehearsal. No WFP/audit/network/VM calls.
// Only this exact EXE's fixed roles may be spawned. No external PID/path input.
// An independent supervisor exclusively owns an inner kill-on-close Job;
// the test parent independently pins/observes its two synthetic descendants.
// The outer rescue Job stays OPEN until every success assertion is complete.
// This is not the real writer, rollback supervisor, or a hard timing proof.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <array>
#include <cwchar>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace fixture {
constexpr DWORD kWaitMs = 6000;
constexpr DWORD kActiveBudgetMs = 3000;  // Small synthetic CI timeout only.
constexpr DWORD kFallbackLifeMs = 15000;
constexpr DWORD kMagic = 0xC7505001;
constexpr DWORD kNormalExit = 0;
constexpr DWORD kWorkerErrorExit = 29;
constexpr DWORD kReportedWorkerError = 23;
constexpr DWORD kReportedDeadline = 24;
constexpr DWORD kKilledSupervisorExit = 97;
enum class Mode : DWORD { Normal = 1, WorkerError, Timeout, SupervisorDeath };
enum class Role { Supervisor, Worker, Descendant, Sentinel };

struct FailureRecord {
    volatile LONG claimed;
    DWORD win32;
    char label[96];
};
struct JobProcessRecord {
    DWORD pid;
    DWORD error;
    wchar_t image[512];
};
struct Shared {
    DWORD magic;
    DWORD mode;
    DWORD workerPid;
    DWORD descendantPid;
    ULONGLONG workerCreated;
    ULONGLONG descendantCreated;
    ULONGLONG elapsedMs;
    volatile LONG result;       // 0 pending, 1 normal, 2 worker error, 3 deadline
    volatile LONG cleanup;      // 0 unverified, 1 independently checked by supervisor
    volatile LONG stages[3];
    FailureRecord failures[3];
    DWORD innerActive;
    DWORD innerListed;
    JobProcessRecord innerProcesses[8];
};
Shared* diagnosticMapping = nullptr;
LONG diagnosticRole = -1;

void Stage(LONG stage) {
    if (diagnosticMapping && diagnosticRole >= 0 && diagnosticRole < 3)
        InterlockedExchange(&diagnosticMapping->stages[diagnosticRole], stage);
}

void Require(bool condition, const char* label) {
    if (!condition) {
        const DWORD error = GetLastError();
        if (diagnosticMapping && diagnosticRole >= 0 && diagnosticRole < 3) {
            auto& failure = diagnosticMapping->failures[diagnosticRole];
            if (InterlockedCompareExchange(&failure.claimed, 1, 0) == 0) {
                failure.win32 = error;
                size_t i = 0;
                for (; i + 1 < sizeof(failure.label) && label[i]; ++i)
                    failure.label[i] = label[i];
                failure.label[i] = '\0';
            }
        }
        std::cerr << "A750P0_SUPERVISOR_ASSERT_FAILED " << label
                  << " win32=" << error << '\n';
        throw std::runtime_error(label);
    }
}

struct Handle {
    HANDLE value = nullptr;
    Handle() = default;
    explicit Handle(HANDLE h) noexcept : value(h) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : value(other.value) { other.value = nullptr; }
    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) { Close(); value = other.value; other.value = nullptr; }
        return *this;
    }
    ~Handle() noexcept { Close(); }
    bool Valid() const noexcept { return value && value != INVALID_HANDLE_VALUE; }
    bool Close() noexcept {
        const bool ok = !Valid() || CloseHandle(value) != FALSE;
        value = nullptr;
        return ok;
    }
};

struct Child {
    Handle process;
    Handle thread;
    DWORD pid = 0;
    Child() = default;
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;
    Child(Child&&) noexcept = default;
    Child& operator=(Child&&) = delete;
    ~Child() noexcept {
        // Exact CreateProcess handle only. Never reopen a PID to terminate it.
        if (process.Valid() && WaitForSingleObject(process.value, 0) == WAIT_TIMEOUT) {
            (void)TerminateProcess(process.value, 99);
            (void)WaitForSingleObject(process.value, kWaitMs);
        }
    }
};

std::wstring OwnExe() {
    std::array<wchar_t, 32768> buf{};
    const DWORD count = GetModuleFileNameW(nullptr, buf.data(),
                                           static_cast<DWORD>(buf.size()));
    Require(count > 0 && count < buf.size(), "own_exe_path");
    const std::wstring path(buf.data(), count);
    const size_t slash = path.find_last_of(L"\\/");
    Require(path.substr(slash == std::wstring::npos ? 0 : slash + 1) ==
            L"CNG-A750P0-supervisor-fixture.exe", "fixed_disposable_exe_name");
    return path;
}

ULONGLONG CreationTime(HANDLE process) {
    FILETIME created{}, exited{}, kernel{}, user{};
    Require(GetProcessTimes(process, &created, &exited, &kernel, &user) != FALSE,
            "creation_time_query");
    return (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) |
           created.dwLowDateTime;
}

void VerifyImage(HANDLE process) {
    std::array<wchar_t, 32768> path{};
    DWORD count = static_cast<DWORD>(path.size());
    Require(QueryFullProcessImageNameW(process, 0, path.data(), &count) != FALSE &&
            _wcsicmp(OwnExe().c_str(), path.data()) == 0, "exact_own_image");
}

bool InJob(HANDLE process, HANDLE job) {
    BOOL member = FALSE;
    Require(IsProcessInJob(process, job, &member) != FALSE, "job_membership_query");
    return member != FALSE;
}

struct Job {
    Handle handle;
    Job() : handle(CreateJobObjectW(nullptr, nullptr)) {
        Require(handle.Valid(), "private_job_create");
        DWORD flags = 0;
        Require(GetHandleInformation(handle.value, &flags) != FALSE &&
                (flags & HANDLE_FLAG_INHERIT) == 0, "job_handle_noninheritable");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        Require(SetInformationJobObject(handle.value, JobObjectExtendedLimitInformation,
                    &limits, sizeof(limits)) != FALSE, "kill_on_close_set");
    }
    DWORD Active() const {
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
        Require(QueryInformationJobObject(handle.value, JobObjectBasicAccountingInformation,
                    &info, sizeof(info), nullptr) != FALSE, "job_active_query");
        return info.ActiveProcesses;
    }
    bool AwaitEmpty() const {
        const ULONGLONG started = GetTickCount64();
        do {
            if (Active() == 0) return true;
            Sleep(10);
        } while (GetTickCount64() - started < kWaitMs);
        return Active() == 0;
    }
};

void RecordOwnedJobProcesses(const Job& job, Shared& shared) {
    // Read-only diagnostics from this owned Job, never a termination target.
    struct ProcessList {
        DWORD assigned;
        DWORD listed;
        ULONG_PTR pids[8];
    } list{};
    shared.innerActive = job.Active();
    Require(QueryInformationJobObject(job.handle.value, JobObjectBasicProcessIdList,
                &list, sizeof(list), nullptr) != FALSE && list.listed <= 8,
            "owned_job_process_list");
    shared.innerListed = list.listed;
    for (DWORD i = 0; i < list.listed; ++i) {
        auto& record = shared.innerProcesses[i];
        record.pid = static_cast<DWORD>(list.pids[i]);
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, record.pid));
        if (!process.Valid()) { record.error = GetLastError(); continue; }
        if (!InJob(process.value, job.handle.value)) {
            record.error = ERROR_INVALID_DATA;
            continue;
        }
        DWORD length = static_cast<DWORD>(std::size(record.image));
        if (!QueryFullProcessImageNameW(process.value, 0, record.image, &length))
            record.error = GetLastError();
    }
}

struct Attributes {
    std::vector<BYTE> storage;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
    bool initialized = false;
    ~Attributes() noexcept {
        if (initialized) DeleteProcThreadAttributeList(list);
    }
    void Init(std::vector<HANDLE>& allowed) {
        Require(!allowed.empty(), "explicit_nonempty_handle_list");
        for (HANDLE handle : allowed) {
            DWORD flags = 0;
            Require(GetHandleInformation(handle, &flags) != FALSE &&
                    (flags & HANDLE_FLAG_INHERIT) != 0, "allowed_handle_inheritable");
        }
        SIZE_T bytes = 0;
        Require(InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes) == FALSE &&
                GetLastError() == ERROR_INSUFFICIENT_BUFFER && bytes > 0,
                "attribute_size");
        storage.resize(bytes);
        list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        Require(InitializeProcThreadAttributeList(list, 1, 0, &bytes) != FALSE,
                "attribute_initialize");
        initialized = true;
        Require(UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    allowed.data(), allowed.size() * sizeof(HANDLE), nullptr, nullptr) != FALSE,
                "handle_allowlist_set");
    }
};

const wchar_t* ModeName(Mode mode) {
    switch (mode) {
    case Mode::Normal: return L"normal";
    case Mode::WorkerError: return L"worker-error";
    case Mode::Timeout: return L"timeout";
    case Mode::SupervisorDeath: return L"supervisor-death";
    }
    throw std::runtime_error("unknown_mode");
}

Mode ParseMode(const wchar_t* arg) {
    for (Mode mode : {Mode::Normal, Mode::WorkerError, Mode::Timeout, Mode::SupervisorDeath}) {
        if (wcscmp(arg, ModeName(mode)) == 0) return mode;
    }
    throw std::runtime_error("only_fixed_modes_permitted");
}

const wchar_t* RoleName(Role role) {
    switch (role) {
    case Role::Supervisor: return L"--supervisor";
    case Role::Worker: return L"--worker";
    case Role::Descendant: return L"--descendant";
    case Role::Sentinel: return L"--sentinel";
    }
    throw std::runtime_error("unknown_role");
}

Child SpawnOwn(Role role, Mode mode, std::vector<HANDLE> allowed, Job* assign) {
    const std::wstring exe = OwnExe();
    std::wstring command = L"\"" + exe + L"\" " + RoleName(role) + L" " + ModeName(mode);
    for (HANDLE h : allowed) command += L" " + std::to_wstring(reinterpret_cast<ULONG_PTR>(h));
    std::vector<wchar_t> mutableCommand(command.begin(), command.end());
    mutableCommand.push_back(L'\0');
    Attributes attributes;
    attributes.Init(allowed);
    STARTUPINFOEXW start{};
    start.StartupInfo.cb = sizeof(start);
    start.lpAttributeList = attributes.list;
    PROCESS_INFORMATION info{};
    Require(CreateProcessW(exe.c_str(), mutableCommand.data(), nullptr, nullptr, TRUE,
                CREATE_SUSPENDED | DETACHED_PROCESS | EXTENDED_STARTUPINFO_PRESENT,
                nullptr, nullptr, &start.StartupInfo, &info) != FALSE,
            "create_exact_self_suspended");
    Child child;
    child.process = Handle(info.hProcess);
    child.thread = Handle(info.hThread);
    child.pid = info.dwProcessId;
    VerifyImage(child.process.value);
    Require(GetProcessId(child.process.value) == child.pid &&
            child.pid != GetCurrentProcessId(), "direct_child_identity");
    if (assign) {
        Require(AssignProcessToJobObject(assign->handle.value, child.process.value) != FALSE,
                "assign_before_resume");
        Require(InJob(child.process.value, assign->handle.value), "assigned_before_resume");
    }
    Require(ResumeThread(child.thread.value) == 1, "resume_exact_suspended_child");
    Require(child.thread.Close(), "thread_handle_close");
    return child;
}

struct View {
    Shared* data = nullptr;
    explicit View(HANDLE mapping) {
        data = static_cast<Shared*>(MapViewOfFile(mapping, FILE_MAP_READ | FILE_MAP_WRITE,
                                                   0, 0, sizeof(Shared)));
        Require(data != nullptr, "map_synthetic_memory");
        diagnosticMapping = data;
    }
    ~View() noexcept {
        if (diagnosticMapping == data) diagnosticMapping = nullptr;
        if (data) (void)UnmapViewOfFile(data);
    }
    void Validate(Mode mode) const {
        Require(data->magic == kMagic && data->mode == static_cast<DWORD>(mode),
                "synthetic_mapping_identity");
    }
};

Handle Event() {
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    Handle event(CreateEventW(&security, TRUE, FALSE, nullptr));
    Require(event.Valid(), "anonymous_event_create");
    return event;
}

void Signal(HANDLE event) { Require(SetEvent(event) != FALSE, "event_signal"); }
void Await(HANDLE handle, DWORD timeout, const char* label) {
    Require(WaitForSingleObject(handle, timeout) == WAIT_OBJECT_0, label);
}
DWORD ExitCode(HANDLE process) {
    DWORD code = STILL_ACTIVE;
    Require(GetExitCodeProcess(process, &code) != FALSE, "process_exit_query");
    return code;
}
DWORD Remaining(ULONGLONG started) {
    const ULONGLONG elapsed = GetTickCount64() - started;
    return elapsed >= kActiveBudgetMs ? 0 : kActiveBudgetMs - static_cast<DWORD>(elapsed);
}

Handle PinObserved(DWORD pid, ULONGLONG creation, HANDLE expectedJob) {
    Require(pid != 0 && pid != GetCurrentProcessId() && creation != 0, "observed_identity_present");
    // Read/synchronize only; this reopened PID is NEVER used to terminate.
    Handle process(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    Require(process.Valid() && GetProcessId(process.value) == pid &&
            CreationTime(process.value) == creation, "pin_pid_and_creation_time");
    VerifyImage(process.value);
    Require(InJob(process.value, expectedJob), "observed_exact_job_membership");
    return process;
}

int Descendant(Mode mode, const std::vector<HANDLE>& h) {
    Require(h.size() == 3, "descendant_fixed_handle_count");
    View view(h[0]); view.Validate(mode);
    Stage(1);
    view.data->descendantCreated = CreationTime(GetCurrentProcess());
    view.data->descendantPid = GetCurrentProcessId();
    Signal(h[1]);
    Stage(2);
    Await(h[2], kFallbackLifeMs, "descendant_release_timeout");
    if (mode == Mode::Normal) return 0;
    Sleep(kFallbackLifeMs); // Failsafe only; expected scoped Job termination first.
    return 80;
}

int Worker(Mode mode, const std::vector<HANDLE>& h) {
    Require(h.size() == 4, "worker_fixed_handle_count");
    View view(h[0]); view.Validate(mode);
    Stage(1);
    view.data->workerCreated = CreationTime(GetCurrentProcess());
    view.data->workerPid = GetCurrentProcessId();
    Child descendant = SpawnOwn(Role::Descendant, mode, {h[0], h[1], h[3]}, nullptr);
    Stage(2);
    Await(h[1], kWaitMs, "descendant_ready");
    Require(view.data->descendantPid == descendant.pid &&
            view.data->descendantCreated == CreationTime(descendant.process.value),
            "descendant_creator_identity_matches");
    Signal(h[2]);
    Stage(3);
    Await(h[3], kFallbackLifeMs, "worker_release_timeout");
    if (mode == Mode::WorkerError) {
        // Abrupt exit intentionally bypasses C++ cleanup; descendant remains.
        ExitProcess(kWorkerErrorExit);
    }
    if (mode == Mode::Normal) {
        Await(descendant.process.value, kWaitMs, "normal_descendant_exit");
        Require(ExitCode(descendant.process.value) == 0, "normal_descendant_code");
        return 0;
    }
    Sleep(kFallbackLifeMs);
    return 81;
}

int Supervisor(Mode mode, const std::vector<HANDLE>& h) {
    Require(h.size() == 6, "supervisor_fixed_handle_count");
    View view(h[0]); view.Validate(mode);
    Stage(1);
    Job inner; // The ONLY handle to this Job; never duplicated or inherited.
    const ULONGLONG started = GetTickCount64(); // Before child creation/resume.
    Child worker = SpawnOwn(Role::Worker, mode, {h[0], h[1], h[2], h[5]}, &inner);
    Stage(2);
    Await(h[2], Remaining(started), "worker_tree_ready_before_budget");
    Stage(3);
    Require(view.data->workerPid == worker.pid &&
            view.data->workerCreated == CreationTime(worker.process.value),
            "worker_creator_identity_matches");
    Handle descendant = PinObserved(view.data->descendantPid,
                                     view.data->descendantCreated, inner.handle.value);
    RecordOwnedJobProcesses(inner, *view.data);
    Require(view.data->innerActive == 2, "exact_two_inner_processes");
    Stage(4);
    Signal(h[3]); // Parent now pins both still-live process identities.
    Await(h[4], Remaining(started), "parent_observer_release_before_budget");
    Require(Remaining(started) != 0, "no_late_child_release");
    Signal(h[5]);
    Stage(5);
    const DWORD waited = WaitForSingleObject(worker.process.value, Remaining(started));
    Require(waited == WAIT_OBJECT_0 || waited == WAIT_TIMEOUT, "worker_bounded_wait");
    LONG result = 0;
    if (waited == WAIT_TIMEOUT || Remaining(started) == 0) {
        result = 3;
    } else {
        result = ExitCode(worker.process.value) == kNormalExit ? 1 : 2;
    }
    InterlockedExchange(&view.data->result, result); // Latch primary result first.
    if (inner.Active() != 0) {
        Require(TerminateJobObject(inner.handle.value, 98) != FALSE,
                "terminate_only_owned_inner_job");
    }
    Require(inner.AwaitEmpty(), "inner_job_active_zero");
    Await(worker.process.value, kWaitMs, "worker_exit_independently_observed");
    Await(descendant.value, kWaitMs, "descendant_exit_independently_observed");
    view.data->elapsedMs = GetTickCount64() - started;
    InterlockedExchange(&view.data->cleanup, 1);
    Require(inner.handle.Close(), "verified_empty_inner_job_close");
    return result == 1 ? 0 : result == 2 ? kReportedWorkerError : kReportedDeadline;
}

void PrintDiagnostics(const Shared& shared) {
    std::cout << "A750P0_SUPERVISOR_INNER_JOB active=" << shared.innerActive
              << " listed=" << shared.innerListed << '\n';
    for (DWORD i = 0; i < shared.innerListed && i < 8; ++i) {
        const auto& record = shared.innerProcesses[i];
        std::wcout << L"A750P0_SUPERVISOR_INNER_PROCESS pid=" << record.pid
                   << L" error=" << record.error << L" image=" << record.image << L'\n';
    }
    for (int i = 0; i < 3; ++i) {
        const auto& failure = shared.failures[i];
        std::cout << "A750P0_SUPERVISOR_CHILD_DIAGNOSTIC role=" << i
                  << " stage=" << shared.stages[i]
                  << " error=" << failure.win32
                  << " label=" << failure.label << '\n';
    }
    std::cout << std::flush;
}

void ParentCase(Mode mode, const char* marker) {
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    Handle mapping(CreateFileMappingW(INVALID_HANDLE_VALUE, &security, PAGE_READWRITE,
                                     0, static_cast<DWORD>(sizeof(Shared)), nullptr));
    Require(mapping.Valid(), "anonymous_mapping_create");
    View view(mapping.value);
    ZeroMemory(view.data, sizeof(Shared));
    view.data->magic = kMagic;
    view.data->mode = static_cast<DWORD>(mode);
    Handle descReady = Event(), treeReady = Event(), superReady = Event();
    Handle proceed = Event(), runChildren = Event(), stopSentinel = Event();
    Job rescue; // Independent outer containment; NOT closed to make a test pass.
    Job sentinelJob;
    Child sentinel = SpawnOwn(Role::Sentinel, mode, {stopSentinel.value}, &sentinelJob);
    Child supervisor = SpawnOwn(Role::Supervisor, mode,
        {mapping.value, descReady.value, treeReady.value, superReady.value,
         proceed.value, runChildren.value}, &rescue);
    HANDLE readiness[] = {superReady.value, supervisor.process.value};
    const DWORD ready = WaitForMultipleObjects(2, readiness, FALSE, kWaitMs);
    if (ready != WAIT_OBJECT_0) {
        std::cout << "A750P0_SUPERVISOR_STARTUP_FAILED wait=" << ready
                  << " supervisor_exit=" << ExitCode(supervisor.process.value)
                  << " worker_pid=" << view.data->workerPid
                  << " descendant_pid=" << view.data->descendantPid << '\n';
        PrintDiagnostics(*view.data);
    }
    Require(ready == WAIT_OBJECT_0, "independent_supervisor_ready");
    Handle worker = PinObserved(view.data->workerPid, view.data->workerCreated,
                                rescue.handle.value);
    Handle descendant = PinObserved(view.data->descendantPid, view.data->descendantCreated,
                                    rescue.handle.value);
    Require(view.data->workerPid != view.data->descendantPid &&
            view.data->workerPid != supervisor.pid &&
            view.data->descendantPid != supervisor.pid, "three_distinct_processes");
    Require(WaitForSingleObject(worker.value, 0) == WAIT_TIMEOUT &&
            WaitForSingleObject(descendant.value, 0) == WAIT_TIMEOUT &&
            rescue.Active() == 3, "observed_live_three_process_tree");
    Require(!InJob(sentinel.process.value, rescue.handle.value) &&
            sentinelJob.Active() == 1, "sentinel_outside_supervised_tree");
    if (mode == Mode::SupervisorDeath) {
        Require(TerminateProcess(supervisor.process.value, kKilledSupervisorExit) != FALSE,
                "kill_only_exact_owned_supervisor");
    } else {
        Signal(proceed.value);
    }
    Await(supervisor.process.value, kWaitMs * 2, "supervisor_bounded_exit");
    const DWORD expected = mode == Mode::Normal ? 0 :
                           mode == Mode::WorkerError ? kReportedWorkerError :
                           mode == Mode::Timeout ? kReportedDeadline : kKilledSupervisorExit;
    const DWORD actual = ExitCode(supervisor.process.value);
    if (actual != expected) {
        std::cout << "A750P0_SUPERVISOR_STATUS_FAILED actual=" << actual
                  << " expected=" << expected << '\n';
        PrintDiagnostics(*view.data);
    }
    Require(actual == expected, "expected_supervisor_status");
    // A successful status alone is insufficient: the independent parent waits
    // on the previously pinned identities and queries its still-open Job.
    Await(worker.value, kWaitMs, "parent_observed_worker_exit");
    Await(descendant.value, kWaitMs, "parent_observed_descendant_exit");
    Require(rescue.AwaitEmpty(), "parent_outer_job_active_zero_without_closing");
    if (mode == Mode::SupervisorDeath) {
        Require(view.data->result == 0 && view.data->cleanup == 0,
                "dead_supervisor_cannot_claim_cleanup");
    } else {
        const LONG expectedResult = mode == Mode::Normal ? 1 : mode == Mode::WorkerError ? 2 : 3;
        Require(view.data->result == expectedResult && view.data->cleanup == 1,
                "primary_and_cleanup_results_match");
    }
    Require(WaitForSingleObject(sentinel.process.value, 0) == WAIT_TIMEOUT &&
            sentinelJob.Active() == 1, "unrelated_sentinel_survived");
    Signal(stopSentinel.value);
    Await(sentinel.process.value, kWaitMs, "sentinel_graceful_exit");
    Require(ExitCode(sentinel.process.value) == 0 && sentinelJob.AwaitEmpty(),
            "sentinel_independent_exit_verified");
    Require(rescue.handle.Close() && sentinelJob.handle.Close(), "empty_parent_jobs_close");
    std::cout << "A750P0_SUPERVISOR_CASE_PASSED " << marker
              << " elapsed_ms=" << view.data->elapsedMs << '\n' << std::flush;
}

HANDLE ParseHandle(const wchar_t* arg) {
    const std::wstring text(arg);
    Require(!text.empty(), "empty_handle_argument");
    for (wchar_t c : text) Require(c >= L'0' && c <= L'9', "decimal_handle_only");
    size_t consumed = 0;
    const unsigned long long value = std::stoull(text, &consumed, 10);
    Require(consumed == text.size() && value > 0 &&
            value <= (std::numeric_limits<ULONG_PTR>::max)(), "handle_value_range");
    return reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(value));
}

int Main(int argc, wchar_t** argv) {
    (void)OwnExe();
    if (argc == 1) {
        ParentCase(Mode::Normal, "NORMAL_EXIT");
        ParentCase(Mode::WorkerError, "WORKER_ABRUPT_EXIT_DESCENDANT_REAPED");
        ParentCase(Mode::Timeout, "HUNG_TREE_DEADLINE_TERMINATION");
        ParentCase(Mode::SupervisorDeath, "SUPERVISOR_DEATH_KILL_ON_CLOSE");
        std::cout << "A750P0_SUPERVISOR_CASE_COUNT=4\n"
                  << "A750P0_SUPERVISOR_REAL_WFP_EXECUTED=False\n"
                  << "A750P0_SUPERVISOR_REAL_AUDIT_CHANGED=False\n"
                  << "A750P0_SUPERVISOR_HARD_DEADLINE_PROVED=False\n"
                  << "A750P0_SUPERVISOR_PRODUCTION_AUTHORIZED=False\n";
        return 0;
    }
    Require(argc >= 4 && argc <= 9, "fixed_role_argument_count");
    const Mode mode = ParseMode(argv[2]);
    std::vector<HANDLE> handles;
    for (int i = 3; i < argc; ++i) handles.push_back(ParseHandle(argv[i]));
    if (wcscmp(argv[1], L"--supervisor") == 0) {
        diagnosticRole = 0;
        return Supervisor(mode, handles);
    }
    if (wcscmp(argv[1], L"--worker") == 0) {
        diagnosticRole = 1;
        return Worker(mode, handles);
    }
    if (wcscmp(argv[1], L"--descendant") == 0) {
        diagnosticRole = 2;
        return Descendant(mode, handles);
    }
    if (wcscmp(argv[1], L"--sentinel") == 0) {
        Require(handles.size() == 1, "sentinel_fixed_handle_count");
        Await(handles[0], kFallbackLifeMs, "sentinel_release_timeout");
        return 0;
    }
    throw std::runtime_error("external_roles_not_permitted");
}
} // namespace fixture

int wmain(int argc, wchar_t** argv) {
    try { return fixture::Main(argc, argv); }
    catch (const std::exception& e) {
        std::cerr << "A750P0_SUPERVISOR_FIXTURE_FAILED " << e.what() << '\n';
        return 12;
    }
}
