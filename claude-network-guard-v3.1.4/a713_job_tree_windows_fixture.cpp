// A7.13 standalone disposable Windows CI test. NO WFP / proxy / Claude APIs.
// Scope every Job to ONLY a child copy of this one synthetic executable.
// The bounded grandchild sleeps for 60s ONLY if the job cleanup failed;
// the CI job imposes an overall timeout and contains no real user process.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstdlib>
#include <cwchar>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
struct Owned {
    HANDLE handle = nullptr;
    explicit Owned(HANDLE h = nullptr) : handle(h) {}
    Owned(const Owned&) = delete;
    Owned& operator=(const Owned&) = delete;
    ~Owned() { close(); }
    void close() {
        if (handle && handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
        handle = nullptr;
    }
};
void Need(bool yes, const char* label) {
    if (!yes) {
        std::cerr << "A713_ASSERTION_FAILED " << label
                  << " GetLastError=" << GetLastError() << "\n";
        throw std::runtime_error(label);
    }
}
std::wstring OwnExe() {
    std::vector<wchar_t> chars(32768, 0);
    DWORD n = GetModuleFileNameW(nullptr, chars.data(),
                                 static_cast<DWORD>(chars.size()));
    Need(n > 0 && n < chars.size(), "A713_GET_OWN_EXE");
    std::wstring path(chars.data(), n);
    Need(path.find(L"CNG-A713-job-fixture.exe") != std::wstring::npos,
         "A713_ONLY_DISPOSABLE_SELF_EXE");
    return path;
}
std::wstring Marker() {
    wchar_t temp[MAX_PATH + 2]{};
    DWORD n = GetTempPathW(MAX_PATH, temp);
    Need(n > 0 && n < MAX_PATH, "A713_TEMP_PATH");
    return std::wstring(temp) + L"CNG-A713-JOB-MARKER-" +
           std::to_wstring(GetCurrentProcessId()) + L".pid";
}
bool WriteMarker(const wchar_t* filename) {
    Owned file(CreateFileW(filename, GENERIC_WRITE, 0, nullptr,
                           CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY, nullptr));
    if (!file.handle || file.handle == INVALID_HANDLE_VALUE) return false;
    std::string bytes = std::to_string(GetCurrentProcessId());
    DWORD written = 0;
    return WriteFile(file.handle, bytes.data(),
                     static_cast<DWORD>(bytes.size()), &written, nullptr) &&
           written == bytes.size();
}
DWORD ReadMarker(const std::wstring& marker) {
    Owned f(CreateFileW(marker.c_str(), GENERIC_READ, FILE_SHARE_READ,
                        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                        nullptr));
    if (!f.handle || f.handle == INVALID_HANDLE_VALUE) return 0;
    char content[32]{};
    DWORD n = 0;
    if (!ReadFile(f.handle, content, sizeof(content)-1, &n, nullptr) || n == 0)
        return 0;
    return static_cast<DWORD>(std::strtoul(content, nullptr, 10));
}
bool Spawn(const std::wstring& exe, const std::wstring& args,
           bool inheritStdout, DWORD flags, PROCESS_INFORMATION* out,
           HANDLE overrideStdout = nullptr) {
    const std::wstring cmd = L"\"" + exe + L"\" " + args;
    std::vector<wchar_t> mutableCmd(cmd.begin(), cmd.end());
    mutableCmd.push_back(L'\0');
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    if (inheritStdout) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = overrideStdout ? overrideStdout : GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = si.hStdOutput;
    }
    return CreateProcessW(exe.c_str(), mutableCmd.data(), nullptr, nullptr,
                          inheritStdout ? TRUE : FALSE, flags, nullptr,
                          nullptr, &si, out) != FALSE;
}
void ParentTest() {
    const std::wstring self = OwnExe();
    const std::wstring marker = Marker();
    DeleteFileW(marker.c_str());

    // Private anonymous pipe is not the GitHub runner console. Only direct
    // child and its same-Job descendant may inherit the writer handle.
    SECURITY_ATTRIBUTES attrs{};
    attrs.nLength = sizeof(attrs);
    attrs.bInheritHandle = TRUE;
    HANDLE rawReader = nullptr, rawWriter = nullptr;
    Need(CreatePipe(&rawReader, &rawWriter, &attrs, 0) != FALSE,
         "A713_PRIVATE_PIPE_CREATE");
    Owned reader(rawReader), writer(rawWriter);
    Need(SetHandleInformation(reader.handle, HANDLE_FLAG_INHERIT, 0) != FALSE,
         "A713_PRIVATE_PIPE_READER_NONINHERITABLE");

    Owned job(CreateJobObjectW(nullptr, nullptr));
    Need(job.handle != nullptr, "A713_JOB_CREATE");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
    limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    Need(SetInformationJobObject(job.handle, JobObjectExtendedLimitInformation,
                                 &limit, sizeof(limit)) != FALSE,
         "A713_JOB_KILL_ON_CLOSE_CONFIGURED");

    PROCESS_INFORMATION pi{};
    const std::wstring args = L"--fixture-parent-with-grandchild \"" +
                              marker + L"\"";
    Need(Spawn(self, args, true, CREATE_SUSPENDED | CREATE_NO_WINDOW,
               &pi, writer.handle), "A713_SUSPENDED_CHILD_CREATE");
    writer.close();  // no parent writer survives; only assigned Job processes
    Owned direct(pi.hProcess), thread(pi.hThread);
    // Assignment happens BEFORE first instruction of the child runs.
    if (!AssignProcessToJobObject(job.handle, direct.handle)) {
        TerminateProcess(direct.handle, 0xE1);
        WaitForSingleObject(direct.handle, 5000);
        throw std::runtime_error("A713_ASSIGN_BEFORE_RESUME_FAILED");
    }
    BOOL directInJob = FALSE;
    Need(IsProcessInJob(direct.handle, job.handle, &directInJob) && directInJob,
         "A713_DIRECT_CHILD_ASSIGNED_BEFORE_RESUME");
    std::cout << "A713_JOB_ASSIGNMENT_PRE_RESUME_PASS\n" << std::flush;
    DWORD resumed = ResumeThread(thread.handle);
    Need(resumed != static_cast<DWORD>(-1), "A713_RESUME_OWN_SUSPENDED_CHILD");
    thread.close();
    Need(WaitForSingleObject(direct.handle, 4000) == WAIT_OBJECT_0,
         "A713_DIRECT_CHILD_EXITS");

    ULONGLONG begin = GetTickCount64();
    DWORD descendantPid = 0;
    while (GetTickCount64() - begin < 3000) {
        descendantPid = ReadMarker(marker);
        if (descendantPid) break;
        Sleep(10);
    }
    DeleteFileW(marker.c_str());
    Need(descendantPid != 0, "A713_DESCENDANT_RECORDED_PID");
    Owned descendant(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                                  FALSE, descendantPid));
    Need(descendant.handle != nullptr, "A713_OPEN_OWN_DESCENDANT");
    BOOL descendantInJob = FALSE;
    Need(IsProcessInJob(descendant.handle, job.handle, &descendantInJob) &&
         descendantInJob, "A713_DESCENDANT_INHERITS_JOB");
    Need(WaitForSingleObject(descendant.handle, 0) == WAIT_TIMEOUT,
         "A713_DESCENDANT_RUNNING_UNTIL_JOB_CLOSE");
    std::cout << "A713_DESCENDANT_IN_SAME_JOB_CONFIRMED\n" << std::flush;

    // Unrelated benign self-fixture is never assigned to the CNG test Job.
    PROCESS_INFORMATION independentInfo{};
    Need(Spawn(self, L"--fixture-unrelated-short-lived", false,
               CREATE_NO_WINDOW, &independentInfo),
         "A713_UNRELATED_SELF_CREATE");
    Owned independent(independentInfo.hProcess);
    Owned independentThread(independentInfo.hThread);
    BOOL unrelatedInJob = TRUE;
    Need(IsProcessInJob(independent.handle, job.handle, &unrelatedInJob) &&
         !unrelatedInJob, "A713_UNRELATED_SELF_NOT_IN_JOB");
    Need(WaitForSingleObject(independent.handle, 0) == WAIT_TIMEOUT,
         "A713_UNRELATED_SELF_RUNNING");
    job.close();  // The last Job handle; should terminate descendant.
    Need(WaitForSingleObject(descendant.handle, 5000) == WAIT_OBJECT_0,
         "A713_JOB_CLOSE_TERMINATES_DESCENDANT");
    std::cout << "A713_JOB_CLOSE_KILLED_SYNTHETIC_DESCENDANT\n" << std::flush;
    Need(WaitForSingleObject(independent.handle, 0) == WAIT_TIMEOUT,
         "A713_NO_EFFECT_ON_UNRELATED_PROCESS");
    Need(WaitForSingleObject(independent.handle, 5000) == WAIT_OBJECT_0,
         "A713_UNRELATED_SELF_FINISHES_NATURALLY");
    std::cout << "A713_UNRELATED_SYNTHETIC_PROCESS_PRESERVED\n" << std::flush;
    std::cout << "A713_ONLY_OWN_SELF_FIXTURE_CHILDREN_TESTED\n"
              << "A713_NO_WFP_WRITER_OR_USER_PROCESS_TOUCHED\n"
              << "A713_PRODUCTION_AUTHORIZED=False\n";
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc == 3 && wcscmp(argv[1], L"--fixture-parent-with-grandchild") == 0) {
        PROCESS_INFORMATION p{};
        const std::wstring cmd =
            L"--fixture-hold-job-grandchild \"" + std::wstring(argv[2]) + L"\"";
        if (!Spawn(OwnExe(), cmd, true, CREATE_NO_WINDOW, &p)) return 7;
        CloseHandle(p.hThread);
        CloseHandle(p.hProcess);
        return 0;
    }
    if (argc == 3 && wcscmp(argv[1], L"--fixture-hold-job-grandchild") == 0) {
        if (!WriteMarker(argv[2])) return 8;
        Sleep(60000);
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--fixture-unrelated-short-lived") == 0) {
        Sleep(3500);
        return 0;
    }
    if (argc != 1) return 11;
    try {
        ParentTest();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "A713_FAIL_CLOSED_EXCEPTION " << e.what() << "\n";
        return 12;
    }
}
