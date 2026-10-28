// A7.11 synthetic Windows runner fixture ONLY.
// No WFP SDK, network, proxy, Claude, firewall, service, registry or VM APIs.
// Spawn only THIS exact fixture as a child under known test-only arguments.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <algorithm>
#include <cwchar>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

// The production candidate uses 8 seconds; a harmless disposable CI fixture
// uses a shorter deadline to exercise its exact same RunPinnedProbe code path.
constexpr DWORD kProbeTimeoutMs = 3500;

// A711_INSERT_EXTRACTED_NON_WFP_PROBE_FUNCTIONS

namespace {
int completed = 0;
void Check(bool yes, const char* label) {
    if (!yes) {
        std::cerr << "A712_TEST_FAILED " << label << "\n";
        std::exit(3);
    }
}
void Passed(const char* label) {
    ++completed;
    std::cout << "A712_CASE_PASSED " << label << "\n" << std::flush;
}
std::wstring OwnExe() {
    std::vector<wchar_t> buf(32768, L'\0');
    DWORD n = GetModuleFileNameW(nullptr, buf.data(),
                                  static_cast<DWORD>(buf.size()));
    if (n == 0 || n >= buf.size())
        throw std::runtime_error("A712 cannot get own executable path");
    return std::wstring(buf.data(), n);
}
std::wstring MarkerPath() {
    wchar_t temp[MAX_PATH + 2]{};
    DWORD n = GetTempPathW(MAX_PATH, temp);
    if (!n || n >= MAX_PATH)
        throw std::runtime_error("A712 temporary path unavailable");
    return std::wstring(temp) + L"CNG-A712-TEST-" +
           std::to_wstring(GetCurrentProcessId()) + L".pid";
}
bool WriteStdout(const std::string& content) {
    HANDLE handle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!handle || handle == INVALID_HANDLE_VALUE)
        return false;
    DWORD count = 0;
    return WriteFile(handle, content.data(),
                     static_cast<DWORD>(content.size()), &count, nullptr) &&
           count == content.size();
}
bool WritePidMarker(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const std::string pid = std::to_string(GetCurrentProcessId());
    DWORD n = 0;
    bool ok = WriteFile(h, pid.data(), static_cast<DWORD>(pid.size()),
                        &n, nullptr) && n == pid.size();
    CloseHandle(h);
    return ok;
}
DWORD ReadPidMarker(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    char text[32]{};
    DWORD n = 0;
    bool ok = ReadFile(h, text, sizeof(text) - 1, &n, nullptr);
    CloseHandle(h);
    if (!ok || n == 0) return 0;
    return static_cast<DWORD>(std::strtoul(text, nullptr, 10));
}
bool IsProcessStopped(DWORD pid) {
    if (!pid || pid == GetCurrentProcessId()) return false;
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!h) return GetLastError() == ERROR_INVALID_PARAMETER;
    const DWORD wait = WaitForSingleObject(h, 0);
    CloseHandle(h);
    return wait == WAIT_OBJECT_0;
}

bool SpawnSelfWithInheritedStdout(const std::wstring& marker) {
    // Only a disposable copy of THIS fixture, with an exact child mode.
    const std::wstring self = OwnExe();
    const std::wstring cmd = L"\"" + self +
                            L"\" --fixture-hold-inherited-writer \"" + marker + L"\"";
    std::vector<wchar_t> command(cmd.begin(), cmd.end());
    command.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION p{};
    if (!CreateProcessW(self.c_str(), command.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &p))
        return false;
    CloseHandle(p.hThread);
    CloseHandle(p.hProcess);
    return true;
}

void ParentTests() {
    const std::wstring path = OwnExe();
    Check(path.find(L"CNG-A712-") != std::wstring::npos,
          "HARNESS_MUST_BE_UNIQUE_CI_TEST_EXE");

    auto normal = RunPinnedProbe(path, L"--fixture-normal");
    Check(normal.exitCode == 0, "NORMAL_EXIT_CODE");
    Check(normal.output == "A712-CHILD-OK\n", "NORMAL_OUTPUT");
    Passed("NORMAL");

    auto noisy = RunPinnedProbe(path, L"--fixture-burst");
    Check(noisy.exitCode == 0, "BURST_EXIT_CODE");
    Check(noisy.output.size() == 12000, "BURST_OUTPUT_ALL_READ");
    Check(noisy.output.find_first_not_of('B') == std::string::npos,
          "BURST_OUTPUT_CONTENT");
    Passed("BURST_MORE_THAN_TYPICAL_PIPE_CAPACITY");

    auto nonzero = RunPinnedProbe(path, L"--fixture-nonzero");
    Check(nonzero.exitCode == 7, "NONZERO_EXIT_CAPTURED");
    Passed("NONZERO_EXIT");

    bool capped = false;
    try {
        (void)RunPinnedProbe(path, L"--fixture-oversize");
    } catch (const std::exception& e) {
        capped = std::string(e.what()).find("output exceeded safety cap") !=
                 std::string::npos;
    }
    Check(capped, "OUTPUT_SIZE_CAP_FAIL_CLOSED");
    Passed("OUTPUT_OVER_CAP_REJECTED");

    // A self-spawned child records its PID ONLY inside the GitHub runner's
    // temporary directory, then sleeps; no real application is launched.
    const std::wstring marker = MarkerPath();
    DeleteFileW(marker.c_str());
    const std::wstring cmd = L"--fixture-hang \"" + marker + L"\"";
    bool timedOut = false;
    try {
        (void)RunPinnedProbe(path, cmd.c_str());
    } catch (const std::exception& e) {
        timedOut = std::string(e.what()).find("deadline exceeded") !=
                   std::string::npos;
    }
    const DWORD pid = ReadPidMarker(marker);
    DeleteFileW(marker.c_str());
    Check(timedOut, "STALLED_FIXTURE_DEADLINE_REJECTED");
    Check(pid != 0, "STALLED_FIXTURE_WROTE_PID");
    Check(IsProcessStopped(pid), "STALLED_FIXTURE_TERMINATED_BY_REAL_GUARD");
    Passed("STALLED_CHILD_TERMINATED_AND_VERIFIED");


    // Expected negative finding: FIX8 only cleans the DIRECT child.
    // The intentionally short-lived self-grandchild inherits the pipe writer.
    const std::wstring inheritedMarker = MarkerPath();
    DeleteFileW(inheritedMarker.c_str());
    const std::wstring inheritedMode =
        L"--fixture-spawn-inherited-writer \"" + inheritedMarker + L"\"";
    bool sawLingerFailure = false;
    try {
        (void)RunPinnedProbe(path, inheritedMode.c_str());
    } catch (const std::exception& e) {
        sawLingerFailure = std::string(e.what()).find(
            "probe output pipe lingered after child exit") != std::string::npos;
    }
    const DWORD descendantPid = ReadPidMarker(inheritedMarker);
    DeleteFileW(inheritedMarker.c_str());
    Check(sawLingerFailure, "INHERITED_WRITER_MUST_NOT_REPORT_SUCCESS");
    Check(descendantPid != 0, "SELF_DESCENDANT_PID_MARKER_PRESENT");
    HANDLE grandchild = OpenProcess(SYNCHRONIZE, FALSE, descendantPid);
    Check(grandchild != nullptr, "SELF_DESCENDANT_IS_OBSERVABLE");
    const DWORD aliveAtDeadline = WaitForSingleObject(grandchild, 0);
    const DWORD naturalExit = WaitForSingleObject(grandchild, 4000);
    CloseHandle(grandchild);
    Check(aliveAtDeadline == WAIT_TIMEOUT,
          "FIX8_CANNOT_CLEAN_A_DESCENDANT_WITH_DIRECT_CHILD_HANDLE");
    Check(naturalExit == WAIT_OBJECT_0,
          "BOUNDED_FAKE_DESCENDANT_EVENTUALLY_EXITS_NATURALLY");
    Passed("INHERITED_WRITER_DEADLINE_FAILS_AND_DESCENDANT_REMAINS");

    std::cout << "A712_TESTED_REAL_FIX8_PIPE_AND_CHILD_FUNCTIONS=" << completed
              << "\n";
    std::cout << "A712_NO_WFP_WRITER_OR_REAL_USER_PROCESS_EXECUTED\n";
    std::cout << "A712_PRODUCTION_AUTHORIZED=False\n";
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && wcscmp(argv[1], L"--fixture-normal") == 0)
        return WriteStdout("A712-CHILD-OK\n") ? 0 : 5;
    if (argc == 2 && wcscmp(argv[1], L"--fixture-burst") == 0)
        return WriteStdout(std::string(12000, 'B')) ? 0 : 5;
    if (argc == 2 && wcscmp(argv[1], L"--fixture-nonzero") == 0)
        return 7;
    if (argc == 2 && wcscmp(argv[1], L"--fixture-oversize") == 0) {
        (void)WriteStdout(std::string(32768, 'X'));
        Sleep(60000);
        return 0;
    }
    if (argc == 3 && wcscmp(argv[1], L"--fixture-hang") == 0) {
        if (!WritePidMarker(argv[2])) return 8;
        Sleep(60000);
        return 0;
    }
    if (argc == 3 && wcscmp(argv[1], L"--fixture-spawn-inherited-writer") == 0)
        return SpawnSelfWithInheritedStdout(argv[2]) ? 0 : 12;
    if (argc == 3 && wcscmp(argv[1], L"--fixture-hold-inherited-writer") == 0) {
        if (!WritePidMarker(argv[2])) return 13;
        Sleep(5500);
        return 0;
    }
    if (argc != 1) {
        std::cerr << "A712_UNEXPECTED_FIXTURE_ARGUMENTS\n";
        return 9;
    }
    try {
        ParentTests();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "A712_TEST_EXCEPTION " << e.what() << "\n";
        return 3;
    }
}
