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
        std::cerr << "A711_TEST_FAILED " << label << "\n";
        std::exit(3);
    }
}
void Passed(const char* label) {
    ++completed;
    std::cout << "A711_CASE_PASSED " << label << "\n" << std::flush;
}
std::wstring OwnExe() {
    std::vector<wchar_t> buf(32768, L'\0');
    DWORD n = GetModuleFileNameW(nullptr, buf.data(),
                                  static_cast<DWORD>(buf.size()));
    if (n == 0 || n >= buf.size())
        throw std::runtime_error("A711 cannot get own executable path");
    return std::wstring(buf.data(), n);
}
std::wstring MarkerPath() {
    wchar_t temp[MAX_PATH + 2]{};
    DWORD n = GetTempPathW(MAX_PATH, temp);
    if (!n || n >= MAX_PATH)
        throw std::runtime_error("A711 temporary path unavailable");
    return std::wstring(temp) + L"CNG-A711-TEST-" +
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
void ParentTests() {
    const std::wstring path = OwnExe();
    Check(path.find(L"CNG-A711-") != std::wstring::npos,
          "HARNESS_MUST_BE_UNIQUE_CI_TEST_EXE");

    auto normal = RunPinnedProbe(path, L"--fixture-normal");
    Check(normal.exitCode == 0, "NORMAL_EXIT_CODE");
    Check(normal.output == "A711-CHILD-OK\n", "NORMAL_OUTPUT");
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

    std::cout << "A711_TESTED_REAL_FIX8_PIPE_AND_CHILD_FUNCTIONS=" << completed
              << "\n";
    std::cout << "A711_NO_WFP_WRITER_OR_REAL_USER_PROCESS_EXECUTED\n";
    std::cout << "A711_PRODUCTION_AUTHORIZED=False\n";
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && wcscmp(argv[1], L"--fixture-normal") == 0)
        return WriteStdout("A711-CHILD-OK\n") ? 0 : 5;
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
    if (argc != 1) {
        std::cerr << "A711_UNEXPECTED_FIXTURE_ARGUMENTS\n";
        return 9;
    }
    try {
        ParentTests();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "A711_TEST_EXCEPTION " << e.what() << "\n";
        return 3;
    }
}
