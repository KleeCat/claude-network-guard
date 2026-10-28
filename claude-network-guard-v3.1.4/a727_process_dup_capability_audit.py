"""A7.27 WFP-free self-owned suspended process capability gate.

A literal SHA-256 pin and deliberately narrow source/API contracts. This
does NOT establish a production security boundary or strong authentication.
"""
from __future__ import annotations
import hashlib
from pathlib import Path

SOURCE = Path(__file__).with_name("a727_process_dup_capability_windows_fixture.cpp")
SOURCE_SHA256 = "A6321E21502F98F449FF944D876BFC9B59EEAD0FD143434BA933292841E70E9F"
REQUIRED = (
    'leaf == L"CNG-A727-cap.exe"',
    "kReducedProcess = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE",
    "kFullDupQuery = PROCESS_DUP_HANDLE |",
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "CreateProcessW(exe.c_str(), mutableCommand.data(),",
    "FALSE,",
    "CREATE_SUSPENDED | CREATE_NO_WINDOW",
    "AssignProcessToJobObject(job.Get(), process.Get())",
    "TerminateProcess(process.Get(), 77)",
    "IsProcessInJob(process.Get(), job.Get(), &member)",
    "_wcsicmp(exe.c_str(), actual.data()) == 0",
    "VerifySameLogon(process.Get())",
    "self.AuthenticationId.LowPart == child.AuthenticationId.LowPart",
    "self.AuthenticationId.HighPart == child.AuthenticationId.HighPart",
    "WaitForSingleObject(process.Get(), 0) == WAIT_TIMEOUT",
    "DuplicateHandle(GetCurrentProcess(), event.Get(),",
    "own.process.Get(), &remoteValue, kSourceEventAccess",
    "DuplicateHandle(GetCurrentProcess(), own.process.Get(),",
    "GetCurrentProcess(), &lowRaw, kReducedProcess",
    "VerifyReducedProcessIdentity(reduced.Get(), own)",
    "DuplicateHandle(reduced.Get(), remoteValue,",
    "DuplicateHandle(GetCurrentProcess(), event.Get(),",
    "reduced.Get(), &targetAttempt, kSourceEventAccess",
    "DuplicateHandle(own.process.Get(), remoteValue,",
    "GetCurrentProcess(), &copyRaw,",
    "WaitForSingleObject(exactCopy.Get(), 0) == WAIT_TIMEOUT",
    "SetEvent(event.Get())",
    "WaitForSingleObject(exactCopy.Get(), 0) == WAIT_OBJECT_0",
    "const DWORD ownedPid = GetProcessId(own.process.Get())",
    "ownedPid == own.pid && ownedPid != GetCurrentProcessId()",
    "OpenProcess(kFullDupQuery, FALSE, ownedPid)",
    "GetProcessId(reopened.Get()) == ownedPid",
    "DuplicateHandle(reopened.Get(), remoteValue,",
    "WaitForSingleObject(freshCopy.Get(), 0) == WAIT_OBJECT_0",
    "OpenProcess(kReducedProcess, FALSE, ownedPid)",
    "DuplicateHandle(reopenedReduced.Get(), remoteValue,",
    'ExpectDenied("A727_REDUCED_SOURCE_DUP",',
    'ExpectDenied("A727_REDUCED_TARGET_DUP",',
    "A727_REOPEN_OWN_CHILD_WITH_PROCESS_DUP_ERROR=",
    'ExpectDenied("A727_FRESH_REDUCED_SOURCE_DUP",',
    "own.Finish()",
    "own.exitConfirmed",
    "A727_EIGHT_WFP_FREE_WINDOWS_CASES_PASSED=8",
    "A727_NO_EXTERNAL_PROCESS_HANDLE_WAS_OPENED",
    "A727_REDUCED_HANDLE_IS_NOT_FULL_PROCESS_DACL_ISOLATION",
    "A727_OWN_CHILD_OPENS_DO_NOT_PROVE_CROSS_USER_ACCESS",
    "A727_EVENT_HANDLE_TEST_IS_NOT_NAMED_PIPE_PID_RETEST",
    "A727_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "Fwpm", "Fwpuclnt", "WSAStartup(", "WS2_32",
    "WinHttp", "WinInet", "Iphlpapi", "CreateNamedPipeW(",
    "CreateFileW(", "PeekNamedPipe(", "SetSecurityInfo(",
    "SetNamedSecurityInfo(", "CreateRemoteThread(",
    "ReadProcessMemory(", "WriteProcessMemory(",
    "AdjustTokenPrivileges(", "SeDebugPrivilege",
    "ResumeThread(", "PROCESS_ALL_ACCESS",
    "CREATE_BREAKAWAY_FROM_JOB", "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
    "ShellExecute(", "taskkill", "system(",
    "DUPLICATE_CLOSE_SOURCE",
)
CASES = (
    "EXACT_SUSPENDED_SELF_CHILD_AND_PRIVATE_JOB",
    "REDUCED_HANDLE_RETAINS_QUERY_AND_WAIT",
    "REDUCED_SOURCE_PROCESS_DUP_DENIED",
    "REDUCED_TARGET_PROCESS_DUP_DENIED",
    "FULL_EXACT_HANDLE_DUP_SUCCEEDS_SAME_EVENT",
    "OWN_CHILD_DEFAULT_DACL_PERMITS_FRESH_DUP_OPEN",
    "FRESH_REDUCED_SOURCE_HANDLE_STILL_DENIED",
    "EXACT_JOB_KILL_CLOSE_EXIT_CONFIRMED",
)
EXPECTED_SITES = {
    "CreateProcessW(": 1,
    "OpenProcess(": 2,
    "DuplicateHandle(": 7,
    "TerminateProcess(": 1,
    "GetTokenInformation(": 1,
    "OpenProcessToken(": 1,
    "SetInformationJobObject(": 1,
    "AssignProcessToJobObject(": 1,
    "CreateEventW(": 1,
    "SetEvent(": 1,
    "A727_CASE_PASSED ": 8,
}

def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()

def verify_scope(source: str) -> None:
    for marker in REQUIRED:
        if marker not in source:
            raise ValueError("A727_REQUIRED_SELF_ONLY_SCOPE_MISSING_" + marker)
    for marker in FORBIDDEN:
        if marker in source:
            raise ValueError("A727_FORBIDDEN_WFP_HOST_OR_PRIVILEGE_SITE_" + marker)
    for name, count in EXPECTED_SITES.items():
        if source.count(name) != count:
            raise ValueError("A727_UNREVIEWED_WIN32_CALL_SITE_" + name)
    for case in CASES:
        if source.count("A727_CASE_PASSED " + case) != 1:
            raise ValueError("A727_REQUIRED_UNIQUE_CASE_MISSING_" + case)
    start = source.index("// Exact OWN child PID only")
    end = source.index("Handle reopened(OpenProcess(", start)
    prefix = source[start:end]
    if ("const DWORD ownedPid = GetProcessId(own.process.Get())" not in prefix or
        "ownedPid == own.pid && ownedPid != GetCurrentProcessId()" not in prefix):
        raise ValueError("A727_FRESH_OPEN_NOT_EXACT_OWNED_CHILD_PID")
    if "OpenProcess(" in prefix:
        raise ValueError("A727_OPENPROCESS_BEFORE_EXACT_CHILD_CHECK")
    child_start = source.index("struct OwnSuspendedChild")
    child_end = source.index("void VerifyReducedProcessIdentity(", child_start)
    child = source[child_start:child_end]
    if "CreateProcessW(" not in child or "CREATE_SUSPENDED" not in child:
        raise ValueError("A727_CHILD_MUST_BE_OWN_SUSPENDED_EXE")
    if "TerminateProcess(" not in child or "AssignProcessToJobObject(" not in child:
        raise ValueError("A727_FAILED_JOB_ASSIGNMENT_NOT_CLEANED")
    if source.count("WaitForSingleObject(freshCopy.Get(), 0) == WAIT_OBJECT_0") != 1:
        raise ValueError("A727_NEW_HANDLE_NOT_SAME_EVENT")
    if source.count("ExpectDenied(") != 4:
        raise ValueError("A727_NEGATIVE_CASE_CHECKS_NOT_PINNED")

def audit(data: bytes) -> None:
    if digest(data) != SOURCE_SHA256:
        raise ValueError("A727_SOURCE_SHA256_CHANGED")
    verify_scope(data.decode("utf-8"))

def main() -> None:
    audit(SOURCE.read_bytes())
    print("A727_PINNED_SOURCE_SHA256=" + SOURCE_SHA256)
    print("A727_EVENT_HANDLE_RIGHTS_NOT_NAMED_PIPE_PID")
    print("A727_EXACT_OWN_CHILD_ONLY_NOT_ANY_EXTERNAL_PROCESS")
    print("A727_PRODUCTION_AUTHORIZED=False")

if __name__ == "__main__":
    main()
