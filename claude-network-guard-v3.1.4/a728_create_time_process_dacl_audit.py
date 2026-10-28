"""Exact-source provenance and no-production-execution scope for A7.28.

Only disposable Windows Actions self-EXE process object security attributes.
This fixture is NOT a WFP program, authentication proof or production patch.
"""
from __future__ import annotations
import hashlib
from pathlib import Path

SOURCE = Path(__file__).with_name("a728_create_time_process_dacl_windows_fixture.cpp")
SOURCE_SHA256 = "E88D5FD721C46053892AA302EC3B1C7392FBED1103EB672758168BB7358CA3A3"

REQUIRED = (
    'L"CNG-A728-process.exe"',
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "CreateProcessW(exe.c_str(), cmd.data(),",
    "processDacl, nullptr, FALSE,",
    "CREATE_SUSPENDED | CREATE_NO_WINDOW",
    "AssignProcessToJobObject(job.Get(), process.Get())",
    "TerminateProcess(process.Get(), 67)",
    "GetProcessId(process.Get()) == pid",
    "QueryFullProcessImageNameW(process.Get(), 0,",
    "VerifyLogon(const OwnToken& own) const",
    "stats.AuthenticationId.LowPart == own.authId.LowPart",
    "stats.AuthenticationId.HighPart == own.authId.HighPart",
    "WaitForSingleObject(process.Get(), 0) == WAIT_TIMEOUT",
    'LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &debug)',
    "(p.Attributes & SE_PRIVILEGE_ENABLED) != 0",
    "A728_RESTRICTED_THREAD_SEDEBUG_MUST_NOT_BE_ENABLED",
    "CreateRestrictedToken(own.token.Get(), DISABLE_MAX_PRIVILEGE",
    "DuplicateTokenEx(reduced.Get(),",
    "ImpersonateLoggedOnUser(impersonation.Get())",
    "OpenThreadToken(GetCurrentThread(), TOKEN_QUERY,",
    "RevertToSelf()",
    "A728_RESTRICTED_THREAD_SEDEBUG_DISABLED_CONFIRMED",
    "A728_THREAD_IMPERSONATION_REVERTED_CONFIRMED",
    "A728_ORIGINAL_RUNNER_SEDEBUG_ENABLED=",
    "(g.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID",
    "(g.Attributes & SE_GROUP_ENABLED) != 0",
    "ConvertSidToStringSidW(logon, &encoded)",
    'ConvertStringSidToSidW(L"S-1-3-4", &rights)',
    'std::wstring(L"D:P(A;;0x00121000;;;"',
    'L")(A;;0x00020000;;;S-1-3-4)"',
    "ConvertStringSecurityDescriptorToSecurityDescriptorW(",
    "attrs.lpSecurityDescriptor = allocation.p",
    "attrs.bInheritHandle = FALSE",
    "OwnSuspendedChild hardened(&hardenedAttrs.attrs)",
    "OwnSuspendedChild control(nullptr)",
    "VerifyActualProcessDacl(hardened, own)",
    "GetSecurityInfo(target.process.Get(), SE_KERNEL_OBJECT",
    "OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION",
    "GetSecurityDescriptorDacl(sd, &present, &embedded",
    "SE_DACL_PROTECTED",
    "info.AceCount == 2",
    "logonAce->Mask == kSecurityRead",
    "ownerAce->Mask == READ_CONTROL",
    "EqualSid(logonSid, own.logon)",
    "EqualSid(ownerSid, own.ownerRightsSid)",
    "OpenProcess(kSecurityRead, FALSE, hardenedPid)",
    'RequireOpenDenied("A728_HARDENED_OPEN_DUP", PROCESS_DUP_HANDLE, hardenedPid)',
    'RequireOpenDenied("A728_HARDENED_OPEN_WRITE_DAC", WRITE_DAC, hardenedPid)',
    'RequireOpenDenied("A728_HARDENED_OPEN_TERMINATE", PROCESS_TERMINATE,',
    "const DWORD defaultPid = GetProcessId(control.process.Get())",
    "defaultPid == control.pid && defaultPid != hardened.pid",
    "OpenProcess(PROCESS_DUP_HANDLE |",
    "FALSE, defaultPid)",
    "DuplicateHandle(GetCurrentProcess(), event.Get(),",
    "control.process.Get(), &remoteDefault, SYNCHRONIZE",
    "DuplicateHandle(controlFresh.Get(), remoteDefault,",
    "DuplicateHandle(GetCurrentProcess(), event.Get(),",
    "hardened.process.Get(), &remoteHardened, SYNCHRONIZE",
    "DuplicateHandle(hardened.process.Get(), remoteHardened,",
    "WaitForSingleObject(controlDuplicate.Get(), 0) == WAIT_TIMEOUT",
    "SetEvent(event.Get())",
    "WaitForSingleObject(fromCreator.Get(), 0) == WAIT_OBJECT_0",
    "WaitForSingleObject(controlDuplicate.Get(), 0) == WAIT_OBJECT_0",
    "hardened.Finish()",
    "control.Finish()",
    "hardened.cleanupConfirmed && control.cleanupConfirmed",
    "A728_NINE_WFP_FREE_WINDOWS_CASES_PASSED=9",
    "A728_NO_EXTERNAL_PROCESS_OPENED_OR_CHANGED",
    "A728_PROCESS_PRIMARY_TOKEN_UNMODIFIED",
    "A728_ONLY_DISPOSABLE_THREAD_RESTRICTED_IMPERSONATION",
    "A728_CREATOR_HANDLE_AND_PRIVILEGED_ADMIN_REMAIN_RISKS",
    "A728_NOT_CROSS_USER_OR_NAMED_PIPE_AUTHENTICATION",
    "A728_NO_WFP_HOST_NETWORK_OR_REAL_CLAUDE",
    "A728_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "Fwpm", "Fwpuclnt", "WSAStartup(", "WS2_32",
    "WinHttp", "WinInet", "Iphlpapi", "CreateNamedPipeW(",
    "CreateFileW(", "PeekNamedPipe(", "SetSecurityInfo(",
    "SetNamedSecurityInfo(", "ResumeThread(", "CreateRemoteThread(",
    "ReadProcessMemory(", "WriteProcessMemory(",
    "AdjustTokenPrivileges(", "PROCESS_ALL_ACCESS",
    "CREATE_BREAKAWAY_FROM_JOB", "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
    "ShellExecute(", "taskkill", "system(", "SeRestorePrivilege",
    "DUPLICATE_CLOSE_SOURCE",
)
CASES = (
    "HARDENED_CREATE_TIME_EXACT_PROCESS_DACL",
    "HARDENED_NARROW_QUERY_WAIT_ALLOWED",
    "HARDENED_FRESH_DUP_OPEN_DENIED",
    "HARDENED_OWNER_WRITE_DAC_DENIED",
    "HARDENED_FRESH_TERMINATE_DENIED",
    "DEFAULT_CHILD_FRESH_DUP_OPEN_ALLOWED",
    "DEFAULT_CHILD_FRESH_HANDLE_DUP_WORKS",
    "CREATOR_RETAINED_HANDLE_STILL_DUP_CAPABLE",
    "BOTH_SUSPENDED_JOBS_KILL_CLOSE_CONFIRMED",
)
EXPECTED_SITES = {
    "CreateProcessW(": 1,
    "OpenProcess(": 3,
    "GetSecurityInfo(": 1,
    "GetAce(": 2,
    "DuplicateHandle(": 4,
    "AssignProcessToJobObject(": 1,
    "TerminateProcess(": 1,
    "ResumeThread(": 0,
    "GetTokenInformation(": 4,
    "CreateRestrictedToken(": 1,
    "DuplicateTokenEx(": 1,
    "ImpersonateLoggedOnUser(": 1,
    "OpenThreadToken(": 1,
    "RevertToSelf(": 1,
    "A728_CASE_PASSED ": 9,
}

def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()

def verify_scope(source: str) -> None:
    for marker in REQUIRED:
        if marker not in source:
            raise ValueError("A728_REQUIRED_CREATE_TIME_OR_OWNED_CHILD_SCOPE_MISSING_"+marker)
    for marker in FORBIDDEN:
        if marker in source:
            raise ValueError("A728_FORBIDDEN_WFP_HOST_OR_PRIVILEGE_SITE_"+marker)
    for name, number in EXPECTED_SITES.items():
        if source.count(name) != number:
            raise ValueError("A728_UNREVIEWED_API_SITE_"+name)
    for case in CASES:
        if source.count("A728_CASE_PASSED "+case) != 1:
            raise ValueError("A728_CASE_NOT_EXACT_UNIQUE_"+case)
    create_start = source.index("struct OwnSuspendedChild")
    create_end = source.index("void VerifyActualProcessDacl(", create_start)
    child = source[create_start:create_end]
    if ("processDacl, nullptr, FALSE," not in child or
        "CREATE_SUSPENDED | CREATE_NO_WINDOW" not in child or
        "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE" not in child):
        raise ValueError("A728_ATOMIC_DACL_OR_KILL_ON_JOB_CLOSE_NOT_ENFORCED")
    run = source[source.index("void RunOnlyOwnProcessSecurityCases() {"):
                 source.index("} // namespace fixture")]
    if run.index("VerifyActualProcessDacl(hardened, own)") >= run.index(
              "const DWORD hardenedPid = GetProcessId(hardened.process.Get())"):
        raise ValueError("A728_OBJECT_ACL_NOT_READ_BEFORE_FRESH_OPEN")
    if run.index("RequireOpenDenied(\"A728_HARDENED_OPEN_DUP\"") >= run.index(
              "Handle controlFresh(OpenProcess("):
        raise ValueError("A728_HARDENED_NEGATIVE_BEFORE_CONTROL_OPEN_REQUIRED")
    if ("RestrictedSelfThread thread(own)" not in run or
        run.index("RestrictedSelfThread thread(own)") >= run.index(
              "Handle narrow(OpenProcess(")):
        raise ValueError("A728_FRESH_OPEN_BEFORE_RESTRICTED_IMPERSONATION")
    if run.index("thread.Stop()") >= run.index("hardened.Finish()"):
        raise ValueError("A728_RESTRICTED_THREAD_NOT_REVERTED_BEFORE_JOB_CLEANUP")
    if run.index("hardened.Finish()") > run.index("control.Finish()"):
        raise ValueError("A728_EXACT_JOB_CLEANUP_ORDER_CHANGED")
    if source.count("RequireOpenDenied(") != 4:
        raise ValueError("A728_NEGATIVE_ACCESS_CHECK_COUNT_CHANGED")
    if source.count("OwnSuspendedChild ") != 3:
        raise ValueError("A728_TWO_OWN_CHILDREN_ONLY")

def audit(data: bytes) -> None:
    if digest(data) != SOURCE_SHA256:
        raise ValueError("A728_PINNED_SOURCE_SHA256_CHANGED")
    verify_scope(data.decode("utf-8"))

def main() -> None:
    audit(SOURCE.read_bytes())
    print("A728_EXACT_CPP_SHA256="+SOURCE_SHA256)
    print("A728_ONLY_SELF_CREATED_SUSPENDED_TEST_PROCESSES")
    print("A728_ATOMIC_PROCESS_DACL_NOT_PRODUCT_PATCH")
    print("A728_PRODUCTION_AUTHORIZED=False")

if __name__ == "__main__":
    main()
