"""A.7.31 exact SHA source audit: WFP-free self-only thread-vs-process DACL."""
from __future__ import annotations
import hashlib
from pathlib import Path

SOURCE = Path(__file__).with_name("a731_thread_dacl_process_isolation_windows_fixture.cpp")
SOURCE_SHA256 = "F595B8E0C9A9EAFCA5CC4250D1F563AB4B897F90B22BBE3F5C45CDA6C64D035B"
REQUIRED = (
    'L"CNG-A731-thread.exe"',
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "CreateProcessW(exe.c_str(), cmd.data(),",
    "processDacl, threadDacl, FALSE,",
    "CREATE_SUSPENDED | CREATE_NO_WINDOW",
    "AssignProcessToJobObject(job.Get(), process.Get())",
    "TerminateProcess(process.Get(), 67)",
    'L"D:P(A;;0x00120800;;;"',
    'L"D:P(A;;0x00121000;;;"',
    'L")(A;;0x00020000;;;S-1-3-4)"',
    "ConvertStringSecurityDescriptorToSecurityDescriptorW(",
    "attrs.lpSecurityDescriptor = allocation.p",
    "attrs.bInheritHandle = FALSE",
    "CreatedSecureDescriptor processAcl(own, false)",
    "CreatedSecureDescriptor threadAcl(own, true)",
    "OwnSuspendedChild defaultThread(&processAcl.attrs, nullptr)",
    "OwnSuspendedChild hardenedThread(&processAcl.attrs, &threadAcl.attrs)",
    "VerifyActualProcessDacl(defaultThread, own)",
    "VerifyActualProcessDacl(hardenedThread, own)",
    "VerifyRealThreadDacl(hardenedThread.thread.Get(), own)",
    "GetSecurityInfo(thread, SE_KERNEL_OBJECT,",
    "OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION",
    "GetSecurityDescriptorDacl(sd, &present, &nested",
    "SE_DACL_PROTECTED",
    "info.AceCount == 2",
    "first->Mask == kThreadRead",
    "second->Mask == READ_CONTROL",
    "EqualSid(logon, own.logon)",
    "EqualSid(ownerRights, own.ownerRightsSid)",
    "GetThreadId(hardenedThread.thread.Get())",
    "GetThreadId(defaultThread.thread.Get())",
    "hardenedTid != defaultTid",
    "RestrictedSelfThread restricted(own)",
    "restricted.VerifyActualThreadToken()",
    "OpenThread(kThreadRead, FALSE, hardenedTid)",
    "GetProcessIdOfThread(narrow.Get()) == hardenedThread.pid",
    'OpenThreadMustDeny("A731_HARDENED_THREAD_SET_CONTEXT",',
    'OpenThreadMustDeny("A731_HARDENED_THREAD_SUSPEND_RESUME",',
    'OpenThreadMustDeny("A731_HARDENED_THREAD_TERMINATE",',
    "OpenThread(THREAD_SET_CONTEXT, FALSE, defaultTid)",
    "OpenThread(THREAD_SUSPEND_RESUME, FALSE, defaultTid)",
    "DuplicateHandle(GetCurrentProcess(), hardenedThread.thread.Get(),",
    "&rawCopy, THREAD_SET_CONTEXT, FALSE, 0)",
    "A731_RETAINED_CREATOR_THREAD_CONTEXT_CAPABILITY_MISSING",
    "restricted.Stop()",
    "defaultThread.Finish()",
    "hardenedThread.Finish()",
    "defaultThread.cleanupConfirmed && hardenedThread.cleanupConfirmed",
    "A731_TEN_WFP_FREE_WINDOWS_CASES_PASSED=10",
    "A731_NO_SET_THREAD_CONTEXT_OR_THREAD_RESUME_EXECUTED",
    "A731_PROCESS_DACL_ALONE_NOT_THREAD_DACL",
    "A731_NO_CROSS_USER_OR_PRIVILEGED_ATTACK_PROOF",
    "A731_NO_WFP_NETWORK_HOST_OR_REAL_CLAUDE",
    "A731_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "Fwpm", "Fwpuclnt", "WSAStartup(", "WS2_32",
    "WinHttp", "WinInet", "Iphlpapi", "CreateNamedPipeW(",
    "CreateFileW(", "OpenProcess(", "PeekNamedPipe(",
    "SetSecurityInfo(", "SetNamedSecurityInfo(",
    "SetThreadContext(", "ResumeThread(", "SuspendThread(",
    "TerminateThread(", "CreateRemoteThread(",
    "ReadProcessMemory(", "WriteProcessMemory(",
    "AdjustTokenPrivileges(", "PROCESS_ALL_ACCESS",
    "CREATE_BREAKAWAY_FROM_JOB", "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
    "ShellExecute(", "taskkill", "system(", "DUPLICATE_CLOSE_SOURCE",
)
CASES = (
    "TWO_SUSPENDED_PROCESSES_BOTH_PROCESS_DACL_HARDENED",
    "CREATE_TIME_EXACT_THREAD_OWNER_RIGHTS_DACL",
    "HARDENED_THREAD_QUERY_AND_WAIT_ALLOWED",
    "HARDENED_THREAD_SET_CONTEXT_DENIED",
    "HARDENED_THREAD_SUSPEND_RESUME_DENIED",
    "HARDENED_THREAD_TERMINATE_DENIED",
    "DEFAULT_THREAD_SET_CONTEXT_OPEN_ALLOWED",
    "DEFAULT_THREAD_SUSPEND_RESUME_OPEN_ALLOWED",
    "CREATOR_RETAINED_FULL_THREAD_HANDLE_STILL_PRIVILEGED",
    "BOTH_SUSPENDED_CHILD_JOBS_CLOSED_AND_EXIT_CONFIRMED",
)
COUNTS = {
    "CreateProcessW(": 1, "OpenThread(": 4, "OpenProcess(": 0,
    "DuplicateHandle(": 1, "GetSecurityInfo(": 2, "GetAce(": 4,
    "SetThreadContext(": 0, "ResumeThread(": 0,
    "A731_CASE_PASSED ": 10,
}
def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()
def verify_scope(source: str) -> None:
    for marker in REQUIRED:
        if marker not in source:
            raise ValueError("A731_REQUIRED_THREAD_OR_PROCESS_DACL_SCOPE_MISSING_"+marker)
    for marker in FORBIDDEN:
        if marker in source:
            raise ValueError("A731_UNREVIEWED_THREAD_MUTATION_WFP_OR_HOST_"+marker)
    for name, n in COUNTS.items():
        if source.count(name) != n:
            raise ValueError("A731_WIN32_API_CALL_SITE_CHANGED_"+name)
    for case in CASES:
        if source.count("A731_CASE_PASSED "+case) != 1:
            raise ValueError("A731_CASE_NOT_UNIQUE_"+case)
    start = source.index("void RunThreadObjectRightsChecks() {")
    end = source.index("} // namespace fixture", start)
    run = source[start:end]
    if run.index("VerifyRealThreadDacl(hardenedThread.thread.Get(), own)") >= run.index(
            "RestrictedSelfThread restricted(own)"):
        raise ValueError("A731_ACTUAL_THREAD_DACL_NOT_VERIFIED_BEFORE_OPEN")
    if run.index("RestrictedSelfThread restricted(own)") >= run.index(
            "OpenThread(kThreadRead, FALSE, hardenedTid)"):
        raise ValueError("A731_RESTRICTED_TOKEN_NOT_IN_FORCE_BEFORE_OPEN")
    if run.index("restricted.Stop()") >= run.index("defaultThread.Finish()"):
        raise ValueError("A731_RESTRICTED_THREAD_NOT_REVERTED_FOR_CLEANUP")
    if source.count("OpenThreadMustDeny(") != 4:
        raise ValueError("A731_THREE_DENIAL_CONTROL_SITES_NOT_FIXED")
    if source.count("OwnSuspendedChild ") != 3:
        raise ValueError("A731_EXACT_TWO_SELF_SUSPENDED_CHILDREN_REQUIRED")
def audit(data: bytes) -> None:
    if digest(data) != SOURCE_SHA256:
        raise ValueError("A731_SOURCE_SHA256_CHANGED")
    verify_scope(data.decode("utf-8"))
def main() -> None:
    audit(SOURCE.read_bytes())
    print("A731_EXACT_CXX_SHA256="+SOURCE_SHA256)
    print("A731_SELF_CHILD_THREAD_DACL_NOT_AUTHENTICATION")
    print("A731_NO_WFP_OR_REAL_HOST_EXECUTION")
    print("A731_PRODUCTION_AUTHORIZED=False")
if __name__ == "__main__":
    main()
