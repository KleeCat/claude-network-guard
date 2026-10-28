"""A7.29 exact-source and restricted self-only Windows capability-drop audit.

Only a self-created suspended disposable child, a private kill-on-close Job
and one Event. No WFP, external PIDs, production client or HOST changes.
"""
from __future__ import annotations
import hashlib
from pathlib import Path

SOURCE = Path(__file__).with_name("a729_creator_handle_quarantine_windows_fixture.cpp")
SOURCE_SHA256 = "B986273B112B61153A8467D0ABF74571328751BEC890A15DC442204E774B85AC"
REQUIRED = (
    'L"CNG-A729-quarantine.exe"',
    "CreateProcessW(exe.c_str(), mutableCmd.data(),",
    "const_cast<SECURITY_ATTRIBUTES*>(&security.attrs)",
    "FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW",
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "AssignProcessToJobObject(job.Get(), originalProcess.Get())",
    "TerminateProcess(originalProcess.Get(), 88)",
    "QueryFullProcessImageNameW(originalProcess.Get(), 0",
    "IsProcessInJob(originalProcess.Get(), job.Get()",
    "childPid == GetProcessId(originalProcess.Get())",
    "LUID id =",
    "id.HighPart == own.authenticationId.HighPart",
    "(g.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID",
    "(g.Attributes & SE_GROUP_ENABLED) != 0",
    'ConvertStringSidToSidW(L"S-1-3-4", &rights)',
    'std::wstring(L"D:P(A;;0x00121000;;;"',
    'L")(A;;0x00020000;;;S-1-3-4)"',
    "attrs.lpSecurityDescriptor = sdOwner.ptr",
    "attrs.bInheritHandle = FALSE",
    "CheckActualProcessAcl(child.originalProcess.Get(),own)",
    "GetSecurityInfo(process, SE_KERNEL_OBJECT",
    "OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION",
    "(control & SE_DACL_PROTECTED)!=0",
    "info.AceCount==2",
    "ace0->Mask==kClientAllowed",
    "ace1->Mask==READ_CONTROL",
    "EqualSid(sid0,own.logon)!=FALSE",
    "EqualSid(sid1,own.ownerRightsSid)!=FALSE",
    "CreateRestrictedToken(own.token.Get(), DISABLE_MAX_PRIVILEGE",
    "DuplicateTokenEx(limited.Get(), TOKEN_QUERY | TOKEN_IMPERSONATE",
    "ImpersonateLoggedOnUser(impersonation.Get())",
    "OpenThreadToken(GetCurrentThread(), TOKEN_QUERY",
    "RevertToSelf()",
    "A729_RESTRICTED_THREAD_SEDEBUG_DISABLED",
    "OwnChild child(security,own)",
    "DuplicateHandle(GetCurrentProcess(),event.Get(),",
    "child.originalProcess.Get(),&remote,SYNCHRONIZE,FALSE,0)",
    "DuplicateHandle(child.originalProcess.Get(),remote,",
    "GetCurrentProcess(),&fullCopy,SYNCHRONIZE,FALSE,0)",
    "DuplicateHandle(GetCurrentProcess(),",
    "child.originalProcess.Get(),GetCurrentProcess(),&narrowRaw,",
    "kLow,FALSE,0)",
    "child.reduced.Reset(narrowRaw)",
    "GetHandleInformation(child.reduced.Get(),&flags)",
    "(flags & HANDLE_FLAG_INHERIT)==0",
    "GetProcessId(child.reduced.Get())==child.childPid",
    "IsProcessInJob(child.reduced.Get(),child.job.Get(),&inJob)",
    "Require(child.originalProcess.Close() &&",
    "!child.originalProcess.Valid()",
    "DuplicateHandle(child.reduced.Get(),remote,",
    "deniedCode==ERROR_ACCESS_DENIED",
    "ThreadImpersonation impersonate(own)",
    "impersonate.VerifyActive()",
    "const DWORD exactPid=GetProcessId(child.reduced.Get())",
    "exactPid==child.childPid && exactPid!=GetCurrentProcessId()",
    "OpenProcess(PROCESS_DUP_HANDLE,FALSE,exactPid)",
    "deniedOpen==ERROR_ACCESS_DENIED",
    "OpenProcess(kLow,FALSE,exactPid)",
    "WaitForSingleObject(narrowFresh.Get(),0)==WAIT_TIMEOUT",
    "OpenProcess(WRITE_DAC,FALSE,exactPid)",
    "writeDacError==ERROR_ACCESS_DENIED",
    "impersonate.Stop()",
    "A729_IMPERSONATION_REVERTED_CONFIRMED",
    "child.Finish()",
    "child.ended",
    "WaitForSingleObject(child.reduced.Get(),0)==WAIT_OBJECT_0",
    "A729_NINE_WFP_FREE_WIN32_CASES_PASSED=9",
    "A729_NO_HIGH_CHILD_PROCESS_HANDLE_RETAINED_AFTER_DROP",
    "A729_NO_EXTERNAL_PROCESS_ACCESSED_OR_MODIFIED",
    "A729_NO_TOKEN_PRIVILEGES_OR_HOST_SETTINGS_CHANGED",
    "A729_DOES_NOT_PROVE_NO_OTHER_PROCESS_HOLDS_COPY",
    "A729_NO_NAMED_PIPE_WFP_NETWORK_OR_REAL_CLAUDE",
    "A729_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "Fwpm", "Fwpuclnt", "WSAStartup(", "WS2_32", "WinHttp",
    "WinInet", "Iphlpapi", "CreateNamedPipeW(", "CreateFileW(",
    "SetSecurityInfo(", "SetNamedSecurityInfo(", "ResumeThread(",
    "CreateRemoteThread(", "ReadProcessMemory(", "WriteProcessMemory(",
    "AdjustTokenPrivileges(", "PROCESS_ALL_ACCESS", "DUPLICATE_CLOSE_SOURCE",
    "CREATE_BREAKAWAY_FROM_JOB", "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
    "ShellExecute(", "taskkill", "system(",
)
CASES = (
    "CREATE_TIME_NARROW_PROCESS_DACL_VERIFIED",
    "INITIAL_CREATOR_HANDLE_HAS_DUP_CAPABILITY",
    "REDUCED_PROCESS_QUERY_WAIT_JOB_PRESERVED",
    "CREATOR_FULL_PROCESS_HANDLE_CLOSED",
    "REDUCED_HANDLE_CANNOT_DUPLICATE_EVENT",
    "RESTRICTED_FRESH_DUP_OPEN_DENIED",
    "RESTRICTED_FRESH_NARROW_OPEN_ALLOWED",
    "RESTRICTED_OWNER_WRITE_DAC_DENIED",
    "PRIVATE_JOB_KILL_CLOSE_AND_REDUCED_WAIT",
)
SITES = {
    "CreateProcessW(": 1,
    "OpenProcess(": 3,
    "DuplicateHandle(": 4,
    "TerminateProcess(": 1,
    "GetSecurityInfo(": 1,
    "GetAce(": 2,
    "CreateRestrictedToken(": 1,
    "ImpersonateLoggedOnUser(": 1,
    "RevertToSelf(": 1,
    "ResumeThread(": 0,
    "SetSecurityInfo(": 0,
    "A729_CASE_PASSED ": 9,
}

def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()

def verify_scope(source: str) -> None:
    for label in REQUIRED:
        if label not in source:
            raise ValueError("A729_REQUIRED_SELF_ONLY_PROVENANCE_MISSING_"+label)
    for bad in FORBIDDEN:
        if bad in source:
            raise ValueError("A729_FORBIDDEN_EXTERNAL_OR_PRIVILEGE_SITE_"+bad)
    for label, expected in SITES.items():
        if source.count(label) != expected:
            raise ValueError("A729_UNREVIEWED_WIN32_CALL_SITE_"+label)
    for case in CASES:
        if source.count("A729_CASE_PASSED "+case) != 1:
            raise ValueError("A729_CASE_MISSING_OR_DUPLICATED_"+case)
    run = source[source.index("void RunNoWfpCapabilityQuarantine() {"):
                 source.index("} // namespace fixture")]
    ordered = (
        "OwnChild child(security,own)",
        "CheckActualProcessAcl(child.originalProcess.Get(),own)",
        "child.reduced.Reset(narrowRaw)",
        "Require(child.originalProcess.Close() &&",
        "DuplicateHandle(child.reduced.Get(),remote,",
        "ThreadImpersonation impersonate(own)",
        "impersonate.VerifyActive()",
        "OpenProcess(PROCESS_DUP_HANDLE,FALSE,exactPid)",
        "OpenProcess(kLow,FALSE,exactPid)",
        "OpenProcess(WRITE_DAC,FALSE,exactPid)",
        "impersonate.Stop()",
        "child.Finish()",
    )
    last = -1
    for marker in ordered:
        pos = run.find(marker,last+1)
        if pos < 0:
            raise ValueError("A729_CREATOR_DROP_OR_RESTRICTED_OPEN_ORDER_CHANGED_"+marker)
        last = pos
    if run.count("child.originalProcess.Close()") != 1:
        raise ValueError("A729_CREATOR_HANDLE_NOT_CLOSED_EXACTLY_ONCE")
    if run.count("child.reduced.Reset(narrowRaw)") != 1:
        raise ValueError("A729_EXACT_REDUCED_HANDLE_NOT_STORED")
    if source.count("OwnChild child(security,own)") != 1:
        raise ValueError("A729_UNREVIEWED_EXTRA_CHILD")
    if source.count("A729_NINE_WFP_FREE_WIN32_CASES_PASSED=9") != 1:
        raise ValueError("A729_UNSUPPORTED_CASE_COUNT")

def audit(data: bytes) -> None:
    if digest(data) != SOURCE_SHA256:
        raise ValueError("A729_PINNED_CPP_SHA256_CHANGED")
    verify_scope(data.decode("utf-8"))

def main() -> None:
    audit(SOURCE.read_bytes())
    print("A729_PINNED_CXX_SHA256="+SOURCE_SHA256)
    print("A729_ONLY_OWNED_SUSPENDED_CHILD_AND_PRIVATE_JOB")
    print("A729_RESTRICTED_THREAD_ONLY_NOT_HOST_TOKEN_MODIFICATION")
    print("A729_NOT_PROOF_OF_ABSENCE_OF_OTHER_HANDLE_COPIES")
    print("A729_PRODUCTION_AUTHORIZED=False")

if __name__ == "__main__":
    main()
