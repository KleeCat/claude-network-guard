"""A.7.24 source-pinned disposable Win32 create-time DACL + exact PID race.

Only same disposable self-EXE children on Windows Actions. This is not WFP,
host networking, a secure anti-injection protocol or real Claude authentication.
"""
from __future__ import annotations
import hashlib
from pathlib import Path

SOURCE = Path(__file__).with_name("a724_atomic_acl_exact_pid_race_windows_fixture.cpp")
SOURCE_SHA256 = "C46BB9E5E402BC5BC6019B8F8BBF1EAAA77BB33AEA775180D55A5D5F981FD619"
REQUIRED = (
    "BCryptGenRandom(nullptr, nonce.data()",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "FILE_FLAG_FIRST_PIPE_INSTANCE",
    "FILE_FLAG_OVERLAPPED",
    "constexpr ACCESS_MASK kClientDacl = FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;",
    "constexpr ACCESS_MASK kClientDesired = FILE_WRITE_DATA | SYNCHRONIZE;",
    "TokenInfo(token.Get(), TokenGroups)",
    "(group.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID",
    "(group.Attributes & SE_GROUP_ENABLED) != 0",
    "ConvertSidToStringSidW(logonSid, &value)",
    'ConvertStringSidToSidW(L"S-1-3-4", &rights)',
    "std::wstring(L\"D:P(A;;0x00100082;;;\"",
    'L")(A;;0x00020000;;;S-1-3-4)"',
    "ConvertStringSecurityDescriptorToSecurityDescriptorW(",
    "attributes.lpSecurityDescriptor = descriptor.p",
    "attributes.bInheritHandle = FALSE",
    "CreateNamedPipeW(name.c_str(), kServerOpen, kPipeMode",
    "&security.attributes",
    "VerifyActualCreatedDacl(server.Get(), own)",
    "GetSecurityInfo(pipe, SE_FILE_OBJECT",
    "OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION",
    "GetSecurityDescriptorDacl(sd, &present",
    "SE_DACL_PROTECTED",
    "info.AceCount == 2",
    "clientAce->Mask == kClientDacl",
    "ownerAce->Mask == READ_CONTROL",
    "EqualSid(ownerSid, own.ownerRightsSid)",
    "CreateProcessW(self.c_str(), cmd.data(), nullptr, nullptr,",
    "FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW,",
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "AssignProcessToJobObject(job.Get(), process.Get())",
    "IsProcessInJob(child.process.Get(), job.job.Get(), &member)",
    "QueryFullProcessImageNameW(child.process.Get()",
    "OpenProcessToken(child.process.Get(), TOKEN_QUERY",
    "EqualSid(childLogon, logon.logonSid)",
    "GetNamedPipeClientProcessId(pipe, &pid)",
    "const DWORD expectedPid = GetProcessId(job.expected.process.Get())",
    "const DWORD wrongPid = GetProcessId(job.wrong.process.Get())",
    "actual == wrongPid && actual != expectedPid",
    "const bool refusedBeforeRead = (actual != expectedPid)",
    "A724_ROGUE_APPLICATION_READ_ATTEMPTED",
    "gApplicationReadEntries == before",
    "ReadApplicationAfterPidGate(pipe.server.Get())",
    "A724_APPLICATION_READ_BEFORE_CLIENT_PID_VERIFICATION",
    "WaitForSingleObject(job.expected.process.Get(), 0) == WAIT_TIMEOUT",
    "A724_EXPECTED_CHILD_NEVER_RESUMED",
    "A724_BOTH_EXACT_CHILDREN_EXIT_CONFIRMED",
    "const bool closed = job.Close()",
    "kOwnChildExitDeadlineMs",
    "ReadFile(server, bytes.data()",
    "CancelIoEx(server, &pending)",
    "CancelIoEx(server, &read)",
    "GetOverlappedResult(server, &read",
    "ExitProcess(74)",
    "ExitProcess(75)",
    "A724_FIVE_WFP_FREE_WINDOWS_SCENARIOS_PASSED=5",
    "A724_FIRST_CREATE_NARROW_LOGON_SID_OWNER_RIGHTS_ONLY",
    "A724_APPLICATION_READ_ATTEMPTS_TOTAL=1",
    "A724_NO_POST_CREATE_DACL_CHANGE",
    "A724_SAME_LOGON_CLIENT_CAN_STILL_CONNECT_NOT_AUTHENTICATED",
    "A724_PID_CHECK_IS_NOT_CRYPTOGRAPHIC_AUTHENTICATION",
    "A724_NO_WFP_CLAUDE_PROXY_WSL_OR_HOST_EXECUTION",
    "A724_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "Fwpm", "Fwpuclnt", "WSAStartup(", "WS2_32",
    "WinHttp", "WinInet", "SetSecurityInfo(", "SetNamedSecurityInfo(",
    "OpenProcess(", "CreateRemoteThread(", "TerminateJobObject(",
    "ShellExecute(", "taskkill", "system(", "PeekNamedPipe(",
    "CREATE_BREAKAWAY_FROM_JOB", "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
)
CASES = (
    "CREATE_TIME_LOGON_OWNER_RIGHTS_DACL",
    "GENERIC_WRITE_DENIED_BEFORE_CONNECT",
    "SECOND_PIPE_INSTANCE_DENIED",
    "EXPECTED_EXACT_CHILD_ACCEPTED",
    "WRONG_SAME_LOGON_CLIENT_FAIL_CLOSED",
)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def verify_scope(source: str) -> None:
    for marker in REQUIRED:
        if marker not in source:
            raise ValueError("A724_REQUIRED_SECURITY_OR_PROVENANCE_MISSING_" + marker)
    for disallowed in FORBIDDEN:
        if disallowed in source:
            raise ValueError("A724_UNREVIEWED_NETWORK_PROCESS_OR_DACL_MUTATION_" + disallowed)
    wrong_start = source.index("void CaseWrongSameLogonClientFirst(")
    wrong_end = source.index("int ChildConnect(", wrong_start)
    wrong = source[wrong_start:wrong_end]
    if "ReadApplicationAfterPidGate(" in wrong or "ReadFile(" in wrong:
        raise ValueError("A724_ROGUE_BRANCH_CAN_READ_APPLICATION_DATA")
    if "Require(gApplicationReadEntries == before" not in wrong:
        raise ValueError("A724_ROGUE_NO_READ_COUNTER_MISSING")
    if "job.Resume(job.expected)" in wrong:
        raise ValueError("A724_SUSPENDED_EXPECTED_CLIENT_ACTIVATED")
    if "job.Resume(job.wrong)" not in wrong:
        raise ValueError("A724_ROGUE_CLIENT_NOT_ACTUALLY_STARTED")

    counts = {
        "CreateProcessW(": 1,
        "TerminateProcess(": 1,
        "CreateNamedPipeW(": 2,
        "CreateFileW(": 2,
        "GetNamedPipeClientProcessId(": 1,
        "ReadApplicationAfterPidGate(": 2,
        "ReadFile(": 1,
        "GetAce(": 2,
        "GetSecurityInfo(": 1,
        "ExitProcess(": 2,
        "A724_CASE_PASSED ": 5,
    }
    for symbol, count in counts.items():
        if source.count(symbol) != count:
            raise ValueError("A724_UNREVIEWED_API_SITE_OR_CASE_COUNT_" + symbol)
    for case in CASES:
        if source.count("A724_CASE_PASSED " + case) != 1:
            raise ValueError("A724_CASE_MISSING_OR_DUPLICATE_" + case)


def audit(data: bytes) -> None:
    if digest(data) != SOURCE_SHA256:
        raise ValueError("A724_PINNED_CXX_SOURCE_SHA256_CHANGED")
    verify_scope(data.decode("utf-8"))


def main() -> None:
    audit(SOURCE.read_bytes())
    print("A724_PINNED_SOURCE_SHA256=" + SOURCE_SHA256)
    print("A724_ONLY_SYNTHETIC_SELF_CHILDREN_WITH_EXACT_PRIVATE_JOB")
    print("A724_NO_WFP_OR_REAL_NETWORK_PROGRAM_EXECUTION")
    print("A724_PID_NOT_CRYPTOGRAPHIC_OR_INJECTION_RESISTANT")
    print("A724_PRODUCTION_AUTHORIZED=False")


if __name__ == "__main__":
    main()
