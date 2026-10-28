"""A7.21 exact-source static gate for a disposable WFP-free named pipe ACL fixture.

This does NOT certify authenticated client identity or production safety.
Full FIX11 and all WFP candidates are untouched and NOT RUN.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

SOURCE = Path(__file__).with_name("a721_explicit_pipe_acl_client_pid_windows_fixture.cpp")
SOURCE_SHA256 = "DE6CE163D82963DE5BCA55E92E4CEC92520725F76057CDA289F5987FE69E4798"

REQUIRED = (
    "BCryptGenRandom(nullptr, nonce.data()",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "FILE_FLAG_FIRST_PIPE_INSTANCE",
    "FILE_FLAG_OVERLAPPED",
    "PIPE_ACCESS_INBOUND",
    "GetTokenInformation(processToken.Get(), TokenUser",
    "ConvertSidToStringSidW(userSid, &sidText)",
    'std::wstring(L"D:P(A;;GA;;;"',
    'denyAll ? L"D:P"',
    "ConvertStringSecurityDescriptorToSecurityDescriptorW(",
    "attributes.lpSecurityDescriptor = descriptor.value",
    "attributes.bInheritHandle = FALSE",
    "GetSecurityInfo(pipe, SE_FILE_OBJECT",
    "GetSecurityDescriptorDacl(sd, &present, &extracted",
    "SE_DACL_PROTECTED",
    "info.AceCount == (denyAll ? 0u : 1u)",
    "GetAce(dacl, 0, &ptr)",
    "EqualSid(",
    "A721_EXACT_SINGLE_USER_DACL_CONFIRMED",
    "A721_EMPTY_DACL_CONFIRMED",
    "A721_EMPTY_DACL_REJECTED_OWN_TOKEN_WRITE",
    "GetNamedPipeClientProcessId(pipe, &pid)",
    "GetProcessId(own.expected.Get())",
    "GetProcessId(own.wrong.Get())",
    "actual == wrongPid && actual != expectedPid",
    "A721_SAME_USER_WRONG_PID_CONNECTED_BUT_REJECTED_BEFORE_READ",
    "A721_EXPECTED_EXACT_PROCESS_PID_MATCHED_AND_DATA_ACCEPTED",
    "A721_PID_MATCH_NOT_CRYPTOGRAPHIC_IDENTITY",
    "QueryFullProcessImageNameW(own.expected.Get()",
    "IsProcessInJob(own.expected.Get(), own.job.Get()",
    "CREATE_SUSPENDED | CREATE_NO_WINDOW",
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "AssignProcessToJobObject(job.Get(), localChild.Get())",
    "WaitForSingleObject(expected.Get(), kChildExitWaitMs)",
    "WaitForSingleObject(wrong.Get(), kChildExitWaitMs)",
    "CancelIoEx(pipe, &operation)",
    "CancelIoEx(pipe, &read)",
    "GetOverlappedResult(pipe, &operation",
    "GetOverlappedResult(pipe, &read",
    "ExitProcess(74)",
    "ExitProcess(75)",
    "A721_THREE_WFP_FREE_WINDOWS_CASES_PASSED=3",
    "A721_NO_WFP_WRITER_OR_USER_NETWORK_EXECUTION",
    "A721_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "Fwpm", "Fwpuclnt", "Wfp", "WSAStartup(",
    "WinHttp", "WinInet", "CreateRemoteThread(",
    "TerminateJobObject(", "OpenProcess(", "ShellExecute(",
    "taskkill", "system(", "CREATE_BREAKAWAY_FROM_JOB",
    "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
)
CASE_NAMES = (
    "EXPECTED_PINNED_SELF_CLIENT",
    "WRONG_CLIENT_FIRST_FAIL_CLOSED",
    "EMPTY_DACL_DENIES_WRITE",
)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def verify_scope(source: str) -> None:
    for marker in REQUIRED:
        if marker not in source:
            raise ValueError("A721_REQUIRED_SECURITY_OR_SCOPE_MISSING_" + marker)
    for forbidden in FORBIDDEN:
        if forbidden in source:
            raise ValueError("A721_FORBIDDEN_WFP_NETWORK_OR_PROCESS_SITE_" + forbidden)
    if source.count("CreateProcessW(") != 1:
        raise ValueError("A721_UNREVIEWED_CREATEPROCESS_SITE")
    if source.count("CreateNamedPipeW(") != 2:
        raise ValueError("A721_UNREVIEWED_NAMED_PIPE_CREATION_SITE")
    if source.count("GetNamedPipeClientProcessId(") != 1:
        raise ValueError("A721_UNREVIEWED_CONNECTED_PID_SITE")
    if source.count("ReadOnlyAfterIdentityVerified(") != 2:
        raise ValueError("A721_READ_GATE_CALL_CHAIN_CHANGED")
    if source.count("CaseWrongSameUserClientFirst()") != 2:
        raise ValueError("A721_WRONG_CLIENT_SCENARIO_MISSING")
    if source.count("CaseEmptyDaclDeniesCurrentUser()") != 2:
        raise ValueError("A721_DENY_ALL_SCENARIO_MISSING")
    if source.count("CaseAcceptedExpectedClient()") != 2:
        raise ValueError("A721_CORRECT_CLIENT_SCENARIO_MISSING")
    if source.count("A721_CASE_PASSED ") != 3:
        raise ValueError("A721_CASE_MARKERS_NOT_EXACT")
    for case in CASE_NAMES:
        if source.count(case) != 1:
            raise ValueError("A721_CASE_DUPLICATE_OR_MISSING_" + case)
    if source.count("ExitProcess(") != 2:
        raise ValueError("A721_PENDING_OVERLAPPED_LIFETIME_GUARD_CHANGED")
    if source.count("TerminateProcess(") != 1:
        raise ValueError("A721_UNREVIEWED_TERMINATION_SITE")
    if source.count("PROC_THREAD_ATTRIBUTE_HANDLE_LIST") != 0:
        raise ValueError("A721_WIDENED_HANDLE_INHERITANCE_SCOPE")
    if source.count("A721_PID_MATCH_NOT_CRYPTOGRAPHIC_IDENTITY") != 1:
        raise ValueError("A721_IDENTITY_SCOPE_OVERCLAIM")


def audit(raw: bytes) -> None:
    if digest(raw) != SOURCE_SHA256:
        raise ValueError("A721_PINNED_CPP_SHA256_CHANGED")
    verify_scope(raw.decode("utf-8"))


def main() -> None:
    audit(SOURCE.read_bytes())
    print("A721_CPP_SOURCE_SHA256=" + SOURCE_SHA256)
    print("A721_ONLY_DISPOSABLE_WFP_FREE_SELF_CLIENTS")
    print("A721_DACL_RESTRICTS_USER_BUT_DOES_NOT_AUTHENTICATE_SAME_USER_CLIENT")
    print("A721_NOT_REAL_CLAUDE_OR_WFP_HARD_TIMEOUT_PROOF")
    print("A721_PRODUCTION_AUTHORIZED=False")


if __name__ == "__main__":
    main()
