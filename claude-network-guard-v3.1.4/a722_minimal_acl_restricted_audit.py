"""A7.22 source-pinned, WFP-free named pipe DACL/deny-only token experiment.

The disposable Windows fixture tightens its DACL AFTER creating the pipe.
It is NOT a production secure initialization pattern or authentication.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

SOURCE = Path(__file__).with_name("a722_minimal_acl_restricted_token_windows_fixture.cpp")
SOURCE_SHA256 = "69791920DB06DFBA34F7D82A5F1A7BE48DD22DD212A1EBE9E402AE31B4F5A900"
REQUIRED = (
    "BCryptGenRandom(nullptr, random.data()",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "FILE_FLAG_FIRST_PIPE_INSTANCE",
    "kPipeOpen = PIPE_ACCESS_INBOUND | WRITE_DAC |",
    "A722_SETSECURITYINFO_WIN32=",
    "FILE_FLAG_OVERLAPPED",
    "FILE_CREATE_PIPE_INSTANCE",
    "FILE_WRITE_ATTRIBUTES",
    "FILE_WRITE_EA",
    "constexpr ACCESS_MASK kClientMinimal = FILE_WRITE_DATA | SYNCHRONIZE;",
    "0x00100002",
    'std::wstring InitialSddl(',
    'std::wstring MinimalSddl(',
    "D:P(A;;0x00100002;;;",
    "ConvertStringSecurityDescriptorToSecurityDescriptorW(",
    "SetSecurityInfo(server.Get(), SE_FILE_OBJECT",
    "PROTECTED_DACL_SECURITY_INFORMATION",
    "GetSecurityInfo(pipe, SE_FILE_OBJECT",
    "GetSecurityDescriptorDacl(returned, &present, &obtained",
    "GetSecurityDescriptorControl(returned, &flags, &revision)",
    "SE_DACL_PROTECTED",
    "info.AceCount == 1",
    "GetAce(acl, 0, &item)",
    "EqualSid(aceSid, user)",
    "ace->Mask == expected",
    "CreateNamedPipeW(name.c_str(), kPipeOtherOpen, kPipeMode",
    "A722_BASELINE_SECOND_INSTANCE_NOT_ALLOWED",
    "A722_SECOND_INSTANCE_BASELINE_BEFORE_TIGHTENING",
    "GENERIC_WRITE, opened",
    "FILE_WRITE_ATTRIBUTES, opened",
    "err == ERROR_ACCESS_DENIED",
    "A722_SECOND_SERVER_CREATE_RIGHTS_DENIED",
    "CreateRestrictedToken(pipe.identity.originalToken.Get()",
    "DISABLE_MAX_PRIVILEGE, 1, &disabled",
    "DuplicateTokenEx(restricted.Get()",
    "SecurityImpersonation, TokenImpersonation",
    "ImpersonateLoggedOnUser(impersonationOwner.Get())",
    "RevertToSelf()",
    "A722_RESTRICTED_DENY_ONLY_USER_WAS_GRANTED_WRITE",
    "A722_RESTRICTED_TOKEN_USER_DENY_ONLY_ACCESS_DENIED",
    "A722_EXACT_MINIMAL_CLIENT_OPEN_FAILED",
    "A722_MINIMAL_CLIENT_OPEN_WIN32=",
    "A722_DIAGNOSTIC_GRANT=",
    "A722_DIAGNOSTIC_CONNECTION_ONLY_NOT_A_PASS_CASE",
    "UNSAFE_FILE_CREATE_PIPE_INSTANCE",
    "ALL_TESTED_EXTRA_BITS_EXCEPT_CREATE_INSTANCE",
    "DATA_ONLY_OPENED=",
    "WriteFile(client.Get(), payload",
    "GetOverlappedResult(pipe.server.Get(), &ov",
    "A722_FILE_WRITE_DATA_SYNCHRONIZE_WRITE_READ_CONFIRMED",
    "A722_SIX_WFP_FREE_WINDOWS_CASES_PASSED=6",
    "A722_SETSECURITYINFO_POST_CREATE_WINDOW_NOT_PRODUCTION_SAFE",
    "A722_OWNER_IMPLICIT_RIGHTS_AND_SAME_USER_RISK_REMAIN",
    "A722_RESTRICTED_TOKEN_IS_NOT_DIFFERENT_OS_USER_TEST",
    "A722_NO_WFP_WRITER_OR_REAL_NETWORK_EXECUTED",
    "A722_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "Fwpm", "Fwpuclnt", "WSAStartup(", "WS2_32",
    "WinHttp", "WinInet", "CreateProcessW(",
    "OpenProcess(", "CreateRemoteThread(", "TerminateProcess(",
    "TerminateJobObject(", "ShellExecute(", "taskkill",
    "system(", "CreatePipe(", "PeekNamedPipe(",
    "CREATE_BREAKAWAY_FROM_JOB", "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
)
CASES = (
    "EXACT_MINIMAL_DACL_READBACK",
    "GENERIC_WRITE_REJECTED",
    "WRITE_ATTRIBUTES_REJECTED",
    "SECOND_PIPE_INSTANCE_REJECTED",
    "RESTRICTED_SID_TOKEN_REJECTED",
    "MINIMAL_WRITE_ALLOWED",
)


def digest(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest().upper()


def verify_scope(source: str) -> None:
    for marker in REQUIRED:
        if marker not in source:
            raise ValueError("A722_REQUIRED_EXACT_SECURITY_SCOPE_MISSING_" + marker)
    for name in FORBIDDEN:
        if name in source:
            raise ValueError("A722_FORBIDDEN_WFP_NETWORK_OR_PROCESS_SITE_" + name)
    if source.count("CreateNamedPipeW(") != 3:
        raise ValueError("A722_UNREVIEWED_PIPE_INSTANCE_CREATION")
    if source.count("SetSecurityInfo(") != 2:
        raise ValueError("A722_UNREVIEWED_MUTATION_SITE")
    if source.count("CreateRestrictedToken(") != 1:
        raise ValueError("A722_UNREVIEWED_RESTRICTED_TOKEN_SITE")
    if source.count("DuplicateTokenEx(") != 1:
        raise ValueError("A722_UNREVIEWED_TOKEN_DUPLICATION_SITE")
    if source.count("ImpersonateLoggedOnUser(") != 1:
        raise ValueError("A722_UNREVIEWED_THREAD_IMPERSONATION_SITE")
    if source.count("RevertToSelf(") != 1:
        raise ValueError("A722_UNREVIEWED_REVERT_SITE")
    if source.count("CreateFileW(") != 2:
        raise ValueError("A722_UNREVIEWED_FILE_OPEN_SITE")
    if source.count("A722_CASE_PASSED ") != 6:
        raise ValueError("A722_EXPECTED_SIX_UNIQUE_CASE_MARKERS")
    for label in CASES:
        if source.count('A722_CASE_PASSED ' + label) != 1:
            raise ValueError("A722_CASE_MISSING_OR_DUPLICATE_" + label)
    if source.count("ExitProcess(") != 2:
        raise ValueError("A722_UNSETTLED_REVERT_OR_IO_FATAL_GUARD_CHANGED")
    if "kInstances = 2;" not in source or \
            "A722_SECOND_INSTANCE_BASELINE_BEFORE_TIGHTENING" not in source:
        raise ValueError("A722_NEGATIVE_SECOND_INSTANCE_NOT_CONTROLLED")
    if "A722_SETSECURITYINFO_POST_CREATE_WINDOW_NOT_PRODUCTION_SAFE" not in source:
        raise ValueError("A722_TEST_ONLY_ACL_TRANSITION_OVERCLAIM")


def audit(contents: bytes) -> None:
    if digest(contents) != SOURCE_SHA256:
        raise ValueError("A722_PINNED_WIN32_SOURCE_SHA256_CHANGED")
    verify_scope(contents.decode("utf-8"))


def main() -> None:
    audit(SOURCE.read_bytes())
    print("A722_PINNED_SOURCE_SHA256=" + SOURCE_SHA256)
    print("A722_DISPOSABLE_LOCAL_PIPE_NO_WFP_OR_PROCESS_LAUNCH")
    print("A722_RIGHTS_GUARD_IS_POST_CREATE_TEST_ONLY_NOT_SECURE_INIT")
    print("A722_RESTRICTED_TOKEN_IS_NOT_CROSS_USER_AUTHENTICATION")
    print("A722_PRODUCTION_AUTHORIZED=False")


if __name__ == "__main__":
    main()
