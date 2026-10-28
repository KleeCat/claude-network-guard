"""A7.23 pin exact WFP-free Windows create-time ACL and OWNER RIGHTS fixture.

Only a single-use self-process pipe on a disposable Windows Actions runner.
No production authenticity, no externally isolated user, no WFP writer.
"""
from __future__ import annotations
import hashlib
from pathlib import Path

SOURCE = Path(__file__).with_name("a723_create_time_logon_owner_rights_windows_fixture.cpp")
SOURCE_SHA256 = "B44AE4A1D953627DA7C2D7AE289C6659553133DB22B58BDCF7399D69D5E1FF7F"
REQUIRED = (
    "BCryptGenRandom(nullptr, bytes.data()",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "FILE_FLAG_FIRST_PIPE_INSTANCE",
    "FILE_FLAG_OVERLAPPED",
    "kMaxInstances = 2;",
    "TokenInfo(token.Get(), TokenGroups)",
    "TokenInfo(token.Get(), TokenOwner)",
    "(group.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID",
    "(group.Attributes & SE_GROUP_ENABLED) != 0",
    "ConvertSidToStringSidW(logonSid, &encoded)",
    'ConvertStringSidToSidW(L"S-1-3-4", &rights)',
    "std::wstring(L\"D:P(A;;0x00100082;;;\"",
    'L")(A;;0x00020000;;;S-1-3-4)"',
    "ConvertStringSecurityDescriptorToSecurityDescriptorW(",
    "attributes.lpSecurityDescriptor = allocation.p",
    "attributes.bInheritHandle = FALSE",
    "CreateNamedPipeW(name.c_str(), kPipeCreate, kMode",
    "&descriptor.attributes",
    "VerifyActualDacl(server.Get(), current, hasOwnerRights)",
    "GetSecurityInfo(pipe, SE_FILE_OBJECT",
    "DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION",
    "GetSecurityDescriptorDacl(sd, &present, &fromDescriptor",
    "SE_DACL_PROTECTED",
    "EqualSid(owner, current.ownerSid)",
    "info.AceCount == (ownerRightsExpected ? 2u : 1u)",
    "first->Mask == kDaclClient",
    "EqualSid(granted, current.logonSid)",
    "second->Mask == kOwnerReadControl",
    "EqualSid(protectedOwner, current.ownerRightsSid)",
    "LocalPipe withoutOwnerRights(identity, false)",
    "kClientRequested | WRITE_DAC",
    "A723_OWNER_CONTROL_WIN32=",
    "A723_OWNER_RIGHTS_WIN32=",
    "A723_OWNER_RIGHTS_DID_NOT_REMOVE_WRITE_DAC",
    "A723_NARROW_CLIENT_CREATEFILE_FAILED",
    "CreateRestrictedToken(pipe.current.token.Get()",
    "DISABLE_MAX_PRIVILEGE, 1, &disable",
    "group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY",
    "DuplicateTokenEx(restricted.Get()",
    "ImpersonateLoggedOnUser(impersonation.Get())",
    "RevertToSelf()",
    "A723_LOGON_DENY_ONLY_STILL_GRANTED_WRITE",
    "A723_SECOND_SERVER_WAS_GRANTED_CREATE_INSTANCE",
    "ReadFile(pipe.server.Get(), bytes.data()",
    "CancelIoEx(pipe.server.Get(), &ov)",
    "GetOverlappedResult(pipe.server.Get(), &ov",
    "A723_EIGHT_WFP_FREE_WINDOWS_CASES_PASSED=8",
    "A723_FIRST_CREATE_NAMED_PIPE_HAS_EXPLICIT_NARROW_DACL",
    "A723_NO_POST_CREATE_DACL_UPDATE_OR_BROAD_CREATE_WINDOW",
    "A723_LOGON_SID_IS_NOT_UNIQUE_PROCESS_AUTHENTICATION",
    "A723_OWNER_RIGHTS_IS_NOT_CROSS_USER_OR_INJECTION_PROOF",
    "A723_NO_REAL_CLAUDE_WFP_OR_NETWORK_EXECUTION",
    "A723_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "Fwpm", "Fwpuclnt", "WSAStartup(", "WS2_32",
    "WinHttp", "WinInet", "CreateProcessW(",
    "OpenProcess(", "CreateRemoteThread(", "TerminateProcess(",
    "TerminateJobObject(", "SetSecurityInfo(", "SetNamedSecurityInfo(",
    "ShellExecute(", "taskkill", "system(", "CreatePipe(",
    "PeekNamedPipe(", "CREATE_BREAKAWAY_FROM_JOB",
    "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
)
CASES = (
    "CREATE_TIME_EXACT_DACL",
    "DEFAULT_OWNER_WRITE_DAC_CONTROL",
    "OWNER_RIGHTS_WRITE_DAC_REJECTED",
    "GENERIC_WRITE_REJECTED",
    "WRITE_ATTRIBUTES_REJECTED",
    "SECOND_INSTANCE_DENIED_FROM_CREATION",
    "DENY_ONLY_LOGON_TOKEN_DENIED",
    "NARROW_CLIENT_WRITES_AFTER_ATOMIC_DACL",
)


def digest(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest().upper()


def verify_scope(source: str) -> None:
    for required in REQUIRED:
        if required not in source:
            raise ValueError("A723_REQUIRED_CREATE_TIME_SCOPE_MISSING_" + required)
    for forbidden in FORBIDDEN:
        if forbidden in source:
            raise ValueError("A723_FORBIDDEN_PROCESS_NETWORK_OR_ACL_MUTATION_" + forbidden)
    if source.count("CreateNamedPipeW(") != 2:
        raise ValueError("A723_EXTRA_PIPE_CREATION_SITE")
    if source.count("CreateFileW(") != 2:
        raise ValueError("A723_EXTRA_CLIENT_OPEN_SITE")
    if source.count("GetSecurityInfo(") != 1:
        raise ValueError("A723_EXTRA_SECURITY_READ_SITE")
    if source.count("ConvertStringSecurityDescriptorToSecurityDescriptorW(") != 1:
        raise ValueError("A723_EXTRA_SECURITY_DESCRIPTOR_SITE")
    if source.count("CreateRestrictedToken(") != 1:
        raise ValueError("A723_EXTRA_RESTRICTED_TOKEN_SITE")
    if source.count("RevertToSelf(") != 1:
        raise ValueError("A723_EXTRA_REVERT_SITE")
    if source.count("GetAce(") != 2:
        raise ValueError("A723_DACL_ACE_VERIFICATION_SITE_CHANGED")
    if source.count("A723_CASE_PASSED ") != 8:
        raise ValueError("A723_EIGHT_CASES_NOT_DISTINCT")
    for label in CASES:
        if source.count('A723_CASE_PASSED ' + label) != 1:
            raise ValueError("A723_CASE_MISSING_OR_DUPLICATED_" + label)
    if source.count("ExitProcess(") != 2:
        raise ValueError("A723_PENDING_IO_OR_IMPERSONATION_ESCAPE_UNREVIEWED")
    if source.count("LocalPipe withoutOwnerRights(identity, false)") != 1:
        raise ValueError("A723_OWNER_RIGHTS_CONTROL_ABSENT")
    if "D:P(A;;0x00100082;;;" not in source:
        raise ValueError("A723_CREATE_TIME_NARROW_MASK_MISSING")


def audit(contents: bytes) -> None:
    if digest(contents) != SOURCE_SHA256:
        raise ValueError("A723_SOURCE_SHA256_CHANGED")
    verify_scope(contents.decode("utf-8"))


def main() -> None:
    audit(SOURCE.read_bytes())
    print("A723_EXACT_SOURCE_SHA256=" + SOURCE_SHA256)
    print("A723_CREATE_TIME_ACL_VERIFICATION_NOT_WFP_EXECUTION")
    print("A723_OWNER_RIGHTS_MECHANISM_NOT_COMPLETE_CLIENT_AUTHENTICATION")
    print("A723_PRODUCTION_AUTHORIZED=False")


if __name__ == "__main__":
    main()
