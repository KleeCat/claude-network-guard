"""CNG A7.26 source-pinned WFP-free exact-owned named-pipe handle-transfer fixture.

Only disposable GitHub Windows self-children, private Job and local named
pipes. No production client authentication, no WFP or real user services.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

SOURCE = Path(__file__).with_name("a726_duplicated_pipe_handle_writer_windows_fixture.cpp")
SOURCE_SHA256 = "B29D7295028CBDA238630C70D0425FD9A4BA2916044C89A42795555E7824EDF0"
REQUIRED = (
    "BCryptGenRandom(nullptr, bytes.data()",
    "IsDisposablePipe(const std::wstring& value)",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "FILE_FLAG_FIRST_PIPE_INSTANCE",
    "FILE_FLAG_OVERLAPPED",
    'L"0x00100083" : L"0x00100082"',
    'L")(A;;0x00020000;;;S-1-3-4)"',
    "SE_GROUP_LOGON_ID",
    "ConvertStringSecurityDescriptorToSecurityDescriptorW(",
    "attributes.lpSecurityDescriptor = descriptor",
    "attributes.bInheritHandle = FALSE",
    "CreateNamedPipeW(name.c_str(), open, kFlags",
    "&descriptor.attributes",
    "CheckActualPipeAcl(server.Get(), logon, descriptor.actualMask)",
    "GetSecurityInfo(pipe, SE_FILE_OBJECT",
    "GetSecurityDescriptorDacl(returned, &present, &copied",
    "(flags & SE_DACL_PROTECTED) != 0",
    "info.AceCount == 2",
    "first->Mask == mask",
    "second->Mask == READ_CONTROL",
    "(mask & FILE_CREATE_PIPE_INSTANCE) == 0",
    "constexpr ACCESS_MASK kControlClientAce = FILE_READ_DATA | FILE_WRITE_DATA |",
    "constexpr ACCESS_MASK kTargetClientDesired = FILE_WRITE_DATA | SYNCHRONIZE;",
    "FALSE,",
    "CREATE_SUSPENDED | CREATE_NO_WINDOW",
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "AssignProcessToJobObject(job.Get(), p.Get())",
    "IsProcessInJob(child.process.Get(), job.job.Get(), &member)",
    "QueryFullProcessImageNameW(child.process.Get(), 0, path.data()",
    "OpenProcessToken(child.process.Get(), TOKEN_QUERY",
    "EqualSid(EnabledLogonSid(groups), current.logonSid)",
    "CloseAndConfirm() noexcept",
    "DuplicateHandle(job.expected.process.Get(),",
    "job.wrong.process.Get(), &remoteRaw, 0, FALSE,",
    "DUPLICATE_SAME_ACCESS",
    "job.Spawn(job.expected, target.name, openerControl.name, L\"--a726-opener\")",
    "job.Spawn(job.wrong, target.name, writerControl.name, L\"--a726-dup-writer\")",
    "job.Resume(job.expected)",
    "CheckRealControlPeer(openerControl, job.expected)",
    "ExactTransfer(openerControl.server.Get(), &numericSourceHandle,",
    "ConfirmNaturalZero(job.expected, \"A726_ORIGINAL_OPENER_NOT_NATURAL_ZERO\")",
    "job.Resume(job.wrong)",
    "CheckRealControlPeer(writerControl, job.wrong)",
    "ConfirmNaturalZero(job.wrong, \"A726_REMOTE_DUPLICATE_WRITER_NOT_NATURAL_ZERO\")",
    "ConnectedPid(target.server.Get()) == job.expected.Id()",
    "ConnectedPid(target.server.Get()) != job.wrong.Id()",
    "bytes == kDuplicatedWriterMessage && gAppReadCount == 2",
    "A726_OPENER_NATURAL_EXIT_ZERO_BEFORE_WRITER_RESUMED",
    "A726_ORIGINAL_OPENER_PID_REPORTED_AFTER_NATURAL_EXIT",
    "A726_DIFFERENT_CHILD_WROTE_THROUGH_DUPLICATED_PIPE_HANDLE",
    "A726_WRITER_NATURAL_EXIT_ZERO_CONFIRMED",
    "A726_EXPECTED_AND_WRITER_EXACT_JOB_CLEANUP_CONFIRMED",
    "Handle duplicate(reinterpret_cast<HANDLE>(",
    "GetHandleInformation(duplicate.Get(), &flags)",
    "ExactTransfer(duplicate.Get(), content.data(),",
    "std::uint64_t localNumeric =",
    "ExactTransfer(controlHandle.Get(),",
    "ExactTransfer(openerControl.server.Get(), &ack, 1, true)",
    "A726_APPLICATION_READ_BEFORE_EXPECTED_PID",
    "A726_WRONG_CLIENT_TRIGGERED_APPLICATION_READ",
    "A726_WRONG_DIRECT_SAME_LOGON_CLIENT_REJECTED_BEFORE_READ",
    "A726_EXPECTED_CLIENT_STILL_SUSPENDED_AND_JOB_CLEANED",
    "A726_APPLICATION_READ_ENTRIES_TOTAL=2",
    "A726_CREATE_TIME_LOGON_OWNER_RIGHTS_NO_POSTCREATE_ACL",
    "A726_NO_HANDLE_INHERITANCE_OR_UNKNOWN_TARGET_PROCESS",
    "A726_PID_CANNOT_PROVE_WHICH_PROCESS_WROTE_DUPLICATED_HANDLE",
    "A726_NOT_PROOF_OF_INJECTION_OR_STRONG_AUTH_BYPASS",
    "A726_NO_FULL_WFP_CLAUDE_PROXY_WSL_OR_HOST_EXECUTION",
    "A726_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "Fwpm", "Fwpuclnt", "WSAStartup(", "WS2_32", "WinHttp", "WinInet",
    "OpenProcess(", "CreateRemoteThread(", "SetSecurityInfo(",
    "SetNamedSecurityInfo(", "PeekNamedPipe(", "TerminateJobObject(",
    "ShellExecute(", "taskkill", "system(", "CREATE_BREAKAWAY_FROM_JOB",
    "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
)
CASES = (
    "CREATE_TIME_TARGET_AND_CONTROL_DACLS",
    "GENERIC_WRITE_DENIED",
    "SECOND_INSTANCE_DENIED",
    "DIRECT_EXPECTED_PID_ACCEPTED",
    "WRONG_DIRECT_CLIENT_FAIL_CLOSED",
    "DUPLICATED_PIPE_HANDLE_PID_ATTRIBUTION_BLIND_SPOT",
)

def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()

def block(text: str, begin: str, finish: str) -> str:
    pos = text.index(begin)
    end = text.index(finish, pos)
    return text[pos:end]

def verify_scope(source: str) -> None:
    for expected in REQUIRED:
        if expected not in source:
            raise ValueError("A726_REQUIRED_SOURCE_OR_SAFETY_MARKER_MISSING_" + expected)
    for forbidden in FORBIDDEN:
        if forbidden in source:
            raise ValueError("A726_WFP_EXTERNAL_PROCESS_OR_ACL_MUTATION_SITE_" + forbidden)
    directWrong = block(source, "void CaseWrongDirectRejected(",
                        "void CaseHandleDuplicatedIntoDifferentWriter(")
    if ("ApplicationReadAfterGate(" in directWrong or
            "job.Resume(job.expected)" in directWrong):
        raise ValueError("A726_WRONG_DIRECT_CLIENT_DID_NOT_FAIL_CLOSED")
    actual = block(source, "void CaseHandleDuplicatedIntoDifferentWriter(",
                   "int ChildDirect(")
    verified_other_pid = actual.find(
        "ConnectedPid(target.server.Get()) != job.wrong.Id()")
    if (verified_other_pid < 0 or
            "ApplicationReadAfterGate(" in actual[:verified_other_pid]):
        raise ValueError("A726_SELF_HANDLE_DUPLICATION_PID_ORDER_BROKEN")
    order = (
        "job.Resume(job.expected)",
        "CheckRealControlPeer(openerControl, job.expected)",
        "ExactTransfer(openerControl.server.Get(), &numericSourceHandle,",
        "DuplicateHandle(job.expected.process.Get(),",
        "ConfirmNaturalZero(job.expected,",
        "AcceptPipe(target.server.Get())",
        "ConnectedPid(target.server.Get()) == job.expected.Id()",
        "job.Resume(job.wrong)",
        "CheckRealControlPeer(writerControl, job.wrong)",
        "ExactTransfer(writerControl.server.Get(),",
        "ConfirmNaturalZero(job.wrong,",
        "ConnectedPid(target.server.Get()) != job.wrong.Id()",
        "ApplicationReadAfterGate(target.server.Get())",
        "job.CloseAndConfirm()",
    )
    last = -1
    for snippet in order:
        found = actual.find(snippet, last + 1)
        if found < 0:
            raise ValueError("A726_SELF_HANDLE_DUPLICATION_PID_ORDER_BROKEN_" + snippet)
        last = found
    opener = block(source, "int ChildOriginalOpener(", "int ChildDuplicateWriter(")
    if ("ExactTransfer(targetHandle.Get()," in opener or
            "ApplicationReadAfterGate(" in opener):
        raise ValueError("A726_ORIGINAL_OPENER_MUST_NOT_WRITE_TARGET_PAYLOAD")
    writer = block(source, "int ChildDuplicateWriter(", "void ParentOnly()")
    if ("OpenSelfPipe(target," in writer or
            "CreateFileW(" in writer or
            "OpenProcess(" in writer):
        raise ValueError("A726_DUPLICATE_WRITER_MUST_NOT_OPEN_TARGET_BY_NAME")
    for key in (
        "ExactTransfer(controlHandle.Get(), &remoteNumeric,",
        "GetHandleInformation(duplicate.Get(), &flags)",
        "ExactTransfer(duplicate.Get(), content.data(),",
        "A726_DUPLICATE_HANDLE_NOT_PRESENT_OR_INHERITABLE",
    ):
        if key not in writer:
            raise ValueError("A726_WRITER_DID_NOT_USE_VERIFIED_DUPLICATE_" + key)
    counts = {
        "CreateProcessW(": 1,
        "TerminateProcess(": 1,
        "DuplicateHandle(": 1,
        "CreateNamedPipeW(": 2,
        "CreateFileW(": 2,
        "GetNamedPipeClientProcessId(": 1,
        "ApplicationReadAfterGate(": 3,
        "GetExitCodeProcess(": 1,
        "ReadFile(": 1,
        "WriteFile(": 1,
        "ExitProcess(": 1,
        "GetAce(": 2,
        "A726_CASE_PASSED ": 6,
    }
    for key, expected in counts.items():
        if source.count(key) != expected:
            raise ValueError("A726_UNREVIEWED_API_SITE_OR_SCENARIO_COUNT_" + key)
    for case in CASES:
        if source.count("A726_CASE_PASSED " + case) != 1:
            raise ValueError("A726_CASE_MISSING_OR_DUPLICATE_" + case)
    if source.count("kDuplicatedWriterMessage") != 6:
        raise ValueError("A726_TEST_PAYLOAD_PROVENANCE_CHANGED")

def audit(data: bytes) -> None:
    if digest(data) != SOURCE_SHA256:
        raise ValueError("A726_SOURCE_SHA256_CHANGED")
    verify_scope(data.decode("utf-8"))

def main() -> None:
    audit(SOURCE.read_bytes())
    print("A726_PINNED_CPP_SHA256=" + SOURCE_SHA256)
    print("A726_ONLY_SELF_SUSPENDED_CHILDREN_IN_PRIVATE_JOB")
    print("A726_DIRECT_OPENER_PID_NOT_WRITER_PID_UNDER_DUPLICATE_HANDLE")
    print("A726_NO_WFP_OR_REAL_NETWORK_EXECUTION")
    print("A726_PRODUCTION_AUTHORIZED=False")

if __name__ == "__main__":
    main()
