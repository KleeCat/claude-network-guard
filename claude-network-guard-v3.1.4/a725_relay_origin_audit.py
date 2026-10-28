"""A7.25 exact-source WFP-free Windows relay/original-sender counterexample audit.

Disposal-only self-EXE Windows process/pipe tests. No WFP/real network,
no external process, no actual compromised client, no claim of strong auth.
"""
from __future__ import annotations
import hashlib
from pathlib import Path

SOURCE = Path(__file__).with_name("a725_relay_original_sender_windows_fixture.cpp")
SOURCE_SHA256 = "B51768EBD996E16B5CA19D1D7EBCEFDE5FB541DE0EBD3737E1A60569B8FED925"
REQUIRED = (
    "BCryptGenRandom(nullptr, nonce.data()",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "FILE_FLAG_FIRST_PIPE_INSTANCE",
    "FILE_FLAG_OVERLAPPED",
    "std::wstring(L\"D:P(A;;0x00100082;;;\"",
    'L")(A;;0x00020000;;;S-1-3-4)"',
    "ConvertStringSecurityDescriptorToSecurityDescriptorW(",
    "attributes.lpSecurityDescriptor = descriptor.p",
    "attributes.bInheritHandle = FALSE",
    "CreateNamedPipeW(name.c_str(), kServerOpen, kPipeMode",
    "&security.attributes",
    "VerifyActualCreatedDacl(server.Get(), own)",
    "GetSecurityInfo(pipe, SE_FILE_OBJECT",
    "SE_DACL_PROTECTED",
    "info.AceCount == 2",
    "clientAce->Mask == kClientDacl",
    "ownerAce->Mask == READ_CONTROL",
    "TokenInfo(token.Get(), TokenGroups)",
    "(group.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID",
    "CREATE_SUSPENDED | CREATE_NO_WINDOW",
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
    "ReadApplicationAfterPidGate(pipe.server.Get())",
    "gApplicationReadEntries == before",
    "CaseExpectedPidRelaysRogueOrigin(logon)",
    "job.Spawn(job.expected, protectedPipe.name,",
    'L"--a725-expected-relay", relayName)',
    'job.Spawn(job.wrong, relayName, L"--a725-rogue-origin")',
    "VerifyExactChild(job.expected, job, logon)",
    "VerifyExactChild(job.wrong, job, logon)",
    "expectedPid != originPid && expectedPid != 0 && originPid != 0",
    "visiblePid == expectedPid && visiblePid != originPid",
    "accepted == \"CNG-A725-ROGUE-ORIGIN\"",
    "GetExitCodeProcess(job.wrong.process.Get(), &rogueExit)",
    "GetExitCodeProcess(job.expected.process.Get(), &relayExit)",
    "rogueExit == 0",
    "relayExit == 0",
    "A725_ROGUE_ORIGIN_NOT_FORWARDED_AND_ACCEPTED",
    "A725_ROGUE_ORIGIN_CONTENT_ACCEPTED_AFTER_LEGITIMATE_PID_GATE",
    "A725_BOTH_RELAY_PARTICIPANTS_EXIT_INDEPENDENTLY_CONFIRMED",
    "SecuredPipe relay(own, relayName)",
    "const std::string fromOrigin = ReadLocalMessageWithDeadline(",
    "Handle outbound = OpenOnlyDisposablePipeClient(target)",
    "WriteFile(outbound.Get(), fromOrigin.data()",
    'wcscmp(mode, L"--a725-rogue-origin") == 0 ?',
    '\"CNG-A725-ROGUE-ORIGIN\" : nullptr;',
    "kRelayOpenDeadlineMs = 4000",
    "GetTickCount64() - start >= kRelayOpenDeadlineMs",
    "Sleep(10)",
    "CancelIoEx(server, &pending)",
    "CancelIoEx(server, &read)",
    "GetOverlappedResult(server, &read",
    "A725_WRONG_CLIENT_REJECTED_WITHOUT_APPLICATION_READ",
    "A725_EXPECTED_CHILD_NEVER_RESUMED",
    "A725_REAL_ROGUE_ORIGIN_EXIT_ZERO_AND_EXPECTED_RELAY_EXIT_ZERO",
    "A725_DIRECT_CONNECTED_PID_WAS_EXPECTED_NOT_ROGUE",
    "A725_SIX_WFP_FREE_WINDOWS_SCENARIOS_PASSED=6",
    "A725_APPLICATION_READ_ATTEMPTS_TOTAL=2",
    "A725_NO_POST_CREATE_DACL_CHANGE",
    "A725_ORIGIN_RELAY_DEMONSTRATES_PID_GATE_LIMIT",
    "A725_PID_CHECK_IS_NOT_CRYPTOGRAPHIC_AUTHENTICATION",
    "A725_NO_WFP_CLAUDE_PROXY_WSL_OR_HOST_EXECUTION",
    "A725_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "Fwpm", "Fwpuclnt", "WSAStartup(", "WS2_32",
    "WinHttp", "WinInet", "SetSecurityInfo(", "SetNamedSecurityInfo(",
    "OpenProcess(", "CreateRemoteThread(", "TerminateJobObject(",
    "DuplicateHandle(", "ShellExecute(", "taskkill", "system(",
    "PeekNamedPipe(", "CREATE_BREAKAWAY_FROM_JOB",
    "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
)
CASES = (
    "CREATE_TIME_LOGON_OWNER_RIGHTS_DACL",
    "GENERIC_WRITE_DENIED_BEFORE_CONNECT",
    "SECOND_PIPE_INSTANCE_DENIED",
    "EXPECTED_EXACT_CHILD_ACCEPTED",
    "WRONG_SAME_LOGON_CLIENT_FAIL_CLOSED",
    "CONTROLLED_EXPECTED_RELAY_PID_BLIND_SPOT",
)

def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()

def _block(source: str, start: str, finish: str) -> str:
    begin = source.index(start)
    stop = source.index(finish, begin)
    return source[begin:stop]

def verify_scope(source: str) -> None:
    for marker in REQUIRED:
        if marker not in source:
            raise ValueError("A725_REQUIRED_SCOPE_OR_EVIDENCE_MISSING_" + marker)
    for bad in FORBIDDEN:
        if bad in source:
            raise ValueError("A725_UNREVIEWED_NETWORK_PROCESS_DACL_OR_HANDLE_SITE_" + bad)

    wrong = _block(source, "void CaseWrongSameLogonClientFirst(",
                   "void CaseExpectedPidRelaysRogueOrigin(")
    if ("ReadApplicationAfterPidGate(" in wrong or
            "ReadLocalMessageWithDeadline(" in wrong or "ReadFile(" in wrong):
        raise ValueError("A725_WRONG_DIRECT_CLIENT_APPLICATION_READ_PATH")
    if ("job.Resume(job.expected)" in wrong or
            "gApplicationReadEntries == before" not in wrong):
        raise ValueError("A725_DIRECT_WRONG_CLIENT_FAIL_CLOSED_CHANGED")

    relay = _block(source, "void CaseExpectedPidRelaysRogueOrigin(",
                   "int ChildExpectedRelay(")
    gate = relay.find("visiblePid == expectedPid && visiblePid != originPid")
    if (gate < 0 or
            "ReadApplicationAfterPidGate(" in relay[:gate] or
            "ReadLocalMessageWithDeadline(" in relay[:gate] or
            "ReadFile(" in relay[:gate]):
        raise ValueError("A725_RELAY_PID_GATE_OR_EXIT_ORDER_BROKEN")
    required_relay_order = (
        "const ULONG visiblePid = ConnectedPid(protectedPipe.server.Get())",
        "visiblePid == expectedPid && visiblePid != originPid",
        "gApplicationReadEntries == 1",
        "ReadApplicationAfterPidGate(",
        'accepted == "CNG-A725-ROGUE-ORIGIN"',
        "GetExitCodeProcess(job.wrong.process.Get(), &rogueExit)",
        "GetExitCodeProcess(job.expected.process.Get(), &relayExit)",
        "job.CloseAndConfirm()",
    )
    last = -1
    for token in required_relay_order:
        pos = relay.find(token, last + 1)
        if pos < 0:
            raise ValueError("A725_RELAY_PID_GATE_OR_EXIT_ORDER_BROKEN_" + token)
        last = pos
    child_relay = _block(source, "int ChildExpectedRelay(", "int ChildConnect(")
    for token in (
        "SecuredPipe relay(own, relayName)",
        "AwaitConnect(relay.server.Get())",
        "ReadLocalMessageWithDeadline(",
        "OpenOnlyDisposablePipeClient(target)",
        "WriteFile(outbound.Get(), fromOrigin.data()",
    ):
        if token not in child_relay:
            raise ValueError("A725_REAL_INTERPROCESS_RELAY_FLOW_MISSING_" + token)
    if ("CNG-A725-ROGUE-ORIGIN" in child_relay or
            "ReadApplicationAfterPidGate(" in child_relay):
        raise ValueError("A725_RELAY_CLIENT_CANNOT_MANUFACTURE_SOURCE_PAYLOAD")
    if source.count('"CNG-A725-ROGUE-ORIGIN"') != 2:
        raise ValueError("A725_ROGUE_PAYLOAD_PROVENANCE_CHANGED")

    counts = {
        "CreateProcessW(": 1,
        "TerminateProcess(": 1,
        "CreateNamedPipeW(": 2,
        "CreateFileW(": 2,
        "GetNamedPipeClientProcessId(": 1,
        "ReadApplicationAfterPidGate(": 3,
        "ReadLocalMessageWithDeadline(": 3,
        "ReadFile(": 1,
        "GetSecurityInfo(": 1,
        "GetAce(": 2,
        "GetExitCodeProcess(": 2,
        "ExitProcess(": 2,
        "A725_CASE_PASSED ": 6,
    }
    for symbol, number in counts.items():
        if source.count(symbol) != number:
            raise ValueError("A725_UNREVIEWED_API_SITE_OR_CASE_COUNT_" + symbol)
    for case in CASES:
        if source.count("A725_CASE_PASSED " + case) != 1:
            raise ValueError("A725_CASE_MISSING_OR_DUPLICATED_" + case)
    if source.count("A725_ORIGIN_RELAY_DEMONSTRATES_PID_GATE_LIMIT") != 1:
        raise ValueError("A725_UNSUPPORTED_STRONG_AUTH_CLAIM")

def audit(data: bytes) -> None:
    if digest(data) != SOURCE_SHA256:
        raise ValueError("A725_EXACT_CXX_SHA256_CHANGED")
    verify_scope(data.decode("utf-8"))

def main() -> None:
    audit(SOURCE.read_bytes())
    print("A725_PINNED_CPP_SHA256=" + SOURCE_SHA256)
    print("A725_ONLY_DISPOSABLE_SELF_EXE_CHILDREN_AND_LOCAL_PIPES")
    print("A725_PID_GATE_CANNOT_VERIFY_UPSTREAM_DATA_ORIGIN")
    print("A725_HANDLE_TRANSFER_AND_CRYPTO_AUTH_NOT_TESTED")
    print("A725_PRODUCTION_AUTHORIZED=False")

if __name__ == "__main__":
    main()
