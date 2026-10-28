"""A7.19 independently pinned WFP-free Windows named-pipe cancellation fixture.

Static inspection is a safety preflight, not proof of a runtime upper bound.
Only the separate one-shot Windows CI executes this disposable EXE.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "a719_overlapped_named_pipe_windows_fixture.cpp"
SOURCE_SHA256 = "8FBEFCEEDB5535FBEEDE8DF3DDCCF533C6B1568BCB7372AC221842BB4610D04F"
REQUIRED = (
    "BCryptGenRandom(nullptr, secret.data()",
    "BCRYPT_USE_SYSTEM_PREFERRED_RNG",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "FILE_FLAG_FIRST_PIPE_INSTANCE",
    "duplicateError == ERROR_ACCESS_DENIED || duplicateError == ERROR_PIPE_BUSY",
    "A719_SECOND_SERVER_DENIAL_ERROR=",
    "FILE_FLAG_OVERLAPPED",
    "PIPE_ACCESS_INBOUND",
    "ConnectNamedPipe(server.Get(), &connect)",
    "GetOverlappedResult(server.Get(), &connect",
    "CreateFileW(name.c_str(), GENERIC_WRITE",
    "GetHandleInformation(server.Get(), &flags)",
    "HANDLE_FLAG_INHERIT",
    "ReadFile(pipe, buffer.data()",
    "GetOverlappedResult(pipe, &pending",
    "CancelIoEx(pipe, &pending)",
    "ERROR_OPERATION_ABORTED",
    "A719_CANCELIOEX_OPERATION_ABORTED_CONFIRMED",
    "ExitProcess(74)",
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "AssignProcessToJobObject(job.Get(), child.Get())",
    "CREATE_SUSPENDED | CREATE_NO_WINDOW",
    "ResumeThread(thread.Get())",
    "GetTickCount64()",
    "kShortDeadlineMs = 1500",
    "kOutputCap = 16384",
    "A719_EIGHT_WFP_FREE_WINDOWS_CASES_PASSED=8",
    "A719_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "#include <fwpmu.h>", "Fwpm", "Fwpuclnt", "#include <winsock",
    "WSAStartup(", "WinHttp", "WinInet", "CreateRemoteThread(",
    "TerminateJobObject(", "CreatePipe(", "PeekNamedPipe(",
    "ShellExecute(", "PowerShell", "taskkill", "system(",
    "CREATE_BREAKAWAY_FROM_JOB", "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
)
EXPECTED_CASES = (
    "NORMAL_OUTPUT", "BURST_PIPE_BACKPRESSURE", "EXACT_OUTPUT_CAP",
    "NONZERO_EXIT", "ASYNC_PENDING_THEN_DATA", "OUTPUT_CAP_EXCEEDED",
    "HUNG_CHILD_PENDING_READ_CANCELED",
    "CHILD_EXITED_PARENT_HELD_WRITER_CANCELED",
)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def verify_scope(text: str) -> None:
    for marker in REQUIRED:
        if marker not in text:
            raise ValueError("A719_REQUIRED_SCOPE_MISSING_" + marker)
    for forbidden in FORBIDDEN:
        if forbidden in text:
            raise ValueError("A719_FORBIDDEN_API_OR_SCOPE_" + forbidden)
    if text.count("CreateProcessW(self.c_str(), editable.data()") != 1:
        raise ValueError("A719_UNEXPECTED_PROCESS_LAUNCH_SITE")
    if text.count("CreateNamedPipeW(name.c_str()") != 2:
        raise ValueError("A719_SERVER_OR_COLLISION_CHECK_CHANGED")
    if text.count("DuplicateHandle(GetCurrentProcess()") != 1:
        raise ValueError("A719_UNREVIEWED_HANDLE_DUPLICATION")
    if text.count("A719_CASE_PASSED ") != 1:
        raise ValueError("A719_CASE_MARKER_NOT_UNIQUE")
    for case in EXPECTED_CASES:
        if text.count('"' + case + '"') != 1:
            raise ValueError("A719_CASE_DUPLICATED_OR_MISSING_" + case)
    if "ReadFile(pipe, buffer.data()" not in text or \
            "WaitForSingleObject(event.Get(), Remaining(began, limit))" not in text:
        raise ValueError("A719_BOUNDED_OVERLAPPED_READ_MISSING")
    if text.count("CancelIoEx(pipe, &pending)") != 2 or \
            text.count("WaitForSingleObject(event.Get(), kCancelSettleMs)") != 2:
        raise ValueError("A719_REQUIRED_SCOPE_MISSING_EXACT_CANCEL_AND_SETTLE_SITE")
    if "BOOL inJob = FALSE;" not in text:
        raise ValueError("A719_JOB_MEMBERSHIP_NOT_OBSERVED")
    if text.count("std::cout << \"A719_CANCELIOEX_OPERATION_ABORTED_CONFIRMED") != 1:
        raise ValueError("A719_CANCEL_REPORTING_CHANGED")


def audit(source: bytes) -> None:
    if digest(source) != SOURCE_SHA256:
        raise ValueError("A719_PINNED_WINDOWS_FIXTURE_SHA256_CHANGED")
    verify_scope(source.decode("utf-8"))


def main() -> None:
    audit(SOURCE.read_bytes())
    print("A719_PINNED_WINDOWS_FIXTURE_SHA256=" + SOURCE_SHA256)
    print("A719_WFP_FREE_SOURCE_AND_SCOPE_REVIEWED")
    print("A719_RUNTIME_REQUIRES_REAL_WINDOWS_CI")
    print("A719_CANCELLATION_REQUEST_NOT_COMPLETION_UNTIL_EVENT_AND_RESULT")
    print("A719_NOT_PRODUCTION_HARD_DEADLINE_PROOF")
    print("A719_PRODUCTION_AUTHORIZED=False")


if __name__ == "__main__":
    main()
