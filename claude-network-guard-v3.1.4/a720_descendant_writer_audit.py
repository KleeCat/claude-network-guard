"""A7.20 pin exact standalone WFP-free descendant/handle-inheritance Win32 fixture.

Static source gates do NOT authorize WFP execution, confirm DACL safety, or
prove a production hard deadline. A7.19 original and FIX11 remain unchanged.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import a719_overlapped_pipe_audit as a719

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "a720_descendant_inherited_writer_windows_fixture.cpp"
SOURCE_SHA256 = "4DC12D267A0CF825D31ED3A5E34321E5A3D46B6FD187DF5C4CA05EFDADF89509"
BASE_SHA256 = "8FBEFCEEDB5535FBEEDE8DF3DDCCF533C6B1568BCB7372AC221842BB4610D04F"
NEW_CASES = (
    "DESCENDANT_INHERITED_WRITER_CANCELLED",
    "DESCENDANT_DETACHED_WRITER_NORMAL_EXIT",
)
REQUIRED = (
    "InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes)",
    "UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST",
    "std::array<HANDLE, 2> allowedHandles{}",
    "allowedHandles = {input, writer}",
    "allowedHandles.data(), sizeof(allowedHandles)",
    "DeleteProcThreadAttributeList(list)",
    "EXTENDED_STARTUPINFO_PRESENT",
    "Handle excludedSentinel(CreateEventW(&inherit, TRUE, FALSE, nullptr))",
    "GetHandleInformation(excludedSentinel.Get(), &sentinelFlags)",
    "HANDLE_FLAG_INHERIT",
    "(obs.observeDescendant ?",
    "A720_INHERITABLE_SENTINEL_LEAKED_TO_DIRECT_CHILD",
    "A720_CREATEPROCESS_FAILED_WIN32=",
    "CreatePipe(&stdinRead, &stdinWrite, &inherit, 0)",
    "GetFileType(stdinNull.Get()) == FILE_TYPE_PIPE",
    "stdinWriter.Close(); // no one holds this write end",
    "A720_PRE_CHILD_FAILURE=",
    "A720_NONSTANDARD_ERROR_PATH_CLEANUP_UNCONFIRMED",
    "A720_HANDLE_LIST_SENTINEL_DENIED_BY_CHILD_EXIT_CODE_ZERO",
    "ReadMarkerPid(obs.descendantMarker)",
    "QueryFullProcessImageNameW(obs.descendant.Get(), 0, image, &imageLen)",
    "IsProcessInJob(obs.descendant.Get(), job, &isMember)",
    "WaitForSingleObject(obs.descendant.Get(), 0) == WAIT_TIMEOUT",
    "WaitForSingleObject(obs.descendant.Get(), 5000) == WAIT_OBJECT_0",
    "A720_JOB_DESCENDANT_VERIFIED_ALIVE_THEN_TERMINATED",
    "A720_UNRELATED_CONTROL_PRESERVED_THEN_EXACT_STOP_CONFIRMED",
    "A720_TRUE_DESCENDANT_INHERITED_WRITER_CANCEL_ACKNOWLEDGED",
    "A720_DESCENDANT_DIAGNOSTIC inherited=",
    "A720_DETACHED_DESCENDANT_DOES_NOT_LINGER_PIPE",
    "A720_HELD_DESCENDANT_MUST_RETAIN_PIPE",
    "A720_DETACHED_DESCENDANT_MUST_NOT_HAVE_PIPE",
    "--a720-writer-no-stdout",
    "A720_TEN_WFP_FREE_WINDOWS_CASES_PASSED=10",
    "A720_EXACT_HANDLE_WHITELIST_USED_FOR_ALL_DIRECT_CHILDREN",
    "A720_NOT_A_COMPLETE_WFP_FIX12_OR_HARD_TIMEOUT_PROOF",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "FILE_FLAG_FIRST_PIPE_INSTANCE",
    "FILE_FLAG_OVERLAPPED",
    "kDescendantDeadlineMs = 3500",
    "kOutputCap = 16384",
    "CancelIoEx(pipe, &pending)",
    "ERROR_OPERATION_ABORTED",
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "A719_EIGHT_WFP_FREE_WINDOWS_CASES_PASSED=8",
    "A719_PRODUCTION_AUTHORIZED=False",
)


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest().upper()


def verify_scope(source: str) -> None:
    for required in REQUIRED:
        if required not in source:
            raise ValueError("A720_REQUIRED_SCOPE_MISSING_" + required)
    for forbidden in a719.FORBIDDEN:
        if forbidden == "CreatePipe(":
            continue  # exactly one anonymous stdin EOF pipe, never the stdout pump
        if forbidden in source:
            raise ValueError("A720_FORBIDDEN_API_OR_SCOPE_" + forbidden)
    if source.count("CreatePipe(") != 1:
        raise ValueError("A720_UNEXPECTED_ANONYMOUS_PIPE_SITE")
    if source.count("CreateProcessW(") != 3:
        raise ValueError("A720_UNEXPECTED_SELF_PROCESS_LAUNCH_SITE")
    if source.count("DuplicateHandle(") != 1:
        raise ValueError("A720_UNEXPECTED_DUPLICATE_HANDLE_SITE")
    if source.count("UpdateProcThreadAttribute(") != 1:
        raise ValueError("A720_WHITELIST_NOT_UNIQUE")
    if source.count("ObserveExactDescendantBeforeClose(job.Get(), child.Get(), obs)") != 3:
        raise ValueError("A720_INCOMPLETE_NORMAL_OR_EXCEPTION_OBSERVATION")
    if source.count("VerifyDescendantExitAfterClose(obs)") != 3:
        raise ValueError("A720_INCOMPLETE_POST_JOB_CLOSE_OBSERVATION")
    for name in a719.EXPECTED_CASES + NEW_CASES:
        if source.count('"' + name + '"') != 1:
            raise ValueError("A720_MISSING_OR_DUPLICATE_SCENARIO_" + name)
    if source.count('DescendantWriterCase(true);') != 1 or \
            source.count('DescendantWriterCase(false);') != 1:
        raise ValueError("A720_INHERITED_VS_DETACHED_AB_TEST_MISSING")
    if source.count("A720_JOB_DESCENDANT_VERIFIED_ALIVE_THEN_TERMINATED") != 1:
        raise ValueError("A720_DESCENDANT_OBSERVATION_INCOMPLETE")
    if source.count("A720_UNRELATED_CONTROL_PRESERVED_THEN_EXACT_STOP_CONFIRMED") != 1:
        raise ValueError("A720_CONTROL_OBSERVATION_INCOMPLETE")
    if source.count("UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST") != 1 or \
            source.count("EXTENDED_STARTUPINFO_PRESENT") != 1:
        raise ValueError("A720_WHITELIST_CALL_CHAIN_MISSING")
    if source.count("ReadWithDeadline(") != 2:
        raise ValueError("A720_PIPE_READ_CALL_SITE_EXPANDED")
    if source.count("A719_CANCELIOEX_OPERATION_ABORTED_CONFIRMED") != 1:
        raise ValueError("A720_PRIOR_CANCEL_PROOF_REMOVED")
    if source.count("A720_UNRELATED_CONTROL_CREATION_FAILED") != 1:
        raise ValueError("A720_CONTROL_SPAWN_GUARD_MISSING")


def audit(base: bytes, candidate: bytes) -> None:
    if digest(base) != BASE_SHA256:
        raise ValueError("A720_BASE_A719_SOURCE_HASH_MISMATCH")
    if digest(candidate) != SOURCE_SHA256:
        raise ValueError("A720_CANDIDATE_SOURCE_HASH_MISMATCH")
    verify_scope(candidate.decode("utf-8"))


def main() -> None:
    audit(a719.SOURCE.read_bytes(), SOURCE.read_bytes())
    print("A720_REVIEWED_A719_BASE_SHA256=" + BASE_SHA256)
    print("A720_PINNED_WFP_FREE_CANDIDATE_SHA256=" + SOURCE_SHA256)
    print("A720_TRUE_DESCENDANT_AND_HANDLE_LIST_CODE_AUDITED")
    print("A720_DEFAULT_PIPE_DACL_NOT_HARDENED")
    print("A720_REAL_WINDOWS_RUNTIME_EVIDENCE_SEPARATE")
    print("A720_PRODUCTION_AUTHORIZED=False")


if __name__ == "__main__":
    main()
