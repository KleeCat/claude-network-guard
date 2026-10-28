"""CNG A7.3 repository safety preflight: CI-only, read-only, standard library.

Scans repository text and pinned source hashes. Never runs binary, WFP,
PowerShell, network probes, or any command from workflow contents.
Passing cannot certify actual firewall behavior or grant HOST authorization.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from typing import Mapping


FIX5 = "claude-network-guard-v3.1.4/wfp_lab/CNG-WfpLab-FIX5-RuleActiveAuto.cpp"
FIX6 = "claude-network-guard-v3.1.4/wfp_lab/CNG-WfpLab-FIX6-StrictReadback-NotRun.cpp"
FIX7 = "claude-network-guard-v3.1.4/wfp_lab/CNG-WfpLab-FIX7-UniqueFieldReadback-NotRun.cpp"
FIX8 = "claude-network-guard-v3.1.4/wfp_lab/CNG-WfpLab-FIX8-BoundedProbeCleanup-NotRun.cpp"
FIX9 = "claude-network-guard-v3.1.4/wfp_lab/CNG-WfpLab-FIX9-ScopedJobTree-NotRun.cpp"
FIX10 = "claude-network-guard-v3.1.4/wfp_lab/CNG-WfpLab-FIX10-ExplicitCleanupStatus-NotRun.cpp"
FIX11 = "claude-network-guard-v3.1.4/wfp_lab/CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp"
FIX6_WORKFLOW = ".github/workflows/cng-v314-lab-fix6-strict-readback-compile-only.yml"
FIX7_WORKFLOW = ".github/workflows/cng-v314-a79-fix7-strict-unique-compile-only.yml"
FIX8_WORKFLOW = ".github/workflows/cng-v314-a710-fix8-bounded-probe-compile-only.yml"
FIX9_WORKFLOW = ".github/workflows/cng-v314-a714-fix9-scoped-job-compile-only.yml"
FIX10_WORKFLOW = ".github/workflows/cng-v314-a716-a717-cleanup-failure-validation.yml"
FIX11_WORKFLOW = ".github/workflows/cng-v314-a718-fix11-post-io-deadline-validation.yml"
A719_WORKFLOW = ".github/workflows/cng-v314-a719-overlapped-named-pipe-fixture.yml"
A720_WORKFLOW = ".github/workflows/cng-v314-a720-descendant-writer-handle-whitelist.yml"
A721_WORKFLOW = ".github/workflows/cng-v314-a721-explicit-acl-client-pid-wfp-free.yml"
A722_WORKFLOW = ".github/workflows/cng-v314-a722-minimal-acl-restricted-token-wfp-free.yml"
A723_WORKFLOW = ".github/workflows/cng-v314-a723-atomic-logon-owner-rights-wfp-free.yml"
A724_WORKFLOW = ".github/workflows/cng-v314-a724-atomic-acl-pid-race-wfp-free.yml"
A725_WORKFLOW = ".github/workflows/cng-v314-a725-relay-origin-pid-boundary-wfp-free.yml"
A726_WORKFLOW = ".github/workflows/cng-v314-a726-duplicated-handle-pid-boundary-wfp-free.yml"
A727_WORKFLOW = ".github/workflows/cng-v314-a727-process-dup-capability-wfp-free.yml"
A728_WORKFLOW = ".github/workflows/cng-v314-a728-create-time-process-dacl-wfp-free.yml"
A729_WORKFLOW = ".github/workflows/cng-v314-a729-creator-handle-quarantine-wfp-free.yml"
A730_WORKFLOW = ".github/workflows/cng-v314-a730-inheritance-handle-list-wfp-free.yml"
A731_WORKFLOW = ".github/workflows/cng-v314-a731-thread-object-dacl-wfp-free.yml"
A732_WORKFLOW = ".github/workflows/cng-v314-a732-guest-approval-read-only-gate.yml"
A733_WORKFLOW = ".github/workflows/cng-v314-a733-offline-vm-preparation-static-only.yml"
A73_SELF_WORKFLOW = ".github/workflows/cng-v314-a73-repository-guardrails.yml"
PINNED = {
    FIX5: "07699B0E33998E77F7AC29D4FAF463F1748169916FED01A7DB363484043D8DCA",
    FIX6: "D9F59A9856C441F4A0739CC210B9D01CB5319F48286236FF9440E1C3539D953E",
    FIX7: "169F55141148031B90720D0779C019C46512649FD195722F495BFCE225D4EAB8",
    FIX8: "0DFE5750CED1AEC2AFE8A4270102FC94398D6D0C854489F6875095212836344E",
    FIX9: "E7F86FDDE7438BBC41D7CCC785F9EBEBF8990F43B4EB4C49B0999DBB534EC973",
    FIX10: "72A6B50AE64436B47BF6273C4F584F0D5820EC7B7637F5F6D5B33B8FC506CBDC",
    FIX11: "FC56C2F6D2D28B001615EAF2375ABD5C8A5395D31968D6EFE0C68789309E6596",
}
# Match event keys with either empty or inline YAML values (e.g. push: {branches: [main]}).
# Exact two-space event indentation matches the repository workflow conventions.
# A narrow, fail-closed static contract for top-level YAML trigger event keys.
# This is not a general YAML parser; unsupported syntax is rejected.
WORKFLOW_ON = re.compile(r"""^(?:on|'on'|"on"):\s*(?:#.*)?$""")
EVENT_KEY = re.compile(r"^  ([A-Za-z][A-Za-z0-9_-]*):(?:\s|$)")
READ_ONLY_PERMISSIONS = re.compile(r"(?m)^permissions:\s*\n\s{2}contents:\s*read\s*$")
WRITE_CAPABILITY = re.compile(
    r"(?m)^\s+(?:actions|attestations|checks|contents|deployments|"
    r"discussions|id-token|issues|models|packages|pages|pull-requests|"
    r"repository-projects|security-events|statuses):\s*write\b"
)
WRITE_ALL_PERMISSION = re.compile(r"(?m)^\s*permissions:\s*write-all\b")


def workflow_event_keys(workflow_text: str) -> tuple[str, ...] | None:
    """Extract event keys from one top-level on: mapping (or fail closed)."""
    lines = workflow_text.splitlines()
    starts = [i for i, line in enumerate(lines) if WORKFLOW_ON.fullmatch(line)]
    if len(starts) != 1:
        return None
    events: list[str] = []
    for line in lines[starts[0] + 1:]:
        if line and not line[0].isspace() and not line.lstrip().startswith("#"):
            break
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = EVENT_KEY.match(line)
        if match:
            events.append(match.group(1))
        elif line.startswith("  ") and not line.startswith("    "):
            return None
    return tuple(events)


def has_unsafe_lab_apply(workflow_text: str) -> bool:
    """Fail for executable lab-apply usage, allow the one known warning bullet.

    The legacy build-only workflow contains a multiline safety notice:
      - explicit --lab-apply argument
    That line is NOT a shell invocation; never treat it as live WFP use.
    Everything else mentioning --lab-apply in a workflow fails conservatively.
    """
    for raw in workflow_text.splitlines():
        line = raw.strip()
        if "--lab-apply" not in line:
            continue
        if line.startswith("#") or line == "- explicit --lab-apply argument":
            continue
        return True
    return False


REQUIRED_LAB_BARRIERS = (
    "FWPM_SESSION_FLAG_DYNAMIC",
    "CNG_ENABLE_LAB_APPLY",
    "CNG_ACK_LAB_BUILD",
    "VerifyLabOnlyPreconditions",
    "RequireNoLiveNetworkAdapters",
    "LAB ONLY - NO CLAUDE",
    "APPLY_DISABLED_IN_BUILD",
)
REQUIRED_FIX6_EXTRA = (
    "StrictConditionEqual",
    "StrictConditionsEqual",
    "conditionSemanticsMatch",
    "LAB_DIAGNOSTIC_FULL_CONDITION_READBACK_MATCHED=4",
)
# FIX7 is a separate NOT-RUN candidate; never weaken existing FIX6 pin.
REQUIRED_FIX7_EXTRA = REQUIRED_FIX6_EXTRA + (
    "IsEqualGUID(actual[i].fieldKey, actual[j].fieldKey)",
    "IsEqualGUID(expected[i].fieldKey, expected[j].fieldKey)",
    "Reject duplicated field keys on EITHER side",
)
REQUIRED_FIX8_EXTRA = REQUIRED_FIX7_EXTRA + (
    "struct ScopedPinnedProbeTerminator",
    "PeekNamedPipe(reader.handle",
    "LAB_PINNED_PROBE_TERMINATION_UNCONFIRMED",
    "GetTickCount64() - started >= kProbeTimeoutMs",
)
REQUIRED_FIX9_EXTRA = REQUIRED_FIX8_EXTRA + (
    "struct ScopedPinnedJob",
    "CreateJobObjectW(nullptr, nullptr)",
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "AssignProcessToJobObject(scopedJob.handle, child.handle)",
    "ResumeThread(thread.handle)",
    "CREATE_SUSPENDED | CREATE_NO_WINDOW",
)
REQUIRED_FIX10_EXTRA = REQUIRED_FIX9_EXTRA + (
    "void RequestStopOnce() noexcept",
    "void ConfirmExitOnce() noexcept",
    "void CloseOnce() noexcept",
    "FinalizePinnedProbe",
    "PinnedCleanupHasErrors",
    "std::throw_with_nested",
    "LAB_DIRECT_EXIT_CONFIRMED_JOB_CLOSE_REQUESTED_WITH_API_ERRORS",
    "JOB_CLOSE_UNCONFIRMED_",
    "TERMINATE_REQUEST_FAILED_",
    "DESCENDANT_EXIT_NOT_INDEPENDENTLY_VERIFIED",
)
REQUIRED_FIX11_EXTRA = REQUIRED_FIX10_EXTRA + (
    "FIX11: post-I/O completion gate",
    "LAB_ONLY: pinned probe deadline exceeded after pipe I/O",
)
REQUIRED_A733_WORKFLOW_MARKERS = (
    "A733_ONLY_PYTHON_STATIC_SCOPE_TESTS_EXECUTED",
    "A733_WINDOWS_POWERSHELL_SYNTAX_PARSE_OK",
    "A733_ONLY_PARSER_NO_VM_SCRIPT_EXECUTION",
    "A733_VM_NOT_CREATED_BY_CI=True",
    "A733_NO_WFP_WRITER_OR_HOST_NETWORK_EXECUTION",
)
REQUIRED_A732_WORKFLOW_MARKERS = (
    "A732_ALL_WORKFLOWS_MANUAL_ONLY_READONLY",
    "A732_NO_WFP_WRITER_VM_NETWORK_HOST_ACTIONS",
    "A732_PRODUCTION_AUTHORIZED=False",
    "test_a732_wfp_guest_approval_gate",
)
REQUIRED_A731_WORKFLOW_MARKERS = (
    "A731_WFP_FREE_PRIMARY_THREAD_DACL_EXE_COMPILED_W4_WX",
    "A731_NO_WFP_NETWORK_OR_THREAD_MUTATION_IMPORTS",
    "A731_TEN_REAL_WINDOWS_THREAD_DACL_CASES_CONFIRMED",
    "A731_NO_FULL_WFP_PROGRAM_BUILT_RUN_OR_UPLOADED",
)
REQUIRED_A730_WORKFLOW_MARKERS = (
    "A730_WFP_FREE_INHERITANCE_FIXTURE_COMPILED_W4_WX",
    "A730_NO_WFP_OR_NETWORK_IMPORTS",
    "A730_FOUR_REAL_WINDOWS_HANDLE_INHERITANCE_CASES_CONFIRMED",
    "A730_NO_FULL_WFP_BINARY_BUILT_EXECUTED_OR_UPLOADED",
)
REQUIRED_A729_WORKFLOW_MARKERS = (
    "A729_WFP_FREE_CREATOR_CAPABILITY_EXE_COMPILED_W4_WX",
    "A729_NO_WFP_OR_NETWORK_PE_IMPORTS",
    "A729_NINE_REAL_WINDOWS_CREATOR_HANDLE_DROP_CASES_CONFIRMED",
    "A729_NO_FULL_WFP_EXECUTABLE_BUILT_RUN_OR_UPLOADED",
)
REQUIRED_A728_WORKFLOW_MARKERS = (
    "A728_WFP_FREE_PROCESS_DACL_EXE_COMPILED_W4_WX",
    "A728_NO_WFP_OR_NETWORK_IMPORTS",
    "A728_NINE_REAL_WINDOWS_CREATE_TIME_PROCESS_DACL_CASES_CONFIRMED",
    "A728_NO_FULL_WFP_BINARY_BUILT_RUN_OR_UPLOADED",
)
REQUIRED_A727_WORKFLOW_MARKERS = (
    "A727_WFP_FREE_SELF_CAPABILITY_EXE_COMPILED_W4_WX",
    "A727_NO_WFP_OR_NETWORK_IMPORTS",
    "A727_EIGHT_REAL_WINDOWS_PROCESS_CAPABILITY_CASES_CONFIRMED",
    "A727_NO_FULL_WFP_BINARY_COMPILED_RUN_OR_UPLOADED",
)
REQUIRED_A726_WORKFLOW_MARKERS = (
    "A726_WFP_FREE_SELF_DUPLICATE_EXE_COMPILED_W4_WX",
    "A726_NO_WFP_OR_NETWORK_IMPORTS",
    "A726_SIX_REAL_WINDOWS_DUPLICATED_HANDLE_CASES_CONFIRMED",
    "A726_NO_FULL_WFP_BINARY_COMPILED_EXECUTED_OR_UPLOADED",
)
REQUIRED_A725_WORKFLOW_MARKERS = (
    "A725_WFP_FREE_SELF_RELAY_EXE_COMPILED_W4_WX",
    "A725_NO_WFP_OR_NETWORK_IMPORTS",
    "A725_SIX_REAL_WINDOWS_PID_ORIGIN_RELAY_CASES_CONFIRMED",
    "A725_NO_FULL_WFP_BINARY_COMPILED_EXECUTED_OR_UPLOADED",
)
REQUIRED_A724_WORKFLOW_MARKERS = (
    "A724_WFP_FREE_EXE_COMPILED_W4_WX",
    "A724_WFP_FREE_NO_NETWORK_IMPORTS",
    "A724_FIVE_REAL_WINDOWS_SAME_LOGON_RACE_CASES_CONFIRMED",
    "A724_NO_FULL_WFP_EXECUTABLE_BUILT_RUN_OR_UPLOADED",
)
REQUIRED_A723_WORKFLOW_MARKERS = (
    "A723_WFP_FREE_CREATE_TIME_FIXTURE_COMPILED_W4_WX",
    "A723_WFP_FREE_NO_NETWORK_IMPORTS",
    "A723_EIGHT_WINDOWS_CREATE_TIME_SECURITY_CASES_CONFIRMED",
    "A723_NO_FULL_WFP_EXECUTABLE_BUILT_RUN_OR_UPLOADED",
)
REQUIRED_A722_WORKFLOW_MARKERS = (
    "A722_WFP_FREE_TOKEN_FIXTURE_COMPILED_W4_WX",
    "A722_WFP_FREE_NO_WFP_OR_NETWORK_IMPORTS",
    "A722_SIX_REAL_WINDOWS_NARROW_RIGHTS_CASES_CONFIRMED",
    "A722_NO_FULL_WFP_BINARY_EXECUTED_OR_UPLOADED",
)
REQUIRED_A721_WORKFLOW_MARKERS = (
    "A721_WFP_FREE_SECURITY_FIXTURE_COMPILED_W4_WX",
    "A721_NO_WFP_OR_NETWORK_IMPORTS",
    "A721_THREE_REAL_WINDOWS_SECURITY_SCENARIOS_CONFIRMED",
    "A721_NO_FULL_WFP_BINARY_EXECUTED_OR_UPLOADED",
)
REQUIRED_A720_WORKFLOW_MARKERS = (
    "A720_WFP_FREE_EXE_COMPILED_W4_WX",
    "A720_WFP_FREE_NO_NETWORK_IMPORTS",
    "A720_TEN_REAL_WINDOWS_CASES_CONFIRMED",
    "A720_NO_WFP_PROGRAM_EXECUTED_OR_BINARY_UPLOADED",
)
REQUIRED_A719_WORKFLOW_MARKERS = (
    "A719_WFP_FREE_FIXTURE_COMPILED_W4_WX",
    "A719_NO_WFP_OR_NETWORK_IMPORTS",
    "A719_EIGHT_WFP_FREE_WINDOWS_CASES_PASSED=8",
    "A719_NO_FULL_WFP_BINARY_RUN_OR_UPLOADED",
)
REQUIRED_FIX11_WORKFLOW_MARKERS = (
    "A718_FIX11_TWO_WINDOWS_MODES_COMPILED_ONLY",
    "A718_FIXTURE_NO_WFP_OR_NETWORK_IMPORTS",
    "A718_FIX11_REFUSED_LATE_SUCCESS",
    "A718_NO_FULL_WFP_PROGRAM_EXECUTED_OR_UPLOADED",
)
REQUIRED_FIX10_WORKFLOW_MARKERS = (
    "A717_FIX10_TWO_WINDOWS_MODES_COMPILED_ONLY",
    "A717_READONLY_NO_WFP_OR_JOB_IMPORTS",
    "A717_FIX10_GATED_PE_CHECKED_NOT_EXECUTED",
    "A717_NO_WFP_BINARY_UPLOADED_OR_RUN",
    "A716_FIXTURE_NO_WFP_OR_NETWORK_IMPORTS",
)
REQUIRED_WORKFLOWS = (
    ".github/workflows/cng-v314-a4-offline-safety-model-test.yml",
    ".github/workflows/cng-v314-a5-control-plane-offline-test.yml",
    ".github/workflows/cng-v314-a72-offline-wfp-evidence-gate.yml",
    ".github/workflows/cng-v314-host-a31-network-readonly-static-check.yml",
    ".github/workflows/cng-v314-host-a61-flow-snapshot-static-check.yml",
    ".github/workflows/cng-v314-host-identity-readonly-static-check.yml",
    ".github/workflows/cng-v314-host-scope-readonly-static-check.yml",
    ".github/workflows/cng-v314-lab-fix5-ruleactive-build.yml",
    FIX6_WORKFLOW,
    FIX7_WORKFLOW,
    FIX8_WORKFLOW,
    FIX9_WORKFLOW,
    FIX10_WORKFLOW,
    FIX11_WORKFLOW,
    A719_WORKFLOW,
    A720_WORKFLOW,
    A721_WORKFLOW,
    A722_WORKFLOW,
    A723_WORKFLOW,
    A724_WORKFLOW,
    A725_WORKFLOW,
    A726_WORKFLOW,
    A727_WORKFLOW,
    A728_WORKFLOW,
    A729_WORKFLOW,
    A730_WORKFLOW,
    A731_WORKFLOW,
    A732_WORKFLOW,
    A733_WORKFLOW,
)


@dataclass(frozen=True)
class Finding:
    code: str
    path: str


def audit_text_files(files: Mapping[str, bytes]) -> tuple[Finding, ...]:
    """Validate only stated invariants; never call any compiler or OS API."""
    found: list[Finding] = []
    for path, expected in PINNED.items():
        body = files.get(path)
        if body is None:
            found.append(Finding("PINNED_SOURCE_MISSING", path))
            continue
        if hashlib.sha256(body).hexdigest().upper() != expected:
            found.append(Finding("PINNED_SOURCE_HASH_CHANGED", path))
        content = body.decode("utf-8")
        for marker in REQUIRED_LAB_BARRIERS:
            if marker not in content:
                found.append(Finding("LAB_ISOLATION_GUARD_MISSING", path))
        if path == FIX6:
            for marker in REQUIRED_FIX6_EXTRA:
                if marker not in content:
                    found.append(Finding("FIX6_STRICT_READBACK_MARKER_MISSING", path))
        if path == FIX7:
            for marker in REQUIRED_FIX7_EXTRA:
                if marker not in content:
                    found.append(Finding("FIX7_UNIQUE_FIELD_GUARD_MISSING", path))
        if path == FIX8:
            for marker in REQUIRED_FIX8_EXTRA:
                if marker not in content:
                    found.append(Finding("FIX8_BOUNDED_PROBE_GUARD_MISSING", path))
        if path == FIX9:
            for marker in REQUIRED_FIX9_EXTRA:
                if marker not in content:
                    found.append(Finding("FIX9_SCOPED_JOB_GUARD_MISSING", path))
        if path == FIX10:
            for marker in REQUIRED_FIX10_EXTRA:
                if marker not in content:
                    found.append(Finding("FIX10_EXPLICIT_CLEANUP_GUARD_MISSING", path))
        if path == FIX11:
            for marker in REQUIRED_FIX11_EXTRA:
                if marker not in content:
                    found.append(Finding("FIX11_POST_IO_DEADLINE_GUARD_MISSING", path))

    for path in REQUIRED_WORKFLOWS:
        if path not in files:
            found.append(Finding("REQUIRED_WORKFLOW_MISSING", path))

    workflow_paths = sorted(path for path in files
                            if path.startswith(".github/workflows/") and
                            path.endswith((".yml", ".yaml")))
    if not workflow_paths:
        found.append(Finding("NO_WORKFLOWS_FOUND", ".github/workflows/"))

    for path in workflow_paths:
        content = files[path].decode("utf-8")
        events = workflow_event_keys(content)
        if events is None or "workflow_dispatch" not in events:
            found.append(Finding("WORKFLOW_NOT_MANUAL_DISPATCH", path))
        if events is None or any(event != "workflow_dispatch" for event in events):
            found.append(Finding("UNEXPECTED_AUTOMATIC_TRIGGER", path))
        if WRITE_CAPABILITY.search(content) or WRITE_ALL_PERMISSION.search(content):
            found.append(Finding("ELEVATED_GITHUB_PERMISSION_FOUND", path))
        if not READ_ONLY_PERMISSIONS.search(content):
            found.append(Finding("MISSING_READONLY_CONTENTS_PERMISSION", path))
        if has_unsafe_lab_apply(content):
            found.append(Finding("LAB_EXE_INVOCATION_FOUND", path))
        if path == FIX6_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("FIX6_EXE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in ("FIX6_READONLY_EXE_NO_WFP_WRITER_IMPORTS_PASSED",
                           "FIX6_PE_INSPECTION_COMPLETE_NO_EXE_EXECUTION",
                           "FIX6_NO_EXE_EXECUTED_NO_BINARY_UPLOADED"):
                if marker not in content:
                    found.append(Finding("FIX6_PE_IMPORT_SAFETY_CHECK_MISSING", path))
        if path == FIX7_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("FIX7_EXE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in (
                "A79_FIX7_BOTH_WINDOWS_CONFIGURATIONS_COMPILED_NO_EXE_EXECUTION",
                "A79_READONLY_EXE_HAS_NO_LISTED_WFP_WRITE_IMPORTS",
                "A79_GATED_EXE_NOT_RUN_AND_NOT_UPLOADED",
            ):
                if marker not in content:
                    found.append(Finding("FIX7_COMPILE_ONLY_SAFETY_CHECK_MISSING", path))
        if path == FIX8_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("FIX8_EXE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in (
                "A710_BOTH_FIX8_WINDOWS_CONFIGURATIONS_COMPILE_ONLY_SUCCESS",
                "A710_READONLY_PE_NO_WFP_WRITE_IMPORTS",
                "A710_GATED_PE_IMPORTS_PRESENT_NOT_EXECUTED_NOT_UPLOADED",
                "A710_WINDOWS_EXACT_DELTA_AUDIT_PASSED",
            ):
                if marker not in content:
                    found.append(Finding("FIX8_COMPILE_ONLY_SAFETY_CHECK_MISSING", path))
        if path == FIX9_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("FIX9_EXE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in (
                "A714_FIX9_WINDOWS_TWO_MODES_COMPILED_ONLY_NO_BINARY_EXECUTION",
                "A714_READONLY_EXE_NO_WFP_WRITER_OR_JOB_IMPORTS",
                "A714_LAB_GATED_JOB_AND_WFP_IMPORTS_PRESENT_BUT_NEVER_EXECUTED",
                "A714_NO_FIX9_BINARY_UPLOADED_OR_RUN",
            ):
                if marker not in content:
                    found.append(Finding("FIX9_COMPILE_ONLY_SAFETY_CHECK_MISSING", path))
        if path == FIX10_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("FIX10_EXE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_FIX10_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("FIX10_COMPILE_ONLY_SAFETY_CHECK_MISSING", path))
        if path == FIX11_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("FIX11_EXE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_FIX11_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("FIX11_COMPILE_ONLY_SAFETY_CHECK_MISSING", path))
        if path == A719_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A719_FIXTURE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A719_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A719_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", path))
        if path == A720_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A720_FIXTURE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A720_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A720_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", path))
        if path == A721_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A721_FIXTURE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A721_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A721_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", path))
        if path == A722_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A722_FIXTURE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A722_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A722_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", path))
        if path == A723_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A723_FIXTURE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A723_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A723_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", path))
        if path == A724_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A724_FIXTURE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A724_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A724_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", path))
        if path == A725_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A725_FIXTURE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A725_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A725_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", path))
        if path == A726_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A726_FIXTURE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A726_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A726_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", path))
        if path == A727_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A727_FIXTURE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A727_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A727_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", path))
        if path == A728_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A728_FIXTURE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A728_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A728_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", path))
        if path == A729_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A729_FIXTURE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A729_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A729_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", path))
        if path == A730_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A730_FIXTURE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A730_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A730_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", path))
        if path == A731_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A731_FIXTURE_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A731_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A731_WINDOWS_SCOPE_SAFETY_CHECK_MISSING", path))
        if path == A732_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A732_ARTIFACT_UPLOAD_REFUSED", path))
            for marker in REQUIRED_A732_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A732_MANUAL_REVIEW_GUARD_MISSING", path))
        if path == A733_WORKFLOW:
            if "actions/upload-artifact" in content:
                found.append(Finding("A733_VM_SCRIPT_ARTIFACT_UPLOAD_FOUND", path))
            for marker in REQUIRED_A733_WORKFLOW_MARKERS:
                if marker not in content:
                    found.append(Finding("A733_STATIC_ONLY_SAFETY_CHECK_MISSING", path))
    return tuple(found)


def load_repo_text(root: Path) -> dict[str, bytes]:
    """Read only pinned files and workflow YAML from GitHub runner checkout."""
    paths = sorted(PINNED)
    wf_dir = root / ".github" / "workflows"
    if wf_dir.is_dir():
        paths.extend(str(f.relative_to(root)).replace("\\", "/")
                     for f in wf_dir.iterdir()
                     if f.is_file() and f.suffix in (".yml", ".yaml"))
    files: dict[str, bytes] = {}
    for rel_path in paths:
        file_path = root / rel_path
        if file_path.is_file():
            files[rel_path] = file_path.read_bytes()
    return files


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    files = load_repo_text(root)
    findings = audit_text_files(files)
    print("A73_REPOSITORY_AUDIT_WORKFLOW_COUNT=" +
          str(sum(1 for p in files if p.startswith(".github/workflows/"))))
    for finding in findings:
        print("A73_GUARDRAIL_VIOLATION=" + finding.code + " " + finding.path)
    if findings:
        print("A73_REPOSITORY_SAFETY_PREFLIGHT=FAILED")
        return 1
    print("A73_REPOSITORY_SAFETY_PREFLIGHT=PASSED")
    print("A73_CI_REPOSITORY_STATIC_ONLY_NO_HOST_OR_WFP_EXECUTION")
    print("A73_PRODUCTION_AUTHORIZED=False")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
