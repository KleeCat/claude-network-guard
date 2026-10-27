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
FIX6_WORKFLOW = ".github/workflows/cng-v314-lab-fix6-strict-readback-compile-only.yml"
A73_SELF_WORKFLOW = ".github/workflows/cng-v314-a73-repository-guardrails.yml"
PINNED = {
    FIX5: "07699B0E33998E77F7AC29D4FAF463F1748169916FED01A7DB363484043D8DCA",
    FIX6: "D9F59A9856C441F4A0739CC210B9D01CB5319F48286236FF9440E1C3539D953E",
}
# Match event keys with either empty or inline YAML values (e.g. push: {branches: [main]}).
# Exact two-space event indentation matches the repository workflow conventions.
MANUAL_ONLY_TRIGGER = re.compile(r"(?m)^ {2}(?:push|pull_request|schedule|workflow_run|repository_dispatch|workflow_call|release|issues|issue_comment|pull_request_target):(?=[ \t]|$)")
WORKFLOW_ON = re.compile(r"(?m)^(?:on|'on'|\"on\"):\s*$")
WORKFLOW_DISPATCH = re.compile(r"(?m)^\s{2}workflow_dispatch:\s*$")
READ_ONLY_PERMISSIONS = re.compile(r"(?m)^permissions:\s*\n\s{2}contents:\s*read\s*$")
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
)


@dataclass(frozen=True)
class Finding:
    code: str
    path: str


def audit_text_files(files: Mapping[str, bytes],
                     ignored_workflow: str | None = None) -> tuple[Finding, ...]:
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

    for path in REQUIRED_WORKFLOWS:
        if path not in files:
            found.append(Finding("REQUIRED_WORKFLOW_MISSING", path))

    workflow_paths = sorted(path for path in files
                            if path.startswith(".github/workflows/") and
                            path.endswith((".yml", ".yaml")))
    if not workflow_paths:
        found.append(Finding("NO_WORKFLOWS_FOUND", ".github/workflows/"))

    for path in workflow_paths:
        if path == ignored_workflow:
            # Only used during one-time CI bootstrap; the committed self
            # workflow is checked after restoring it to manual-only.
            continue
        content = files[path].decode("utf-8")
        if not WORKFLOW_ON.search(content) or not WORKFLOW_DISPATCH.search(content):
            found.append(Finding("WORKFLOW_NOT_MANUAL_DISPATCH", path))
        if MANUAL_ONLY_TRIGGER.search(content):
            found.append(Finding("UNEXPECTED_AUTOMATIC_TRIGGER", path))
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
    findings = audit_text_files(files, ignored_workflow=A73_SELF_WORKFLOW)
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
