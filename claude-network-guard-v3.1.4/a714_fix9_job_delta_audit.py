"""A7.14 FIX9 NOT-RUN candidate exact delta verifier against SHA-pinned FIX8.

No Windows SDK, WFP, subprocess or HOST operations. The audit grants no
permission to execute Lab-gated or read-only Windows EXEs.
"""
from __future__ import annotations
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASE = ROOT / "wfp_lab" / "CNG-WfpLab-FIX8-BoundedProbeCleanup-NotRun.cpp"
NEW = ROOT / "wfp_lab" / "CNG-WfpLab-FIX9-ScopedJobTree-NotRun.cpp"
PINNED_FIX8 = "0DFE5750CED1AEC2AFE8A4270102FC94398D6D0C854489F6875095212836344E"
JOB_START = "// FIX9: a dedicated, unnamed, non-inheritable Job"
LAUNCH_START = "    // Create the dedicated Job BEFORE creating the suspended child."
FUNCTION = "ProbeResult RunPinnedProbe(const std::wstring& path, const wchar_t* arguments) {"
WRITER_END = "    writer.reset();"
OLD_LAUNCH_START = "    if (!CreateProcessW(path.c_str(), commandLine.data()"
REQUIRED_JOB = (
    "struct ScopedPinnedJob",
    "CreateJobObjectW(nullptr, nullptr)",
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "SetInformationJobObject(handle, JobObjectExtendedLimitInformation",
    "~ScopedPinnedJob()",
    "CloseHandle(handle)",
    "LAB_PINNED_JOB_CLOSE_FAILED",
    "LAB_PINNED_JOB_CLOSE_REQUESTED_KILL_ON_CLOSE",
)
REQUIRED_LAUNCH = (
    "ScopedPinnedJob scopedJob;",
    "CreateProcessW(path.c_str(), commandLine.data()",
    "CREATE_SUSPENDED | CREATE_NO_WINDOW",
    "ScopedPinnedProbeTerminator stopOnlyThisProbe(child.handle);",
    "AssignProcessToJobObject(scopedJob.handle, child.handle)",
    "ResumeThread(thread.handle)",
    "writer.reset();",
)

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()

def check(original: str, candidate: str) -> tuple[int, int]:
    old = original.replace("FIX8", "FIX9")
    if old.count(FUNCTION) != 1 or candidate.count(FUNCTION) != 1:
        raise ValueError("A714_ORIGINAL_OR_CANDIDATE_PROBE_BOUNDARY_INVALID")
    if candidate.count(JOB_START) != 1 or candidate.count(LAUNCH_START) != 1:
        raise ValueError("A714_JOB_OR_LAUNCH_BLOCK_NOT_UNIQUE")
    job_i = candidate.index(JOB_START)
    job_e = candidate.index(FUNCTION, job_i)
    if job_e <= job_i or job_e - job_i > 6000:
        raise ValueError("A714_JOB_CLASS_REGION_INVALID")
    job = candidate[job_i:job_e]
    for marker in REQUIRED_JOB:
        if marker not in job:
            raise ValueError("A714_JOB_SAFETY_CONTRACT_MISSING_" + marker)
    if "Fwpm" in job or "CreateProcessW(" in job:
        raise ValueError("A714_UNRELATED_WFP_OR_SPAWN_IN_JOB")
    without_job = candidate[:job_i] + candidate[job_e:]

    launch_i = without_job.index(LAUNCH_START)
    launch_e = without_job.index(WRITER_END, launch_i) + len(WRITER_END)
    if launch_e - launch_i > 3500:
        raise ValueError("A714_LAUNCH_DELTA_TOO_LARGE")
    launch = without_job[launch_i:launch_e]
    for marker in REQUIRED_LAUNCH:
        if marker not in launch:
            raise ValueError("A714_JOB_ASSIGNMENT_CONTRACT_MISSING_" + marker)
    if "Fwpm" in launch:
        raise ValueError("A714_WFP_WRITER_ADDED_IN_LAUNCH")
    order = (
        "ScopedPinnedJob scopedJob;",
        "CreateProcessW(path.c_str()",
        "ScopedPinnedProbeTerminator stopOnlyThisProbe(child.handle);",
        "AssignProcessToJobObject(scopedJob.handle, child.handle)",
        "ResumeThread(thread.handle)",
        "writer.reset();",
    )
    positions = [launch.index(x) for x in order]
    if positions != sorted(positions):
        raise ValueError("A714_ASSIGNMENT_MUST_PRECEDE_CHILD_RESUME")
    if launch.count("AssignProcessToJobObject(") != 1 or launch.count("ResumeThread(") != 1:
        raise ValueError("A714_ASSIGN_OR_RESUME_MUST_BE_UNIQUE")

    old_i = old.index(OLD_LAUNCH_START, old.index(FUNCTION))
    old_e = old.index(WRITER_END, old_i) + len(WRITER_END)
    restored = without_job[:launch_i] + old[old_i:old_e] + without_job[launch_e:]
    if restored != old:
        raise ValueError("A714_OTHER_WFP_OR_LAB_CODE_MODIFIED")
    return len(job), len(launch)

def audit() -> tuple[str, str, int, int]:
    prior = BASE.read_bytes()
    if sha(prior) != PINNED_FIX8:
        raise ValueError("A714_FIX8_PINNED_SHA256_CHANGED")
    current = NEW.read_bytes()
    jl, cl = check(prior.decode("utf-8"), current.decode("utf-8"))
    return sha(prior), sha(current), jl, cl

def main() -> None:
    oldhash, newhash, jl, cl = audit()
    print("A714_FIX8_PINNED_SHA256=" + oldhash)
    print("A714_FIX9_NOT_RUN_SHA256=" + newhash)
    print("A714_ONLY_NEW_JOB_CLASS_BYTES=" + str(jl))
    print("A714_ONLY_CHANGED_SUSPENDED_CHILD_BLOCK_BYTES=" + str(cl))
    print("A714_ALL_OTHER_WFP_LAB_ISOLATION_CODE_UNCHANGED")
    print("A714_NO_FIX9_BINARY_OR_WFP_WRITER_EXECUTED")
    print("A714_PRODUCTION_AUTHORIZED=False")

if __name__ == "__main__":
    main()
