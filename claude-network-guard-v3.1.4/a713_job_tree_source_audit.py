"""A7.13 static audit: disposable Windows Job Object fixture only.

Pure Python source inspection. Never executes Windows/WFP/host operations.
"""
from __future__ import annotations
from pathlib import Path

PATH = Path(__file__).resolve().parent / "a713_job_tree_windows_fixture.cpp"
REQUIRED = (
    "CNG-A713-job-fixture.exe",
    "GetModuleFileNameW",
    "const std::wstring self = OwnExe();",
    "CreateProcessW(exe.c_str()",
    "const std::wstring args = L\"--fixture-parent-with-grandchild",
    "CREATE_SUSPENDED | CREATE_NO_WINDOW",
    "AssignProcessToJobObject(job.handle, direct.handle)",
    "A713_DIRECT_CHILD_ASSIGNED_BEFORE_RESUME",
    "ResumeThread(thread.handle)",
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "SetInformationJobObject(job.handle, JobObjectExtendedLimitInformation",
    "CreatePipe(&rawReader, &rawWriter, &attrs, 0)",
    "SetHandleInformation(reader.handle, HANDLE_FLAG_INHERIT, 0)",
    "writer.close();",
    "si.hStdOutput",
    "IsProcessInJob(descendant.handle, job.handle, &descendantInJob)",
    "IsProcessInJob(independent.handle, job.handle, &unrelatedInJob)",
    "job.close();",
    "A713_JOB_CLOSE_KILLED_SYNTHETIC_DESCENDANT",
    "A713_UNRELATED_SYNTHETIC_PROCESS_PRESERVED",
    "A713_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "Fwpm", "FWPM_", "FWP_ACTION_", "fwpmu.h", "Fwpuclnt.lib",
    "WinHttp", "RegSetValue", "CreateService", "Set-NetFirewall",
    "CREATE_BREAKAWAY_FROM_JOB", "JOB_OBJECT_LIMIT_BREAKAWAY_OK",
    "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK", "TerminateJobObject",
    "taskkill", "ShellExecute", "LoadLibrary",
)

def validate(text: str) -> None:
    for marker in REQUIRED:
        if marker not in text:
            raise ValueError("A713_REQUIRED_SCOPE_OR_ORDER_MARKER_MISSING_" + marker)
    for marker in FORBIDDEN:
        if marker in text:
            raise ValueError("A713_FORBIDDEN_WFP_OR_SCOPE_BYPASS_" + marker)
    if text.count("CreateProcessW(") != 1:
        raise ValueError("A713_UNREVIEWED_PROCESS_CREATION_SITE")
    created = text.index("Need(Spawn(self, args, true, CREATE_SUSPENDED")
    assigned = text.index("AssignProcessToJobObject(job.handle, direct.handle)")
    resumed = text.index("ResumeThread(thread.handle)")
    if not created < assigned < resumed:
        raise ValueError("A713_JOB_ASSIGNMENT_MUST_PRECEDE_PROCESS_RESUME")
    config = text.index("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE")
    if config > created:
        raise ValueError("A713_KILL_ON_CLOSE_MUST_BE_CONFIGURED_BEFORE_CHILD_CREATE")
    if text.count("job.close();") != 1:
        raise ValueError("A713_UNEXPECTED_JOB_CLEANUP_COUNT")
    if text.count("Sleep(60000)") != 1 or text.count("Sleep(3500)") != 1:
        raise ValueError("A713_ONLY_BOUNDED_SYNTHETIC_CHILD_MODES_ALLOWED")

def main() -> None:
    validate(PATH.read_text(encoding="utf-8"))
    print("A713_JOB_TREE_SOURCE_GUARDS_PASSED")
    print("A713_CHILD_CREATED_SUSPENDED_ASSIGNED_BEFORE_RESUME")
    print("A713_NO_WFP_OR_REAL_HOST_PROCESS_SCOPE")
    print("A713_PRODUCTION_AUTHORIZED=False")

if __name__ == "__main__":
    main()
