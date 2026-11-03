"""Pinned source-only scope review for the disposable Windows process fixture.

This reads repository text only. A pass is NOT Windows execution, verified WFP
cleanup, actual audit restoration, or a hard deadline guarantee. The CI must
separately build /W4 /WX, audit PE imports, and check all four runtime markers.
"""
import hashlib
from pathlib import Path
import re

SOURCE = Path(__file__).with_name("a750p0_supervisor_windows_fixture.cpp")
SOURCE_SHA256 = "C942B0CD6E5866B33273C64B5EB3FC5EE11CC8ED1A2051EAF281B211E3358FF9"
SOURCE_BYTES = 25726
CASES = (
    "NORMAL_EXIT",
    "WORKER_ABRUPT_EXIT_DESCENDANT_REAPED",
    "HUNG_TREE_DEADLINE_TERMINATION",
    "SUPERVISOR_DEATH_KILL_ON_CLOSE",
)
FORBIDDEN = re.compile(
    r"Fwpm|Fwpuclnt|WSAStartup|WSASocket|WinHttp|WinInet|InternetOpen|"
    r"RegOpen|RegCreate|RegSet|OpenSCManager|CreateService|ShellExecute|WinExec|"
    r"\bsystem\s*\(|\bpopen\s*\(|auditpol|powershell|Get-VM|"
    r"DuplicateHandle|OpenJobObject|CREATE_BREAKAWAY_FROM_JOB|"
    r"CREATE_NO_WINDOW|CREATE_NEW_CONSOLE|AllocConsole|AttachConsole|"
    r"JOB_OBJECT_LIMIT_(?:SILENT_)?BREAKAWAY_OK",
    re.IGNORECASE,
)
REQUIRED = (
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "PROC_THREAD_ATTRIBUTE_HANDLE_LIST",
    "CREATE_SUSPENDED | DETACHED_PROCESS | EXTENDED_STARTUPINFO_PRESENT",
    "CreateProcessW(exe.c_str(), mutableCommand.data()",
    "QueryInformationJobObject(handle.value, JobObjectBasicAccountingInformation",
    "OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)",
    "OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, record.pid)",
    "CreationTime(process.value) == creation",
    'L"CNG-A750P0-supervisor-fixture.exe"',
    "TerminateJobObject(inner.handle.value, 98)",
    "TerminateProcess(supervisor.process.value, kKilledSupervisorExit)",
    "parent_outer_job_active_zero_without_closing",
    "unrelated_sentinel_survived",
    "dead_supervisor_cannot_claim_cleanup",
    "A750P0_SUPERVISOR_CASE_COUNT=4",
    "A750P0_SUPERVISOR_REAL_WFP_EXECUTED=False",
    "A750P0_SUPERVISOR_REAL_AUDIT_CHANGED=False",
    "A750P0_SUPERVISOR_HARD_DEADLINE_PROVED=False",
    "A750P0_SUPERVISOR_PRODUCTION_AUTHORIZED=False",
)


def audit_source(content):
    """Fail closed for source drift and explicit out-of-scope capabilities."""
    findings = []
    if hashlib.sha256(content).hexdigest().upper() != SOURCE_SHA256:
        findings.append("SOURCE_HASH_MISMATCH")
    if len(content) != SOURCE_BYTES:
        findings.append("SOURCE_SIZE_MISMATCH")
    try:
        source = content.decode("utf-8")
    except UnicodeDecodeError:
        return tuple(findings + ["SOURCE_NOT_UTF8"])
    if FORBIDDEN.search(source):
        findings.append("FORBIDDEN_CAPABILITY")
    if any(marker not in source for marker in REQUIRED + CASES):
        findings.append("MISSING_SCOPE_CONTRACT")
    if source.count("CreateProcessW(") != 1:
        findings.append("UNEXPECTED_SPAWN_PATH")
    if source.count("OpenProcess(") != 2:
        findings.append("UNEXPECTED_PROCESS_LOOKUP")
    if source.count("TerminateProcess(") != 2:
        findings.append("UNEXPECTED_PROCESS_TERMINATION_PATH")
    begin = source.find("Child SpawnOwn(")
    end = source.find("struct View", begin)
    spawn = source[begin:end] if begin >= 0 and end > begin else ""
    create = spawn.find("CreateProcessW(")
    assign = spawn.find("AssignProcessToJobObject(")
    resume = spawn.find("ResumeThread(")
    if not 0 <= create < assign < resume:
        findings.append("ASSIGN_BEFORE_RESUME_MISSING")
    parent_start = source.find("void ParentCase(")
    parent_end = source.find("HANDLE ParseHandle(", parent_start)
    parent = source[parent_start:parent_end] if parent_start >= 0 and parent_end > parent_start else ""
    absence = parent.find("rescue.AwaitEmpty()")
    close = parent.find("rescue.handle.Close()")
    if not 0 <= absence < close:
        findings.append("PARENT_OBSERVATION_AFTER_RESCUE_CLOSE")
    return tuple(findings)


def main():
    content = SOURCE.read_bytes()
    findings = audit_source(content)
    for finding in findings:
        print("A750P0_SUPERVISOR_SOURCE_FINDING", finding)
    if findings:
        return 1
    print("A750P0_SUPERVISOR_SOURCE_SHA256=" + SOURCE_SHA256)
    print("A750P0_SUPERVISOR_SOURCE_BYTES=" + str(SOURCE_BYTES))
    print("A750P0_SUPERVISOR_STATIC_SCOPE_ONLY=True")
    print("A750P0_SUPERVISOR_WINDOWS_EXECUTION_PROVED=False")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
