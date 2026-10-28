"""A7.30 exact-source Windows self-only handle inheritance / HANDLE_LIST audit.

This WFP-free fixture creates only four own short-lived copies of itself
and two anonymous Event objects inside a private kill-on-close Job.
"""
from __future__ import annotations
import hashlib
from pathlib import Path

SOURCE = Path(__file__).with_name("a730_handle_inheritance_allowlist_windows_fixture.cpp")
SOURCE_SHA256 = "AB47CAD7B5EE301226EC85EAB7D5DC1514AB4D3A7EC9DEF71743E1D8ED641331"
REQUIRED = (
    'L"CNG-A730-inherit.exe"',
    "GetModuleFileNameW(nullptr, buf.data()",
    "CreateEventW(nullptr, TRUE, TRUE, nullptr)",
    "allowed.Get() != secret.Get()",
    "SetHandleInformation(allowed.Get(), HANDLE_FLAG_INHERIT,",
    "SetHandleInformation(secret.Get(), HANDLE_FLAG_INHERIT,",
    "SetHandleInformation(secret.Get(), HANDLE_FLAG_INHERIT, 0)",
    "IsInheritable(allowed.Get()) && IsInheritable(secret.Get())",
    "!IsInheritable(secret.Get()) && IsInheritable(allowed.Get())",
    "InitializeProcThreadAttributeList(",
    "UpdateProcThreadAttribute(list, 0,",
    "PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &allowed,",
    "DeleteProcThreadAttributeList(list)",
    "EXTENDED_STARTUPINFO_PRESENT",
    "STARTUPINFOEXW extended{}",
    "extended.StartupInfo.cb = sizeof(extended)",
    "extended.lpAttributeList = attributes.list",
    "CreateProcessW(exe.c_str(), args.data(), nullptr,",
    "&extended.StartupInfo, &info)",
    "inherit ? TRUE : FALSE, flags,",
    "&startup, &info)",
    "GetHandleInformation(raw, &flags)",
    "err == ERROR_INVALID_HANDLE",
    "WaitForSingleObject(raw, 0) == WAIT_OBJECT_0",
    "A730_UNLISTED_OR_DISABLED_HANDLE_WAS_USABLE",
    "GetHandleInformation(handle, &flags)",
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "AssignProcessToJobObject(job.Get(), process.Get())",
    "TerminateProcess(process.Get(), 89)",
    "QueryFullProcessImageNameW(process.Get(),0,actual.data()",
    "GetProcessId(process.Get()) == info.dwProcessId",
    "ResumeThread(thread.Get()) == 1",
    "GetExitCodeProcess(process.Get(), &exit)",
    "exit == 0",
    "job.naturallyExited == 4",
    "job.Close() && allowed.Close() && secret.Close()",
    "A730_ALL_FOUR_CHILDREN_NATURAL_EXIT_ZERO_CONFIRMED",
    "A730_FOUR_WFP_FREE_WINDOWS_CASES_PASSED=4",
    "A730_DOES_NOT_CERTIFY_UNRELATED_HANDLE_TABLES",
    "A730_NO_EXTERNAL_PROCESS_OR_NETWORK_WFP_EXECUTION",
    "A730_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "Fwpm", "Fwpuclnt", "WSAStartup(", "WS2_32",
    "WinHttp", "WinInet", "Iphlpapi", "CreateNamedPipeW(",
    "OpenProcess(", "CreateRemoteThread(", "ReadProcessMemory(",
    "WriteProcessMemory(", "AdjustTokenPrivileges(",
    "SetSecurityInfo(", "SetNamedSecurityInfo(", "DuplicateHandle(",
    "DUPLICATE_CLOSE_SOURCE", "PROCESS_ALL_ACCESS",
    "CREATE_BREAKAWAY_FROM_JOB", "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
    "ShellExecute(", "taskkill", "system(",
)
CASES = (
    "INHERIT_FALSE_BLOCKS_BOTH_EVENTS",
    "INHERIT_TRUE_LEAKS_BOTH_EVENTS",
    "EXTENDED_HANDLE_LIST_ACCEPTS_ONLY_ALLOWED_EVENT",
    "CLEARED_HANDLE_INHERIT_FLAG_BLOCKS_SECRET",
)
SITE_COUNTS = {
    "CreateProcessW(": 2,
    "InitializeProcThreadAttributeList(": 2,
    "UpdateProcThreadAttribute(": 1,
    "DeleteProcThreadAttributeList(": 1,
    "SetHandleInformation(": 3,
    "GetHandleInformation(": 2,
    "ResumeThread(": 1,
    "TerminateProcess(": 1,
    "CreateEventW(": 2,
    "A730_CASE_PASSED ": 4,
}

def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()

def verify_scope(source: str) -> None:
    for req in REQUIRED:
        if req not in source:
            raise ValueError("A730_REQUIRED_LOCAL_HANDLE_SECURITY_MISSING_"+req)
    for bad in FORBIDDEN:
        if bad in source:
            raise ValueError("A730_FORBIDDEN_WFP_HOST_OR_EXTERNAL_API_"+bad)
    for key, count in SITE_COUNTS.items():
        if source.count(key) != count:
            raise ValueError("A730_EXTRA_OR_MISSING_WIN32_API_SITE_"+key)
    for case in CASES:
        if source.count("A730_CASE_PASSED "+case) != 1:
            raise ValueError("A730_CASE_MARKER_NOT_UNIQUE_"+case)
    run=source[source.index("void RunOnlySelfHandleInheritance() {"):
               source.index("} // namespace fixture")]
    order=(
        "SetHandleInformation(allowed.Get(), HANDLE_FLAG_INHERIT,",
        "SetHandleInformation(secret.Get(), HANDLE_FLAG_INHERIT,",
        "job.RunSelfCase(allowed.Get(),secret.Get(),\n                    false,false,false,false)",
        "job.RunSelfCase(allowed.Get(),secret.Get(),\n                    true,false,true,true)",
        "Require(IsInheritable(secret.Get())",
        "job.RunSelfCase(allowed.Get(),secret.Get(),\n                    true,true,true,false)",
        "SetHandleInformation(secret.Get(), HANDLE_FLAG_INHERIT, 0)",
        "job.RunSelfCase(allowed.Get(),secret.Get(),\n                    true,false,true,false)",
        "job.naturallyExited == 4",
    )
    last=-1
    for marker in order:
        pos=run.find(marker,last+1)
        if pos<0:
            raise ValueError("A730_CASE_ORDER_OR_HANDLE_FLAG_TRANSITION_CHANGED_"+marker)
        last=pos
    if source.count("PrivateJob job;")!=1:
        raise ValueError("A730_ONLY_ONE_PRIVATE_JOB_REQUIRED")
    if source.count("A730_FOUR_WFP_FREE_WINDOWS_CASES_PASSED=4")!=1:
        raise ValueError("A730_FALSE_RUNTIME_CASE_COUNT")

def audit(data: bytes) -> None:
    if digest(data) != SOURCE_SHA256:
        raise ValueError("A730_SOURCE_SHA256_CHANGED")
    verify_scope(data.decode("utf-8"))

def main() -> None:
    audit(SOURCE.read_bytes())
    print("A730_EXACT_CXX_SHA256="+SOURCE_SHA256)
    print("A730_OWN_FOUR_CHILDREN_TWO_EVENTS_NO_WFP")
    print("A730_HANDLE_LIST_IS_BOUNDARY_NOT_STRONG_CLIENT_AUTHENTICATION")
    print("A730_PRODUCTION_AUTHORIZED=False")

if __name__=="__main__":
    main()
