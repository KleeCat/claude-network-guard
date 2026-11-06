"""Compile and inspect the four isolated TCP images on the hosted Windows runner."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import a750p0_diagnostic_v4_compile_review as v4
import a750p0_diagnostic_v4_stack_review as stack
import a750p0_tcp_tuple_compile_review as tcp
import a750p0_v3_link_review as pe

ROOT = Path(__file__).resolve().parent
WRITER = "wfp_lab/CNG-WfpLab-A750P0-TcpEstablished-Diagnostic-V1.cpp"
PROBE = "wfp_lab/CNG-TcpEstablishedProbe-Diagnostic-V1.cpp"
SOURCES = frozenset(v4.SOURCE_MANIFEST) | {
    WRITER, PROBE, "a750p0_tcp_established_v1.hpp",
    "a750p0_tcp_established_client_windows_v1.hpp",
    "a750p0_tcp_established_listener_windows_v1.hpp",
    "a750p0_tcp_established_events_windows_v1.hpp",
    "a750p0_tcp_tuple_probe_v1.hpp", "a750p0_tcp_tuple_listener_v1.hpp",
    "a750p0_tcp_tuple_listener_windows_v1.hpp",
}
FLAGS = ("/DCNG_ENABLE_LAB_APPLY", "/DCNG_ACK_LAB_BUILD", "/DCNG_ACK_DIAGNOSTIC_V4_BINDINGS",
         "/DCNG_ACK_TCP_ESTABLISHED_V1")
FIXTURE = v4.FIXTURE_BINDINGS.replace(b"CNG-LabProbe-Diagnostic-V2-", b"CNG-TcpEstablishedProbe-Diagnostic-V1-")
IMAGES = {
    "tcp-established-readonly": (WRITER, ()),
    "CNG-A750P0-TcpEstablished-Diagnostic-V1": (WRITER, FLAGS),
    "CNG-TcpEstablishedProbe-Diagnostic-V1-Target": (PROBE, ()),
    "CNG-TcpEstablishedProbe-Diagnostic-V1-NonTarget": (PROBE, ("/DCNG_TCP_ESTABLISHED_DIAGNOSTIC_NONTARGET",)),
}


def require(ok, reason):
    if not ok:
        raise ValueError("TCP_ESTABLISHED_COMPILE_REVIEW_" + reason)


def source_inputs():
    binding = ROOT / v4.BINDINGS
    v4.no_reparse(binding)
    require(not binding.exists(), "CHECKOUT_BINDING")
    sources = {name: v4.bounded_read(ROOT / name, 524288) for name in SOURCES}
    manifest = tcp.manifest(sources)
    require(all(manifest[name] == pin for name, pin in v4.SOURCE_MANIFEST.items()), "FROZEN_SOURCE")
    visited, pending, binding_count = set(), [WRITER, PROBE], 0
    while pending:
        name = pending.pop()
        if name in visited:
            continue
        require(name in sources, "INCLUDE_OUTSIDE_CLOSURE")
        visited.add(name)
        for dep in tcp.include_dependencies(name, sources[name]):
            if dep == v4.BINDINGS:
                binding_count += 1
            else:
                pending.append(dep)
    require(visited == SOURCES and binding_count == 1, "INCLUDE_CLOSURE")
    return sources


def inspect(name, source, flags, stage, exports):
    image, obj = stage / (name + ".exe"), stage / (name + ".obj")
    subprocess.run(["cl.exe", "/nologo", "/W4", "/WX", "/O2", "/MD", "/EHsc", "/permissive-", "/std:c++17",
                    "/c", *flags, "/Fo" + str(obj), str(stage / source)], cwd=stage, check=True)
    libs = ("Fwpuclnt.lib", "Rpcrt4.lib", "Advapi32.lib", "Iphlpapi.lib", "Uuid.lib") if source == WRITER else ()
    subprocess.run(["link.exe", "/NOLOGO", "/WX", "/MACHINE:X64", "/SUBSYSTEM:CONSOLE", "/INCREMENTAL:NO",
                    "/DYNAMICBASE", "/HIGHENTROPYVA", "/NXCOMPAT", "/MANIFEST:EMBED", "/OUT:" + str(image),
                    str(obj), "Ws2_32.lib", *libs], cwd=stage, check=True)
    image_raw = v4.bounded_read(image, v4.MAX_EXE_BYTES)
    pe.verify_pe(image_raw)
    imports = subprocess.check_output(["dumpbin.exe", "/imports", str(image)], cwd=stage, text=True)
    v4.dump_target(imports, image.name)
    dlls, symbols, _ = tcp.parsed_imports(imports, exports, allow_winsock_ordinals=bool(flags) or source == PROBE)
    if source == PROBE:
        require(not dlls & {"fwpuclnt.dll", "iphlpapi.dll"}, "PROBE_POLICY_DLL")
        require({"connect", "getsockopt", "getpeername", "send", "recv"} <= symbols, "PROBE_SOCKET_SURFACE")
        require(not any(item.startswith(("Fwpm", "Fwps", "Audit", "RegSet", "RegCreate", "RegDelete"))
                        for item in symbols), "PROBE_POLICY_IMPORT")
    elif not flags:
        require(not dlls & {"fwpuclnt.dll", "iphlpapi.dll", "ws2_32.dll"}, "DRY_RUN_POLICY_DLL")
    else:
        require({"FwpmFilterAdd0", "FwpmTransactionCommit0", "FwpmNetEventEnum2", "GetExtendedTcpTable"}
                <= symbols, "WRITER_SURFACE")
        require(not any(item.startswith(("FwpmEngineSetOption", "FwpmFilterDelete", "AuditSet", "RegSet"))
                        for item in symbols), "WRITER_EXTRA_MUTATION")
    frames = stack.CompiledFrames(v4.bounded_read(obj, v4.MAX_OBJECT_BYTES))
    entries = [(symbol, key) for symbol, key in frames.functions.items() if symbol == "wmain"]
    require(len(entries) == 1, "COMPILED_ENTRY")
    reserve = stack.stack_reserve(image_raw)
    maximum, _ = frames.longest_chain(entries[0][1])
    require(maximum + stack.UNMODELED_HEADROOM <= reserve, "COMPILED_STACK_BUDGET")
    print(f"TCP_ESTABLISHED_COMPILE_REVIEW image={image.name} stack_bytes={maximum} reserve={reserve} executed=0")


def main():
    sources = source_inputs()
    if sys.argv[1:] == ["--source-only"]:
        print(f"TCP_ESTABLISHED_COMPILE_REVIEW sources={len(sources)}")
        return
    require(not sys.argv[1:] and os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            os.environ.get("GITHUB_JOB") == "windows-tcp-established-compile-review", "HOSTED_JOB_REQUIRED")
    temporary = Path(os.environ["RUNNER_TEMP"])
    require(temporary.is_absolute(), "RUNNER_TEMP")
    v4.no_reparse(temporary)
    dll = Path(os.environ["SystemRoot"]) / "System32/ws2_32.dll"
    exports = subprocess.check_output(["dumpbin.exe", "/exports", str(dll)], text=True)
    with TemporaryDirectory(prefix="cng-tcp-established-", dir=temporary) as directory:
        stage = Path(directory)
        for name, raw in (sources | {v4.BINDINGS: FIXTURE}).items():
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        for name, (source, flags) in IMAGES.items():
            inspect(name, source, flags, stage, exports)
        require(all((stage / name).read_bytes() == raw for name, raw in sources.items()), "STAGED_SOURCE_CHANGED")


if __name__ == "__main__":
    main()
