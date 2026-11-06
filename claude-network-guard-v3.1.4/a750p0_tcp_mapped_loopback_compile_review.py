"""Compile and inspect the isolated TCP mapped-loopback images."""
from __future__ import annotations

import a750p0_tcp_established_compile_review as established

v4, tcp, pe, stack = established.v4, established.tcp, established.pe, established.stack
WRITER = "wfp_lab/CNG-WfpLab-A750P0-TcpMappedLoopback-Diagnostic-V1.cpp"
PROBE = "wfp_lab/CNG-TcpMappedLoopbackProbe-Diagnostic-V1.cpp"
SOURCES = frozenset(v4.SOURCE_MANIFEST) | {
    WRITER, PROBE, "a750p0_tcp_mapped_loopback_v1.hpp",
    "a750p0_tcp_mapped_loopback_listener_windows_v1.hpp",
    "a750p0_tcp_established_events_windows_v1.hpp", "a750p0_tcp_established_v1.hpp",
    "a750p0_tcp_tuple_probe_v1.hpp", "a750p0_tcp_tuple_listener_v1.hpp",
    "a750p0_tcp_tuple_listener_windows_v1.hpp",
}
FLAGS = ("/DCNG_ENABLE_LAB_APPLY", "/DCNG_ACK_LAB_BUILD", "/DCNG_ACK_DIAGNOSTIC_V4_BINDINGS",
         "/DCNG_ACK_TCP_MAPPED_LOOPBACK_V1")
FIXTURE = v4.FIXTURE_BINDINGS.replace(b"CNG-LabProbe-Diagnostic-V2-", b"CNG-TcpMappedLoopbackProbe-Diagnostic-V1-")
IMAGES = {
    "tcp-mapped-loopback-readonly": (WRITER, ()),
    "CNG-A750P0-TcpMappedLoopback-Diagnostic-V1": (WRITER, FLAGS),
    "CNG-TcpMappedLoopbackProbe-Diagnostic-V1-Target": (PROBE, ()),
    "CNG-TcpMappedLoopbackProbe-Diagnostic-V1-NonTarget": (PROBE, ("/DCNG_TCP_MAPPED_LOOPBACK_NONTARGET",)),
    "tcp-mapped-loopback-ipv4-proxy-contrast": (WRITER, (*FLAGS, "/DCNG_TCP_MAPPED_IPV4_PROXY_CONTRAST")),
}


def source_inputs():
    return established.source_inputs(WRITER, PROBE, SOURCES)


def main():
    established.review(source_inputs(), FIXTURE, IMAGES, "windows-tcp-mapped-loopback-compile-review",
                       writer=WRITER, extra_writer_imports={"accept", "getpeername", "setsockopt"},
                       label="TCP_MAPPED_LOOPBACK")


if __name__ == "__main__":
    main()
