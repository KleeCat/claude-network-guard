"""Compile and inspect the four isolated held UDP images on the hosted runner."""
from __future__ import annotations

import a750p0_tcp_established_compile_review as established

v4, tcp, pe, stack = established.v4, established.tcp, established.pe, established.stack
WRITER = "wfp_lab/CNG-WfpLab-A750P0-UdpEstablished-Diagnostic-V1.cpp"
PROBE = "wfp_lab/CNG-UdpEstablishedProbe-Diagnostic-V1.cpp"
SOURCES = frozenset(v4.SOURCE_MANIFEST) | {
    WRITER, PROBE, "a750p0_udp_established_v1.hpp", "a750p0_udp_established_client_windows_v1.hpp",
    "a750p0_tcp_established_client_windows_v1.hpp", "a750p0_tcp_established_v1.hpp",
    "a750p0_tcp_established_events_windows_v1.hpp", "a750p0_tcp_tuple_probe_v1.hpp",
    "a750p0_udp_tuple_receiver_session_v1_windows.hpp", "a750p0_udp_tuple_listener_windows_v1.hpp",
    "a750p0_udp_tuple_listener_v1.hpp", "a750p0_udp_tuple_wire_v1.hpp",
}
FLAGS = ("/DCNG_ENABLE_LAB_APPLY", "/DCNG_ACK_LAB_BUILD", "/DCNG_ACK_DIAGNOSTIC_V4_BINDINGS",
         "/DCNG_ACK_UDP_ESTABLISHED_V1")
FIXTURE = v4.FIXTURE_BINDINGS.replace(b"CNG-LabProbe-Diagnostic-V2-", b"CNG-UdpEstablishedProbe-Diagnostic-V1-")
IMAGES = {
    "udp-established-readonly": (WRITER, ()),
    "CNG-A750P0-UdpEstablished-Diagnostic-V1": (WRITER, FLAGS),
    "CNG-UdpEstablishedProbe-Diagnostic-V1-Target": (PROBE, ()),
    "CNG-UdpEstablishedProbe-Diagnostic-V1-NonTarget": (PROBE, ("/DCNG_UDP_ESTABLISHED_DIAGNOSTIC_NONTARGET",)),
}


def source_inputs():
    return established.source_inputs(WRITER, PROBE, SOURCES)


def main():
    established.review(source_inputs(), FIXTURE, IMAGES, "windows-udp-established-compile-review",
                       writer=WRITER, extra_writer_imports={"GetExtendedUdpTable", "recvfrom", "sendto"},
                       label="UDP_ESTABLISHED")


if __name__ == "__main__":
    main()
