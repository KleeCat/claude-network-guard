"""Compile and inspect the isolated UDP mapped-loopback images."""
from __future__ import annotations

import a750p0_tcp_mapped_loopback_compile_review as tcp

WRITER = "wfp_lab/CNG-WfpLab-A750P0-UdpMappedLoopback-Diagnostic-V1.cpp"
PROBE = "wfp_lab/CNG-UdpMappedLoopbackProbe-Diagnostic-V1.cpp"
SOURCES = (tcp.SOURCES - {tcp.PROBE}) | {WRITER, PROBE}
FLAGS = (*tcp.FLAGS[:-1], "/DCNG_ACK_UDP_MAPPED_LOOPBACK_V1")
FIXTURE = tcp.FIXTURE.replace(b"CNG-TcpMappedLoopbackProbe", b"CNG-UdpMappedLoopbackProbe")
IMAGES = {
    "udp-mapped-loopback-readonly": (WRITER, ()),
    "CNG-A750P0-UdpMappedLoopback-Diagnostic-V1": (WRITER, FLAGS),
    "CNG-UdpMappedLoopbackProbe-Diagnostic-V1-Target": (PROBE, ()),
    "CNG-UdpMappedLoopbackProbe-Diagnostic-V1-NonTarget": (PROBE, ("/DCNG_UDP_MAPPED_LOOPBACK_NONTARGET",)),
}


def source_inputs():
    return tcp.established.source_inputs(WRITER, PROBE, SOURCES)


if __name__ == "__main__":
    tcp.established.review(source_inputs(), FIXTURE, IMAGES, "windows-tcp-mapped-loopback-compile-review",
                           writer=WRITER, extra_writer_imports={"recvfrom", "sendto", "GetExtendedUdpTable"},
                           label="UDP_MAPPED_LOOPBACK")
