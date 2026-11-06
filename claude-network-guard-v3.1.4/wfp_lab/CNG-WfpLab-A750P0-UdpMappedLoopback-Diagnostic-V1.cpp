// Isolated fresh-datagram diagnostic using the mapped loopback harness.
#if defined(CNG_ENABLE_LAB_APPLY) && !defined(CNG_MAPPED_NONLOOPBACK) && !defined(CNG_ACK_UDP_MAPPED_LOOPBACK_V1)
#error CNG_ACK_UDP_MAPPED_LOOPBACK_V1 is required.
#endif
#if defined(CNG_TCP_MAPPED_IPV4_PROXY_CONTRAST)
#error The IPv4 proxy-port contrast is TCP only.
#endif
#define CNG_MAPPED_UDP
#include "CNG-WfpLab-A750P0-TcpMappedLoopback-Diagnostic-V1.cpp"
