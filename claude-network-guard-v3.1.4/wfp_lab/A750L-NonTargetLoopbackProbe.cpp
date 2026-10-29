// A750L independent non-target executable. PREPARED ONLY; not compiled or run.
// Derived from the previously exercised CNG-LabProbe.cpp (blob b485c889fa2495f855de82e615fd15d5b497304a).
// Separate SOURCE / BIN PATH / OUTPUT TAG for distinct synthetic WFP AppID review.
// TCP/UDP ONLY literal 127.0.0.1 or ::1. Never resolves DNS or touches WFP.
// Guest-only MSVC build; no WFP writer macros, no system configuration changes.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <cerrno>
#include <cwchar>
#include <iostream>
#include <string>
#include <cstring>

#pragma comment(lib, "Ws2_32.lib")

namespace {
constexpr int kWaitSeconds = 3;
constexpr char kUdpPing[] = "CNG_LAB_PING_001";
constexpr char kUdpAck[] = "CNG_LAB_ACK_001";

struct SocketOwner {
    SOCKET s = INVALID_SOCKET;
    ~SocketOwner() { if (s != INVALID_SOCKET) closesocket(s); }
    SocketOwner(const SocketOwner&) = delete;
    SocketOwner& operator=(const SocketOwner&) = delete;
    SocketOwner() = default;
};

struct WinsockOwner {
    bool ok = false;
    WinsockOwner() { WSADATA wsa{}; ok = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0); }
    ~WinsockOwner() { if (ok) WSACleanup(); }
};

bool ParsePort(const std::wstring& value, unsigned short& port) {
    if (value.empty()) return false;
    for (wchar_t c : value) {
        if (c < L'0' || c > L'9') return false;
    }
    wchar_t* end = nullptr;
    errno = 0;
    const unsigned long parsed = std::wcstoul(value.c_str(), &end, 10);
    if (errno || !end || *end || parsed == 0 || parsed > 65535) return false;
    port = static_cast<unsigned short>(parsed);
    return true;
}

bool MakeLoopbackDestination(const std::wstring& ip, unsigned short port,
                             sockaddr_storage& output, int& outputLen,
                             int& family) {
    std::memset(&output, 0, sizeof(output));
    if (ip == L"127.0.0.1") {
        sockaddr_in v4{};
        v4.sin_family = AF_INET;
        v4.sin_port = htons(port);
        if (InetPtonW(AF_INET, L"127.0.0.1", &v4.sin_addr) != 1) return false;
        std::memcpy(&output, &v4, sizeof(v4));
        outputLen = sizeof(v4);
        family = AF_INET;
        return true;
    }
    if (ip == L"::1") {
        sockaddr_in6 v6{};
        v6.sin6_family = AF_INET6;
        v6.sin6_port = htons(port);
        if (InetPtonW(AF_INET6, L"::1", &v6.sin6_addr) != 1) return false;
        std::memcpy(&output, &v6, sizeof(v6));
        outputLen = sizeof(v6);
        family = AF_INET6;
        return true;
    }
    return false; // Reject even other numeric loopback forms by design.
}

bool TryTcp(int family, const sockaddr_storage& addr, int addrLen, int& lastError) {
    SocketOwner owner;
    owner.s = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (owner.s == INVALID_SOCKET) { lastError = WSAGetLastError(); return false; }
    if (family == AF_INET6) {
        DWORD v6Only = 1;
        if (setsockopt(owner.s, IPPROTO_IPV6, IPV6_V6ONLY,
                       reinterpret_cast<const char*>(&v6Only), sizeof(v6Only)) == SOCKET_ERROR) {
            lastError = WSAGetLastError(); return false;
        }
    }
    u_long nonblock = 1;
    if (ioctlsocket(owner.s, FIONBIO, &nonblock) != 0) {
        lastError = WSAGetLastError(); return false;
    }
    const int ret = connect(owner.s, reinterpret_cast<const sockaddr*>(&addr), addrLen);
    if (ret == 0) return true;
    lastError = WSAGetLastError();
    if (lastError != WSAEWOULDBLOCK && lastError != WSAEINPROGRESS &&
        lastError != WSAEALREADY) return false;

    fd_set writeSet, exceptSet;
    FD_ZERO(&writeSet);
    FD_ZERO(&exceptSet);
    FD_SET(owner.s, &writeSet);
    FD_SET(owner.s, &exceptSet);
    timeval wait{kWaitSeconds, 0};
    const int ready = select(0, nullptr, &writeSet, &exceptSet, &wait);
    if (ready <= 0) {
        lastError = (ready == 0 ? WSAETIMEDOUT : WSAGetLastError());
        return false;
    }
    int socketError = 0;
    int errorLen = sizeof(socketError);
    if (getsockopt(owner.s, SOL_SOCKET, SO_ERROR,
                   reinterpret_cast<char*>(&socketError), &errorLen) == SOCKET_ERROR) {
        lastError = WSAGetLastError(); return false;
    }
    if (socketError != 0) { lastError = socketError; return false; }
    lastError = 0;
    return true;
}

bool TryUdp(int family, const sockaddr_storage& addr, int addrLen, int& lastError) {
    SocketOwner owner;
    owner.s = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (owner.s == INVALID_SOCKET) { lastError = WSAGetLastError(); return false; }
    if (family == AF_INET6) {
        DWORD v6Only = 1;
        if (setsockopt(owner.s, IPPROTO_IPV6, IPV6_V6ONLY,
                       reinterpret_cast<const char*>(&v6Only), sizeof(v6Only)) == SOCKET_ERROR) {
            lastError = WSAGetLastError(); return false;
        }
    }
    const DWORD timeout = kWaitSeconds * 1000;
    if (setsockopt(owner.s, SOL_SOCKET, SO_RCVTIMEO,
                   reinterpret_cast<const char*>(&timeout), sizeof(timeout)) == SOCKET_ERROR) {
        lastError = WSAGetLastError(); return false;
    }
    // For UDP, the first datagram is relevant to ALE_AUTH_CONNECT, not merely connect().
    if (connect(owner.s, reinterpret_cast<const sockaddr*>(&addr), addrLen) == SOCKET_ERROR) {
        lastError = WSAGetLastError(); return false;
    }
    const int sent = send(owner.s, kUdpPing, static_cast<int>(sizeof(kUdpPing) - 1), 0);
    if (sent != static_cast<int>(sizeof(kUdpPing) - 1)) {
        lastError = WSAGetLastError(); return false;
    }
    char reply[128]{};
    const int got = recv(owner.s, reply, sizeof(reply), 0);
    if (got == SOCKET_ERROR) { lastError = WSAGetLastError(); return false; }
    if (got != static_cast<int>(sizeof(kUdpAck) - 1) ||
        std::memcmp(reply, kUdpAck, sizeof(kUdpAck) - 1) != 0) {
        lastError = WSAEPROTONOSUPPORT; // Unexpected response, not proof of a block.
        return false;
    }
    lastError = 0;
    return true;
}

void PrintUsage() {
    std::wcout << L"LAB ONLY: CNG-NonTargetProbe.exe [--tcp|--udp] [127.0.0.1|::1] [port]\n"
               << L"Legacy usage: CNG-NonTargetProbe.exe [127.0.0.1|::1] [port]\n"
               << L"Defaults: TCP 127.0.0.1 7898\n"
               << L"Only EXACT 127.0.0.1 and ::1 are permitted. No DNS or nonloopback.\n";
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc > 1 && std::wstring(argv[1]) == L"--help") {
        PrintUsage(); return 0;
    }
    bool udp = false;
    int offset = 1;
    if (argc > 1 && argv[1][0] == L'-') {
        const std::wstring opt(argv[1]);
        if (opt == L"--tcp") udp = false;
        else if (opt == L"--udp") udp = true;
        else { PrintUsage(); return 2; }
        offset = 2;
    }
    if (argc > offset + 2) { PrintUsage(); return 2; }
    const std::wstring ip = (argc > offset ? argv[offset] : L"127.0.0.1");
    unsigned short port = 7898;
    if (argc > offset + 1 && !ParsePort(argv[offset + 1], port)) {
        std::wcerr << L"INVALID_PORT\n"; return 2;
    }
    sockaddr_storage dest{};
    int destLen = 0, family = 0;
    // Reject before even starting Winsock or calling connect/send.
    if (!MakeLoopbackDestination(ip, port, dest, destLen, family)) {
        std::wcerr << L"LOOPBACK_ONLY: refused before socket creation\n";
        return 2;
    }
    WinsockOwner winsock;
    if (!winsock.ok) { std::wcerr << L"WSASTARTUP_FAILED\n"; return 3; }
    int lastError = 0;
    const bool ok = udp ? TryUdp(family, dest, destLen, lastError)
                        : TryTcp(family, dest, destLen, lastError);
    std::wcout << L"CNG_NON_TARGET_PROGRAM=V1\n";
    std::wcout << L"TRANSPORT=" << (udp ? L"UDP" : L"TCP")
               << L" TARGET=" << ip << L":" << port << L"\n";
    std::wcout << L"CNG_NON_TARGET_RESULT=" << (ok ? L"SUCCESS" : L"FAILED")
               << L" WSA_ERROR=" << lastError << L"\n";
    if (!udp) std::wcout << L"TCP_CONNECT_RESULT: "
                         << (ok ? L"CONNECTED" : L"FAILED") << L"\n";
    else std::wcout << L"UDP_ACK_RESULT: "
                    << (ok ? L"RECEIVED" : L"FAILED") << L"\n";
    // Failure alone is NEVER evidence of WFP blocking.
    return ok ? 0 : 1;
}
