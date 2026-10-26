// CNG v3.1 lab-only probe: does not use Claude or log any secrets.
// Default only attempts 127.0.0.1:7898. Numeric targets only; no DNS queries.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iostream>
#include <string>
#pragma comment(lib, "Ws2_32.lib")

// The probe intentionally refuses ALL non-loopback targets even when the
// experimental filters are inactive. No public destinations are reachable.
int wmain(int argc, wchar_t** argv) {
    const std::wstring target = (argc > 1 ? argv[1] : L"127.0.0.1");
    int port = 7898;
    if (argc > 2) {
        try { port = std::stoi(argv[2]); }
        catch (...) { std::wcerr << L"Invalid port\n"; return 2; }
    }
    if (port <= 0 || port > 65535) return 2;
    if (argc > 3) { std::wcerr << L"Too many arguments\n"; return 2; }
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2,2), &wsa) != 0) return 3;
    ADDRINFOW hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    ADDRINFOW* addresses = nullptr;
    const auto portText = std::to_wstring(port);
    int result = GetAddrInfoW(target.c_str(), portText.c_str(), &hints, &addresses);
    if (result != 0) {
        std::wcerr << L"Numeric IP required, not a hostname\n";
        WSACleanup();
        return 4;
    }
    bool loopbackOnly = true;
    for (ADDRINFOW* p = addresses; p; p = p->ai_next) {
        if (p->ai_family == AF_INET) {
            const auto* v4 = reinterpret_cast<const sockaddr_in*>(p->ai_addr);
            const unsigned long hostIp = ntohl(v4->sin_addr.s_addr);
            if ((hostIp & 0xFF000000UL) != 0x7F000000UL) loopbackOnly = false;
        } else if (p->ai_family == AF_INET6) {
            const auto* v6 = reinterpret_cast<const sockaddr_in6*>(p->ai_addr);
            const unsigned char* bytes = reinterpret_cast<const unsigned char*>(&v6->sin6_addr);
            bool isLocal = true;
            for (int i = 0; i < 15; ++i) if (bytes[i] != 0) isLocal = false;
            if (bytes[15] != 1) isLocal = false;
            if (!isLocal) loopbackOnly = false;
        } else {
            loopbackOnly = false;
        }
    }
    if (!loopbackOnly) {
        std::wcerr << L"LOOPBACK_ONLY: public/non-loopback target refused before connect\n";
        FreeAddrInfoW(addresses);
        WSACleanup();
        return 5;
    }
    SOCKET sock = INVALID_SOCKET;
    bool connected = false;
    for (ADDRINFOW* p = addresses; p; p = p->ai_next) {
        sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock == INVALID_SOCKET) continue;
        u_long nonblocking = 1;
        ioctlsocket(sock, FIONBIO, &nonblocking);
        const int rv = connect(sock, p->ai_addr, static_cast<int>(p->ai_addrlen));
        if (rv == 0 || WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set writeSet, errorSet;
            FD_ZERO(&writeSet); FD_ZERO(&errorSet);
            FD_SET(sock, &writeSet); FD_SET(sock, &errorSet);
            timeval timeout{3, 0};
            if (select(0, nullptr, &writeSet, &errorSet, &timeout) > 0 && FD_ISSET(sock, &writeSet)) {
                int socketError = 1;
                int errorLength = sizeof(socketError);
                getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&socketError), &errorLength);
                connected = socketError == 0;
            }
        }
        closesocket(sock);
        if (connected) break;
    }
    FreeAddrInfoW(addresses);
    WSACleanup();
    std::wcout << L"TCP_CONNECT_RESULT: " << (connected ? L"CONNECTED" : L"FAILED") << L"\n";
    // This is a test result, not an assertion that a failure was caused by WFP.
    return connected ? 0 : 1;
}
