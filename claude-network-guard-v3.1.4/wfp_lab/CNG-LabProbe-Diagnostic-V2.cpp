// Independent diagnostic Probe, not installed or accepted by the legacy V3 oracle.
// Build AMD64: cl /nologo /EHsc /W4 /WX /std:c++17 CNG-LabProbe-Diagnostic-V2.cpp Ws2_32.lib
// Add /DCNG_DIAGNOSTIC_NONTARGET for the separately identified non-target binary.
// Only the five fixed loopback tuples are accepted, before Winsock startup.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "../a750p0_probe_diagnostics_v2.hpp"
#include <cstring>
#include <iostream>
#include <string>

#pragma comment(lib,"Ws2_32.lib")
static_assert(sizeof(SOCKET)==sizeof(std::uint64_t),"AMD64 diagnostic review only");

namespace {
namespace protocol=cng::p0::probe_v2;
using protocol::Packet;
using protocol::Stage;

struct WinsockOwner {
    bool active=false;
    ~WinsockOwner(){if(active)(void)WSACleanup();}
};
struct SocketOwner {
    SOCKET value=INVALID_SOCKET;
    ~SocketOwner(){if(value!=INVALID_SOCKET)(void)closesocket(value);}
};

template<class Operation>
int RecordInt(Packet& packet,Stage stage,Operation operation) {
    const ULONGLONG started=GetTickCount64();
    const int returned=operation();
    // WSAGetLastError must be the first API call after a failed operation.
    const int error=returned==SOCKET_ERROR?WSAGetLastError():0;
    const ULONGLONG finished=GetTickCount64();
    auto& record=protocol::At(packet,stage);
    record.attempted=true;record.returned=returned;
    record.wsa_error=static_cast<std::uint32_t>(error);
    record.elapsed_ms=finished-started;
    return returned;
}

bool SelectEndpoint(int argc,wchar_t** argv,Packet& packet) {
    if(argc!=4)return false;
    const std::wstring transport(argv[1]),address(argv[2]),port(argv[3]);
    if(transport==L"--tcp" && address==L"127.0.0.1" && port==L"7898")packet.endpoint=protocol::Endpoint::Tcp4Proxy;
    else if(transport==L"--tcp" && address==L"127.0.0.1" && port==L"7899")packet.endpoint=protocol::Endpoint::Tcp4Other;
    else if(transport==L"--udp" && address==L"127.0.0.1" && port==L"7898")packet.endpoint=protocol::Endpoint::Udp4;
    else if(transport==L"--tcp" && address==L"::1" && port==L"7898")packet.endpoint=protocol::Endpoint::Tcp6;
    else if(transport==L"--udp" && address==L"::1" && port==L"7898")packet.endpoint=protocol::Endpoint::Udp6;
    else return false;
    return true;
}

void CaptureLocalTuple(Packet& packet,SOCKET socket) {
    sockaddr_storage address{};
    int length=static_cast<int>(sizeof(address));
    if(RecordInt(packet,Stage::LocalName,[&]{
        return getsockname(socket,reinterpret_cast<sockaddr*>(&address),&length);
    })!=0)return;
    if(address.ss_family==AF_INET && length==static_cast<int>(sizeof(sockaddr_in))) {
        const auto& v4=*reinterpret_cast<const sockaddr_in*>(&address);
        packet.local_family=4;packet.local_port=ntohs(v4.sin_port);
        constexpr unsigned char loopback[]{127,0,0,1};
        constexpr unsigned char wildcard[4]{};
        if(std::memcmp(&v4.sin_addr,loopback,sizeof(loopback))==0)packet.local_address="127.0.0.1";
        else if(std::memcmp(&v4.sin_addr,wildcard,sizeof(wildcard))==0)packet.local_address="0.0.0.0";
        else packet.local_address="INVALID"; // Refused by the exact tuple schema.
    } else if(address.ss_family==AF_INET6 && length==static_cast<int>(sizeof(sockaddr_in6))) {
        const auto& v6=*reinterpret_cast<const sockaddr_in6*>(&address);
        packet.local_family=6;packet.local_port=ntohs(v6.sin6_port);packet.local_scope=v6.sin6_scope_id;
        constexpr unsigned char loopback[]{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        constexpr unsigned char wildcard[16]{};
        if(std::memcmp(&v6.sin6_addr,loopback,sizeof(loopback))==0)packet.local_address="::1";
        else if(std::memcmp(&v6.sin6_addr,wildcard,sizeof(wildcard))==0)packet.local_address="::";
        else packet.local_address="INVALID";
    }
}

void Exchange(Packet& packet,SOCKET socket,const sockaddr_storage& destination,int length) {
    const auto& endpoint=protocol::kEndpoints[static_cast<std::size_t>(packet.endpoint)];
    if(endpoint.family==6) {
        const DWORD only=1;
        if(RecordInt(packet,Stage::Ipv6Only,[&]{return setsockopt(socket,IPPROTO_IPV6,IPV6_V6ONLY,
            reinterpret_cast<const char*>(&only),static_cast<int>(sizeof(only)));})!=0)return;
    }
    if(endpoint.udp) {
        const DWORD timeout=3000;
        if(RecordInt(packet,Stage::ReceiveTimeout,[&]{return setsockopt(socket,SOL_SOCKET,SO_RCVTIMEO,
            reinterpret_cast<const char*>(&timeout),static_cast<int>(sizeof(timeout)));})!=0)return;
    } else {
        u_long nonblocking=1;
        if(RecordInt(packet,Stage::Nonblocking,[&]{return ioctlsocket(socket,FIONBIO,&nonblocking);})!=0)return;
    }
    const int connected=RecordInt(packet,Stage::Connect,[&]{
        return connect(socket,reinterpret_cast<const sockaddr*>(&destination),length);
    });
    if(connected!=0) {
        if(endpoint.udp || !protocol::PendingConnect(protocol::At(packet,Stage::Connect).wsa_error))return;
        fd_set writable{},excepted{};
        FD_ZERO(&writable);FD_ZERO(&excepted);FD_SET(socket,&writable);FD_SET(socket,&excepted);
        timeval timeout{3,0};
        const int ready=RecordInt(packet,Stage::WaitWritable,[&]{
            return select(0,nullptr,&writable,&excepted,&timeout);
        });
        if(ready<=0)return;
        int error=0;int errorBytes=static_cast<int>(sizeof(error));
        if(RecordInt(packet,Stage::SocketError,[&]{return getsockopt(socket,SOL_SOCKET,SO_ERROR,
            reinterpret_cast<char*>(&error),&errorBytes);})!=0)return;
        if(errorBytes!=static_cast<int>(sizeof(error))) {
            // The portable schema rejects an impossible successful SO_ERROR shape.
            packet.socket_error=65536;return;
        }
        packet.socket_error=static_cast<std::uint32_t>(error);
        if(error!=0)return;
    }
    if(!endpoint.udp)return;
    // A full send return only describes local API acceptance, not peer receipt.
    const int sent=RecordInt(packet,Stage::Send,[&]{
        return send(socket,protocol::kPing,protocol::kPingBytes,0);
    });
    if(sent!=protocol::kPingBytes)return;
    std::array<char,128> reply{};
    const int received=RecordInt(packet,Stage::Receive,[&]{
        return recv(socket,reply.data(),static_cast<int>(reply.size()),0);
    });
    packet.ack_matches=received==protocol::kAckBytes &&
        std::memcmp(reply.data(),protocol::kAck,static_cast<std::size_t>(protocol::kAckBytes))==0;
}

void Run(Packet& packet) {
    const ULONGLONG started=GetTickCount64();
    WinsockOwner winsock;SocketOwner socket;
    WSADATA data{};
    const ULONGLONG startupStarted=GetTickCount64();
    const int startup=WSAStartup(MAKEWORD(2,2),&data);
    // WSAStartup returns its error directly; do not report a stale last-error value.
    const ULONGLONG startupFinished=GetTickCount64();
    protocol::At(packet,Stage::Startup)={true,startup,static_cast<std::uint32_t>(startup),startupFinished-startupStarted};
    if(startup!=0){packet.elapsed_ms=GetTickCount64()-started;return;}
    winsock.active=true;
    const auto& endpoint=protocol::kEndpoints[static_cast<std::size_t>(packet.endpoint)];
    const int family=endpoint.family==4?AF_INET:AF_INET6;
    const ULONGLONG socketStarted=GetTickCount64();
    socket.value=WSASocketW(family,endpoint.udp?SOCK_DGRAM:SOCK_STREAM,endpoint.udp?IPPROTO_UDP:IPPROTO_TCP,
        nullptr,0,WSA_FLAG_OVERLAPPED|WSA_FLAG_NO_HANDLE_INHERIT);
    const int socketError=socket.value==INVALID_SOCKET?WSAGetLastError():0;
    const ULONGLONG socketFinished=GetTickCount64();
    packet.socket_raw=static_cast<std::uint64_t>(socket.value);
    protocol::At(packet,Stage::Socket)={true,socket.value==INVALID_SOCKET?-1:0,
        static_cast<std::uint32_t>(socketError),socketFinished-socketStarted};
    if(socket.value!=INVALID_SOCKET) {
        sockaddr_storage destination{};int destinationBytes=0;
        if(endpoint.family==4) {
            auto& v4=*reinterpret_cast<sockaddr_in*>(&destination);
            v4.sin_family=AF_INET;v4.sin_port=htons(static_cast<u_short>(endpoint.port));
            v4.sin_addr.s_addr=htonl(INADDR_LOOPBACK);destinationBytes=static_cast<int>(sizeof(v4));
        } else {
            auto& v6=*reinterpret_cast<sockaddr_in6*>(&destination);
            v6.sin6_family=AF_INET6;v6.sin6_port=htons(static_cast<u_short>(endpoint.port));
            v6.sin6_addr.u.Byte[15]=1;destinationBytes=static_cast<int>(sizeof(v6));
        }
        Exchange(packet,socket.value,destination,destinationBytes);
        CaptureLocalTuple(packet,socket.value);
        const SOCKET owned=socket.value;socket.value=INVALID_SOCKET;
        (void)RecordInt(packet,Stage::SocketClose,[&]{return closesocket(owned);});
    }
    winsock.active=false;
    (void)RecordInt(packet,Stage::WinsockCleanup,[]{return WSACleanup();});
    packet.elapsed_ms=GetTickCount64()-started;
}
} // namespace

int wmain(int argc,wchar_t** argv) {
    Packet packet;
#if defined(CNG_DIAGNOSTIC_NONTARGET)
    packet.identity=protocol::Identity::NonTarget;
#endif
    if(!SelectEndpoint(argc,argv,packet)) {
        std::cerr << "CNG_PROBE_DIAGNOSTICS_V2_FIXED_FIVE_LOOPBACK_TUPLES_REQUIRED\n";
        return 2; // No Winsock startup, socket or destination resolution occurred.
    }
    try {
        Run(packet);
        std::string output;
        if(!protocol::Format(packet,output)) {
            if(protocol::FormatRejectedEvidence(packet,output))
                std::cout << output << std::flush;
            std::cerr << "CNG_PROBE_DIAGNOSTICS_V2_INTERNAL_SCHEMA_ERROR\n";return 3;
        }
        std::cout << output;
        return protocol::Assess(packet).ExitCode();
    } catch(...) {
        std::cerr << "CNG_PROBE_DIAGNOSTICS_V2_INTERNAL_EXCEPTION\n";return 3;
    }
}
