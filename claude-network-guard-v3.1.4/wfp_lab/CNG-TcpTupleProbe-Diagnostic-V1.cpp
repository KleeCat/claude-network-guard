// New, separately pinned explicit-local-tuple IPv4/IPv6 TCP Probe. Never invoked by the old 30-case oracle.
// cl /nologo /EHsc /W4 /WX /std:c++17 CNG-TcpTupleProbe-Diagnostic-V1.cpp Ws2_32.lib
// Add /DCNG_TCP_TUPLE_DIAGNOSTIC_NONTARGET for the separate non-target identity.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "../a750p0_tcp_tuple_probe_v1.hpp"
#include <algorithm>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#pragma comment(lib,"Ws2_32.lib")
static_assert(sizeof(SOCKET)==sizeof(std::uint64_t),"AMD64 diagnostic only");
static_assert(sizeof(int)==4,"Winsock option ABI requires four-byte int");
namespace {
namespace protocol=cng::p0::tcp_tuple_probe_v1;
using protocol::Packet;using protocol::Stage;
struct WinsockOwner {bool active=false;~WinsockOwner(){if(active)(void)WSACleanup();}};
struct SocketOwner {SOCKET value=INVALID_SOCKET;~SocketOwner(){if(value!=INVALID_SOCKET)(void)closesocket(value);}};
struct Recorder {
    Packet& packet;ULONGLONG started;
    explicit Recorder(Packet& p):packet(p),started(GetTickCount64()){}
    template<class Operation> int Call(Stage stage,Operation operation) {
        if(packet.count>=protocol::kMaximumCalls){packet.truncated=true;return SOCKET_ERROR;}
        const auto before=GetTickCount64();const int returned=operation();
        const int error=returned==SOCKET_ERROR?WSAGetLastError():0;
        const auto after=GetTickCount64();packet.calls[packet.count++]={stage,returned,static_cast<std::uint32_t>(error),after-before};return returned;
    }
    bool FlowRoom() {
        // Reserve post-getsockname, closesocket and WSACleanup; each loop needs wait+I/O.
        if(packet.count+2>protocol::kMaximumCalls-3){packet.truncated=true;return false;}
        if(GetTickCount64()-started>=protocol::kExchangeBudgetMs){packet.budget_exhausted=true;return false;}
        return true;
    }
    int Wait(SOCKET socket,Stage stage,bool write) {
        fd_set ready{},excepted{};FD_ZERO(&ready);FD_ZERO(&excepted);FD_SET(socket,&ready);FD_SET(socket,&excepted);
        const auto elapsed=GetTickCount64()-started;
        const auto remaining=elapsed<protocol::kExchangeBudgetMs?protocol::kExchangeBudgetMs-elapsed:0;
        timeval timeout{static_cast<long>(remaining/1000),static_cast<long>((remaining%1000)*1000)};
        return Call(stage,[&]{return select(0,write?nullptr:&ready,write?&ready:nullptr,&excepted,&timeout);});
    }
};
void Local(Recorder& record,SOCKET socket,Stage stage,protocol::Tuple& tuple) {
    tuple={};sockaddr_storage address{};int length=static_cast<int>(sizeof(address));
    if(record.Call(stage,[&]{return getsockname(socket,reinterpret_cast<sockaddr*>(&address),&length);})!=0)return;
    if(address.ss_family==AF_INET&&length==static_cast<int>(sizeof(sockaddr_in))) {
        const auto& v4=*reinterpret_cast<const sockaddr_in*>(&address);tuple.family=4;tuple.port=ntohs(v4.sin_port);
        std::memcpy(tuple.address.data(),&v4.sin_addr,sizeof(v4.sin_addr));
    } else if(address.ss_family==AF_INET6&&length==static_cast<int>(sizeof(sockaddr_in6))) {
        const auto& v6=*reinterpret_cast<const sockaddr_in6*>(&address);tuple.family=6;tuple.scope=v6.sin6_scope_id;tuple.port=ntohs(v6.sin6_port);
        std::memcpy(tuple.address.data(),&v6.sin6_addr,sizeof(v6.sin6_addr));
    } else tuple.family=static_cast<std::uint32_t>(address.ss_family);
}
void Exchange(Recorder& record,SOCKET socket) {
    auto& p=record.packet;u_long nonblocking=1;
    if(record.Call(Stage::Nonblocking,[&]{return ioctlsocket(socket,FIONBIO,&nonblocking);})!=0)return;
    const bool ipv6=p.destination==protocol::Destination::Tcp6;
    if(ipv6) {
        const int enabled=1;
        p.ipv6_only_value=static_cast<std::uint32_t>(enabled);p.ipv6_only_bytes=static_cast<std::uint32_t>(sizeof(enabled));
        if(record.Call(Stage::Ipv6Only,[&]{return setsockopt(socket,IPPROTO_IPV6,IPV6_V6ONLY,reinterpret_cast<const char*>(&enabled),static_cast<int>(sizeof(enabled)));})!=0)return;
    }
    sockaddr_in source4{},destination4{};sockaddr_in6 source6{},destination6{};
    const sockaddr* source=nullptr;const sockaddr* destination=nullptr;int addressBytes=0;
    if(ipv6) {
        source6.sin6_family=AF_INET6;source6.sin6_addr.u.Byte[15]=1;source6.sin6_scope_id=0;source6.sin6_port=0;
        destination6=source6;destination6.sin6_port=htons(static_cast<u_short>(protocol::Port(p.destination)));
        source=reinterpret_cast<const sockaddr*>(&source6);destination=reinterpret_cast<const sockaddr*>(&destination6);addressBytes=static_cast<int>(sizeof(source6));
    } else {
        source4.sin_family=AF_INET;source4.sin_addr.s_addr=htonl(INADDR_LOOPBACK);source4.sin_port=0;
        destination4=source4;destination4.sin_port=htons(static_cast<u_short>(protocol::Port(p.destination)));
        source=reinterpret_cast<const sockaddr*>(&source4);destination=reinterpret_cast<const sockaddr*>(&destination4);addressBytes=static_cast<int>(sizeof(source4));
    }
    if(record.Call(Stage::Bind,[&]{return bind(socket,source,addressBytes);})!=0)return;
    Local(record,socket,Stage::PreLocal,p.before);if(!protocol::ExactSource(p.before,p.destination))return;
    const int connected=record.Call(Stage::Connect,[&]{return connect(socket,destination,addressBytes);});
    if(connected!=0) {
        const auto error=p.calls[p.count-1].wsa_error;if(!protocol::Pending(error))return;
        if(record.Wait(socket,Stage::WaitConnect,true)<=0)return;
        int socketError=0;int length=static_cast<int>(sizeof(socketError));
        const int returned=record.Call(Stage::SocketError,[&]{return getsockopt(socket,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&socketError),&length);});
        p.socket_error=static_cast<std::uint32_t>(socketError);p.socket_error_bytes=static_cast<std::uint32_t>(length);
        if(returned!=0||length!=static_cast<int>(sizeof(socketError))||socketError!=0)return;
    }
    const auto request=protocol::Request(p.run_nonce,p.invocation),ack=protocol::Ack(p.run_nonce,p.invocation);
    while(p.sent_bytes<request.size()) {
        if(!record.FlowRoom()||record.Wait(socket,Stage::WaitSend,true)<=0)return;
        const int sent=record.Call(Stage::Send,[&]{return send(socket,request.data()+p.sent_bytes,static_cast<int>(request.size()-p.sent_bytes),0);});
        if(sent==SOCKET_ERROR){if(p.calls[p.count-1].wsa_error==WSAEWOULDBLOCK)continue;return;}
        if(sent<=0)return;
        p.sent_bytes+=static_cast<std::uint32_t>(sent);
    }
    std::array<char,51> reply{};
    while(p.received.size()<ack.size()) {
        if(!record.FlowRoom()||record.Wait(socket,Stage::WaitReceive,false)<=0)return;
        const int received=record.Call(Stage::Receive,[&]{return recv(socket,reply.data(),static_cast<int>(ack.size()+1-p.received.size()),0);});
        if(received==SOCKET_ERROR){if(p.calls[p.count-1].wsa_error==WSAEWOULDBLOCK)continue;return;}
        if(received<=0)return;
        p.received.append(reply.data(),static_cast<std::size_t>(received));
        if(p.received.size()>ack.size())return;
    }
}
void Run(Packet& p) {
    p.raw_protocol=static_cast<std::uint32_t>(IPPROTO_TCP);
    Recorder record(p);WinsockOwner winsock;SocketOwner socket;WSADATA data{};
    const auto before=GetTickCount64();const int startup=WSAStartup(MAKEWORD(2,2),&data);const auto after=GetTickCount64();
    p.calls[p.count++]={Stage::Startup,startup,static_cast<std::uint32_t>(startup),after-before};
    if(startup!=0){p.elapsed_ms=GetTickCount64()-record.started;return;}winsock.active=true;
    const auto socketBefore=GetTickCount64();
    socket.value=WSASocketW(p.destination==protocol::Destination::Tcp6?AF_INET6:AF_INET,SOCK_STREAM,IPPROTO_TCP,nullptr,0,WSA_FLAG_OVERLAPPED|WSA_FLAG_NO_HANDLE_INHERIT);
    const int error=socket.value==INVALID_SOCKET?WSAGetLastError():0;const auto socketAfter=GetTickCount64();
    p.socket_raw=static_cast<std::uint64_t>(socket.value);
    p.calls[p.count++]={Stage::Socket,socket.value==INVALID_SOCKET?-1:0,static_cast<std::uint32_t>(error),socketAfter-socketBefore};
    if(socket.value!=INVALID_SOCKET) {
        Exchange(record,socket.value);Local(record,socket.value,Stage::PostLocal,p.after);
        const SOCKET owned=socket.value;
        if(record.Call(Stage::SocketClose,[&]{return closesocket(owned);})==0)socket.value=INVALID_SOCKET;
    }
    if(record.Call(Stage::WinsockCleanup,[]{return WSACleanup();})==0) {
        winsock.active=false;socket.value=INVALID_SOCKET;
    }
    // Failed cleanup leaves the owners armed for a final best-effort destructor
    // attempt. Such an unrecorded retry never makes the trace complete.
    p.elapsed_ms=GetTickCount64()-record.started;
}
bool Arguments(int argc,wchar_t** argv,Packet& packet) {
    if(argc!=6)return false;
    std::vector<std::string> args;
    for(int i=1;i<argc;++i){const std::wstring value(argv[i]);if(value.size()>64)return false;std::string ascii;for(wchar_t c:value){if(c<32||c>126)return false;ascii+=static_cast<char>(c);}args.push_back(ascii);}
    return protocol::ParseArguments(args,packet);
}
}
int wmain(int argc,wchar_t** argv) {
    Packet packet;if(!Arguments(argc,argv,packet)){std::cerr<<"CNG_TCP_TUPLE_PROBE_V1_FIXED_ARGUMENTS_REQUIRED\n";return 2;}
#if defined(CNG_TCP_TUPLE_DIAGNOSTIC_NONTARGET)
    packet.identity=protocol::Identity::NonTarget;
#endif
    try {Run(packet);std::string output;if(!protocol::Format(packet,output)){std::cerr<<"CNG_TCP_TUPLE_PROBE_V1_FORMAT_REJECTED\n";return 3;}std::cout<<output<<std::flush;return protocol::Assess(packet).ExitCode();}
    catch(...){std::cerr<<"CNG_TCP_TUPLE_PROBE_V1_INTERNAL_EXCEPTION\n";return 3;}
}
