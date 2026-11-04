// New, separately pinned IPv4 TCP address Probe. Never invoked by the old 30-case oracle.
// cl /nologo /EHsc /W4 /WX /std:c++17 CNG-AddressProbe-Diagnostic-V1.cpp Ws2_32.lib
// Add /DCNG_ADDRESS_DIAGNOSTIC_NONTARGET for the separate non-target identity.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "../a750p0_address_probe_v1.hpp"
#include <algorithm>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#pragma comment(lib,"Ws2_32.lib")
static_assert(sizeof(SOCKET)==sizeof(std::uint64_t),"AMD64 diagnostic only");
namespace {
namespace protocol=cng::p0::address_probe_v1;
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
        std::memcpy(tuple.address.data(),&v4.sin_addr,tuple.address.size());
    } else tuple.family=static_cast<std::uint32_t>(address.ss_family);
}
void Exchange(Recorder& record,SOCKET socket) {
    auto& p=record.packet;u_long nonblocking=1;
    if(record.Call(Stage::Nonblocking,[&]{return ioctlsocket(socket,FIONBIO,&nonblocking);})!=0)return;
    sockaddr_in source{};source.sin_family=AF_INET;source.sin_addr.s_addr=htonl(INADDR_LOOPBACK);source.sin_port=0;
    if(record.Call(Stage::Bind,[&]{return bind(socket,reinterpret_cast<const sockaddr*>(&source),static_cast<int>(sizeof(source)));})!=0)return;
    Local(record,socket,Stage::PreLocal,p.before);if(!protocol::ExactSource(p.before))return;
    sockaddr_in destination{};destination.sin_family=AF_INET;destination.sin_port=htons(static_cast<u_short>(protocol::kPort));
    destination.sin_addr.s_addr=htonl(p.destination==protocol::Destination::Proxy?0x7F000001u:0x7F000002u);
    const int connected=record.Call(Stage::Connect,[&]{return connect(socket,reinterpret_cast<const sockaddr*>(&destination),static_cast<int>(sizeof(destination)));});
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
    Recorder record(p);WinsockOwner winsock;SocketOwner socket;WSADATA data{};
    const auto before=GetTickCount64();const int startup=WSAStartup(MAKEWORD(2,2),&data);const auto after=GetTickCount64();
    p.calls[p.count++]={Stage::Startup,startup,static_cast<std::uint32_t>(startup),after-before};
    if(startup!=0){p.elapsed_ms=GetTickCount64()-record.started;return;}winsock.active=true;
    const auto socketBefore=GetTickCount64();
    socket.value=WSASocketW(AF_INET,SOCK_STREAM,IPPROTO_TCP,nullptr,0,WSA_FLAG_OVERLAPPED|WSA_FLAG_NO_HANDLE_INHERIT);
    const int error=socket.value==INVALID_SOCKET?WSAGetLastError():0;const auto socketAfter=GetTickCount64();
    p.socket_raw=static_cast<std::uint64_t>(socket.value);
    p.calls[p.count++]={Stage::Socket,socket.value==INVALID_SOCKET?-1:0,static_cast<std::uint32_t>(error),socketAfter-socketBefore};
    if(socket.value!=INVALID_SOCKET) {
        Exchange(record,socket.value);Local(record,socket.value,Stage::PostLocal,p.after);
        const SOCKET owned=socket.value;socket.value=INVALID_SOCKET;
        (void)record.Call(Stage::SocketClose,[&]{return closesocket(owned);});
    }
    winsock.active=false;(void)record.Call(Stage::WinsockCleanup,[]{return WSACleanup();});p.elapsed_ms=GetTickCount64()-record.started;
}
bool Arguments(int argc,wchar_t** argv,Packet& packet) {
    if(argc!=6)return false;
    std::vector<std::string> args;
    for(int i=1;i<argc;++i){const std::wstring value(argv[i]);if(value.size()>64)return false;std::string ascii;for(wchar_t c:value){if(c<32||c>126)return false;ascii+=static_cast<char>(c);}args.push_back(ascii);}
    return protocol::ParseArguments(args,packet);
}
}
int wmain(int argc,wchar_t** argv) {
    Packet packet;if(!Arguments(argc,argv,packet)){std::cerr<<"CNG_ADDRESS_PROBE_V1_FIXED_ARGUMENTS_REQUIRED\n";return 2;}
#if defined(CNG_ADDRESS_DIAGNOSTIC_NONTARGET)
    packet.identity=protocol::Identity::NonTarget;
#endif
    try {Run(packet);std::string output;if(!protocol::Format(packet,output)){std::cerr<<"CNG_ADDRESS_PROBE_V1_FORMAT_REJECTED\n";return 3;}std::cout<<output<<std::flush;return protocol::Assess(packet).ExitCode();}
    catch(...){std::cerr<<"CNG_ADDRESS_PROBE_V1_INTERNAL_EXCEPTION\n";return 3;}
}
