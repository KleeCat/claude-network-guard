#pragma once
// Source-only owned loopback listener. CI may compile this header, never run it.
// Endpoint ownership and a cooperative heartbeat are observations, not a hard
// liveness/deadline guarantee or independent WFP filter attribution.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include "a750p0_supervised_worker_windows.hpp"
#include <cstring>
#include <memory>

#pragma comment(lib,"Ws2_32.lib")
#pragma comment(lib,"Iphlpapi.lib")

namespace cng::p0::listener {
namespace detail {
using native::Error;
using native::Handle;
inline void Check(bool ok,const char* label,DWORD code=ERROR_INVALID_DATA) {
    if(!ok) throw Error(label,code);
}
inline void SocketCheck(bool ok,const char* label) {
    if(!ok) throw Error(label,static_cast<DWORD>(WSAGetLastError()));
}
inline bool V4Loopback(DWORD address) noexcept {
    constexpr unsigned char expected[]{127,0,0,1};
    return std::memcmp(&address,expected,sizeof(expected))==0;
}
inline bool V6Loopback(const unsigned char* address) noexcept {
    constexpr unsigned char expected[]{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    return std::memcmp(address,expected,sizeof(expected))==0;
}
inline bool V6Wildcard(const unsigned char* address) noexcept {
    constexpr unsigned char expected[16]{};
    return std::memcmp(address,expected,sizeof(expected))==0;
}
inline unsigned Port(DWORD value) noexcept {
    return static_cast<unsigned>(ntohs(static_cast<u_short>(value & 0xffffu)));
}
// Bounded allocations/retries. System calls themselves have no hard timeout.
template<class Table,class Row,class Query> std::vector<Row> ReadRows(Query query) {
    DWORD bytes=0;
    DWORD code=query(nullptr,&bytes);
    Check(code==ERROR_INSUFFICIENT_BUFFER,"listener_table_size",code);
    for(unsigned attempt=0;attempt<4;++attempt) {
        Check(bytes>=offsetof(Table,table) && bytes<=4u*1024u*1024u,
              "listener_table_size_bound");
        const DWORD capacity=bytes;
        std::vector<std::max_align_t> storage((bytes+sizeof(std::max_align_t)-1)/sizeof(std::max_align_t));
        code=query(storage.data(),&bytes);
        if(code==ERROR_INSUFFICIENT_BUFFER) continue;
        Check(code==NO_ERROR,"listener_owner_table_query",code);
        Check(bytes<=capacity && bytes>=offsetof(Table,table),"listener_owner_table_shape");
        const auto* raw=reinterpret_cast<const unsigned char*>(storage.data());
        DWORD count=0;std::memcpy(&count,raw,sizeof(count));
        Check(count<=(bytes-offsetof(Table,table))/sizeof(Row),"listener_owner_table_count");
        std::vector<Row> rows(count);
        if(count) std::memcpy(rows.data(),raw+offsetof(Table,table),static_cast<std::size_t>(count)*sizeof(Row));
        return rows;
    }
    throw Error("listener_owner_table_changed_repeatedly",ERROR_INSUFFICIENT_BUFFER);
}
struct EndpointObservation {
    std::array<unsigned,5> exact{};
    bool conflict=false;
    bool OwnedExactly() const noexcept {
        if(conflict)return false;
        for(auto count:exact)if(count!=1)return false;
        return true;
    }
    bool Released() const noexcept {
        if(conflict)return false;
        for(auto count:exact)if(count!=0)return false;
        return true;
    }
};
inline EndpointObservation ObserveEndpoints(DWORD expectedPid,bool allTcpStates=false) {
    EndpointObservation result;
    const auto tableClass=allTcpStates?TCP_TABLE_OWNER_PID_ALL:TCP_TABLE_OWNER_PID_LISTENER;
    const auto tcp4=ReadRows<MIB_TCPTABLE_OWNER_PID,MIB_TCPROW_OWNER_PID>([&](void* p,DWORD* n){
        return GetExtendedTcpTable(p,n,FALSE,AF_INET,tableClass,0);});
    const auto tcp6=ReadRows<MIB_TCP6TABLE_OWNER_PID,MIB_TCP6ROW_OWNER_PID>([&](void* p,DWORD* n){
        return GetExtendedTcpTable(p,n,FALSE,AF_INET6,tableClass,0);});
    const auto udp4=ReadRows<MIB_UDPTABLE_OWNER_PID,MIB_UDPROW_OWNER_PID>([](void* p,DWORD* n){
        return GetExtendedUdpTable(p,n,FALSE,AF_INET,UDP_TABLE_OWNER_PID,0);});
    const auto udp6=ReadRows<MIB_UDP6TABLE_OWNER_PID,MIB_UDP6ROW_OWNER_PID>([](void* p,DWORD* n){
        return GetExtendedUdpTable(p,n,FALSE,AF_INET6,UDP_TABLE_OWNER_PID,0);});
    for(const auto& row:tcp4) {
        const auto port=Port(row.dwLocalPort);
        if(port!=7898 && port!=7899)continue;
        if(row.dwLocalAddr==0)result.conflict=true;
        if(!V4Loopback(row.dwLocalAddr))continue;
        ++result.exact[port==7898?0:1];
        if(row.dwState!=MIB_TCP_STATE_LISTEN || (expectedPid && row.dwOwningPid!=expectedPid))result.conflict=true;
    }
    for(const auto& row:tcp6) {
        const auto port=Port(row.dwLocalPort);
        if(port!=7898 && port!=7899)continue;
        if(V6Wildcard(row.ucLocalAddr))result.conflict=true;
        if(port!=7898 || !V6Loopback(row.ucLocalAddr))continue;
        ++result.exact[3];
        if(row.dwLocalScopeId!=0 || row.dwState!=MIB_TCP_STATE_LISTEN ||
           (expectedPid && row.dwOwningPid!=expectedPid))result.conflict=true;
    }
    for(const auto& row:udp4) {
        if(Port(row.dwLocalPort)!=7898)continue;
        if(row.dwLocalAddr==0)result.conflict=true;
        if(!V4Loopback(row.dwLocalAddr))continue;
        ++result.exact[2];
        if(expectedPid && row.dwOwningPid!=expectedPid)result.conflict=true;
    }
    for(const auto& row:udp6) {
        if(Port(row.dwLocalPort)!=7898)continue;
        if(V6Wildcard(row.ucLocalAddr))result.conflict=true;
        if(!V6Loopback(row.ucLocalAddr))continue;
        ++result.exact[4];
        if(row.dwLocalScopeId!=0 || (expectedPid && row.dwOwningPid!=expectedPid))result.conflict=true;
    }
    return result;
}
struct Shared {
    DWORD magic=0xC7505101,bytes=static_cast<DWORD>(sizeof(Shared)),parent_pid=0,listener_pid=0;
    ULONGLONG parent_created=0,listener_created=0;
    alignas(8) volatile LONG64 heartbeat_ms=0;
    DWORD service_error=0,socket_close_error=0,winsock_cleanup_error=0;
};
struct View {
    Shared* value=nullptr;
    explicit View(HANDLE mapping):value(static_cast<Shared*>(MapViewOfFile(mapping,
        FILE_MAP_READ|FILE_MAP_WRITE,0,0,sizeof(Shared)))) {
        native::Require(value!=nullptr,"listener_shared_mapping_view");
    }
    ~View(){if(value)UnmapViewOfFile(value);}
};
struct Socket {
    SOCKET value=INVALID_SOCKET;
    Socket()=default;Socket(const Socket&)=delete;Socket& operator=(const Socket&)=delete;
    ~Socket(){(void)Close();}
    DWORD Close() noexcept {
        if(value==INVALID_SOCKET)return 0;
        const SOCKET owned=value;value=INVALID_SOCKET;
        return closesocket(owned)==0?0:static_cast<DWORD>(WSAGetLastError());
    }
};
inline void PrepareSocket(Socket& endpoint,bool v6,bool tcp,unsigned short port) {
    endpoint.value=WSASocketW(v6?AF_INET6:AF_INET,tcp?SOCK_STREAM:SOCK_DGRAM,
        tcp?IPPROTO_TCP:IPPROTO_UDP,nullptr,0,WSA_FLAG_OVERLAPPED|WSA_FLAG_NO_HANDLE_INHERIT);
    SocketCheck(endpoint.value!=INVALID_SOCKET,"listener_socket_create");
    const BOOL exclusive=TRUE;
    SocketCheck(setsockopt(endpoint.value,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,
        reinterpret_cast<const char*>(&exclusive),sizeof(exclusive))==0,"listener_exclusive_bind_option");
    if(v6) {
        const DWORD only=1;
        SocketCheck(setsockopt(endpoint.value,IPPROTO_IPV6,IPV6_V6ONLY,
            reinterpret_cast<const char*>(&only),sizeof(only))==0,"listener_ipv6_only_option");
        sockaddr_in6 address{};address.sin6_family=AF_INET6;address.sin6_port=htons(port);
        address.sin6_addr.u.Byte[15]=1;
        SocketCheck(bind(endpoint.value,reinterpret_cast<const sockaddr*>(&address),sizeof(address))==0,
                    "listener_exact_ipv6_bind");
    } else {
        sockaddr_in address{};address.sin_family=AF_INET;address.sin_port=htons(port);
        address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        SocketCheck(bind(endpoint.value,reinterpret_cast<const sockaddr*>(&address),sizeof(address))==0,
                    "listener_exact_ipv4_bind");
    }
    u_long nonblocking=1;
    SocketCheck(ioctlsocket(endpoint.value,FIONBIO,&nonblocking)==0,"listener_nonblocking_socket");
    if(tcp)SocketCheck(listen(endpoint.value,16)==0,"listener_listen");
}
inline bool LoopbackPeer(const sockaddr_storage& peer) noexcept {
    if(peer.ss_family==AF_INET) {
        const auto* v4=reinterpret_cast<const sockaddr_in*>(&peer);
        return V4Loopback(v4->sin_addr.s_addr);
    }
    if(peer.ss_family==AF_INET6) {
        const auto* v6=reinterpret_cast<const sockaddr_in6*>(&peer);
        return v6->sin6_scope_id==0 && V6Loopback(v6->sin6_addr.u.Byte);
    }
    return false;
}
inline void ServiceSocket(Socket& endpoint,bool tcp) {
    sockaddr_storage peer{};int peerSize=static_cast<int>(sizeof(peer));
    if(tcp) {
        Socket accepted;accepted.value=accept(endpoint.value,reinterpret_cast<sockaddr*>(&peer),&peerSize);
        if(accepted.value==INVALID_SOCKET && WSAGetLastError()==WSAEWOULDBLOCK)return;
        SocketCheck(accepted.value!=INVALID_SOCKET,"listener_accept");
        Check(LoopbackPeer(peer),"listener_nonloopback_tcp_peer");
        const DWORD close=accepted.Close();Check(!close,"listener_accepted_socket_close",close);
        return;
    }
    std::array<char,128> buffer{};
    const int received=recvfrom(endpoint.value,buffer.data(),static_cast<int>(buffer.size()),0,
        reinterpret_cast<sockaddr*>(&peer),&peerSize);
    if(received==SOCKET_ERROR && WSAGetLastError()==WSAEWOULDBLOCK)return;
    SocketCheck(received!=SOCKET_ERROR,"listener_udp_receive");
    constexpr char ping[]="CNG_LAB_PING_001",ack[]="CNG_LAB_ACK_001";
    Check(LoopbackPeer(peer) && received==static_cast<int>(sizeof(ping)-1) &&
          std::memcmp(buffer.data(),ping,sizeof(ping)-1)==0,"listener_exact_udp_ping");
    SocketCheck(sendto(endpoint.value,ack,static_cast<int>(sizeof(ack)-1),0,reinterpret_cast<const sockaddr*>(&peer),peerSize)
                ==static_cast<int>(sizeof(ack)-1),"listener_exact_udp_ack");
}
inline int RunRole(const std::array<HANDLE,4>& handles,const native::Settings& limits) {
    View view(handles[0]);auto& state=*view.value;
    Check(state.magic==0xC7505101 && state.bytes==sizeof(Shared) &&
        state.parent_pid==GetProcessId(handles[3]) && state.parent_created==native::Created(handles[3]) &&
        state.listener_pid==GetCurrentProcessId() && state.listener_created==native::Created(GetCurrentProcess()),
        "listener_protocol_identity");
    native::VerifyImage(GetCurrentProcess(),limits);
    std::array<Socket,5> endpoints;
    bool winsock=false;
    try {
        WSADATA data{};const int opened=WSAStartup(MAKEWORD(2,2),&data);
        Check(opened==0,"listener_winsock_start",static_cast<DWORD>(opened));winsock=true;
        Check(data.wVersion==MAKEWORD(2,2),"listener_winsock_version");
        PrepareSocket(endpoints[0],false,true,7898);PrepareSocket(endpoints[1],false,true,7899);
        PrepareSocket(endpoints[2],false,false,7898);PrepareSocket(endpoints[3],true,true,7898);
        PrepareSocket(endpoints[4],true,false,7898);
        InterlockedExchange64(&state.heartbeat_ms,static_cast<LONG64>(GetTickCount64()));
        native::Require(SetEvent(handles[1])!=FALSE,"listener_ready");
        const auto started=GetTickCount64();
        while(true) {
            const DWORD parent=WaitForSingleObject(handles[3],0),stop=WaitForSingleObject(handles[2],0);
            Check(parent==WAIT_TIMEOUT,"listener_parent_exited",ERROR_PROCESS_ABORTED);
            if(stop==WAIT_OBJECT_0)break;
            Check(stop==WAIT_TIMEOUT,"listener_stop_event_invalid");
            Check(native::Remaining(started,180000)>0,"listener_maximum_lifetime",WAIT_TIMEOUT);
            fd_set readable;FD_ZERO(&readable);
            for(const auto& socket:endpoints)FD_SET(socket.value,&readable);
            timeval timeout{0,100000};
            const int ready=select(0,&readable,nullptr,nullptr,&timeout);
            SocketCheck(ready!=SOCKET_ERROR,"listener_select");
            for(std::size_t i=0;i<endpoints.size();++i)
                if(FD_ISSET(endpoints[i].value,&readable))ServiceSocket(endpoints[i],i==0 || i==1 || i==3);
            InterlockedExchange64(&state.heartbeat_ms,static_cast<LONG64>(GetTickCount64()));
        }
    } catch(const Error& error) {state.service_error=error.code?error.code:ERROR_INVALID_DATA;}
      catch(...) {state.service_error=ERROR_UNHANDLED_EXCEPTION;}
    for(auto& socket:endpoints) {
        const DWORD code=socket.Close();if(code && !state.socket_close_error)state.socket_close_error=code;
    }
    if(winsock && WSACleanup()!=0)state.winsock_cleanup_error=static_cast<DWORD>(WSAGetLastError());
    return state.service_error || state.socket_close_error || state.winsock_cleanup_error?84:0;
}
} // namespace detail

struct ListenerIdentity {DWORD pid=0;ULONGLONG created=0;};
// Workers can verify this immutable identity without inheriting a control handle.
inline void VerifyOwnedListener(const ListenerIdentity& identity,const wchar_t* executable_name) {
    detail::Check(identity.pid && identity.created,"listener_identity_required");
    native::Handle pinned(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,identity.pid));
    native::Require(pinned.Valid(),"listener_identity_open");
    detail::Check(GetProcessId(pinned.value)==identity.pid && native::Created(pinned.value)==identity.created &&
        WaitForSingleObject(pinned.value,0)==WAIT_TIMEOUT,"listener_identity_alive");
    native::VerifyImage(pinned.value,{executable_name,5000,5000});
    detail::Check(detail::ObserveEndpoints(identity.pid).OwnedExactly(),"listener_exact_five_endpoint_owners");
    detail::Check(WaitForSingleObject(pinned.value,0)==WAIT_TIMEOUT,"listener_alive_after_owner_snapshot");
}
struct ListenerStopReport {
    bool attempted=false,no_child_created=false,process_stopped=false,job_empty=false,endpoints_released=false;
    bool forced_termination=false;
    DWORD exit_code=STILL_ACTIVE,signal_error=0,terminate_error=0,wait_error=0,job_error=0,close_error=0;
    DWORD service_error=0,socket_close_error=0,winsock_cleanup_error=0,endpoint_query_error=0;
    bool Succeeded() const noexcept {
        return attempted && process_stopped && job_empty && endpoints_released && !forced_termination &&
            exit_code==0 && !signal_error && !terminate_error && !wait_error && !job_error && !close_error &&
            !service_error && !socket_close_error && !winsock_cleanup_error && !endpoint_query_error;
    }
};
class ListenerSession {
    native::Settings limits_;
    native::Handle image_,mapping_,ready_,stop_,parent_,process_,thread_;
    std::unique_ptr<native::Job> job_;
    std::unique_ptr<detail::View> view_;
    ListenerIdentity identity_{};
    bool started_=false,stop_done_=false;
    ListenerStopReport stop_result_{};
public:
    explicit ListenerSession(const wchar_t* executable_name):limits_{executable_name,5000,5000}{}
    ListenerSession(const ListenerSession&)=delete;ListenerSession& operator=(const ListenerSession&)=delete;
    ~ListenerSession(){if(process_.Valid() && !stop_done_)(void)Stop();}
    ListenerIdentity Identity() const noexcept {return identity_;}
    void Start() {
        detail::Check(!started_,"listener_started_once");started_=true;
        const auto exe=native::OwnExe(limits_);
        image_=native::Handle(CreateFileW(exe.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                                         FILE_ATTRIBUTE_NORMAL,nullptr));
        native::Require(image_.Valid(),"listener_self_image_pin");
        SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
        mapping_=native::Handle(CreateFileMappingW(INVALID_HANDLE_VALUE,&sa,PAGE_READWRITE,0,
                                                   sizeof(detail::Shared),nullptr));
        native::Require(mapping_.Valid(),"listener_anonymous_mapping");
        view_=std::make_unique<detail::View>(mapping_.value);
        auto& state=*new(view_->value)detail::Shared{};
        state.parent_pid=GetCurrentProcessId();state.parent_created=native::Created(GetCurrentProcess());
        ready_=native::Event();stop_=native::Event();parent_=native::SelfObservation();
        job_=std::make_unique<native::Job>();
        std::array<HANDLE,4> allowed{mapping_.value,ready_.value,stop_.value,parent_.value};
        SIZE_T bytes=0;
        native::Require(!InitializeProcThreadAttributeList(nullptr,2,0,&bytes) &&
            GetLastError()==ERROR_INSUFFICIENT_BUFFER,"listener_handle_list_size");
        std::vector<std::max_align_t> storage((bytes+sizeof(std::max_align_t)-1)/sizeof(std::max_align_t));
        auto* list=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        native::Require(InitializeProcThreadAttributeList(list,2,0,&bytes)!=FALSE,"listener_handle_list_init");
        struct DeleteList {LPPROC_THREAD_ATTRIBUTE_LIST value;~DeleteList(){DeleteProcThreadAttributeList(value);}} cleanup{list};
        native::Require(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            allowed.data(),sizeof(allowed),nullptr,nullptr)!=FALSE,"listener_exact_handle_list");
        native::Require(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,
            &job_->handle.value,sizeof(HANDLE),nullptr,nullptr)!=FALSE,"listener_job_assigned_at_creation");
        std::wstring command=L"\""+exe+L"\" --p0-listener";
        for(HANDLE handle:allowed)command+=L" "+std::to_wstring(reinterpret_cast<ULONG_PTR>(handle));
        std::vector<wchar_t> buffer(command.begin(),command.end());buffer.push_back(L'\0');
        STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.lpAttributeList=list;
        PROCESS_INFORMATION pi{};
        native::Require(CreateProcessW(exe.c_str(),buffer.data(),nullptr,nullptr,TRUE,
            CREATE_SUSPENDED|DETACHED_PROCESS|EXTENDED_STARTUPINFO_PRESENT,nullptr,nullptr,
            &si.StartupInfo,&pi)!=FALSE,"listener_create_suspended_self");
        process_=native::Handle(pi.hProcess);thread_=native::Handle(pi.hThread);
        identity_={pi.dwProcessId,native::Created(process_.value)};
        native::VerifyImage(process_.value,limits_);
        detail::Check(native::InJob(process_.value,job_->handle.value),"listener_created_in_job_before_resume");
        state.listener_pid=identity_.pid;state.listener_created=identity_.created;
        native::Require(ResumeThread(thread_.value)==1,"listener_resume_once");
        native::Require(thread_.Close(),"listener_thread_handle_close");
        HANDLE waiters[]{process_.value,ready_.value};
        detail::Check(WaitForMultipleObjects(2,waiters,FALSE,5000)==WAIT_OBJECT_0+1,
                      "listener_bounded_readiness",WAIT_TIMEOUT);
        Verify();
    }
    void Verify() const {
        detail::Check(started_ && !stop_done_ && process_.Valid() && view_ && job_,"listener_session_required");
        detail::Check(GetProcessId(process_.value)==identity_.pid && native::Created(process_.value)==identity_.created &&
            WaitForSingleObject(process_.value,0)==WAIT_TIMEOUT && job_->Active()==1 &&
            native::InJob(process_.value,job_->handle.value),"listener_pinned_owned_process");
        VerifyOwnedListener(identity_,limits_.executable_name);
        const LONG64 heartbeat=InterlockedCompareExchange64(&view_->value->heartbeat_ms,0,0);
        const auto now=GetTickCount64();
        detail::Check(heartbeat>0 && now>=static_cast<ULONGLONG>(heartbeat) &&
            now-static_cast<ULONGLONG>(heartbeat)<=2000,"listener_heartbeat_fresh",WAIT_TIMEOUT);
    }
    ListenerStopReport Stop() noexcept {
        if(stop_done_)return stop_result_;
        stop_done_=true;auto& out=stop_result_;out.attempted=process_.Valid();
        if(!out.attempted) {out.no_child_created=true;return out;}
        const auto started=GetTickCount64();
        if(!stop_.Valid() || !SetEvent(stop_.value))out.signal_error=GetLastError();
        DWORD wait=WaitForSingleObject(process_.value,3000);
        if(wait!=WAIT_OBJECT_0) {
            out.forced_termination=true;
            // The held exact child handle remains valid even if assignment failed.
            if(!TerminateProcess(process_.value,85))out.terminate_error=GetLastError();
            wait=WaitForSingleObject(process_.value,native::Remaining(started,5000));
        }
        out.process_stopped=wait==WAIT_OBJECT_0;
        if(!out.process_stopped)out.wait_error=wait==WAIT_FAILED?GetLastError():WAIT_TIMEOUT;
        if(out.process_stopped && !GetExitCodeProcess(process_.value,&out.exit_code))out.wait_error=GetLastError();
        try {out.job_empty=job_ && job_->EmptyBefore(started,5000);}
        catch(const native::Error& error){out.job_error=error.code?error.code:ERROR_INVALID_DATA;}
        catch(...){out.job_error=ERROR_UNHANDLED_EXCEPTION;}
        if(out.process_stopped && view_) {
            out.service_error=view_->value->service_error;
            out.socket_close_error=view_->value->socket_close_error;
            out.winsock_cleanup_error=view_->value->winsock_cleanup_error;
        }
        if(out.process_stopped) {
            // Include accepted/closing/TIME_WAIT rows. An empty LISTENER table
            // alone does not show that an exclusive endpoint has been released.
            try {out.endpoints_released=detail::ObserveEndpoints(0,true).Released();}
            catch(const native::Error& error){out.endpoint_query_error=error.code?error.code:ERROR_INVALID_DATA;}
            catch(...){out.endpoint_query_error=ERROR_UNHANDLED_EXCEPTION;}
        }
        // Observe held process and Job before closing the rescue handle.
        if(job_ && !job_->handle.Close())out.close_error=GetLastError();
        if(view_ && view_->value) {
            if(!UnmapViewOfFile(view_->value) && !out.close_error)out.close_error=GetLastError();
            view_->value=nullptr;
        }
        for(auto* handle:{&thread_,&process_,&parent_,&stop_,&ready_,&mapping_,&image_})
            if(!handle->Close() && !out.close_error)out.close_error=GetLastError();
        return out;
    }
    static bool Dispatch(int argc,wchar_t** argv,const wchar_t* executable_name,int& exit_code) {
        if(argc<2 || wcscmp(argv[1],L"--p0-listener")!=0)return false;
        detail::Check(argc==6,"listener_exact_internal_arguments");
        std::array<HANDLE,4> handles{};
        for(std::size_t i=0;i<handles.size();++i)handles[i]=native::ParseHandle(argv[i+2]);
        exit_code=detail::RunRole(handles,{executable_name,5000,5000});return true;
    }
};
} // namespace cng::p0::listener
