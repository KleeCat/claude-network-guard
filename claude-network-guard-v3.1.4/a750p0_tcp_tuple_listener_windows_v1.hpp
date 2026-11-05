#pragma once
// Compile-only in CI. A separately invoked, contained offline diagnostic owns
// these two fixed TCP endpoints; this header never modifies WFP or audit state.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "a750p0_owned_listener_windows.hpp"
#include "a750p0_tcp_tuple_listener_v1.hpp"
#include <algorithm>
#include <memory>

namespace cng::p0::tcp_tuple_listener_v1 {
static_assert(sizeof(SOCKET)==sizeof(std::uint64_t),"AMD64 TCP tuple diagnostic only");
static_assert(sizeof(MIB_TCPROW_OWNER_PID)==24 && offsetof(MIB_TCPTABLE_OWNER_PID,table)==4,
              "fixed TCP4 endpoint snapshot layout");
static_assert(sizeof(MIB_TCP6ROW_OWNER_PID)==56 && offsetof(MIB_TCP6TABLE_OWNER_PID,table)==4,
              "fixed TCP6 endpoint snapshot layout");

// The collector retains rows and query failures. It makes no atomic-table,
// process-creation-time or operating-system hard-deadline claim.
inline EndpointSnapshot ObserveEndpoints(std::uint32_t expected_pid,bool all_states=false) noexcept {
    EndpointSnapshot out;out.expected_pid=expected_pid;out.all_states=all_states;out.started_ms=GetTickCount64();
    for(std::uint32_t family=0;family<2;++family) {
        auto& status=out.tables[family];status.attempted=true;
        try {
            const auto table_class=all_states?TCP_TABLE_OWNER_PID_ALL:TCP_TABLE_OWNER_PID_LISTENER;
            const ULONG af=family?AF_INET6:AF_INET;const std::size_t row_bytes=family?sizeof(MIB_TCP6ROW_OWNER_PID):sizeof(MIB_TCPROW_OWNER_PID);
            DWORD bytes=0;++status.calls;DWORD code=GetExtendedTcpTable(nullptr,&bytes,FALSE,af,table_class,0);status.size_error=code;
            if(code==ERROR_INSUFFICIENT_BUFFER) {
                for(unsigned attempt=0;attempt<4;++attempt) {
                    status.capacity=bytes;
                    if(bytes<4||bytes>4u*1024u*1024u){status.shape_error=ERROR_INVALID_DATA;break;}
                    const DWORD capacity=bytes;
                    std::vector<std::max_align_t> storage((bytes+sizeof(std::max_align_t)-1)/sizeof(std::max_align_t));
                    ++status.calls;code=GetExtendedTcpTable(storage.data(),&bytes,FALSE,af,table_class,0);status.error=code;status.returned=bytes;
                    if(code==ERROR_INSUFFICIENT_BUFFER)continue;
                    if(code!=NO_ERROR)break;
                    if(bytes>capacity||bytes<4){status.shape_error=ERROR_INVALID_DATA;break;}
                    const auto* raw=reinterpret_cast<const unsigned char*>(storage.data());DWORD count=0;
                    std::memcpy(&count,raw,sizeof(count));status.reported=count;
                    if(count>(bytes-sizeof(DWORD))/row_bytes){status.shape_error=ERROR_INVALID_DATA;break;}
                    for(DWORD i=0;i<count;++i) {
                        ++status.scanned;EndpointRow captured;captured.local.family=captured.remote.family=family?6u:4u;
                        DWORD raw_local_port=0,raw_remote_port=0;
                        if(family) {
                            MIB_TCP6ROW_OWNER_PID row{};std::memcpy(&row,raw+4+static_cast<std::size_t>(i)*row_bytes,sizeof(row));
                            std::memcpy(captured.local.address.data(),row.ucLocalAddr,16);std::memcpy(captured.remote.address.data(),row.ucRemoteAddr,16);
                            captured.local.scope=row.dwLocalScopeId;captured.remote.scope=row.dwRemoteScopeId;
                            captured.state=row.dwState;captured.owner_pid=row.dwOwningPid;raw_local_port=row.dwLocalPort;raw_remote_port=row.dwRemotePort;
                        } else {
                            MIB_TCPROW_OWNER_PID row{};std::memcpy(&row,raw+4+static_cast<std::size_t>(i)*row_bytes,sizeof(row));
                            std::memcpy(captured.local.address.data(),&row.dwLocalAddr,4);std::memcpy(captured.remote.address.data(),&row.dwRemoteAddr,4);
                            captured.state=row.dwState;captured.owner_pid=row.dwOwningPid;raw_local_port=row.dwLocalPort;raw_remote_port=row.dwRemotePort;
                        }
                        captured.local.port=ntohs(static_cast<u_short>(raw_local_port&0xffffu));
                        captured.remote.port=ntohs(static_cast<u_short>(raw_remote_port&0xffffu));
                        if(!Relevant(captured))continue;
                        ++status.matched;if((raw_local_port&0xffff0000u)||(raw_remote_port&0xffff0000u))++status.malformed;
                        out.wildcard=out.wildcard||captured.local.address==std::array<std::uint8_t,16>{};
                        if(out.count==out.rows.size()){out.truncated=true;continue;}
                        out.rows[out.count++]=captured;
                    }
                    break;
                }
            } else status.error=code?code:ERROR_INVALID_DATA;
        } catch(const std::bad_alloc&) {status.error=ERROR_NOT_ENOUGH_MEMORY;}
          catch(...) {status.error=ERROR_UNHANDLED_EXCEPTION;}
    }
    out.finished_ms=GetTickCount64();return out;
}

struct ListenerIdentity {DWORD pid=0;ULONGLONG created=0;};
inline void VerifyOwnedListener(const ListenerIdentity& identity,const wchar_t* executable_name) {
    listener::detail::Check(identity.pid&&identity.created,"tcp_tuple_listener_identity_required");
    native::Handle pinned(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,identity.pid));
    native::Require(pinned.Valid(),"tcp_tuple_listener_identity_open");
    listener::detail::Check(GetProcessId(pinned.value)==identity.pid&&native::Created(pinned.value)==identity.created&&
        WaitForSingleObject(pinned.value,0)==WAIT_TIMEOUT,"tcp_tuple_listener_identity_alive");
    native::VerifyImage(pinned.value,{executable_name,5000,5000});
    const auto endpoints=ObserveEndpoints(identity.pid);
    listener::detail::Check(OwnedExactly(endpoints),"tcp_tuple_listener_exact_two_endpoint_owners");
    listener::detail::Check(WaitForSingleObject(pinned.value,0)==WAIT_TIMEOUT,"tcp_tuple_listener_alive_after_owner_snapshot");
}

namespace detail {
using listener::detail::Check;
using listener::detail::Socket;
using listener::detail::SocketCheck;
struct Shared {
    Snapshot snapshot{};
    alignas(8) volatile LONG64 heartbeat_ms=0;
};
struct View {
    Shared* value=nullptr;
    explicit View(HANDLE mapping):value(static_cast<Shared*>(MapViewOfFile(mapping,
        FILE_MAP_READ|FILE_MAP_WRITE,0,0,sizeof(Shared)))) {
        native::Require(value!=nullptr,"tcp_tuple_listener_mapping_view");
    }
    ~View(){if(value)(void)UnmapViewOfFile(value);}
};
inline std::uint64_t Filetime() noexcept {
    FILETIME value{};GetSystemTimePreciseAsFileTime(&value);
    return (static_cast<std::uint64_t>(value.dwHighDateTime)<<32)|value.dwLowDateTime;
}
inline bool ParseTuple(const sockaddr_storage& raw,int bytes,Tuple& out) noexcept {
    out={};
    if(raw.ss_family==AF_INET&&bytes==static_cast<int>(sizeof(sockaddr_in))) {
        const auto& value=*reinterpret_cast<const sockaddr_in*>(&raw);out.family=4;out.port=ntohs(value.sin_port);
        std::memcpy(out.address.data(),&value.sin_addr,4);return true;
    }
    if(raw.ss_family==AF_INET6&&bytes==static_cast<int>(sizeof(sockaddr_in6))) {
        const auto& value=*reinterpret_cast<const sockaddr_in6*>(&raw);out.family=6;out.scope=value.sin6_scope_id;out.port=ntohs(value.sin6_port);
        std::memcpy(out.address.data(),&value.sin6_addr,16);return true;
    }
    return false;
}
inline void Prepare(Socket& endpoint,std::uint32_t index,Setup& captured) {
    captured.endpoint=index;
    endpoint.value=WSASocketW(index?AF_INET6:AF_INET,SOCK_STREAM,IPPROTO_TCP,nullptr,0,WSA_FLAG_OVERLAPPED|WSA_FLAG_NO_HANDLE_INHERIT);
    captured.socket_error=endpoint.value==INVALID_SOCKET?WSAGetLastError():0;
    captured.socket_return=endpoint.value==INVALID_SOCKET?-1:0;captured.socket_raw=static_cast<std::uint64_t>(endpoint.value);
    SocketCheck(endpoint.value!=INVALID_SOCKET,"tcp_tuple_listener_socket_create");
    const BOOL exclusive=TRUE;captured.exclusive_value=exclusive;captured.exclusive_bytes=sizeof(exclusive);
    captured.exclusive_return=setsockopt(endpoint.value,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,reinterpret_cast<const char*>(&exclusive),sizeof(exclusive));
    captured.exclusive_error=captured.exclusive_return==SOCKET_ERROR?WSAGetLastError():0;
    Check(captured.exclusive_return==0,"tcp_tuple_listener_exclusive_bind",captured.exclusive_error);
    if(index) {
        const DWORD only=1;captured.ipv6_only_attempted=true;captured.ipv6_only_value=only;captured.ipv6_only_bytes=sizeof(only);
        captured.ipv6_only_return=setsockopt(endpoint.value,IPPROTO_IPV6,IPV6_V6ONLY,reinterpret_cast<const char*>(&only),sizeof(only));
        captured.ipv6_only_error=captured.ipv6_only_return==SOCKET_ERROR?WSAGetLastError():0;
        Check(captured.ipv6_only_return==0,"tcp_tuple_listener_ipv6_only",captured.ipv6_only_error);
    }
    sockaddr_storage address{};int address_bytes=0;
    if(index) {
        auto& v=*reinterpret_cast<sockaddr_in6*>(&address);v.sin6_family=AF_INET6;v.sin6_port=htons(7898);v.sin6_addr.u.Byte[15]=1;v.sin6_scope_id=0;address_bytes=sizeof(v);
    } else {
        auto& v=*reinterpret_cast<sockaddr_in*>(&address);v.sin_family=AF_INET;v.sin_port=htons(7899);v.sin_addr.s_addr=htonl(0x7f000001u);address_bytes=sizeof(v);
    }
    captured.bind_return=bind(endpoint.value,reinterpret_cast<const sockaddr*>(&address),address_bytes);
    captured.bind_error=captured.bind_return==SOCKET_ERROR?WSAGetLastError():0;
    Check(captured.bind_return==0,"tcp_tuple_listener_exact_bind",captured.bind_error);
    sockaddr_storage local{};int length=static_cast<int>(sizeof(local));
    captured.name_return=getsockname(endpoint.value,reinterpret_cast<sockaddr*>(&local),&length);
    captured.name_error=captured.name_return==SOCKET_ERROR?WSAGetLastError():0;
    captured.local_bytes=length>=0?static_cast<std::uint32_t>(length):0;
    captured.local_parsed=captured.name_return==0&&ParseTuple(local,length,captured.local);
    Check(captured.name_return==0,"tcp_tuple_listener_bound_getsockname",captured.name_error);
    Check(captured.local_parsed&&SameTuple(captured.local,Destination(index)),"tcp_tuple_listener_actual_bound_tuple");
    u_long nonblocking=1;captured.nonblocking_return=ioctlsocket(endpoint.value,FIONBIO,&nonblocking);
    captured.nonblocking_error=captured.nonblocking_return==SOCKET_ERROR?WSAGetLastError():0;
    Check(captured.nonblocking_return==0,"tcp_tuple_listener_nonblocking",captured.nonblocking_error);
    captured.listen_return=listen(endpoint.value,16);captured.listen_error=captured.listen_return==SOCKET_ERROR?WSAGetLastError():0;
    Check(captured.listen_return==0,"tcp_tuple_listener_listen",captured.listen_error);
    Check(SetupComplete(captured,index),"tcp_tuple_listener_setup_evidence");
}
// The heartbeat is updated during partial exchanges as well as the idle loop.
// These checks bound cooperative work; individual OS calls are not cancellable.
inline bool Control(Shared& shared,HANDLE stop,HANDLE parent,ULONGLONG lifetime,Exchange* record=nullptr) {
    InterlockedExchange64(&shared.heartbeat_ms,static_cast<LONG64>(GetTickCount64()));
    if(WaitForSingleObject(parent,0)!=WAIT_TIMEOUT) {
        if(record)record->control_stopped=true;
        throw native::Error("tcp_tuple_listener_parent_exited",ERROR_PROCESS_ABORTED);
    }
    const DWORD stopped=WaitForSingleObject(stop,0);
    if(stopped==WAIT_OBJECT_0){if(record)record->control_stopped=true;return false;}
    Check(stopped==WAIT_TIMEOUT,"tcp_tuple_listener_stop_event_invalid");
    Check(native::Remaining(lifetime,static_cast<DWORD>(kMaximumLifetimeMs))>0,
          "tcp_tuple_listener_maximum_lifetime",WAIT_TIMEOUT);
    return true;
}
struct Recorder {
    Shared& shared;Exchange& record;HANDLE stop,parent;ULONGLONG lifetime;
    template<class Operation> int Call(Stage stage,Operation operation) {
        // Every accepted socket reserves one last slot for its close result.
        if(record.call_count>=kMaximumCalls-1){record.call_overflow=true;throw native::Error("tcp_tuple_listener_call_bound",ERROR_BUFFER_OVERFLOW);}
        const auto before=GetTickCount64();const int returned=operation();
        const int error=returned==SOCKET_ERROR?WSAGetLastError():0;const auto after=GetTickCount64();
        record.calls[record.call_count++]={stage,returned,static_cast<std::uint32_t>(error),after-before};return returned;
    }
    void Room() {
        if(!Control(shared,stop,parent,lifetime,&record))throw native::Error("tcp_tuple_listener_exchange_stopped",ERROR_OPERATION_ABORTED);
        const auto now=GetTickCount64();
        if(now<record.started_ms||now-record.started_ms>=kExchangeBudgetMs) {
            record.budget_exhausted=true;throw native::Error("tcp_tuple_listener_exchange_budget",WAIT_TIMEOUT);
        }
        if(record.call_count+2>=kMaximumCalls) {
            record.call_overflow=true;throw native::Error("tcp_tuple_listener_exchange_call_bound",ERROR_BUFFER_OVERFLOW);
        }
    }
    int Wait(SOCKET socket,Stage stage,bool write) {
        Room();fd_set ready{},excepted{};FD_ZERO(&ready);FD_ZERO(&excepted);FD_SET(socket,&ready);FD_SET(socket,&excepted);
        const auto elapsed=GetTickCount64()-record.started_ms;
        const auto remaining=elapsed<kExchangeBudgetMs?kExchangeBudgetMs-elapsed:0;
        const auto slice=(std::min)(remaining,std::uint64_t{100});
        timeval timeout{0,static_cast<long>(slice*1000)};
        return Call(stage,[&]{return select(0,write?nullptr:&ready,write?&ready:nullptr,&excepted,&timeout);});
    }
};
inline void ExchangeBytes(Recorder& recorder,SOCKET socket,const std::string& nonce,std::array<bool,12>& seen) {
    auto& record=recorder.record;sockaddr_storage local{};int length=static_cast<int>(sizeof(local));
    const int named=recorder.Call(Stage::LocalName,[&]{return getsockname(socket,reinterpret_cast<sockaddr*>(&local),&length);});
    record.local_bytes=length>=0?static_cast<std::uint32_t>(length):0;
    record.local_parsed=named==0&&ParseTuple(local,length,record.local);
    Check(record.peer_parsed&&ExactPeer(record.peer,record.endpoint)&&record.local_parsed&&
          SameTuple(record.local,Destination(record.endpoint)),"tcp_tuple_listener_exchange_tuples");
    u_long nonblocking=1;
    SocketCheck(ioctlsocket(socket,FIONBIO,&nonblocking)==0,"tcp_tuple_listener_accepted_nonblocking");
    while(record.received_bytes<kWireBytes) {
        const int ready=recorder.Wait(socket,Stage::WaitReceive,false);
        Check(ready>=0&&ready<=1,"tcp_tuple_listener_receive_wait",ready==SOCKET_ERROR?record.calls[record.call_count-1].wsa_error:ERROR_INVALID_DATA);
        if(!ready)continue;
        const int received=recorder.Call(Stage::Receive,[&]{return recv(socket,record.request.data()+record.received_bytes,
            static_cast<int>(record.request.size()-record.received_bytes),0);});
        if(received==SOCKET_ERROR) {
            const auto error=record.calls[record.call_count-1].wsa_error;if(error==WSAEWOULDBLOCK)continue;
            throw native::Error("tcp_tuple_listener_receive",error);
        }
        Check(received>0,"tcp_tuple_listener_request_eof");record.received_bytes+=static_cast<std::uint32_t>(received);
        Check(record.received_bytes<=kWireBytes,"tcp_tuple_listener_request_overlong");
    }
    record.request_matches=ParseRequest(record.request,record.received_bytes,nonce,record.invocation);
    Check(record.request_matches,"tcp_tuple_listener_request_token");
    record.duplicate=seen[record.invocation];Check(!record.duplicate,"tcp_tuple_listener_duplicate_invocation");
    seen[record.invocation]=true;const auto ack=Ack(nonce,record.invocation);
    std::memcpy(record.ack.data(),ack.data(),ack.size());record.ack_attempted=true;
    while(record.sent_bytes<ack.size()) {
        const int ready=recorder.Wait(socket,Stage::WaitSend,true);
        Check(ready>=0&&ready<=1,"tcp_tuple_listener_send_wait",ready==SOCKET_ERROR?record.calls[record.call_count-1].wsa_error:ERROR_INVALID_DATA);
        if(!ready)continue;
        const int sent=recorder.Call(Stage::Send,[&]{return send(socket,ack.data()+record.sent_bytes,
            static_cast<int>(ack.size()-record.sent_bytes),0);});
        if(sent==SOCKET_ERROR) {
            const auto error=record.calls[record.call_count-1].wsa_error;if(error==WSAEWOULDBLOCK)continue;
            throw native::Error("tcp_tuple_listener_send",error);
        }
        Check(sent>0,"tcp_tuple_listener_ack_zero_send");record.sent_bytes+=static_cast<std::uint32_t>(sent);
    }
}
inline void Service(Socket& endpoint,std::uint32_t index,Shared& shared,HANDLE stop,HANDLE parent,
                    ULONGLONG lifetime,const std::string& nonce,std::array<bool,12>& seen) {
    auto& state=shared.snapshot;sockaddr_storage peer{};int length=static_cast<int>(sizeof(peer));
    const auto started_filetime=Filetime(),started_ms=GetTickCount64();++state.accept_attempts;
    Socket accepted;accepted.value=accept(endpoint.value,reinterpret_cast<sockaddr*>(&peer),&length);
    const int error=accepted.value==INVALID_SOCKET?WSAGetLastError():0;
    if(accepted.value==INVALID_SOCKET&&error==WSAEWOULDBLOCK){++state.would_block;return;}
    if(state.count==state.records.size()) {
        state.overflow=true;const DWORD closed=accepted.Close();if(closed&&!state.socket_close_error)state.socket_close_error=closed;
        throw native::Error("tcp_tuple_listener_record_overflow",ERROR_BUFFER_OVERFLOW);
    }
    auto& record=state.records[state.count];record.sequence=state.count++;record.endpoint=index;
    record.started_filetime=started_filetime;record.started_ms=started_ms;
    record.accepted_socket_raw=static_cast<std::uint64_t>(accepted.value);
    record.accept_return=accepted.value==INVALID_SOCKET?-1:0;record.accept_error=static_cast<std::uint32_t>(error);
    record.peer_bytes=length>=0?static_cast<std::uint32_t>(length):0;
    record.peer_parsed=accepted.value!=INVALID_SOCKET&&ParseTuple(peer,length,record.peer);
    DWORD failed=0;
    try {
        Check(accepted.value!=INVALID_SOCKET,"tcp_tuple_listener_accept",static_cast<DWORD>(error));
        Recorder recorder{shared,record,stop,parent,lifetime};ExchangeBytes(recorder,accepted.value,nonce,seen);
    } catch(const native::Error& failure) {failed=failure.code?failure.code:ERROR_INVALID_DATA;}
      catch(...) {failed=ERROR_UNHANDLED_EXCEPTION;}
    if(accepted.value!=INVALID_SOCKET) {
        const auto before=GetTickCount64();const DWORD closed=accepted.Close();const auto after=GetTickCount64();
        if(record.call_count<record.calls.size())record.calls[record.call_count++]={Stage::SocketClose,closed?-1:0,closed,after-before};
        else record.call_overflow=true;
        if(closed&&!state.socket_close_error)state.socket_close_error=closed;
        if(closed&&!failed)failed=closed;
    }
    record.finished_ms=GetTickCount64();record.finished_filetime=Filetime();
    if(failed)throw native::Error("tcp_tuple_listener_exchange_failed",failed);
    Check(SuccessfulExchange(record,nonce),"tcp_tuple_listener_exchange_evidence");
}
inline int RunRole(const std::array<HANDLE,4>& handles,const native::Settings& limits) {
    View view(handles[0]);auto& shared=*view.value;auto& state=shared.snapshot;
    Check(state.magic==kMagic&&state.version==kVersion&&state.bytes==sizeof(Snapshot)&&
          state.parent_pid==GetProcessId(handles[3])&&state.parent_created==native::Created(handles[3])&&
          state.listener_pid==GetCurrentProcessId()&&state.listener_created==native::Created(GetCurrentProcess())&&
          !state.producer_started&&!state.sealed&&!state.count&&!state.accept_attempts,
          "tcp_tuple_listener_protocol_identity");
    const auto nonce=Nonce(state.run_nonce);Check(ValidNonce(nonce),"tcp_tuple_listener_protocol_nonce");
    native::VerifyImage(GetCurrentProcess(),limits);
    state.started_filetime=Filetime();state.producer_started=true;const auto lifetime=GetTickCount64();
    std::array<Socket,2> endpoints;std::array<bool,12> seen{};bool winsock=false;
    try {
        WSADATA data{};const int opened=WSAStartup(MAKEWORD(2,2),&data);
        Check(opened==0,"tcp_tuple_listener_winsock_start",static_cast<DWORD>(opened));winsock=true;
        Check(data.wVersion==MAKEWORD(2,2),"tcp_tuple_listener_winsock_version");
        Prepare(endpoints[0],0,state.setup[0]);Prepare(endpoints[1],1,state.setup[1]);
        Check(OwnedExactly(ObserveEndpoints(GetCurrentProcessId())),"tcp_tuple_listener_ready_owner_rows");
        state.ready_owners_verified=true;
        Check(Control(shared,handles[2],handles[3],lifetime),"tcp_tuple_listener_stopped_before_ready",ERROR_OPERATION_ABORTED);
        native::Require(SetEvent(handles[1])!=FALSE,"tcp_tuple_listener_ready");
        while(Control(shared,handles[2],handles[3],lifetime)) {
            fd_set readable{};FD_ZERO(&readable);for(const auto& endpoint:endpoints)FD_SET(endpoint.value,&readable);
            timeval timeout{0,100000};const int ready=select(0,&readable,nullptr,nullptr,&timeout);
            SocketCheck(ready!=SOCKET_ERROR,"tcp_tuple_listener_idle_select");
            bool stopped=false;
            for(std::size_t i=0;i<endpoints.size();++i) {
                if(!FD_ISSET(endpoints[i].value,&readable))continue;
                if(!Control(shared,handles[2],handles[3],lifetime)){stopped=true;break;}
                Service(endpoints[i],static_cast<std::uint32_t>(i),shared,handles[2],handles[3],lifetime,nonce,seen);
            }
            if(stopped)break;
        }
    } catch(const native::Error& error) {state.service_error=error.code?error.code:ERROR_INVALID_DATA;}
      catch(...) {state.service_error=ERROR_UNHANDLED_EXCEPTION;}
    for(auto& endpoint:endpoints) {
        const DWORD error=endpoint.Close();if(error&&!state.socket_close_error)state.socket_close_error=error;
    }
    if(winsock&&WSACleanup()!=0)state.winsock_cleanup_error=static_cast<DWORD>(WSAGetLastError());
    state.finished_filetime=Filetime();MemoryBarrier();state.sealed=true;
    return state.service_error||state.socket_close_error||state.winsock_cleanup_error?84:0;
}
} // namespace detail

struct ListenerStopReport {
    bool attempted=false,no_child_created=false,process_stopped=false,job_empty=false,forced_termination=false;
    bool identity_verified=false,evidence_captured=false,evidence_complete=false;
    DWORD exit_code=STILL_ACTIVE,signal_error=0,terminate_error=0,wait_error=0,job_error=0,close_error=0;
    DWORD service_error=0,socket_close_error=0,winsock_cleanup_error=0,evidence_error=0;
    bool Succeeded() const noexcept {
        return attempted&&process_stopped&&job_empty&&!forced_termination&&exit_code==0&&
            identity_verified&&evidence_captured&&evidence_complete&&!signal_error&&!terminate_error&&!wait_error&&!job_error&&!close_error&&
            !service_error&&!socket_close_error&&!winsock_cleanup_error&&!evidence_error;
    }
};
class ListenerSession {
    native::Settings limits_;
    native::Handle image_,mapping_,ready_,stop_,parent_,process_,thread_;
    std::unique_ptr<native::Job> job_;
    std::unique_ptr<detail::View> view_;
    std::unique_ptr<Snapshot> evidence_;
    ListenerIdentity identity_{};
    std::string nonce_;
    DWORD parent_pid_=0;
    ULONGLONG parent_created_=0;
    bool started_=false,stop_done_=false;
    ListenerStopReport stop_result_{};
public:
    explicit ListenerSession(const wchar_t* executable_name):limits_{executable_name,5000,5000}{}
    ListenerSession(const ListenerSession&)=delete;ListenerSession& operator=(const ListenerSession&)=delete;
    ~ListenerSession(){if(!stop_done_)(void)Stop();}
    ListenerIdentity Identity() const noexcept {return identity_;}
    ListenerIdentity ParentIdentity() const noexcept {return {parent_pid_,parent_created_};}
    const Snapshot* Evidence() const noexcept {return stop_result_.evidence_captured?evidence_.get():nullptr;}
    void Start(const std::string& nonce) {
        detail::Check(!started_&&!stop_done_,"tcp_tuple_listener_start_once");started_=true;
        detail::Check(ValidNonce(nonce),"tcp_tuple_listener_start_nonce");nonce_=nonce;
        evidence_=std::make_unique<Snapshot>();
        try {
            const auto exe=native::OwnExe(limits_);
            image_=native::Handle(CreateFileW(exe.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                                             FILE_ATTRIBUTE_NORMAL,nullptr));
            native::Require(image_.Valid(),"tcp_tuple_listener_self_image_pin");
            SECURITY_ATTRIBUTES security{sizeof(security),nullptr,TRUE};
            mapping_=native::Handle(CreateFileMappingW(INVALID_HANDLE_VALUE,&security,PAGE_READWRITE,0,
                static_cast<DWORD>(sizeof(detail::Shared)),nullptr));
            native::Require(mapping_.Valid(),"tcp_tuple_listener_anonymous_mapping");
            view_=std::make_unique<detail::View>(mapping_.value);auto& state=(new(view_->value)detail::Shared{})->snapshot;
            parent_pid_=GetCurrentProcessId();state.parent_pid=parent_pid_;
            parent_created_=native::Created(GetCurrentProcess());state.parent_created=parent_created_;
            std::memcpy(state.run_nonce.data(),nonce.data(),nonce.size());
            ready_=native::Event();stop_=native::Event();parent_=native::SelfObservation();job_=std::make_unique<native::Job>();
            detail::Check(GetProcessId(parent_.value)==parent_pid_&&native::Created(parent_.value)==parent_created_,
                          "tcp_tuple_listener_readonly_parent_identity");
            std::array<HANDLE,4> allowed{{mapping_.value,ready_.value,stop_.value,parent_.value}};
            for(HANDLE handle:allowed) {
                DWORD flags=0;native::Require(GetHandleInformation(handle,&flags)!=FALSE&&(flags&HANDLE_FLAG_INHERIT),
                    "tcp_tuple_listener_allowlisted_handle_flag");
            }
            SIZE_T bytes=0;
            native::Require(!InitializeProcThreadAttributeList(nullptr,2,0,&bytes)&&
                GetLastError()==ERROR_INSUFFICIENT_BUFFER&&bytes>0,"tcp_tuple_listener_attribute_size");
            std::vector<std::max_align_t> storage((bytes+sizeof(std::max_align_t)-1)/sizeof(std::max_align_t));
            auto* attributes=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
            native::Require(InitializeProcThreadAttributeList(attributes,2,0,&bytes)!=FALSE,"tcp_tuple_listener_attribute_init");
            struct DeleteList {LPPROC_THREAD_ATTRIBUTE_LIST value;~DeleteList(){DeleteProcThreadAttributeList(value);}} cleanup{attributes};
            native::Require(UpdateProcThreadAttribute(attributes,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                allowed.data(),sizeof(allowed),nullptr,nullptr)!=FALSE,"tcp_tuple_listener_exact_handle_list");
            native::Require(UpdateProcThreadAttribute(attributes,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,
                &job_->handle.value,sizeof(HANDLE),nullptr,nullptr)!=FALSE,"tcp_tuple_listener_job_at_creation");
            std::wstring command=L"\""+exe+L"\" --p0-tcp-tuple-listener";
            for(HANDLE handle:allowed)command+=L" "+std::to_wstring(reinterpret_cast<ULONG_PTR>(handle));
            std::vector<wchar_t> text(command.begin(),command.end());text.push_back(L'\0');
            STARTUPINFOEXW startup{};startup.StartupInfo.cb=sizeof(startup);startup.lpAttributeList=attributes;
            PROCESS_INFORMATION process{};
            native::Require(CreateProcessW(exe.c_str(),text.data(),nullptr,nullptr,TRUE,
                CREATE_SUSPENDED|DETACHED_PROCESS|EXTENDED_STARTUPINFO_PRESENT,nullptr,nullptr,&startup.StartupInfo,&process)!=FALSE,
                "tcp_tuple_listener_create_suspended_self");
            process_=native::Handle(process.hProcess);thread_=native::Handle(process.hThread);
            identity_={process.dwProcessId,native::Created(process_.value)};
            detail::Check(GetProcessId(process_.value)==identity_.pid&&identity_.pid!=GetCurrentProcessId(),"tcp_tuple_listener_created_identity");
            native::VerifyImage(process_.value,limits_);
            detail::Check(native::InJob(process_.value,job_->handle.value),"tcp_tuple_listener_created_in_job");
            state.listener_pid=identity_.pid;state.listener_created=identity_.created;
            native::Require(ResumeThread(thread_.value)==1,"tcp_tuple_listener_resume_once");
            native::Require(thread_.Close(),"tcp_tuple_listener_thread_close");
            HANDLE waiters[]{process_.value,ready_.value};
            detail::Check(WaitForMultipleObjects(2,waiters,FALSE,5000)==WAIT_OBJECT_0+1,
                          "tcp_tuple_listener_bounded_readiness",WAIT_TIMEOUT);
            Verify();
        } catch(...) {(void)Stop();throw;}
    }
    void Verify() const {
        detail::Check(started_&&!stop_done_&&process_.Valid()&&view_&&job_,"tcp_tuple_listener_session_required");
        detail::Check(GetProcessId(process_.value)==identity_.pid&&native::Created(process_.value)==identity_.created&&
            WaitForSingleObject(process_.value,0)==WAIT_TIMEOUT&&job_->Active()==1&&
            native::InJob(process_.value,job_->handle.value),"tcp_tuple_listener_owned_live_process");
        VerifyOwnedListener(identity_,limits_.executable_name);
        const auto heartbeat=InterlockedCompareExchange64(&view_->value->heartbeat_ms,0,0),now=static_cast<LONG64>(GetTickCount64());
        detail::Check(heartbeat>0&&now>=heartbeat&&now-heartbeat<=2000,"tcp_tuple_listener_heartbeat_fresh",WAIT_TIMEOUT);
    }
    ListenerStopReport Stop() noexcept {
        if(stop_done_)return stop_result_;
        stop_done_=true;auto& out=stop_result_;out.attempted=process_.Valid();out.no_child_created=!out.attempted;
        const auto started=GetTickCount64();
        if(out.attempted) {
            if(!stop_.Valid())out.signal_error=ERROR_INVALID_HANDLE;
            else if(!SetEvent(stop_.value))out.signal_error=GetLastError();
            DWORD wait=WaitForSingleObject(process_.value,3000);
            if(wait!=WAIT_OBJECT_0) {
                out.forced_termination=true;
                if(!TerminateProcess(process_.value,85))out.terminate_error=GetLastError();
                wait=WaitForSingleObject(process_.value,native::Remaining(started,5000));
            }
            out.process_stopped=wait==WAIT_OBJECT_0;
            if(!out.process_stopped)out.wait_error=wait==WAIT_FAILED?GetLastError():WAIT_TIMEOUT;
            if(out.process_stopped&&!GetExitCodeProcess(process_.value,&out.exit_code))out.wait_error=GetLastError();
            try {out.job_empty=job_&&job_->EmptyBefore(started,5000);}
            catch(const native::Error& error){out.job_error=error.code?error.code:ERROR_INVALID_DATA;}
            catch(...){out.job_error=ERROR_UNHANDLED_EXCEPTION;}
            if(!out.job_empty&&job_) {
                out.forced_termination=true;
                if(!TerminateJobObject(job_->handle.value,85)&&!out.terminate_error)out.terminate_error=GetLastError();
                try {out.job_empty=job_->EmptyBefore(started,5000);}
                catch(const native::Error& error){if(!out.job_error)out.job_error=error.code?error.code:ERROR_INVALID_DATA;}
                catch(...){if(!out.job_error)out.job_error=ERROR_UNHANDLED_EXCEPTION;}
            }
            // Copy once, after both process and Job have stopped. No live
            // shared-record reads and no parent-side endpoint table query.
            if(out.process_stopped&&out.job_empty&&view_&&evidence_) {
                std::memcpy(evidence_.get(),&view_->value->snapshot,sizeof(Snapshot));out.evidence_captured=true;
                const auto& snapshot=*evidence_;
                out.service_error=snapshot.service_error;out.socket_close_error=snapshot.socket_close_error;
                out.winsock_cleanup_error=snapshot.winsock_cleanup_error;
                try {
                    out.identity_verified=GetProcessId(parent_.value)==parent_pid_&&native::Created(parent_.value)==parent_created_&&
                        GetProcessId(process_.value)==identity_.pid&&native::Created(process_.value)==identity_.created&&
                        snapshot.magic==kMagic&&snapshot.version==kVersion&&snapshot.bytes==sizeof(Snapshot)&&
                        snapshot.parent_pid==parent_pid_&&snapshot.parent_created==parent_created_&&
                        snapshot.listener_pid==identity_.pid&&snapshot.listener_created==identity_.created&&Nonce(snapshot.run_nonce)==nonce_;
                    out.evidence_complete=out.identity_verified&&Complete(snapshot);
                } catch(const native::Error& error){out.evidence_error=error.code?error.code:ERROR_INVALID_DATA;}
                  catch(const std::bad_alloc&){out.evidence_error=ERROR_NOT_ENOUGH_MEMORY;}
                  catch(...){out.evidence_error=ERROR_UNHANDLED_EXCEPTION;}
            }
        }
        if(job_&&!job_->handle.Close())out.close_error=GetLastError();
        if(view_&&view_->value) {
            if(!UnmapViewOfFile(view_->value)&&!out.close_error)out.close_error=GetLastError();
            view_->value=nullptr;
        }
        for(auto* handle:{&thread_,&process_,&parent_,&stop_,&ready_,&mapping_,&image_})
            if(!handle->Close()&&!out.close_error)out.close_error=GetLastError();
        return out;
    }
    static bool Dispatch(int argc,wchar_t** argv,const wchar_t* executable_name,int& exit_code) {
        if(argc<2||wcscmp(argv[1],L"--p0-tcp-tuple-listener")!=0)return false;
        detail::Check(argc==6,"tcp_tuple_listener_exact_internal_arguments");
        std::array<HANDLE,4> handles{};
        for(std::size_t i=0;i<handles.size();++i) {
            handles[i]=native::ParseHandle(argv[i+2]);
            for(std::size_t j=0;j<i;++j)detail::Check(handles[i]!=handles[j],"tcp_tuple_listener_distinct_internal_handles");
        }
        exit_code=detail::RunRole(handles,{executable_name,5000,5000});return true;
    }
};
} // namespace cng::p0::tcp_tuple_listener_v1
