#pragma once
// Bounded cooperative receiver evidence. No absence, PID, WFP or deadline proof.
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <sstream>
#include <string>
#include <type_traits>

namespace cng::p0::tcp_tuple_listener_v1 {
inline constexpr std::uint32_t kMagic=0xC7507101u,kVersion=1;
inline constexpr std::size_t kCapacity=16,kMaximumCalls=256,kWireBytes=50,kEndpointCapacity=64;
inline constexpr std::uint64_t kExchangeBudgetMs=3000,kMaximumLifetimeMs=180000;
inline constexpr std::size_t kMaximumTextBytes=524288;
inline constexpr std::uint64_t kInvalidSocket=std::numeric_limits<std::uint64_t>::max();
inline bool ValidNonce(const std::string& value) noexcept {
    if(value.size()!=32)return false;
    for(char c:value)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;
    return true;
}
inline std::string Nonce(const std::array<char,33>& value) {
    if(value[32]!='\0')return {};
    return std::string(value.data(),32);
}
inline std::string Request(const std::string& nonce,std::uint32_t invocation) {
    if(!ValidNonce(nonce)||invocation>11)return {};
    return "CNG_TCP1_REQ1 "+nonce+" "+char('0'+invocation/10)+char('0'+invocation%10)+"\n";
}
inline std::string Ack(const std::string& nonce,std::uint32_t invocation) {
    if(!ValidNonce(nonce)||invocation>11)return {};
    return "CNG_TCP1_ACK1 "+nonce+" "+char('0'+invocation/10)+char('0'+invocation%10)+"\n";
}
inline bool ParseRequest(const std::array<char,51>& bytes,std::uint32_t count,
                         const std::string& nonce,std::uint32_t& invocation) {
    invocation=std::numeric_limits<std::uint32_t>::max();
    if(count!=kWireBytes||!ValidNonce(nonce))return false;
    for(std::uint32_t i=0;i<12;++i) {
        const auto expected=Request(nonce,i);
        if(std::memcmp(bytes.data(),expected.data(),kWireBytes)==0){invocation=i;return true;}
    }
    return false;
}
struct Tuple {
    std::uint32_t family=0,scope=0,port=0;
    std::array<std::uint8_t,16> address{};
};
inline Tuple Destination(std::uint32_t endpoint) noexcept {
    Tuple out;out.family=endpoint?6u:4u;out.port=endpoint?7898u:7899u;
    if(endpoint)out.address[15]=1;else {out.address[0]=127;out.address[3]=1;}
    return out;
}
inline bool SameTuple(const Tuple& a,const Tuple& b) noexcept {
    return a.family==b.family&&a.scope==b.scope&&a.port==b.port&&a.address==b.address;
}
inline bool ExactPeer(const Tuple& value,std::uint32_t endpoint) noexcept {
    const auto fixed=Destination(endpoint);
    return endpoint<2&&value.family==fixed.family&&!value.scope&&value.port>0&&value.port<=65535&&value.address==fixed.address;
}
inline std::uint32_t SockaddrBytes(std::uint32_t endpoint) noexcept{return endpoint?28u:16u;}
struct Setup {
    std::uint32_t endpoint=0,local_bytes=0;std::uint64_t socket_raw=kInvalidSocket;
    std::int32_t socket_return=-1,exclusive_return=-1,ipv6_only_return=-1,bind_return=-1,name_return=-1,nonblocking_return=-1,listen_return=-1;
    std::uint32_t socket_error=0,exclusive_error=0,ipv6_only_error=0,bind_error=0,name_error=0,nonblocking_error=0,listen_error=0;
    std::uint32_t exclusive_value=0,exclusive_bytes=0,ipv6_only_value=0,ipv6_only_bytes=0;
    bool ipv6_only_attempted=false,local_parsed=false;Tuple local{};
};
inline bool SetupComplete(const Setup& s,std::uint32_t endpoint) noexcept {
    return endpoint<2&&s.endpoint==endpoint&&s.socket_raw!=kInvalidSocket&&s.socket_raw&&s.socket_return==0&&!s.socket_error&&
        !s.exclusive_return&&!s.exclusive_error&&s.exclusive_value==1&&s.exclusive_bytes==4&&
        s.ipv6_only_attempted==(endpoint==1)&&
        (endpoint?(!s.ipv6_only_return&&!s.ipv6_only_error&&s.ipv6_only_value==1&&s.ipv6_only_bytes==4):
                   (s.ipv6_only_return==-1&&!s.ipv6_only_error&&!s.ipv6_only_value&&!s.ipv6_only_bytes))&&
        !s.bind_return&&!s.bind_error&&!s.name_return&&!s.name_error&&!s.nonblocking_return&&!s.nonblocking_error&&
        !s.listen_return&&!s.listen_error&&s.local_bytes==SockaddrBytes(endpoint)&&s.local_parsed&&SameTuple(s.local,Destination(endpoint));
}
enum class Stage : std::uint32_t {LocalName,WaitReceive,Receive,WaitSend,Send,SocketClose};
inline constexpr std::array<const char*,6> kStageNames{{"LOCAL_NAME","WAIT_RECV","RECV","WAIT_SEND","SEND","SOCKET_CLOSE"}};
struct Call {
    Stage stage=Stage::LocalName;
    std::int32_t returned=0;
    std::uint32_t wsa_error=0;
    std::uint64_t elapsed_ms=0;
};
struct Exchange {
    std::uint32_t sequence=0,endpoint=0,invocation=std::numeric_limits<std::uint32_t>::max();
    std::uint64_t accepted_socket_raw=0,started_filetime=0,finished_filetime=0;
    std::uint64_t started_ms=0,finished_ms=0;
    std::int32_t accept_return=0;
    std::uint32_t accept_error=0,peer_bytes=0,local_bytes=0;
    Tuple local{},peer{};
    std::array<char,51> request{},ack{};
    std::uint32_t received_bytes=0,sent_bytes=0,call_count=0;
    std::array<Call,kMaximumCalls> calls{};
    bool peer_parsed=false,local_parsed=false,request_matches=false,duplicate=false;
    bool ack_attempted=false,call_overflow=false,budget_exhausted=false,control_stopped=false;
};
struct Snapshot {
    std::uint32_t magic=kMagic,version=kVersion,bytes=static_cast<std::uint32_t>(sizeof(Snapshot));
    std::uint32_t parent_pid=0,listener_pid=0,count=0,accept_attempts=0,would_block=0;
    std::uint64_t parent_created=0,listener_created=0,started_filetime=0,finished_filetime=0;
    std::array<char,33> run_nonce{};
    std::array<Exchange,kCapacity> records{};
    std::array<Setup,2> setup{};
    std::uint32_t service_error=0,socket_close_error=0,winsock_cleanup_error=0;
    bool producer_started=false,sealed=false,overflow=false,ready_owners_verified=false;
};
static_assert(std::is_trivially_copyable_v<Exchange>&&std::is_trivially_copyable_v<Snapshot>);
inline bool SuccessfulExchange(const Exchange& r,const std::string& nonce) {
    if(r.endpoint>1||r.invocation>11||r.accept_return||r.accept_error||
       r.accepted_socket_raw==kInvalidSocket||!r.accepted_socket_raw||
       !r.peer_parsed||!r.local_parsed||r.peer_bytes!=SockaddrBytes(r.endpoint)||r.local_bytes!=SockaddrBytes(r.endpoint)||
       !SameTuple(r.local,Destination(r.endpoint))||!ExactPeer(r.peer,r.endpoint)||
       !r.started_filetime||r.finished_filetime<r.started_filetime||
       !r.started_ms||r.finished_ms<r.started_ms||r.finished_ms-r.started_ms>kExchangeBudgetMs||
       r.call_count<6||r.call_count>kMaximumCalls||r.call_overflow||r.budget_exhausted||r.control_stopped||
       !r.request_matches||r.duplicate||!r.ack_attempted||r.received_bytes!=kWireBytes||r.sent_bytes!=kWireBytes)return false;
    std::uint32_t invocation=0;
    if(!ParseRequest(r.request,r.received_bytes,nonce,invocation)||invocation!=r.invocation)return false;
    const auto expected_ack=Ack(nonce,r.invocation);
    if(std::memcmp(r.ack.data(),expected_ack.data(),kWireBytes)!=0||r.ack[kWireBytes])return false;
    std::uint64_t elapsed=0;
    for(std::size_t i=0;i<r.call_count;++i) {
        const auto& c=r.calls[i];
        if(static_cast<std::uint32_t>(c.stage)>=kStageNames.size()||c.wsa_error>65535||c.elapsed_ms>kExchangeBudgetMs)return false;
        elapsed+=c.elapsed_ms;
        if(elapsed>r.finished_ms-r.started_ms)return false;
        if(c.stage==Stage::LocalName||c.stage==Stage::SocketClose) {
            if(c.returned!=0||c.wsa_error)return false;
        } else if(c.stage==Stage::WaitReceive||c.stage==Stage::WaitSend) {
            if(c.returned<0||c.returned>1||c.wsa_error)return false;
        } else if(c.returned<-1||c.returned>51||(c.returned==-1)!=(c.wsa_error!=0))return false;
    }
    if(r.calls[0].stage!=Stage::LocalName||r.calls[r.call_count-1].stage!=Stage::SocketClose)return false;
    std::size_t at=1;std::uint32_t received=0,sent=0;
    auto transfer=[&](Stage waiting,Stage io,std::uint32_t& total,std::uint32_t maximum) {
        while(total<kWireBytes) {
            if(at>=r.call_count-1||r.calls[at].stage!=waiting)return false;
            const auto& wait=r.calls[at++];
            if(!wait.returned)continue;
            if(at>=r.call_count-1||r.calls[at].stage!=io)return false;
            const auto& call=r.calls[at++];
            if(call.returned==-1&&call.wsa_error==10035)continue;
            if(call.returned<=0||call.wsa_error||static_cast<std::uint32_t>(call.returned)>maximum-total)return false;
            total+=static_cast<std::uint32_t>(call.returned);
        }
        return total==kWireBytes;
    };
    return transfer(Stage::WaitReceive,Stage::Receive,received,51)&&
           transfer(Stage::WaitSend,Stage::Send,sent,50)&&at==r.call_count-1&&
           received==r.received_bytes&&sent==r.sent_bytes;
}
inline bool Complete(const Snapshot& s) {
    const auto nonce=Nonce(s.run_nonce);
    if(s.magic!=kMagic||s.version!=kVersion||s.bytes!=sizeof(Snapshot)||!ValidNonce(nonce)||
       !s.parent_pid||!s.listener_pid||s.parent_pid==s.listener_pid||!s.parent_created||!s.listener_created||
       s.listener_created<s.parent_created||!s.producer_started||!s.sealed||!s.ready_owners_verified||
       !s.started_filetime||s.started_filetime<s.listener_created||s.finished_filetime<s.started_filetime||
       s.count>kCapacity||static_cast<std::uint64_t>(s.count)+s.would_block!=s.accept_attempts||
       s.service_error||s.socket_close_error||s.winsock_cleanup_error||s.overflow)return false;
    for(std::uint32_t i=0;i<2;++i)if(!SetupComplete(s.setup[i],i))return false;
    std::array<bool,12> seen{};
    std::uint64_t last=s.started_filetime;
    for(std::size_t i=0;i<s.count;++i) {
        const auto& r=s.records[i];
        if(r.sequence!=i||r.started_filetime<last||r.finished_filetime>s.finished_filetime||
           !SuccessfulExchange(r,nonce)||seen[r.invocation])return false;
        seen[r.invocation]=true;last=r.finished_filetime;
    }
    // A complete zero-row collector is not evidence of blocking or case success.
    return true;
}
struct TableStatus {
    bool attempted=false;
    std::uint32_t calls=0,size_error=0,error=0,shape_error=0,capacity=0,returned=0;
    std::uint32_t reported=0,scanned=0,matched=0,malformed=0;
};
struct EndpointRow {Tuple local{},remote{};std::uint32_t state=0,owner_pid=0;};
struct EndpointSnapshot {
    std::uint32_t expected_pid=0,count=0;
    std::uint64_t started_ms=0,finished_ms=0;
    std::array<TableStatus,2> tables{};
    std::array<EndpointRow,kEndpointCapacity> rows{};
    bool all_states=false,truncated=false,wildcard=false;
};
inline bool Relevant(const EndpointRow& r) noexcept {
    if(r.local.family!=4&&r.local.family!=6)return false;
    const auto fixed=Destination(r.local.family==6?1:0);
    return r.local.port==fixed.port&&(r.local.address==std::array<std::uint8_t,16>{}||r.local.address==fixed.address);
}
inline bool EndpointComplete(const EndpointSnapshot& s) noexcept {
    if(!s.started_ms||s.finished_ms<s.started_ms||s.count>kEndpointCapacity||s.truncated)return false;
    std::uint32_t matched=0;std::array<std::uint32_t,2> row_counts{};
    for(std::size_t i=0;i<2;++i) {
        const auto& t=s.tables[i];const std::uint32_t row_bytes=i?56u:24u;
        if(!t.attempted||t.calls<2||t.calls>5||t.size_error!=122||t.error||t.shape_error||
           t.capacity<4||t.capacity>4u*1024u*1024u||t.returned<4||t.returned>t.capacity||
           t.reported!=t.scanned||t.matched>t.scanned||t.malformed||t.reported>(t.returned-4)/row_bytes)return false;
        matched+=t.matched;
    }
    if(matched!=s.count)return false;
    bool wildcard=false;
    for(std::size_t i=0;i<s.count;++i) {
        const auto& r=s.rows[i];
        if(!Relevant(r)||r.local.scope||r.local.port>65535||r.remote.family!=r.local.family||r.remote.port>65535||
           (r.remote.family==4&&r.remote.scope)||r.state<1||r.state>12||(!s.all_states&&r.state!=2))return false;
        if(r.state==2&&(r.remote.address!=std::array<std::uint8_t,16>{}||r.remote.port||r.remote.scope))return false;
        wildcard=wildcard||r.local.address==std::array<std::uint8_t,16>{};++row_counts[r.local.family==6?1:0];
    }
    return wildcard==s.wildcard&&row_counts[0]==s.tables[0].matched&&row_counts[1]==s.tables[1].matched;
}
inline bool OwnedExactly(const EndpointSnapshot& s) noexcept {
    if(!s.expected_pid||!EndpointComplete(s)||s.wildcard||s.count!=2)return false;
    std::array<std::uint32_t,2> counts{};
    for(std::size_t i=0;i<s.count;++i) {
        const auto& r=s.rows[i];
        if(r.state!=2||r.owner_pid!=s.expected_pid)return false;
        const auto endpoint=r.local.family==6?1u:0u;
        if(!SameTuple(r.local,Destination(endpoint)))return false;
        ++counts[endpoint];
    }
    return counts[0]==1&&counts[1]==1;
}
// This new diagnostic retains TIME_WAIT and every other table row separately.
// A successful normal listener exit + empty Job is joined to NoLiveListeners by
// the writer. This predicate makes no all-state endpoint-release assertion.
inline bool NoLiveListeners(const EndpointSnapshot& s) noexcept {
    if(!s.all_states||!EndpointComplete(s)||s.wildcard)return false;
    for(std::size_t i=0;i<s.count;++i)if(s.rows[i].state==2)return false;
    return true;
}
inline bool Released(const EndpointSnapshot& s) noexcept {
    return s.all_states&&EndpointComplete(s)&&s.count==0&&!s.wildcard;
}
inline std::string Hex(const char* bytes,std::size_t count) {
    constexpr char digits[]="0123456789ABCDEF";std::string out;out.reserve(count*2);
    for(std::size_t i=0;i<count;++i){const auto c=static_cast<unsigned char>(bytes[i]);out+=digits[c>>4];out+=digits[c&15];}return out;
}
inline void PrintTuple(std::ostream& out,const char* prefix,const Tuple& t) {
    out<<' '<<prefix<<"_family="<<t.family<<' '<<prefix<<"_scope="<<t.scope<<' '<<prefix<<"_port="<<t.port<<' '<<prefix<<"_hex=";
    for(auto byte:t.address){const char b=static_cast<char>(byte);out<<Hex(&b,1);}
}
inline std::string Serialize(const Snapshot& s) {
    std::ostringstream out;
    out<<"CNG_TCP_TUPLE_LISTENER_V1 complete="<<Complete(s)<<" magic="<<s.magic<<" version="<<s.version<<" bytes="<<s.bytes
       <<" count="<<s.count<<" capacity="<<kCapacity<<" parent_pid="<<s.parent_pid<<" parent_created="<<s.parent_created
       <<" listener_pid="<<s.listener_pid<<" listener_created="<<s.listener_created<<" run_nonce_hex="<<Hex(s.run_nonce.data(),32)
       <<" producer_started="<<s.producer_started<<" sealed="<<s.sealed<<" ready_owners_verified="<<s.ready_owners_verified
       <<" started_filetime="<<s.started_filetime<<" finished_filetime="<<s.finished_filetime
       <<" accept_attempts="<<s.accept_attempts<<" would_block="<<s.would_block<<" overflow="<<s.overflow
       <<" service_error="<<s.service_error<<" socket_close_error="<<s.socket_close_error<<" winsock_cleanup_error="<<s.winsock_cleanup_error<<'\n';
    for(const auto& r:s.setup) {
        out<<"SETUP endpoint="<<r.endpoint<<" complete="<<SetupComplete(r,r.endpoint)<<" socket_raw="<<r.socket_raw
           <<" socket_return="<<r.socket_return<<" socket_error="<<r.socket_error
           <<" exclusive_return="<<r.exclusive_return<<" exclusive_error="<<r.exclusive_error
           <<" exclusive_value="<<r.exclusive_value<<" exclusive_bytes="<<r.exclusive_bytes
           <<" ipv6_only_attempted="<<r.ipv6_only_attempted<<" ipv6_only_return="<<r.ipv6_only_return
           <<" ipv6_only_error="<<r.ipv6_only_error<<" ipv6_only_value="<<r.ipv6_only_value<<" ipv6_only_bytes="<<r.ipv6_only_bytes
           <<" bind_return="<<r.bind_return<<" bind_error="<<r.bind_error<<" name_return="<<r.name_return<<" name_error="<<r.name_error
           <<" nonblocking_return="<<r.nonblocking_return<<" nonblocking_error="<<r.nonblocking_error
           <<" listen_return="<<r.listen_return<<" listen_error="<<r.listen_error<<" local_bytes="<<r.local_bytes<<" local_parsed="<<r.local_parsed;
        PrintTuple(out,"local",r.local);out<<'\n';
    }
    for(std::size_t i=0;i<s.count&&i<s.records.size();++i) {
        const auto& r=s.records[i];
        out<<"EXCHANGE index="<<i<<" sequence="<<r.sequence<<" endpoint="<<r.endpoint<<" invocation="<<r.invocation
           <<" socket_raw="<<r.accepted_socket_raw<<" accept_return="<<r.accept_return<<" accept_error="<<r.accept_error
           <<" peer_bytes="<<r.peer_bytes<<" local_bytes="<<r.local_bytes<<" peer_parsed="<<r.peer_parsed<<" local_parsed="<<r.local_parsed;
        PrintTuple(out,"local",r.local);PrintTuple(out,"peer",r.peer);
        out<<" started_filetime="<<r.started_filetime<<" finished_filetime="<<r.finished_filetime
           <<" started_ms="<<r.started_ms<<" finished_ms="<<r.finished_ms<<" received_bytes="<<r.received_bytes
           <<" sent_bytes="<<r.sent_bytes<<" request_hex="<<Hex(r.request.data(),r.received_bytes<r.request.size()?r.received_bytes:r.request.size())
           <<" ack_hex="<<Hex(r.ack.data(),r.sent_bytes<r.ack.size()?r.sent_bytes:r.ack.size())
           <<" request_matches="<<r.request_matches<<" duplicate="<<r.duplicate<<" ack_attempted="<<r.ack_attempted
           <<" calls="<<r.call_count<<" call_overflow="<<r.call_overflow<<" budget_exhausted="<<r.budget_exhausted<<" control_stopped="<<r.control_stopped<<'\n';
        for(std::size_t j=0;j<r.call_count&&j<r.calls.size();++j) {
            const auto& c=r.calls[j];const auto stage=static_cast<std::size_t>(c.stage);
            out<<"CALL exchange="<<i<<" index="<<j<<" stage="<<(stage<kStageNames.size()?kStageNames[stage]:"INVALID")
               <<" return="<<c.returned<<" wsa_error="<<c.wsa_error<<" elapsed_ms="<<c.elapsed_ms<<'\n';
        }
    }
    out<<"END CNG_TCP_TUPLE_LISTENER_V1 client_pid_attribution=0 no_receive_proves_block=0 hard_deadline_proved=0 production_authorized=0\n";
    auto text=out.str();
    if(text.size()>kMaximumTextBytes)return "CNG_TCP_TUPLE_LISTENER_V1 complete=0 reason=OUTPUT_BOUND\n";
    return text;
}
inline std::string Serialize(const EndpointSnapshot& s) {
    std::ostringstream out;
    out<<"CNG_TCP_TUPLE_ENDPOINT_V1 complete="<<EndpointComplete(s)<<" owned_exactly="<<OwnedExactly(s)<<" released="<<Released(s)
       <<" no_live_listeners="<<NoLiveListeners(s)<<" expected_pid="<<s.expected_pid<<" all_states="<<s.all_states<<" count="<<s.count<<" capacity="<<kEndpointCapacity
       <<" truncated="<<s.truncated<<" wildcard="<<s.wildcard<<" started_ms="<<s.started_ms<<" finished_ms="<<s.finished_ms<<'\n';
    for(std::size_t i=0;i<s.tables.size();++i) {
        const auto& t=s.tables[i];
        out<<"TABLE family="<<(i?6:4)<<" attempted="<<t.attempted<<" calls="<<t.calls<<" size_error="<<t.size_error<<" error="<<t.error<<" shape_error="<<t.shape_error
           <<" capacity="<<t.capacity<<" returned="<<t.returned<<" reported="<<t.reported<<" scanned="<<t.scanned<<" matched="<<t.matched<<" malformed="<<t.malformed<<'\n';
    }
    for(std::size_t i=0;i<s.count&&i<s.rows.size();++i){const auto& r=s.rows[i];out<<"ROW index="<<i<<" state="<<r.state<<" owner_pid="<<r.owner_pid;PrintTuple(out,"local",r.local);PrintTuple(out,"remote",r.remote);out<<'\n';}
    out<<"END CNG_TCP_TUPLE_ENDPOINT_V1 scope=TCP4_127.0.0.1_7899_TCP6_LOOPBACK_7898_ONLY atomic=0 pid_attribution=0 hard_deadline_proved=0 production_authorized=0\n";
    return out.str();
}
} // namespace cng::p0::tcp_tuple_listener_v1
