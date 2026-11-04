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

namespace cng::p0::address_listener_v1 {
inline constexpr std::uint32_t kMagic=0xC750A101u,kVersion=1,kPort=7898;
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
    return "CNG_ADDR_REQ1 "+nonce+" "+char('0'+invocation/10)+char('0'+invocation%10)+"\n";
}
inline std::string Ack(const std::string& nonce,std::uint32_t invocation) {
    if(!ValidNonce(nonce)||invocation>11)return {};
    return "CNG_ADDR_ACK1 "+nonce+" "+char('0'+invocation/10)+char('0'+invocation%10)+"\n";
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
    std::uint32_t family=0,port=0;
    std::array<std::uint8_t,4> address{};
};
inline Tuple Destination(std::uint32_t endpoint) noexcept {
    return {4,kPort,{{127,0,0,static_cast<std::uint8_t>(endpoint+1)}}};
}
inline bool SameTuple(const Tuple& a,const Tuple& b) noexcept {
    return a.family==b.family&&a.port==b.port&&a.address==b.address;
}
inline bool ExactPeer(const Tuple& value) noexcept {
    return value.family==4&&value.port>0&&value.port<=65535&&value.address==std::array<std::uint8_t,4>{{127,0,0,1}};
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
    std::array<char,51> request{};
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
    std::uint32_t service_error=0,socket_close_error=0,winsock_cleanup_error=0;
    bool producer_started=false,sealed=false,overflow=false,ready_owners_verified=false;
};
static_assert(std::is_trivially_copyable_v<Exchange>&&std::is_trivially_copyable_v<Snapshot>);
inline bool SuccessfulExchange(const Exchange& r,const std::string& nonce) {
    if(r.endpoint>1||r.invocation>11||r.accept_return||r.accept_error||
       r.accepted_socket_raw==kInvalidSocket||!r.accepted_socket_raw||
       !r.peer_parsed||!r.local_parsed||r.peer_bytes!=16||r.local_bytes!=16||
       !SameTuple(r.local,Destination(r.endpoint))||!ExactPeer(r.peer)||
       !r.started_filetime||r.finished_filetime<r.started_filetime||
       !r.started_ms||r.finished_ms<r.started_ms||r.finished_ms-r.started_ms>kExchangeBudgetMs||
       r.call_count<6||r.call_count>kMaximumCalls||r.call_overflow||r.budget_exhausted||r.control_stopped||
       !r.request_matches||r.duplicate||!r.ack_attempted||r.received_bytes!=kWireBytes||r.sent_bytes!=kWireBytes)return false;
    std::uint32_t invocation=0;
    if(!ParseRequest(r.request,r.received_bytes,nonce,invocation)||invocation!=r.invocation)return false;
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
    TableStatus table{};
    std::array<EndpointRow,kEndpointCapacity> rows{};
    bool all_states=false,truncated=false,wildcard=false;
};
inline bool Relevant(const EndpointRow& r) noexcept {
    return r.local.family==4&&r.local.port==kPort&&
        (r.local.address==std::array<std::uint8_t,4>{}||r.local.address==Destination(0).address||r.local.address==Destination(1).address);
}
inline bool EndpointComplete(const EndpointSnapshot& s) noexcept {
    const auto& t=s.table;
    if(!s.started_ms||s.finished_ms<s.started_ms||!t.attempted||t.calls<2||t.calls>5||
       t.size_error!=122||t.error||t.shape_error||t.capacity<4||t.capacity>4u*1024u*1024u||
       t.returned<4||t.returned>t.capacity||t.reported!=t.scanned||t.matched!=s.count||
       t.matched>t.scanned||t.malformed||s.count>kEndpointCapacity||s.truncated||
       t.reported>(t.returned-4)/24)return false;
    bool wildcard=false;
    for(std::size_t i=0;i<s.count;++i) {
        const auto& r=s.rows[i];
        if(!Relevant(r)||r.local.port>65535||r.remote.family!=4||r.remote.port>65535||r.state<1||r.state>12||
           (!s.all_states&&r.state!=2))return false;
        if(r.state==2&&(r.remote.address!=std::array<std::uint8_t,4>{}||r.remote.port))return false;
        wildcard=wildcard||r.local.address==std::array<std::uint8_t,4>{};
    }
    return wildcard==s.wildcard;
}
inline bool OwnedExactly(const EndpointSnapshot& s) noexcept {
    if(!s.expected_pid||!EndpointComplete(s)||s.wildcard||s.count!=2)return false;
    std::array<std::uint32_t,2> counts{};
    for(std::size_t i=0;i<s.count;++i) {
        const auto& r=s.rows[i];
        if(r.state!=2||r.owner_pid!=s.expected_pid)return false;
        ++counts[r.local.address==Destination(0).address?0u:1u];
    }
    return counts[0]==1&&counts[1]==1;
}
inline bool Released(const EndpointSnapshot& s) noexcept {
    return s.all_states&&EndpointComplete(s)&&s.count==0&&!s.wildcard;
}
inline std::string Hex(const char* bytes,std::size_t count) {
    constexpr char digits[]="0123456789ABCDEF";std::string out;out.reserve(count*2);
    for(std::size_t i=0;i<count;++i){const auto c=static_cast<unsigned char>(bytes[i]);out+=digits[c>>4];out+=digits[c&15];}return out;
}
inline void PrintTuple(std::ostream& out,const char* prefix,const Tuple& t) {
    out<<' '<<prefix<<"_family="<<t.family<<' '<<prefix<<"_port="<<t.port<<' '<<prefix<<"_hex=";
    for(auto byte:t.address){const char b=static_cast<char>(byte);out<<Hex(&b,1);}
}
inline std::string Serialize(const Snapshot& s) {
    std::ostringstream out;
    out<<"CNG_ADDRESS_LISTENER_V1 complete="<<Complete(s)<<" magic="<<s.magic<<" version="<<s.version<<" bytes="<<s.bytes
       <<" count="<<s.count<<" capacity="<<kCapacity<<" parent_pid="<<s.parent_pid<<" parent_created="<<s.parent_created
       <<" listener_pid="<<s.listener_pid<<" listener_created="<<s.listener_created<<" run_nonce_hex="<<Hex(s.run_nonce.data(),32)
       <<" producer_started="<<s.producer_started<<" sealed="<<s.sealed<<" ready_owners_verified="<<s.ready_owners_verified
       <<" started_filetime="<<s.started_filetime<<" finished_filetime="<<s.finished_filetime
       <<" accept_attempts="<<s.accept_attempts<<" would_block="<<s.would_block<<" overflow="<<s.overflow
       <<" service_error="<<s.service_error<<" socket_close_error="<<s.socket_close_error<<" winsock_cleanup_error="<<s.winsock_cleanup_error<<'\n';
    for(std::size_t i=0;i<s.count&&i<s.records.size();++i) {
        const auto& r=s.records[i];
        out<<"EXCHANGE index="<<i<<" sequence="<<r.sequence<<" endpoint="<<r.endpoint<<" invocation="<<r.invocation
           <<" socket_raw="<<r.accepted_socket_raw<<" accept_return="<<r.accept_return<<" accept_error="<<r.accept_error
           <<" peer_bytes="<<r.peer_bytes<<" local_bytes="<<r.local_bytes<<" peer_parsed="<<r.peer_parsed<<" local_parsed="<<r.local_parsed;
        PrintTuple(out,"local",r.local);PrintTuple(out,"peer",r.peer);
        out<<" started_filetime="<<r.started_filetime<<" finished_filetime="<<r.finished_filetime
           <<" started_ms="<<r.started_ms<<" finished_ms="<<r.finished_ms<<" received_bytes="<<r.received_bytes
           <<" sent_bytes="<<r.sent_bytes<<" request_hex="<<Hex(r.request.data(),r.received_bytes<r.request.size()?r.received_bytes:r.request.size())
           <<" request_matches="<<r.request_matches<<" duplicate="<<r.duplicate<<" ack_attempted="<<r.ack_attempted
           <<" calls="<<r.call_count<<" call_overflow="<<r.call_overflow<<" budget_exhausted="<<r.budget_exhausted<<" control_stopped="<<r.control_stopped<<'\n';
        for(std::size_t j=0;j<r.call_count&&j<r.calls.size();++j) {
            const auto& c=r.calls[j];const auto stage=static_cast<std::size_t>(c.stage);
            out<<"CALL exchange="<<i<<" index="<<j<<" stage="<<(stage<kStageNames.size()?kStageNames[stage]:"INVALID")
               <<" return="<<c.returned<<" wsa_error="<<c.wsa_error<<" elapsed_ms="<<c.elapsed_ms<<'\n';
        }
    }
    out<<"END CNG_ADDRESS_LISTENER_V1 client_pid_attribution=0 no_receive_proves_block=0 hard_deadline_proved=0 production_authorized=0\n";
    auto text=out.str();
    if(text.size()>kMaximumTextBytes)return "CNG_ADDRESS_LISTENER_V1 complete=0 reason=OUTPUT_BOUND\n";
    return text;
}
inline std::string Serialize(const EndpointSnapshot& s) {
    std::ostringstream out;const auto& t=s.table;
    out<<"CNG_ADDRESS_ENDPOINT_V1 complete="<<EndpointComplete(s)<<" owned_exactly="<<OwnedExactly(s)<<" released="<<Released(s)
       <<" expected_pid="<<s.expected_pid<<" all_states="<<s.all_states<<" count="<<s.count<<" capacity="<<kEndpointCapacity
       <<" truncated="<<s.truncated<<" wildcard="<<s.wildcard<<" started_ms="<<s.started_ms<<" finished_ms="<<s.finished_ms<<'\n'
       <<"TABLE attempted="<<t.attempted<<" calls="<<t.calls<<" size_error="<<t.size_error<<" error="<<t.error<<" shape_error="<<t.shape_error
       <<" capacity="<<t.capacity<<" returned="<<t.returned<<" reported="<<t.reported<<" scanned="<<t.scanned<<" matched="<<t.matched<<" malformed="<<t.malformed<<'\n';
    for(std::size_t i=0;i<s.count&&i<s.rows.size();++i){const auto& r=s.rows[i];out<<"ROW index="<<i<<" state="<<r.state<<" owner_pid="<<r.owner_pid;PrintTuple(out,"local",r.local);PrintTuple(out,"remote",r.remote);out<<'\n';}
    out<<"END CNG_ADDRESS_ENDPOINT_V1 scope=TCP4_FIXED_DESTINATIONS_ONLY atomic=0 pid_attribution=0 hard_deadline_proved=0 production_authorized=0\n";
    return out.str();
}
} // namespace cng::p0::address_listener_v1
