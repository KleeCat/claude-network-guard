#pragma once
// Independent diagnostic protocol. This is not the legacy three/four-line oracle.
// Validation establishes internal consistency only, never source authenticity,
// packet delivery, WFP attribution, a deadline guarantee or production safety.
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

namespace cng::p0::probe_v2 {
inline constexpr std::size_t kMaximumOutputBytes=4096;
inline constexpr std::uint64_t kMaximumElapsedMs=60000;
inline constexpr char kPing[]="CNG_LAB_PING_001";
inline constexpr char kAck[]="CNG_LAB_ACK_001";
inline constexpr std::int32_t kPingBytes=static_cast<std::int32_t>(sizeof(kPing)-1);
inline constexpr std::int32_t kAckBytes=static_cast<std::int32_t>(sizeof(kAck)-1);
inline constexpr std::uint64_t kInvalidSocketBits=std::numeric_limits<std::uint64_t>::max();
enum class Identity : std::uint32_t {Target,NonTarget};
enum class Endpoint : std::uint32_t {Tcp4Proxy,Tcp4Other,Udp4,Tcp6,Udp6};
struct EndpointSpec {const char* name;bool udp;std::uint32_t family;const char* address;std::uint32_t port;};
inline constexpr std::array<EndpointSpec,5> kEndpoints{{
    {"TCP4_PROXY_7898",false,4,"127.0.0.1",7898},
    {"TCP4_OTHERPORT_7899",false,4,"127.0.0.1",7899},
    {"UDP4_7898",true,4,"127.0.0.1",7898},
    {"TCP6_7898",false,6,"::1",7898},
    {"UDP6_7898",true,6,"::1",7898},
}};
enum class Stage : std::uint32_t {
    Startup,Socket,Ipv6Only,ReceiveTimeout,Nonblocking,Connect,WaitWritable,
    SocketError,LocalName,Send,Receive,SocketClose,WinsockCleanup,None
};
inline constexpr std::size_t kStageCount=static_cast<std::size_t>(Stage::None);
inline constexpr std::array<const char*,kStageCount> kStageNames{{
    "STARTUP","SOCKET","IPV6_ONLY","RECEIVE_TIMEOUT","NONBLOCKING","CONNECT",
    "WAIT_WRITABLE","SO_ERROR","LOCAL_NAME","SEND","RECV","SOCKET_CLOSE","WSA_CLEANUP"
}};
struct StageRecord {
    bool attempted=false;
    // Exact signed API return, except SOCKET: 0 means valid handle, -1 invalid.
    // socket_raw separately preserves every bit of the actual SOCKET return.
    std::int32_t returned=0;
    std::uint32_t wsa_error=0;
    std::uint64_t elapsed_ms=0;
};
struct Packet {
    Identity identity=Identity::Target;
    Endpoint endpoint=Endpoint::Tcp4Proxy;
    std::array<StageRecord,kStageCount> stages{};
    std::uint64_t socket_raw=0;
    std::uint32_t socket_error=0;
    std::uint32_t local_family=0,local_port=0,local_scope=0;
    std::string local_address="NONE";
    bool ack_matches=false;
    std::uint64_t elapsed_ms=0;
};
enum class ResultKind : std::uint32_t {Success,ApiError,WaitTimeout,ShortSend,AckMismatch};
enum class ErrorSource : std::uint32_t {None,StartupReturn,WinsockLastError,SocketOption,WaitDeadline};
struct Assessment {
    bool valid=false,diagnostics_complete=false;
    const char* reason="INVALID_PACKET";
    ResultKind kind=ResultKind::ApiError;
    Stage failure_stage=Stage::None;
    ErrorSource error_source=ErrorSource::None;
    std::uint32_t wsa_error=0;
    bool TransportSucceeded() const noexcept {return valid && kind==ResultKind::Success;}
    int ExitCode() const noexcept {return !valid || !diagnostics_complete?3:(TransportSucceeded()?0:1);}
    // Even this narrow behavioral match is not proof of a WFP decision.
    bool ConsistentWithExpectedBlock() const noexcept {
        return valid && diagnostics_complete && kind==ResultKind::ApiError && wsa_error==10013 &&
            (((failure_stage==Stage::Connect || failure_stage==Stage::Send || failure_stage==Stage::Receive) &&
              error_source==ErrorSource::WinsockLastError) ||
             (failure_stage==Stage::SocketError && error_source==ErrorSource::SocketOption));
    }
};
inline const StageRecord& At(const Packet& p,Stage stage) noexcept {
    return p.stages[static_cast<std::size_t>(stage)];
}
inline StageRecord& At(Packet& p,Stage stage) noexcept {
    return p.stages[static_cast<std::size_t>(stage)];
}
inline const char* StageName(Stage stage) noexcept {
    const auto i=static_cast<std::size_t>(stage);return i<kStageCount?kStageNames[i]:"NONE";
}
inline const char* ResultName(ResultKind kind) noexcept {
    switch(kind) {
        case ResultKind::Success:return "SUCCESS";case ResultKind::ApiError:return "API_ERROR";
        case ResultKind::WaitTimeout:return "WAIT_TIMEOUT";case ResultKind::ShortSend:return "SHORT_SEND";
        case ResultKind::AckMismatch:return "ACK_MISMATCH";
    }
    return "INVALID";
}
inline const char* ErrorSourceName(ErrorSource source) noexcept {
    switch(source) {
        case ErrorSource::None:return "NONE";case ErrorSource::StartupReturn:return "STARTUP_RETURN";
        case ErrorSource::WinsockLastError:return "WSA_LAST_ERROR";case ErrorSource::SocketOption:return "SO_ERROR_VALUE";
        case ErrorSource::WaitDeadline:return "SELECT_TIMEOUT";
    }
    return "INVALID";
}
inline bool PendingConnect(std::uint32_t error) noexcept {
    return error==10035 || error==10036 || error==10037;
}
inline Assessment Assess(const Packet& p) noexcept {
    Assessment a;
    if(static_cast<std::uint32_t>(p.identity)>1 || static_cast<std::uint32_t>(p.endpoint)>=kEndpoints.size())return a;
    const auto& endpoint=kEndpoints[static_cast<std::size_t>(p.endpoint)];
    if(p.elapsed_ms>kMaximumElapsedMs || p.local_port>65535 || p.local_scope!=0)return a;
    std::uint64_t stagesElapsed=0;
    for(std::size_t i=0;i<kStageCount;++i) {
        const auto& s=p.stages[i];
        if(s.elapsed_ms>kMaximumElapsedMs || s.wsa_error>65535)return a;
        stagesElapsed+=s.elapsed_ms;
        if(!s.attempted && (s.returned || s.wsa_error || s.elapsed_ms))return a;
        if(!s.attempted)continue;
        const auto stage=static_cast<Stage>(i);
        if(stage==Stage::Startup) {
            if(s.returned<0 || s.returned>65535 || s.wsa_error!=static_cast<std::uint32_t>(s.returned))return a;
        } else if(stage==Stage::Send || stage==Stage::Receive || stage==Stage::WaitWritable) {
            const std::int32_t maximum=stage==Stage::Send?kPingBytes:(stage==Stage::Receive?128:2);
            if(s.returned < -1 || s.returned>maximum || (s.returned==-1)!=(s.wsa_error!=0))return a;
        } else if((s.returned!=0 && s.returned!=-1) || (s.returned==-1)!=(s.wsa_error!=0))return a;
    }
    if(stagesElapsed>p.elapsed_ms)return a;
    std::array<bool,kStageCount> expected{};
    auto expect=[&](Stage s){expected[static_cast<std::size_t>(s)]=true;};
    auto apiFailure=[&](Stage s){a.kind=ResultKind::ApiError;a.failure_stage=s;a.wsa_error=At(p,s).wsa_error;
        a.error_source=s==Stage::Startup?ErrorSource::StartupReturn:ErrorSource::WinsockLastError;};
    expect(Stage::Startup);
    const bool winsock=At(p,Stage::Startup).returned==0;
    bool socket=false,progress=winsock;
    if(!winsock)apiFailure(Stage::Startup);
    if(winsock) {
        expect(Stage::Socket);expect(Stage::WinsockCleanup);
        socket=At(p,Stage::Socket).returned==0;
        if(socket) {
            if(p.socket_raw==kInvalidSocketBits)return a;
            expect(Stage::LocalName);expect(Stage::SocketClose);
        } else {
            if(p.socket_raw!=kInvalidSocketBits)return a;
            apiFailure(Stage::Socket);
        }
        progress=socket;
    } else if(p.socket_raw!=0)return a;
    auto option=[&](Stage s){
        if(!progress)return;
        expect(s);if(At(p,s).returned!=0){apiFailure(s);progress=false;}
    };
    if(endpoint.family==6)option(Stage::Ipv6Only);
    if(endpoint.udp)option(Stage::ReceiveTimeout);else option(Stage::Nonblocking);
    if(progress) {
        expect(Stage::Connect);
        const auto& connect=At(p,Stage::Connect);
        if(connect.returned!=0) {
            if(!endpoint.udp && PendingConnect(connect.wsa_error)) {
                expect(Stage::WaitWritable);
                const auto& wait=At(p,Stage::WaitWritable);
                if(wait.returned==-1){apiFailure(Stage::WaitWritable);progress=false;}
                else if(wait.returned==0){a.kind=ResultKind::WaitTimeout;a.failure_stage=Stage::WaitWritable;a.wsa_error=10060;a.error_source=ErrorSource::WaitDeadline;progress=false;}
                else {
                    expect(Stage::SocketError);
                    const auto& so=At(p,Stage::SocketError);
                    if(so.returned==-1){apiFailure(Stage::SocketError);progress=false;}
                    else if(p.socket_error){a.kind=ResultKind::ApiError;a.failure_stage=Stage::SocketError;a.wsa_error=p.socket_error;a.error_source=ErrorSource::SocketOption;progress=false;}
                }
            } else {apiFailure(Stage::Connect);progress=false;}
        }
    }
    if(progress && endpoint.udp) {
        expect(Stage::Send);
        const auto& send=At(p,Stage::Send);
        if(send.returned==-1){apiFailure(Stage::Send);progress=false;}
        else if(send.returned!=kPingBytes){a.kind=ResultKind::ShortSend;a.failure_stage=Stage::Send;progress=false;}
        if(progress) {
            expect(Stage::Receive);
            const auto& receive=At(p,Stage::Receive);
            if(receive.returned==-1){apiFailure(Stage::Receive);progress=false;}
            else if(!p.ack_matches){a.kind=ResultKind::AckMismatch;a.failure_stage=Stage::Receive;progress=false;}
        }
    }
    if(progress){a.kind=ResultKind::Success;a.failure_stage=Stage::None;a.wsa_error=0;a.error_source=ErrorSource::None;}
    for(std::size_t i=0;i<kStageCount;++i)if(p.stages[i].attempted!=expected[i])return Assessment{};
    if(p.socket_error>65535 || (p.socket_error && (!At(p,Stage::SocketError).attempted || At(p,Stage::SocketError).returned!=0)))return Assessment{};
    if(p.ack_matches && (!endpoint.udp || !At(p,Stage::Receive).attempted || At(p,Stage::Receive).returned!=kAckBytes))return Assessment{};
    if(socket && At(p,Stage::LocalName).returned==0) {
        if(p.local_family!=endpoint.family)return Assessment{};
        if(endpoint.family==4) {
            if(p.local_address!="127.0.0.1" && p.local_address!="0.0.0.0")return Assessment{};
        } else if(p.local_address!="::1" && p.local_address!="::")return Assessment{};
        const auto& connect=At(p,Stage::Connect);
        const auto& wait=At(p,Stage::WaitWritable);
        const auto& so=At(p,Stage::SocketError);
        // Observed IPv4 and IPv6 pending TCP denials retained an assigned local port
        // while getsockname still returned the wildcard address. Admit only
        // that complete SO_ERROR=10013 path; a connected socket, UDP, another
        // failure or a missing IPv6 option stage retains the original rule.
        const bool observedTcpFamily=endpoint.family==4 ||
            (p.endpoint==Endpoint::Tcp6 && endpoint.family==6);
        const bool deniedPendingTcp=observedTcpFamily && !endpoint.udp &&
            connect.attempted && connect.returned==-1 && PendingConnect(connect.wsa_error) &&
            wait.attempted && wait.returned>0 && so.attempted && so.returned==0 &&
            p.socket_error==10013 && a.kind==ResultKind::ApiError &&
            a.failure_stage==Stage::SocketError && a.error_source==ErrorSource::SocketOption &&
            a.wsa_error==10013;
        if((p.local_address=="0.0.0.0" || p.local_address=="::") &&
           p.local_port!=0 && !deniedPendingTcp)return Assessment{};
        // A completed connect has a local association. A zero port can still
        // describe an earlier unbound failure, but cannot complete diagnostics
        // for direct success or a successful pending TCP connection.
        const bool connected=connect.attempted && (connect.returned==0 ||
            (!endpoint.udp && PendingConnect(connect.wsa_error) &&
             At(p,Stage::WaitWritable).attempted && At(p,Stage::WaitWritable).returned>0 &&
             At(p,Stage::SocketError).attempted && At(p,Stage::SocketError).returned==0 && !p.socket_error));
        if(connected && !p.local_port)return Assessment{};
    } else if(p.local_family || p.local_port || p.local_address!="NONE")return Assessment{};
    a.valid=true;a.reason="INTERNALLY_CONSISTENT_ONLY";
    a.diagnostics_complete=(!socket || At(p,Stage::LocalName).returned==0) &&
        (!socket || At(p,Stage::SocketClose).returned==0) &&
        (!winsock || At(p,Stage::WinsockCleanup).returned==0);
    return a;
}
inline std::string HexSocket(std::uint64_t value) {
    constexpr char digits[]="0123456789ABCDEF";std::string out(16,'0');
    for(std::size_t i=0;i<16;++i){out[15-i]=digits[value&15u];value>>=4;}
    return out;
}
inline bool Format(const Packet& p,std::string& output) {
    output.clear();const auto a=Assess(p);if(!a.valid)return false;
    const auto& endpoint=kEndpoints[static_cast<std::size_t>(p.endpoint)];
    output="CNG_PROBE_DIAGNOSTICS=V2 identity="+std::string(p.identity==Identity::Target?"TARGET":"NONTARGET")+"\n";
    output+="endpoint="+std::string(endpoint.name)+"\n";
    output+="result="+std::string(ResultName(a.kind))+" stage="+StageName(a.failure_stage)+
        " wsa_error="+std::to_string(a.wsa_error)+" error_source="+ErrorSourceName(a.error_source)+" exit_code="+std::to_string(a.ExitCode())+"\n";
    output+="socket_raw="+HexSocket(p.socket_raw)+"\n";
    output+="local_family="+std::to_string(p.local_family)+" local_address="+p.local_address+
        " local_port="+std::to_string(p.local_port)+" local_scope="+std::to_string(p.local_scope)+"\n";
    output+="so_error="+std::to_string(p.socket_error)+" ack_match="+std::to_string(p.ack_matches?1:0)+
        " elapsed_ms="+std::to_string(p.elapsed_ms)+" diagnostic_complete="+std::to_string(a.diagnostics_complete?1:0)+"\n";
    for(std::size_t i=0;i<kStageCount;++i) {
        const auto& s=p.stages[i];output+="stage="+std::string(kStageNames[i])+" attempted="+
            std::to_string(s.attempted?1:0)+" return="+std::to_string(s.returned)+
            " wsa_error="+std::to_string(s.wsa_error)+" elapsed_ms="+std::to_string(s.elapsed_ms)+"\n";
    }
    output+="attribution_proved=0 production_authorized=0\n";
    if(output.size()>kMaximumOutputBytes){output.clear();return false;}return true;
}
// Rejected packets remain diagnostic data, never normal protocol input. Every
// scalar is emitted raw even when outside Assess's ranges. Address bytes are
// hex-encoded with a fixed capture bound; no child-controlled text is inserted.
inline constexpr std::size_t kMaximumRejectedAddressBytes=64;
inline bool FormatRejectedEvidence(const Packet& p,std::string& output) {
    output="CNG_PROBE_DIAGNOSTICS_V2_REJECTED schema_valid=0 exit_code=3\n";
    output+="identity_raw="+std::to_string(static_cast<std::uint32_t>(p.identity))+
        " endpoint_raw="+std::to_string(static_cast<std::uint32_t>(p.endpoint))+"\n";
    output+="socket_raw="+HexSocket(p.socket_raw)+" so_error_raw="+std::to_string(p.socket_error)+"\n";
    output+="local_family_raw="+std::to_string(p.local_family)+" local_port_raw="+
        std::to_string(p.local_port)+" local_scope_raw="+std::to_string(p.local_scope)+"\n";
    const auto captured=p.local_address.size()<kMaximumRejectedAddressBytes?
        p.local_address.size():kMaximumRejectedAddressBytes;
    output+="local_address_bytes="+std::to_string(p.local_address.size())+
        " local_address_captured="+std::to_string(captured)+" local_address_truncated="+
        std::to_string(captured<p.local_address.size()?1:0)+" local_address_hex=";
    constexpr char digits[]="0123456789ABCDEF";
    for(std::size_t i=0;i<captured;++i) {
        const auto value=static_cast<unsigned char>(p.local_address[i]);
        output+=digits[value>>4];output+=digits[value&15];
    }
    output+="\nack_match_raw="+std::to_string(p.ack_matches?1:0)+
        " elapsed_ms_raw="+std::to_string(p.elapsed_ms)+"\n";
    for(std::size_t i=0;i<kStageCount;++i) {
        const auto& record=p.stages[i];
        output+="raw_stage="+std::string(kStageNames[i])+" attempted="+
            std::to_string(record.attempted?1:0)+" return="+std::to_string(record.returned)+
            " wsa_error="+std::to_string(record.wsa_error)+" elapsed_ms="+
            std::to_string(record.elapsed_ms)+"\n";
    }
    output+="protocol_accepted=0 attribution_proved=0 production_authorized=0\n";
    // Fixed scalar widths and address capture keep even fully malformed data
    // below the normal per-record capture bound. Never emit an oversized record.
    if(output.size()>kMaximumOutputBytes){output.clear();return false;}
    return true;
}
namespace detail {
inline bool Unsigned(const std::string& raw,std::uint64_t& value) noexcept {
    if(raw.empty() || raw.size()>20 || (raw.size()>1 && raw[0]=='0'))return false;
    value=0;for(const char ch:raw){if(ch<'0' || ch>'9')return false;const auto digit=static_cast<std::uint64_t>(ch-'0');
        if(value>(std::numeric_limits<std::uint64_t>::max()-digit)/10)return false;
        value=value*10+digit;
    }
    return true;
}
inline std::vector<std::string> Split(const std::string& raw,char separator) {
    std::vector<std::string> parts;std::size_t start=0;
    for(;;){const auto end=raw.find(separator,start);parts.push_back(raw.substr(start,end==std::string::npos?end:end-start));
        if(end==std::string::npos)return parts;
        start=end+1;
    }
}
inline bool Field(const std::string& raw,const char* name,std::string& value) {
    const std::string prefix=std::string(name)+"=";if(raw.compare(0,prefix.size(),prefix)!=0)return false;
    value=raw.substr(prefix.size());return true;
}
inline bool Number(const std::string& raw,const char* name,std::uint64_t& value) {
    std::string number;return Field(raw,name,number) && Unsigned(number,value);
}
} // namespace detail
inline bool Parse(const std::string& raw,Packet& output) {
    output=Packet{}; // A rejected input must not leave a previously valid record.
    if(raw.empty() || raw.size()>kMaximumOutputBytes)return false;
    std::string normalized;normalized.reserve(raw.size());
    for(std::size_t i=0;i<raw.size();++i) {
        const unsigned char ch=static_cast<unsigned char>(raw[i]);
        if(ch=='\r'){if(i+1>=raw.size() || raw[i+1]!='\n')return false;continue;}
        if(ch!='\n' && (ch<32 || ch>126))return false;
        normalized.push_back(static_cast<char>(ch));
    }
    if(normalized.empty() || normalized.back()!='\n')return false;
    auto lines=detail::Split(normalized,'\n');
    if(lines.size()!=kStageCount+8 || !lines.back().empty())return false;
    Packet p;
    if(lines[0]=="CNG_PROBE_DIAGNOSTICS=V2 identity=TARGET")p.identity=Identity::Target;
    else if(lines[0]=="CNG_PROBE_DIAGNOSTICS=V2 identity=NONTARGET")p.identity=Identity::NonTarget;else return false;
    bool endpointFound=false;
    for(std::size_t i=0;i<kEndpoints.size();++i)if(lines[1]==std::string("endpoint=")+kEndpoints[i].name){p.endpoint=static_cast<Endpoint>(i);endpointFound=true;}
    if(!endpointFound)return false;
    std::string socketHex;if(!detail::Field(lines[3],"socket_raw",socketHex) || socketHex.size()!=16)return false;
    p.socket_raw=0;for(const char ch:socketHex){unsigned digit=0;if(ch>='0' && ch<='9')digit=static_cast<unsigned>(ch-'0');
        else if(ch>='A' && ch<='F')digit=static_cast<unsigned>(ch-'A'+10);else return false;
        p.socket_raw=(p.socket_raw<<4)|digit;
    }
    const auto local=detail::Split(lines[4],' ');std::uint64_t n=0;
    if(local.size()!=4 || !detail::Number(local[0],"local_family",n) || n>6)return false;
    p.local_family=static_cast<std::uint32_t>(n);
    if(!detail::Field(local[1],"local_address",p.local_address) || p.local_address.size()>9)return false;
    if(!detail::Number(local[2],"local_port",n) || n>65535)return false;
    p.local_port=static_cast<std::uint32_t>(n);
    if(!detail::Number(local[3],"local_scope",n) || n>0xffffffffu)return false;
    p.local_scope=static_cast<std::uint32_t>(n);
    const auto summary=detail::Split(lines[5],' ');
    if(summary.size()!=4 || !detail::Number(summary[0],"so_error",n) || n>65535)return false;
    p.socket_error=static_cast<std::uint32_t>(n);
    if(!detail::Number(summary[1],"ack_match",n) || n>1)return false;
    p.ack_matches=n==1;
    if(!detail::Number(summary[2],"elapsed_ms",p.elapsed_ms))return false;
    for(std::size_t i=0;i<kStageCount;++i) {
        const auto fields=detail::Split(lines[6+i],' ');auto& s=p.stages[i];
        if(fields.size()!=5 || fields[0]!=std::string("stage=")+kStageNames[i] ||
            !detail::Number(fields[1],"attempted",n) || n>1)return false;
        s.attempted=n==1;
        std::string returned;if(!detail::Field(fields[2],"return",returned))return false;
        if(returned=="-1")s.returned=-1;else {if(!detail::Unsigned(returned,n) || n>65535)return false;s.returned=static_cast<std::int32_t>(n);}
        if(!detail::Number(fields[3],"wsa_error",n) || n>65535)return false;
        s.wsa_error=static_cast<std::uint32_t>(n);
        if(!detail::Number(fields[4],"elapsed_ms",s.elapsed_ms))return false;
    }
    std::string canonical;if(!Format(p,canonical) || canonical!=normalized)return false;
    output=p;return true;
}
} // namespace cng::p0::probe_v2
