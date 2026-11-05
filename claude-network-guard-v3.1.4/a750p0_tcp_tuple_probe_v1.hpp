#pragma once
// Separate dual-family explicit-local-tuple TCP diagnostic. A trace is data, never a WFP/PID/deadline proof.
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

namespace cng::p0::tcp_tuple_probe_v1 {
inline constexpr std::size_t kMaximumCalls=256,kMaximumOutputBytes=32768;
inline constexpr std::uint64_t kMaximumElapsedMs=60000,kExchangeBudgetMs=8000;
inline constexpr std::size_t kWireBytes=50;
static_assert(sizeof("CNG_TCP1_REQ1")-1+1+32+1+2+1==kWireBytes,"request framing is exactly 50 bytes");
static_assert(sizeof("CNG_TCP1_ACK1")-1+1+32+1+2+1==kWireBytes,"ACK framing is exactly 50 bytes");
inline constexpr std::uint64_t kInvalidSocket=std::numeric_limits<std::uint64_t>::max();
enum class Identity : std::uint32_t {Target,NonTarget};
enum class Destination : std::uint32_t {Tcp4,Tcp6};
enum class Stage : std::uint32_t {Startup,Socket,Nonblocking,Ipv6Only,Bind,PreLocal,Connect,
    WaitConnect,SocketError,WaitSend,Send,WaitReceive,Receive,PostLocal,SocketClose,WinsockCleanup,None};
inline constexpr std::array<const char*,17> kStageNames{{"STARTUP","SOCKET","NONBLOCKING","IPV6_ONLY","BIND","PRE_LOCAL","CONNECT",
    "WAIT_CONNECT","SO_ERROR","WAIT_SEND","SEND","WAIT_RECV","RECV","POST_LOCAL","SOCKET_CLOSE","WSA_CLEANUP","NONE"}};
struct Call {Stage stage=Stage::None;std::int32_t returned=0;std::uint32_t wsa_error=0;std::uint64_t elapsed_ms=0;};
struct Tuple {std::uint32_t family=0,scope=0,port=0;std::array<std::uint8_t,16> address{};};
struct Packet {
    Identity identity=Identity::Target;Destination destination=Destination::Tcp4;
    std::string run_nonce;std::uint32_t invocation=0,raw_protocol=6;
    std::array<Call,kMaximumCalls> calls{};std::uint32_t count=0;
    std::uint64_t socket_raw=0,elapsed_ms=0;
    std::uint32_t socket_error=0,socket_error_bytes=0,sent_bytes=0;
    std::uint32_t ipv6_only_value=0,ipv6_only_bytes=0;
    Tuple before{},after{};std::string received;
    bool truncated=false,budget_exhausted=false;
};
inline bool ValidNonce(const std::string& nonce) noexcept {
    if(nonce.size()!=32)return false;
    for(char ch:nonce)if(!((ch>='0'&&ch<='9')||(ch>='a'&&ch<='f')))return false;
    return true;
}
inline const char* Address(Destination value) noexcept {return value==Destination::Tcp4?"127.0.0.1":"::1";}
inline constexpr std::uint32_t Port(Destination value) noexcept {return value==Destination::Tcp4?7899u:7898u;}
inline std::string Wire(const char* prefix,const std::string& nonce,std::uint32_t invocation) {
    if(!ValidNonce(nonce)||invocation>11)return {};
    return std::string(prefix)+" "+nonce+" "+char('0'+invocation/10)+char('0'+invocation%10)+"\n";
}
inline std::string Request(const std::string& nonce,std::uint32_t invocation){return Wire("CNG_TCP1_REQ1",nonce,invocation);}
inline std::string Ack(const std::string& nonce,std::uint32_t invocation){return Wire("CNG_TCP1_ACK1",nonce,invocation);}
inline bool ParseArguments(const std::vector<std::string>& args,Packet& output) {
    output=Packet{};
    if(args.size()!=5||args[0]!="--tcp"||!ValidNonce(args[3]))return false;
    if(!((args[1]=="127.0.0.1"&&args[2]=="7899")||(args[1]=="::1"&&args[2]=="7898")))return false;
    std::uint32_t invocation=0;bool found=false;
    for(std::uint32_t i=0;i<12;++i)if(args[4]==std::to_string(i)){invocation=i;found=true;break;}
    if(!found)return false;
    output.destination=args[1]=="127.0.0.1"?Destination::Tcp4:Destination::Tcp6;
    output.run_nonce=args[3];output.invocation=invocation;return true;
}
enum class Result : std::uint32_t {Invalid,Success,ApiError,Timeout,PeerClosed,AckMismatch,TupleMismatch,RecordBound,OptionShape};
inline constexpr std::array<const char*,9> kResultNames{{"INVALID","SUCCESS","API_ERROR","TIMEOUT","PEER_CLOSED","ACK_MISMATCH","TUPLE_MISMATCH","RECORD_BOUND","OPTION_SHAPE"}};
enum class ErrorSource : std::uint32_t {None,StartupReturn,WinsockLastError,SocketOption,WaitDeadline};
inline constexpr std::array<const char*,5> kErrorSourceNames{{"NONE","STARTUP_RETURN","WSA_LAST_ERROR","SO_ERROR_VALUE","WAIT_DEADLINE"}};
struct Assessment {
    bool valid=false,diagnostics_complete=false,tuple_complete=false,tuple_equal=false;
    Result result=Result::Invalid;Stage failure_stage=Stage::None;std::uint32_t wsa_error=0;
    ErrorSource error_source=ErrorSource::None;
    int ExitCode() const noexcept {return !valid||!diagnostics_complete?3:(result==Result::Success?0:1);}
    bool ConsistentWithExpectedBlock() const noexcept {
        return valid&&diagnostics_complete&&tuple_complete&&result==Result::ApiError&&wsa_error==10013&&
            ((failure_stage==Stage::SocketError&&error_source==ErrorSource::SocketOption)||
             ((failure_stage==Stage::Connect||failure_stage==Stage::Send||failure_stage==Stage::Receive)&&error_source==ErrorSource::WinsockLastError));
    }
};
inline std::array<std::uint8_t,16> SourceAddress(Destination destination) noexcept {
    std::array<std::uint8_t,16> bytes{};
    if(destination==Destination::Tcp4){bytes[0]=127;bytes[3]=1;}else bytes[15]=1;
    return bytes;
}
inline bool ExactSource(const Tuple& tuple,Destination destination) noexcept {
    return static_cast<unsigned>(destination)<=1&&tuple.family==(destination==Destination::Tcp4?4u:6u)&&
        !tuple.scope&&tuple.port>0&&tuple.port<=65535&&tuple.address==SourceAddress(destination);
}
inline bool ExactSource(const Tuple& tuple) noexcept {return ExactSource(tuple,Destination::Tcp4)||ExactSource(tuple,Destination::Tcp6);}
inline bool SameTuple(const Tuple& left,const Tuple& right) noexcept {return left.family==right.family&&left.scope==right.scope&&left.port==right.port&&left.address==right.address;}
inline bool ZeroTuple(const Tuple& tuple) noexcept {return !tuple.family&&!tuple.scope&&!tuple.port&&tuple.address==std::array<std::uint8_t,16>{};}
inline bool Pending(std::uint32_t error) noexcept {return error==10035||error==10036||error==10037;}
inline Assessment Assess(const Packet& p) {
    Assessment a;
    if(static_cast<unsigned>(p.identity)>1||static_cast<unsigned>(p.destination)>1||p.raw_protocol!=6||!ValidNonce(p.run_nonce)||p.invocation>11||
       p.count>kMaximumCalls||!p.count||(p.truncated&&p.budget_exhausted)||p.received.size()>51||p.sent_bytes>50||p.elapsed_ms>kMaximumElapsedMs)return a;
    std::uint64_t sum=0;
    for(std::size_t i=0;i<p.count;++i) {
        const auto& c=p.calls[i];if(static_cast<unsigned>(c.stage)>=static_cast<unsigned>(Stage::None)||c.elapsed_ms>p.elapsed_ms||c.wsa_error>65535)return a;
        if(c.elapsed_ms>p.elapsed_ms-sum)return a;
        sum+=c.elapsed_ms;
        if(c.stage==Stage::Startup){if(c.returned<0||c.returned>65535||static_cast<std::uint32_t>(c.returned)!=c.wsa_error)return a;}
        else {
            const bool select=c.stage==Stage::WaitConnect||c.stage==Stage::WaitSend||c.stage==Stage::WaitReceive;
            const auto maximum=select?2:(c.stage==Stage::Send?50:(c.stage==Stage::Receive?51:0));
            if(c.returned < -1||c.returned>maximum||(c.returned==-1)!=(c.wsa_error!=0))return a;
        }
    }
    std::size_t at=0;bool shape=true;
    auto take=[&](Stage stage)->const Call* {if(at>=p.count||p.calls[at].stage!=stage){shape=false;return nullptr;}return &p.calls[at++];};
    auto failure=[&](Result result,Stage stage,std::uint32_t error=0,ErrorSource source=ErrorSource::None){if(a.result==Result::Invalid||a.result==Result::Success){a.result=result;a.failure_stage=stage;a.wsa_error=error;a.error_source=source;}};
    auto api=[&](const Call* c){if(!c)return false;if(c->returned==-1){failure(Result::ApiError,c->stage,c->wsa_error,ErrorSource::WinsockLastError);return false;}return true;};
    const auto* startup=take(Stage::Startup);if(!startup)return a;
    if(startup->returned) {
        if(at!=p.count||p.socket_raw||!ZeroTuple(p.before)||!ZeroTuple(p.after)||p.socket_error||p.socket_error_bytes||p.ipv6_only_value||p.ipv6_only_bytes||p.sent_bytes||!p.received.empty()||p.truncated||p.budget_exhausted)return a;
        a.valid=true;a.result=Result::ApiError;a.failure_stage=Stage::Startup;a.wsa_error=startup->wsa_error;a.error_source=ErrorSource::StartupReturn;return a;
    }
    const auto* socket=take(Stage::Socket);if(!socket)return a;
    bool winsockClean=false,closed=false,postExact=false;std::size_t sent=0,received=0;
    const bool haveSocket=socket->returned==0;
    if(haveSocket==(p.socket_raw==kInvalidSocket))return a;
    if(!haveSocket) {
        failure(Result::ApiError,Stage::Socket,socket->wsa_error,ErrorSource::WinsockLastError);
        if(!ZeroTuple(p.before)||!ZeroTuple(p.after)||p.socket_error||p.socket_error_bytes||p.ipv6_only_value||p.ipv6_only_bytes||p.sent_bytes||!p.received.empty()||p.truncated||p.budget_exhausted)return a;
    } else {
        bool flow=api(take(Stage::Nonblocking));
        bool hadIpv6Only=false;
        if(flow&&p.destination==Destination::Tcp6) {
            hadIpv6Only=true;
            const auto* option=take(Stage::Ipv6Only);flow=api(option);
            if(p.ipv6_only_value!=1||p.ipv6_only_bytes!=4)return Assessment{};
        }
        if(!hadIpv6Only&&(p.ipv6_only_value||p.ipv6_only_bytes))return Assessment{};
        if(flow)flow=api(take(Stage::Bind));
        bool preAttempted=false;
        if(flow) {
            preAttempted=true;flow=api(take(Stage::PreLocal));
            if(!flow&&!ZeroTuple(p.before))return Assessment{};
            if(flow) {a.tuple_complete=ExactSource(p.before,p.destination);if(!a.tuple_complete){failure(Result::TupleMismatch,Stage::PreLocal);flow=false;}}
        }
        if(!preAttempted&&!ZeroTuple(p.before))return Assessment{};
        if(flow) {
            const auto* c=take(Stage::Connect);if(!c)return Assessment{};
            if(c->returned==-1&&Pending(c->wsa_error)) {
                const auto* wait=take(Stage::WaitConnect);if(!wait)return Assessment{};
                flow=api(wait);
                if(flow&&wait->returned==0){failure(Result::Timeout,Stage::WaitConnect,10060,ErrorSource::WaitDeadline);flow=false;}
                if(flow) {
                    const auto* so=take(Stage::SocketError);flow=api(so);
                    if(flow&&p.socket_error_bytes!=4){failure(Result::OptionShape,Stage::SocketError);flow=false;}
                    if(flow&&p.socket_error){failure(Result::ApiError,Stage::SocketError,p.socket_error,ErrorSource::SocketOption);flow=false;}
                }
            } else flow=api(c);
        }
        bool hadSo=false;for(std::size_t i=0;i<at;++i)hadSo=hadSo||p.calls[i].stage==Stage::SocketError;
        if(!hadSo&&(p.socket_error||p.socket_error_bytes))return Assessment{};
        if(p.socket_error>65535)return Assessment{};
        const auto request=Request(p.run_nonce,p.invocation),ack=Ack(p.run_nonce,p.invocation);
        bool stopFlagUsed=false;
        auto stopped=[&](){
            if(at<p.count&&p.calls[at].stage==Stage::PostLocal&&(p.truncated||p.budget_exhausted)) {
                stopFlagUsed=true;failure(p.truncated?Result::RecordBound:Result::Timeout,Stage::None,p.budget_exhausted?10060u:0u,p.budget_exhausted?ErrorSource::WaitDeadline:ErrorSource::None);return true;
            }return false;
        };
        while(flow&&sent<request.size()) {
            if(stopped()){flow=false;break;}
            const auto* wait=take(Stage::WaitSend);flow=api(wait);if(!wait)return Assessment{};
            if(flow&&wait->returned==0){failure(Result::Timeout,Stage::WaitSend,10060,ErrorSource::WaitDeadline);flow=false;}
            if(!flow)break;
            const auto* c=take(Stage::Send);if(!c)return Assessment{};
            if(c->returned==-1&&c->wsa_error==10035)continue;
            flow=api(c);if(!flow)break;
            if(!c->returned){failure(Result::PeerClosed,Stage::Send);flow=false;break;}
            if(static_cast<std::size_t>(c->returned)>request.size()-sent)return Assessment{};
            sent+=static_cast<std::size_t>(c->returned);
        }
        while(flow&&received<ack.size()) {
            if(stopped()){flow=false;break;}
            const auto* wait=take(Stage::WaitReceive);flow=api(wait);if(!wait)return Assessment{};
            if(flow&&wait->returned==0){failure(Result::Timeout,Stage::WaitReceive,10060,ErrorSource::WaitDeadline);flow=false;}
            if(!flow)break;
            const auto* c=take(Stage::Receive);if(!c)return Assessment{};
            if(c->returned==-1&&c->wsa_error==10035)continue;
            flow=api(c);if(!flow)break;
            if(!c->returned){failure(Result::PeerClosed,Stage::Receive);flow=false;break;}
            if(static_cast<std::size_t>(c->returned)>ack.size()+1-received)return Assessment{};
            received+=static_cast<std::size_t>(c->returned);
            if(received>ack.size()){failure(Result::AckMismatch,Stage::Receive);flow=false;break;}
        }
        if((p.truncated||p.budget_exhausted)&&!stopFlagUsed)return Assessment{};
        if(sent!=p.sent_bytes||received!=p.received.size())return Assessment{};
        if(flow){if(p.truncated||p.budget_exhausted)return Assessment{};a.result=p.received==ack?Result::Success:Result::AckMismatch;a.failure_stage=a.result==Result::Success?Stage::None:Stage::Receive;}
        const auto* post=take(Stage::PostLocal);if(!post)return Assessment{};
        postExact=post->returned==0&&ExactSource(p.after,p.destination)&&SameTuple(p.before,p.after);
        a.tuple_equal=a.tuple_complete&&postExact;
        if(post->returned==-1&&!ZeroTuple(p.after))return Assessment{};
        if(post->returned==-1)failure(Result::ApiError,Stage::PostLocal,post->wsa_error,ErrorSource::WinsockLastError);
        else if(!postExact)failure(Result::TupleMismatch,Stage::PostLocal);
        const auto* close=take(Stage::SocketClose);if(!close)return Assessment{};
        closed=close->returned==0;
        if(!closed)failure(Result::ApiError,Stage::SocketClose,close->wsa_error,ErrorSource::WinsockLastError);
    }
    const auto* cleanup=take(Stage::WinsockCleanup);if(!cleanup)return Assessment{};
    winsockClean=cleanup->returned==0;
    if(!winsockClean)failure(Result::ApiError,Stage::WinsockCleanup,cleanup->wsa_error,ErrorSource::WinsockLastError);
    if(!shape||at!=p.count)return Assessment{};
    a.valid=true;a.diagnostics_complete=haveSocket&&a.tuple_complete&&postExact&&closed&&winsockClean&&!p.truncated&&!p.budget_exhausted;
    return a;
}
namespace detail {
inline std::vector<std::string> Split(const std::string& raw,char separator) {
    std::vector<std::string> parts;std::size_t start=0;
    for(;;){auto end=raw.find(separator,start);parts.push_back(raw.substr(start,end==std::string::npos?end:end-start));if(end==std::string::npos)return parts;start=end+1;}
}
inline bool Unsigned(const std::string& raw,std::uint64_t& value) noexcept {
    if(raw.empty()||raw.size()>20||(raw.size()>1&&raw[0]=='0'))return false;
    value=0;
    for(char ch:raw){if(ch<'0'||ch>'9')return false;const auto digit=static_cast<std::uint64_t>(ch-'0');if(value>(std::numeric_limits<std::uint64_t>::max()-digit)/10)return false;value=value*10+digit;}return true;
}
inline bool Field(const std::string& raw,const char* key,std::string& value){const std::string prefix=std::string(key)+"=";if(raw.compare(0,prefix.size(),prefix))return false;value=raw.substr(prefix.size());return true;}
inline bool Number(const std::string& raw,const char* key,std::uint64_t& value){std::string s;return Field(raw,key,s)&&Unsigned(s,value);}
inline std::string Hex(const std::string& bytes){constexpr char d[]="0123456789ABCDEF";std::string out;for(unsigned char c:bytes){out+=d[c>>4];out+=d[c&15];}return out;}
inline bool Unhex(const std::string& text,std::string& out){out.clear();if(text.size()%2)return false;for(std::size_t i=0;i<text.size();i+=2){unsigned value=0;for(std::size_t j=0;j<2;++j){char c=text[i+j];unsigned digit=0;if(c>='0'&&c<='9')digit=static_cast<unsigned>(c-'0');else if(c>='A'&&c<='F')digit=static_cast<unsigned>(c-'A'+10);else return false;value=value*16+digit;}out+=static_cast<char>(value);}return true;}
inline std::string TupleLine(const char* name,const Tuple& t){std::string bytes;for(auto b:t.address)bytes+=static_cast<char>(b);return std::string(name)+" family="+std::to_string(t.family)+" address_hex="+Hex(bytes)+" scope="+std::to_string(t.scope)+" port="+std::to_string(t.port)+"\n";}
}
inline bool Format(const Packet& p,std::string& output) {
    output.clear();if(static_cast<unsigned>(p.identity)>1||static_cast<unsigned>(p.destination)>1||p.raw_protocol!=6||!ValidNonce(p.run_nonce)||p.invocation>11||p.count>kMaximumCalls||p.received.size()>51)return false;
    const auto a=Assess(p);
    output="CNG_TCP_TUPLE_PROBE_V1 identity="+std::string(p.identity==Identity::Target?"TARGET":"NONTARGET")+" destination="+Address(p.destination)+" raw_protocol="+std::to_string(p.raw_protocol)+" port="+std::to_string(Port(p.destination))+" run_nonce="+p.run_nonce+" invocation="+std::to_string(p.invocation)+"\n";
    output+="SUMMARY result="+std::string(kResultNames[static_cast<unsigned>(a.result)])+" failure_stage="+kStageNames[static_cast<unsigned>(a.failure_stage)]+" wsa_error="+std::to_string(a.wsa_error)+" error_source="+kErrorSourceNames[static_cast<unsigned>(a.error_source)]+" schema_valid="+std::to_string(a.valid)+" diagnostics_complete="+std::to_string(a.diagnostics_complete)+" tuple_complete="+std::to_string(a.tuple_complete)+" tuple_equal="+std::to_string(a.tuple_equal)+" exit_code="+std::to_string(a.ExitCode())+" calls="+std::to_string(p.count)+" truncated="+std::to_string(p.truncated)+" budget_exhausted="+std::to_string(p.budget_exhausted)+" elapsed_ms="+std::to_string(p.elapsed_ms)+"\n";
    std::string socket(8,'\0');for(std::size_t i=0;i<8;++i)socket[i]=static_cast<char>((p.socket_raw>>((7-i)*8))&255u);
    output+="SOCKET raw="+detail::Hex(socket)+" so_error="+std::to_string(p.socket_error)+" so_error_bytes="+std::to_string(p.socket_error_bytes)+" ipv6_only_value="+std::to_string(p.ipv6_only_value)+" ipv6_only_bytes="+std::to_string(p.ipv6_only_bytes)+"\n";
    output+=detail::TupleLine("PRE_LOCAL",p.before)+detail::TupleLine("POST_LOCAL",p.after);
    output+="EXCHANGE sent_bytes="+std::to_string(p.sent_bytes)+" received_bytes="+std::to_string(p.received.size())+" received_hex="+(p.received.empty()?"-":detail::Hex(p.received))+"\n";
    for(std::size_t i=0;i<p.count;++i){const auto& c=p.calls[i];if(static_cast<unsigned>(c.stage)>=static_cast<unsigned>(Stage::None)){output.clear();return false;}output+="CALL index="+std::to_string(i)+" stage="+kStageNames[static_cast<unsigned>(c.stage)]+" return="+std::to_string(c.returned)+" wsa_error="+std::to_string(c.wsa_error)+" elapsed_ms="+std::to_string(c.elapsed_ms)+"\n";}
    output+="END CNG_TCP_TUPLE_PROBE_V1 attribution_proved=0 process_identity_proved=0 scope_attribution_proved=0 os_hard_deadline_proved=0 production_authorized=0\n";
    if(output.size()>kMaximumOutputBytes){output.clear();return false;}return true;
}
// Parse accepts canonical captured data, including schema_valid=0. Call Assess
// before admitting it; framing success alone never means a complete observation.
inline bool Parse(const std::string& raw,Packet& output) {
    output=Packet{};if(raw.empty()||raw.size()>kMaximumOutputBytes)return false;
    std::string text;bool crlf=false,lf=false;
    for(std::size_t i=0;i<raw.size();++i){unsigned char c=static_cast<unsigned char>(raw[i]);if(c=='\r'){if(i+1>=raw.size()||raw[i+1]!='\n')return false;crlf=true;continue;}if(c=='\n'){if(i==0||raw[i-1]!='\r')lf=true;}else if(c<32||c>126)return false;text+=static_cast<char>(c);}
    if((crlf&&lf)||text.back()!='\n')return false;
    const auto lines=detail::Split(text,'\n');if(lines.size()<8||lines.size()>kMaximumCalls+8||!lines.back().empty())return false;
    Packet p;p.count=static_cast<std::uint32_t>(lines.size()-8);std::string value;std::uint64_t n=0;
    const auto header=detail::Split(lines[0],' ');if(header.size()!=7||header[0]!="CNG_TCP_TUPLE_PROBE_V1")return false;
    if(header[1]=="identity=TARGET")p.identity=Identity::Target;else if(header[1]=="identity=NONTARGET")p.identity=Identity::NonTarget;else return false;
    if(header[2]=="destination=127.0.0.1")p.destination=Destination::Tcp4;else if(header[2]=="destination=::1")p.destination=Destination::Tcp6;else return false;
    if(!detail::Number(header[3],"raw_protocol",n)||n!=6||!detail::Number(header[4],"port",n)||n!=Port(p.destination)||!detail::Field(header[5],"run_nonce",p.run_nonce)||!ValidNonce(p.run_nonce)||!detail::Number(header[6],"invocation",n)||n>11)return false;
    p.invocation=static_cast<std::uint32_t>(n);
    const auto summary=detail::Split(lines[1],' ');if(summary.size()!=14)return false;
    if(!detail::Number(summary[11],"truncated",n)||n>1)return false;
    p.truncated=n!=0;
    if(!detail::Number(summary[12],"budget_exhausted",n)||n>1)return false;
    p.budget_exhausted=n!=0;
    if(!detail::Number(summary[13],"elapsed_ms",p.elapsed_ms))return false;
    const auto socket=detail::Split(lines[2],' ');if(socket.size()!=6||socket[0]!="SOCKET"||!detail::Field(socket[1],"raw",value)||value.size()!=16)return false;
    std::string binary;if(!detail::Unhex(value,binary))return false;for(unsigned char c:binary)p.socket_raw=(p.socket_raw<<8)|c;
    if(!detail::Number(socket[2],"so_error",n)||n>0xffffffffu)return false;
    p.socket_error=static_cast<std::uint32_t>(n);
    if(!detail::Number(socket[3],"so_error_bytes",n)||n>0xffffffffu)return false;
    p.socket_error_bytes=static_cast<std::uint32_t>(n);
    if(!detail::Number(socket[4],"ipv6_only_value",n)||n>0xffffffffu)return false;
    p.ipv6_only_value=static_cast<std::uint32_t>(n);
    if(!detail::Number(socket[5],"ipv6_only_bytes",n)||n>0xffffffffu)return false;
    p.ipv6_only_bytes=static_cast<std::uint32_t>(n);
    auto tuple=[&](std::size_t index,const char* name,Tuple& t){
        const auto f=detail::Split(lines[index],' ');
        if(f.size()!=5||f[0]!=name||!detail::Number(f[1],"family",n)||n>0xffffffffu)return false;
        t.family=static_cast<std::uint32_t>(n);
        if(!detail::Field(f[2],"address_hex",value)||value.size()!=32||!detail::Unhex(value,binary))return false;
        for(std::size_t i=0;i<16;++i)t.address[i]=static_cast<std::uint8_t>(binary[i]);
        if(!detail::Number(f[3],"scope",n)||n>0xffffffffu)return false;
        t.scope=static_cast<std::uint32_t>(n);
        if(!detail::Number(f[4],"port",n)||n>0xffffffffu)return false;
        t.port=static_cast<std::uint32_t>(n);return true;
    };
    if(!tuple(3,"PRE_LOCAL",p.before)||!tuple(4,"POST_LOCAL",p.after))return false;
    const auto exchange=detail::Split(lines[5],' ');if(exchange.size()!=4||exchange[0]!="EXCHANGE"||!detail::Number(exchange[1],"sent_bytes",n)||n>0xffffffffu)return false;
    p.sent_bytes=static_cast<std::uint32_t>(n);
    std::uint64_t received=0;if(!detail::Number(exchange[2],"received_bytes",received)||received>51||!detail::Field(exchange[3],"received_hex",value))return false;
    if(value=="-"){if(received)return false;}else if(!detail::Unhex(value,p.received)||p.received.size()!=received)return false;
    for(std::size_t i=0;i<p.count;++i){const auto f=detail::Split(lines[6+i],' ');if(f.size()!=6||f[0]!="CALL"||!detail::Number(f[1],"index",n)||n!=i||!detail::Field(f[2],"stage",value))return false;bool found=false;for(std::size_t j=0;j<static_cast<unsigned>(Stage::None);++j)if(value==kStageNames[j]){p.calls[i].stage=static_cast<Stage>(j);found=true;break;}if(!found||!detail::Field(f[3],"return",value))return false;if(value=="-1")p.calls[i].returned=-1;else{if(!detail::Unsigned(value,n)||n>2147483647u)return false;
    p.calls[i].returned=static_cast<std::int32_t>(n);}if(!detail::Number(f[4],"wsa_error",n)||n>0xffffffffu)return false;
    p.calls[i].wsa_error=static_cast<std::uint32_t>(n);if(!detail::Number(f[5],"elapsed_ms",p.calls[i].elapsed_ms))return false;}
    std::string canonical;if(!Format(p,canonical)||canonical!=text)return false;output=p;return true;
}
} // namespace cng::p0::tcp_tuple_probe_v1
