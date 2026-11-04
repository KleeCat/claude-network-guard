// Pure fabricated records only: no Windows headers, sockets, processes or WFP.
#include "a750p0_probe_diagnostics_v2.hpp"
#include <iostream>
#include <stdexcept>
#include <utility>

namespace {
using namespace cng::p0::probe_v2;
std::size_t checks=0;
void Check(bool ok,const char* label) {
    ++checks;if(!ok)throw std::runtime_error(label);
}
void Time(Packet& p) {
    p.elapsed_ms=3;
    for(const auto& stage:p.stages)p.elapsed_ms+=stage.elapsed_ms;
}
void Set(Packet& p,Stage stage,std::int32_t returned=0,std::uint32_t error=0) {
    At(p,stage)={true,returned,error,1};
}
Packet Good(Endpoint endpoint=Endpoint::Udp4) {
    Packet p;p.endpoint=endpoint;p.socket_raw=0xF123;
    const auto& spec=kEndpoints[static_cast<std::size_t>(endpoint)];
    Set(p,Stage::Startup);Set(p,Stage::Socket);
    if(spec.family==6)Set(p,Stage::Ipv6Only);
    if(spec.udp)Set(p,Stage::ReceiveTimeout);else Set(p,Stage::Nonblocking);
    Set(p,Stage::Connect);Set(p,Stage::LocalName);Set(p,Stage::SocketClose);Set(p,Stage::WinsockCleanup);
    if(spec.udp){Set(p,Stage::Send,kPingBytes);Set(p,Stage::Receive,kAckBytes);p.ack_matches=true;}
    p.local_family=spec.family;p.local_address=spec.address;p.local_port=52000;
    Time(p);return p;
}
void Remove(Packet& p,Stage stage){At(p,stage)={};}
Packet Failure(Endpoint endpoint,Stage failed,std::uint32_t error=10013) {
    Packet p=Good(endpoint);const auto& spec=kEndpoints[static_cast<std::size_t>(endpoint)];
    const std::array<Stage,8> path{{Stage::Startup,Stage::Socket,
        spec.family==6?Stage::Ipv6Only:Stage::None,
        spec.udp?Stage::ReceiveTimeout:Stage::Nonblocking,Stage::Connect,
        spec.udp?Stage::Send:Stage::None,spec.udp?Stage::Receive:Stage::None,Stage::None}};
    bool after=false;
    for(const auto stage:path) {
        if(stage==Stage::None)continue;
        if(after)Remove(p,stage);
        if(stage==failed){Set(p,stage,stage==Stage::Startup?static_cast<std::int32_t>(error):-1,error);after=true;}
    }
    p.ack_matches=false;
    if(failed==Stage::Startup || failed==Stage::Socket) {
        Remove(p,Stage::LocalName);Remove(p,Stage::SocketClose);
        p.local_family=0;p.local_address="NONE";p.local_port=0;
        if(failed==Stage::Startup){Remove(p,Stage::WinsockCleanup);p.socket_raw=0;}
        else p.socket_raw=kInvalidSocketBits;
    }
    Time(p);return p;
}
void RoundTrip(const Packet& p) {
    std::string text;Check(Format(p,text),"format");Check(text.size()<=kMaximumOutputBytes,"output bound");
    Packet parsed;Check(Parse(text,parsed),"parse own output");
    std::string again;Check(Format(parsed,again) && again==text,"canonical round trip");
    std::string crlf;
    for(const char ch:text){if(ch=='\n')crlf+='\r';crlf+=ch;}
    Check(Parse(crlf,parsed),"CRLF round trip");
    Check(!Assess(p).ConsistentWithExpectedBlock() || Assess(p).wsa_error==10013,"never broaden block acceptance");
}
std::string Replace(std::string text,const std::string& before,const std::string& after) {
    const auto at=text.find(before);Check(at!=std::string::npos,"replacement anchor");text.replace(at,before.size(),after);return text;
}
void Rejected(const Packet& p){std::string text="old";Check(!Assess(p).valid && !Format(p,text) && text.empty(),"invalid model rejected");}
void Run() {
    for(std::size_t i=0;i<kEndpoints.size();++i)for(std::uint32_t identity=0;identity<2;++identity) {
        Packet p=Good(static_cast<Endpoint>(i));p.identity=static_cast<Identity>(identity);
        Check(Assess(p).TransportSucceeded() && Assess(p).ExitCode()==0,"valid endpoint success");RoundTrip(p);
    }
    for(const auto endpoint:{Endpoint::Udp4,Endpoint::Udp6,Endpoint::Tcp4Proxy,Endpoint::Tcp6}) {
        const auto& spec=kEndpoints[static_cast<std::size_t>(endpoint)];
        std::vector<Stage> stages{Stage::Startup,Stage::Socket};
        if(spec.family==6)stages.push_back(Stage::Ipv6Only);
        stages.push_back(spec.udp?Stage::ReceiveTimeout:Stage::Nonblocking);stages.push_back(Stage::Connect);
        if(spec.udp){stages.push_back(Stage::Send);stages.push_back(Stage::Receive);}
        for(const auto stage:stages)for(const std::uint32_t error:{10013u,10060u}) {
            const auto p=Failure(endpoint,stage,error);const auto a=Assess(p);
            Check(a.valid && !a.TransportSucceeded() && a.kind==ResultKind::ApiError && a.failure_stage==stage && a.wsa_error==error && a.ExitCode()==1,"phase API failure retained");
            Check(a.ConsistentWithExpectedBlock()==(error==10013 && (stage==Stage::Connect || stage==Stage::Send || stage==Stage::Receive)),"only network access denial can be behavior consistent");
            RoundTrip(p);
        }
    }
    for(std::int32_t sent=0;sent<kPingBytes;++sent) {
        Packet p=Good();Set(p,Stage::Send,sent);Remove(p,Stage::Receive);p.ack_matches=false;Time(p);
        Check(Assess(p).valid && Assess(p).kind==ResultKind::ShortSend && Assess(p).wsa_error==0 && !Assess(p).ConsistentWithExpectedBlock(),"short send has no invented WSA error");RoundTrip(p);
    }
    for(std::int32_t received=0;received<=128;++received) {
        Packet p=Good();Set(p,Stage::Receive,received);p.ack_matches=false;Time(p);
        Check(Assess(p).valid && Assess(p).kind==ResultKind::AckMismatch && Assess(p).wsa_error==0 && !Assess(p).ConsistentWithExpectedBlock(),"bad ACK is protocol failure");RoundTrip(p);
    }
    for(const auto pending:{10035u,10036u,10037u})for(const std::int32_t ready:{-1,0,1,2}) {
        Packet p=Good(Endpoint::Tcp4Proxy);Set(p,Stage::Connect,-1,pending);
        Set(p,Stage::WaitWritable,ready,ready==-1?10060u:0u);
        if(ready>0)Set(p,Stage::SocketError);
        Time(p);const auto a=Assess(p);
        Check(a.valid && a.TransportSucceeded()==(ready>0),"pending TCP lifecycle");
        if(ready==0)Check(a.kind==ResultKind::WaitTimeout && a.error_source==ErrorSource::WaitDeadline && a.wsa_error==10060,"select timeout explicitly synthetic");
        Check(!a.ConsistentWithExpectedBlock(),"TCP timeout not expected block");RoundTrip(p);
    }
    for(const auto error:{10013u,10060u}) {
        Packet p=Good(Endpoint::Tcp4Proxy);Set(p,Stage::Connect,-1,10035);Set(p,Stage::WaitWritable,1);Set(p,Stage::SocketError);p.socket_error=error;Time(p);
        Check(Assess(p).valid && Assess(p).error_source==ErrorSource::SocketOption && Assess(p).wsa_error==error,"SO_ERROR value retained separately");
        Check(Assess(p).ConsistentWithExpectedBlock()==(error==10013),"SO_ERROR timeout never block");RoundTrip(p);
        Set(p,Stage::SocketError,-1,error);p.socket_error=0;Time(p);
        Check(Assess(p).valid && !Assess(p).ConsistentWithExpectedBlock(),"getsockopt failure is not connect denial");RoundTrip(p);
    }
    {
        // Actual rejected-packet shape from the separately identified Guest
        // invocation: no packet delivery or WFP attribution is inferred here.
        Packet observed=Good(Endpoint::Tcp4Other);
        Set(observed,Stage::Connect,-1,10035);Set(observed,Stage::WaitWritable,1);
        Set(observed,Stage::SocketError);observed.socket_error=10013;
        observed.local_address="0.0.0.0";observed.local_port=49679;Time(observed);
        const auto a=Assess(observed);
        Check(a.valid && a.diagnostics_complete && a.kind==ResultKind::ApiError &&
              a.failure_stage==Stage::SocketError && a.error_source==ErrorSource::SocketOption &&
              a.wsa_error==10013 && a.ExitCode()==1 && !a.TransportSucceeded() &&
              a.ConsistentWithExpectedBlock(),"observed pending TCP4 denial retains assigned wildcard tuple");
        RoundTrip(observed);
        std::string text;Check(Format(observed,text),"observed pending denial formatted");
        Check(text.find("local_address=0.0.0.0 local_port=49679")!=std::string::npos,
              "observed local tuple emitted without rewriting address or port");
        Packet parsed;
        Check(!Parse(Replace(text,"error_source=SO_ERROR_VALUE","error_source=WSA_LAST_ERROR"),parsed),
              "observed denial cannot forge a different error source");
        Check(!Parse(Replace(text,"exit_code=1","exit_code=0"),parsed),
              "observed denial cannot claim success");
        for(const auto error:{0u,10060u,10061u}) {
            Packet p=observed;p.socket_error=error;Rejected(p);
            Check(!Assess(p).ConsistentWithExpectedBlock(),"assigned wildcard exception is only SO_ERROR 10013");
        }
        for(const auto stage:{Stage::Connect,Stage::WaitWritable,Stage::SocketError,
                              Stage::LocalName,Stage::SocketClose,Stage::WinsockCleanup}) {
            Packet p=observed;Remove(p,stage);Rejected(p);
        }
        Packet p=observed;Set(p,Stage::SocketError,-1,10013);p.socket_error=0;Time(p);Rejected(p);
        p=Failure(Endpoint::Tcp4Other,Stage::Connect,10013);
        p.local_address="0.0.0.0";p.local_port=49679;Rejected(p);
        p=observed;Set(p,Stage::WaitWritable,0);Remove(p,Stage::SocketError);
        p.socket_error=0;Time(p);Rejected(p);
        p=observed;p.local_port=65536;Rejected(p);
        p=observed;p.elapsed_ms=0;Rejected(p);
        p=observed;p.local_family=6;Rejected(p);
        p=observed;p.local_scope=1;Rejected(p);
        p=observed;p.local_address="192.0.2.1";Rejected(p);
        p=Failure(Endpoint::Tcp4Other,Stage::Socket);
        p.local_address="0.0.0.0";p.local_port=49679;p.local_family=4;Rejected(p);
        for(const auto endpoint:{Endpoint::Tcp4Proxy,Endpoint::Tcp4Other,Endpoint::Tcp6}) {
            p=Good(endpoint);p.local_address=endpoint==Endpoint::Tcp6?"::":"0.0.0.0";Rejected(p);
            Set(p,Stage::Connect,-1,10035);Set(p,Stage::WaitWritable,1);
            Set(p,Stage::SocketError);Time(p);Rejected(p);
        }
        p=observed;p.endpoint=Endpoint::Tcp6;p.local_family=6;p.local_address="::";
        // Changing family without the required IPv6-only option remains invalid.
        Time(p);Rejected(p);
        for(const auto endpoint:{Endpoint::Udp4,Endpoint::Udp6}) {
            p=Good(endpoint);p.local_address=endpoint==Endpoint::Udp4?"0.0.0.0":"::";Rejected(p);
            p=Failure(endpoint,Stage::Send,10013);
            p.local_address=endpoint==Endpoint::Udp4?"0.0.0.0":"::";Rejected(p);
        }
        for(const auto stage:{Stage::SocketClose,Stage::WinsockCleanup}) {
            p=observed;Set(p,stage,-1,10060);Time(p);const auto incomplete=Assess(p);
            Check(incomplete.valid && !incomplete.diagnostics_complete && incomplete.ExitCode()==3 &&
                  !incomplete.ConsistentWithExpectedBlock(),"observed denial does not excuse cleanup failure");
            RoundTrip(p);
        }
    }
    {
        // Exact stage/tuple shape of the later independently identified IPv6
        // rejection. This fabricates the record and proves no WFP attribution.
        Packet observed=Good(Endpoint::Tcp6);observed.socket_raw=0xDC;
        Set(observed,Stage::Connect,-1,10035);Set(observed,Stage::WaitWritable,1);
        Set(observed,Stage::SocketError);observed.socket_error=10013;
        observed.local_address="::";observed.local_port=49681;
        for(auto& stage:observed.stages)stage.elapsed_ms=0;
        observed.elapsed_ms=0;
        const auto a=Assess(observed);
        Check(a.valid && a.diagnostics_complete && a.kind==ResultKind::ApiError &&
              a.failure_stage==Stage::SocketError && a.error_source==ErrorSource::SocketOption &&
              a.wsa_error==10013 && a.ExitCode()==1 && !a.TransportSucceeded() &&
              a.ConsistentWithExpectedBlock(),"observed pending TCP6 denial retains assigned wildcard tuple");
        RoundTrip(observed);
        std::string text;Check(Format(observed,text),"observed TCP6 denial formatted");
        Check(text.find("local_family=6 local_address=:: local_port=49681 local_scope=0")!=std::string::npos &&
              text.find("socket_raw=00000000000000DC")!=std::string::npos,
              "observed IPv6 address port scope and socket emitted without rewriting");
        Packet parsed;
        for(const auto& replacement:{
                std::pair<const char*,const char*>{"error_source=SO_ERROR_VALUE","error_source=WSA_LAST_ERROR"},
                {"exit_code=1","exit_code=0"},
                {"local_family=6","local_family=4"},
                {"local_scope=0","local_scope=1"},
                {"local_port=49681","local_port=65536"}})
            Check(!Parse(Replace(text,replacement.first,replacement.second),parsed),
                  "observed TCP6 denial cannot forge source exit family scope or port");
        for(const auto stage:{Stage::Startup,Stage::Socket,Stage::Ipv6Only,Stage::Nonblocking,
                              Stage::Connect,Stage::WaitWritable,Stage::SocketError,
                              Stage::LocalName,Stage::SocketClose,Stage::WinsockCleanup}) {
            Packet p=observed;Remove(p,stage);Rejected(p);
        }
        for(const auto error:{0u,10060u,10061u}) {
            Packet p=observed;p.socket_error=error;Rejected(p);
            Check(!Assess(p).ConsistentWithExpectedBlock(),"TCP6 assigned wildcard exception is only SO_ERROR 10013");
        }
        Packet p=Failure(Endpoint::Tcp6,Stage::Connect,10013);
        p.local_address="::";p.local_port=49681;Rejected(p);
        p=observed;Set(p,Stage::SocketError,-1,10013);p.socket_error=0;Time(p);Rejected(p);
        p=observed;Set(p,Stage::WaitWritable,0);Remove(p,Stage::SocketError);
        p.socket_error=0;Time(p);Rejected(p);
        p=Failure(Endpoint::Tcp6,Stage::Ipv6Only,10013);
        p.local_address="::";p.local_port=49681;Rejected(p);
        p=observed;p.endpoint=Endpoint::Udp6;Rejected(p);
        p=observed;p.local_family=4;Rejected(p);
        p=observed;p.local_scope=1;Rejected(p);
        p=observed;p.local_port=65536;Rejected(p);
        p=observed;p.local_address="0.0.0.0";Rejected(p);
        p=observed;p.local_address="2001:db8::1";Rejected(p);
        p=observed;p.identity=static_cast<Identity>(2);Rejected(p);
        for(const auto stage:{Stage::SocketClose,Stage::WinsockCleanup}) {
            p=observed;Set(p,stage,-1,10060);Time(p);const auto incomplete=Assess(p);
            Check(incomplete.valid && !incomplete.diagnostics_complete && incomplete.ExitCode()==3 &&
                  !incomplete.ConsistentWithExpectedBlock(),"TCP6 tuple admission does not excuse cleanup failure");
            RoundTrip(p);
        }
    }
    for(const auto stage:{Stage::LocalName,Stage::SocketClose,Stage::WinsockCleanup}) {
        Packet p=Good();Set(p,stage,-1,10060);
        if(stage==Stage::LocalName){p.local_address="NONE";p.local_family=0;p.local_port=0;}
        Time(p);const auto a=Assess(p);
        Check(a.valid && a.TransportSucceeded() && !a.diagnostics_complete && a.ExitCode()==3,"independent diagnostic cleanup failure");RoundTrip(p);
    }
    {
        Packet p=Failure(Endpoint::Udp4,Stage::Connect);p.local_address="0.0.0.0";p.local_port=0;RoundTrip(p);
        p=Failure(Endpoint::Udp6,Stage::Connect);p.local_address="::";p.local_port=0;RoundTrip(p);
    }
    for(std::size_t i=0;i<kEndpoints.size();++i) {
        Packet p=Good(static_cast<Endpoint>(i));std::string text;
        Check(Format(p,text),"connected local tuple seed");
        p.local_port=0;Rejected(p);
        Packet parsed;
        Check(!Parse(Replace(text,"local_port=52000","local_port=0"),parsed),
              "successful connect cannot report an unassigned local port");
    }
    for(const auto endpoint:{Endpoint::Tcp4Proxy,Endpoint::Tcp4Other,Endpoint::Tcp6}) {
        Packet p=Good(endpoint);Set(p,Stage::Connect,-1,10035);
        Set(p,Stage::WaitWritable,1);Set(p,Stage::SocketError);Time(p);
        p.local_port=0;Rejected(p);
    }
    for(const auto endpoint:{Endpoint::Udp4,Endpoint::Udp6}) {
        for(const auto stage:{Stage::Send,Stage::Receive}) {
            Packet p=Failure(endpoint,stage,10060);p.local_port=0;Rejected(p);
        }
        Packet p=Good(endpoint);Set(p,Stage::Send,0);Remove(p,Stage::Receive);
        p.ack_matches=false;p.local_port=0;Time(p);Rejected(p);
    }
    for(std::size_t i=0;i<kStageCount;++i){Packet p=Good();p.stages[i].attempted=!p.stages[i].attempted;Rejected(p);}
    {
        Packet p=Good();p.identity=static_cast<Identity>(2);Rejected(p);
        p=Good();p.endpoint=static_cast<Endpoint>(5);Rejected(p);
        p=Good();p.local_family=6;Rejected(p);
        p=Good();p.local_port=65536;Rejected(p);
        p=Good();p.local_scope=1;Rejected(p);
        p=Good();p.local_address="192.0.2.1";Rejected(p);
        p=Good();p.local_address="0.0.0.0";Rejected(p);
        p=Good();p.local_address="127.0.0.1\n";Rejected(p);
        p=Good();p.socket_raw=kInvalidSocketBits;Rejected(p);
        p=Failure(Endpoint::Udp4,Stage::Socket);p.socket_raw=1;Rejected(p);
        p=Good();p.socket_error=10013;Rejected(p);
        p=Good();Set(p,Stage::Receive,kAckBytes-1);Rejected(p);
        p=Good();Set(p,Stage::Send,kPingBytes+1);Rejected(p);
        p=Good();Set(p,Stage::Receive,129);Rejected(p);
        p=Good();Set(p,Stage::Receive,-1,0);Rejected(p);
        p=Good();Set(p,Stage::Connect,0,10060);Rejected(p);
        p=Good();Set(p,Stage::Startup,-1,10060);Rejected(p);
        p=Good();At(p,Stage::Receive).elapsed_ms=kMaximumElapsedMs+1;Rejected(p);
        p=Good();p.elapsed_ms=kMaximumElapsedMs+1;Rejected(p);
        p=Good();p.elapsed_ms=0;Rejected(p);
        p=Good(Endpoint::Tcp4Proxy);Set(p,Stage::Send,kPingBytes);Rejected(p);
    }
    // Rejected raw evidence is deliberately outside the accepted packet schema.
    // These are bounded observability checks, not additional network scenarios.
    for(const auto error:{10013u,10060u,0xffffffffu}) {
        Packet p=Failure(Endpoint::Tcp4Other,Stage::Connect,error);
        p.local_address="0.0.0.0";p.local_port=52000;
        Rejected(p);
        std::string raw;Check(FormatRejectedEvidence(p,raw),"rejected raw formatting");
        Check(raw.size()<=kMaximumOutputBytes,"rejected raw capture bound");
        Check(raw.find("local_port_raw=52000")!=std::string::npos &&
              raw.find("local_address_hex=302E302E302E30")!=std::string::npos,
              "rejected wildcard and assigned port retained");
        Check(raw.find("raw_stage=CONNECT attempted=1 return=-1 wsa_error="+
              std::to_string(error)+" elapsed_ms=1")!=std::string::npos,
              "rejected immediate API error retained without reinterpretation");
        Packet parsed;Check(!Parse(raw,parsed) && !Assess(parsed).valid,
              "rejected fallback cannot become an accepted packet");
        Check(!Assess(p).ConsistentWithExpectedBlock(),"rejected fallback never a block");
    }
    {
        Packet p;
        p.identity=static_cast<Identity>(0xffffffffu);p.endpoint=static_cast<Endpoint>(0xffffffffu);
        p.socket_raw=std::numeric_limits<std::uint64_t>::max();p.socket_error=0xffffffffu;
        p.local_family=0xffffffffu;p.local_port=0xffffffffu;p.local_scope=0xffffffffu;
        p.local_address=std::string(8192,'\xFF');p.ack_matches=true;
        p.elapsed_ms=std::numeric_limits<std::uint64_t>::max();
        for(auto& stage:p.stages)stage={true,std::numeric_limits<std::int32_t>::min(),
            0xffffffffu,std::numeric_limits<std::uint64_t>::max()};
        std::string raw;Check(FormatRejectedEvidence(p,raw),"maximum raw scalar widths");
        Check(raw.size()<=kMaximumOutputBytes,"maximum rejected record still bounded");
        Check(raw.find("local_address_bytes=8192 local_address_captured=64 local_address_truncated=1")!=std::string::npos,
              "long rejected address truncation explicit");
        Check(raw.find("local_address_hex="+std::string(128,'F')+"\n")!=std::string::npos,
              "address bytes use bounded unsigned hex");
        for(const auto name:kStageNames)Check(raw.find("raw_stage="+std::string(name)+
              " attempted=1 return=-2147483648 wsa_error=4294967295 elapsed_ms=18446744073709551615")!=std::string::npos,
              "all raw stages preserve signed return and full elapsed width");
        Check(raw.find("identity_raw=4294967295 endpoint_raw=4294967295")!=std::string::npos &&
              raw.find("elapsed_ms_raw=18446744073709551615")!=std::string::npos,
              "raw enums and elapsed values retained");
        Packet parsed;Check(!Parse(raw,parsed),"maximal rejected evidence is not normal protocol");
        p.local_address=std::string("a\0\nb",4);Check(FormatRejectedEvidence(p,raw),"binary raw address");
        Check(raw.find("local_address_bytes=4 local_address_captured=4 local_address_truncated=0 local_address_hex=61000A62")!=std::string::npos,
              "embedded controls never enter raw evidence as controls");
        Check(raw.find("schema_valid=0 exit_code=3")!=std::string::npos &&
              raw.find("protocol_accepted=0 attribution_proved=0 production_authorized=0")!=std::string::npos,
              "rejected scope cannot advertise acceptance or attribution");
    }
    std::string good;Check(Format(Good(),good),"format parser seed");Packet parsed;
    Check(!Parse(std::string(kMaximumOutputBytes+1,'A'),parsed),"oversize rejected");
    Check(!Parse(good.substr(0,good.size()-1),parsed),"truncated newline rejected");
    Check(!Parse(good+"\n",parsed),"extra line rejected");
    Check(!Assess(parsed).valid,"rejected parse clears previously valid output");
    Check(!Parse(Replace(good,"identity=TARGET","identity=OTHER"),parsed),"wrong identity rejected");
    Check(!Parse(Replace(good,"endpoint=UDP4_7898","endpoint=UDP4_7899"),parsed),"out of scope tuple rejected");
    Check(!Parse(Replace(good,"result=SUCCESS","result=API_ERROR"),parsed),"inconsistent result rejected");
    Check(!Parse(Replace(good,"wsa_error=0 error_source=NONE","wsa_error=10060 error_source=WSA_LAST_ERROR"),parsed),"forged summary rejected");
    Check(!Parse(Replace(good,"local_address=127.0.0.1","local_address=192.0.2.1"),parsed),"remote local tuple rejected");
    Check(!Parse(Replace(good,"local_port=52000","local_port=052000"),parsed),"noncanonical number rejected");
    Check(!Parse(Replace(good,"local_port=52000","local_port=18446744073709551616"),parsed),"integer overflow rejected");
    Check(!Parse(Replace(good,"diagnostic_complete=1","diagnostic_complete=0"),parsed),"forged completeness rejected");
    Check(!Parse(Replace(good,"socket_raw=000000000000F123","socket_raw=000000000000f123"),parsed),"noncanonical hex rejected");
    Check(!Parse(Replace(good,"attribution_proved=0","attribution_proved=1"),parsed),"attribution claim rejected");
    Check(!Parse(Replace(good,"production_authorized=0","production_authorized=1"),parsed),"production claim rejected");
    Check(!Parse(Replace(good,"stage=RECV attempted=1","stage=RECV attempted=2"),parsed),"bool type rejected");
    Check(!Parse(Replace(good,"stage=RECV attempted=1 return=15","stage=RECV attempted=1 return=-2"),parsed),"invalid return rejected");
    Check(!Parse(Replace(good,"stage=RECV","stage=SEND"),parsed),"duplicate stage rejected");
    Check(!Parse(Replace(good,"\nendpoint=","\rendpoint="),parsed),"bare CR rejected");
    Check(!Parse(Replace(good,"identity=TARGET","identity=TARGET\t"),parsed),"control byte rejected");
    Check(!Parse(Replace(good,"identity=TARGET","identity=TARGET\x80"),parsed),"non-ASCII rejected");
    for(std::size_t end=0;end<good.size();++end)Check(!Parse(good.substr(0,end),parsed),"every truncated prefix rejected");
}
} // namespace
int main() {
    try {Run();std::cout << "A750P0_PROBE_DIAGNOSTICS_V2_SYNTHETIC_CHECKS=" << checks << "\n";
        std::cout << "A750P0_PROBE_DIAGNOSTICS_NO_NETWORK_EXECUTED=True\n";return 0;}
    catch(const std::exception& error){std::cerr << "SYNTHETIC_FAILURE: " << error.what() << "\n";return 1;}
}
