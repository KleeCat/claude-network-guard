// Constructed traces only: this fixture never opens sockets or invokes Windows/WFP APIs.
#include "a750p0_tcp_tuple_probe_v1.hpp"
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
namespace p=cng::p0::tcp_tuple_probe_v1;
namespace {
unsigned checks=0;
void Check(bool ok,const char* label){++checks;if(!ok){std::cerr<<"FAIL "<<label<<"\n";std::exit(1);}}
void Add(p::Packet& v,p::Stage stage,int returned=0,unsigned error=0){Check(v.count<p::kMaximumCalls,"fixture capacity");v.calls[v.count++]={stage,returned,error,1};++v.elapsed_ms;}
std::size_t Index(const p::Packet& v,p::Stage stage){for(std::size_t i=0;i<v.count;++i)if(v.calls[i].stage==stage)return i;Check(false,"fixture stage exists");return 0;}
void ClearFrom(p::Packet& v,p::Stage stage){v.count=static_cast<unsigned>(Index(v,stage));v.elapsed_ms=v.count;}
p::Tuple Source(p::Destination d){p::Tuple t;t.family=d==p::Destination::Tcp4?4u:6u;t.port=51000;t.address=p::SourceAddress(d);return t;}
p::Packet Prefix(p::Destination d=p::Destination::Tcp4){
    p::Packet v;v.run_nonce=std::string(32,'a');v.invocation=1;v.destination=d;v.socket_raw=128;v.before=Source(d);v.after=v.before;
    Add(v,p::Stage::Startup);Add(v,p::Stage::Socket);Add(v,p::Stage::Nonblocking);
    if(d==p::Destination::Tcp6){Add(v,p::Stage::Ipv6Only);v.ipv6_only_value=1;v.ipv6_only_bytes=4;}
    Add(v,p::Stage::Bind);Add(v,p::Stage::PreLocal);return v;
}
void End(p::Packet& v){Add(v,p::Stage::PostLocal);Add(v,p::Stage::SocketClose);Add(v,p::Stage::WinsockCleanup);}
void Connected(p::Packet& v,bool pending){
    if(pending){Add(v,p::Stage::Connect,-1,10035);Add(v,p::Stage::WaitConnect,1);Add(v,p::Stage::SocketError);v.socket_error_bytes=4;}
    else Add(v,p::Stage::Connect);
}
p::Packet Success(p::Destination d=p::Destination::Tcp4,bool partial=false,bool pending=false){
    auto v=Prefix(d);Connected(v,pending);
    if(partial){Add(v,p::Stage::WaitSend,1);Add(v,p::Stage::Send,1);Add(v,p::Stage::WaitSend,1);Add(v,p::Stage::Send,-1,10035);}
    Add(v,p::Stage::WaitSend,1);Add(v,p::Stage::Send,partial?49:50);v.sent_bytes=50;
    if(partial){Add(v,p::Stage::WaitReceive,1);Add(v,p::Stage::Receive,2);Add(v,p::Stage::WaitReceive,1);Add(v,p::Stage::Receive,-1,10035);}
    Add(v,p::Stage::WaitReceive,1);Add(v,p::Stage::Receive,partial?48:50);v.received=p::Ack(v.run_nonce,v.invocation);End(v);return v;
}
p::Packet Denied(p::Destination d,bool pending,unsigned error=10013){
    auto v=Prefix(d);if(pending){Connected(v,true);v.socket_error=error;}else Add(v,p::Stage::Connect,-1,error);End(v);return v;
}
void Roundtrip(const p::Packet& v){
    std::string text;Check(p::Format(v,text),"format");Check(text.size()<=p::kMaximumOutputBytes,"output bound");
    p::Packet parsed;Check(p::Parse(text,parsed),"parse");std::string twice;Check(p::Format(parsed,twice)&&text==twice,"canonical roundtrip");
    Check(p::Assess(parsed).valid==p::Assess(v).valid,"assessment stable");
    std::string crlf;for(char c:text){if(c=='\n')crlf+='\r';crlf+=c;}Check(p::Parse(crlf,parsed),"CRLF parse");
}
void Replace(std::string& text,const std::string& from,const std::string& to){const auto at=text.find(from);Check(at!=std::string::npos,"mutation target");text.replace(at,from.size(),to);}
void Incomplete(const p::Packet& v){const auto a=p::Assess(v);Check(a.ExitCode()!=0&&!a.ConsistentWithExpectedBlock(),"incomplete/counterfeit not accepted");Roundtrip(v);}
}
int main(){
    const std::string nonce(32,'a');
    Check(p::Request(nonce,0)=="CNG_TCP1_REQ1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 00\n","request bytes");
    Check(p::Ack(nonce,11)=="CNG_TCP1_ACK1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 11\n","ack bytes");
    Check(p::Request(nonce,0).size()==p::kWireBytes&&p::Ack(nonce,11).size()==50,"fixed wire50");
    Check(p::Request("bad",0).empty()&&p::Ack(nonce,12).empty(),"invalid wire input");
    Check(std::string(p::Address(p::Destination::Tcp4))=="127.0.0.1"&&p::Port(p::Destination::Tcp4)==7899,"fixed TCP4 endpoint");
    Check(std::string(p::Address(p::Destination::Tcp6))=="::1"&&p::Port(p::Destination::Tcp6)==7898,"fixed TCP6 endpoint");
    for(unsigned identity=0;identity<2;++identity)for(auto d:{p::Destination::Tcp4,p::Destination::Tcp6})for(unsigned i=0;i<12;++i)for(bool partial:{false,true})for(bool pending:{false,true}){
        auto v=Success(d,partial,pending);v.identity=static_cast<p::Identity>(identity);v.invocation=i;v.received=p::Ack(v.run_nonce,i);
        const auto a=p::Assess(v);Check(a.valid&&a.diagnostics_complete&&a.tuple_complete&&a.tuple_equal&&a.result==p::Result::Success&&a.ExitCode()==0&&!a.ConsistentWithExpectedBlock(),"complete positive exchange");Roundtrip(v);
        p::Packet args;Check(p::ParseArguments({"--tcp",p::Address(d),std::to_string(p::Port(d)),nonce,std::to_string(i)},args),"fixed arguments");Check(args.destination==d&&args.invocation==i,"parsed args");
    }
    for(auto d:{p::Destination::Tcp4,p::Destination::Tcp6}){
        auto v=Prefix(d);Add(v,p::Stage::Connect);
        for(unsigned i=0;i<p::kWireBytes;++i){Add(v,p::Stage::WaitSend,1);Add(v,p::Stage::Send,1);}v.sent_bytes=50;
        for(unsigned i=0;i<p::kWireBytes;++i){Add(v,p::Stage::WaitReceive,1);Add(v,p::Stage::Receive,1);}v.received=p::Ack(nonce,v.invocation);End(v);
        Check(v.count==(d==p::Destination::Tcp4?209u:210u)&&p::Assess(v).result==p::Result::Success,"one-byte TCP chunks");Roundtrip(v);
        v.received[0]='\0';Check(p::Assess(v).valid&&p::Assess(v).result==p::Result::AckMismatch,"binary counterfeit ACK retained");Roundtrip(v);
        for(bool pending:{false,true}){
            auto denied=Denied(d,pending);const auto a=p::Assess(denied);
            Check(a.valid&&a.diagnostics_complete&&a.ConsistentWithExpectedBlock()&&a.ExitCode()==1,"only exact complete access denied");Roundtrip(denied);
            for(unsigned error:{10060u,10061u,10049u}){const auto other=Denied(d,pending,error);Check(p::Assess(other).valid&&!p::Assess(other).ConsistentWithExpectedBlock(),"timeout/refusal never expected block");Roundtrip(other);}
            for(unsigned mutation=0;mutation<8;++mutation){auto changed=denied;switch(mutation){
                case 0:changed.before.port=0;break;case 1:changed.after.port++;break;case 2:changed.after.scope=1;break;
                case 3:changed.before.address[15]^=2;break;case 4:changed.after.family=d==p::Destination::Tcp4?6u:4u;break;
                case 5:changed.before.scope=3;break;case 6:changed.calls[changed.count-1].returned=-1;changed.calls[changed.count-1].wsa_error=10013;break;
                case 7:changed.calls[changed.count-2].returned=-1;changed.calls[changed.count-2].wsa_error=10013;break;
            }Incomplete(changed);}
        }
        v=Prefix(d);Connected(v,true);v.calls[Index(v,p::Stage::SocketError)].returned=-1;v.calls[Index(v,p::Stage::SocketError)].wsa_error=10013;End(v);
        auto a=p::Assess(v);Check(a.valid&&a.diagnostics_complete&&a.error_source==p::ErrorSource::WinsockLastError&&!a.ConsistentWithExpectedBlock(),"SO_ERROR query denied is not option denied");Roundtrip(v);
        for(unsigned bytes:{0u,1u,3u,5u,0xffffffffu}){v=Denied(d,true);v.socket_error_bytes=bytes;a=p::Assess(v);Check(a.valid&&a.result==p::Result::OptionShape&&!a.ConsistentWithExpectedBlock(),"SO_ERROR requires four-byte shape");Roundtrip(v);}
        for(auto wait:{p::Stage::WaitConnect,p::Stage::WaitSend,p::Stage::WaitReceive}){
            v=Prefix(d);
            if(wait==p::Stage::WaitConnect)Add(v,p::Stage::Connect,-1,10035);else {Add(v,p::Stage::Connect);if(wait==p::Stage::WaitReceive){Add(v,p::Stage::WaitSend,1);Add(v,p::Stage::Send,50);v.sent_bytes=50;}}
            Add(v,wait,0);End(v);a=p::Assess(v);Check(a.valid&&a.result==p::Result::Timeout&&a.wsa_error==10060&&!a.ConsistentWithExpectedBlock()&&a.ExitCode()==1,"wait deadline is timeout");Roundtrip(v);
        }
        for(auto stage:{p::Stage::Send,p::Stage::Receive})for(int returned:{-1,0}){
            v=Prefix(d);Add(v,p::Stage::Connect);Add(v,p::Stage::WaitSend,1);
            if(stage==p::Stage::Receive){Add(v,p::Stage::Send,50);v.sent_bytes=50;Add(v,p::Stage::WaitReceive,1);}
            Add(v,stage,returned,returned==-1?10013u:0u);End(v);a=p::Assess(v);
            Check(a.valid&&a.diagnostics_complete&&a.ConsistentWithExpectedBlock()==(returned==-1),"I/O access denied distinct from peer close");Roundtrip(v);
        }
        v=Success(d);v.received[20]='b';Check(p::Assess(v).result==p::Result::AckMismatch,"nonce mismatch");Roundtrip(v);
        v=Success(d);v.received+='x';v.calls[Index(v,p::Stage::Receive)].returned=51;Check(p::Assess(v).result==p::Result::AckMismatch,"extra ACK byte");Roundtrip(v);
        v=Prefix(d);Add(v,p::Stage::Connect);v.budget_exhausted=true;End(v);a=p::Assess(v);Check(a.valid&&!a.diagnostics_complete&&a.ExitCode()==3,"budget exhausted incomplete");Roundtrip(v);
        v.budget_exhausted=false;v.truncated=true;a=p::Assess(v);Check(a.valid&&a.result==p::Result::RecordBound&&!a.diagnostics_complete,"call bound incomplete");Roundtrip(v);
        for(auto stage:{p::Stage::Nonblocking,p::Stage::Bind,p::Stage::PreLocal}){
            v=Prefix(d);ClearFrom(v,stage);Add(v,stage,-1,10013);v.before={};v.after={};
            if(stage==p::Stage::Nonblocking){v.ipv6_only_value=0;v.ipv6_only_bytes=0;}End(v);
            a=p::Assess(v);Check(a.valid&&!a.diagnostics_complete&&!a.ConsistentWithExpectedBlock()&&a.ExitCode()==3,"setup failure never expected block");Roundtrip(v);
        }
        for(unsigned mutation=0;mutation<14;++mutation){v=Success(d);switch(mutation){
            case 0:v.before.address={};break;case 1:v.before.port=65536;break;case 2:v.after.port++;break;case 3:v.sent_bytes--;break;case 4:v.received.pop_back();break;
            case 5:v.calls[Index(v,p::Stage::WaitSend)].stage=p::Stage::Send;break;case 6:v.calls[Index(v,p::Stage::Send)].returned=51;break;
            case 7:v.calls[Index(v,p::Stage::WaitReceive)].wsa_error=10013;break;case 8:v.elapsed_ms--;break;case 9:v.socket_raw=p::kInvalidSocket;break;case 10:v.truncated=true;break;
            case 11:v.calls[Index(v,p::Stage::PreLocal)].elapsed_ms=60001;break;case 12:v.socket_error=10013;break;case 13:v.socket_error_bytes=4;break;
        }Incomplete(v);}
        v=Success(d);v.calls[Index(v,p::Stage::PostLocal)].returned=-1;v.calls[Index(v,p::Stage::PostLocal)].wsa_error=10022;v.after={};
        v.calls[Index(v,p::Stage::SocketClose)].returned=-1;v.calls[Index(v,p::Stage::SocketClose)].wsa_error=10013;a=p::Assess(v);
        Check(a.valid&&!a.diagnostics_complete&&a.failure_stage==p::Stage::PostLocal&&a.wsa_error==10022,"earliest cleanup failure retained");Roundtrip(v);
    }
    for(unsigned mutation=0;mutation<7;++mutation){auto v=Success(p::Destination::Tcp6);switch(mutation){
        case 0:v.ipv6_only_value=0;break;case 1:v.ipv6_only_value=2;break;case 2:v.ipv6_only_bytes=0;break;case 3:v.ipv6_only_bytes=8;break;
        case 4:v.calls[Index(v,p::Stage::Ipv6Only)].stage=p::Stage::Bind;break;case 5:v.calls[Index(v,p::Stage::Bind)].stage=p::Stage::Ipv6Only;break;
        case 6:v.calls[Index(v,p::Stage::Ipv6Only)].returned=-1;v.calls[Index(v,p::Stage::Ipv6Only)].wsa_error=10013;break;
    }Incomplete(v);}
    {auto v=Success();v.ipv6_only_value=1;v.ipv6_only_bytes=4;Incomplete(v);}
    {auto v=Prefix(p::Destination::Tcp6);ClearFrom(v,p::Stage::Ipv6Only);Add(v,p::Stage::Ipv6Only,-1,10013);v.before={};v.after={};End(v);auto a=p::Assess(v);Check(a.valid&&!a.diagnostics_complete&&!a.ConsistentWithExpectedBlock(),"IPv6 setup denial retained");Roundtrip(v);}
    {p::Packet v;v.run_nonce=nonce;Add(v,p::Stage::Startup,10093,10093);Check(p::Assess(v).valid&&!p::Assess(v).diagnostics_complete,"startup return retained");Roundtrip(v);}
    {auto v=Prefix();v.count=2;v.elapsed_ms=2;v.socket_raw=p::kInvalidSocket;v.calls[1].returned=-1;v.calls[1].wsa_error=10055;v.before={};v.after={};Add(v,p::Stage::WinsockCleanup);Check(p::Assess(v).valid&&!p::Assess(v).ConsistentWithExpectedBlock(),"socket allocation error retained");Roundtrip(v);}
    const std::vector<std::vector<std::string>> badArgs{{},{"--tcp","127.0.0.1","7899",nonce,"00"},{"--udp","127.0.0.1","7899",nonce,"0"},{"--tcp","127.0.0.2","7899",nonce,"0"},{"--tcp","0.0.0.0","7899",nonce,"0"},{"--tcp","127.0.0.1","7898",nonce,"0"},{"--tcp","::1","7899",nonce,"0"},{"--tcp","::","7898",nonce,"0"},{"--tcp","::ffff:127.0.0.1","7898",nonce,"0"},{"--tcp","::1%1","7898",nonce,"0"},{"--tcp","0:0:0:0:0:0:0:1","7898",nonce,"0"},{"--tcp","::1","07898",nonce,"0"},{"--tcp","::1","7898",std::string(32,'A'),"0"},{"--tcp","::1","7898",std::string(31,'a'),"0"},{"--tcp","::1","7898",nonce,"12"},{"--tcp","::1","7898",nonce,"-1"},{"--tcp","::1","7898",nonce,"0","--bind"}};
    for(const auto& args:badArgs){p::Packet out=Success();Check(!p::ParseArguments(args,out),"reject expanded/noncanonical arguments");Check(out.run_nonce.empty()&&!out.count,"args clear output");}
    std::string original;Check(p::Format(Success(),original),"base format");
    const std::vector<std::pair<std::string,std::string>> mutations{{"schema_valid=1","schema_valid=0"},{"result=SUCCESS","result=API_ERROR"},{"exit_code=0","exit_code=1"},{"calls=13","calls=14"},{"identity=TARGET","identity=OTHER"},{"invocation=1","invocation=01"},{"destination=127.0.0.1","destination=127.0.0.3"},{"port=7899","port=7898"},{"return=50","return=+50"},{"return=50","return=-0"},{"index=0","index=1"},{"PRE_LOCAL","OTHER_LOCAL"},{"attribution_proved=0","attribution_proved=1"},{"process_identity_proved=0","process_identity_proved=1"},{"scope_attribution_proved=0","scope_attribution_proved=1"},{"os_hard_deadline_proved=0","os_hard_deadline_proved=1"},{"production_authorized=0","production_authorized=1"},{"wsa_error=0","wsa_error=4294967296"},{"address_hex=7F000001","address_hex=7f000001"},{"tuple_equal=1","tuple_equal=0"},{"raw_protocol=6","raw_protocol=17"},{"scope=0","scope=00"},{"CNG_TCP_TUPLE_PROBE_V1","CNG_ADDRESS_PROBE_V1"}};
    for(const auto& change:mutations){auto text=original;Replace(text,change.first,change.second);p::Packet out=Success();Check(!p::Parse(text,out),"reject counterfeit canonical frame");Check(out.run_nonce.empty()&&!out.count,"parse clears output");}
    for(const auto& text:std::vector<std::string>{original.substr(0,original.size()-1),original+"\n",original+"garbage\n",std::string(p::kMaximumOutputBytes+1,'x'),std::string("\x80"),std::string()}){p::Packet out;Check(!p::Parse(text,out),"malformed frame");}
    {auto text=original;Replace(text,"\n","\r\n");p::Packet out;Check(!p::Parse(text,out),"mixed line endings rejected");}
    {auto v=Success();v.count=static_cast<unsigned>(p::kMaximumCalls+1);std::string out;Check(!p::Format(v,out),"call bound");}
    {auto t=Source(p::Destination::Tcp4);Check(p::ExactSource(t,p::Destination::Tcp4),"IPv4 source exact");t.address[15]=1;Check(!p::ExactSource(t,p::Destination::Tcp4),"IPv4 tail rejected");}
    {auto t=Source(p::Destination::Tcp6);Check(p::ExactSource(t,p::Destination::Tcp6),"IPv6 source exact");t.scope=1;Check(!p::ExactSource(t,p::Destination::Tcp6),"IPv6 scope rejected");}
    std::cout<<"TCP tuple probe constructed checks="<<checks<<" PASS\n";
}
