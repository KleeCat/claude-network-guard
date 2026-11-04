// Fabricated packets only; no sockets, Windows APIs, VM or WFP access.
#include "a750p0_address_probe_v1.hpp"
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
namespace p=cng::p0::address_probe_v1;
namespace {
unsigned checks=0;
void Check(bool ok,const char* label){++checks;if(!ok){std::cerr<<"FAIL "<<label<<"\n";std::exit(1);}}
void Add(p::Packet& v,p::Stage stage,int returned=0,unsigned error=0){v.calls[v.count++]={stage,returned,error,1};v.elapsed_ms++;}
p::Packet Prefix(){p::Packet v;v.run_nonce=std::string(32,'a');v.invocation=1;v.socket_raw=128;v.before={4,51000,{{127,0,0,1}}};v.after=v.before;Add(v,p::Stage::Startup);Add(v,p::Stage::Socket);Add(v,p::Stage::Nonblocking);Add(v,p::Stage::Bind);Add(v,p::Stage::PreLocal);return v;}
void End(p::Packet& v){Add(v,p::Stage::PostLocal);Add(v,p::Stage::SocketClose);Add(v,p::Stage::WinsockCleanup);}
p::Packet Success(bool partial=false,bool pending=false){auto v=Prefix();if(pending){Add(v,p::Stage::Connect,-1,10035);Add(v,p::Stage::WaitConnect,1);Add(v,p::Stage::SocketError);v.socket_error_bytes=4;}else Add(v,p::Stage::Connect);const auto request=p::Request(v.run_nonce,v.invocation);const auto ack=p::Ack(v.run_nonce,v.invocation);if(partial){Add(v,p::Stage::WaitSend,1);Add(v,p::Stage::Send,1);Add(v,p::Stage::WaitSend,1);Add(v,p::Stage::Send,-1,10035);}Add(v,p::Stage::WaitSend,1);Add(v,p::Stage::Send,static_cast<int>(request.size())-(partial?1:0));v.sent_bytes=static_cast<unsigned>(request.size());if(partial){Add(v,p::Stage::WaitReceive,1);Add(v,p::Stage::Receive,2);Add(v,p::Stage::WaitReceive,1);Add(v,p::Stage::Receive,-1,10035);}Add(v,p::Stage::WaitReceive,1);Add(v,p::Stage::Receive,static_cast<int>(ack.size())-(partial?2:0));v.received=ack;End(v);return v;}
void Roundtrip(const p::Packet& v){std::string text;Check(p::Format(v,text),"format");Check(text.size()<=p::kMaximumOutputBytes,"output bound");p::Packet parsed;Check(p::Parse(text,parsed),"parse");std::string twice;Check(p::Format(parsed,twice)&&text==twice,"canonical roundtrip");Check(p::Assess(parsed).valid==p::Assess(v).valid,"assessment stable");std::string crlf;for(char c:text){if(c=='\n')crlf+='\r';crlf+=c;}Check(p::Parse(crlf,parsed),"CRLF parse");}
void Replace(std::string& text,const std::string& from,const std::string& to){const auto at=text.find(from);Check(at!=std::string::npos,"mutation target");text.replace(at,from.size(),to);}
}
int main(){
    Check(p::Request(std::string(32,'a'),0).size()==50,"request50");Check(p::Ack(std::string(32,'a'),11).size()==50,"ack50");
    Check(p::Request(std::string(32,'a'),0)=="CNG_ADDR_REQ1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 00\n","request bytes");Check(p::Ack(std::string(32,'a'),11)=="CNG_ADDR_ACK1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 11\n","ack bytes");
    Check(p::Request("bad",0).empty()&&p::Ack(std::string(32,'a'),12).empty(),"invalid wire input");
    for(unsigned identity=0;identity<2;++identity)for(unsigned destination=0;destination<2;++destination)for(unsigned i=0;i<12;++i)for(bool partial:{false,true})for(bool pending:{false,true}){
        auto v=Success(partial,pending);v.identity=static_cast<p::Identity>(identity);v.destination=static_cast<p::Destination>(destination);v.invocation=i;v.received=p::Ack(v.run_nonce,i);
        const auto a=p::Assess(v);Check(a.valid&&a.diagnostics_complete&&a.tuple_complete&&a.result==p::Result::Success&&a.ExitCode()==0&&!a.ConsistentWithExpectedBlock(),"complete positive exchange");Roundtrip(v);
        p::Packet args;Check(p::ParseArguments({"--tcp",p::Address(v.destination),"7898",v.run_nonce,std::to_string(i)},args),"exact arguments");Check(args.destination==v.destination&&args.invocation==i,"parsed args");
    }
    {
        auto v=Prefix();Add(v,p::Stage::Connect);
        for(unsigned i=0;i<p::kWireBytes;++i){Add(v,p::Stage::WaitSend,1);Add(v,p::Stage::Send,1);}
        v.sent_bytes=static_cast<unsigned>(p::kWireBytes);
        for(unsigned i=0;i<p::kWireBytes;++i){Add(v,p::Stage::WaitReceive,1);Add(v,p::Stage::Receive,1);}
        v.received=p::Ack(v.run_nonce,v.invocation);End(v);
        Check(v.count==209&&p::Assess(v).valid&&p::Assess(v).result==p::Result::Success,"one-byte TCP chunks");Roundtrip(v);
        v.received[0]='\0';Check(p::Assess(v).valid&&p::Assess(v).result==p::Result::AckMismatch,"binary wrong ACK retained");Roundtrip(v);
    }
    const std::vector<std::vector<std::string>> badArgs{{},{"--tcp","127.0.0.1","7898",std::string(32,'a'),"00"},{"--udp","127.0.0.1","7898",std::string(32,'a'),"0"},{"--tcp","127.0.0.3","7898",std::string(32,'a'),"0"},{"--tcp","::1","7898",std::string(32,'a'),"0"},{"--tcp","127.0.0.1","7899",std::string(32,'a'),"0"},{"--tcp","127.0.0.1","7898",std::string(32,'A'),"0"},{"--tcp","127.0.0.1","7898",std::string(31,'a'),"0"},{"--tcp","127.0.0.1","7898",std::string(32,'a'),"12"},{"--tcp","127.0.0.1","7898",std::string(32,'a'),"-1"},{"--tcp","127.0.0.1","7898",std::string(32,'a'),"0","extra"}};
    for(const auto& args:badArgs){p::Packet out;Check(!p::ParseArguments(args,out),"reject args");Check(out.run_nonce.empty()&&!out.count,"args clear output");}
    for(bool pending:{false,true}){
        auto v=Prefix();if(pending){Add(v,p::Stage::Connect,-1,10035);Add(v,p::Stage::WaitConnect,1);Add(v,p::Stage::SocketError);v.socket_error=10013;v.socket_error_bytes=4;}else Add(v,p::Stage::Connect,-1,10013);End(v);const auto a=p::Assess(v);Check(a.valid&&a.diagnostics_complete&&a.ConsistentWithExpectedBlock()&&a.ExitCode()==1,"exact access denied");Roundtrip(v);
        for(unsigned error:{10060u,10061u,10049u}){auto other=v;if(pending)other.socket_error=error;else other.calls[5].wsa_error=error;Check(!p::Assess(other).ConsistentWithExpectedBlock(),"other error never block");}
        auto changed=v;changed.before.port=0;Check(!p::Assess(changed).ConsistentWithExpectedBlock(),"missing bound port no block");changed=v;changed.after.port++;Check(!p::Assess(changed).ConsistentWithExpectedBlock(),"post tuple mismatch no block");changed=v;changed.calls[changed.count-1].returned=-1;changed.calls[changed.count-1].wsa_error=10013;Check(!p::Assess(changed).ConsistentWithExpectedBlock(),"cleanup error no block");
    }
    {
        auto v=Prefix();Add(v,p::Stage::Connect,-1,10035);Add(v,p::Stage::WaitConnect,1);Add(v,p::Stage::SocketError,-1,10013);v.socket_error_bytes=4;End(v);
        const auto a=p::Assess(v);Check(a.valid&&a.diagnostics_complete&&a.error_source==p::ErrorSource::WinsockLastError&&!a.ConsistentWithExpectedBlock(),"SO_ERROR query access denied is not socket option value");Roundtrip(v);
    }
    for(auto stage:{p::Stage::WaitConnect,p::Stage::WaitSend,p::Stage::WaitReceive}){
        auto v=Prefix();if(stage==p::Stage::WaitConnect){Add(v,p::Stage::Connect,-1,10035);Add(v,stage,0);}else{Add(v,p::Stage::Connect);if(stage==p::Stage::WaitReceive){Add(v,p::Stage::WaitSend,1);Add(v,p::Stage::Send,50);v.sent_bytes=50;}Add(v,stage,0);}End(v);const auto a=p::Assess(v);Check(a.valid&&a.result==p::Result::Timeout&&!a.ConsistentWithExpectedBlock()&&a.ExitCode()==1,"wait timeout strict failure");Roundtrip(v);
    }
    for(auto stage:{p::Stage::Send,p::Stage::Receive})for(int returned:{-1,0}){
        auto v=Prefix();Add(v,p::Stage::Connect);Add(v,p::Stage::WaitSend,1);if(stage==p::Stage::Send)Add(v,stage,returned,returned==-1?10013u:0u);else{Add(v,p::Stage::Send,50);v.sent_bytes=50;Add(v,p::Stage::WaitReceive,1);Add(v,stage,returned,returned==-1?10013u:0u);}End(v);auto a=p::Assess(v);Check(a.valid&&a.diagnostics_complete,"I/O failure complete");Check(a.ConsistentWithExpectedBlock()==(returned==-1),"only actual access denied");Roundtrip(v);
    }
    {auto v=Success();v.received[20]='b';Check(p::Assess(v).result==p::Result::AckMismatch&&p::Assess(v).ExitCode()==1,"wrong token ACK");Roundtrip(v);v=Success();v.received+='x';v.calls[9].returned=51;Check(p::Assess(v).result==p::Result::AckMismatch,"extra ACK byte");Roundtrip(v);}
    {auto v=Prefix();Add(v,p::Stage::Connect);v.budget_exhausted=true;End(v);Check(p::Assess(v).valid&&!p::Assess(v).diagnostics_complete&&p::Assess(v).ExitCode()==3,"budget exhaustion unproved");Roundtrip(v);v.budget_exhausted=false;v.truncated=true;Check(p::Assess(v).valid&&p::Assess(v).result==p::Result::RecordBound&&!p::Assess(v).diagnostics_complete,"trace bound unproved");Roundtrip(v);}
    {auto v=Prefix();v.count=4;v.elapsed_ms=4;v.calls[3].returned=-1;v.calls[3].wsa_error=10013;v.before={};v.after={4,0,{}};End(v);Check(p::Assess(v).valid&&!p::Assess(v).ConsistentWithExpectedBlock(),"bind denial never address block");Roundtrip(v);}
    for(auto stage:{p::Stage::Nonblocking,p::Stage::Bind,p::Stage::PreLocal}){
        auto v=Prefix();const unsigned index=stage==p::Stage::Nonblocking?2u:stage==p::Stage::Bind?3u:4u;v.count=index+1;v.elapsed_ms=v.count;v.calls[index].returned=-1;v.calls[index].wsa_error=10013;v.before={};v.after={4,0,{}};End(v);Check(p::Assess(v).valid&&!p::Assess(v).ConsistentWithExpectedBlock()&&p::Assess(v).ExitCode()==3,"setup failure not blocked branch");Roundtrip(v);
    }
    {p::Packet v;v.run_nonce=std::string(32,'a');Add(v,p::Stage::Startup,10093,10093);Check(p::Assess(v).valid&&!p::Assess(v).diagnostics_complete,"startup failure retained");Roundtrip(v);v=Prefix();v.count=2;v.elapsed_ms=2;v.socket_raw=p::kInvalidSocket;v.calls[1].returned=-1;v.calls[1].wsa_error=10055;v.before={};v.after={};Add(v,p::Stage::WinsockCleanup);Check(p::Assess(v).valid&&!p::Assess(v).ConsistentWithExpectedBlock(),"socket failure retained");Roundtrip(v);}
    for(unsigned mutation=0;mutation<12;++mutation){auto v=Success();switch(mutation){case 0:v.before.address={};break;case 1:v.before.port=0;break;case 2:v.after.port++;break;case 3:v.sent_bytes--;break;case 4:v.received.pop_back();break;case 5:v.calls[6].stage=p::Stage::Send;break;case 6:v.calls[7].returned=51;break;case 7:v.calls[8].wsa_error=10013;break;case 8:v.elapsed_ms--;break;case 9:v.socket_raw=p::kInvalidSocket;break;case 10:v.truncated=true;break;case 11:v.calls[4].elapsed_ms=60001;break;}auto a=p::Assess(v);Check(a.ExitCode()!=0&&!a.ConsistentWithExpectedBlock(),"contradictions fail closed");Roundtrip(v);}
    {
        auto v=Success();v.calls[v.count-3].returned=-1;v.calls[v.count-3].wsa_error=10022;v.after={};
        v.calls[v.count-2].returned=-1;v.calls[v.count-2].wsa_error=10013;
        const auto a=p::Assess(v);Check(a.valid&&!a.diagnostics_complete&&a.failure_stage==p::Stage::PostLocal&&a.wsa_error==10022,"first cleanup-stage failure preserved");Roundtrip(v);
    }
    std::string original;Check(p::Format(Success(),original),"base format");
    const std::vector<std::pair<std::string,std::string>> mutations{{"schema_valid=1","schema_valid=0"},{"result=SUCCESS","result=API_ERROR"},{"exit_code=0","exit_code=1"},{"calls=13","calls=14"},{"identity=TARGET","identity=OTHER"},{"invocation=1","invocation=01"},{"destination=127.0.0.1","destination=127.0.0.3"},{"return=50","return=+50"},{"return=50","return=-0"},{"index=0","index=1"},{"PRE_LOCAL","OTHER_LOCAL"},{"attribution_proved=0","attribution_proved=1"},{"wsa_error=0","wsa_error=4294967296"},{"address_hex=7F000001","address_hex=7f000001"}};
    for(const auto& change:mutations){auto text=original;Replace(text,change.first,change.second);p::Packet out;Check(!p::Parse(text,out),"reject protocol mutation");Check(out.run_nonce.empty()&&!out.count,"parse clears output");}
    for(const auto& text:std::vector<std::string>{original.substr(0,original.size()-1),original+"\n",original+"garbage\n",std::string(p::kMaximumOutputBytes+1,'x'),std::string("\x80"),std::string()}){p::Packet out;Check(!p::Parse(text,out),"malformed frame");}
    {auto text=original;Replace(text,"\n","\r\n");p::Packet out;Check(!p::Parse(text,out),"mixed line endings rejected");}
    {auto v=Success();v.count=static_cast<unsigned>(p::kMaximumCalls+1);std::string out;Check(!p::Format(v,out),"call bound");}
    std::cout<<"address probe constructed checks="<<checks<<" PASS\n";
}
