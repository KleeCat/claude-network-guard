#include "a750p0_udp_tail_v1.hpp"
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#if defined(__linux__)
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace p=cng::p0::probe_v2;
namespace t=cng::p0::udp_tail_v1;
namespace {
void Check(bool condition,const char* message) {if(!condition)throw std::runtime_error(message);}
p::Packet Packet(bool success=false) {
    p::Packet packet;packet.endpoint=p::Endpoint::Udp4;packet.socket_raw=128;
    packet.local_family=4;packet.local_address="127.0.0.1";packet.local_port=49669;packet.elapsed_ms=3020;
    for(const auto stage:{p::Stage::Startup,p::Stage::Socket,p::Stage::ReceiveTimeout,p::Stage::Connect,
        p::Stage::Send,p::Stage::Receive,p::Stage::LocalName,p::Stage::SocketClose,p::Stage::WinsockCleanup})
        p::At(packet,stage).attempted=true;
    p::At(packet,p::Stage::Send).returned=p::kPingBytes;
    p::At(packet,p::Stage::Receive)={true,success?p::kAckBytes:-1,success?0u:10060u,3015};
    packet.ack_matches=success;Check(p::Assess(packet).valid,"fixture Packet");return packet;
}
t::Sidecar Sidecar() {
    t::Sidecar s;s.execution_nonce="0123456789abcdef0123456789abcdef";s.process_id=3416;
    s.process_created_filetime=100000;s.packet=Packet();auto& c=s.tail;
    c.exchange_attempted=true;c.exchange_started_tick=100;c.exchange_finished_tick=3115;
    c.exchange_started_filetime=100001;c.exchange_finished_filetime=200000;
    c.attempted=true;c.query_count=1;c.api_return=0;c.value_raw=10013;c.value_available=true;
    c.started_tick=3115;c.finished_tick=3116;c.started_filetime=200001;c.finished_filetime=200002;
    c.close_reached=true;c.close_before_tick=3117;c.close_before_filetime=200003;return s;
}
t::Sidecar Roundtrip(const t::Sidecar& s) {
    std::string wire;Check(t::Format(s,wire),"Format");Check(wire.size()<=t::kMaximumSidecarBytes,"bound");
    t::Sidecar parsed;Check(t::Parse(wire,parsed),"Parse");std::string second;
    Check(t::Format(parsed,second) && second==wire,"exact raw preservation");return parsed;
}
std::string ReplaceField(std::string wire,const std::string& name,const std::string& value) {
    const auto begin=wire.find(name+"=");Check(begin!=std::string::npos,"field exists");
    const auto end=wire.find('\n',begin);wire.replace(begin,end-begin,name+"="+value);return wire;
}
void PrimaryAndRawCases() {
    auto s=Roundtrip(Sidecar());const auto primary=p::Assess(s.packet);const auto tail=t::Assess(s);
    Check(primary.valid && primary.diagnostics_complete && primary.failure_stage==p::Stage::Receive &&
        primary.wsa_error==10060 && primary.ExitCode()==1 && !primary.ConsistentWithExpectedBlock(),"10060 stays strict failure");
    Check(tail.capture_complete && tail.value_available && tail.value_valid && s.tail.value_raw==10013,"independent option10013");
    Check(!p::At(s.packet,p::Stage::SocketError).attempted && s.packet.socket_error==0,"tail never enters legacy stages");
    s.tail.value_raw=0;Check(t::Assess(Roundtrip(s)).value_valid,"measured zero");
    s.tail=t::Capture{};s=Roundtrip(s);
    Check(!t::Assess(s).capture_complete && !t::Assess(s).value_available && s.tail.value_raw==t::kValueSentinel,"unattempted sentinel");
    s=Sidecar();s.tail.api_return=-1;s.tail.api_wsa_error=10013;s.tail.value_raw=t::kValueSentinel;s.tail.value_available=false;
    s=Roundtrip(s);Check(t::Assess(s).capture_complete && !t::Assess(s).value_available &&
        !t::Assess(s).value_valid && s.tail.api_wsa_error==10013,"API failure10013 differs from option10013");
    s.tail.optlen_output=3;Check(!t::Assess(Roundtrip(s)).capture_complete,"failure raw optlen anomaly retained");
    s.tail.optlen_output=4;
    s.tail.api_wsa_error=0;Check(!t::Assess(Roundtrip(s)).capture_complete,"failed API missing immediate error");
    s=Sidecar();s.tail.api_wsa_error=10013;Check(!t::Assess(Roundtrip(s)).capture_complete,"successful API stale error");
    for(const auto length:{-1,0,3,5,2147483647}) {
        s=Sidecar();s.tail.optlen_output=length;s.tail.value_available=false;s=Roundtrip(s);
        Check(!t::Assess(s).capture_complete && !t::Assess(s).value_available && s.tail.optlen_output==length,"raw optlen retained");
    }
    for(const auto raw:{t::kValueSentinel,-1,65536,2147483647}) {
        s=Sidecar();s.tail.value_raw=raw;s=Roundtrip(s);
        Check(t::Assess(s).capture_complete && t::Assess(s).value_available && !t::Assess(s).value_valid &&
            s.tail.value_raw==raw,"negative/out-of-range/sentinel raw retained");
    }
    s=Sidecar();s.tail.optlen_input=3;Check(!t::Assess(Roundtrip(s)).capture_complete,"invalid input length");
    s=Sidecar();s.tail.value_initial=0;Check(!t::Assess(Roundtrip(s)).capture_complete,"invalid sentinel initial");
    s=Sidecar();s.tail.value_available=false;Check(!t::Assess(Roundtrip(s)).capture_complete,"availability mismatch");
    s=Sidecar();s.tail.api_return=-2;s.tail.value_available=false;Check(!t::Assess(Roundtrip(s)).capture_complete,"raw invalid return");
    s=Sidecar();s.tail.query_count=2;Check(!t::Assess(Roundtrip(s)).capture_complete,"multiple queries rejected");
    s=Sidecar();s.tail.query_count=0;Check(!t::Assess(Roundtrip(s)).capture_complete,"missing query rejected");
    s=Sidecar();s.tail.started_tick=s.tail.exchange_finished_tick-1;Check(!t::Assess(Roundtrip(s)).capture_complete,"tail before exchange");
    s=Sidecar();s.tail.finished_tick=s.tail.started_tick-1;Check(!t::Assess(Roundtrip(s)).capture_complete,"backwards tick");
    s=Sidecar();s.tail.close_before_filetime=s.tail.finished_filetime-1;Check(!t::Assess(Roundtrip(s)).capture_complete,"tail after close");
    s=Sidecar();s.tail.exchange_started_filetime=s.process_created_filetime-1;Check(!t::Assess(Roundtrip(s)).capture_complete,"before creation");
    s=Sidecar();s.tail.close_before_tick=s.tail.exchange_started_tick+s.packet.elapsed_ms+1;
    Check(!t::Assess(Roundtrip(s)).capture_complete,"interval exceeds actual Packet elapsed");
    s=Sidecar();p::At(s.packet,p::Stage::Receive).wsa_error=10013;s.tail.value_raw=0;s=Roundtrip(s);
    Check(p::Assess(s.packet).ConsistentWithExpectedBlock() && s.tail.value_raw==0,"primary10013 independent zero tail");
    s=Sidecar();s.packet=Packet(true);s=Roundtrip(s);
    Check(p::Assess(s.packet).TransportSucceeded() && s.tail.value_raw==10013,"success ACK independent nonzero tail");
    s=Sidecar();p::At(s.packet,p::Stage::SocketClose)={true,-1,10038,0};s=Roundtrip(s);
    Check(!p::Assess(s.packet).diagnostics_complete && p::Assess(s.packet).ExitCode()==3 && t::Assess(s).value_valid,
        "tail cannot override close failure");
    s=Sidecar();p::At(s.packet,p::Stage::WinsockCleanup)={true,-1,10093,0};s=Roundtrip(s);
    Check(!p::Assess(s.packet).diagnostics_complete && p::Assess(s.packet).ExitCode()==3,"tail cannot override cleanup failure");
    auto malformed=Sidecar();p::At(malformed.packet,p::Stage::Send).returned=15;std::string wire;
    Check(!t::Format(malformed,wire),"impossible post-short-send Receive refused by frozen Assess");
    malformed=Sidecar();malformed.packet.ack_matches=true;Check(!t::Format(malformed,wire),"fake ACK refused");
    malformed=Sidecar();malformed.packet.local_scope=1;Check(!t::Format(malformed,wire),"fake scope refused");
}
void ParserCases() {
    std::string wire;Check(t::Format(Sidecar(),wire),"format wire");t::Sidecar parsed;
    Check(!p::Parse(wire,parsed.packet),"old parser rejects sidecar");
    const auto reject=[&](const std::string& raw){parsed=Sidecar();Check(!t::Parse(raw,parsed),"strict rejection");
        Check(parsed.process_id==0 && parsed.execution_nonce.empty(),"reject clears output");};
    reject(wire+"tail_query_count=1\n");reject(wire+"unknown=0\n");reject(wire.substr(0,wire.size()-1));
    reject(ReplaceField(wire,"tail_query_count","01"));reject(ReplaceField(wire,"tail_api_return","-0"));
    reject(ReplaceField(wire,"tail_value_raw","+1"));reject(ReplaceField(wire,"tail_value_raw","2147483648"));
    reject(ReplaceField(wire,"tail_value_raw","-2147483649"));reject(ReplaceField(wire,"tail_attempted","2"));
    reject(ReplaceField(wire,"process_id","4294967296"));reject(ReplaceField(wire,"process_id","0"));
    reject(ReplaceField(wire,"execution_nonce","0123456789ABCDEF0123456789ABCDEF"));
    reject(ReplaceField(wire,"identity","NONTARGET"));reject(ReplaceField(wire,"endpoint","UDP6_7898"));
    reject(ReplaceField(wire,"socket_raw","0000000000000081"));reject(ReplaceField(wire,"strict_verdict_changed","1"));
    reject(ReplaceField(wire,"canonical_packet_lf_bytes","1"));reject(ReplaceField(wire,"schema","CNG_UDP_TAIL_V2"));
    reject(std::string(t::kMaximumSidecarBytes+1,'X'));
    auto raw=wire;raw.insert(10,1,'\0');reject(raw);
    raw=wire;raw.insert(raw.find('\n'),1,'\r');reject(raw);
    raw=wire;const auto first=raw.find('\n'),second=raw.find('\n',first+1);
    const auto one=raw.substr(0,first+1),two=raw.substr(first+1,second-first);
    reject(two+one+raw.substr(second+1));
    std::string canonical;Check(p::Format(Sidecar().packet,canonical),"canonical Packet");
    std::string crlf;for(const char ch:canonical){if(ch=='\n')crlf+='\r';crlf+=ch;}
    p::Packet packet;Check(p::Parse(crlf,packet),"frozen parser accepts Windows raw CRLF");
    std::string rebuilt;Check(p::Format(packet,rebuilt) && rebuilt==canonical && crlf!=canonical,"canonical LF differs from rawCRLF");
    raw=ReplaceField(wire,"canonical_packet_lf_hex",t::detail::Hex(crlf));
    raw=ReplaceField(raw,"canonical_packet_lf_bytes",std::to_string(crlf.size()));reject(raw);
    raw=ReplaceField(wire,"canonical_packet_lf_hex",t::detail::Hex(canonical)+"0a");reject(raw);
    Check(t::FileName(3416,100000)=="udp-tail-3416-100000.txt","canonical filename");
}

struct MemoryBackend {
    bool temporary=false,final=false,writer=false,pin=false;
    std::string temporary_bytes,final_bytes,calls;
    unsigned step=0,fail_step=0;
    bool Step(char name){calls+=name;return ++step!=fail_step;}
    bool CreateNew(){if(!Step('C') || temporary)return false;temporary=true;writer=true;return true;}
    bool WriteAll(const std::string& bytes){if(!Step('W'))return false;temporary_bytes=bytes;return true;}
    bool Flush(){return Step('F');}
    bool PinForRename(){if(!Step('P'))return false;pin=true;return true;}
    bool CloseWriter(){if(!Step('X'))return false;writer=false;return true;}
    bool PublishNoReplace(){if(!Step('R') || final)return false;
        Check(!writer && pin && temporary,"publication owns closed-write pinned source");
        final=true;final_bytes=temporary_bytes;temporary=false;return true;}
    bool ClosePin(){if(!Step('Z'))return false;pin=false;return true;}
};
void MemoryPublicationCases() {
    const std::array<t::PublishResult,7> expected{{t::PublishResult::CreateFailed,t::PublishResult::WriteFailed,
        t::PublishResult::FlushFailed,t::PublishResult::PinFailed,t::PublishResult::CloseWriterFailed,
        t::PublishResult::PublishFailed,t::PublishResult::ClosePinFailed}};
    for(unsigned failure=1;failure<=7;++failure){MemoryBackend backend;backend.fail_step=failure;
        Check(t::PublishSidecar(backend,"evidence")==expected[failure-1] && backend.step==failure,"portable failure states/no retry");
        Check(backend.temporary==(failure>1 && failure<7) && backend.final==(failure==7),"portable retained files");}
    MemoryBackend success;
    Check(t::PublishSidecar(success,"evidence")==t::PublishResult::Published && success.calls=="CWFPXRZ" &&
        success.final_bytes=="evidence" && !success.writer && !success.pin,"portable publish order");
    MemoryBackend collision;collision.final=true;collision.final_bytes="original";
    Check(t::PublishSidecar(collision,"evidence")==t::PublishResult::PublishFailed && collision.temporary &&
        collision.temporary_bytes=="evidence" && collision.final_bytes=="original","portable no overwrite");
}

#if defined(__linux__)
// This backend performs ordinary Linux temp file IO, never socket/Probe calls.
// The same production state machine controls no-replace publication and faults.
struct FileBackend {
    std::filesystem::path temporary,final;
    int writer=-1,pin=-1;unsigned step=0,fail_step=0;
    std::string calls;
    FileBackend(const std::filesystem::path& dir,unsigned index,unsigned failure=0):
        temporary(dir/("case-"+std::to_string(index)+".tmp")),final(dir/("case-"+std::to_string(index)+".txt")),fail_step(failure){}
    ~FileBackend(){if(writer>=0)(void)::close(writer);if(pin>=0)(void)::close(pin);}
    bool Step(char name){calls+=name;return ++step!=fail_step;}
    bool CreateNew(){if(!Step('C'))return false;writer=::open(temporary.c_str(),O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW,0600);return writer>=0;}
    bool WriteAll(const std::string& bytes){if(!Step('W'))return false;std::size_t offset=0;
        while(offset<bytes.size()){const auto n=::write(writer,bytes.data()+offset,bytes.size()-offset);
            if(n<=0)return false;
            offset+=static_cast<std::size_t>(n);}return true;}
    bool Flush(){return Step('F') && ::fsync(writer)==0;}
    bool PinForRename(){if(!Step('P'))return false;pin=::dup(writer);return pin>=0;}
    bool CloseWriter(){if(!Step('X'))return false;const int owned=writer;writer=-1;return ::close(owned)==0;}
    bool PublishNoReplace(){if(!Step('R'))return false;Check(writer==-1 && pin>=0,"writer closed with source pinned");
        return ::syscall(SYS_renameat2,AT_FDCWD,temporary.c_str(),AT_FDCWD,final.c_str(),1u)==0;}
    bool ClosePin(){if(!Step('Z'))return false;const int owned=pin;pin=-1;return ::close(owned)==0;}
};
std::string Read(const std::filesystem::path& path) {std::ifstream input(path,std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input),std::istreambuf_iterator<char>());}
void PublicationCases() {
    const auto dir=std::filesystem::path("/tmp")/("udp-tail-probe-v1-files-"+std::to_string(::getpid()));
    Check(std::filesystem::create_directory(dir),"unique test directory");
    std::string bytes;Check(t::Format(Sidecar(),bytes),"publication bytes");
    const std::array<t::PublishResult,7> expected{{t::PublishResult::CreateFailed,t::PublishResult::WriteFailed,
        t::PublishResult::FlushFailed,t::PublishResult::PinFailed,t::PublishResult::CloseWriterFailed,
        t::PublishResult::PublishFailed,t::PublishResult::ClosePinFailed}};
    for(unsigned failure=1;failure<=7;++failure) {
        FileBackend backend(dir,failure,failure);
        Check(t::PublishSidecar(backend,bytes)==expected[failure-1],"failure classified");
        Check(backend.step==failure,"failure never retries");
        Check(std::filesystem::exists(backend.temporary)==(failure>1 && failure<7),"failed temp retained");
        Check(std::filesystem::exists(backend.final)==(failure==7),"no premature final");
        if(failure==7)Check(Read(backend.final)==bytes,"published close-failure evidence not overwritten");
    }
    {FileBackend backend(dir,20);Check(t::PublishSidecar(backend,bytes)==t::PublishResult::Published,"successful publication");
        Check(backend.calls=="CWFPXRZ" && Read(backend.final)==bytes && !std::filesystem::exists(backend.temporary),"publication order/bytes");}
    {FileBackend backend(dir,21);{std::ofstream output(backend.final);output<<"untouched-final";}
        Check(t::PublishSidecar(backend,bytes)==t::PublishResult::PublishFailed,"existing final no replacement");
        Check(Read(backend.final)=="untouched-final" && Read(backend.temporary)==bytes,"failed publish retains temp and original final");}
    {FileBackend backend(dir,22);{std::ofstream output(backend.temporary);output<<"untouched-temp";}
        Check(t::PublishSidecar(backend,bytes)==t::PublishResult::CreateFailed && Read(backend.temporary)=="untouched-temp","CREATE_NEW no replacement");}
    {FileBackend backend(dir,23);Check(t::PublishSidecar(backend,"")==t::PublishResult::InvalidBytes && backend.step==0,"empty no IO");
        Check(t::PublishSidecar(backend,std::string(t::kMaximumSidecarBytes+1,'x'))==t::PublishResult::InvalidBytes && backend.step==0,"oversize no IO");}
    // Tests remove their own ordinary fixtures only after all writer scopes end.
    std::filesystem::remove_all(dir);
}
#endif
} // namespace
int main() {
    try {PrimaryAndRawCases();ParserCases();MemoryPublicationCases();
#if defined(__linux__)
        PublicationCases();
#endif
        std::cout<<"udp-tail-v1 portable protocol, primary preservation, parser and publication tests passed\n";return 0;
    }catch(const std::exception& error){std::cerr<<error.what()<<'\n';return 1;}
}
