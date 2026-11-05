#include "a750p0_tcp_tuple_listener_v1.hpp"
#include <cstdlib>
#include <iostream>
#include <memory>
using namespace cng::p0::tcp_tuple_listener_v1;
namespace {
unsigned checks=0;const std::string nonce(32,'a');
void Check(bool value){++checks;if(!value){std::cerr<<"TCP tuple listener check "<<checks<<" failed\n";std::exit(1);}}
Setup Ready(unsigned endpoint) {
    Setup s;s.endpoint=endpoint;s.socket_raw=10+endpoint;s.socket_return=s.exclusive_return=s.bind_return=s.name_return=s.nonblocking_return=s.listen_return=0;
    s.exclusive_value=1;s.exclusive_bytes=4;s.local_bytes=SockaddrBytes(endpoint);s.local_parsed=true;s.local=Destination(endpoint);
    if(endpoint){s.ipv6_only_attempted=true;s.ipv6_only_return=0;s.ipv6_only_value=1;s.ipv6_only_bytes=4;}return s;
}
Exchange Good(unsigned invocation,unsigned endpoint) {
    Exchange r;r.endpoint=endpoint;r.invocation=invocation;r.accepted_socket_raw=100;r.started_filetime=1000;r.finished_filetime=1100;r.started_ms=100;r.finished_ms=101;
    r.peer_bytes=r.local_bytes=SockaddrBytes(endpoint);r.peer_parsed=r.local_parsed=true;r.local=Destination(endpoint);r.peer=r.local;r.peer.port=50000;
    r.received_bytes=r.sent_bytes=50;r.request_matches=r.ack_attempted=true;const auto text=Request(nonce,invocation);std::memcpy(r.request.data(),text.data(),text.size());const auto ack=Ack(nonce,invocation);std::memcpy(r.ack.data(),ack.data(),ack.size());
    r.calls[0]={Stage::LocalName,0,0,0};r.calls[1]={Stage::WaitReceive,1,0,0};r.calls[2]={Stage::Receive,50,0,0};
    r.calls[3]={Stage::WaitSend,1,0,0};r.calls[4]={Stage::Send,50,0,0};r.calls[5]={Stage::SocketClose,0,0,0};r.call_count=6;return r;
}
Snapshot Empty(){Snapshot s;s.parent_pid=1;s.listener_pid=2;s.parent_created=1;s.listener_created=2;std::memcpy(s.run_nonce.data(),nonce.data(),32);s.producer_started=s.sealed=s.ready_owners_verified=true;s.started_filetime=500;s.finished_filetime=2000;s.setup={Ready(0),Ready(1)};return s;}
EndpointSnapshot Owners(){EndpointSnapshot s;s.expected_pid=42;s.started_ms=1;s.finished_ms=2;s.count=2;for(unsigned i=0;i<2;++i){s.tables[i]={true,2,122,0,0,4096,4096,1,1,1,0};auto remote=Destination(i);remote.port=0;remote.address={};s.rows[i]={Destination(i),remote,2,42};}return s;}
}
int main(){
    Check(Request(nonce,0).size()==50);Check(Ack(nonce,11).size()==50);Check(Request(nonce,12).empty());Check(!ValidNonce(std::string(32,'A')));
    for(unsigned endpoint=0;endpoint<2;++endpoint)for(unsigned invocation=0;invocation<12;++invocation){
        auto r=Good(invocation,endpoint);Check(SuccessfulExchange(r,nonce));
        for(unsigned byte=0;byte<50;++byte){auto bad=r;bad.request[byte]^=1;Check(!SuccessfulExchange(bad,nonce));bad=r;bad.ack[byte]^=1;Check(!SuccessfulExchange(bad,nonce));}
        for(unsigned split=1;split<50;++split){auto v=r;v.call_count=10;v.calls[2]={Stage::Receive,static_cast<int>(split),0,0};v.calls[3]={Stage::WaitReceive,1,0,0};v.calls[4]={Stage::Receive,static_cast<int>(50-split),0,0};v.calls[5]={Stage::WaitSend,1,0,0};v.calls[6]={Stage::Send,static_cast<int>(split),0,0};v.calls[7]={Stage::WaitSend,1,0,0};v.calls[8]={Stage::Send,static_cast<int>(50-split),0,0};v.calls[9]={Stage::SocketClose,0,0,0};Check(SuccessfulExchange(v,nonce));}
        for(unsigned m=0;m<15;++m){auto v=r;switch(m){case 0:++v.peer.scope;break;case 1:++v.local.scope;break;case 2:v.peer.address[10]=1;break;case 3:v.local.address[10]=1;break;case 4:v.peer_bytes=endpoint?16:28;break;case 5:v.local_bytes=endpoint?16:28;break;case 6:v.sent_bytes=49;break;case 7:v.received_bytes=51;break;case 8:v.duplicate=true;break;case 9:v.finished_ms=v.started_ms+3001;break;case 10:v.calls[2].returned=0;break;case 11:v.calls[5]={Stage::SocketClose,-1,10038,0};break;case 12:v.calls[1].stage=Stage::WaitSend;break;case 13:v.endpoint=2;break;case 14:v.invocation=12;break;}Check(!SuccessfulExchange(v,nonce));}
    }
    for(unsigned endpoint=0;endpoint<2;++endpoint){auto ready=Ready(endpoint);Check(SetupComplete(ready,endpoint));for(unsigned m=0;m<10;++m){auto s=ready;switch(m){case 0:s.socket_raw=kInvalidSocket;break;case 1:s.exclusive_return=-1;s.exclusive_error=10013;break;case 2:s.exclusive_value=0;break;case 3:s.bind_error=10048;break;case 4:s.local.scope=1;break;case 5:s.local.port++;break;case 6:s.ipv6_only_attempted=!s.ipv6_only_attempted;break;case 7:s.local_bytes=0;break;case 8:s.name_return=-1;break;case 9:s.listen_error=10022;break;}Check(!SetupComplete(s,endpoint));}}
    auto snapshot=std::make_unique<Snapshot>(Empty());Check(Complete(*snapshot));snapshot->count=snapshot->accept_attempts=1;snapshot->records[0]=Good(0,0);Check(Complete(*snapshot));
    snapshot->records[1]=Good(1,1);snapshot->records[1].sequence=1;snapshot->records[1].started_filetime=1200;snapshot->records[1].finished_filetime=1300;snapshot->count=snapshot->accept_attempts=2;Check(Complete(*snapshot));
    snapshot->records[1].invocation=0;Check(!Complete(*snapshot));Check(Serialize(*snapshot).find("SETUP endpoint=1")!=std::string::npos);
    auto owners=Owners();Check(EndpointComplete(owners));Check(OwnedExactly(owners));Check(!NoLiveListeners(owners));Check(!Released(owners));
    for(unsigned endpoint=0;endpoint<2;++endpoint)for(unsigned mutation=0;mutation<12;++mutation){auto s=owners;switch(mutation){case 0:s.tables[endpoint].error=5;break;case 1:s.tables[endpoint].scanned=0;break;case 2:s.tables[endpoint].matched=0;break;case 3:s.tables[endpoint].returned=4;break;case 4:s.rows[endpoint].local.address={};s.wildcard=true;break;case 5:s.rows[endpoint].owner_pid=0;break;case 6:s.rows[endpoint].local.scope=1;break;case 7:s.rows[endpoint].remote.scope=1;break;case 8:s.rows[endpoint].remote.port=1;break;case 9:s.rows[endpoint].state=11;break;case 10:s.rows[endpoint].local.port++;break;case 11:s.truncated=true;break;}Check(!OwnedExactly(s));Check(!Released(s));}
    auto residual=owners;residual.all_states=true;for(unsigned i=0;i<2;++i){residual.rows[i].state=11;residual.rows[i].owner_pid=0;residual.rows[i].remote=Destination(i);residual.rows[i].remote.port=50000+i;}Check(EndpointComplete(residual));Check(NoLiveListeners(residual));Check(!Released(residual));Check(!OwnedExactly(residual));
    residual.rows[1].state=2;residual.rows[1].remote.address={};residual.rows[1].remote.port=0;Check(!NoLiveListeners(residual));
    auto empty=owners;empty.all_states=true;empty.count=0;for(auto& t:empty.tables)t.reported=t.scanned=t.matched=0;Check(NoLiveListeners(empty));Check(Released(empty));empty.tables[1].error=5;Check(!NoLiveListeners(empty));
    std::cout<<"TCP tuple listener fabricated checks="<<checks<<" PASS\n";
}
