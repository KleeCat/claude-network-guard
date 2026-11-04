#include "a750p0_address_listener_v1.hpp"
#include <cstdlib>
#include <iostream>
#include <memory>
using namespace cng::p0::address_listener_v1;
namespace {
unsigned checks=0;
void Check(bool value){++checks;if(!value){std::cerr<<"address listener check "<<checks<<" failed\n";std::exit(1);}}
const std::string nonce(32,'a');
Exchange Good(std::uint32_t invocation=0,std::uint32_t endpoint=0) {
    Exchange r;r.endpoint=endpoint;r.invocation=invocation;r.accepted_socket_raw=100;
    r.started_filetime=1000;r.finished_filetime=1100;r.started_ms=100;r.finished_ms=101;
    r.peer_bytes=r.local_bytes=16;r.peer_parsed=r.local_parsed=true;r.local=Destination(endpoint);
    r.peer={4,50000,{{127,0,0,1}}};r.received_bytes=r.sent_bytes=50;r.request_matches=r.ack_attempted=true;
    const auto text=Request(nonce,invocation);std::memcpy(r.request.data(),text.data(),text.size());
    r.calls[0]={Stage::LocalName,0,0,0};r.calls[1]={Stage::WaitReceive,1,0,0};r.calls[2]={Stage::Receive,50,0,0};
    r.calls[3]={Stage::WaitSend,1,0,0};r.calls[4]={Stage::Send,50,0,0};r.calls[5]={Stage::SocketClose,0,0,0};r.call_count=6;
    return r;
}
Snapshot Empty() {
    Snapshot s;s.parent_pid=1;s.listener_pid=2;s.parent_created=1;s.listener_created=2;
    std::memcpy(s.run_nonce.data(),nonce.data(),32);s.producer_started=s.sealed=s.ready_owners_verified=true;
    s.started_filetime=500;s.finished_filetime=2000;return s;
}
EndpointSnapshot Owners() {
    EndpointSnapshot s;s.expected_pid=42;s.started_ms=1;s.finished_ms=2;
    s.table={true,2,122,0,0,4096,4096,2,2,2,0};s.count=2;
    for(unsigned i=0;i<2;++i)s.rows[i]={Destination(i),{4,0,{}},2,42};
    return s;
}
}
int main() {
    Check(Request(nonce,0).size()==50);Check(Ack(nonce,11).size()==50);Check(Request(nonce,12).empty());
    Check(!ValidNonce(std::string(32,'A')));Check(!ValidNonce(std::string(31,'a')));
    for(unsigned invocation=0;invocation<12;++invocation)for(unsigned endpoint=0;endpoint<2;++endpoint) {
        auto r=Good(invocation,endpoint);Check(SuccessfulExchange(r,nonce));
        for(unsigned at=0;at<50;++at){auto bad=r;bad.request[at]^=1;Check(!SuccessfulExchange(bad,nonce));}
        for(unsigned split=1;split<50;++split) {
            auto partial=r;partial.call_count=10;
            partial.calls[2]={Stage::Receive,static_cast<std::int32_t>(split),0,0};
            partial.calls[3]={Stage::WaitReceive,1,0,0};partial.calls[4]={Stage::Receive,static_cast<std::int32_t>(50-split),0,0};
            partial.calls[5]={Stage::WaitSend,1,0,0};partial.calls[6]={Stage::Send,static_cast<std::int32_t>(split),0,0};
            partial.calls[7]={Stage::WaitSend,1,0,0};partial.calls[8]={Stage::Send,static_cast<std::int32_t>(50-split),0,0};
            partial.calls[9]={Stage::SocketClose,0,0,0};Check(SuccessfulExchange(partial,nonce));
        }
    }
    auto good=Good();
    for(unsigned mutation=0;mutation<42;++mutation) {
        auto r=good;
        switch(mutation) {
            case 0:r.endpoint=2;break;case 1:r.invocation=12;break;case 2:r.accepted_socket_raw=kInvalidSocket;break;
            case 3:r.accept_error=10035;break;case 4:r.peer_bytes=15;break;case 5:r.local_bytes=15;break;
            case 6:r.local=Destination(1);break;case 7:r.peer.address[3]=2;break;case 8:r.peer.port=0;break;
            case 9:r.finished_filetime=999;break;case 10:r.finished_ms=99;break;case 11:r.finished_ms=3101;break;
            case 12:r.call_count=257;break;case 13:r.call_overflow=true;break;case 14:r.budget_exhausted=true;break;
            case 15:r.control_stopped=true;break;case 16:r.request_matches=false;break;case 17:r.duplicate=true;break;
            case 18:r.ack_attempted=false;break;case 19:r.sent_bytes=49;break;case 20:r.received_bytes=51;break;
            case 21:r.calls[2].returned=0;break;case 22:r.calls[4]={Stage::Send,-1,10060,0};break;
            case 23:r.calls[5]={Stage::SocketClose,-1,10038,0};break;
            case 24:r.accepted_socket_raw=0;break;case 25:r.accept_return=-1;break;
            case 26:r.local.family=6;break;case 27:r.peer.family=6;break;
            case 28:r.local.port=7899;break;case 29:r.started_filetime=0;break;
            case 30:r.started_ms=0;break;case 31:r.call_count=5;break;
            case 32:r.calls[1].returned=2;break;case 33:r.calls[1].wsa_error=10035;break;
            case 34:r.calls[2].wsa_error=10035;break;case 35:r.calls[2].returned=-1;break;
            case 36:r.calls[2].elapsed_ms=2;break;case 37:r.calls[0].returned=-1;break;
            case 38:r.calls[1].stage=Stage::WaitSend;break;case 39:r.invocation=1;break;
            case 40:r.calls[2].stage=static_cast<Stage>(6);break;case 41:r.calls[4].returned=51;break;
        }
        Check(!SuccessfulExchange(r,nonce));
    }
    auto retried=good;retried.call_count=12;
    retried.calls[1]={Stage::WaitReceive,0,0,0};retried.calls[2]={Stage::WaitReceive,1,0,0};
    retried.calls[3]={Stage::Receive,-1,10035,0};retried.calls[4]={Stage::WaitReceive,1,0,0};
    retried.calls[5]={Stage::Receive,50,0,0};retried.calls[6]={Stage::WaitSend,0,0,0};
    retried.calls[7]={Stage::WaitSend,1,0,0};retried.calls[8]={Stage::Send,-1,10035,0};
    retried.calls[9]={Stage::WaitSend,1,0,0};retried.calls[10]={Stage::Send,50,0,0};
    retried.calls[11]={Stage::SocketClose,0,0,0};Check(SuccessfulExchange(retried,nonce));
    auto extra=good;extra.call_count=8;extra.calls[5]={Stage::WaitSend,1,0,0};
    extra.calls[6]={Stage::Send,1,0,0};extra.calls[7]={Stage::SocketClose,0,0,0};Check(!SuccessfulExchange(extra,nonce));
    auto snapshot=std::make_unique<Snapshot>(Empty());Check(Complete(*snapshot));
    snapshot->count=snapshot->accept_attempts=1;snapshot->records[0]=good;Check(Complete(*snapshot));
    Check(Serialize(*snapshot).find("client_pid_attribution=0 no_receive_proves_block=0")!=std::string::npos);
    snapshot->count=snapshot->accept_attempts=2;snapshot->records[1]=good;snapshot->records[1].sequence=1;Check(!Complete(*snapshot));
    snapshot->records[1]=Good(1,1);snapshot->records[1].sequence=1;snapshot->records[1].started_filetime=1200;snapshot->records[1].finished_filetime=1300;Check(Complete(*snapshot));
    snapshot->records[1].started_filetime=1099;Check(!Complete(*snapshot));
    for(unsigned mutation=0;mutation<20;++mutation) {
        auto s=std::make_unique<Snapshot>(Empty());
        switch(mutation){case 0:s->magic=0;break;case 1:s->version=2;break;case 2:s->bytes=0;break;case 3:s->sealed=false;break;
            case 4:s->producer_started=false;break;case 5:s->ready_owners_verified=false;break;case 6:s->overflow=true;break;
            case 7:s->service_error=1;break;case 8:s->socket_close_error=1;break;case 9:s->winsock_cleanup_error=1;break;}
        switch(mutation){case 10:s->run_nonce[32]='a';break;case 11:s->run_nonce[0]='A';break;
            case 12:s->parent_pid=0;break;case 13:s->listener_pid=s->parent_pid;break;
            case 14:s->listener_created=0;break;case 15:s->started_filetime=1;break;
            case 16:s->finished_filetime=499;break;case 17:s->count=17;break;
            case 18:s->accept_attempts=1;break;case 19:s->would_block=1;break;}
        Check(!Complete(*s));
    }
    auto would_block=std::make_unique<Snapshot>(Empty());would_block->accept_attempts=would_block->would_block=1;
    Check(Complete(*would_block));would_block->count=1;would_block->records[0]=good;Check(!Complete(*would_block));
    ++would_block->accept_attempts;Check(Complete(*would_block));
    auto endpoints=Owners();Check(OwnedExactly(endpoints));Check(!Released(endpoints));
    for(unsigned mutation=0;mutation<22;++mutation) {
        auto s=endpoints;
        switch(mutation){case 0:s.rows[0].owner_pid=0;break;case 1:s.rows[0].state=11;break;case 2:s.rows[0].local=Destination(1);break;
            case 3:s.rows[0].local.address={};s.wildcard=true;break;case 4:s.truncated=true;break;case 5:s.table.error=5;break;
            case 6:s.table.calls=6;break;case 7:s.table.scanned=1;break;case 8:s.table.returned=4;break;case 9:s.finished_ms=0;break;
            case 10:s.table.attempted=false;break;case 11:s.table.size_error=0;break;case 12:s.table.shape_error=13;break;
            case 13:s.table.capacity=4*1024*1024+1;break;case 14:s.table.returned=s.table.capacity+1;break;
            case 15:s.table.matched=1;break;case 16:s.table.malformed=1;break;case 17:s.count=65;break;
            case 18:s.wildcard=true;break;case 19:s.rows[0].local.address[3]=3;break;
            case 20:s.rows[0].remote.port=1;break;case 21:s.rows[0].state=13;break;}
        Check(!OwnedExactly(s));Check(!Released(s));
    }
    auto residual=Owners();residual.all_states=true;residual.rows[0].state=11;residual.rows[0].remote={4,50000,{{127,0,0,1}}};
    Check(EndpointComplete(residual));Check(!OwnedExactly(residual));Check(!Released(residual));
    auto empty=Owners();empty.all_states=true;empty.count=0;empty.table.reported=empty.table.scanned=empty.table.matched=0;
    Check(Released(empty));empty.all_states=false;Check(!Released(empty));
    Check(Serialize(endpoints).find("scope=TCP4_FIXED_DESTINATIONS_ONLY atomic=0 pid_attribution=0")!=std::string::npos);
    std::cout<<"address listener fabricated checks="<<checks<<" PASS\n";
}
