// Constructed evidence only: no processes, sockets, network, Guest or WFP APIs.
#include "a750p0_tcp_tuple_experiment_v1.hpp"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
namespace ev=cng::p0::tcp_tuple_evidence_v1;
namespace ex=cng::p0::tcp_tuple_experiment_v1;
namespace p=cng::p0::tcp_tuple_probe_v1;
namespace l=cng::p0::tcp_tuple_listener_v1;
namespace d=cng::p0::diagnostic;
namespace {
unsigned checks=0;
const std::string nonce(32,'a');
void Check(bool value,const char* text){++checks;if(!value){std::cerr<<"FAIL "<<checks<<" "<<text<<'\n';std::exit(1);}}
cng::p0::ProcessEvidence Delivered(){cng::p0::ProcessEvidence r;r.attempted=r.payload_stable=r.completed=r.worker_stopped=r.job_empty=r.expected_exit=true;r.worker_exit=r.supervisor_exit=0;return r;}
void Add(p::Packet& r,p::Stage stage,std::int32_t returned=0,std::uint32_t error=0){r.calls[r.count++]={stage,returned,error,1};++r.elapsed_ms;}
p::Packet Packet(std::uint32_t invocation,bool block) {
    const auto& planned=ex::kPlan[invocation];p::Packet r;r.identity=planned.identity;r.destination=planned.destination;r.invocation=invocation;r.run_nonce=nonce;
    r.socket_raw=100;r.before.family=planned.destination==p::Destination::Tcp4?4:6;r.before.port=50000+invocation;r.before.address=p::SourceAddress(planned.destination);r.after=r.before;
    for(auto stage:{p::Stage::Startup,p::Stage::Socket,p::Stage::Nonblocking})Add(r,stage);
    if(planned.destination==p::Destination::Tcp6){r.ipv6_only_value=1;r.ipv6_only_bytes=4;Add(r,p::Stage::Ipv6Only);}
    Add(r,p::Stage::Bind);Add(r,p::Stage::PreLocal);
    Add(r,p::Stage::Connect,block?-1:0,block?10013u:0u);
    if(!block){Add(r,p::Stage::WaitSend,1);Add(r,p::Stage::Send,50);Add(r,p::Stage::WaitReceive,1);Add(r,p::Stage::Receive,50);r.sent_bytes=50;r.received=p::Ack(nonce,invocation);}
    Add(r,p::Stage::PostLocal);Add(r,p::Stage::SocketClose);Add(r,p::Stage::WinsockCleanup);return r;
}
void Store(ex::FixedRawProbeRecord& raw,const p::Packet& packet) {
    std::string text;Check(p::Format(packet,text),"fixture canonical packet");
    raw.output.fill(0);std::copy(text.begin(),text.end(),raw.output.begin());raw.output_size=static_cast<std::uint32_t>(text.size());
    raw.exit_code=static_cast<std::uint32_t>(p::Assess(packet).ExitCode());
}
std::unique_ptr<ex::Report> Report() {
    auto r=std::make_unique<ex::Report>();
    for(std::uint32_t phase=0;phase<3;++phase) {
        auto& row=r->phases[phase];row.phase=static_cast<ex::Phase>(phase);row.process=Delivered();
        row.completed=row.observations_complete=row.process_stopped=row.job_empty=true;row.count=4;
        if(phase==1){row.close_attempted=row.close_completed=true;row.filter_ids={101,102,103,104};}
        for(std::uint32_t i=0;i<4;++i) {
            const auto invocation=phase*4+i;auto& raw=row.records[i];raw.invocation=invocation;raw.process_id=1000+invocation;
            raw.process_created=10000000+static_cast<std::uint64_t>(invocation)*10000000;raw.started_utc=raw.process_created+10000;
            raw.finished_utc=raw.started_utc+1000000;raw.output_complete=true;
            Store(raw,Packet(invocation,ex::kPlan[invocation].block));
        }
    }
    return r;
}
ev::ListenerDelivery Delivery() {
    ev::ListenerDelivery r;r.parent_pid=10;r.listener_pid=20;r.parent_created=100;r.listener_created=200;
    r.held_identity_verified=r.payload_stable=r.process_stopped=r.job_empty=r.expected_exit=true;return r;
}
l::Exchange Exchange(std::uint32_t invocation,std::uint32_t sequence,const ex::FixedRawProbeRecord& raw) {
    l::Exchange r;r.sequence=sequence;r.invocation=invocation;r.endpoint=static_cast<std::uint32_t>(ex::kPlan[invocation].destination);
    r.accepted_socket_raw=500+invocation;r.peer_bytes=r.local_bytes=l::SockaddrBytes(r.endpoint);r.peer_parsed=r.local_parsed=true;
    r.local=l::Destination(r.endpoint);r.peer=r.local;r.peer.port=50000+invocation;
    r.started_filetime=raw.started_utc+200000;r.finished_filetime=raw.started_utc+500000;
    r.started_ms=1000+static_cast<std::uint64_t>(invocation)*1000;r.finished_ms=r.started_ms+30;
    r.received_bytes=r.sent_bytes=50;r.request_matches=r.ack_attempted=true;
    const auto text=l::Request(nonce,invocation);std::memcpy(r.request.data(),text.data(),text.size());const auto ack=l::Ack(nonce,invocation);std::memcpy(r.ack.data(),ack.data(),ack.size());
    r.calls[0]={l::Stage::LocalName,0,0,0};r.calls[1]={l::Stage::WaitReceive,1,0,0};r.calls[2]={l::Stage::Receive,50,0,0};
    r.calls[3]={l::Stage::WaitSend,1,0,0};r.calls[4]={l::Stage::Send,50,0,0};r.calls[5]={l::Stage::SocketClose,0,0,0};r.call_count=6;return r;
}
std::unique_ptr<l::Snapshot> Snapshot(const ex::Report& report) {
    auto s=std::make_unique<l::Snapshot>();const auto held=Delivery();s->parent_pid=held.parent_pid;s->listener_pid=held.listener_pid;
    s->parent_created=held.parent_created;s->listener_created=held.listener_created;s->producer_started=s->sealed=s->ready_owners_verified=true;
    std::memcpy(s->run_nonce.data(),nonce.data(),32);s->started_filetime=1000;s->finished_filetime=130000000;
    for(std::uint32_t invocation=0;invocation<12;++invocation)if(!ex::kPlan[invocation].block) {
        s->records[s->count]=Exchange(invocation,s->count,report.phases[invocation/4].records[invocation%4]);++s->count;
    }
    for(unsigned endpoint=0;endpoint<2;++endpoint){auto& v=s->setup[endpoint];v.endpoint=endpoint;v.socket_raw=100+endpoint;v.socket_return=v.exclusive_return=v.bind_return=v.name_return=v.nonblocking_return=v.listen_return=0;v.exclusive_value=1;v.exclusive_bytes=4;v.local_bytes=l::SockaddrBytes(endpoint);v.local_parsed=true;v.local=l::Destination(endpoint);if(endpoint){v.ipv6_only_attempted=true;v.ipv6_only_return=0;v.ipv6_only_value=1;v.ipv6_only_bytes=4;}}
    s->accept_attempts=s->count;return s;
}
std::unique_ptr<d::DetailedEventObservation> Events(const ex::Report& report) {
    auto r=std::make_unique<d::DetailedEventObservation>();auto& c=r->common;c.process=Delivered();
    for(auto* status:{&c.engine_open,&c.app_id_query,&c.collection_query,&c.keyword_query,&c.layer_v4_query,&c.layer_v6_query,
        &c.enum_create,&c.enumeration,&c.collection_after_query,&c.keyword_after_query,&c.enum_destroy,&c.engine_close})*status={true,0};
    c.engine_returned=c.enum_returned=c.options_typed=c.options_unchanged=c.exhausted=true;c.collection_enabled=1;c.layer_v4=48;c.layer_v6=50;
    c.target_app_id.size=4;c.target_app_id.bytes[0]='A';c.window_start=report.phases[1].records[0].started_utc;c.window_end=report.phases[1].records[3].finished_utc;
    c.count=2;
    for(unsigned i=0;i<2;++i){const auto invocation=i?6u:4u;auto& e=c.records[i];e.kind=cng::p0::EventKind::ClassifyDrop;e.raw_type=3;e.raw_flags=1407;e.fields=cng::p0::kRequiredEventFields;
        e.direction=0x3901;e.timestamp=report.phases[1].records[invocation-4].started_utc+300000;e.filter_id=i?104:102;e.layer_id=i?50:48;e.remote_port=i?7898:7899;
        e.ip_version=i?6:4;e.protocol=6;e.loopback=true;e.remote_v4=i?0:0x7F000001u;if(i)e.remote_v6=p::SourceAddress(p::Destination::Tcp6);e.app_id=c.target_app_id;
        auto& local=r->local[i];local.index=i;local.raw_flags=e.raw_flags;local.copied=local.address_present=local.port_present=true;
        local.local_v4=i?0:0x7F000001u;if(i)local.local_v6=p::SourceAddress(p::Destination::Tcp6);local.local_port=static_cast<std::uint16_t>(50000+invocation);
    }
    return r;
}
void NoClaims(const ev::ListenerCorrelation& r){Check(!r.no_receive_proves_block&&!r.process_identity_proved&&!r.hard_deadline_proved&&!r.production_authorized,"listener has no unsupported claims");}
void NoClaims(const ev::DropCorrelation& r){Check(!r.process_identity_proved&&!r.filter_attribution_proved&&!r.hard_deadline_proved&&!r.production_authorized,"event has no unsupported claims");}
}
int main(){
    auto report=Report();auto snapshot=Snapshot(*report);auto events=Events(*report);const auto held=Delivery();const auto pinned=events->common.target_app_id;
    Check(l::Complete(*snapshot),"complete dual-family listener fixture");Check(snapshot->count==10,"exactly ten positive records");Check(events->Complete(),"complete dual-family events");
    auto joined=ev::CorrelateListener(*report,*snapshot,held,nonce);Check(joined.all_positive_controls_matched,"ten unique exact positive controls");NoClaims(joined);
    for(unsigned invocation=0;invocation<12;++invocation)Check(joined.cases[invocation].code==(ex::kPlan[invocation].block?ev::MatchCode::NotPositiveControl:ev::MatchCode::Matched),"only4and6 excluded from positive controls");
    for(unsigned m=0;m<12;++m){auto v=held;switch(m){case 0:v.parent_pid=0;break;case 1:v.listener_pid=0;break;case 2:v.parent_created=0;break;case 3:v.listener_created=0;break;case 4:v.held_identity_verified=false;break;case 5:v.payload_stable=false;break;case 6:v.process_stopped=false;break;case 7:v.job_empty=false;break;case 8:v.expected_exit=false;break;case 9:v.error=5;break;case 10:v.cleanup_error=5;break;case 11:v.parent_pid=v.listener_pid;break;}auto got=ev::CorrelateListener(*report,*snapshot,v,nonce);Check(!got.all_positive_controls_matched,"held listener delivery gate");NoClaims(got);}
    for(unsigned index=0;index<snapshot->count;++index){const auto invocation=snapshot->records[index].invocation;
        for(unsigned m=0;m<10;++m){auto v=std::make_unique<l::Snapshot>(*snapshot);auto& r=v->records[index];const auto& raw=report->phases[invocation/4].records[invocation%4];switch(m){case 0:r.peer.port++;break;case 1:r.peer.scope=1;break;case 2:r.local.scope=1;break;case 3:r.peer.address[10]=1;break;case 4:r.started_filetime=raw.started_utc-1;break;case 5:r.finished_filetime=raw.finished_utc+1;break;case 6:r.request[20]^=1;break;case 7:r.sent_bytes=49;break;case 8:r.peer.family=r.peer.family==4?6:4;break;case 9:r.endpoint^=1;r.local=l::Destination(r.endpoint);break;}const auto got=ev::CorrelateListener(*report,*v,held,nonce);Check(!got.all_positive_controls_matched&&got.cases[invocation].code!=ev::MatchCode::Matched,"exact nonce,tuple,family,scope,time,ACK gates");NoClaims(got);}
    }
    {auto v=std::make_unique<l::Snapshot>(*snapshot);v->count=v->accept_attempts=0;auto got=ev::CorrelateListener(*report,*v,held,nonce);Check(got.collector_complete&&!got.all_positive_controls_matched&&got.cases[0].code==ev::MatchCode::Missing,"zero records cannot prove positives or blocks");Check(got.cases[4].code==ev::MatchCode::NotPositiveControl&&!got.no_receive_proves_block,"absence never proves denial");}
    {auto v=std::make_unique<l::Snapshot>(*snapshot);v->records[10]=v->records[9];v->records[10].sequence=10;v->count=v->accept_attempts=11;auto got=ev::CorrelateListener(*report,*v,held,nonce);Check(!got.collector_complete&&got.cases[11].code==ev::MatchCode::Ambiguous&&!got.all_positive_controls_matched,"duplicate receiver record invalidates collector");}
    for(unsigned invocation:{4u,6u})for(unsigned m=0;m<14;++m){auto v=std::make_unique<ex::Report>(*report);auto& raw=v->phases[invocation/4].records[invocation%4];switch(m){case 0:raw.output_complete=false;break;case 1:raw.output_partial=true;break;case 2:raw.output_truncated=true;break;case 3:raw.primary_error=5;break;case 4:raw.cleanup_error=5;break;case 5:raw.process_timed_out=true;break;case 6:raw.output_size=0;break;case 7:raw.output_size=p::kMaximumOutputBytes+1;break;case 8:raw.process_id=held.listener_pid;break;case 9:raw.process_created=held.listener_created-1;break;case 10:raw.primary_label[0]='X';break;case 11:raw.started_utc=raw.process_created-1;break;case 12:raw.exit_code=0;break;case 13:Store(raw,Packet(invocation,false));break;}Check(!ev::CorrelateListener(*v,*snapshot,held,nonce).all_positive_controls_matched,"raw diagnostics and held process admission");}
    for(unsigned invocation:{4u,6u}){
        const auto index=invocation==4?0u:1u;auto matched=ev::CorrelateTcpDrop(report->phases[1],*events,nonce,pinned,invocation);
        Check(matched.match.code==ev::MatchCode::Matched&&matched.match.matches==1&&matched.match.evidence_index==index,"unique denied tuple+actual filter+layer+AppID join");NoClaims(matched);
        for(unsigned m=0;m<32;++m){auto v=std::make_unique<d::DetailedEventObservation>(*events);auto& c=v->common;auto& e=c.records[index];auto& local=v->local[index];switch(m){case 0:c.process.payload_stable=false;break;case 1:c.process.job_empty=false;break;case 2:c.exhausted=false;break;case 3:c.truncated=true;break;case 4:c.timed_out=true;break;case 5:c.options_unchanged=false;break;case 6:c.window_start++;break;case 7:c.window_end--;break;case 8:e.kind=cng::p0::EventKind::ClassifyAllow;break;case 9:e.fields&=~cng::p0::EventFieldAppId;break;case 10:e.timestamp=report->phases[1].records[invocation-4].started_utc-1;break;case 11:e.timestamp=report->phases[1].records[invocation-4].finished_utc+1;break;case 12:e.filter_id=101;break;case 13:e.layer_id=99;break;case 14:e.direction=0x3900;break;case 15:e.loopback=false;break;case 16:e.app_id.bytes[0]='B';break;case 17:e.ip_version=e.ip_version==4?6:4;break;case 18:e.protocol=17;break;case 19:e.remote_port++;break;case 20:local.local_port++;break;case 21:local.address_present=false;e.raw_flags&=~d::kEventLocalAddressFlag;local.raw_flags=e.raw_flags;break;case 22:local.port_present=false;e.raw_flags&=~d::kEventLocalPortFlag;local.raw_flags=e.raw_flags;break;case 23:if(invocation==4)e.remote_v4=0;else e.remote_v6[1]=1;break;case 24:if(invocation==4)local.local_v4=0;else local.local_v6[1]=1;break;case 25:local.scope_present=true;local.scope_id=1;e.raw_flags|=d::kEventScopeFlag;local.raw_flags=e.raw_flags;break;case 26:local.index=99;break;case 27:c.target_app_id.bytes[0]='B';break;case 28:c.engine_close.error=5;break;case 29:c.process.cleanup_error=5;break;case 30:v->local_malformed=true;break;case 31:local.copied=false;break;}
            auto got=ev::CorrelateTcpDrop(report->phases[1],*v,nonce,pinned,invocation);Check(got.match.code!=ev::MatchCode::Matched,"drop metadata remains exact within own invocation window");NoClaims(got);
        }
        {auto v=std::make_unique<d::DetailedEventObservation>(*events);v->common.records[2]=v->common.records[index];v->local[2]=v->local[index];v->local[2].index=2;v->common.count=3;auto got=ev::CorrelateTcpDrop(report->phases[1],*v,nonce,pinned,invocation);Check(got.match.code==ev::MatchCode::Ambiguous&&got.match.matches==2,"duplicate event remains ambiguous");v->common.count=0;got=ev::CorrelateTcpDrop(report->phases[1],*v,nonce,pinned,invocation);Check(got.match.code==ev::MatchCode::Missing&&got.event_observation_complete,"complete query with no event stays missing");}
        {auto v=std::make_unique<ex::PhaseExecution>(report->phases[1]);auto packet=Packet(invocation,true);for(unsigned i=0;i<packet.count;++i)if(packet.calls[i].stage==p::Stage::Connect)packet.calls[i].wsa_error=10060;Store(v->records[invocation-4],packet);Check(ev::CorrelateTcpDrop(*v,*events,nonce,pinned,invocation).match.code==ev::MatchCode::Unavailable,"10060 cannot satisfy denial10013");}
    }
    Check(ev::CorrelateTcpDrop(report->phases[1],*events,nonce,pinned,5).match.code==ev::MatchCode::Unavailable,"non-target is never denied expected row");
    const auto text=ev::EventObservationSummary(*events);const auto expected=std::string("A750P0_TCP_TUPLE_DIAGNOSTIC_V1_EVENT_OBSERVATION count=2 complete=1 truncated=0 timed_out=0 malformed=0 collection_enabled=1 keyword_mask=0 options_typed=1 options_unchanged=1 window_start=")+std::to_string(events->common.window_start)+" window_end="+std::to_string(events->common.window_end)+"\n";
    Check(text==expected&&std::count(text.begin(),text.end(),'\n')==1,"one canonical exact FILETIME summary");events->common.process.expected_exit=false;Check(ev::EventObservationSummary(*events).find("complete=0")!=std::string::npos,"canonical complete requires supervised delivery");
    std::cout<<"TCP tuple evidence fabricated checks="<<checks<<" PASS\n";
}
