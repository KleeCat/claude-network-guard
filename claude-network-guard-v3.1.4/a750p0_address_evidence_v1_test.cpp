// Constructed evidence only: no processes, sockets, network, Guest or WFP APIs.
#include "a750p0_address_evidence_v1.hpp"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
namespace ev=cng::p0::address_evidence_v1;
namespace ex=cng::p0::address_experiment_v1;
namespace p=cng::p0::address_probe_v1;
namespace l=cng::p0::address_listener_v1;
namespace d=cng::p0::diagnostic;
namespace {
unsigned checks=0;
const std::string nonce(32,'a');
void Check(bool value,const char* text){++checks;if(!value){std::cerr<<"FAIL "<<checks<<" "<<text<<'\n';std::exit(1);}}
cng::p0::ProcessEvidence Delivered(){cng::p0::ProcessEvidence r;r.attempted=r.payload_stable=r.completed=r.worker_stopped=r.job_empty=r.expected_exit=true;r.worker_exit=r.supervisor_exit=0;return r;}
void Add(p::Packet& r,p::Stage stage,std::int32_t returned=0,std::uint32_t error=0){r.calls[r.count++]={stage,returned,error,1};++r.elapsed_ms;}
p::Packet Packet(std::uint32_t invocation,bool block) {
    const auto& planned=ex::kPlan[invocation];p::Packet r;r.identity=planned.identity;r.destination=planned.destination;r.invocation=invocation;r.run_nonce=nonce;
    r.socket_raw=100;r.before={4,50000+invocation,{{127,0,0,1}}};r.after=r.before;
    for(auto stage:{p::Stage::Startup,p::Stage::Socket,p::Stage::Nonblocking,p::Stage::Bind,p::Stage::PreLocal})Add(r,stage);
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
            Store(raw,Packet(invocation,invocation==5));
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
    r.accepted_socket_raw=500+invocation;r.peer_bytes=r.local_bytes=16;r.peer_parsed=r.local_parsed=true;
    r.local=l::Destination(r.endpoint);r.peer={4,50000+invocation,{{127,0,0,1}}};
    r.started_filetime=raw.started_utc+200000;r.finished_filetime=raw.started_utc+500000;
    r.started_ms=1000+static_cast<std::uint64_t>(invocation)*1000;r.finished_ms=r.started_ms+30;
    r.received_bytes=r.sent_bytes=50;r.request_matches=r.ack_attempted=true;
    const auto text=l::Request(nonce,invocation);std::memcpy(r.request.data(),text.data(),text.size());
    r.calls[0]={l::Stage::LocalName,0,0,0};r.calls[1]={l::Stage::WaitReceive,1,0,0};r.calls[2]={l::Stage::Receive,50,0,0};
    r.calls[3]={l::Stage::WaitSend,1,0,0};r.calls[4]={l::Stage::Send,50,0,0};r.calls[5]={l::Stage::SocketClose,0,0,0};r.call_count=6;return r;
}
std::unique_ptr<l::Snapshot> Snapshot(const ex::Report& report) {
    auto s=std::make_unique<l::Snapshot>();const auto held=Delivery();s->parent_pid=held.parent_pid;s->listener_pid=held.listener_pid;
    s->parent_created=held.parent_created;s->listener_created=held.listener_created;s->producer_started=s->sealed=s->ready_owners_verified=true;
    std::memcpy(s->run_nonce.data(),nonce.data(),32);s->started_filetime=1000;s->finished_filetime=130000000;
    for(std::uint32_t invocation=0;invocation<12;++invocation)if(invocation!=5) {
        s->records[s->count]=Exchange(invocation,s->count,report.phases[invocation/4].records[invocation%4]);++s->count;
    }
    s->accept_attempts=s->count;return s;
}
std::unique_ptr<d::DetailedEventObservation> Events(const ex::Report& report) {
    auto r=std::make_unique<d::DetailedEventObservation>();auto& c=r->common;c.process=Delivered();
    for(auto* status:{&c.engine_open,&c.app_id_query,&c.collection_query,&c.keyword_query,&c.layer_v4_query,&c.layer_v6_query,
        &c.enum_create,&c.enumeration,&c.collection_after_query,&c.keyword_after_query,&c.enum_destroy,&c.engine_close})*status={true,0};
    c.engine_returned=c.enum_returned=c.options_typed=c.options_unchanged=c.exhausted=true;c.collection_enabled=1;c.layer_v4=48;c.layer_v6=50;
    c.target_app_id.size=4;c.target_app_id.bytes[0]='A';c.window_start=report.phases[1].records[0].started_utc;c.window_end=report.phases[1].records[3].finished_utc;
    c.count=1;auto& e=c.records[0];e.kind=cng::p0::EventKind::ClassifyDrop;e.raw_type=3;e.raw_flags=1407;e.fields=cng::p0::kRequiredEventFields;
    e.direction=0x3901;e.timestamp=report.phases[1].records[1].started_utc+300000;e.filter_id=101;e.layer_id=48;e.remote_port=7898;
    e.ip_version=4;e.protocol=6;e.loopback=true;e.remote_v4=0x7F000002u;e.app_id=c.target_app_id;
    auto& local=r->local[0];local.index=0;local.raw_flags=e.raw_flags;local.copied=local.address_present=local.port_present=true;
    local.local_v4=0x7F000001u;local.local_port=50005;return r;
}
void NoClaims(const ev::ListenerCorrelation& r){Check(!r.no_receive_proves_block&&!r.process_identity_proved&&!r.hard_deadline_proved&&!r.production_authorized,"listener has no unsupported claims");}
void NoClaims(const ev::DropCorrelation& r){Check(!r.process_identity_proved&&!r.filter_attribution_proved&&!r.hard_deadline_proved&&!r.production_authorized,"event has no unsupported claims");}
}
int main() {
    auto report=Report();auto snapshot=Snapshot(*report);auto events=Events(*report);const auto held=Delivery();const auto pinned=events->common.target_app_id;
    Check(l::Complete(*snapshot),"complete listener fixture");Check(events->Complete(),"complete event fixture");
    auto joined=ev::CorrelateListener(*report,*snapshot,held,nonce);
    Check(joined.delivery_verified&&joined.collector_complete&&joined.probe_report_complete&&joined.all_positive_controls_matched,"eleven exact positive controls");
    for(std::size_t i=0;i<12;++i){Check(joined.cases[i].invocation==i,"invocation retained");Check(joined.cases[i].code==(i==5?ev::MatchCode::NotPositiveControl:ev::MatchCode::Matched),"case code");}
    NoClaims(joined);
    auto drop=ev::CorrelateAddressDrop(report->phases[1],*events,nonce,pinned);
    Check(drop.match.code==ev::MatchCode::Matched&&drop.match.matches==1&&drop.match.evidence_index==0,"unique exact address filter drop");
    Check(drop.probe_complete&&drop.event_observation_complete&&drop.app_id_binding_agrees&&!drop.event_scope_available,"known availability");NoClaims(drop);
    for(unsigned mutation=0;mutation<12;++mutation) {
        auto bad=held;
        switch(mutation){case 0:bad.parent_pid=0;break;case 1:bad.listener_pid=0;break;case 2:bad.parent_created=0;break;
            case 3:bad.listener_created=0;break;case 4:bad.held_identity_verified=false;break;case 5:bad.payload_stable=false;break;
            case 6:bad.process_stopped=false;break;case 7:bad.job_empty=false;break;case 8:bad.expected_exit=false;break;
            case 9:bad.error=5;break;case 10:bad.cleanup_error=5;break;case 11:bad.parent_pid=bad.listener_pid;break;}
        auto got=ev::CorrelateListener(*report,*snapshot,bad,nonce);Check(!got.delivery_verified&&!got.all_positive_controls_matched,"reject listener delivery");NoClaims(got);
    }
    for(unsigned mutation=0;mutation<15;++mutation) {
        auto bad=std::make_unique<l::Snapshot>(*snapshot);
        switch(mutation){case 0:bad->parent_pid++;break;case 1:bad->parent_created++;break;case 2:bad->listener_pid++;break;
            case 3:bad->listener_created++;break;case 4:bad->run_nonce[0]='b';break;case 5:bad->sealed=false;break;
            case 6:bad->producer_started=false;break;case 7:bad->ready_owners_verified=false;break;case 8:bad->overflow=true;break;
            case 9:bad->service_error=5;break;case 10:bad->socket_close_error=5;break;case 11:bad->winsock_cleanup_error=5;break;
            case 12:bad->count=17;break;case 13:bad->run_nonce[32]='x';break;case 14:bad->magic=0;break;}
        auto got=ev::CorrelateListener(*report,*bad,held,nonce);Check(!got.all_positive_controls_matched,"reject snapshot admission");NoClaims(got);
    }
    for(std::uint32_t invocation=0;invocation<12;++invocation)if(invocation!=5) {
        const auto index=invocation<5?invocation:invocation-1;
        for(unsigned mutation=0;mutation<8;++mutation) {
            auto bad=std::make_unique<l::Snapshot>(*snapshot);auto& row=bad->records[index];const auto& raw=report->phases[invocation/4].records[invocation%4];
            switch(mutation){case 0:row.peer.port++;break;case 1:row.peer.address[3]=2;break;
                case 2:row.endpoint^=1;row.local=l::Destination(row.endpoint);break;case 3:row.started_filetime=raw.started_utc-1;break;
                case 4:row.finished_filetime=raw.finished_utc+1;break;case 5:row.request[20]='b';break;
                case 6:row.sent_bytes=49;break;case 7:row.local.address[3]=3;break;}
            const auto got=ev::CorrelateListener(*report,*bad,held,nonce);
            Check(!got.all_positive_controls_matched&&got.cases[invocation].code!=ev::MatchCode::Matched,"exact positive tuple/time/request gates");NoClaims(got);
        }
    }
    {
        auto empty=std::make_unique<l::Snapshot>(*snapshot);empty->count=empty->accept_attempts=0;
        const auto got=ev::CorrelateListener(*report,*empty,held,nonce);
        Check(got.collector_complete&&!got.all_positive_controls_matched&&got.cases[0].code==ev::MatchCode::Missing,"complete empty collector means missing positives");
        Check(got.cases[5].code==ev::MatchCode::NotPositiveControl&&!got.no_receive_proves_block,"empty collector never proves block");
    }
    {
        auto duplicate=std::make_unique<l::Snapshot>(*snapshot);duplicate->records[11]=duplicate->records[10];duplicate->records[11].sequence=11;
        duplicate->count=duplicate->accept_attempts=12;const auto got=ev::CorrelateListener(*report,*duplicate,held,nonce);
        Check(!got.collector_complete&&!got.all_positive_controls_matched&&got.cases[11].code==ev::MatchCode::Ambiguous,"duplicate collector rejected as ambiguous");
        for(const auto& match:got.cases)Check(match.code!=ev::MatchCode::Matched,"invalid duplicate snapshot admits no match");
    }
    {
        auto unexpected=std::make_unique<l::Snapshot>(*snapshot);
        for(std::size_t i=11;i>5;--i){unexpected->records[i]=unexpected->records[i-1];unexpected->records[i].sequence=static_cast<std::uint32_t>(i);}
        unexpected->records[5]=Exchange(5,5,report->phases[1].records[1]);unexpected->count=unexpected->accept_attempts=12;
        const auto got=ev::CorrelateListener(*report,*unexpected,held,nonce);
        Check(got.collector_complete&&got.unexpected_block_invocation_seen&&!got.all_positive_controls_matched,"unexpected block invocation invalidates collective agreement");
        Check(got.cases[5].code==ev::MatchCode::NotPositiveControl&&!got.no_receive_proves_block,"blocked invocation never a listener verdict");
    }
    for(std::uint32_t invocation=0;invocation<12;++invocation)for(unsigned mutation=0;mutation<8;++mutation) {
        auto bad=std::make_unique<ex::Report>(*report);auto& raw=bad->phases[invocation/4].records[invocation%4];
        switch(mutation){case 0:raw.output_complete=false;break;case 1:raw.output_truncated=true;break;case 2:raw.output_partial=true;break;
            case 3:raw.process_timed_out=true;break;case 4:raw.primary_error=5;break;case 5:raw.cleanup_error=5;break;
            case 6:raw.primary_label[0]='x';break;case 7:raw.output_size=static_cast<std::uint32_t>(raw.output.size()+1);break;}
        const auto got=ev::CorrelateListener(*bad,*snapshot,held,nonce);Check(!got.probe_report_complete&&!got.all_positive_controls_matched,"raw capture gates");
    }
    for(unsigned mutation=0;mutation<11;++mutation) {
        auto bad=std::make_unique<ex::Report>(*report);
        switch(mutation){case 0:bad->phases[0].records[0].process_id=held.parent_pid;break;
            case 1:bad->phases[2].records[3].process_id=held.listener_pid;break;
            case 2:bad->phases[0].records[0].process_created=held.listener_created-1;break;
            case 3:bad->phases[1].records[0].started_utc=bad->phases[0].records[3].finished_utc-1;break;
            case 4:bad->phases[2].records[3].process_id=bad->phases[0].records[0].process_id;
                bad->phases[2].records[3].process_created=bad->phases[0].records[0].process_created;break;
            case 5:bad->phases[1].close_error=5;break;case 6:bad->phases[1].close_attempted=false;break;
            case 7:bad->phases[1].close_completed=false;break;case 8:bad->phases[0].process.job_empty=false;break;
            case 9:bad->phases[2].process_stopped=false;break;case 10:bad->phases[2].observations_complete=false;break;}
        const auto got=ev::CorrelateListener(*bad,*snapshot,held,nonce);
        Check(!got.probe_report_complete&&!got.all_positive_controls_matched,"global process and phase admission");
    }
    {
        auto missing=std::make_unique<l::Snapshot>(*snapshot);
        for(std::size_t i=0;i+1<missing->count;++i){missing->records[i]=missing->records[i+1];missing->records[i].sequence=static_cast<std::uint32_t>(i);}
        --missing->count;--missing->accept_attempts;const auto got=ev::CorrelateListener(*report,*missing,held,nonce);
        Check(got.collector_complete&&got.probe_report_complete&&!got.all_positive_controls_matched&&got.cases[0].code==ev::MatchCode::Missing,"one absent positive remains missing");
        Check(got.cases[1].code==ev::MatchCode::Matched,"other exact positive preserved");
    }
    for(std::size_t byte=0;byte<p::kWireBytes;++byte) {
        auto bad=std::make_unique<ex::Report>(*report);auto packet=Packet(0,false);packet.received[byte]^=1;Store(bad->phases[0].records[0],packet);
        const auto got=ev::CorrelateListener(*bad,*snapshot,held,nonce);
        Check(!got.all_positive_controls_matched&&got.cases[0].code==ev::MatchCode::Unavailable,"wrong ACK cannot borrow listener success");
    }
    for(unsigned mutation=0;mutation<31;++mutation) {
        auto bad=std::make_unique<d::DetailedEventObservation>(*events);auto& c=bad->common;auto& e=c.records[0];auto& local=bad->local[0];
        switch(mutation){case 0:c.process.attempted=false;break;case 1:c.process.payload_stable=false;break;case 2:c.process.job_empty=false;break;
            case 3:c.process.cleanup_error=5;break;case 4:c.exhausted=false;break;case 5:c.truncated=true;break;case 6:c.timed_out=true;break;
            case 7:c.options_unchanged=false;break;case 8:c.window_start++;break;case 9:c.window_end--;break;
            case 10:e.kind=cng::p0::EventKind::ClassifyAllow;break;case 11:e.fields&=~cng::p0::EventFieldAppId;break;
            case 12:e.timestamp=report->phases[1].records[1].started_utc-1;break;case 13:e.timestamp=report->phases[1].records[1].finished_utc+1;break;
            case 14:e.filter_id=102;break;case 15:e.layer_id=50;break;case 16:e.direction=0x3900;break;case 17:e.loopback=false;break;
            case 18:e.app_id.bytes[0]='B';break;case 19:e.ip_version=6;break;case 20:e.protocol=17;break;case 21:e.remote_v4=0x7F000001;break;
            case 22:e.remote_port=7899;break;case 23:local.address_present=false;e.raw_flags&=~d::kEventLocalAddressFlag;local.raw_flags=e.raw_flags;break;
            case 24:local.port_present=false;e.raw_flags&=~d::kEventLocalPortFlag;local.raw_flags=e.raw_flags;break;
            case 25:local.local_v4=0;break;case 26:local.local_port=0;break;case 27:local.local_port++;break;
            case 28:local.scope_present=true;local.scope_id=1;e.raw_flags|=d::kEventScopeFlag;local.raw_flags=e.raw_flags;break;
            case 29:local.index=1;break;case 30:c.target_app_id.bytes[0]='B';break;}
        const auto got=ev::CorrelateAddressDrop(report->phases[1],*bad,nonce,pinned);Check(got.match.code!=ev::MatchCode::Matched,"exact drop metadata gates");NoClaims(got);
    }
    for(unsigned mutation=0;mutation<12;++mutation) {
        auto bad=std::make_unique<ex::PhaseExecution>(report->phases[1]);
        switch(mutation){case 0:bad->phase=ex::Phase::Baseline;break;case 1:bad->count=3;break;case 2:bad->process.expected_exit=false;break;
            case 3:bad->filter_ids[0]=0;break;case 4:bad->filter_ids[1]=bad->filter_ids[0];break;case 5:bad->close_attempted=false;break;
            case 6:bad->close_completed=false;break;case 7:bad->close_error=5;break;case 8:bad->records[0].primary_error=5;break;
            case 9:bad->records[1].process_id=0;break;case 10:bad->records[1].process_created=0;break;
            case 11:bad->records[1].started_utc=bad->records[0].started_utc;break;}
        const auto got=ev::CorrelateAddressDrop(*bad,*events,nonce,pinned);Check(got.match.code==ev::MatchCode::Unavailable,"active admission gates");NoClaims(got);
    }
    {
        auto duplicate=std::make_unique<d::DetailedEventObservation>(*events);duplicate->common.count=2;duplicate->common.records[1]=duplicate->common.records[0];
        duplicate->local[1]=duplicate->local[0];duplicate->local[1].index=1;
        const auto got=ev::CorrelateAddressDrop(report->phases[1],*duplicate,nonce,pinned);
        Check(got.match.code==ev::MatchCode::Ambiguous&&got.match.matches==2&&got.match.evidence_index==0xFFFFFFFFu&&!got.event_scope_available,"duplicate drop ambiguous");NoClaims(got);
        duplicate->common.count=0;const auto missing=ev::CorrelateAddressDrop(report->phases[1],*duplicate,nonce,pinned);
        Check(missing.event_observation_complete&&missing.match.code==ev::MatchCode::Missing,"complete no matching event");
    }
    {
        auto maximum=std::make_unique<d::DetailedEventObservation>(*events);maximum->common.count=64;
        for(std::size_t i=1;i<64;++i){maximum->common.records[i]=maximum->common.records[0];maximum->local[i]=maximum->local[0];maximum->local[i].index=static_cast<std::uint32_t>(i);}
        const auto got=ev::CorrelateAddressDrop(report->phases[1],*maximum,nonce,pinned);
        Check(got.match.code==ev::MatchCode::Ambiguous&&got.match.matches==64,"maximum complete duplicates remain ambiguous");
        maximum->common.count=65;Check(ev::CorrelateAddressDrop(report->phases[1],*maximum,nonce,pinned).match.code==ev::MatchCode::Unavailable,"over-capacity events unavailable");
    }
    {
        auto wrong=pinned;wrong.bytes[0]='B';Check(ev::CorrelateAddressDrop(report->phases[1],*events,nonce,wrong).match.code==ev::MatchCode::Unavailable,"external pin differs");
        wrong.size=0;Check(ev::CorrelateAddressDrop(report->phases[1],*events,nonce,wrong).match.code==ev::MatchCode::Unavailable,"external pin absent");
        auto bad=std::make_unique<ex::PhaseExecution>(report->phases[1]);auto packet=Packet(5,true);packet.calls[5].wsa_error=10060;Store(bad->records[1],packet);
        Check(ev::CorrelateAddressDrop(*bad,*events,nonce,pinned).match.code==ev::MatchCode::Unavailable,"timeout never becomes address block");
        packet=Packet(5,false);Store(bad->records[1],packet);Check(ev::CorrelateAddressDrop(*bad,*events,nonce,pinned).match.code==ev::MatchCode::Unavailable,"successful probe not blocked");
    }
    {
        auto scoped=std::make_unique<d::DetailedEventObservation>(*events);scoped->common.records[0].raw_flags|=d::kEventScopeFlag;
        scoped->local[0].raw_flags=scoped->common.records[0].raw_flags;scoped->local[0].scope_present=true;
        auto got=ev::CorrelateAddressDrop(report->phases[1],*scoped,nonce,pinned);Check(got.match.code==ev::MatchCode::Matched&&got.event_scope_available,"explicit zero scope availability retained");
        Check(ev::CorrelateListener(*report,*snapshot,held,"bad").cases[0].code==ev::MatchCode::Unavailable,"bad listener nonce");
        Check(ev::CorrelateAddressDrop(report->phases[1],*events,"bad",pinned).match.code==ev::MatchCode::Unavailable,"bad event nonce");
    }
    std::cout<<"address evidence fabricated checks="<<checks<<" PASS\n";
}
