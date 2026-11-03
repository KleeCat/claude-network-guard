#include "a750p0_event_attribution.hpp"
#include <iostream>
#include <stdexcept>
using namespace cng::p0;
struct Probe {
    std::uint32_t invocation=0,process_id=0,exit_code=1;
    std::uint64_t process_created=0,started_utc=0,finished_utc=0;
};
struct Trace {
    Phase phase=Phase::Active;bool completed=true;std::uint32_t count=10;
    std::array<std::uint64_t,4> filter_ids{101,102,103,104};std::array<Probe,10> records{};
};
Trace Active() {
    Trace t;
    for(std::size_t i=0;i<10;++i) t.records[i]={static_cast<std::uint32_t>(10+i),
        static_cast<std::uint32_t>(1000+i),1,90,100+i*10,105+i*10};
    return t;
}
EventObservation Existing(const Trace& t) {
    EventObservation r;
    for(auto* s:{&r.engine_open,&r.app_id_query,&r.collection_query,&r.keyword_query,
                &r.layer_v4_query,&r.layer_v6_query,&r.enum_create,&r.enumeration,
                &r.collection_after_query,&r.keyword_after_query,&r.enum_destroy,&r.engine_close}) *s={true,0};
    r.engine_returned=r.enum_returned=r.options_typed=r.options_unchanged=r.exhausted=true;
    r.collection_enabled=1;r.layer_v4=44;r.layer_v6=45;
    const auto window=ActiveEventWindow(t);r.window_start=window.start;r.window_end=window.end;
    r.target_app_id.size=4;r.target_app_id.bytes[0]=1;r.target_app_id.bytes[2]=2;
    r.count=4;
    for(std::size_t i=0;i<4;++i) {
        const auto endpoint=i+1;
        auto& e=r.records[i];e.kind=EventKind::ClassifyDrop;e.raw_type=3;e.raw_flags=0x1FF;
        e.fields=kRequiredEventFields;e.direction=0x3901;e.loopback=true;
        e.timestamp=t.records[endpoint*2].started_utc+1;
        e.filter_id=t.filter_ids[endpoint==1?1:endpoint==2?2:3];
        e.layer_id=endpoint<3?r.layer_v4:r.layer_v6;e.remote_port=endpoint==1?7899:7898;
        e.ip_version=endpoint<3?4:6;e.protocol=kEndpoints[endpoint].tcp?6:17;
        e.remote_v4=0x7F000001;e.remote_v6[15]=1;e.app_id=r.target_app_id;
    }
    return r;
}
void Check(bool yes){if(!yes)throw std::runtime_error("event attribution regression");}
int main() {
    std::size_t tests=0;
    {const auto t=Active();const auto r=Existing(t);const auto c=CorrelateBlockedTargetDrops(t,r);
     Check(c.metadata_matched && !c.process_identity_proved && !c.complete_filter_coverage &&
           !c.production_authorized);++tests;}
    for(std::size_t i=0;i<4;++i) for(int fault=0;fault<18;++fault) {
        auto t=Active();auto r=Existing(t);auto& e=r.records[i];
        switch(fault) {
        case 0:e.fields&=~EventFieldAppId;break;
        case 1:e.fields&=~EventFieldIpVersion;break;
        case 2:e.fields&=~EventFieldProtocol;break;
        case 3:e.fields&=~EventFieldRemoteAddress;break;
        case 4:e.fields&=~EventFieldRemotePort;break;
        case 5:e.app_id.bytes[0]^=1;break;
        case 6:e.app_id.size=0;break;
        case 7:e.filter_id=999;break;
        case 8:e.layer_id=999;break;
        case 9:e.timestamp=t.records[(i+1)*2].started_utc-1;break;
        case 10:e.timestamp=t.records[(i+1)*2].finished_utc+1;break;
        case 11:e.remote_port=7900;break;
        case 12:e.protocol=1;break;
        case 13:e.ip_version=e.ip_version==4?6:4;e.remote_v4=0;e.remote_v6={};break;
        case 14:e.remote_v4=0x7F000002;e.remote_v6[15]=2;break;
        case 15:e.kind=EventKind::ClassifyAllow;break;
        case 16:e.direction=0x3900;break;
        case 17:e.loopback=false;break;
        }
        const auto c=CorrelateBlockedTargetDrops(t,r);
        Check(!c.metadata_matched && c.cases[i].code==EventMatchCode::Missing);++tests;
    }
    for(std::size_t i=0;i<4;++i) {
        auto t=Active();auto r=Existing(t);r.records[4]=r.records[i];r.count=5;
        const auto c=CorrelateBlockedTargetDrops(t,r);
        Check(!c.metadata_matched && c.cases[i].code==EventMatchCode::Ambiguous &&
              c.cases[i].matches==2 && c.cases[i].event_index==0xFFFFFFFFu);++tests;
    }
    for(std::size_t i=0;i<4;++i) {
        auto t=Active();auto r=Existing(t);t.records[(i+1)*2].exit_code=0;
        Check(!CorrelateBlockedTargetDrops(t,r).metadata_matched);++tests;
    }
    for(int fault=0;fault<21;++fault) {
        auto t=Active();auto r=Existing(t);
        switch(fault) {
        case 0:r.truncated=true;break;
        case 1:r.timed_out=true;break;
        case 2:r.malformed=true;break;
        case 3:r.exhausted=false;break;
        case 4:r.engine_close.error=5;break;
        case 5:r.enum_destroy.error=5;break;
        case 6:r.enumeration.error=5;break;
        case 7:r.collection_enabled=0;break;
        case 8:r.options_typed=false;break;
        case 9:r.options_unchanged=false;break;
        case 10:r.target_app_id.size=513;break;
        case 11:r.count=65;break;
        case 12:r.layer_v4=0;break;
        case 13:r.layer_v6=r.layer_v4;break;
        case 14:r.window_start=1;break;
        case 15:r.process.attempted=true;break;
        case 16:t.count=9;break;
        case 17:t.completed=false;break;
        case 18:t.phase=Phase::Baseline;break;
        case 19:t.filter_ids[1]=0;break;
        case 20:t.filter_ids[1]=t.filter_ids[2];break;
        }
        Check(!CorrelateBlockedTargetDrops(t,r).metadata_matched);++tests;
    }
    for(std::size_t i=0;i<10;++i) {
        auto t=Active();auto r=Existing(t);t.records[i].invocation=29;
        Check(!CorrelateBlockedTargetDrops(t,r).metadata_matched);++tests;
    }
    {auto t=Active();auto r=Existing(t);t.records[1].started_utc=t.records[0].finished_utc;
     Check(!CorrelateBlockedTargetDrops(t,r).metadata_matched);++tests;}
    {auto t=Active();auto r=Existing(t);r.count=0;
     const auto c=CorrelateBlockedTargetDrops(t,r);Check(!c.metadata_matched && c.cases[0].code==EventMatchCode::Missing);++tests;}
    {auto t=Active();auto r=Existing(t);r.records[4]=r.records[0];r.records[4].kind=EventKind::ClassifyAllow;r.count=5;
     Check(CorrelateBlockedTargetDrops(t,r).metadata_matched);++tests;}
    {auto t=Active();auto r=Existing(t);r.records[0].remote_v4=0x0100007Fu;
     Check(!CorrelateBlockedTargetDrops(t,r).metadata_matched);++tests;}
    {auto t=Active();auto r=Existing(t);r.records[0].remote_port=0xDB1Eu;
     Check(!CorrelateBlockedTargetDrops(t,r).metadata_matched);++tests;}
    std::cout<<"EVENT_ATTRIBUTION_SHARED_CORE_CASES="<<tests
             <<"\nREAL_WFP_EXECUTED=False\nPROCESS_IDENTITY_PROVED=False\n";
}
