// Constructed snapshots and injected clocks only; no Windows or socket calls.
#include "a750p0_address_drain_v1.hpp"
#include <functional>
#include <iostream>
#include <stdexcept>
#include <vector>
namespace drain=cng::p0::address_drain_v1;
namespace endpoint=cng::p0::address_listener_v1;
namespace {
std::size_t checks=0;
void CheckAt(bool value,int line){++checks;if(!value)throw std::runtime_error("address drain regression at line "+std::to_string(line));}
#define Check(value) CheckAt((value),__LINE__)
constexpr std::uint64_t epoch=1000000000ULL;
drain::Clock At(std::uint64_t ms){return {ms,epoch+ms*drain::kFiletimePerMs};}
drain::StopEvidence Stopped(){
    drain::StopEvidence out;out.listener_pid=42;out.listener_created=epoch;out.attempted=true;
    out.process_stopped=true;out.job_empty=true;out.exit_code=0;out.identity_verified=true;
    out.evidence_captured=true;out.evidence_complete=true;return out;
}
endpoint::EndpointRow Row(std::uint32_t destination=0,std::uint32_t state=11,std::uint32_t owner=0){
    endpoint::EndpointRow out;out.local=endpoint::Destination(destination);out.remote.family=4;
    out.remote.address={{127,0,0,1}};out.remote.port=49000;out.state=state;out.owner_pid=owner;
    if(state==2){out.remote.address={};out.remote.port=0;}return out;
}
void Rows(endpoint::EndpointSnapshot& out,const std::vector<endpoint::EndpointRow>& rows){
    out.count=static_cast<std::uint32_t>(rows.size());out.wildcard=false;out.rows={};
    out.table.reported=out.table.scanned=out.table.matched=out.count;
    out.table.capacity=out.table.returned=4+24*out.count;
    for(std::size_t i=0;i<rows.size()&&i<out.rows.size();++i){out.rows[i]=rows[i];out.wildcard=out.wildcard||rows[i].local.address==std::array<std::uint8_t,4>{};}
}
drain::Observation Observation(std::uint64_t start=100,std::uint64_t finish=101,bool empty=false){
    drain::Observation out;out.listener_pid=42;out.listener_created=epoch;out.started_utc=At(start).utc;
    out.finished_utc=At(finish).utc;out.payload_present=true;out.process={true,true,true,true,true,true,0,0,0,0,0,0,0};
    auto& snapshot=out.snapshot;snapshot.expected_pid=42;snapshot.started_ms=start;snapshot.finished_ms=finish;snapshot.all_states=true;
    snapshot.table.attempted=true;snapshot.table.calls=2;snapshot.table.size_error=122;
    Rows(snapshot,empty?std::vector<endpoint::EndpointRow>{}:std::vector<endpoint::EndpointRow>{Row()});return out;
}
struct Fake {
    drain::Clock current=At(102);
    std::vector<drain::Observation> answers;
    std::uint32_t observes=0,waits=0,wait_ms=drain::kIntervalMs,duration_ms=1;
    std::uint64_t wait_utc_ticks=0,duration_utc_ticks=0;
    int fault=0;
    drain::Clock Now()const noexcept{return current;}
    void Wait(std::uint32_t)noexcept{
        ++waits;if(fault==1){--current.ms;return;}if(fault==2){--current.utc;return;}
        current.ms+=wait_ms;current.utc+=wait_utc_ticks?wait_utc_ticks:static_cast<std::uint64_t>(wait_ms)*drain::kFiletimePerMs;
    }
    drain::Observation Observe()noexcept{
        const auto before=current;++observes;
        auto out=answers.empty()?Observation(current.ms,current.ms+duration_ms):answers[(observes-1)%answers.size()];
        if(!answers.empty()){
            const auto elapsed=out.snapshot.finished_ms-out.snapshot.started_ms;
            const auto utc_elapsed=out.finished_utc-out.started_utc;
            out.snapshot.started_ms=current.ms;out.snapshot.finished_ms=current.ms+elapsed;
            out.started_utc=current.utc;out.finished_utc=current.utc+utc_elapsed;
        }
        current.ms+=duration_ms;current.utc+=duration_utc_ticks?duration_utc_ticks:static_cast<std::uint64_t>(duration_ms)*drain::kFiletimePerMs;
        if(fault==3)--current.ms;
        if(fault==4)out.snapshot.started_ms=before.ms-1;
        if(fault==5)out.finished_utc=current.utc+1;
        if(fault==6)out.started_utc=out.finished_utc+1;
        if(fault==7){current.ms+=200000;current.utc+=200000*drain::kFiletimePerMs;}
        if(fault==8)out.started_utc=before.utc-1;
        if(fault==9)out.snapshot.finished_ms=current.ms+1;
        return out;
    }
};
void NoPass(const drain::Report& report,drain::StopCode expected,std::uint32_t count=1){
    Check(!report.observed_empty);Check(report.code==expected);Check(report.count==count);
    Check(!report.process_identity_proved&&!report.hard_deadline_proved&&!report.production_authorized);
}
}
int main(){
    const auto initial=Observation();Check(endpoint::EndpointComplete(initial.snapshot));
    Check(!endpoint::Released(initial.snapshot));Check(drain::OnlyTimeWait(initial.snapshot));
    {
        Fake fake;fake.answers={Observation(100,101,true)};const auto r=drain::Run(fake,Stopped(),initial);
        Check(r->observed_empty&&r->history_complete&&!r->initial_released&&r->count==2);
        Check(r->attempted&&fake.observes==1&&fake.waits==1);
        Check(r->samples[0].initial&&!r->samples[0].parent_before.ms&&!r->samples[0].parent_before.utc);
        Check(r->samples[0].observation.snapshot.count==1&&!endpoint::Released(r->samples[0].observation.snapshot));
        Check(r->samples[1].parent_before.ms==5102&&r->samples[1].parent_after.ms==5103);
        Check(endpoint::Released(r->samples[1].observation.snapshot));
        Check(!r->process_identity_proved&&!r->hard_deadline_proved&&!r->production_authorized);
    }
    {
        Fake fake;const auto r=drain::Run(fake,Stopped(),Observation(100,101,true));
        Check(r->observed_empty&&r->history_complete&&r->initial_released&&r->count==1);
        Check(!fake.observes&&!fake.waits);
    }
    // Exact two destinations remain relevant with any TIME_WAIT owner PID.
    for(const auto owner:{0u,42u,900u}){
        auto both=initial;Rows(both.snapshot,{Row(0,11,owner),Row(1,11,owner)});
        Check(endpoint::EndpointComplete(both.snapshot)&&drain::OnlyTimeWait(both.snapshot));
        Fake fake;fake.answers={Observation(100,101,true)};const auto r=drain::Run(fake,Stopped(),both);
        Check(r->observed_empty&&!r->initial_released&&r->samples[0].observation.snapshot.count==2);
    }
    {
        auto full=initial;std::vector<endpoint::EndpointRow> rows;
        for(std::uint32_t i=0;i<endpoint::kEndpointCapacity;++i)rows.push_back(Row(i%2,11,i));
        Rows(full.snapshot,rows);Check(endpoint::EndpointComplete(full.snapshot)&&drain::OnlyTimeWait(full.snapshot));
        Fake fake;fake.answers={Observation(100,101,true)};const auto r=drain::Run(fake,Stopped(),full);
        Check(r->observed_empty&&r->samples[0].observation.snapshot.count==endpoint::kEndpointCapacity);
    }
    for(unsigned fault=0;fault<23;++fault){
        auto stop=Stopped();switch(fault){
        case 0:stop.listener_pid=0;break;case 1:stop.listener_created=0;break;case 2:stop.attempted=false;break;
        case 3:stop.no_child_created=true;break;case 4:stop.process_stopped=false;break;case 5:stop.job_empty=false;break;
        case 6:stop.forced_termination=true;break;case 7:stop.exit_code=1;break;case 8:stop.identity_verified=false;break;
        case 9:stop.evidence_captured=false;break;case 10:stop.evidence_complete=false;break;case 11:stop.signal_error=1;break;
        case 12:stop.terminate_error=1;break;case 13:stop.wait_error=1;break;case 14:stop.job_error=1;break;
        case 15:stop.close_error=1;break;case 16:stop.service_error=1;break;case 17:stop.socket_close_error=1;break;
        case 18:stop.winsock_cleanup_error=1;break;case 19:stop.endpoint_query_error=1;break;case 20:stop.evidence_error=1;break;
        case 21:stop.exit_code=0xffffffffu;break;case 22:stop.listener_pid=43;break;}
        Fake fake;const auto r=drain::Run(fake,stop,initial);
        NoPass(*r,fault==22?drain::StopCode::ObservationIncomplete:drain::StopCode::StopUnverified);
        Check(!fake.waits&&!fake.observes);Check(r->attempted==(fault==22));
        const auto empty=drain::Run(fake,stop,Observation(100,101,true));
        Check(!empty->observed_empty&&!empty->initial_released);
    }
    const std::vector<std::function<void(drain::Observation&)>> faults{
        [](auto& r){r.payload_present=false;},[](auto& r){r.listener_pid=43;},[](auto& r){++r.listener_created;},
        [](auto& r){++r.snapshot.expected_pid;},[](auto& r){r.started_utc=0;},[](auto& r){r.finished_utc=r.started_utc-1;},
        [](auto& r){r.snapshot.started_ms=0;},[](auto& r){r.snapshot.finished_ms=99;},
        [](auto& r){r.process.attempted=false;},[](auto& r){r.process.payload_stable=false;},[](auto& r){r.process.completed=false;},
        [](auto& r){r.process.worker_stopped=false;},[](auto& r){r.process.job_empty=false;},[](auto& r){r.process.expected_exit=false;},
        [](auto& r){r.process.error=1;},[](auto& r){r.process.worker_error=1;},[](auto& r){r.process.supervisor_error=1;},
        [](auto& r){r.process.cleanup_error=1;},[](auto& r){r.snapshot.table.error=5;},[](auto& r){r.started_utc=epoch-1;},
        [](auto& r){r.snapshot.all_states=false;},[](auto& r){r.snapshot.truncated=true;},[](auto& r){r.snapshot.table.matched=0;},
        [](auto& r){r.snapshot.table.reported=2;},[](auto& r){r.snapshot.table.scanned=2;},[](auto& r){r.snapshot.table.calls=1;},
        [](auto& r){r.snapshot.table.shape_error=1;},[](auto& r){r.snapshot.table.size_error=0;},[](auto& r){r.snapshot.rows[0].state=0;},
        [](auto& r){r.snapshot.rows[0].local.family=6;},[](auto& r){r.snapshot.rows[0].remote.family=6;},
        [](auto& r){r.snapshot.rows[0].local.port=7899;},[](auto& r){r.snapshot.wildcard=true;},
        [](auto& r){r.snapshot.rows[0].local.address={{127,0,0,3}};}
    };
    for(std::size_t i=0;i<faults.size();++i){
        auto bad=initial;faults[i](bad);Fake fake;const auto r=drain::Run(fake,Stopped(),bad);
        NoPass(*r,drain::StopCode::ObservationIncomplete);Check(!r->history_complete&&!fake.waits&&!fake.observes);
        if(i!=4&&i!=5&&i!=6&&i!=7&&i!=19){
            fake.answers={bad};const auto later=drain::Run(fake,Stopped(),initial);
            NoPass(*later,drain::StopCode::ObservationIncomplete,2);Check(!later->history_complete&&fake.observes==1);
        }
    }
    for(std::uint32_t state=1;state<=12;++state)if(state!=11){
        for(std::uint32_t destination=0;destination<2;++destination){
            auto bad=initial;Rows(bad.snapshot,{Row(destination,state)});
            Check(endpoint::EndpointComplete(bad.snapshot)&&!drain::OnlyTimeWait(bad.snapshot));
            Fake fake;fake.answers={bad};const auto r=drain::Run(fake,Stopped(),initial);
            NoPass(*r,drain::StopCode::UnexpectedResidual,2);Check(r->history_complete);
            Fake direct;direct.answers={Observation(100,101,true)};const auto early=drain::Run(direct,Stopped(),bad);
            NoPass(*early,drain::StopCode::UnexpectedResidual);Check(!direct.observes&&!direct.waits);
        }
    }
    // Wildcard conflicts stop even when every row is otherwise TIME_WAIT.
    {
        auto bad=initial;bad.snapshot.rows[0].local.address={};bad.snapshot.wildcard=true;
        Check(endpoint::EndpointComplete(bad.snapshot)&&!drain::OnlyTimeWait(bad.snapshot));
        Fake fake;fake.answers={Observation(100,101,true)};const auto r=drain::Run(fake,Stopped(),bad);
        NoPass(*r,drain::StopCode::UnexpectedResidual);Check(!fake.observes&&!fake.waits);
    }
    {
        Fake fake;const auto r=drain::Run(fake,Stopped(),initial);
        NoPass(*r,drain::StopCode::TimeBudget,29);Check(r->history_complete&&fake.observes==28&&fake.waits==28);
        Check(r->finished_ms-r->origin_ms<drain::kMaximumDurationMs&&r->samples[28].observation.snapshot.count==1);
    }
    for(int fault=1;fault<=9;++fault){
        Fake fake;fake.fault=fault;fake.answers={Observation(100,101,true)};
        const auto r=drain::Run(fake,Stopped(),initial);
        NoPass(*r,fault==6?drain::StopCode::ObservationIncomplete:drain::StopCode::ClockUnverified,fault<=2?1u:2u);
        Check(!r->history_complete);
    }
    {
        Fake fake;fake.wait_ms=drain::kIntervalMs-1;const auto r=drain::Run(fake,Stopped(),initial);
        NoPass(*r,drain::StopCode::WaitUnverified);Check(!fake.observes);
    }
    {
        Fake fake;fake.wait_utc_ticks=(drain::kIntervalMs-1)*drain::kFiletimePerMs;
        const auto r=drain::Run(fake,Stopped(),initial);NoPass(*r,drain::StopCode::WaitUnverified);Check(!fake.observes);
    }
    for(const bool utc:{false,true}){
        Fake fake;fake.answers={Observation(100,101,true)};
        if(utc)fake.duration_utc_ticks=(drain::kObservationBudgetMs+1)*drain::kFiletimePerMs;
        else fake.duration_ms=drain::kObservationBudgetMs+1;
        const auto r=drain::Run(fake,Stopped(),initial);NoPass(*r,drain::StopCode::ObservationBudget,2);
    }
    for(const bool utc:{false,true}){
        auto long_initial=initial;
        if(utc)long_initial.finished_utc=long_initial.started_utc+(drain::kObservationBudgetMs+1)*drain::kFiletimePerMs;
        else long_initial.snapshot.finished_ms=long_initial.snapshot.started_ms+drain::kObservationBudgetMs+1;
        Fake fake;fake.current=At(100+drain::kObservationBudgetMs+2);
        const auto r=drain::Run(fake,Stopped(),long_initial);NoPass(*r,drain::StopCode::ObservationBudget);Check(!fake.observes);
    }
    for(const bool utc:{false,true}){
        Fake fake;
        if(utc)fake.current.utc=initial.started_utc+(drain::kMaximumDurationMs-10000)*drain::kFiletimePerMs;
        else fake.current=At(initial.snapshot.started_ms+drain::kMaximumDurationMs-10000);
        const auto r=drain::Run(fake,Stopped(),initial);NoPass(*r,drain::StopCode::TimeBudget);Check(!fake.waits&&!fake.observes);
    }
    {
        Fake fake;fake.wait_ms=145000;fake.answers={Observation(100,101,true)};
        const auto r=drain::Run(fake,Stopped(),initial);NoPass(*r,drain::StopCode::TimeBudget);Check(fake.waits==1&&!fake.observes);
    }
    for(const bool utc:{false,true}){
        Fake fake;fake.answers={Observation(100,101,true)};
        if(utc)fake.wait_utc_ticks=150000*drain::kFiletimePerMs;else fake.wait_ms=150000;
        const auto r=drain::Run(fake,Stopped(),initial);NoPass(*r,drain::StopCode::ClockUnverified);Check(!fake.observes);
    }
    {
        Fake fake;fake.current.utc=initial.finished_utc-1;const auto r=drain::Run(fake,Stopped(),initial);
        NoPass(*r,drain::StopCode::ClockUnverified);Check(!fake.waits);
    }
    {
        Fake fake;fake.fault=7;fake.answers={Observation(100,101,true)};const auto r=drain::Run(fake,Stopped(),initial);
        NoPass(*r,drain::StopCode::ClockUnverified,2);Check(endpoint::Released(r->samples[1].observation.snapshot));
    }
    {
        Fake fake;fake.current=At(100+drain::kMaximumDurationMs-drain::kIntervalMs-drain::kObservationBudgetMs);
        fake.duration_ms=drain::kObservationBudgetMs;fake.answers={Observation(100,6100,true)};
        const auto r=drain::Run(fake,Stopped(),initial);Check(r->observed_empty&&r->count==2&&!r->initial_released);
        Check(r->finished_ms-r->origin_ms==drain::kMaximumDurationMs);
        Check(r->finished_utc-r->origin_utc==drain::kMaximumDurationMs*drain::kFiletimePerMs);
    }
    std::cout<<"address endpoint drain constructed checks="<<checks<<" PASS\n";
}
