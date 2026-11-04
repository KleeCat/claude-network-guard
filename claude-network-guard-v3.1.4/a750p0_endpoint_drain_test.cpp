// Constructed observations and injected clocks only; no OS or network access.
#include "a750p0_endpoint_drain.hpp"
#include <iostream>
#include <stdexcept>
#include <vector>
namespace drain=cng::p0::endpoint_drain;
namespace endpoint=cng::p0::endpoint_diag;
namespace {
std::size_t checks=0;
void CheckAt(bool value,int line) {++checks;if(!value)throw std::runtime_error("endpoint drain regression at line "+std::to_string(line));}
#define Check(value) CheckAt((value),__LINE__)
constexpr std::uint64_t epoch=1000000000ULL;
drain::Clock At(std::uint64_t ms) {return {ms,epoch+ms*drain::kFiletimePerMs};}
drain::StopEvidence Stopped() {
    drain::StopEvidence stop;stop.listener_pid=42;stop.listener_created=epoch;
    stop.attempted=true;stop.process_stopped=true;stop.job_empty=true;stop.exit_code=0;return stop;
}
drain::Observation Observation(std::uint64_t start=100,std::uint64_t end=101,bool empty=false) {
    drain::Observation out;out.listener_pid=42;out.listener_created=epoch;
    out.started_utc=At(start).utc;out.finished_utc=At(end).utc;out.payload_present=true;
    out.process={true,true,true,true,true,true,0,0,0,0,0,0,0};
    auto& snapshot=out.snapshot;snapshot.expected_pid=42;snapshot.started_ms=start;snapshot.finished_ms=end;
    for(auto& table:snapshot.tables) {
        table.attempted=true;table.query_calls=2;table.size_error=122;
        table.capacity_bytes=128;table.returned_bytes=128;
    }
    if(!empty) {
        endpoint::Row row;row.family=4;row.protocol=6;row.local=endpoint::kLoopback4;
        row.remote=endpoint::kLoopback4;row.local_port=7898;row.remote_port=49000;row.tcp_state=11;
        snapshot.tables[0].reported_rows=1;endpoint::ObserveRow(snapshot,endpoint::Table::Tcp4,row);
    }
    return out;
}
struct Fake {
    drain::Clock current=At(102);
    std::vector<drain::Observation> answers{};
    std::uint32_t observes=0,waits=0,wait_ms=drain::kIntervalMs,duration_ms=1;
    int fault=0;
    drain::Clock Now() const noexcept {return current;}
    void Wait(std::uint32_t) noexcept {
        ++waits;
        if(fault==1){--current.ms;return;}
        if(fault==2){--current.utc;return;}
        current.ms+=wait_ms;current.utc+=static_cast<std::uint64_t>(wait_ms)*drain::kFiletimePerMs;
    }
    drain::Observation Observe() noexcept {
        const auto start=current.ms;++observes;
        auto out=answers.empty()?Observation(start,start+duration_ms):answers[(observes-1)%answers.size()];
        if(!answers.empty()) {
            const auto old_start=out.snapshot.started_ms;
            const auto old_end=out.snapshot.finished_ms;
            out.snapshot.started_ms=start;out.snapshot.finished_ms=start+old_end-old_start;
            out.started_utc=current.utc;out.finished_utc=current.utc+(old_end-old_start)*drain::kFiletimePerMs;
        }
        current.ms+=duration_ms;current.utc+=static_cast<std::uint64_t>(duration_ms)*drain::kFiletimePerMs;
        if(fault==3)--current.ms;
        if(fault==4)out.snapshot.started_ms=start-1;
        if(fault==5)out.finished_utc=current.utc+1;
        if(fault==6)out.started_utc=out.finished_utc+1;
        if(fault==7){current.ms+=200000;current.utc+=200000*drain::kFiletimePerMs;}
        return out;
    }
};
void CheckNoPass(const drain::Report& report,drain::StopCode code,std::uint32_t count=1) {
    Check(!report.observed_empty);
    if(report.code!=code)throw std::runtime_error("stop code got="+std::to_string(static_cast<unsigned>(report.code))+" expected="+std::to_string(static_cast<unsigned>(code)));
    Check(report.code==code);Check(report.count==count);
}
}
int main() {
    const auto initial=Observation();Check(endpoint::Complete(initial.snapshot));
    Check(!endpoint::Released(initial.snapshot));Check(drain::OnlyTimeWait(initial.snapshot));
    {
        Fake fake;fake.answers={Observation(100,101,true)};
        const auto result=drain::Run(fake,Stopped(),initial);
        Check(result->observed_empty && result->history_complete && !result->initial_released);
        Check(result->count==2 && fake.observes==1 && fake.waits==1);
        Check(result->samples[0].initial && !result->samples[0].parent_before.ms);
        Check(result->samples[0].observation.snapshot.matched_rows==1);
        Check(endpoint::Released(result->samples[1].observation.snapshot));
        Check(result->samples[1].parent_before.ms==5102 && result->samples[1].parent_after.ms==5103);
    }
    {
        Fake fake;const auto result=drain::Run(fake,Stopped(),Observation(100,101,true));
        Check(result->observed_empty && result->initial_released && result->count==1);
        Check(fake.observes==0 && fake.waits==0);
    }
    // Every stop prerequisite is independently necessary; no observation starts.
    for(unsigned fault=0;fault<18;++fault) {
        auto stop=Stopped();
        switch(fault) {
        case 0:stop.listener_pid=0;break;case 1:stop.listener_created=0;break;
        case 2:stop.attempted=false;break;case 3:stop.no_child_created=true;break;
        case 4:stop.process_stopped=false;break;case 5:stop.job_empty=false;break;
        case 6:stop.forced_termination=true;break;case 7:stop.exit_code=1;break;
        case 8:stop.signal_error=1;break;case 9:stop.terminate_error=1;break;
        case 10:stop.wait_error=1;break;case 11:stop.job_error=1;break;
        case 12:stop.close_error=1;break;case 13:stop.service_error=1;break;
        case 14:stop.socket_close_error=1;break;case 15:stop.winsock_cleanup_error=1;break;
        case 16:stop.endpoint_query_error=1;break;case 17:stop.exit_code=0xFFFFFFFFu;break;
        }
        Fake fake;const auto result=drain::Run(fake,stop,initial);
        CheckNoPass(*result,drain::StopCode::StopUnverified);Check(!result->attempted && !fake.observes);
    }
    // Incomplete or wrong-identity captures are retained but stop immediately.
    for(unsigned fault=0;fault<20;++fault) {
        auto bad=initial;
        switch(fault) {
        case 0:bad.payload_present=false;break;case 1:bad.listener_pid=43;break;
        case 2:++bad.listener_created;break;case 3:++bad.snapshot.expected_pid;break;
        case 4:bad.started_utc=0;break;case 5:bad.finished_utc=bad.started_utc-1;break;
        case 6:bad.snapshot.started_ms=0;break;case 7:bad.snapshot.finished_ms=99;break;
        case 8:bad.process.attempted=false;break;case 9:bad.process.payload_stable=false;break;
        case 10:bad.process.completed=false;break;case 11:bad.process.worker_stopped=false;break;
        case 12:bad.process.job_empty=false;break;case 13:bad.process.expected_exit=false;break;
        case 14:bad.process.error=1;break;case 15:bad.process.worker_error=1;break;
        case 16:bad.process.supervisor_error=1;break;case 17:bad.process.cleanup_error=1;break;
        case 18:bad.snapshot.tables[2].error=5;break;case 19:bad.started_utc=epoch-1;break;
        }
        Fake fake;const auto result=drain::Run(fake,Stopped(),bad);
        CheckNoPass(*result,drain::StopCode::ObservationIncomplete);Check(!fake.observes);
        Check(!result->history_complete && result->attempted);
        fake.answers={bad};const auto later=drain::Run(fake,Stopped(),initial);
        // Clock mutations in the fake are restamped, all other faults survive.
        if(fault!=4 && fault!=5 && fault!=6 && fault!=7 && fault!=19) {
            CheckNoPass(*later,drain::StopCode::ObservationIncomplete,2);Check(fake.observes==1);
            Check(!later->history_complete);
        }
    }
    // Every other TCP state and UDP row stops without ignoring the residual.
    for(std::uint32_t state=1;state<=12;++state)if(state!=11) {
        auto bad=Observation();bad.snapshot.rows[0].value.tcp_state=state;
        // LISTEN must have a zero remote tuple; rebuild the coherent snapshot.
        auto row=bad.snapshot.rows[0].value;
        if(state==2){row.remote={};row.remote_port=0;}
        bad=Observation(100,101,true);bad.snapshot.tables[0].reported_rows=1;
        endpoint::ObserveRow(bad.snapshot,endpoint::Table::Tcp4,row);
        Check(endpoint::Complete(bad.snapshot));Check(!drain::OnlyTimeWait(bad.snapshot));
        Fake fake;fake.answers={bad};const auto result=drain::Run(fake,Stopped(),initial);
        CheckNoPass(*result,drain::StopCode::UnexpectedResidual,2);Check(result->history_complete);
    }
    for(const auto table:{endpoint::Table::Udp4,endpoint::Table::Udp6}) {
        auto bad=Observation(100,101,true);endpoint::Row row;
        row.family=endpoint::V6(table)?6u:4u;row.protocol=17;
        row.local=endpoint::V6(table)?endpoint::kLoopback6:endpoint::kLoopback4;row.local_port=7898;
        bad.snapshot.tables[static_cast<std::size_t>(table)].reported_rows=1;
        endpoint::ObserveRow(bad.snapshot,table,row);Check(endpoint::Complete(bad.snapshot));
        Fake fake;const auto result=drain::Run(fake,Stopped(),bad);
        CheckNoPass(*result,drain::StopCode::UnexpectedResidual);Check(!fake.observes);
    }
    {
        Fake fake;const auto result=drain::Run(fake,Stopped(),initial);
        CheckNoPass(*result,drain::StopCode::TimeBudget,29);Check(result->history_complete);
        Check(fake.observes==28 && fake.waits==28);
        Check(result->samples[28].observation.snapshot.matched_rows==1);
        Check(result->finished_ms-result->origin_ms<drain::kMaximumDurationMs);
    }
    for(int fault=1;fault<=6;++fault) {
        Fake fake;fake.fault=fault;fake.answers={Observation(100,101,true)};
        const auto result=drain::Run(fake,Stopped(),initial);
        const auto expected=fault==6?drain::StopCode::ObservationIncomplete:drain::StopCode::ClockUnverified;
        CheckNoPass(*result,expected,fault<=2?1u:2u);Check(!result->history_complete);
    }
    {
        Fake fake;fake.wait_ms=drain::kIntervalMs-1;
        const auto result=drain::Run(fake,Stopped(),initial);
        CheckNoPass(*result,drain::StopCode::WaitUnverified);Check(!fake.observes);
    }
    {
        Fake fake;fake.duration_ms=drain::kObservationBudgetMs+1;
        fake.answers={Observation(100,101,true)};
        const auto result=drain::Run(fake,Stopped(),initial);
        CheckNoPass(*result,drain::StopCode::ObservationBudget,2);
    }
    {
        Fake fake;fake.current=At(initial.snapshot.started_ms+drain::kMaximumDurationMs-10000);
        const auto result=drain::Run(fake,Stopped(),initial);
        CheckNoPass(*result,drain::StopCode::TimeBudget);Check(!fake.waits && !fake.observes);
    }
    {
        Fake fake;fake.wait_ms=145000;fake.answers={Observation(100,101,true)};
        const auto result=drain::Run(fake,Stopped(),initial);
        CheckNoPass(*result,drain::StopCode::TimeBudget);Check(fake.waits==1 && !fake.observes);
    }
    {
        Fake fake;fake.wait_ms=150000;fake.answers={Observation(100,101,true)};
        const auto result=drain::Run(fake,Stopped(),initial);
        CheckNoPass(*result,drain::StopCode::ClockUnverified);Check(!fake.observes);
    }
    {
        Fake fake;fake.current.utc=initial.finished_utc-1;
        const auto result=drain::Run(fake,Stopped(),initial);
        CheckNoPass(*result,drain::StopCode::ClockUnverified);Check(!fake.waits);
    }
    // UTC and monotonic budgets are both reserved before any further query.
    {
        Fake fake;fake.current.utc=initial.started_utc+(drain::kMaximumDurationMs-10000)*drain::kFiletimePerMs;
        const auto result=drain::Run(fake,Stopped(),initial);
        CheckNoPass(*result,drain::StopCode::TimeBudget);Check(!fake.waits && !fake.observes);
    }
    // An empty table delivered only after the bound is retained, never accepted.
    {
        Fake fake;fake.fault=7;fake.answers={Observation(100,101,true)};
        const auto result=drain::Run(fake,Stopped(),initial);
        CheckNoPass(*result,drain::StopCode::ClockUnverified,2);
        Check(endpoint::Released(result->samples[1].observation.snapshot));
    }
    // Exact-bound delivery is admissible only when all source times are inside it.
    {
        Fake fake;fake.current=At(100+drain::kMaximumDurationMs-drain::kIntervalMs-drain::kObservationBudgetMs);
        fake.duration_ms=drain::kObservationBudgetMs;fake.answers={Observation(100,6100,true)};
        const auto result=drain::Run(fake,Stopped(),initial);
        Check(result->observed_empty && result->count==2);
        Check(result->finished_ms-result->origin_ms==drain::kMaximumDurationMs);
        Check(result->finished_utc-result->origin_utc==drain::kMaximumDurationMs*drain::kFiletimePerMs);
    }
    // Initial failure is decisive; a scripted later empty response is not queried.
    for(const bool wildcard:{false,true}) {
        auto bad=Observation();auto row=bad.snapshot.rows[0].value;
        if(wildcard)row.local={};else row.tcp_state=5;
        bad=Observation(100,101,true);bad.snapshot.tables[0].reported_rows=1;
        endpoint::ObserveRow(bad.snapshot,endpoint::Table::Tcp4,row);
        Fake fake;fake.answers={Observation(100,101,true)};
        const auto result=drain::Run(fake,Stopped(),bad);
        CheckNoPass(*result,drain::StopCode::UnexpectedResidual);Check(!fake.observes && !fake.waits);
        Check(result->samples[0].observation.snapshot.rows[0].value.tcp_state==row.tcp_state);
    }
    std::cout<<"endpoint drain constructed checks="<<checks<<" PASS\n";
}
