// Fabricated records and backend only. No sockets, processes, VM or WFP APIs.
#include "a750p0_tcp_tuple_experiment_v1.hpp"
#include <cstdlib>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <vector>

namespace e=cng::p0::tcp_tuple_experiment_v1;
namespace p=cng::p0::tcp_tuple_probe_v1;
namespace {
unsigned checks=0;
const std::string kNonce(32,'a');
void Check(bool value,const char* label) {
    ++checks;if(!value){std::cerr<<"FAIL "<<label<<'\n';std::exit(1);}
}
cng::p0::ProcessEvidence Delivery() {
    cng::p0::ProcessEvidence value;
    value.attempted=value.payload_stable=value.completed=value.worker_stopped=true;
    value.job_empty=value.expected_exit=true;return value;
}
cng::p0::RecoveryReport Absent() {
    cng::p0::RecoveryReport value;value.process=Delivery();
    value.engine_open={true,0};value.engine_returned=true;
    value.snapshot_begin={true,0};value.snapshot_end={true,0};value.engine_close={true,0};
    for(std::size_t i=0;i<value.keys.size();++i) {
        const auto& key=cng::p0::kSixKeys[i];
        value.keys[i]={key.kind,key.suffix,cng::p0::ObjectState::Absent,{true,key.not_found},false};
    }
    return value;
}
void Call(p::Packet& value,p::Stage stage,int returned=0,unsigned error=0) {
    value.calls[value.count++]={stage,returned,error,1};++value.elapsed_ms;
}
p::Packet Packet(unsigned invocation,bool blocked=false) {
    const auto& planned=e::kPlan[invocation];
    p::Packet value;value.run_nonce=kNonce;value.invocation=invocation;
    value.identity=planned.identity;value.destination=planned.destination;
    value.socket_raw=128;value.before.family=planned.destination==p::Destination::Tcp4?4:6;value.before.port=51000+invocation;value.before.address=p::SourceAddress(planned.destination);value.after=value.before;
    Call(value,p::Stage::Startup);Call(value,p::Stage::Socket);Call(value,p::Stage::Nonblocking);
    if(planned.destination==p::Destination::Tcp6){value.ipv6_only_value=1;value.ipv6_only_bytes=4;Call(value,p::Stage::Ipv6Only);}
    Call(value,p::Stage::Bind);Call(value,p::Stage::PreLocal);
    if(blocked)Call(value,p::Stage::Connect,-1,10013);
    else {
        Call(value,p::Stage::Connect);Call(value,p::Stage::WaitSend,1);Call(value,p::Stage::Send,50);
        value.sent_bytes=50;Call(value,p::Stage::WaitReceive,1);Call(value,p::Stage::Receive,50);
        value.received=p::Ack(kNonce,invocation);
    }
    Call(value,p::Stage::PostLocal);Call(value,p::Stage::SocketClose);Call(value,p::Stage::WinsockCleanup);
    return value;
}
void Store(e::FixedRawProbeRecord& record,const p::Packet& packet) {
    std::string text;Check(p::Format(packet,text),"fixture Probe formats");
    Check(text.size()<=record.output.size(),"fixture within capture bound");
    record.output.fill(0);std::copy(text.begin(),text.end(),record.output.begin());
    record.output_size=static_cast<unsigned>(text.size());
    record.exit_code=static_cast<unsigned>(p::Assess(packet).ExitCode());
}
void InitializePhase(e::PhaseExecution& value,e::Phase phase) {
    value.phase=phase;value.process=Delivery();
    value.completed=value.observations_complete=value.process_stopped=value.job_empty=true;value.count=4;
    if(phase==e::Phase::Active) {
        value.close_attempted=value.close_completed=true;value.filter_ids={101,102,103,104};
    }
    const auto offset=static_cast<unsigned>(phase)*4;
    for(unsigned i=0;i<4;++i) {
        const auto invocation=offset+i;auto& record=value.records[i];record.invocation=invocation;
        record.process_id=1000+invocation;record.process_created=100000+invocation*100;
        record.started_utc=record.process_created+1;record.finished_utc=record.started_utc+50;
        record.output_complete=true;Store(record,Packet(invocation,e::kPlan[invocation].block));
    }
}
struct Backend {
    std::vector<int> calls;
    // Keep the large fabricated phase set in its owning heap Backend. Initialize
    // each row in place instead of making three by-value Phase temporaries.
    std::array<e::PhaseExecution,3> phases{};
    Backend(){for(unsigned i=0;i<3;++i)InitializePhase(phases[i],static_cast<e::Phase>(i));}
    std::array<cng::p0::RecoveryReport,2> recovery{{Absent(),Absent()}};
    int throw_on=-1;unsigned observations=0,listeners=0;
    std::uint64_t elapsed=1000;
    void Point(int point){calls.push_back(point);if(point==throw_on)throw std::runtime_error("fabricated");}
    void Preflight(){Point(0);}
    void VerifyListeners(){Point(10+static_cast<int>(listeners++));}
    cng::p0::RecoveryReport ObserveRecovery(){const auto index=observations++;Point(20+static_cast<int>(index));return recovery.at(index);}
    e::PhaseExecution RunPhase(e::Phase phase,const std::string& nonce) {
        Check(nonce==kNonce,"nonce passed unchanged");const auto index=static_cast<unsigned>(phase);
        Point(30+static_cast<int>(index));return phases.at(index);
    }
    std::uint64_t ActiveElapsedMs(){Point(40);return elapsed;}
    bool Called(int point)const{return std::find(calls.begin(),calls.end(),point)!=calls.end();}
};
void NoClaims(const e::Report& report) {
    Check(!report.process_identity_proved&&!report.filter_attribution_proved&&
          !report.hard_deadline_proved&&!report.production_authorized,"no upgraded proof claims");
}
}

int main() {
    Check(e::kPlan.size()==12,"separate twelve-case plan");
    unsigned blocked=0;
    for(std::size_t i=0;i<e::kPlan.size();++i) {
        const auto& row=e::kPlan[i];blocked+=row.block?1u:0u;
        Check(static_cast<std::size_t>(row.phase)==i/4,"phase plan mapping");
        Check(static_cast<unsigned>(row.identity)==i%2,"identity plan mapping");
        Check(static_cast<unsigned>(row.destination)==(i%4)/2,"destination plan mapping");
    }
    Check(blocked==2&&e::kPlan[4].block&&e::kPlan[6].block,"only active target TCP4 and TCP6 expect denial");
    {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;const auto report=e::RunThreePhases(backend,kNonce);
        Check(report->primary==e::Error::None&&report->behavior_matrix_matched,"complete matrix");
        Check(report->recovery_admissible&&report->active_elapsed_verified&&report->active_to_absence_ms==1000,"clean recovery admission");
        Check(report->listener_checks_passed==3&&report->active_attempted&&report->final_observer_attempted,"three listener checks");
        Check(report->cleanup_failures==0&&backend.calls==std::vector<int>({0,20,10,30,11,31,21,40,12,32}),"exact sequence");NoClaims(*report);
    }
    for(const auto& nonce:std::vector<std::string>{"",std::string(31,'a'),std::string(32,'A'),std::string(33,'a')}) {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;const auto report=e::RunThreePhases(backend,nonce);
        Check(report->primary==e::Error::InvalidNonce&&backend.calls.empty(),"nonce refused before operations");NoClaims(*report);
    }
    const std::vector<std::pair<int,e::Error>> exceptions{{0,e::Error::Preflight},{20,e::Error::InitialAbsence},
        {10,e::Error::Listener},{30,e::Error::Baseline},{11,e::Error::Listener}};
    for(const auto& fault:exceptions) {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;backend.throw_on=fault.first;const auto report=e::RunThreePhases(backend,kNonce);
        Check(report->primary==fault.second&&!report->active_attempted&&!backend.Called(31),"preactive exception stops before writes");
        Check(!report->final_observer_attempted&&!report->behavior_matrix_matched,"preactive exception no recovery claim");NoClaims(*report);
    }
    for(unsigned i=0;i<6;++i) {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;backend.recovery[0].keys[i].state=cng::p0::ObjectState::Present;
        const auto report=e::RunThreePhases(backend,kNonce);
        Check(report->primary==e::Error::InitialAbsence&&!backend.Called(30),"every initially present key refuses baseline");
    }
    {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;backend.recovery[0].process={};
        Check(e::RunThreePhases(backend,kNonce)->primary==e::Error::InitialAbsence,"standalone AllAbsent requires supervised delivery");
    }
    for(unsigned phase=0;phase<3;++phase) {
        const auto expected=static_cast<e::Phase>(phase);
        auto validStorage=std::make_unique<e::PhaseExecution>();InitializePhase(*validStorage,expected);
        const auto& valid=*validStorage;
        Check(e::AssessPhase(valid,expected,kNonce).behavior_matched,"phase complete valid");
        const std::vector<std::function<void(e::PhaseExecution&)>> mutations{
            [](auto& v){v.phase=static_cast<e::Phase>(9);},[](auto& v){v.process.attempted=false;},
            [](auto& v){v.process.payload_stable=false;},[](auto& v){v.process.completed=false;},
            [](auto& v){v.process.worker_stopped=false;},[](auto& v){v.process.job_empty=false;},
            [](auto& v){v.process.expected_exit=false;},[](auto& v){v.process.error=1;},
            [](auto& v){v.process.worker_error=1;},[](auto& v){v.process.supervisor_error=1;},
            [](auto& v){v.process.cleanup_error=1;},[](auto& v){v.completed=false;},
            [](auto& v){v.observations_complete=false;},[](auto& v){v.process_stopped=false;},
            [](auto& v){v.job_empty=false;},[](auto& v){v.worker_error=1;},
            [](auto& v){v.supervisor_error=1;},[](auto& v){v.cleanup_error=1;},
            [](auto& v){v.primary_label[0]='x';},
            [](auto& v){v.transaction_abort.attempted=true;},[](auto& v){v.transaction_abort.error=1;},
            [](auto& v){v.count=3;},[](auto& v){v.count=5;},
            [](auto& v){v.records[1].invocation=99;},[](auto& v){v.records[1].process_id=0;},
            [](auto& v){v.records[1].process_created=0;},[](auto& v){v.records[1].started_utc=v.records[1].process_created-1;},
            [](auto& v){v.records[1].finished_utc=v.records[1].started_utc-1;},
            [](auto& v){v.records[1].finished_utc=v.records[1].started_utc+600000001;},
            [](auto& v){v.records[1].started_utc=v.records[0].finished_utc-1;v.records[1].process_created=1;},
            [](auto& v){v.records[1].process_id=v.records[0].process_id;v.records[1].process_created=v.records[0].process_created;},
            [](auto& v){v.records[1].output_size=0;},[](auto& v){v.records[1].output_size=p::kMaximumOutputBytes+1;},
            [](auto& v){v.records[1].output_complete=false;},[](auto& v){v.records[1].output_truncated=true;},
            [](auto& v){v.records[1].output_partial=true;},[](auto& v){v.records[1].process_timed_out=true;},
            [](auto& v){v.records[1].primary_error=1;},[](auto& v){v.records[1].cleanup_error=1;},
            [](auto& v){v.records[1].primary_label[0]='x';},
            [](auto& v){v.records[1].exit_code=99;},[](auto& v){v.records[1].output[0]='!';}
        };
        for(const auto& mutate:mutations) {
            auto changedStorage=std::make_unique<e::PhaseExecution>(valid);auto& changed=*changedStorage;mutate(changed);const auto assessed=e::AssessPhase(changed,expected,kNonce);
            Check(!assessed.complete&&!assessed.behavior_matched,"phase malformed metadata/capture rejects");
        }
        for(unsigned wrong=0;wrong<4;++wrong) {
            auto changedStorage=std::make_unique<e::PhaseExecution>(valid);auto& changed=*changedStorage;const auto index=phase*4+1;auto packet=Packet(index,e::kPlan[index].block);
            if(wrong==0)packet.run_nonce=std::string(32,'b');
            if(wrong==1)packet.invocation=(packet.invocation+1)%12;
            if(wrong==2)packet.identity=packet.identity==p::Identity::Target?p::Identity::NonTarget:p::Identity::Target;
            if(wrong==3)packet.destination=packet.destination==p::Destination::Tcp4?p::Destination::Tcp6:p::Destination::Tcp4;
            if(!packet.received.empty())packet.received=p::Ack(packet.run_nonce,packet.invocation);
            Store(changed.records[1],packet);
            Check(!e::AssessPhase(changed,expected,kNonce).complete,"wrong Probe provenance mapping refused");
        }
        if(expected==e::Phase::Active) {
            for(unsigned i=0;i<4;++i) {
                auto changedStorage=std::make_unique<e::PhaseExecution>(valid);auto& changed=*changedStorage;changed.filter_ids[i]=0;Check(!e::AssessPhase(changed,expected,kNonce).complete,"missing active filter id");
            }
            auto changedStorage=std::make_unique<e::PhaseExecution>(valid);auto& changed=*changedStorage;changed.filter_ids[3]=changed.filter_ids[0];
            Check(!e::AssessPhase(changed,expected,kNonce).complete,"duplicate active filter id");
        } else {
            for(unsigned mutation=0;mutation<4;++mutation) {
                auto changedStorage=std::make_unique<e::PhaseExecution>(valid);auto& changed=*changedStorage;
                if(mutation==0)changed.filter_ids[0]=99;
        if(mutation==1)changed.close_attempted=true;
                if(mutation==2)changed.close_completed=true;
        if(mutation==3)changed.close_error=1;
                Check(!e::AssessPhase(changed,expected,kNonce).complete,"nonactive has no session artifacts");
            }
        }
    }
    {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;Store(backend.phases[0].records[0],Packet(0,true));
        const auto report=e::RunThreePhases(backend,kNonce);
        Check(report->primary==e::Error::Baseline&&report->assessments[0].complete&&!report->active_attempted,"baseline denial refuses activation");
    }
    {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;backend.throw_on=31;const auto report=e::RunThreePhases(backend,kNonce);
        Check(report->primary==e::Error::Active&&report->final_observer_attempted&&backend.Called(21)&&backend.Called(40),"active exception always attempts independent recovery");
        Check((report->cleanup_failures&e::WorkerUnverified)&&(report->cleanup_failures&e::CloseUnverified)&&!backend.Called(32),"active exception cleanup retained no recovery probe");
    }
    for(unsigned mutation=0;mutation<9;++mutation) {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;auto& active=backend.phases[1];
        if(mutation==0)active.process_stopped=false;
        if(mutation==1)active.job_empty=false;
        if(mutation==2)active.process.worker_stopped=false;
        if(mutation==3)active.cleanup_error=5;
        if(mutation==4)active.transaction_abort.attempted=true;
        if(mutation==5)active.transaction_abort.error=5;
        if(mutation==6)active.close_attempted=false;
        if(mutation==7)active.close_completed=false;
        if(mutation==8)active.close_error=5;
        const auto report=e::RunThreePhases(backend,kNonce);
        Check(report->final_observer_attempted&&backend.Called(21)&&!backend.Called(32)&&!report->recovery_admissible,"active cleanup fault never prevents observer or admits recovered");
        Check(report->cleanup_failures!=0&&!report->behavior_matrix_matched,"active cleanup fault recorded");
    }
    {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;Store(backend.phases[1].records[0],Packet(4,false));
        const auto report=e::RunThreePhases(backend,kNonce);
        Check(report->primary==e::Error::Active&&report->assessments[1].complete&&!report->assessments[1].behavior_matched,"successful bypass remains behavioral mismatch");
        Check(report->recovery_admissible&&backend.Called(32)&&report->assessments[2].behavior_matched&&!report->behavior_matrix_matched,"complete mismatch retains recovered observations");NoClaims(*report);
    }
    for(unsigned mutation=0;mutation<3;++mutation) {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;
        if(mutation==0)backend.throw_on=21;
        if(mutation==1)backend.recovery[1].keys[2].query.error=0;
        if(mutation==2)backend.recovery[1].process.payload_stable=false;
        const auto report=e::RunThreePhases(backend,kNonce);
        Check(report->primary==e::Error::Recovery&&(report->cleanup_failures&e::RecoveryUnverified)&&!backend.Called(32),"recovery exception/query/delivery failure fail closed");
    }
    for(auto elapsed:{59999ull,60000ull,60001ull}) {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;backend.elapsed=elapsed;const auto report=e::RunThreePhases(backend,kNonce);
        Check(report->active_elapsed_verified==(elapsed<60000)&&backend.Called(32)==(elapsed<60000),"strict observed deadline admission");
        if(elapsed>=60000)Check(report->primary==e::Error::Deadline&&!report->behavior_matrix_matched,"late recovery refusal");
        NoClaims(*report);
    }
    {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;backend.throw_on=40;const auto report=e::RunThreePhases(backend,kNonce);
        Check(report->primary==e::Error::Deadline&&!report->active_elapsed_verified&&!backend.Called(32),"unavailable active clock fails closed");
    }
    {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;backend.throw_on=12;const auto report=e::RunThreePhases(backend,kNonce);
        Check(report->primary==e::Error::Listener&&!report->recovery_admissible&&!backend.Called(32),"post-recovery listener must be verified");
    }
    {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;backend.throw_on=32;const auto report=e::RunThreePhases(backend,kNonce);
        Check(report->primary==e::Error::Recovered&&report->recovery_admissible&&!report->behavior_matrix_matched,"recovered phase exception retained");
    }
    for(unsigned mutation=0;mutation<3;++mutation) {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;
        if(mutation==0) {
            backend.phases[1].records[0].process_id=backend.phases[0].records[0].process_id;
            backend.phases[1].records[0].process_created=backend.phases[0].records[0].process_created;
        }
        if(mutation==1) {
            auto& first=backend.phases[1].records[0];first.started_utc=backend.phases[0].records[3].finished_utc-1;
            first.process_created=1;
        }
        if(mutation==2) {
            backend.phases[2].records[0].process_id=backend.phases[0].records[0].process_id;
            backend.phases[2].records[0].process_created=backend.phases[0].records[0].process_created;
        }
        const auto report=e::RunThreePhases(backend,kNonce);
        Check(!report->behavior_matrix_matched,"cross-phase duplicated process/time metadata refuses matrix");
        if(mutation<2)Check(!backend.Called(32),"cross-phase active metadata stops recovery probes");
    }
    {
        auto backendStorage=std::make_unique<Backend>();auto& backend=*backendStorage;Store(backend.phases[1].records[0],Packet(4,false));backend.recovery[1].engine_close.error=5;backend.elapsed=60001;
        const auto report=e::RunThreePhases(backend,kNonce);
        Check(report->primary==e::Error::Active&&(report->cleanup_failures&e::RecoveryUnverified)&&!report->active_elapsed_verified,"first failure preserved with cleanup/deadline details");
    }
    std::cout<<"tcp tuple experiment constructed checks="<<checks<<" PASS\n";
}
