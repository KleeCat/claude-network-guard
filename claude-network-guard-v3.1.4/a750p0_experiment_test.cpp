#include "a750p0_experiment.hpp"
#include <algorithm>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <vector>
using namespace cng::p0;
void Check(bool yes){if(!yes)throw std::runtime_error("experiment sequencing regression");}
RecoveryReport Absent() {
    RecoveryReport r;r.engine_open=r.snapshot_begin=r.snapshot_end=r.engine_close={true,0};
    r.engine_returned=true;
    for(std::size_t i=0;i<6;++i)r.keys[i]={kSixKeys[i].kind,kSixKeys[i].suffix,ObjectState::Absent,
                                          {true,kSixKeys[i].not_found},false};
    return r;
}
PhaseExecution Trace(Phase phase) {
    PhaseExecution r;r.phase=phase;r.completed=r.process_stopped=r.job_empty=true;
    r.close_attempted=r.close_completed=phase==Phase::Active;r.count=10;
    if(phase==Phase::Active)r.filter_ids={101,102,103,104};
    const auto offset=static_cast<std::size_t>(phase)*10;
    for(std::size_t i=0;i<10;++i) {
        const auto& row=kPlan[offset+i];const auto& endpoint=kEndpoints[row.endpoint];
        std::string output=row.identity==Identity::NonTarget?"CNG_NON_TARGET_PROGRAM=V1\n":"";
        output+=std::string(endpoint.output)+"\n"+
            (row.identity==Identity::Target?"CNG_LAB_RESULT=":"CNG_NON_TARGET_RESULT=")+
            (row.expect_success?"SUCCESS WSA_ERROR=0\n":"FAILED WSA_ERROR=10013\n")+
            (endpoint.tcp?"TCP_CONNECT_RESULT: ":"UDP_ACK_RESULT: ")+
            (row.expect_success?(endpoint.tcp?"CONNECTED":"RECEIVED"):"FAILED")+"\n";
        auto& record=r.records[i];record.invocation=static_cast<std::uint32_t>(offset+i);
        record.process_id=2000+record.invocation;record.process_created=10000+record.invocation*10;
        record.started_utc=record.process_created+1;record.finished_utc=record.started_utc+1;
        record.exit_code=row.expect_success?0:1;record.output_size=static_cast<std::uint32_t>(output.size());
        std::copy(output.begin(),output.end(),record.output.begin());
    }
    return r;
}
struct Fake {
    std::vector<int> calls;
    bool throw_preflight=false,throw_active=false,throw_recovery=false,throw_clock=false;
    bool fail_initial=false;int listener_checks=0,fail_listener_check=0;
    std::array<PhaseExecution,3> phases{Trace(Phase::Baseline),Trace(Phase::Active),Trace(Phase::Recovered)};
    RecoveryReport recovery=Absent();std::uint64_t elapsed=100;int reads=0;
    void Preflight(){calls.push_back(0);if(throw_preflight)throw 1;}
    void VerifyListeners(){calls.push_back(6);++listener_checks;
        if(listener_checks==fail_listener_check)throw 6;}
    RecoveryReport ObserveRecovery(){calls.push_back(1);++reads;
        if(reads==2 && throw_recovery)throw 2;
        return reads==1?(fail_initial?RecoveryReport{}:Absent()):recovery;}
    PhaseExecution RunPhase(Phase p){calls.push_back(2+static_cast<int>(p));
        if(p==Phase::Active && throw_active)throw 3;
        return phases[static_cast<std::size_t>(p)];}
    std::uint64_t ActiveElapsedMs(){calls.push_back(5);if(throw_clock)throw 4;return elapsed;}
};
struct FabricatedPayload {PhaseExecution phase{};RecoveryReport recovery{};int completed=1;};
struct FabricatedRun {
    FabricatedPayload payload{};
    bool payload_stable=true,worker_exit_observed=true,job_empty=true;
    std::uint32_t outcome=1,worker_exit=0,supervisor_exit=0;
    std::uint32_t error=0,worker_error=0,supervisor_error=0,cleanup_error=0;
};
int main(){std::size_t count=0;
    for(int example=0;example<5;++example) {
        ProbeRecord probe;probe.invocation=12;probe.process_id=123;probe.process_created=100;
        probe.started_utc=101;probe.finished_utc=102;probe.exit_code=1;
        std::fill(probe.output.begin(),probe.output.end(),static_cast<char>(0xFF));
        const char binary[]={'A','\r','\n','\0',static_cast<char>(0x80)};
        if(example==0){std::copy(std::begin(binary),std::end(binary),probe.output.begin());probe.output_size=5;}
        if(example==1)probe.output_size=1024;
        if(example==2)probe.output_size=1025;
        if(example==3)probe.output_size=0;
        if(example==4){probe=Trace(Phase::Active).records[2];}
        std::ostringstream out;
        const bool valid=WriteProbeRecord(out,1,probe);const auto text=out.str();
        Check(valid==(example==0||example==1||example==4));
        const auto start=text.find(" output_hex=");Check(start!=std::string::npos);
        const auto hex=text.substr(start+12,text.size()-start-13);
        const auto encoded=std::min<std::size_t>(probe.output_size,probe.output.size());
        Check(hex.size()==encoded*2 && text.back()=='\n' && std::count(text.begin(),text.end(),'\n')==1);
        for(std::size_t i=0;i<encoded;++i)
            Check(std::stoul(hex.substr(i*2,2),nullptr,16)==static_cast<unsigned char>(probe.output[i]));
        if(example==0)Check(hex=="410D0A0080");
        Check(text.find(" output_complete="+std::string(valid?"1":"0"))!=std::string::npos);++count;
    }
    for(int failure=0;failure<10;++failure){
        FabricatedRun observed;observed.payload.phase=Trace(Phase::Active);
        observed.payload.recovery=Absent();bool expected_exit=true;
        switch(failure){
        case 0:observed.payload.completed=0;break;
        case 1:observed.worker_exit=29;expected_exit=false;break;
        case 2:observed.supervisor_exit=97;expected_exit=false;break;
        case 3:observed.worker_error=123;break;
        case 4:observed.supervisor_error=456;break;
        case 5:observed.cleanup_error=789;break;
        case 6:observed.error=13;break;
        case 7:observed.payload_stable=false;break;
        case 8:observed.worker_exit_observed=false;break;
        case 9:observed.job_empty=false;break;}
        const auto phase=BindPhaseEvidence(Phase::Active,observed,expected_exit);
        const auto recovery=BindRecoveryEvidence(observed,expected_exit);
        Check(!PhaseTraceMatches(phase,Phase::Active) && !recovery.AllAbsent());
        Check(phase.process.worker_exit==observed.worker_exit &&
            phase.process.supervisor_exit==observed.supervisor_exit && phase.process.error==observed.error &&
            recovery.process.cleanup_error==observed.cleanup_error);
        Check(phase.count==(observed.payload_stable?10u:0u));
        Check(recovery.keys[3].query.attempted==observed.payload_stable);++count;
    }
    {FabricatedRun observed;observed.payload.phase=Trace(Phase::Active);
     observed.payload.phase.close_error=5;observed.payload.phase.transaction_abort={true,6};
     observed.payload.phase.primary_label[0]='E';observed.payload.completed=0;
     auto phase=BindPhaseEvidence(Phase::Active,observed,false);
     Check(phase.filter_ids[2]==103 && phase.close_error==5 && phase.transaction_abort.error==6 &&
           phase.primary_label[0]=='E' && !phase.completed);++count;}
    {FabricatedRun observed;observed.payload.phase=Trace(Phase::Active);observed.payload.recovery=Absent();
     Check(PhaseTraceMatches(BindPhaseEvidence(Phase::Active,observed,true),Phase::Active) &&
           BindRecoveryEvidence(observed,true).AllAbsent());++count;}
    {Fake f;auto r=RunThreePhases(f);Check(r.behavior_matrix_matched && r.primary==PipelineError::None &&
      !r.attribution_proved && !r.listener_identity_proved && !r.hard_deadline_proved && !r.production_authorized &&
      r.listener_checks_passed==3 && f.calls==std::vector<int>({0,1,6,2,6,3,1,5,6,4}));++count;}
    for(int point=1;point<=3;++point){Fake f;f.fail_listener_check=point;
        const auto r=RunThreePhases(f);
        Check(r.primary==PipelineError::Listener && !r.behavior_matrix_matched &&
            r.listener_checks_passed==static_cast<std::uint32_t>(point-1) &&
            r.active_attempted==(point==3) && r.final_observer_attempted==(point==3));
        if(point<3)Check(std::find(f.calls.begin(),f.calls.end(),3)==f.calls.end());
        Check(std::find(f.calls.begin(),f.calls.end(),4)==f.calls.end());++count;
    }
    for(int failure=0;failure<12;++failure){Fake f;
        switch(failure){
        case 0:f.throw_active=true;break;
        case 1:f.phases[1].close_error=5;break;
        case 2:f.phases[1].close_attempted=false;break;
        case 3:f.phases[1].process_stopped=false;break;
        case 4:f.phases[1].job_empty=false;break;
        case 5:f.phases[1].worker_error=5;break;
        case 6:f.phases[1].cleanup_error=6;break;
        case 7:f.throw_recovery=true;break;
        case 8:f.recovery.keys[3].state=ObjectState::Present;break;
        case 9:f.recovery.engine_close.error=7;break;
        case 10:f.elapsed=60000;break;
        case 11:f.throw_clock=true;break;}
        const auto r=RunThreePhases(f);Check(r.active_attempted && r.final_observer_attempted && f.reads==2 &&
            !r.behavior_matrix_matched && r.primary!=PipelineError::None &&
            std::find(f.calls.begin(),f.calls.end(),4)==f.calls.end());++count;
    }
    {Fake f;f.throw_active=true;f.recovery.engine_close.error=8;auto r=RunThreePhases(f);
     Check(r.primary==PipelineError::Active && (r.cleanup_failures&WriterCloseFailed) &&
           (r.cleanup_failures&WorkerStopUnverified) && (r.cleanup_failures&RecoveryObservationFailed));++count;}
    {Fake f;f.phases[1].close_completed=false;auto r=RunThreePhases(f);
     Check(r.primary==PipelineError::Close && (r.cleanup_failures&WriterCloseFailed) &&
           r.final_observer_attempted && !r.behavior_matrix_matched);++count;}
    {Fake f;f.phases[1].primary_label[0]='E';auto r=RunThreePhases(f);
     Check(r.primary==PipelineError::Active && !r.behavior_matrix_matched && f.reads==2);++count;}
    for(int failure=0;failure<4;++failure){Fake f;auto& trace=f.phases[1];
        if(failure==0)trace.filter_ids[0]=0;
        if(failure==1)trace.filter_ids[0]=trace.filter_ids[1];
        if(failure==2)trace.records[0].finished_utc=trace.records[0].started_utc-1;
        if(failure==3){trace.records[1].process_id=trace.records[0].process_id;
                      trace.records[1].process_created=trace.records[0].process_created;}
        const auto r=RunThreePhases(f);Check(r.primary==PipelineError::Active &&
            r.final_observer_attempted && !r.behavior_matrix_matched);++count;
    }
    for(std::size_t phase=0;phase<3;++phase)for(std::size_t cell=0;cell<10;++cell){
        Fake f;f.phases[phase].records[cell].exit_code=29;const auto r=RunThreePhases(f);
        Check(!r.behavior_matrix_matched && r.primary!=PipelineError::None);
        Check(f.reads==(phase==0?1:2));++count;
    }
    for(int failure=0;failure<3;++failure){Fake f;
        if(failure==0)f.throw_preflight=true;
        if(failure==1)f.fail_initial=true;
        if(failure==2)f.phases[0].records[1]=f.phases[0].records[0];
        const auto r=RunThreePhases(f);Check(!r.active_attempted && !r.final_observer_attempted &&
            !r.behavior_matrix_matched && std::find(f.calls.begin(),f.calls.end(),3)==f.calls.end());++count;
    }
    std::cout<<"EXPERIMENT_SHARED_CORE_CASES="<<count<<"\nREAL_WFP_EXECUTED=False\n";
}
