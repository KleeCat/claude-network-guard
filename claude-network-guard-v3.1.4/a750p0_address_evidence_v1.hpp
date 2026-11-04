#pragma once
// Pure conservative joins for the separate twelve-case address diagnostic.
// External callers bind the held process identities and exact target AppID.
#include "a750p0_address_experiment_v1.hpp"
#include "a750p0_address_listener_v1.hpp"
#include "a750p0_diagnostic_experiment.hpp"
#include <array>
#include <cstdint>
#include <string>

namespace cng::p0::address_evidence_v1 {
namespace experiment=address_experiment_v1;
namespace probe=address_probe_v1;
namespace listener=address_listener_v1;
enum class MatchCode : std::uint32_t {Unavailable,Missing,Ambiguous,Matched,NotPositiveControl};
inline constexpr std::array<const char*,5> kMatchNames{{"UNAVAILABLE","MISSING","AMBIGUOUS","MATCHED","NOT_POSITIVE_CONTROL"}};
struct CaseMatch {
    std::uint32_t invocation=0,matches=0,evidence_index=0xFFFFFFFFu;
    MatchCode code=MatchCode::Unavailable;
};
struct ListenerDelivery {
    std::uint32_t parent_pid=0,listener_pid=0;
    std::uint64_t parent_created=0,listener_created=0;
    bool held_identity_verified=false,payload_stable=false,process_stopped=false,job_empty=false,expected_exit=false;
    std::uint32_t error=0,cleanup_error=0;
    bool Verified() const noexcept {
        return parent_pid&&listener_pid&&parent_pid!=listener_pid&&parent_created&&listener_created>=parent_created&&
            held_identity_verified&&payload_stable&&process_stopped&&job_empty&&expected_exit&&!error&&!cleanup_error;
    }
};
struct ListenerCorrelation {
    std::array<CaseMatch,12> cases{};
    bool delivery_verified=false,collector_complete=false,probe_report_complete=false;
    bool unexpected_block_invocation_seen=false,all_positive_controls_matched=false;
    bool no_receive_proves_block=false,process_identity_proved=false,hard_deadline_proved=false,production_authorized=false;
};
struct DropCorrelation {
    CaseMatch match{5,0,0xFFFFFFFFu,MatchCode::Unavailable};
    bool probe_complete=false,event_observation_complete=false,app_id_binding_agrees=false,event_scope_available=false;
    bool process_identity_proved=false,filter_attribution_proved=false,hard_deadline_proved=false,production_authorized=false;
};
namespace detail {
inline bool RawPacket(const experiment::FixedRawProbeRecord& r,std::uint32_t invocation,
                      const std::string& nonce,probe::Packet& packet) {
    if(invocation>=experiment::kPlan.size()||r.invocation!=invocation||!r.process_id||!r.process_created||
       r.started_utc<r.process_created||r.finished_utc<r.started_utc||r.finished_utc-r.started_utc>600000000ULL||
       !r.output_size||r.output_size>r.output.size()||!r.output_complete||r.output_truncated||r.output_partial||
       r.process_timed_out||r.primary_error||r.primary_label[0]||r.cleanup_error)return false;
    const auto& planned=experiment::kPlan[invocation];
    if(!probe::Parse(std::string(r.output.data(),r.output_size),packet)||packet.run_nonce!=nonce||
       packet.invocation!=invocation||packet.identity!=planned.identity||packet.destination!=planned.destination)return false;
    const auto assessment=probe::Assess(packet);
    return assessment.valid&&assessment.diagnostics_complete&&assessment.tuple_complete&&
        r.exit_code==static_cast<std::uint32_t>(assessment.ExitCode());
}
inline bool PhaseComplete(const experiment::PhaseExecution& phase,experiment::Phase expected,
                          const std::string& nonce) {
    if(!experiment::AssessPhase(phase,expected,nonce).complete)return false;
    for(std::size_t i=0;i<phase.records.size();++i) {
        probe::Packet packet;
        if(!RawPacket(phase.records[i],static_cast<std::uint32_t>(expected)*4+static_cast<std::uint32_t>(i),nonce,packet))return false;
    }
    return true;
}
inline bool ReportComplete(const experiment::Report& report,const std::string& nonce) {
    const auto& active=report.phases[1];
    if(!active.close_attempted||!active.close_completed||active.close_error)return false;
    for(std::size_t p=0;p<report.phases.size();++p)
        if(!PhaseComplete(report.phases[p],static_cast<experiment::Phase>(p),nonce))return false;
    return experiment::DistinctOrderedPhases(report.phases[0],report.phases[1])&&
        experiment::DistinctOrderedPhases(report.phases[0],report.phases[2])&&
        experiment::DistinctOrderedPhases(report.phases[1],report.phases[2]);
}
inline bool SameTuple(const listener::Tuple& a,const probe::Tuple& b) noexcept {
    return a.family==b.family&&a.port==b.port&&a.address==b.address;
}
inline void Count(CaseMatch& result,std::size_t index) noexcept {
    ++result.matches;result.evidence_index=static_cast<std::uint32_t>(index);
}
inline void Finish(CaseMatch& result) noexcept {
    result.code=result.matches==1?MatchCode::Matched:result.matches?MatchCode::Ambiguous:MatchCode::Missing;
    if(result.matches!=1)result.evidence_index=0xFFFFFFFFu;
}
// A duplicate-invalid collector cannot supply any MATCHED case. Retain its
// ambiguity as a rejection reason without admitting any positive observation.
inline void RetainDuplicateRejections(const listener::Snapshot& snapshot,ListenerCorrelation& out) noexcept {
    if(snapshot.count>snapshot.records.size())return;
    std::array<std::uint32_t,12> counts{};
    std::array<bool,12> flagged{};
    for(std::size_t i=0;i<snapshot.count;++i) {
        const auto& row=snapshot.records[i];
        if(row.invocation>=counts.size())continue;
        ++counts[row.invocation];flagged[row.invocation]=flagged[row.invocation]||row.duplicate;
    }
    for(std::size_t i=0;i<counts.size();++i)
        if(!experiment::kPlan[i].block&&(counts[i]>1||flagged[i]))out.cases[i].code=MatchCode::Ambiguous;
}
} // namespace detail

inline ListenerCorrelation CorrelateListener(const experiment::Report& report,const listener::Snapshot& snapshot,
        const ListenerDelivery& delivery,const std::string& nonce) noexcept {
    ListenerCorrelation out;
    for(std::size_t i=0;i<out.cases.size();++i) {
        out.cases[i].invocation=static_cast<std::uint32_t>(i);
        if(experiment::kPlan[i].block)out.cases[i].code=MatchCode::NotPositiveControl;
    }
    try {
        if(!probe::ValidNonce(nonce)||!delivery.Verified()||snapshot.parent_pid!=delivery.parent_pid||
           snapshot.parent_created!=delivery.parent_created||snapshot.listener_pid!=delivery.listener_pid||
           snapshot.listener_created!=delivery.listener_created||listener::Nonce(snapshot.run_nonce)!=nonce)return out;
        out.delivery_verified=true;
        out.collector_complete=listener::Complete(snapshot);
        if(!out.collector_complete){detail::RetainDuplicateRejections(snapshot,out);return out;}
        out.probe_report_complete=detail::ReportComplete(report,nonce);
        for(const auto& phase:report.phases)for(const auto& raw:phase.records)
            if(raw.process_id==delivery.parent_pid||raw.process_id==delivery.listener_pid||
               raw.process_created<delivery.listener_created)out.probe_report_complete=false;
        if(!out.probe_report_complete)return out;
        for(std::size_t i=0;i<snapshot.count;++i)
            if(experiment::kPlan[snapshot.records[i].invocation].block)out.unexpected_block_invocation_seen=true;
        bool all=!out.unexpected_block_invocation_seen;
        for(std::size_t invocation=0;invocation<out.cases.size();++invocation) {
            if(experiment::kPlan[invocation].block)continue;
            auto& match=out.cases[invocation];
            const auto& raw=report.phases[invocation/4].records[invocation%4];
            probe::Packet packet;
            if(!detail::RawPacket(raw,static_cast<std::uint32_t>(invocation),nonce,packet)||
               probe::Assess(packet).result!=probe::Result::Success){all=false;continue;}
            for(std::size_t i=0;i<snapshot.count;++i) {
                const auto& exchange=snapshot.records[i];
                if(exchange.invocation!=invocation||exchange.endpoint!=static_cast<std::uint32_t>(packet.destination)||
                   exchange.started_filetime<raw.started_utc||exchange.finished_filetime>raw.finished_utc||
                   !detail::SameTuple(exchange.peer,packet.before)||!detail::SameTuple(exchange.peer,packet.after)||
                   !listener::SameTuple(exchange.local,listener::Destination(exchange.endpoint))||
                   !listener::SuccessfulExchange(exchange,nonce))continue;
                detail::Count(match,i);
            }
            detail::Finish(match);all=all&&match.code==MatchCode::Matched;
        }
        out.all_positive_controls_matched=all;
    } catch(...) {
        out.collector_complete=false;out.probe_report_complete=false;out.all_positive_controls_matched=false;
        for(auto& match:out.cases)if(match.code!=MatchCode::NotPositiveControl) {
            match.code=MatchCode::Unavailable;match.matches=0;match.evidence_index=0xFFFFFFFFu;
        }
    }
    return out;
}

inline DropCorrelation CorrelateAddressDrop(const experiment::PhaseExecution& active,
        const diagnostic::DetailedEventObservation& observed,const std::string& nonce,
        const EventAppId& externally_pinned_target_app_id) noexcept {
    DropCorrelation out;
    try {
        if(!probe::ValidNonce(nonce)||!detail::PhaseComplete(active,experiment::Phase::Active,nonce)||
           !active.close_attempted||!active.close_completed||active.close_error)return out;
        const auto& raw=active.records[1];probe::Packet packet;
        if(!detail::RawPacket(raw,5,nonce,packet)||!probe::Assess(packet).ConsistentWithExpectedBlock())return out;
        out.probe_complete=true;
        if(!observed.common.process.VerifiedDelivery()||!observed.Complete())return out;
        const auto start=active.records[0].started_utc,end=active.records[3].finished_utc;
        if(!start||end<start||end-start>600000000ULL||observed.common.window_start!=start||observed.common.window_end!=end)return out;
        out.event_observation_complete=true;
        if(!externally_pinned_target_app_id.Valid()||
           !SameEventAppId(externally_pinned_target_app_id,observed.common.target_app_id))return out;
        out.app_id_binding_agrees=true;
        for(std::size_t i=0;i<observed.common.count;++i) {
            const auto& event=observed.common.records[i];const auto& local=observed.local[i];
            if(event.kind!=EventKind::ClassifyDrop||(event.fields&kRequiredEventFields)!=kRequiredEventFields||
               event.timestamp<raw.started_utc||event.timestamp>raw.finished_utc||event.filter_id!=active.filter_ids[0]||
               event.layer_id!=observed.common.layer_v4||event.direction!=0x3901u||!event.loopback||
               !SameEventAppId(event.app_id,externally_pinned_target_app_id)||event.ip_version!=4||event.protocol!=6||
               event.remote_v4!=0x7F000002u||event.remote_port!=probe::kPort||!local.address_present||!local.port_present||
               local.local_v4!=0x7F000001u||local.local_port!=packet.before.port||
               (local.scope_present&&local.scope_id))continue;
            detail::Count(out.match,i);out.event_scope_available=local.scope_present;
        }
        detail::Finish(out.match);
        if(out.match.code!=MatchCode::Matched)out.event_scope_available=false;
    } catch(...) {
        out.match={5,0,0xFFFFFFFFu,MatchCode::Unavailable};out.event_scope_available=false;
    }
    return out;
}
} // namespace cng::p0::address_evidence_v1
