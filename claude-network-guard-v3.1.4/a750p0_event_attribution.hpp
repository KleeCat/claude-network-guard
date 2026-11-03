#pragma once
// Fixed-size event evidence and conservative matching, shared with V3.
// Matching metadata is not PID/creation-time attribution or a production claim.
#include "a750p0_matrix.hpp"
#include "a750p0_sixkey_recovery.hpp"
#include <array>
#include <cstdint>
#include <initializer_list>
#include <type_traits>

namespace cng::p0 {
inline constexpr std::size_t kEventCapacity=64,kEventAppIdCapacity=512;
enum EventField : std::uint32_t {
    EventFieldAppId=1,EventFieldIpVersion=2,EventFieldProtocol=4,EventFieldRemoteAddress=8,EventFieldRemotePort=16
};
inline constexpr std::uint32_t kRequiredEventFields=31;
enum class EventKind : std::uint32_t {Other,ClassifyDrop,ClassifyAllow};
struct EventAppId {
    std::uint32_t size=0;
    std::array<std::uint8_t,kEventAppIdCapacity> bytes{};
    bool Valid() const noexcept {return size>0 && size<=bytes.size();}
};
inline bool SameEventAppId(const EventAppId& a,const EventAppId& b) noexcept {
    if(!a.Valid() || !b.Valid() || a.size!=b.size) return false;
    for(std::size_t i=0;i<a.size;++i) if(a.bytes[i]!=b.bytes[i]) return false;
    return true;
}
struct TypedEvent {
    EventKind kind=EventKind::Other;
    std::uint32_t raw_type=0,raw_flags=0,fields=0,direction=0;
    std::uint64_t timestamp=0,filter_id=0;
    std::uint16_t layer_id=0,remote_port=0;
    std::uint8_t ip_version=0,protocol=0;
    bool loopback=false;
    // WFP IPv4 integer and IPv6 network-order bytes are retained separately.
    std::uint32_t remote_v4=0;
    std::array<std::uint8_t,16> remote_v6{};
    EventAppId app_id{};
};
struct EventObservation {
    ProcessEvidence process{};
    ApiStatus engine_open{},app_id_query{},collection_query{},keyword_query{};
    ApiStatus layer_v4_query{},layer_v6_query{},enum_create{},enumeration{};
    ApiStatus collection_after_query{},keyword_after_query{},enum_destroy{},engine_close{};
    bool engine_returned=false,enum_returned=false,options_typed=false,options_unchanged=false;
    bool exhausted=false,truncated=false,timed_out=false,malformed=false;
    std::uint32_t collection_enabled=0,keyword_mask=0;
    std::uint16_t layer_v4=0,layer_v6=0;
    std::uint64_t window_start=0,window_end=0;
    EventAppId target_app_id{};
    std::uint32_t count=0;
    std::array<TypedEvent,kEventCapacity> records{};
    bool Complete() const noexcept {
        if(process.attempted && !process.VerifiedDelivery()) return false;
        for(const auto* status:{&engine_open,&app_id_query,&collection_query,&keyword_query,
                &layer_v4_query,&layer_v6_query,&enum_create,&enumeration,
                &collection_after_query,&keyword_after_query,&enum_destroy,&engine_close})
            if(!status->attempted || status->error) return false;
        return engine_returned && enum_returned && options_typed && options_unchanged &&
               collection_enabled==1 && exhausted && !truncated && !timed_out && !malformed &&
               layer_v4 && layer_v6 && layer_v4!=layer_v6 && target_app_id.Valid() &&
               window_start && window_end>=window_start &&
               window_end-window_start<=600000000ULL && count<=records.size();
    }
};
static_assert(std::is_trivially_copyable_v<EventObservation>);
struct EventWindow {std::uint64_t start=0,end=0;bool valid=false;};
template<class Trace> EventWindow ActiveEventWindow(const Trace& trace) noexcept {
    EventWindow window;
    if(trace.phase!=Phase::Active || !trace.completed || trace.count!=10) return window;
    for(std::size_t i=0;i<10;++i) {
        const auto& row=trace.records[i];
        if(row.invocation!=10+i || !row.process_id || !row.process_created ||
           row.started_utc<row.process_created || row.finished_utc<row.started_utc ||
           (i && row.started_utc<=trace.records[i-1].finished_utc)) return window;
    }
    window.start=trace.records[0].started_utc;window.end=trace.records[9].finished_utc;
    window.valid=window.start && window.end>=window.start && window.end-window.start<=600000000ULL;
    return window;
}
enum class EventMatchCode : std::uint32_t {Unavailable,Missing,Ambiguous,Matched};
struct EventCaseMatch {
    std::uint32_t invocation=0,matches=0,event_index=0xFFFFFFFFu;
    EventMatchCode code=EventMatchCode::Unavailable;
};
struct EventCorrelation {
    std::array<EventCaseMatch,4> cases{};
    bool metadata_matched=false;
    bool process_identity_proved=false,complete_filter_coverage=false,production_authorized=false;
};
inline bool EventEndpointMatches(const TypedEvent& event,std::size_t endpoint) noexcept {
    if(endpoint==0 || endpoint>=5 || event.remote_port!=(endpoint==1?7899:7898) ||
       event.protocol!=(kEndpoints[endpoint].tcp?6:17)) return false;
    if(endpoint<3) return event.ip_version==4 && event.remote_v4==0x7F000001u;
    if(event.ip_version!=6 || event.remote_v6[15]!=1) return false;
    for(std::size_t i=0;i<15;++i) if(event.remote_v6[i]) return false;
    return true;
}
template<class Trace> EventCorrelation CorrelateBlockedTargetDrops(const Trace& trace,
        const EventObservation& observed) noexcept {
    EventCorrelation result;
    for(std::size_t i=0;i<4;++i) result.cases[i].invocation=static_cast<std::uint32_t>(12+i*2);
    const auto window=ActiveEventWindow(trace);
    if(!window.valid || !observed.Complete() || observed.window_start!=window.start ||
       observed.window_end!=window.end) return result;
    for(std::size_t i=0;i<4;++i) {
        if(!trace.filter_ids[i]) return result;
        for(std::size_t j=0;j<i;++j) if(trace.filter_ids[i]==trace.filter_ids[j]) return result;
        if(trace.records[(i+1)*2].exit_code!=1) return result;
    }
    bool all=true;
    for(std::size_t i=0;i<4;++i) {
        const std::size_t endpoint=i+1,record=endpoint*2;
        const auto& probe=trace.records[record];
        auto& match=result.cases[i];
        const std::size_t filter=endpoint==1?1:endpoint==2?2:3;
        const auto layer=endpoint<3?observed.layer_v4:observed.layer_v6;
        for(std::size_t e=0;e<observed.count;++e) {
            const auto& event=observed.records[e];
            if(event.kind!=EventKind::ClassifyDrop ||
               (event.fields&kRequiredEventFields)!=kRequiredEventFields ||
               event.timestamp<probe.started_utc || event.timestamp>probe.finished_utc ||
               event.filter_id!=trace.filter_ids[filter] || event.layer_id!=layer ||
               event.direction!=0x3901u || !event.loopback ||
               !SameEventAppId(event.app_id,observed.target_app_id) ||
               !EventEndpointMatches(event,endpoint)) continue;
            ++match.matches;match.event_index=static_cast<std::uint32_t>(e);
        }
        match.code=match.matches==1?EventMatchCode::Matched:
                   match.matches?EventMatchCode::Ambiguous:EventMatchCode::Missing;
        if(match.matches!=1) {all=false;match.event_index=0xFFFFFFFFu;}
    }
    result.metadata_matched=all;
    // No net-event PID, no address-mismatch case, and no PERMIT-filter claim.
    return result;
}
} // namespace cng::p0
