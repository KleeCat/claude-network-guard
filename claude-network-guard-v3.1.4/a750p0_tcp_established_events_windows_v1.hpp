#pragma once

#include "a750p0_diagnostic_experiment.hpp"
#include "a750p0_event_attribution_windows.hpp"

namespace cng::p0::tcp_established_events_v1 {

struct Reason {
    bool present = false;
    std::uint32_t raw = 0;
};

struct Observation {
    diagnostic::DetailedEventObservation detailed{};
    std::array<Reason, kEventCapacity> reasons{};
};

// The event header flags describe populated fields, not ALE reauthorization.
inline void Observe(Observation& observation, const wchar_t* pinned_target_path,
        std::uint64_t start,std::uint64_t end,DWORD budget_ms=4000) noexcept {
    using namespace cng::p0;
    using namespace cng::p0::events;
    auto& captured = observation.detailed;
    auto& report=captured.common;report.window_start=start;report.window_end=end;
    if(!pinned_target_path || !*pinned_target_path || !start || end<start ||
       end-start>600000000ULL || !budget_ms || budget_ms>5000) {report.malformed=true;return;}
    const auto begun=GetTickCount64();
    const auto expired=[&]() noexcept {
        const auto now=GetTickCount64();
        if(now<begun || now-begun>=budget_ms) report.timed_out=true;
        return report.timed_out;
    };
    HANDLE engine=nullptr,enumeration=nullptr;
    const auto read=[&]() noexcept {
        report.engine_open={true,FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&engine)};
        report.engine_returned=engine!=nullptr;
        if(report.engine_open.error || !engine || expired()) return;
        FWP_BYTE_BLOB* app_id=nullptr;
        report.app_id_query={true,FwpmGetAppIdFromFileName0(pinned_target_path,&app_id)};
        const bool app_valid=!report.app_id_query.error && app_id && CopyAppId(*app_id,report.target_app_id);
        if(app_id) FwpmFreeMemory0(reinterpret_cast<void**>(&app_id));
        if(!app_valid) {report.malformed=true;return;}
        const bool collect_typed=ReadOption(engine,FWPM_ENGINE_COLLECT_NET_EVENTS,
                                            report.collection_query,report.collection_enabled);
        const bool keywords_typed=ReadOption(engine,FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS,
                                             report.keyword_query,report.keyword_mask);
        constexpr std::uint32_t allowed_keywords=FWPM_NET_EVENT_KEYWORD_INBOUND_MCAST|FWPM_NET_EVENT_KEYWORD_INBOUND_BCAST;
        report.options_typed=collect_typed && keywords_typed && report.collection_enabled<=1 &&
                             !(report.keyword_mask&~allowed_keywords);
        if(!report.options_typed || report.collection_enabled!=1 || expired()) return;
        const bool v4=ReadLayer(engine,FWPM_LAYER_ALE_AUTH_CONNECT_V4,report.layer_v4_query,report.layer_v4);
        const bool v6=ReadLayer(engine,FWPM_LAYER_ALE_AUTH_CONNECT_V6,report.layer_v6_query,report.layer_v6);
        if(!v4 || !v6 || report.layer_v4==report.layer_v6 || expired()) return;
        FWPM_NET_EVENT_ENUM_TEMPLATE0 query{};query.startTime=Time(start);query.endTime=Time(end);
        report.enum_create={true,FwpmNetEventCreateEnumHandle0(engine,&query,&enumeration)};
        report.enum_returned=enumeration!=nullptr;
        if(report.enum_create.error || !enumeration || expired()) return;
        while(!report.exhausted && report.count<kEventCapacity && !expired()) {
            const UINT32 capacity=static_cast<UINT32>(kEventCapacity)-report.count;
            const UINT32 request=capacity<8?capacity:8;
            FWPM_NET_EVENT2** entries=nullptr;UINT32 returned=0;
            report.enumeration={true,FwpmNetEventEnum2(engine,enumeration,request,&entries,&returned)};
            if(report.enumeration.error || returned>request || (returned && !entries)) {
                if(!report.enumeration.error) report.malformed=true;
                if(entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
                return;
            }
            for(UINT32 i=0;i<returned;++i) {
                if(!entries[i]) {report.malformed=true;continue;}
                auto& event=report.records[report.count+i];
                CopyEvent(*entries[i],event,report.malformed);
                if (entries[i]->type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP && entries[i]->classifyDrop) {
                    observation.reasons[report.count+i] = {true, entries[i]->classifyDrop->reauthReason};
                }
                auto& local=captured.local[report.count+i];
                const auto& header=entries[i]->header;
                local.copied=true;local.index=report.count+i;local.raw_flags=header.flags;
                local.address_present=(header.flags&FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET)!=0;
                local.port_present=(header.flags&FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET)!=0;
                local.scope_present=(header.flags&FWPM_NET_EVENT_FLAG_SCOPE_ID_SET)!=0;
                if(local.address_present) {
                    if(!(header.flags&FWPM_NET_EVENT_FLAG_IP_VERSION_SET))captured.local_malformed=true;
                    else if(header.ipVersion==FWP_IP_VERSION_V4)local.local_v4=header.localAddrV4;
                    else if(header.ipVersion==FWP_IP_VERSION_V6)
                        for(std::size_t b=0;b<16;++b)local.local_v6[b]=header.localAddrV6.byteArray16[b];
                    else captured.local_malformed=true;
                }
                if(local.port_present)local.local_port=header.localPort;
                if(local.scope_present)local.scope_id=header.scopeId;
                if(event.timestamp<start || event.timestamp>end) report.malformed=true;
            }
            report.count+=returned;
            if(entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
            if(returned<request) report.exhausted=true;
            else if(report.count==kEventCapacity) report.truncated=true;
        }
    };
    read();
    // Read both current options again; changes or errors remain inconclusive.
    if(engine && report.options_typed) {
        std::uint32_t collect_after=0,keywords_after=0;
        const bool collect_ok=ReadOption(engine,FWPM_ENGINE_COLLECT_NET_EVENTS,report.collection_after_query,collect_after);
        const bool keywords_ok=ReadOption(engine,FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS,report.keyword_after_query,keywords_after);
        report.options_unchanged=collect_ok && keywords_ok && collect_after==report.collection_enabled &&
                                 keywords_after==report.keyword_mask;
    }
    if(enumeration) report.enum_destroy={true,FwpmNetEventDestroyEnumHandle0(engine,enumeration)};
    if(engine) report.engine_close={true,FwpmEngineClose0(engine)};
    (void)expired();
}

} // namespace cng::p0::tcp_established_events_v1
