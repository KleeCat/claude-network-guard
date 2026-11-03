#pragma once
// Read-only adapter; callers must run it in their bounded independent worker.
// No collection-setting write, audit change, subscription, traffic or deletion.
// Schema references:
// https://learn.microsoft.com/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_header2
// https://learn.microsoft.com/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop2
// https://learn.microsoft.com/windows/win32/api/fwpmu/nf-fwpmu-fwpmneteventenum2
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <fwpmu.h>
#include <rpcdce.h>
#include "a750p0_event_attribution.hpp"

namespace cng::p0::events {
inline std::uint64_t Ticks(const FILETIME& time) noexcept {
    return (static_cast<std::uint64_t>(time.dwHighDateTime)<<32)|time.dwLowDateTime;
}
inline FILETIME Time(std::uint64_t ticks) noexcept {
    return {static_cast<DWORD>(ticks),static_cast<DWORD>(ticks>>32)};
}
inline bool CopyAppId(const FWP_BYTE_BLOB& source,EventAppId& target) noexcept {
    if(!source.data || !source.size || source.size>target.bytes.size()) return false;
    target.size=source.size;
    for(std::size_t i=0;i<source.size;++i) target.bytes[i]=source.data[i];
    return true;
}
inline bool ReadOption(HANDLE engine,FWPM_ENGINE_OPTION option,ApiStatus& status,
                       std::uint32_t& output) noexcept {
    FWP_VALUE0* value=nullptr;
    status={true,FwpmEngineGetOption0(engine,option,&value)};
    const bool valid=!status.error && value && value->type==FWP_UINT32;
    if(valid) output=value->uint32;
    if(value) FwpmFreeMemory0(reinterpret_cast<void**>(&value));
    return valid;
}
inline bool ReadLayer(HANDLE engine,const GUID& key,ApiStatus& status,
                      std::uint16_t& output) noexcept {
    FWPM_LAYER0* value=nullptr;
    status={true,FwpmLayerGetByKey0(engine,&key,&value)};
    const bool valid=!status.error && value && IsEqualGUID(value->layerKey,key) && value->layerId;
    if(valid) output=value->layerId;
    if(value) FwpmFreeMemory0(reinterpret_cast<void**>(&value));
    return valid;
}
inline void CopyEvent(const FWPM_NET_EVENT2& source,TypedEvent& target,bool& malformed) noexcept {
    const auto& h=source.header;
    target.raw_type=static_cast<std::uint32_t>(source.type);
    target.raw_flags=h.flags;target.timestamp=Ticks(h.timeStamp);
    if(source.type==FWPM_NET_EVENT_TYPE_CLASSIFY_DROP) {
        target.kind=EventKind::ClassifyDrop;
        if(!source.classifyDrop) {malformed=true;return;}
        target.filter_id=source.classifyDrop->filterId;target.layer_id=source.classifyDrop->layerId;
        target.direction=source.classifyDrop->msFwpDirection;target.loopback=source.classifyDrop->isLoopback!=FALSE;
    } else if(source.type==FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW) {
        target.kind=EventKind::ClassifyAllow;
        if(!source.classifyAllow) {malformed=true;return;}
        target.filter_id=source.classifyAllow->filterId;target.layer_id=source.classifyAllow->layerId;
        target.direction=source.classifyAllow->msFwpDirection;target.loopback=source.classifyAllow->isLoopback!=FALSE;
    } else return;
    if(h.flags&FWPM_NET_EVENT_FLAG_APP_ID_SET) {
        if(CopyAppId(h.appId,target.app_id)) target.fields|=EventFieldAppId;
        else malformed=true;
    }
    if(h.flags&FWPM_NET_EVENT_FLAG_IP_VERSION_SET) {
        if(h.ipVersion==FWP_IP_VERSION_V4) target.ip_version=4;
        else if(h.ipVersion==FWP_IP_VERSION_V6) target.ip_version=6;
        else malformed=true;
        if(target.ip_version) target.fields|=EventFieldIpVersion;
    }
    if(h.flags&FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) {target.fields|=EventFieldProtocol;target.protocol=h.ipProtocol;}
    if(h.flags&FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) {target.fields|=EventFieldRemotePort;target.remote_port=h.remotePort;}
    if((h.flags&FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) && target.ip_version) {
        target.fields|=EventFieldRemoteAddress;
        if(target.ip_version==4) target.remote_v4=h.remoteAddrV4;
        else for(std::size_t i=0;i<16;++i) target.remote_v6[i]=h.remoteAddrV6.byteArray16[i];
    }
    if(!target.timestamp || !target.filter_id || !target.layer_id ||
       (target.fields&kRequiredEventFields)!=kRequiredEventFields) malformed=true;
}
inline EventObservation ObserveExistingEvents(const wchar_t* pinned_target_path,
        std::uint64_t start,std::uint64_t end,DWORD budget_ms=4000) noexcept {
    EventObservation report;report.window_start=start;report.window_end=end;
    if(!pinned_target_path || !*pinned_target_path || !start || end<start ||
       end-start>600000000ULL || !budget_ms || budget_ms>5000) {report.malformed=true;return report;}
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
    return report;
}
} // namespace cng::p0::events
