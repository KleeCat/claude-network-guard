#pragma once
// Independent diagnostic adapter: only sequential IP Helper table queries.
// It does not create sockets, open WFP, change routes, or control any process.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include "a750p0_endpoint_snapshot_v1.hpp"
#include <cstring>
#include <new>
#include <vector>

#pragma comment(lib,"Iphlpapi.lib")

namespace cng::p0::endpoint_diag::windows {
// MIB port DWORDs use the low 16 bits in network byte order. No Winsock API.
inline std::uint32_t Port(DWORD value) noexcept {
    const auto low=value&0xffffu;
    return ((low&0xffu)<<8)|((low>>8)&0xffu);
}
inline Row Convert(const MIB_TCPROW_OWNER_PID& source) noexcept {
    Row row;row.family=4;row.protocol=6;
    std::memcpy(row.local.data(),&source.dwLocalAddr,4);
    std::memcpy(row.remote.data(),&source.dwRemoteAddr,4);
    row.local_port=Port(source.dwLocalPort);row.remote_port=Port(source.dwRemotePort);
    row.tcp_state=source.dwState;row.owner_pid=source.dwOwningPid;return row;
}
inline Row Convert(const MIB_TCP6ROW_OWNER_PID& source) noexcept {
    Row row;row.family=6;row.protocol=6;
    std::memcpy(row.local.data(),source.ucLocalAddr,16);
    std::memcpy(row.remote.data(),source.ucRemoteAddr,16);
    row.local_scope=source.dwLocalScopeId;row.remote_scope=source.dwRemoteScopeId;
    row.local_port=Port(source.dwLocalPort);row.remote_port=Port(source.dwRemotePort);
    row.tcp_state=source.dwState;row.owner_pid=source.dwOwningPid;return row;
}
inline Row Convert(const MIB_UDPROW_OWNER_PID& source) noexcept {
    Row row;row.family=4;row.protocol=17;
    std::memcpy(row.local.data(),&source.dwLocalAddr,4);
    row.local_port=Port(source.dwLocalPort);row.owner_pid=source.dwOwningPid;return row;
}
inline Row Convert(const MIB_UDP6ROW_OWNER_PID& source) noexcept {
    Row row;row.family=6;row.protocol=17;
    std::memcpy(row.local.data(),source.ucLocalAddr,16);row.local_scope=source.dwLocalScopeId;
    row.local_port=Port(source.dwLocalPort);row.owner_pid=source.dwOwningPid;return row;
}
template<class NativeTable,class NativeRow,class Query>
inline void ReadTable(Snapshot& snapshot,Table table,Query query) noexcept {
    constexpr DWORD kMaximumBufferBytes=4u*1024u*1024u;
    auto& status=snapshot.tables[static_cast<std::size_t>(table)];
    status.attempted=true;
    try {
        DWORD bytes=0;++status.query_calls;
        status.size_error=query(nullptr,&bytes);
        if(status.size_error!=ERROR_INSUFFICIENT_BUFFER) {
            status.error=status.size_error;
            if(!status.error)status.shape_error=ERROR_INVALID_DATA;
            return;
        }
        for(unsigned attempt=0;attempt<4;++attempt) {
            if(bytes<offsetof(NativeTable,table) || bytes>kMaximumBufferBytes) {
                status.shape_error=ERROR_INVALID_DATA;return;
            }
            const DWORD capacity=bytes;status.capacity_bytes=capacity;
            std::vector<std::max_align_t> storage((static_cast<std::size_t>(capacity)+
                sizeof(std::max_align_t)-1)/sizeof(std::max_align_t));
            ++status.query_calls;status.error=query(storage.data(),&bytes);status.returned_bytes=bytes;
            if(status.error==ERROR_INSUFFICIENT_BUFFER)continue;
            if(status.error)return;
            if(bytes>capacity || bytes<offsetof(NativeTable,table)) {
                status.shape_error=ERROR_INVALID_DATA;return;
            }
            const auto* raw=reinterpret_cast<const unsigned char*>(storage.data());
            DWORD count=0;std::memcpy(&count,raw,sizeof(count));status.reported_rows=count;
            if(count>(bytes-static_cast<DWORD>(offsetof(NativeTable,table)))/sizeof(NativeRow)) {
                status.shape_error=ERROR_INVALID_DATA;return;
            }
            for(DWORD index=0;index<count;++index) {
                NativeRow row{};
                std::memcpy(&row,raw+offsetof(NativeTable,table)+
                    static_cast<std::size_t>(index)*sizeof(NativeRow),sizeof(NativeRow));
                ObserveRow(snapshot,table,Convert(row));
            }
            return;
        }
        // The fourth insufficient-buffer result is retained. No indefinite retry.
    } catch(const std::bad_alloc&) { status.shape_error=ERROR_NOT_ENOUGH_MEMORY; }
      catch(...) { status.shape_error=ERROR_INVALID_DATA; }
}
inline Snapshot Capture(std::uint32_t expected_pid=0) noexcept {
    Snapshot snapshot;snapshot.expected_pid=expected_pid;snapshot.started_ms=GetTickCount64();
    ReadTable<MIB_TCPTABLE_OWNER_PID,MIB_TCPROW_OWNER_PID>(snapshot,Table::Tcp4,
        [](void* buffer,DWORD* bytes){return GetExtendedTcpTable(buffer,bytes,FALSE,AF_INET,TCP_TABLE_OWNER_PID_ALL,0);});
    ReadTable<MIB_TCP6TABLE_OWNER_PID,MIB_TCP6ROW_OWNER_PID>(snapshot,Table::Tcp6,
        [](void* buffer,DWORD* bytes){return GetExtendedTcpTable(buffer,bytes,FALSE,AF_INET6,TCP_TABLE_OWNER_PID_ALL,0);});
    ReadTable<MIB_UDPTABLE_OWNER_PID,MIB_UDPROW_OWNER_PID>(snapshot,Table::Udp4,
        [](void* buffer,DWORD* bytes){return GetExtendedUdpTable(buffer,bytes,FALSE,AF_INET,UDP_TABLE_OWNER_PID,0);});
    ReadTable<MIB_UDP6TABLE_OWNER_PID,MIB_UDP6ROW_OWNER_PID>(snapshot,Table::Udp6,
        [](void* buffer,DWORD* bytes){return GetExtendedUdpTable(buffer,bytes,FALSE,AF_INET6,UDP_TABLE_OWNER_PID,0);});
    snapshot.finished_ms=GetTickCount64();return snapshot;
}
} // namespace cng::p0::endpoint_diag::windows
