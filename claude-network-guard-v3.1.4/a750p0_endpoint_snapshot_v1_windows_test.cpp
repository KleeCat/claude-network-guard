// Constructed native-table buffers only. No Capture(), table API or socket call.
#include "a750p0_endpoint_snapshot_v1_windows.hpp"
#include <iostream>
#include <stdexcept>

using namespace cng::p0::endpoint_diag;
namespace {
std::size_t cases=0;
void Check(bool condition){if(!condition)throw std::runtime_error("endpoint SDK buffer regression");++cases;}
struct FakeQuery {
    std::vector<unsigned char> bytes;
    DWORD size_result=ERROR_INSUFFICIENT_BUFFER,data_result=NO_ERROR;
    DWORD size_override=0,returned_override=0;
    unsigned insufficient=0,calls=0;
    DWORD operator()(void* output,DWORD* length) {
        ++calls;
        if(!output) {
            *length=size_override?size_override:static_cast<DWORD>(bytes.size());return size_result;
        }
        const DWORD capacity=*length;
        if(insufficient){--insufficient;*length=capacity+4;return ERROR_INSUFFICIENT_BUFFER;}
        if(data_result)return data_result;
        if(bytes.size()>capacity){*length=static_cast<DWORD>(bytes.size());return ERROR_INSUFFICIENT_BUFFER;}
        if(!bytes.empty())std::memcpy(output,bytes.data(),bytes.size());
        *length=returned_override?returned_override:static_cast<DWORD>(bytes.size());return NO_ERROR;
    }
};
template<class NativeTable,class NativeRow>
FakeQuery Buffer(const std::vector<NativeRow>& rows) {
    FakeQuery query;query.bytes.resize(offsetof(NativeTable,table)+rows.size()*sizeof(NativeRow));
    const DWORD count=static_cast<DWORD>(rows.size());std::memcpy(query.bytes.data(),&count,sizeof(count));
    if(count)std::memcpy(query.bytes.data()+offsetof(NativeTable,table),rows.data(),rows.size()*sizeof(NativeRow));
    return query;
}
DWORD NetworkPort(unsigned short port) {
    return (static_cast<DWORD>(port&255u)<<8)|static_cast<DWORD>(port>>8);
}
MIB_TCPROW_OWNER_PID Tcp4() {
    MIB_TCPROW_OWNER_PID row{};std::memcpy(&row.dwLocalAddr,kLoopback4.data(),4);
    row.dwLocalPort=NetworkPort(7898);row.dwState=MIB_TCP_STATE_LISTEN;row.dwOwningPid=123;return row;
}
template<class NativeTable,class NativeRow>
void Read(Snapshot& snapshot,Table table,FakeQuery& query) {
    windows::ReadTable<NativeTable,NativeRow>(snapshot,table,
        [&](void* output,DWORD* length){return query(output,length);});
}
}
int main() {
    {auto raw=Tcp4();auto query=Buffer<MIB_TCPTABLE_OWNER_PID>(std::vector<MIB_TCPROW_OWNER_PID>{raw});
     Snapshot snapshot;snapshot.expected_pid=123;Read<MIB_TCPTABLE_OWNER_PID,MIB_TCPROW_OWNER_PID>(snapshot,Table::Tcp4,query);
     const auto& table=snapshot.tables[0];
     Check(table.attempted && table.query_calls==2 && table.size_error==122 && table.error==0 &&
        table.shape_error==0 && table.reported_rows==1 && table.scanned_rows==1 &&
        snapshot.exact[0]==1 && snapshot.rows[0].value.local==kLoopback4 &&
        snapshot.rows[0].value.local_port==7898 && snapshot.rows[0].value.tcp_state==2);}
    {MIB_TCP6ROW_OWNER_PID raw{};std::memcpy(raw.ucLocalAddr,kLoopback6.data(),16);
     std::memcpy(raw.ucRemoteAddr,kLoopback6.data(),16);raw.dwLocalPort=NetworkPort(7898);
     raw.dwRemotePort=NetworkPort(60000);raw.dwState=MIB_TCP_STATE_TIME_WAIT;raw.dwOwningPid=0;
     auto query=Buffer<MIB_TCP6TABLE_OWNER_PID>(std::vector<MIB_TCP6ROW_OWNER_PID>{raw});Snapshot snapshot;
     Read<MIB_TCP6TABLE_OWNER_PID,MIB_TCP6ROW_OWNER_PID>(snapshot,Table::Tcp6,query);
     const auto& row=snapshot.rows[0].value;
     Check(snapshot.exact[3]==1 && row.remote==kLoopback6 && row.remote_port==60000 && row.tcp_state==11 &&
        row.owner_pid==0 && (snapshot.reasons&NonListeningTcp));}
    {MIB_UDPROW_OWNER_PID raw{};std::memcpy(&raw.dwLocalAddr,kLoopback4.data(),4);
     raw.dwLocalPort=NetworkPort(7898);raw.dwOwningPid=555;
     auto query=Buffer<MIB_UDPTABLE_OWNER_PID>(std::vector<MIB_UDPROW_OWNER_PID>{raw});Snapshot snapshot;
     Read<MIB_UDPTABLE_OWNER_PID,MIB_UDPROW_OWNER_PID>(snapshot,Table::Udp4,query);
     Check(snapshot.exact[2]==1 && snapshot.rows[0].value.protocol==17 && snapshot.rows[0].value.owner_pid==555);}
    {MIB_UDP6ROW_OWNER_PID raw{};std::memcpy(raw.ucLocalAddr,kLoopback6.data(),16);
     raw.dwLocalPort=NetworkPort(7898);raw.dwLocalScopeId=9;raw.dwOwningPid=777;
     auto query=Buffer<MIB_UDP6TABLE_OWNER_PID>(std::vector<MIB_UDP6ROW_OWNER_PID>{raw});Snapshot snapshot;
     Read<MIB_UDP6TABLE_OWNER_PID,MIB_UDP6ROW_OWNER_PID>(snapshot,Table::Udp6,query);
     Check(snapshot.exact[4]==1 && snapshot.rows[0].value.local_scope==9 && (snapshot.reasons&Ipv6Scope));}
    for(const DWORD code:std::array<DWORD,3>{NO_ERROR,ERROR_ACCESS_DENIED,ERROR_INVALID_PARAMETER}) {
        auto query=Buffer<MIB_TCPTABLE_OWNER_PID>(std::vector<MIB_TCPROW_OWNER_PID>{});query.size_result=code;
        Snapshot snapshot;Read<MIB_TCPTABLE_OWNER_PID,MIB_TCPROW_OWNER_PID>(snapshot,Table::Tcp4,query);
        Check(query.calls==1 && snapshot.tables[0].size_error==code &&
            (code?snapshot.tables[0].error==code:snapshot.tables[0].shape_error==ERROR_INVALID_DATA) && !Complete(snapshot));
    }
    for(const auto bytes:{1u,3u,4u*1024u*1024u+1u,0xffffffffu}) {
        auto query=Buffer<MIB_TCPTABLE_OWNER_PID>(std::vector<MIB_TCPROW_OWNER_PID>{});query.size_override=bytes;
        Snapshot snapshot;Read<MIB_TCPTABLE_OWNER_PID,MIB_TCPROW_OWNER_PID>(snapshot,Table::Tcp4,query);
        Check(query.calls==1 && snapshot.tables[0].shape_error==ERROR_INVALID_DATA && snapshot.retained_rows==0);
    }
    for(const DWORD code:std::array<DWORD,3>{ERROR_ACCESS_DENIED,ERROR_INVALID_DATA,ERROR_NOT_SUPPORTED}) {
        auto query=Buffer<MIB_TCPTABLE_OWNER_PID>(std::vector<MIB_TCPROW_OWNER_PID>{});query.data_result=code;
        Snapshot snapshot;Read<MIB_TCPTABLE_OWNER_PID,MIB_TCPROW_OWNER_PID>(snapshot,Table::Tcp4,query);
        Check(query.calls==2 && snapshot.tables[0].error==code && snapshot.retained_rows==0);
    }
    for(unsigned retries=0;retries<=4;++retries) {
        auto query=Buffer<MIB_TCPTABLE_OWNER_PID>(std::vector<MIB_TCPROW_OWNER_PID>{Tcp4()});query.insufficient=retries;
        Snapshot snapshot;Read<MIB_TCPTABLE_OWNER_PID,MIB_TCPROW_OWNER_PID>(snapshot,Table::Tcp4,query);
        Check(query.calls==(retries<4?retries+2:5) &&
            snapshot.tables[0].error==(retries<4?0u:static_cast<std::uint32_t>(ERROR_INSUFFICIENT_BUFFER)) &&
            snapshot.retained_rows==(retries<4?1u:0u));
    }
    for(const auto length:{1u,3u,0xffffffffu}) {
        auto query=Buffer<MIB_TCPTABLE_OWNER_PID>(std::vector<MIB_TCPROW_OWNER_PID>{Tcp4()});query.returned_override=length;
        Snapshot snapshot;Read<MIB_TCPTABLE_OWNER_PID,MIB_TCPROW_OWNER_PID>(snapshot,Table::Tcp4,query);
        Check(snapshot.tables[0].shape_error==ERROR_INVALID_DATA && snapshot.retained_rows==0);
    }
    for(const auto count:{1u,100u,0xffffffffu}) {
        auto query=Buffer<MIB_TCPTABLE_OWNER_PID>(std::vector<MIB_TCPROW_OWNER_PID>{});
        std::memcpy(query.bytes.data(),&count,sizeof(count));Snapshot snapshot;
        Read<MIB_TCPTABLE_OWNER_PID,MIB_TCPROW_OWNER_PID>(snapshot,Table::Tcp4,query);
        Check(snapshot.tables[0].reported_rows==count && snapshot.tables[0].shape_error==ERROR_INVALID_DATA &&
            snapshot.tables[0].scanned_rows==0);
    }
    {auto query=Buffer<MIB_TCPTABLE_OWNER_PID>(std::vector<MIB_TCPROW_OWNER_PID>(80,Tcp4()));Snapshot snapshot;
     Read<MIB_TCPTABLE_OWNER_PID,MIB_TCPROW_OWNER_PID>(snapshot,Table::Tcp4,query);
     Check(snapshot.truncated && snapshot.matched_rows==80 && snapshot.retained_rows==64 &&
        snapshot.tables[0].reported_rows==80 && snapshot.tables[0].scanned_rows==80 && !Complete(snapshot));}
    {Snapshot snapshot;
     windows::ReadTable<MIB_TCPTABLE_OWNER_PID,MIB_TCPROW_OWNER_PID>(snapshot,Table::Tcp4,
        [](void*,DWORD*)->DWORD{throw std::bad_alloc();});
     Check(snapshot.tables[0].attempted && snapshot.tables[0].shape_error==ERROR_NOT_ENOUGH_MEMORY);}
    {Snapshot snapshot;
     windows::ReadTable<MIB_TCPTABLE_OWNER_PID,MIB_TCPROW_OWNER_PID>(snapshot,Table::Tcp4,
        [](void*,DWORD*)->DWORD{throw std::runtime_error("constructed");});
     Check(snapshot.tables[0].attempted && snapshot.tables[0].shape_error==ERROR_INVALID_DATA);}
    Check(windows::Port(NetworkPort(7898))==7898 && windows::Port(NetworkPort(65535))==65535 && windows::Port(0)==0);
    std::cout << "A750P0_ENDPOINT_SNAPSHOT_V1_NATIVE_FAKE_CASES=" << cases << '\n';
}
