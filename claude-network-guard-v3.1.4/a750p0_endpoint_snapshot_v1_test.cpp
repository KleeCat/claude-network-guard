// Pure constructed data only. No Windows headers, table queries or sockets.
#include "a750p0_endpoint_snapshot_v1.hpp"
#include <iostream>
#include <stdexcept>

using namespace cng::p0::endpoint_diag;
namespace {
std::size_t tests=0;
void Check(bool yes){if(!yes)throw std::runtime_error("endpoint snapshot regression");++tests;}
Snapshot Ready(std::uint32_t pid=0) {
    Snapshot result;result.expected_pid=pid;result.started_ms=100;result.finished_ms=101;
    for(auto& table:result.tables) {
        table.attempted=true;table.query_calls=2;table.size_error=122;
        table.capacity_bytes=4;table.returned_bytes=4;
    }
    return result;
}
Table EndpointTable(std::size_t index) {
    constexpr std::array<Table,5> tables{Table::Tcp4,Table::Tcp4,Table::Udp4,Table::Tcp6,Table::Udp6};
    return tables[index];
}
Row Endpoint(std::size_t index,std::uint32_t pid=123) {
    const auto table=EndpointTable(index);Row row;
    row.family=V6(table)?6u:4u;row.protocol=Tcp(table)?6u:17u;
    row.local=V6(table)?kLoopback6:kLoopback4;row.local_port=index==1?7899u:7898u;
    row.tcp_state=Tcp(table)?2u:0u;row.owner_pid=pid;return row;
}
void Add(Snapshot& snapshot,Table table,const Row& row) {
    ++snapshot.tables[static_cast<std::size_t>(table)].reported_rows;ObserveRow(snapshot,table,row);
}
Snapshot Owned() {
    auto result=Ready(123);
    for(std::size_t index=0;index<5;++index)Add(result,EndpointTable(index),Endpoint(index));
    return result;
}
struct GroupedNumbers:std::numpunct<char> {
    char do_thousands_sep()const override{return ',';}
    std::string do_grouping()const override{return "\3";}
};
}
int main() {
    Check(Complete(Ready()) && Released(Ready()) && !OwnedExactly(Ready()));
    Check(Complete(Owned()) && OwnedExactly(Owned()) && !Released(Owned()));
    for(std::size_t endpoint=0;endpoint<5;++endpoint) {
        auto snapshot=Owned();Add(snapshot,EndpointTable(endpoint),Endpoint(endpoint));
        Check(Complete(snapshot) && !OwnedExactly(snapshot) && snapshot.exact[endpoint]==2);
    }
    // Every MIB TCP state is retained, including TIME_WAIT(11) and DELETE_TCB(12).
    for(const auto endpoint:{0u,1u,3u})for(std::uint32_t state=1;state<=12;++state) {
        auto snapshot=Ready(123);auto row=Endpoint(endpoint);row.tcp_state=state;
        Add(snapshot,EndpointTable(endpoint),row);
        Check(Complete(snapshot) && !Released(snapshot) && snapshot.retained_rows==1 &&
            snapshot.rows[0].value.tcp_state==state &&
            ((snapshot.reasons&NonListeningTcp)!=0)==(state!=2));
    }
    for(std::size_t endpoint=0;endpoint<5;++endpoint) {
        auto snapshot=Ready(123);auto row=Endpoint(endpoint,999);Add(snapshot,EndpointTable(endpoint),row);
        Check(Complete(snapshot) && (snapshot.reasons&UnexpectedPid) && snapshot.rows[0].value.owner_pid==999);
    }
    for(std::size_t endpoint=0;endpoint<5;++endpoint) {
        auto snapshot=Ready();auto row=Endpoint(endpoint);row.local={};Add(snapshot,EndpointTable(endpoint),row);
        Check(Complete(snapshot) && !Released(snapshot) && snapshot.wildcards[endpoint]==1 &&
            snapshot.exact[endpoint]==0 && (snapshot.reasons&Wildcard));
    }
    {auto snapshot=Ready();auto row=Endpoint(3);row.local={};row.local_port=7899;
     Add(snapshot,Table::Tcp6,row);
     Check(Complete(snapshot) && !Released(snapshot) && snapshot.retained_rows==1 &&
        snapshot.rows[0].endpoint==kNoEndpoint && (snapshot.reasons&UnsupportedWildcard));}
    for(std::size_t endpoint=0;endpoint<5;++endpoint) {
        auto snapshot=Ready();auto row=Endpoint(endpoint);
        row.local=V6(EndpointTable(endpoint))?kLoopback6:kLoopback4;
        if(row.family==4)row.local[3]=2;else row.local[15]=2;
        Add(snapshot,EndpointTable(endpoint),row);
        Check(Complete(snapshot) && Released(snapshot) && snapshot.retained_rows==0);
    }
    {auto snapshot=Ready();auto row=Endpoint(3);row.local_port=7899;Add(snapshot,Table::Tcp6,row);
     Check(Complete(snapshot) && Released(snapshot));}
    for(std::size_t endpoint=0;endpoint<5;++endpoint) {
        auto snapshot=Ready();auto row=Endpoint(endpoint);row.local_port=7900;
        Add(snapshot,EndpointTable(endpoint),row);Check(Complete(snapshot) && Released(snapshot));
    }
    for(std::size_t endpoint=0;endpoint<5;++endpoint)for(unsigned fault=0;fault<4;++fault) {
        auto snapshot=Ready();auto row=Endpoint(endpoint);
        switch(fault) {
        case 0:row.family=5;break;
        case 1:row.protocol=1;break;
        case 2:row.local_port=65536;break;
        case 3:row.remote_port=65536;break;
        }
        Add(snapshot,EndpointTable(endpoint),row);
        Check(snapshot.malformed && !Complete(snapshot) && !Released(snapshot) &&
            (snapshot.reasons&Malformed) && snapshot.tables[static_cast<std::size_t>(EndpointTable(endpoint))].malformed_rows==1);
    }
    for(const auto state:{0u,13u,0xffffffffu}) {
        auto snapshot=Ready();auto row=Endpoint(0);row.tcp_state=state;Add(snapshot,Table::Tcp4,row);
        Check(snapshot.malformed && !Complete(snapshot) && snapshot.rows[0].value.tcp_state==state);
    }
    for(unsigned fault=0;fault<5;++fault) {
        auto snapshot=Ready();auto row=Endpoint(0);
        switch(fault) {
        case 0:row.local[4]=1;break;
        case 1:row.remote[4]=1;break;
        case 2:row.local_scope=1;break;
        case 3:row.remote_scope=1;break;
        case 4:row.remote_port=1;break; // LISTEN with a remote tuple is malformed.
        }
        Add(snapshot,Table::Tcp4,row);Check(!Complete(snapshot) && snapshot.malformed);
    }
    for(unsigned fault=0;fault<4;++fault) {
        auto snapshot=Ready();auto row=Endpoint(2);
        switch(fault) {
        case 0:row.tcp_state=2;break;
        case 1:row.remote=kLoopback4;break;
        case 2:row.remote_scope=1;break;
        case 3:row.remote_port=7898;break;
        }
        Add(snapshot,Table::Udp4,row);Check(snapshot.malformed && !Complete(snapshot));
    }
    {auto snapshot=Ready(123);auto row=Endpoint(3);row.local_scope=42;Add(snapshot,Table::Tcp6,row);
     Check(Complete(snapshot) && (snapshot.reasons&Ipv6Scope) && !OwnedExactly(snapshot) && !Released(snapshot));}
    {auto snapshot=Ready();auto row=Endpoint(0,0);row.tcp_state=11;Add(snapshot,Table::Tcp4,row);
     const auto text=Serialize(snapshot);
     Check(Complete(snapshot) && !Released(snapshot) && text.find("tcp_state=11 owner_pid=0")!=std::string::npos);}
    for(std::uint32_t count:{63u,64u,65u,128u}) {
        auto snapshot=Ready();
        for(std::uint32_t index=0;index<count;++index)Add(snapshot,Table::Tcp4,Endpoint(0));
        Check(StructureValid(snapshot) && snapshot.matched_rows==count && snapshot.exact[0]==count &&
            snapshot.retained_rows==(count<64?count:64) && snapshot.truncated==(count>64) &&
            Complete(snapshot)==(count<=64) && !Released(snapshot) && Serialize(snapshot).size()<kMaximumTextBytes);
    }
    for(std::size_t table=0;table<4;++table)for(unsigned fault=0;fault<9;++fault) {
        auto snapshot=Ready();auto& status=snapshot.tables[table];
        switch(fault) {
        case 0:status.attempted=false;break;
        case 1:status.query_calls=1;break;
        case 2:status.size_error=5;break;
        case 3:status.error=5;break;
        case 4:status.shape_error=13;break;
        case 5:status.reported_rows=1;break;
        case 6:status.returned_bytes=5;break;
        case 7:status.capacity_bytes=4u*1024u*1024u+1u;break;
        case 8:status.capacity_bytes=0;break;
        }
        Check(!Complete(snapshot) && !Released(snapshot));
    }
    for(unsigned fault=0;fault<10;++fault) {
        auto snapshot=Owned();
        switch(fault) {
        case 0:snapshot.retained_rows=65;break;
        case 1:snapshot.matched_rows=4;break;
        case 2:snapshot.rows[0].endpoint=4;break;
        case 3:snapshot.rows[0].reasons=Wildcard;break;
        case 4:snapshot.exact[0]=0;break;
        case 5:snapshot.finished_ms=99;break;
        case 6:snapshot.rows[0].table=static_cast<Table>(4);break;
        case 7:snapshot.reasons=256;break;
        case 8:snapshot.tables[0].query_calls=6;break;
        case 9:snapshot.tables[0].malformed_rows=1;break;
        }
        Check(!StructureValid(snapshot) && !Complete(snapshot) && !Released(snapshot) &&
            Serialize(snapshot).find("valid=0 reason=INVALID_STRUCTURE")!=std::string::npos);
    }
    {auto snapshot=Ready();snapshot.tables[0].reported_rows=1;snapshot.tables[0].scanned_rows=0;
     Check(!Complete(snapshot));}
    {auto snapshot=Ready();ObserveRow(snapshot,static_cast<Table>(4),Endpoint(0));
     Check(snapshot.malformed && !Complete(snapshot));}
    {auto snapshot=Ready();snapshot.tables[0].scanned_rows=0xffffffffu;
     ObserveRow(snapshot,Table::Tcp4,Endpoint(0));Check(snapshot.count_overflow && !Complete(snapshot));}
    {auto snapshot=Ready();auto row=Endpoint(0);row.tcp_state=5;row.remote=kLoopback4;row.remote_port=65535;
     Add(snapshot,Table::Tcp4,row);const auto text=Serialize(snapshot);
     Check(text.find("remote_hex=7F000001000000000000000000000000")!=std::string::npos &&
        text.find("remote_port=65535 tcp_state=5")!=std::string::npos);}
    {const auto old=std::locale();std::locale::global(std::locale(old,new GroupedNumbers));
     auto snapshot=Owned();const auto text=Serialize(snapshot);std::locale::global(old);
     bool ascii=true;for(unsigned char ch:text)if((ch<32 && ch!='\n') || ch>126)ascii=false;
     Check(ascii && text.find("local_port=7898")!=std::string::npos &&
        text.find("atomic=0")!=std::string::npos &&
        text.find("source_authenticity=0 pid_attribution=0 hard_deadline=0 production=0")!=std::string::npos);}
    std::cout << "A750P0_ENDPOINT_SNAPSHOT_V1_CONSTRUCTED_CASES=" << tests << '\n';
}
