#pragma once
// Independent read-only diagnostic protocol. No listener/WFP success is inferred.
// Four native tables are queried sequentially; the observation is NOT atomic.
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <locale>
#include <sstream>
#include <string>

namespace cng::p0::endpoint_diag {
inline constexpr std::size_t kCapacity=64;
inline constexpr std::size_t kMaximumTextBytes=32768;
inline constexpr std::uint32_t kNoEndpoint=5;
enum class Table : std::uint32_t { Tcp4,Tcp6,Udp4,Udp6 };
enum Reason : std::uint32_t {
    Wildcard=1u,NonListeningTcp=2u,UnexpectedPid=4u,Ipv6Scope=8u,
    Malformed=16u,Truncated=32u,CountOverflow=64u,UnsupportedWildcard=128u
};
using Address=std::array<std::uint8_t,16>;
inline constexpr Address kLoopback4{127,0,0,1};
inline constexpr Address kLoopback6{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
struct Row {
    std::uint32_t family=0,protocol=0;
    Address local{},remote{};
    std::uint32_t local_scope=0,remote_scope=0;
    std::uint32_t local_port=0,remote_port=0,tcp_state=0,owner_pid=0;
};
struct RecordedRow {
    Table table=Table::Tcp4;
    Row value{};
    std::uint32_t endpoint=kNoEndpoint,reasons=0;
};
struct TableStatus {
    bool attempted=false;
    std::uint32_t query_calls=0,size_error=0,error=0,shape_error=0;
    std::uint32_t capacity_bytes=0,returned_bytes=0,reported_rows=0,scanned_rows=0;
    std::uint32_t matched_rows=0,malformed_rows=0;
};
struct Snapshot {
    std::uint32_t expected_pid=0;
    std::uint64_t started_ms=0,finished_ms=0;
    std::array<TableStatus,4> tables{};
    std::array<RecordedRow,kCapacity> rows{};
    std::uint32_t retained_rows=0,matched_rows=0,reasons=0;
    std::array<std::uint32_t,5> exact{},wildcards{};
    bool truncated=false,malformed=false,count_overflow=false;
};
inline bool ValidTable(Table table) noexcept {
    return static_cast<std::uint32_t>(table)<4;
}
inline bool Tcp(Table table) noexcept { return table==Table::Tcp4 || table==Table::Tcp6; }
inline bool V6(Table table) noexcept { return table==Table::Tcp6 || table==Table::Udp6; }
inline bool Zero(const Address& value) noexcept { return value==Address{}; }
inline bool ValidRow(Table table,const Row& row) noexcept {
    if(!ValidTable(table) || row.family!=(V6(table)?6u:4u) ||
       row.protocol!=(Tcp(table)?6u:17u) || row.local_port>65535 || row.remote_port>65535)
        return false;
    if(!V6(table)) {
        for(std::size_t i=4;i<16;++i)if(row.local[i] || row.remote[i])return false;
        if(row.local_scope || row.remote_scope)return false;
    }
    if(Tcp(table))return row.tcp_state>=1 && row.tcp_state<=12 &&
        (row.tcp_state!=2 || (Zero(row.remote) && row.remote_scope==0 && row.remote_port==0));
    return row.tcp_state==0 && Zero(row.remote) && row.remote_scope==0 && row.remote_port==0;
}
// Match only the five fixed tuples and wildcard binds which can conflict with
// them. The existing listener also rejects an IPv6 TCP wildcard at port 7899;
// retain that explicit extra conflict without inventing a sixth owned endpoint.
inline bool Relevant(Table table,const Row& row,std::uint32_t& endpoint,bool& wildcard) noexcept {
    endpoint=kNoEndpoint;wildcard=Zero(row.local);
    if(!ValidTable(table))return false;
    const bool exact=row.local==(V6(table)?kLoopback6:kLoopback4);
    if(!wildcard && !exact)return false;
    if(table==Table::Tcp4 && (row.local_port==7898 || row.local_port==7899)) {
        endpoint=row.local_port==7898?0u:1u;return true;
    }
    if(table==Table::Tcp6) {
        if(row.local_port==7898){endpoint=3;return true;}
        return wildcard && row.local_port==7899;
    }
    if(row.local_port!=7898)return false;
    endpoint=table==Table::Udp4?2u:4u;return true;
}
inline std::uint32_t RowReasons(Table table,const Row& row,std::uint32_t expected_pid,
                                std::uint32_t endpoint,bool wildcard) noexcept {
    std::uint32_t reasons=0;
    if(wildcard)reasons|=Wildcard;
    if(Tcp(table) && row.tcp_state!=2)reasons|=NonListeningTcp; // MIB LISTEN=2.
    if(expected_pid && row.owner_pid!=expected_pid)reasons|=UnexpectedPid;
    if(V6(table) && row.local_scope)reasons|=Ipv6Scope;
    if(!ValidRow(table,row))reasons|=Malformed;
    if(endpoint==kNoEndpoint)reasons|=UnsupportedWildcard;
    return reasons;
}
inline void Increment(Snapshot& snapshot,std::uint32_t& value) noexcept {
    if(value==std::numeric_limits<std::uint32_t>::max()) {
        snapshot.count_overflow=true;snapshot.reasons|=CountOverflow;
    } else ++value;
}
inline void ObserveRow(Snapshot& snapshot,Table table,const Row& row) noexcept {
    if(!ValidTable(table)) {
        snapshot.malformed=true;snapshot.reasons|=Malformed;return;
    }
    auto& status=snapshot.tables[static_cast<std::size_t>(table)];
    Increment(snapshot,status.scanned_rows);
    const bool valid=ValidRow(table,row);
    if(!valid) {
        snapshot.malformed=true;snapshot.reasons|=Malformed;
        Increment(snapshot,status.malformed_rows);
    }
    std::uint32_t endpoint=kNoEndpoint;bool wildcard=false;
    if(!Relevant(table,row,endpoint,wildcard))return;
    Increment(snapshot,status.matched_rows);Increment(snapshot,snapshot.matched_rows);
    if(endpoint<5)Increment(snapshot,wildcard?snapshot.wildcards[endpoint]:snapshot.exact[endpoint]);
    const auto reasons=RowReasons(table,row,snapshot.expected_pid,endpoint,wildcard);
    snapshot.reasons|=reasons;
    if(snapshot.retained_rows>=kCapacity) {
        snapshot.truncated=true;snapshot.reasons|=Truncated;return;
    }
    snapshot.rows[snapshot.retained_rows++]={table,row,endpoint,reasons};
}
inline bool StructureValid(const Snapshot& snapshot) noexcept {
    if(snapshot.retained_rows>kCapacity || snapshot.finished_ms<snapshot.started_ms ||
       snapshot.retained_rows>snapshot.matched_rows ||
       snapshot.truncated!=(snapshot.matched_rows>snapshot.retained_rows) ||
       ((snapshot.reasons&Truncated)!=0)!=snapshot.truncated ||
       ((snapshot.reasons&CountOverflow)!=0)!=snapshot.count_overflow ||
       ((snapshot.reasons&Malformed)!=0)!=snapshot.malformed || snapshot.reasons>255u)
        return false;
    std::array<std::uint64_t,5> exact{},wildcards{};
    std::array<std::uint64_t,4> retained_by_table{};
    std::uint32_t retained_reasons=0;
    for(std::size_t i=0;i<snapshot.retained_rows;++i) {
        const auto& record=snapshot.rows[i];
        std::uint32_t endpoint=kNoEndpoint;bool wildcard=false;
        if(!Relevant(record.table,record.value,endpoint,wildcard) || record.endpoint!=endpoint ||
           record.reasons!=RowReasons(record.table,record.value,snapshot.expected_pid,endpoint,wildcard))return false;
        ++retained_by_table[static_cast<std::size_t>(record.table)];retained_reasons|=record.reasons;
        if(endpoint<5)++(wildcard?wildcards[endpoint]:exact[endpoint]);
    }
    if((snapshot.reasons&retained_reasons)!=retained_reasons)return false;
    std::uint64_t matched=0;bool malformed_rows=false;
    for(std::size_t i=0;i<4;++i) {
        const auto& table=snapshot.tables[i];matched+=table.matched_rows;
        malformed_rows=malformed_rows || table.malformed_rows!=0;
        if(table.query_calls>5 || table.malformed_rows>table.scanned_rows ||
           table.matched_rows>table.scanned_rows || retained_by_table[i]>table.matched_rows ||
           (!table.attempted && (table.query_calls || table.size_error || table.error || table.shape_error ||
                table.capacity_bytes || table.returned_bytes || table.reported_rows || table.scanned_rows ||
                table.matched_rows || table.malformed_rows)))return false;
    }
    if(malformed_rows && !snapshot.malformed)return false;
    if(!snapshot.count_overflow && matched!=snapshot.matched_rows)return false;
    for(std::size_t i=0;i<5;++i) {
        if(snapshot.exact[i]<exact[i] || snapshot.wildcards[i]<wildcards[i])return false;
        if(!snapshot.truncated && (snapshot.exact[i]!=exact[i] || snapshot.wildcards[i]!=wildcards[i]))return false;
    }
    return true;
}
inline bool Complete(const Snapshot& snapshot) noexcept {
    if(!StructureValid(snapshot) || snapshot.truncated || snapshot.malformed || snapshot.count_overflow)return false;
    for(const auto& table:snapshot.tables) {
        if(!table.attempted || table.query_calls<2 || table.size_error!=122 || table.error ||
           table.shape_error || table.capacity_bytes<4 || table.capacity_bytes>4u*1024u*1024u ||
           table.returned_bytes<4 || table.returned_bytes>table.capacity_bytes ||
           table.reported_rows!=table.scanned_rows)return false;
    }
    return true;
}
inline bool Released(const Snapshot& snapshot) noexcept {
    return Complete(snapshot) && snapshot.matched_rows==0 && snapshot.reasons==0;
}
inline bool OwnedExactly(const Snapshot& snapshot) noexcept {
    if(!snapshot.expected_pid || !Complete(snapshot) || snapshot.reasons)return false;
    for(std::size_t i=0;i<5;++i)if(snapshot.exact[i]!=1 || snapshot.wildcards[i])return false;
    return snapshot.matched_rows==5;
}
inline std::string HexAddress(const Address& address) {
    constexpr char digits[]="0123456789ABCDEF";
    std::string text;text.reserve(32);
    for(auto byte:address){text.push_back(digits[byte>>4]);text.push_back(digits[byte&15]);}
    return text;
}
inline std::string Serialize(const Snapshot& snapshot) {
    if(!StructureValid(snapshot))return "CNG_ENDPOINT_SNAPSHOT_V1 valid=0 reason=INVALID_STRUCTURE\n";
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << "CNG_ENDPOINT_SNAPSHOT_V1 valid=1 atomic=0 expected_pid=" << snapshot.expected_pid
        << " started_ms=" << snapshot.started_ms << " finished_ms=" << snapshot.finished_ms
        << " complete=" << Complete(snapshot) << " released=" << Released(snapshot)
        << " owned_exactly=" << OwnedExactly(snapshot) << " retained=" << snapshot.retained_rows
        << " matched=" << snapshot.matched_rows << " truncated=" << snapshot.truncated
        << " malformed=" << snapshot.malformed << " reasons=" << snapshot.reasons << '\n';
    for(std::size_t i=0;i<4;++i) {
        const auto& table=snapshot.tables[i];
        out << "TABLE index=" << i << " attempted=" << table.attempted << " calls=" << table.query_calls
            << " size_error=" << table.size_error << " error=" << table.error
            << " shape_error=" << table.shape_error << " capacity=" << table.capacity_bytes
            << " returned=" << table.returned_bytes << " reported=" << table.reported_rows
            << " scanned=" << table.scanned_rows << " matched=" << table.matched_rows
            << " malformed=" << table.malformed_rows << '\n';
    }
    for(std::size_t i=0;i<5;++i)out << "ENDPOINT index=" << i << " exact=" << snapshot.exact[i]
        << " wildcard=" << snapshot.wildcards[i] << '\n';
    for(std::size_t i=0;i<snapshot.retained_rows;++i) {
        const auto& entry=snapshot.rows[i];const auto& row=entry.value;
        out << "ROW index=" << i << " table=" << static_cast<std::uint32_t>(entry.table)
            << " endpoint=" << entry.endpoint << " family=" << row.family << " protocol=" << row.protocol
            << " local_hex=" << HexAddress(row.local) << " local_scope=" << row.local_scope
            << " local_port=" << row.local_port << " remote_hex=" << HexAddress(row.remote)
            << " remote_scope=" << row.remote_scope << " remote_port=" << row.remote_port
            << " tcp_state=" << row.tcp_state << " owner_pid=" << row.owner_pid
            << " reasons=" << entry.reasons << '\n';
    }
    out << "END CNG_ENDPOINT_SNAPSHOT_V1 source_authenticity=0 pid_attribution=0 hard_deadline=0 production=0\n";
    auto text=out.str();
    if(text.size()>kMaximumTextBytes)return "CNG_ENDPOINT_SNAPSHOT_V1 valid=0 reason=OUTPUT_BOUND\n";
    return text;
}
} // namespace cng::p0::endpoint_diag
