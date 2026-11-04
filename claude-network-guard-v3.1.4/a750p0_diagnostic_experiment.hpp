#pragma once
// Independent diagnostic sequencing. The V3 records and legacy oracle are not
// changed or used to accept this versioned protocol. Stored payloads contain
// only fixed arrays and scalars; parsing strings stay local to the observer.
#include "a750p0_matrix.hpp"
#include "a750p0_event_attribution.hpp"
#include "a750p0_probe_diagnostics_v2.hpp"
#include "a750p0_sixkey_recovery.hpp"
#include <cstring>
#include <ostream>
#include <type_traits>

namespace cng::p0::diagnostic {
inline constexpr std::size_t kMaximumProbeOutputBytes=probe_v2::kMaximumOutputBytes;
// Includes the maximum hex payload and bounded metadata/label fields. This is
// per-record admission arithmetic, not the complete experiment log budget.
inline constexpr std::size_t kMaximumRecordTextBytes=kMaximumProbeOutputBytes*2+1024;

// Passive V4-only UDP listener evidence. This append-only bounded log never
// participates in a Probe verdict or changes the legacy listener protocol.
inline constexpr std::size_t kUdpListenerCapacity=32;
inline constexpr std::uint32_t kUdpListenerMagic=0xC750D701u;
struct UdpListenerRecord {
    std::uint32_t sequence=0,endpoint=0,local_source=0;
    std::uint64_t socket_raw=0,recv_started=0,recv_finished=0,ack_started=0,ack_finished=0;
    std::int32_t recv_result=-1,peer_size=0,ack_result=-1;
    std::uint32_t recv_error=0,ack_error=0,peer_family=0,peer_scope=0;
    std::uint32_t peer_port=0,payload_bytes=0;
    bool peer_parsed=false,ping_matches=false,ack_attempted=false;
    std::array<unsigned char,16> peer_address{};
    std::array<unsigned char,128> peer_raw{};
    std::array<unsigned char,128> payload{};
};
struct UdpListenerObservation {
    std::uint32_t magic=kUdpListenerMagic,version=1,bytes=static_cast<std::uint32_t>(sizeof(UdpListenerObservation));
    std::uint32_t capacity=static_cast<std::uint32_t>(kUdpListenerCapacity),count=0;
    std::uint32_t parent_pid=0,listener_pid=0,service_error=0,socket_close_error=0,winsock_cleanup_error=0;
    std::uint64_t parent_created=0,listener_created=0,started=0,finished=0;
    std::uint64_t receive_attempts=0,would_block=0,dropped_records=0;
    bool overflow=false,producer_started=false,sealed=false;
    std::array<UdpListenerRecord,kUdpListenerCapacity> records{};
};
static_assert(std::is_trivially_copyable_v<UdpListenerObservation> &&
              std::is_standard_layout_v<UdpListenerObservation>);
inline void AppendUdpListenerRecord(UdpListenerObservation& out,const UdpListenerRecord& record) noexcept {
    if(out.count>=out.records.size()) {
        out.overflow=true;++out.dropped_records;return;
    }
    out.records[out.count]=record;
    out.records[out.count].sequence=out.count;
    ++out.count;
}
inline bool UdpListenerRecordComplete(const UdpListenerRecord& row) noexcept {
    if((row.endpoint!=2 && row.endpoint!=4) || row.local_source!=1 || !row.socket_raw ||
       row.socket_raw==~std::uint64_t{0} || !row.recv_started || row.recv_finished<row.recv_started ||
       row.recv_result!=static_cast<std::int32_t>(probe_v2::kPingBytes) || row.recv_error ||
       row.payload_bytes!=probe_v2::kPingBytes || !row.peer_parsed || !row.ping_matches ||
       !row.ack_attempted || row.ack_started<row.recv_finished || row.ack_finished<row.ack_started ||
       row.ack_result!=static_cast<std::int32_t>(probe_v2::kAckBytes) || row.ack_error ||
       !row.peer_port || row.peer_port>65535 || row.peer_scope)return false;
    constexpr char ping[]="CNG_LAB_PING_001";
    if(std::memcmp(row.payload.data(),ping,sizeof(ping)-1)!=0)return false;
    const bool v6=row.endpoint==4;
    if(row.peer_family!=(v6?6u:4u) || row.peer_size!=(v6?28:16))return false;
    const auto& raw=row.peer_raw;
    if(raw[0]!=(v6?23u:2u) || raw[1]!=0 ||
       (static_cast<std::uint32_t>(raw[2])*256u+raw[3])!=row.peer_port)return false;
    for(std::size_t i=0;i<row.peer_address.size();++i) {
        const unsigned char expected=v6?static_cast<unsigned char>(i==15?1:0):
            static_cast<unsigned char>(i==0?127:(i==3?1:0));
        if(row.peer_address[i]!=expected || (v6?raw[8+i]:(i<4?raw[4+i]:expected))!=expected)return false;
    }
    if(v6 && (raw[24] || raw[25] || raw[26] || raw[27]))return false;
    return true;
}
inline bool UdpListenerObservationComplete(const UdpListenerObservation& out,
        std::uint32_t parent_pid,std::uint64_t parent_created,
        std::uint32_t listener_pid,std::uint64_t listener_created,bool stable_delivery) noexcept {
    if(!stable_delivery || out.magic!=kUdpListenerMagic || out.version!=1 ||
       out.bytes!=sizeof(UdpListenerObservation) || out.capacity!=out.records.size() ||
       !parent_pid || !parent_created || !listener_pid || !listener_created ||
       out.parent_pid!=parent_pid || out.parent_created!=parent_created ||
       out.listener_pid!=listener_pid || out.listener_created!=listener_created ||
       !out.producer_started || !out.sealed || out.started<listener_created ||
       out.started<parent_created || !out.started || out.finished<out.started ||
       out.finished-out.started>1800000000ULL || out.service_error || out.socket_close_error ||
       out.winsock_cleanup_error || out.overflow || out.dropped_records ||
       out.count>out.records.size() || out.would_block>out.receive_attempts ||
       out.receive_attempts-out.would_block!=out.count)return false;
    std::uint64_t previous=out.started;
    for(std::size_t i=0;i<out.count;++i) {
        const auto& row=out.records[i];
        if(row.sequence!=i || !UdpListenerRecordComplete(row) || row.recv_started<previous ||
           row.ack_finished>out.finished)return false;
        previous=row.ack_finished;
    }
    return true;
}
inline void WriteUdpListenerObservation(std::ostream& out,const UdpListenerObservation& report,
                                       bool snapshot_present,bool complete,bool ready_snapshot_verified=false) {
    out << "A750P0_DIAGNOSTIC_V4_UDP_LISTENER snapshot_present=" << snapshot_present
        << " complete=" << complete << " magic=" << report.magic << " version=" << report.version
        << " bytes=" << report.bytes << " capacity=" << report.capacity << " count=" << report.count
        << " parent_pid=" << report.parent_pid << " parent_creation=" << report.parent_created
        << " listener_pid=" << report.listener_pid << " listener_creation=" << report.listener_created
        << " producer_started=" << report.producer_started << " sealed=" << report.sealed
        << " started_filetime=" << report.started << " finished_filetime=" << report.finished
        << " receive_attempts=" << report.receive_attempts << " would_block=" << report.would_block
        << " dropped_records=" << report.dropped_records << " overflow=" << report.overflow
        << " service_error=" << report.service_error << " socket_close_error=" << report.socket_close_error
        << " winsock_cleanup_error=" << report.winsock_cleanup_error
        << " ready_snapshot_verified=" << ready_snapshot_verified
        << " client_pid_attribution=0 local_source=BOUND_CONFIGURATION\n";
    constexpr char digits[]="0123456789ABCDEF";
    const auto hex=[&](const unsigned char* bytes,std::size_t count) {
        for(std::size_t i=0;i<count;++i)out << digits[bytes[i]>>4] << digits[bytes[i]&15];
    };
    for(std::size_t i=0;i<report.count && i<report.records.size();++i) {
        const auto& row=report.records[i];
        out << "A750P0_DIAGNOSTIC_V4_UDP_DATAGRAM index=" << i << " sequence=" << row.sequence
            << " endpoint=" << row.endpoint << " socket_raw=" << row.socket_raw
            << " local_source=" << row.local_source << " local_family=" << (row.endpoint==4?6:4)
            << " local_scope=0 local_port=7898 local_address=" << (row.endpoint==4?"::1":"127.0.0.1")
            << " recv_started_filetime=" << row.recv_started << " recv_finished_filetime=" << row.recv_finished
            << " recv_result=" << row.recv_result << " recv_error=" << row.recv_error
            << " peer_size=" << row.peer_size << " peer_parsed=" << row.peer_parsed
            << " peer_family=" << row.peer_family << " peer_port=" << row.peer_port
            << " peer_scope=" << row.peer_scope << " peer_address_hex=";
        hex(row.peer_address.data(),row.peer_address.size());out << " peer_raw_hex=";
        const std::size_t peer=row.peer_size>0?static_cast<std::size_t>(row.peer_size):0;
        hex(row.peer_raw.data(),peer<row.peer_raw.size()?peer:row.peer_raw.size());
        out << " payload_bytes=" << row.payload_bytes << " payload_hex=";
        hex(row.payload.data(),row.payload_bytes<row.payload.size()?row.payload_bytes:row.payload.size());
        out << " ping_matches=" << row.ping_matches << " ack_attempted=" << row.ack_attempted
            << " ack_started_filetime=" << row.ack_started << " ack_finished_filetime=" << row.ack_finished
            << " ack_result=" << row.ack_result << " ack_error=" << row.ack_error << '\n';
    }
}

struct ProbeRecord {
    std::uint32_t invocation=0,exit_code=0xFFFFFFFFu,output_size=0;
    std::uint32_t process_id=0;
    std::uint64_t process_created=0,started_utc=0,finished_utc=0;
    bool output_truncated=false,output_partial=false,process_timed_out=false;
    std::uint32_t primary_error=0,cleanup_error=0;
    std::array<char,128> primary_label{};
    std::array<char,kMaximumProbeOutputBytes> output{};
};
static_assert(std::is_trivially_copyable_v<ProbeRecord> &&
              std::is_standard_layout_v<ProbeRecord>);

inline bool OutputLengthValid(const ProbeRecord& row) noexcept {
    return row.output_size>0 && row.output_size<=row.output.size();
}
inline bool OutputComplete(const ProbeRecord& row) noexcept {
    return OutputLengthValid(row) && !row.output_truncated && !row.output_partial;
}

struct ProbeVerdict {
    bool matched=false,schema_valid=false,diagnostics_complete=false;
    const char* reason="INVALID_CASE";
    std::uint32_t wsa_error=0;
    probe_v2::Stage failure_stage=probe_v2::Stage::None;
    bool attribution_proved=false;
};

inline constexpr char kObservationMismatchLabel[]="A750P0_OBSERVATION_BEHAVIOR_MISMATCH";
inline bool CompleteBehaviorMismatch(const ProbeVerdict& verdict) noexcept {
    return !verdict.matched && verdict.schema_valid && verdict.diagnostics_complete &&
        verdict.reason && std::strcmp(verdict.reason,"EXPECTED_BEHAVIOR_MISMATCH")==0;
}

inline ProbeVerdict EvaluateProbeRecord(const PlannedCase& planned,
                                       const ProbeRecord& row) noexcept {
    ProbeVerdict verdict;
    if(!ValidCase(planned))return verdict;
    const auto invocation=static_cast<std::size_t>(planned.phase)*10+
        planned.endpoint*2+static_cast<std::size_t>(planned.identity);
    if(row.invocation!=invocation){verdict.reason="INVOCATION_MISMATCH";return verdict;}
    if(!OutputLengthValid(row)){verdict.reason="OUTPUT_LENGTH_INVALID";return verdict;}
    if(!OutputComplete(row)){verdict.reason="OUTPUT_PARTIAL_OR_TRUNCATED";return verdict;}
    try {
        probe_v2::Packet packet;
        if(!probe_v2::Parse(std::string(row.output.data(),row.output_size),packet)) {
            verdict.reason="DIAGNOSTIC_PROTOCOL_INVALID";return verdict;
        }
        verdict.schema_valid=true;
        const auto assessment=probe_v2::Assess(packet);
        verdict.diagnostics_complete=assessment.diagnostics_complete;
        verdict.wsa_error=assessment.wsa_error;
        verdict.failure_stage=assessment.failure_stage;
        const auto identity=planned.identity==Identity::Target?
            probe_v2::Identity::Target:probe_v2::Identity::NonTarget;
        if(packet.identity!=identity || static_cast<std::size_t>(packet.endpoint)!=planned.endpoint) {
            verdict.reason="DIAGNOSTIC_IDENTITY_OR_ENDPOINT_MISMATCH";return verdict;
        }
        if(!row.process_id || !row.process_created || row.started_utc<row.process_created ||
           row.finished_utc<row.started_utc) {
            verdict.reason="PROCESS_IDENTITY_OR_TIME_INVALID";return verdict;
        }
        if(row.process_timed_out){verdict.reason="PROCESS_TIMEOUT";return verdict;}
        if(row.primary_error || row.primary_label[0]) {
            verdict.reason="PROBE_PROCESS_PRIMARY_ERROR";return verdict;
        }
        if(row.cleanup_error){verdict.reason="PROBE_PROCESS_CLEANUP_ERROR";return verdict;}
        if(!assessment.valid || row.exit_code!=static_cast<std::uint32_t>(assessment.ExitCode())) {
            verdict.reason="DIAGNOSTIC_EXIT_MISMATCH";return verdict;
        }
        if(!assessment.diagnostics_complete) {
            verdict.reason="DIAGNOSTIC_CLEANUP_INCOMPLETE";return verdict;
        }
        verdict.matched=planned.expect_success?assessment.TransportSucceeded():
            assessment.ConsistentWithExpectedBlock();
        verdict.reason=verdict.matched?(planned.expect_success?"SUCCESS_CONSISTENT":
            "ACCESS_DENIED_CONSISTENT_BUT_UNATTRIBUTED"):"EXPECTED_BEHAVIOR_MISMATCH";
    } catch(...) {verdict.reason="DIAGNOSTIC_REVIEW_EXCEPTION";}
    return verdict;
}

// Always preserve the bounded bytes, even for a failed/partial record. The
// length and capture flags are independent; clamping an invalid shared length
// never makes the record complete or eligible for a successful verdict.
inline bool WriteProbeRecord(std::ostream& out,std::uint32_t phase,
                             const ProbeRecord& row) {
    const bool length_valid=OutputLengthValid(row);
    const bool complete=phase<3 && OutputComplete(row);
    out << "A750P0_DIAGNOSTIC_V4_PROBE phase=" << phase
        << " invocation=" << row.invocation << " pid=" << row.process_id
        << " creation_filetime=" << row.process_created
        << " started_filetime=" << row.started_utc << " finished_filetime=" << row.finished_utc
        << " exit=" << row.exit_code << " output_bytes=" << row.output_size
        << " output_length_valid=" << (length_valid?1:0) << " output_complete=" << (complete?1:0)
        << " output_truncated=" << (row.output_truncated?1:0) << " output_partial=" << (row.output_partial?1:0)
        << " process_timed_out=" << (row.process_timed_out?1:0)
        << " primary_error=" << row.primary_error << " cleanup_error=" << row.cleanup_error
        << " primary_label_hex=";
    constexpr char digits[]="0123456789ABCDEF";
    for(const char ch:row.primary_label) {
        if(!ch)break;
        const auto value=static_cast<unsigned char>(ch);
        out << digits[value>>4] << digits[value&15];
    }
    out << " output_hex=";
    const std::size_t stored=row.output_size<row.output.size()?row.output_size:row.output.size();
    for(std::size_t i=0;i<stored;++i) {
        const auto value=static_cast<unsigned char>(row.output[i]);
        out << digits[value>>4] << digits[value&15];
    }
    out << '\n';
    return complete && out.good();
}

struct PhaseExecution {
    ProcessEvidence process{};
    Phase phase=Phase::Baseline;
    bool completed=false,process_stopped=false,job_empty=false;
    // Full observation is distinct from strict behavioral completion. Keeping
    // completed false after any mismatch also excludes the legacy correlator.
    bool observations_complete=false;
    bool close_attempted=false,close_completed=false;
    std::uint32_t close_error=0,worker_error=0,supervisor_error=0,cleanup_error=0;
    ApiStatus transaction_abort{};
    std::array<std::uint64_t,4> filter_ids{};
    std::uint32_t count=0;
    std::array<ProbeRecord,10> records{};
    std::array<char,256> primary_label{};
    std::array<char,128> observation_stop_label{};
};
static_assert(std::is_trivially_copyable_v<PhaseExecution> &&
              std::is_standard_layout_v<PhaseExecution>);

// Keep the first behavior mismatch and the subsequent reason observation had
// to stop independently. The latter is bounded and never authorizes progress.
inline bool RetainObservationStop(PhaseExecution& trace,const char* text) noexcept {
    if(std::strncmp(trace.primary_label.data(),kObservationMismatchLabel,trace.primary_label.size())!=0)
        return false;
    if(trace.observation_stop_label[0])return true;
    if(!text || !text[0])text="A750P0_UNSPECIFIED_OBSERVATION_STOP";
    std::size_t i=0;
    for(;i+1<trace.observation_stop_label.size() && text[i];++i)
        trace.observation_stop_label[i]=text[i];
    trace.observation_stop_label[i]='\0';
    return true;
}

inline bool ObservationRowFollowsPrefix(const PhaseExecution& trace,std::size_t index) noexcept {
    if(index>=trace.records.size() || index>=trace.count)return false;
    const auto& row=trace.records[index];
    if(index && row.started_utc<=trace.records[index-1].finished_utc)return false;
    for(std::size_t j=0;j<index;++j)
        if(row.process_id==trace.records[j].process_id &&
           row.process_created==trace.records[j].process_created)return false;
    return true;
}

// An incomplete diagnostic phase may still provide a bounded window for raw
// existing-event reads. Delivery, capture and identity/time checks remain
// mandatory, while protocol/behavior verdicts do not admit or reject this raw
// observation. The complete four-case correlator still uses ActiveEventWindow.
inline EventWindow PartialActiveEventWindow(const PhaseExecution& trace) noexcept {
    EventWindow window;
    if(trace.phase!=Phase::Active || !trace.process.VerifiedDelivery() ||
       !trace.process_stopped || !trace.job_empty || trace.worker_error ||
       trace.supervisor_error || trace.cleanup_error || trace.observation_stop_label[0] ||
       !trace.count || trace.count>trace.records.size())return window;
    for(std::size_t i=0;i<trace.count;++i) {
        const auto& row=trace.records[i];
        if(row.invocation!=10+i || !row.process_id || !row.process_created ||
           row.started_utc<row.process_created || row.finished_utc<row.started_utc ||
           !OutputComplete(row) || row.process_timed_out || row.primary_error ||
           row.primary_label[0] || row.cleanup_error ||
           (i && row.started_utc<=trace.records[i-1].finished_utc))return window;
        for(std::size_t j=0;j<i;++j)
            if(row.process_id==trace.records[j].process_id &&
               row.process_created==trace.records[j].process_created)return window;
    }
    const auto start=trace.records[0].started_utc;
    const auto end=trace.records[trace.count-1].finished_utc;
    if(!start || end<=start || end-start>600000000ULL)return window;
    window.start=start;window.end=end;window.valid=true;
    return window;
}

// V4-only parallel copy of the local fields from the SAME enumeration row.
// Legacy TypedEvent and its complete-phase correlator remain unchanged.
inline constexpr std::uint32_t kEventLocalAddressFlag=0x2,kEventLocalPortFlag=0x8,
    kEventScopeFlag=0x80;
struct LocalEventTuple {
    std::uint32_t index=0xFFFFFFFFu,raw_flags=0,local_v4=0,scope_id=0;
    std::uint16_t local_port=0;
    std::array<std::uint8_t,16> local_v6{};
    bool copied=false,address_present=false,port_present=false,scope_present=false;
};
struct DetailedEventObservation {
    EventObservation common{};
    bool local_malformed=false;
    std::array<LocalEventTuple,kEventCapacity> local{};
    bool Complete() const noexcept {
        if(!common.Complete() || local_malformed)return false;
        for(std::size_t i=0;i<common.count;++i) {
            const auto& row=local[i];const auto flags=common.records[i].raw_flags;
            if(!row.copied || row.index!=i || row.raw_flags!=flags ||
               row.address_present!=((flags&kEventLocalAddressFlag)!=0) ||
               row.port_present!=((flags&kEventLocalPortFlag)!=0) ||
               row.scope_present!=((flags&kEventScopeFlag)!=0))return false;
        }
        return true;
    }
};
static_assert(std::is_trivially_copyable_v<DetailedEventObservation>);
struct TupleCaseMatch {
    std::uint32_t invocation=0,matches=0,event_index=0xFFFFFFFFu;
    EventMatchCode code=EventMatchCode::Unavailable;
    bool probe_local_complete=false,event_scope_available=false;
};
struct TupleCorrelation {
    std::array<TupleCaseMatch,4> cases{};
    bool process_identity_proved=false,production_authorized=false;
};
inline TupleCorrelation CorrelateObservedLocalTuples(const PhaseExecution& trace,
        const DetailedEventObservation& observed) noexcept {
    TupleCorrelation result;
    for(std::size_t i=0;i<4;++i)result.cases[i].invocation=static_cast<std::uint32_t>(12+i*2);
    const auto window=PartialActiveEventWindow(trace);
    if(!trace.observations_complete || trace.count!=10 || !window.valid || !observed.common.process.VerifiedDelivery() || !observed.Complete() ||
       observed.common.window_start!=window.start || observed.common.window_end!=window.end)return result;
    for(std::size_t i=0;i<4;++i) {
        if(!trace.filter_ids[i])return result;
        for(std::size_t j=0;j<i;++j)if(trace.filter_ids[i]==trace.filter_ids[j])return result;
    }
    for(std::size_t i=0;i<10;++i) {
        const auto verdict=EvaluateProbeRecord(kPlan[10+i],trace.records[i]);
        if(!verdict.matched && !CompleteBehaviorMismatch(verdict))return result;
    }
    try {
        for(std::size_t i=0;i<4;++i) {
            const std::size_t endpoint=i+1,record=endpoint*2;
            const auto& probe=trace.records[record];auto& match=result.cases[i];
            probe_v2::Packet packet;
            if(!probe_v2::Parse(std::string(probe.output.data(),probe.output_size),packet))continue;
            // An assigned port plus a TCP wildcard does not prove the local
            // address. Never substitute the event's address for that Probe.
            const auto& spec=probe_v2::kEndpoints[endpoint];
            if(packet.local_family!=spec.family || packet.local_address!=spec.address ||
               !packet.local_port || packet.local_port>65535)continue;
            match.probe_local_complete=true;
            const std::size_t filter=endpoint==1?1:endpoint==2?2:3;
            const auto layer=endpoint<3?observed.common.layer_v4:observed.common.layer_v6;
            for(std::size_t e=0;e<observed.common.count;++e) {
                const auto& event=observed.common.records[e];const auto& local=observed.local[e];
                if(event.kind!=EventKind::ClassifyDrop ||
                   (event.fields&kRequiredEventFields)!=kRequiredEventFields ||
                   event.timestamp<probe.started_utc || event.timestamp>probe.finished_utc ||
                   event.filter_id!=trace.filter_ids[filter] || event.layer_id!=layer ||
                   event.direction!=0x3901u || !event.loopback ||
                   !SameEventAppId(event.app_id,observed.common.target_app_id) ||
                   !EventEndpointMatches(event,endpoint) || !local.address_present ||
                   !local.port_present || local.local_port!=packet.local_port ||
                   (local.scope_present && local.scope_id!=packet.local_scope))continue;
                bool address=event.ip_version==4?local.local_v4==0x7F000001u:local.local_v6[15]==1;
                if(event.ip_version==6)for(std::size_t b=0;b<15;++b)if(local.local_v6[b])address=false;
                if(!address)continue;
                ++match.matches;match.event_index=static_cast<std::uint32_t>(e);
                match.event_scope_available=local.scope_present;
            }
            match.code=match.matches==1?EventMatchCode::Matched:
                match.matches?EventMatchCode::Ambiguous:EventMatchCode::Missing;
            if(match.matches!=1){match.event_index=0xFFFFFFFFu;match.event_scope_available=false;}
        }
    } catch(...) {
        // No partial successful verdict survives a parser/allocation failure.
        for(auto& match:result.cases){match.matches=0;match.event_index=0xFFFFFFFFu;
            match.code=EventMatchCode::Unavailable;match.event_scope_available=false;}
    }
    return result;
}

template<class Observed> PhaseExecution BindPhaseEvidence(Phase expected,
        const Observed& observed,bool expected_exit) noexcept {
    PhaseExecution result;
    result.phase=expected;
    if(observed.payload_stable)result=observed.payload.phase;
    result.process=BindProcessEvidence(observed,
        observed.payload_stable && observed.payload.completed!=0,expected_exit);
    result.process_stopped=observed.worker_exit_observed;
    result.job_empty=observed.job_empty;
    // Keep payload-side errors if already set. Delivery-side errors are also
    // retained independently in process, including when both sides fail.
    if(!result.worker_error)result.worker_error=observed.worker_error;
    if(!result.supervisor_error)result.supervisor_error=observed.supervisor_error;
    if(!result.cleanup_error)result.cleanup_error=observed.cleanup_error;
    if(!result.process.VerifiedDelivery()) {
        result.completed=false;result.observations_complete=false;
    }
    return result;
}
template<class Observed> RecoveryReport BindRecoveryEvidence(const Observed& observed,
        bool expected_exit) noexcept {
    RecoveryReport result;
    if(observed.payload_stable)result=observed.payload.recovery;
    result.process=BindProcessEvidence(observed,
        observed.payload_stable && observed.payload.completed!=0,expected_exit);
    return result;
}

enum class PipelineError : std::uint32_t {
    None,Preflight,InitialAbsence,Baseline,Active,Close,Recovery,Deadline,Recovered,Listener
};
enum CleanupFailure : std::uint32_t {
    NoCleanupFailure=0,WorkerStopUnverified=1,WriterCloseFailed=2,
    RecoveryObservationFailed=4,ActiveCleanupFailed=8
};
enum ObservationSafetyFailure : std::uint32_t {
    NoObservationSafetyFailure=0,ObservationEvidenceRejected=1,ObservationCloseFailed=2,
    ObservationAbsenceFailed=4,ObservationClockUnverified=8,
    ObservationDeadlineExceeded=16,ObservationListenerFailed=32
};
struct ExperimentReport {
    PipelineError primary=PipelineError::None;
    std::uint32_t cleanup_failures=0;
    std::uint32_t observation_safety_failures=0;
    RecoveryReport initial_absence{},final_absence{};
    std::array<PhaseExecution,3> phases{};
    bool active_attempted=false,final_observer_attempted=false;
    bool recovery_admissible=false,active_elapsed_verified=false;
    bool behavior_matrix_matched=false;
    bool attribution_proved=false,listener_identity_proved=false;
    bool hard_deadline_proved=false,production_authorized=false;
    std::uint32_t listener_checks_passed=0;
    std::uint64_t active_to_absence_ms=0;
    void Latch(PipelineError error) noexcept {
        if(primary==PipelineError::None)primary=error;
    }
};
static_assert(std::is_trivially_copyable_v<ExperimentReport> &&
              std::is_standard_layout_v<ExperimentReport>);

inline bool PhaseTraceMatches(const PhaseExecution& trace,Phase expected) noexcept {
    if(static_cast<std::uint32_t>(expected)>=3 || trace.phase!=expected || trace.primary_label[0] ||
       (trace.process.attempted && !trace.process.VerifiedDelivery()) ||
       !trace.completed || !trace.process_stopped || !trace.job_empty ||
       trace.worker_error || trace.supervisor_error || trace.cleanup_error ||
       trace.transaction_abort.attempted || trace.transaction_abort.error ||
       trace.count!=trace.records.size())return false;
    const auto offset=static_cast<std::size_t>(expected)*10;
    if(expected==Phase::Active) {
        for(std::size_t i=0;i<trace.filter_ids.size();++i) {
            if(!trace.filter_ids[i])return false;
            for(std::size_t j=0;j<i;++j)if(trace.filter_ids[i]==trace.filter_ids[j])return false;
        }
    }
    for(std::size_t i=0;i<trace.records.size();++i) {
        const auto& row=trace.records[i];
        if(!EvaluateProbeRecord(kPlan[offset+i],row).matched)return false;
        for(std::size_t j=0;j<i;++j)
            if(row.process_id==trace.records[j].process_id &&
               row.process_created==trace.records[j].process_created)return false;
    }
    return true;
}

// Admission for the separate observation mode. A fully captured behavior
// mismatch may supply further diagnostic observations, but remains a mismatch.
// Never substitute this gate for PhaseTraceMatches or ActiveEventWindow.
inline bool PhaseObservationComplete(const PhaseExecution& trace,Phase expected) noexcept {
    if(static_cast<std::uint32_t>(expected)>=3 || trace.phase!=expected ||
       !trace.observations_complete || trace.observation_stop_label[0] ||
       !trace.process.VerifiedDelivery() ||
       !trace.process_stopped || !trace.job_empty || trace.worker_error ||
       trace.supervisor_error || trace.cleanup_error || trace.close_error ||
       trace.transaction_abort.attempted || trace.transaction_abort.error ||
       trace.count!=trace.records.size())return false;
    if(expected==Phase::Active) {
        for(std::size_t i=0;i<trace.filter_ids.size();++i) {
            if(!trace.filter_ids[i])return false;
            for(std::size_t j=0;j<i;++j)if(trace.filter_ids[i]==trace.filter_ids[j])return false;
        }
    }
    bool all_matched=true;
    const auto offset=static_cast<std::size_t>(expected)*10;
    for(std::size_t i=0;i<trace.records.size();++i) {
        const auto& row=trace.records[i];
        const auto decision=EvaluateProbeRecord(kPlan[offset+i],row);
        if(!decision.matched) {
            if(!CompleteBehaviorMismatch(decision))return false;
            all_matched=false;
        }
        if(!ObservationRowFollowsPrefix(trace,i))return false;
    }
    const auto start=trace.records[0].started_utc;
    const auto end=trace.records.back().finished_utc;
    if(!start || end<=start || end-start>600000000ULL || trace.completed!=all_matched)return false;
    return all_matched?!trace.primary_label[0]:
        std::strncmp(trace.primary_label.data(),kObservationMismatchLabel,trace.primary_label.size())==0;
}

// The backend must return stable partial phase evidence rather than throw it
// away. Regardless of active-phase success, the independent six-key observer
// runs before any recovered probe; no timeout is accepted as a block.
template<class Backend> ExperimentReport RunThreePhases(Backend& api) noexcept {
    ExperimentReport report;
    report.phases[1].phase=Phase::Active;
    report.phases[2].phase=Phase::Recovered;
    try {api.Preflight();}
    catch(...) {report.Latch(PipelineError::Preflight);return report;}
    try {report.initial_absence=api.ObserveRecovery();}
    catch(...) {report.Latch(PipelineError::InitialAbsence);return report;}
    if(!report.initial_absence.AllAbsent()) {
        report.Latch(PipelineError::InitialAbsence);return report;
    }
    try {api.VerifyListeners();++report.listener_checks_passed;}
    catch(...) {report.Latch(PipelineError::Listener);return report;}
    try {report.phases[0]=api.RunPhase(Phase::Baseline);}
    catch(...) {report.Latch(PipelineError::Baseline);return report;}
    if(!PhaseTraceMatches(report.phases[0],Phase::Baseline)) {
        report.Latch(PipelineError::Baseline);return report;
    }
    try {api.VerifyListeners();++report.listener_checks_passed;}
    catch(...) {report.Latch(PipelineError::Listener);return report;}
    report.active_attempted=true;
    try {report.phases[1]=api.RunPhase(Phase::Active);}
    catch(...) {report.Latch(PipelineError::Active);}
    const auto& active=report.phases[1];
    if(!PhaseTraceMatches(active,Phase::Active))report.Latch(PipelineError::Active);
    if(!active.process_stopped || !active.job_empty)report.cleanup_failures|=WorkerStopUnverified;
    if(active.cleanup_error || active.transaction_abort.error)report.cleanup_failures|=ActiveCleanupFailed;
    if(!active.close_attempted || !active.close_completed || active.close_error) {
        report.cleanup_failures|=WriterCloseFailed;report.Latch(PipelineError::Close);
    }
    report.final_observer_attempted=true;
    try {report.final_absence=api.ObserveRecovery();}
    catch(...) {
        report.cleanup_failures|=RecoveryObservationFailed;report.Latch(PipelineError::Recovery);
    }
    if(!report.final_absence.AllAbsent()) {
        report.cleanup_failures|=RecoveryObservationFailed;report.Latch(PipelineError::Recovery);
    }
    try {
        report.active_to_absence_ms=api.ActiveElapsedMs();
        if(report.active_to_absence_ms>=60000)report.Latch(PipelineError::Deadline);
    } catch(...) {report.Latch(PipelineError::Deadline);}
    if(report.primary!=PipelineError::None || report.cleanup_failures)return report;
    try {api.VerifyListeners();++report.listener_checks_passed;}
    catch(...) {report.Latch(PipelineError::Listener);return report;}
    try {report.phases[2]=api.RunPhase(Phase::Recovered);}
    catch(...) {report.Latch(PipelineError::Recovered);return report;}
    if(!PhaseTraceMatches(report.phases[2],Phase::Recovered)) {
        report.Latch(PipelineError::Recovered);return report;
    }
    report.behavior_matrix_matched=true;
    return report;
}

// Explicit diagnostic-only alternative. Baseline still must strictly match.
// Complete Active observations may continue to recovered observations only
// after every independent close/recovery/clock/listener safety gate passes.
// A latched behavior error never authorizes or masks a failed safety gate.
template<class Backend> ExperimentReport RunThreePhaseObservations(Backend& api) noexcept {
    ExperimentReport report;
    report.phases[1].phase=Phase::Active;
    report.phases[2].phase=Phase::Recovered;
    try {api.Preflight();}
    catch(...) {report.Latch(PipelineError::Preflight);return report;}
    try {report.initial_absence=api.ObserveRecovery();}
    catch(...) {report.Latch(PipelineError::InitialAbsence);return report;}
    if(!report.initial_absence.process.VerifiedDelivery() || !report.initial_absence.AllAbsent()) {
        report.Latch(PipelineError::InitialAbsence);return report;
    }
    try {api.VerifyListeners();++report.listener_checks_passed;}
    catch(...) {report.Latch(PipelineError::Listener);return report;}
    try {report.phases[0]=api.RunPhase(Phase::Baseline);}
    catch(...) {report.Latch(PipelineError::Baseline);return report;}
    if(!PhaseObservationComplete(report.phases[0],Phase::Baseline) ||
       !PhaseTraceMatches(report.phases[0],Phase::Baseline)) {
        report.Latch(PipelineError::Baseline);return report;
    }
    try {api.VerifyListeners();++report.listener_checks_passed;}
    catch(...) {report.Latch(PipelineError::Listener);return report;}
    report.active_attempted=true;
    try {report.phases[1]=api.RunPhase(Phase::Active);}
    catch(...) {report.Latch(PipelineError::Active);}
    const auto& active=report.phases[1];
    bool recovery_admissible=PhaseObservationComplete(active,Phase::Active);
    if(!recovery_admissible)report.observation_safety_failures|=ObservationEvidenceRejected;
    const bool active_matched=PhaseTraceMatches(active,Phase::Active);
    if(!active_matched)report.Latch(PipelineError::Active);
    if(!active.process_stopped || !active.job_empty)report.cleanup_failures|=WorkerStopUnverified;
    if(active.cleanup_error || active.transaction_abort.error)report.cleanup_failures|=ActiveCleanupFailed;
    if(!active.close_attempted || !active.close_completed || active.close_error) {
        recovery_admissible=false;
        report.observation_safety_failures|=ObservationCloseFailed;
        report.cleanup_failures|=WriterCloseFailed;report.Latch(PipelineError::Close);
    }
    report.final_observer_attempted=true;
    try {report.final_absence=api.ObserveRecovery();}
    catch(...) {
        recovery_admissible=false;
        report.observation_safety_failures|=ObservationAbsenceFailed;
        report.cleanup_failures|=RecoveryObservationFailed;report.Latch(PipelineError::Recovery);
    }
    if(!report.final_absence.process.VerifiedDelivery() || !report.final_absence.AllAbsent()) {
        recovery_admissible=false;
        report.observation_safety_failures|=ObservationAbsenceFailed;
        report.cleanup_failures|=RecoveryObservationFailed;report.Latch(PipelineError::Recovery);
    }
    try {
        report.active_to_absence_ms=api.ActiveElapsedMs();
        report.active_elapsed_verified=true;
        if(report.active_to_absence_ms>=60000) {
            report.observation_safety_failures|=ObservationDeadlineExceeded;
            recovery_admissible=false;report.Latch(PipelineError::Deadline);
        }
    } catch(...) {
        report.observation_safety_failures|=ObservationClockUnverified;
        recovery_admissible=false;report.Latch(PipelineError::Deadline);
    }
    if(!recovery_admissible || report.cleanup_failures)return report;
    try {api.VerifyListeners();++report.listener_checks_passed;}
    catch(...) {
        report.observation_safety_failures|=ObservationListenerFailed;
        report.Latch(PipelineError::Listener);return report;
    }
    report.recovery_admissible=true;
    try {report.phases[2]=api.RunPhase(Phase::Recovered);}
    catch(...) {report.Latch(PipelineError::Recovered);return report;}
    if(!PhaseObservationComplete(report.phases[2],Phase::Recovered) ||
       !PhaseTraceMatches(report.phases[2],Phase::Recovered)) {
        report.Latch(PipelineError::Recovered);return report;
    }
    report.behavior_matrix_matched=active_matched;
    return report;
}
} // namespace cng::p0::diagnostic
