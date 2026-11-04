#pragma once
// Separate fixed TCP4 address observations after a verified clean listener stop.
// Both fixed destinations and wildcard conflicts retain every TCP state.
// TIME_WAIT is retained and never satisfies the existing Released predicate.
// This records sampled absence, not a TCP lifetime, PID or OS deadline proof.
#include "a750p0_address_listener_v1.hpp"
#include "a750p0_sixkey_recovery.hpp"
#include <array>
#include <cstdint>
#include <memory>
#include <type_traits>
#include <utility>

namespace cng::p0::address_drain_v1 {
inline constexpr std::size_t kCapacity=31;
inline constexpr std::uint64_t kMaximumDurationMs=150000;
inline constexpr std::uint32_t kIntervalMs=5000,kObservationBudgetMs=6000;
inline constexpr std::uint64_t kFiletimePerMs=10000;

struct Clock {std::uint64_t ms=0,utc=0;};
struct StopEvidence {
    std::uint32_t listener_pid=0;
    std::uint64_t listener_created=0;
    bool attempted=false,no_child_created=false,process_stopped=false,job_empty=false;
    bool forced_termination=false;
    bool identity_verified=false,evidence_captured=false,evidence_complete=false;
    std::uint32_t exit_code=0xFFFFFFFFu,signal_error=0,terminate_error=0,wait_error=0;
    std::uint32_t job_error=0,close_error=0,service_error=0,socket_close_error=0;
    std::uint32_t winsock_cleanup_error=0,endpoint_query_error=0,evidence_error=0;
    bool Clean() const noexcept {
        return listener_pid && listener_created && attempted && !no_child_created &&
            process_stopped && job_empty && identity_verified && evidence_captured && evidence_complete &&
            !forced_termination && exit_code==0 &&
            !signal_error && !terminate_error && !wait_error && !job_error && !close_error &&
            !service_error && !socket_close_error && !winsock_cleanup_error && !endpoint_query_error && !evidence_error;
    }
};
struct Observation {
    ProcessEvidence process{};
    address_listener_v1::EndpointSnapshot snapshot{};
    std::uint32_t listener_pid=0;
    std::uint64_t listener_created=0,started_utc=0,finished_utc=0;
    bool payload_present=false;
};
struct Sample {
    Observation observation{};
    // Initial capture predates Run: parent_before deliberately remains zero.
    Clock parent_before{},parent_after{};
    bool initial=false;
};
enum class StopCode : std::uint32_t {
    NotStarted,StopUnverified,ObservationIncomplete,ClockUnverified,
    UnexpectedResidual,ObservedEmpty,TimeBudget,Capacity,WaitUnverified,
    ObservationBudget
};
struct Report {
    StopEvidence stop{};
    std::array<Sample,kCapacity> samples{};
    std::uint32_t count=0;
    StopCode code=StopCode::NotStarted;
    std::uint64_t origin_ms=0,origin_utc=0,finished_ms=0,finished_utc=0;
    bool attempted=false,history_complete=false,observed_empty=false;
    // The immediate snapshot is a historical observation and is not rewritten.
    bool initial_released=false;
    bool process_identity_proved=false,hard_deadline_proved=false,production_authorized=false;
};
static_assert(std::is_trivially_copyable_v<Observation> && std::is_trivially_copyable_v<Report>);

inline bool ObservationComplete(const Observation& observed,const StopEvidence& stop) noexcept {
    return observed.payload_present && observed.process.VerifiedDelivery() &&
        observed.listener_pid==stop.listener_pid && observed.listener_created==stop.listener_created &&
        observed.snapshot.expected_pid==stop.listener_pid &&
        observed.snapshot.started_ms && observed.snapshot.finished_ms>=observed.snapshot.started_ms &&
        observed.started_utc && observed.started_utc>=stop.listener_created &&
        observed.finished_utc>=observed.started_utc && observed.snapshot.all_states &&
        address_listener_v1::EndpointComplete(observed.snapshot);
}
inline bool OnlyTimeWait(const address_listener_v1::EndpointSnapshot& snapshot) noexcept {
    if(!snapshot.all_states || !address_listener_v1::EndpointComplete(snapshot) ||
       snapshot.wildcard || !snapshot.count)return false;
    for(std::size_t i=0;i<snapshot.count;++i)
        if(snapshot.rows[i].state!=11)return false;
    return true;
}
inline bool Ordered(Clock before,Clock after) noexcept {
    return before.ms && before.utc && after.ms>=before.ms && after.utc>=before.utc;
}
inline bool WithinBudget(const Report& report,Clock now) noexcept {
    return now.ms>=report.origin_ms && now.utc>=report.origin_utc &&
        now.ms-report.origin_ms<=kMaximumDurationMs &&
        now.utc-report.origin_utc<=kMaximumDurationMs*kFiletimePerMs;
}
inline std::uint64_t RemainingMs(const Report& report,Clock now) noexcept {
    if(!WithinBudget(report,now))return 0;
    const auto monotonic=kMaximumDurationMs-(now.ms-report.origin_ms);
    const auto utc=(kMaximumDurationMs*kFiletimePerMs-(now.utc-report.origin_utc))/kFiletimePerMs;
    return monotonic<utc?monotonic:utc;
}
inline void Finish(Report& report,StopCode code,Clock now,bool complete) noexcept {
    report.code=code;report.finished_ms=now.ms;report.finished_utc=now.utc;
    report.history_complete=complete;
    report.observed_empty=complete && code==StopCode::ObservedEmpty;
}

// Backend supplies Clock Now() noexcept, void Wait(uint32_t) noexcept and
// Observation Observe() noexcept. Observe must use the existing independent
// supervised ALL-state query. A return after kObservationBudgetMs is not
// admissible; preparation APIs have no OS return-time guarantee. The outer
// exact-Guest command Job supplies containment; this core does not prove
// an OS API return-time or hard operating-system deadline.
// No sockets, WFP writes, table queries or real sleep exist in this pure core.
template<class Backend>
#if defined(_MSC_VER)
__declspec(noinline)
#endif
std::unique_ptr<Report> Run(Backend& backend,const StopEvidence& stop,
                            const Observation& initial) {
    static_assert(noexcept(backend.Now()));
    static_assert(noexcept(backend.Wait(kIntervalMs)));
    static_assert(noexcept(backend.Observe()));
    auto report=std::make_unique<Report>();report->stop=stop;
    report->samples[0].initial=true;report->samples[0].observation=initial;report->count=1;
    auto current=backend.Now();report->samples[0].parent_after=current;
    if(!stop.Clean()) {Finish(*report,StopCode::StopUnverified,current,false);return report;}
    report->attempted=true;
    if(!ObservationComplete(initial,stop)) {
        Finish(*report,StopCode::ObservationIncomplete,current,false);return report;
    }
    report->origin_ms=initial.snapshot.started_ms;report->origin_utc=initial.started_utc;
    if(initial.snapshot.finished_ms-initial.snapshot.started_ms>kObservationBudgetMs ||
       initial.finished_utc-initial.started_utc>kObservationBudgetMs*kFiletimePerMs) {
        Finish(*report,StopCode::ObservationBudget,current,false);return report;
    }
    const Clock initial_end{initial.snapshot.finished_ms,initial.finished_utc};
    if(!Ordered(initial_end,current) || !WithinBudget(*report,current)) {
        Finish(*report,StopCode::ClockUnverified,current,false);return report;
    }
    report->initial_released=address_listener_v1::Released(initial.snapshot);
    if(report->initial_released) {
        Finish(*report,StopCode::ObservedEmpty,current,true);return report;
    }
    if(!OnlyTimeWait(initial.snapshot)) {
        Finish(*report,StopCode::UnexpectedResidual,current,true);return report;
    }
    for(;;) {
        if(report->count>=report->samples.size()) {
            Finish(*report,StopCode::Capacity,current,true);return report;
        }
        // Reserve both the fixed wait and the entire supervised query budget.
        if(RemainingMs(*report,current)<static_cast<std::uint64_t>(kIntervalMs)+kObservationBudgetMs) {
            Finish(*report,StopCode::TimeBudget,current,true);return report;
        }
        const auto before_wait=current;backend.Wait(kIntervalMs);current=backend.Now();
        if(!Ordered(before_wait,current) || !WithinBudget(*report,current)) {
            Finish(*report,StopCode::ClockUnverified,current,false);return report;
        }
        if(current.ms-before_wait.ms<kIntervalMs ||
           current.utc-before_wait.utc<static_cast<std::uint64_t>(kIntervalMs)*kFiletimePerMs) {
            Finish(*report,StopCode::WaitUnverified,current,false);return report;
        }
        if(RemainingMs(*report,current)<kObservationBudgetMs) {
            Finish(*report,StopCode::TimeBudget,current,true);return report;
        }
        auto& sample=report->samples[report->count++];sample.parent_before=current;
        sample.observation=backend.Observe();current=backend.Now();sample.parent_after=current;
        if(!Ordered(sample.parent_before,current) || !WithinBudget(*report,current)) {
            Finish(*report,StopCode::ClockUnverified,current,false);return report;
        }
        if(current.ms-sample.parent_before.ms>kObservationBudgetMs ||
           current.utc-sample.parent_before.utc>kObservationBudgetMs*kFiletimePerMs) {
            Finish(*report,StopCode::ObservationBudget,current,false);return report;
        }
        const auto& observed=sample.observation;
        if(!ObservationComplete(observed,stop)) {
            Finish(*report,StopCode::ObservationIncomplete,current,false);return report;
        }
        if(observed.snapshot.started_ms<sample.parent_before.ms || observed.snapshot.finished_ms>current.ms ||
           observed.started_utc<sample.parent_before.utc || observed.finished_utc>current.utc) {
            Finish(*report,StopCode::ClockUnverified,current,false);return report;
        }
        if(address_listener_v1::Released(observed.snapshot)) {
            Finish(*report,StopCode::ObservedEmpty,current,true);return report;
        }
        if(!OnlyTimeWait(observed.snapshot)) {
            Finish(*report,StopCode::UnexpectedResidual,current,true);return report;
        }
    }
}
} // namespace cng::p0::address_drain_v1
