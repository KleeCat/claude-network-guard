#pragma once
// Shared by the real read-only adapter and the fabricated backend tests.
// No mutation API, dynamic allocation, OS handle, or timing claim lives here.
#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>

namespace cng::p0 {
enum class ObjectKind : std::uint32_t { Provider, Sublayer, Filter };
enum class ObjectState : std::uint32_t { QueryFailed, Present, Absent };
struct KeySpec { ObjectKind kind; std::uint8_t suffix; std::uint32_t not_found; };
inline constexpr std::array<KeySpec, 6> kSixKeys{{
    {ObjectKind::Provider, 0x01, 0x80320005u},
    {ObjectKind::Sublayer, 0x02, 0x80320007u},
    {ObjectKind::Filter, 0x11, 0x80320003u},
    {ObjectKind::Filter, 0x12, 0x80320003u},
    {ObjectKind::Filter, 0x13, 0x80320003u},
    {ObjectKind::Filter, 0x14, 0x80320003u},
}};
struct ApiStatus { bool attempted = false; std::uint32_t error = 0; };
// Raw process delivery evidence is separate from the API observations. A
// stopped worker may have supplied useful partial observations before failing.
struct ProcessEvidence {
    bool attempted=false,payload_stable=false,completed=false;
    bool worker_stopped=false,job_empty=false,expected_exit=false;
    std::uint32_t outcome=0,worker_exit=0xFFFFFFFFu,supervisor_exit=0xFFFFFFFFu;
    std::uint32_t error=0,worker_error=0,supervisor_error=0,cleanup_error=0;
    bool VerifiedDelivery() const noexcept {
        return attempted && payload_stable && completed && worker_stopped && job_empty &&
               expected_exit && !error && !worker_error && !supervisor_error && !cleanup_error;
    }
};
template<class Observed> ProcessEvidence BindProcessEvidence(const Observed& observed,
        bool completed,bool expected_exit) noexcept {
    return {true,observed.payload_stable,completed,observed.worker_exit_observed,
            observed.job_empty,expected_exit,static_cast<std::uint32_t>(observed.outcome),
            observed.worker_exit,observed.supervisor_exit,observed.error,
            observed.worker_error,observed.supervisor_error,observed.cleanup_error};
}
struct KeyObservation {
    ObjectKind kind = ObjectKind::Provider;
    std::uint8_t suffix = 0;
    ObjectState state = ObjectState::QueryFailed;
    ApiStatus query{};
    bool result_returned = false;
};
struct RecoveryReport {
    ProcessEvidence process{};
    ApiStatus engine_open{}, snapshot_begin{}, snapshot_end{}, engine_close{};
    bool engine_returned = false;
    std::array<KeyObservation, 6> keys{};
    bool AllAbsent() const noexcept {
        if (process.attempted && !process.VerifiedDelivery()) return false;
        if (!engine_open.attempted || engine_open.error || !engine_returned ||
            !snapshot_begin.attempted || snapshot_begin.error ||
            !snapshot_end.attempted || snapshot_end.error ||
            !engine_close.attempted || engine_close.error) return false;
        for (std::size_t i = 0; i < keys.size(); ++i) {
            const auto& got = keys[i]; const auto& expected = kSixKeys[i];
            if (got.kind != expected.kind || got.suffix != expected.suffix ||
                !got.query.attempted || got.query.error != expected.not_found ||
                got.result_returned || got.state != ObjectState::Absent) return false;
        }
        return true;
    }
};

template<class Backend> RecoveryReport ObserveSixKeys(Backend& api) noexcept {
    static_assert(noexcept(api.Open(std::declval<void*&>())));
    static_assert(noexcept(api.BeginReadSnapshot(nullptr)));
    static_assert(noexcept(api.GetByKey(nullptr, kSixKeys[0], std::declval<void*&>())));
    static_assert(noexcept(api.Free(std::declval<void*&>())));
    static_assert(noexcept(api.EndReadSnapshot(nullptr)));
    static_assert(noexcept(api.Close(nullptr)));
    RecoveryReport report;
    for (std::size_t i = 0; i < kSixKeys.size(); ++i) {
        report.keys[i].kind = kSixKeys[i].kind;
        report.keys[i].suffix = kSixKeys[i].suffix;
    }
    void* engine = nullptr;
    report.engine_open = {true, api.Open(engine)};
    report.engine_returned = engine != nullptr;
    if (report.engine_open.error == 0 && engine) {
        report.snapshot_begin = {true, api.BeginReadSnapshot(engine)};
        if (report.snapshot_begin.error == 0) {
            for (std::size_t i = 0; i < kSixKeys.size(); ++i) {
                auto& row = report.keys[i];
                void* object = nullptr;
                row.query = {true, api.GetByKey(engine, kSixKeys[i], object)};
                row.result_returned = object != nullptr;
                if (row.query.error == 0 && object) row.state = ObjectState::Present;
                else if (row.query.error == kSixKeys[i].not_found && !object)
                    row.state = ObjectState::Absent;
                // Any inconsistent status/pointer pair remains QueryFailed.
                if (object) api.Free(object);
            }
            report.snapshot_end = {true, api.EndReadSnapshot(engine)};
        }
    }
    // Retain open, transaction, every query, and close failures independently.
    if (engine) report.engine_close = {true, api.Close(engine)};
    return report;
}
} // namespace cng::p0
