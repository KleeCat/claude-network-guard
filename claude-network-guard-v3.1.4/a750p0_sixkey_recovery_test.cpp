#include "a750p0_sixkey_recovery.hpp"
#include <iostream>
#include <stdexcept>
#include <type_traits>
using namespace cng::p0;
static_assert(std::is_trivially_copyable_v<RecoveryReport>);
void Check(bool ok) { if (!ok) throw std::runtime_error("six-key recovery regression"); }
struct Fake {
    std::uint32_t open = 0, begin = 0, end = 0, close = 0;
    bool handle = true;
    std::array<std::uint32_t,6> errors{};
    std::array<bool,6> objects{};
    std::size_t queries = 0, frees = 0, begins = 0, ends = 0, closes = 0;
    int token = 0;
    Fake() { for (std::size_t i=0;i<6;++i) errors[i]=kSixKeys[i].not_found; }
    std::uint32_t Open(void*& p) noexcept { p = handle ? &token : nullptr; return open; }
    std::uint32_t BeginReadSnapshot(void*) noexcept { ++begins; return begin; }
    std::uint32_t EndReadSnapshot(void*) noexcept { ++ends; return end; }
    std::uint32_t Close(void*) noexcept { ++closes; return close; }
    std::uint32_t GetByKey(void*,const KeySpec& spec,void*& p) noexcept {
        const std::size_t i = queries++;
        if (spec.kind != kSixKeys[i].kind || spec.suffix != kSixKeys[i].suffix)
            return 87;
        p = objects[i] ? &token : nullptr; return errors[i];
    }
    void Free(void*& p) noexcept { ++frees; p=nullptr; }
};
int main() {
    std::size_t cases=0;
    { Fake f; const auto r=ObserveSixKeys(f); Check(r.AllAbsent() && f.queries==6 &&
        f.begins==1 && f.ends==1 && f.closes==1 && f.frees==0); ++cases; }
    for (std::size_t i=0;i<6;++i) {
        for (std::uint32_t error : {0u,5u,0x80320008u,kSixKeys[i].not_found}) {
            for (bool object : {false,true}) {
                Fake f; f.errors[i]=error; f.objects[i]=object;
                const auto r=ObserveSixKeys(f);
                const bool absent=error==kSixKeys[i].not_found && !object;
                Check(r.AllAbsent()==absent && f.queries==6 && f.closes==1 &&
                      f.ends==1 && f.frees==(object?1u:0u) && r.keys[i].query.error==error);
                Check(r.keys[i].state==(absent?ObjectState::Absent:
                    error==0 && object?ObjectState::Present:ObjectState::QueryFailed)); ++cases;
            }
        }
    }
    for (bool returned : {false,true}) {
        Fake f; f.open=5; f.handle=returned; f.close=6; const auto r=ObserveSixKeys(f);
        Check(!r.AllAbsent() && r.engine_open.error==5 && f.queries==0 && f.begins==0 &&
            f.closes==(returned?1u:0u) && r.engine_close.attempted==returned); ++cases;
    }
    { Fake f; f.handle=false; const auto r=ObserveSixKeys(f);
      Check(!r.AllAbsent() && f.queries==0 && f.closes==0); ++cases; }
    { Fake f; f.begin=5; f.close=6; const auto r=ObserveSixKeys(f);
      Check(!r.AllAbsent() && f.queries==0 && f.ends==0 && f.closes==1 &&
        r.snapshot_begin.error==5 && r.engine_close.error==6); ++cases; }
    { Fake f; f.errors[0]=5; f.errors[5]=6; f.end=7; f.close=8;
      const auto r=ObserveSixKeys(f); Check(!r.AllAbsent() && f.queries==6 &&
        r.keys[0].query.error==5 && r.keys[5].query.error==6 &&
        r.snapshot_end.error==7 && r.engine_close.error==8); ++cases; }
    for (int which=0;which<2;++which) {
        Fake f; if (which==0) f.end=9; else f.close=9;
        Check(!ObserveSixKeys(f).AllAbsent() && f.queries==6 && f.closes==1); ++cases;
    }
    { Fake f; auto r=ObserveSixKeys(f); r.keys[0]=r.keys[1]; Check(!r.AllAbsent()); ++cases; }
    std::cout << "SIXKEY_SHARED_CORE_CASES=" << cases << "\nREAL_WFP_EXECUTED=False\n";
}
