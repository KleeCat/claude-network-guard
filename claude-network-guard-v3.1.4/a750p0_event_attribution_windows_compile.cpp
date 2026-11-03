// SDK syntax/type validation only: /c, never linked or executed in CI.
#include "a750p0_event_attribution_windows.hpp"
cng::p0::EventObservation CompileOnlyEventObservation(const wchar_t* path,
        std::uint64_t start,std::uint64_t end) {
    return cng::p0::events::ObserveExistingEvents(path,start,end,4000);
}
