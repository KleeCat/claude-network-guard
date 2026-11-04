// Compile-only SDK adapter check; never execute table queries in CI.
#include "a750p0_endpoint_snapshot_v1_windows.hpp"
cng::p0::endpoint_diag::Snapshot CompileOnlyEndpointSnapshot(std::uint32_t expected_pid) {
    return cng::p0::endpoint_diag::windows::Capture(expected_pid);
}
