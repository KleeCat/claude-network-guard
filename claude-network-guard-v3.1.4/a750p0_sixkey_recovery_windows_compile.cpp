// Object-only API/SDK validation. Never linked or executed by CI.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "a750p0_sixkey_recovery_windows.hpp"
cng::p0::RecoveryReport CompileOnlySixKeyAdapter() noexcept {
    return cng::p0::ObserveSixKeys();
}
