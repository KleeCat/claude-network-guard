#pragma once
// Compilation may be checked separately; CI must NEVER execute this adapter.
#include <windows.h>
#include <fwpmu.h>
#include <rpcdce.h>
#include "a750p0_sixkey_recovery.hpp"

namespace cng::p0 {
static_assert(static_cast<std::uint32_t>(FWP_E_PROVIDER_NOT_FOUND) == kSixKeys[0].not_found);
static_assert(static_cast<std::uint32_t>(FWP_E_SUBLAYER_NOT_FOUND) == kSixKeys[1].not_found);
static_assert(static_cast<std::uint32_t>(FWP_E_FILTER_NOT_FOUND) == kSixKeys[2].not_found);
struct WindowsReadOnlyRecovery {
    std::uint32_t Open(void*& engine) noexcept {
        return FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    }
    std::uint32_t BeginReadSnapshot(void* engine) noexcept {
        return FwpmTransactionBegin0(engine, FWPM_TXN_READ_ONLY);
    }
    std::uint32_t EndReadSnapshot(void* engine) noexcept {
        return FwpmTransactionAbort0(engine); // Ends a read-only transaction.
    }
    std::uint32_t GetByKey(void* engine, const KeySpec& spec, void*& object) noexcept {
        const GUID key{0xA7503220, 0x7A32, 0x4D00,
                       {0x80, 0, 0, 0, 0, 0, 0, spec.suffix}};
        switch (spec.kind) {
        case ObjectKind::Provider: {
            FWPM_PROVIDER0* value = nullptr;
            const DWORD error = FwpmProviderGetByKey0(engine, &key, &value);
            object = value; return error;
        }
        case ObjectKind::Sublayer: {
            FWPM_SUBLAYER0* value = nullptr;
            const DWORD error = FwpmSubLayerGetByKey0(engine, &key, &value);
            object = value; return error;
        }
        case ObjectKind::Filter: {
            FWPM_FILTER0* value = nullptr;
            const DWORD error = FwpmFilterGetByKey0(engine, &key, &value);
            object = value; return error;
        }
        }
        object = nullptr; return ERROR_INVALID_PARAMETER;
    }
    void Free(void*& object) noexcept { FwpmFreeMemory0(&object); }
    std::uint32_t Close(void* engine) noexcept { return FwpmEngineClose0(engine); }
};
inline RecoveryReport ObserveSixKeys() noexcept {
    WindowsReadOnlyRecovery api;
    return ObserveSixKeys(api);
}
} // namespace cng::p0
