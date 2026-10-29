// A.7.50I - Guest-only, READ-ONLY WFP ALE enumeration. PREPARED / NOT RUN.
// Explicitly no filter add/delete, transactions, engine set options, subscriptions,
// netevents/captures, network probes, or real application's identifiers.
// Outputs ONLY counts for ALE_AUTH_CONNECT V4/V6 readable filters.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <fwpmu.h>
#include <rpcdce.h>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>

#pragma comment(lib, "Fwpuclnt.lib")

namespace {
void Check(DWORD result, const char* step) {
    if (result != ERROR_SUCCESS) {
        std::cerr << "A750I_READONLY_API_ERROR=" << step
                  << ";CODE=0x" << std::hex << std::uppercase << result << '\n';
        throw std::runtime_error("READONLY_WFP_ENUM_FAILED");
    }
}
struct Engine {
    HANDLE handle = nullptr;
    ~Engine() { if (handle) FwpmEngineClose0(handle); }
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;
    Engine() = default;
};
struct Enumerator {
    HANDLE engine = nullptr;
    HANDLE handle = nullptr;
    explicit Enumerator(HANDLE h) : engine(h) {}
    ~Enumerator() { if (handle) FwpmFilterDestroyEnumHandle0(engine, handle); }
    Enumerator(const Enumerator&) = delete;
    Enumerator& operator=(const Enumerator&) = delete;
};
struct Counts {
    uint64_t readable = 0, blocks = 0, permits = 0, other = 0;
};
Counts ReadLayer(HANDLE engine, const GUID& layer) {
    FWPM_FILTER_ENUM_TEMPLATE0 select{};
    select.layerKey = layer;
    select.actionMask = 0xFFFFFFFFu;  // Include all action types.
    Enumerator en(engine);
    Check(FwpmFilterCreateEnumHandle0(engine, &select, &en.handle),
          "FwpmFilterCreateEnumHandle0");
    Counts c{};
    const UINT32 page = 128;
    for (unsigned iteration = 0; iteration < 128; ++iteration) {
        FWPM_FILTER0** entries = nullptr;
        UINT32 received = 0;
        DWORD status = FwpmFilterEnum0(engine, en.handle, page, &entries, &received);
        if (status != ERROR_SUCCESS) {
            if (entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
            Check(status, "FwpmFilterEnum0");
        }
        if (received > page || (received > 0 && !entries)) {
            if (entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
            throw std::runtime_error("UNEXPECTED_ENUM_PAGE");
        }
        for (UINT32 i = 0; i < received; ++i) {
            const FWPM_FILTER0* f = entries[i];
            if (!f || !IsEqualGUID(f->layerKey, layer)) {
                if (entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
                throw std::runtime_error("ENUM_LAYER_MISMATCH");
            }
            ++c.readable;
            if (f->action.type == FWP_ACTION_BLOCK) ++c.blocks;
            else if (f->action.type == FWP_ACTION_PERMIT) ++c.permits;
            else ++c.other;
        }
        if (entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
        if (received < page) return c;
    }
    throw std::runtime_error("ENUM_PAGINATION_LIMIT");
}
void Print(const char* label, const Counts& c) {
    std::cout << "A750I_" << label << "_READABLE=" << c.readable
              << ";BLOCK=" << c.blocks
              << ";PERMIT=" << c.permits
              << ";OTHER=" << c.other << '\n';
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 1 || !argv) return 2;  // No target parameters allowed.
    try {
        Engine engine;
        Check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr,
                              nullptr, &engine.handle), "FwpmEngineOpen0");
        const Counts v4 = ReadLayer(engine.handle, FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        const Counts v6 = ReadLayer(engine.handle, FWPM_LAYER_ALE_AUTH_CONNECT_V6);
        Print("ALE_AUTH_CONNECT_V4", v4);
        Print("ALE_AUTH_CONNECT_V6", v6);
        std::cout << "A750I_READONLY_WFP_ENUM_COMPLETE=True\n";
        std::cout << "A750I_NO_FILTER_WRITES_OR_NETWORK_PROBES=True\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "A750I_READONLY_WFP_ENUM_FAILED=True\n";
        return 3;
    }
}
