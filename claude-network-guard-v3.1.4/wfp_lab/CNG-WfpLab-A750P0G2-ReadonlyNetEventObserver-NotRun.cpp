// A750 P0G2 read-only WFP net-event availability observer.
// SOURCE-ONLY CANDIDATE. No network probes, no policy/object writes, no option writes.
// Intended for a separately guarded disposable offline Guest. Not an attribution test.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <fwpmu.h>
#include <wincrypt.h>
#include <rpcdce.h>
#include <algorithm>
#include <cstdint>
#include <iostream>
#include <string>

#pragma comment(lib, "Fwpuclnt.lib")
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Rpcrt4.lib")

namespace {
constexpr UINT32 kWindowSeconds = 1800;
constexpr UINT32 kPageSize = 16;
constexpr UINT32 kMaxEvents = 64;
constexpr UINT32 kRequiredHeaderFlags =
    FWPM_NET_EVENT_FLAG_APP_ID_SET |
    FWPM_NET_EVENT_FLAG_IP_VERSION_SET |
    FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET |
    FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET |
    FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET;
constexpr char kTargetAppIdSha256[] =
    "B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802";
constexpr char kNonTargetAppIdSha256[] =
    "8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2";
constexpr UINT32 kTargetAppIdBytes = 184;
constexpr UINT32 kNonTargetAppIdBytes = 196;
std::string gWindowStartFiletime = "unknown";
std::string gWindowEndFiletime = "unknown";

struct Counters {
    UINT32 enumerated = 0;
    UINT32 classifyDrop = 0;
    UINT32 classifyAllow = 0;
    UINT32 completeCorrelatable = 0;
    UINT32 targetIdentityComplete = 0;
    UINT32 nonTargetIdentityComplete = 0;
    UINT32 malformed = 0;
};

struct FwpmMemory {
    void* value = nullptr;
    FwpmMemory() = default;
    FwpmMemory(const FwpmMemory&) = delete;
    FwpmMemory& operator=(const FwpmMemory&) = delete;
    ~FwpmMemory() {
        if (value) FwpmFreeMemory0(&value);
    }
    template<typename T> T* as() const { return static_cast<T*>(value); }
};

struct EngineHandle {
    HANDLE value = nullptr;
    DWORD CloseOnce() noexcept {
        if (!value) return ERROR_SUCCESS;
        HANDLE owned = value;
        value = nullptr;
        return FwpmEngineClose0(owned);
    }
    ~EngineHandle() {
        const DWORD code = CloseOnce();
        if (code != ERROR_SUCCESS)
            std::cerr << "P0G2_ENGINE_CLOSE_STATUS=0x" << std::hex << code << std::dec << "\n";
    }
};

struct EnumHandle {
    HANDLE engine = nullptr;
    HANDLE value = nullptr;
    DWORD CloseOnce() noexcept {
        if (!value || !engine) return ERROR_SUCCESS;
        HANDLE owned = value;
        value = nullptr;
        return FwpmNetEventDestroyEnumHandle0(engine, owned);
    }
    ~EnumHandle() {
        const DWORD code = CloseOnce();
        if (code != ERROR_SUCCESS)
            std::cerr << "P0G2_ENUM_CLOSE_STATUS=0x" << std::hex << code << std::dec << "\n";
    }
};

bool Sha256Blob(const FWP_BYTE_BLOB& blob, std::string& output) {
    if (!blob.data || blob.size == 0 || blob.size > 65536) return false;
    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    bool ok = false;
    if (!CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        return false;
    if (!CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash)) {
        CryptReleaseContext(provider, 0);
        return false;
    }
    if (CryptHashData(hash, blob.data, blob.size, 0)) {
        BYTE digest[32]{};
        DWORD length = sizeof(digest);
        if (CryptGetHashParam(hash, HP_HASHVAL, digest, &length, 0) && length == sizeof(digest)) {
            const char digits[] = "0123456789ABCDEF";
            output.clear();
            output.reserve(64);
            for (BYTE value : digest) {
                output.push_back(digits[value >> 4]);
                output.push_back(digits[value & 15]);
            }
            ok = true;
        }
    }
    CryptDestroyHash(hash);
    CryptReleaseContext(provider, 0);
    return ok;
}

bool AppIdIdentity(const FWPM_NET_EVENT_HEADER2& header, bool& target, bool& nonTarget) {
    target = false;
    nonTarget = false;
    if ((header.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET) == 0) return false;
    if (!header.appId.data || header.appId.size == 0 || header.appId.size > 65536) return false;
    if (header.appId.size != kTargetAppIdBytes && header.appId.size != kNonTargetAppIdBytes)
        return true; // A valid but unrelated AppID is not a malformed record.
    std::string hash;
    if (!Sha256Blob(header.appId, hash)) return false;
    target = header.appId.size == kTargetAppIdBytes && hash == kTargetAppIdSha256;
    nonTarget = header.appId.size == kNonTargetAppIdBytes && hash == kNonTargetAppIdSha256;
    return true;
}

bool TimestampInWindow(const FILETIME& timestamp, const FILETIME& start, const FILETIME& end) {
    ULARGE_INTEGER t{}, s{}, e{};
    t.LowPart = timestamp.dwLowDateTime; t.HighPart = timestamp.dwHighDateTime;
    s.LowPart = start.dwLowDateTime; s.HighPart = start.dwHighDateTime;
    e.LowPart = end.dwLowDateTime; e.HighPart = end.dwHighDateTime;
    return t.QuadPart != 0 && t.QuadPart >= s.QuadPart && t.QuadPart <= e.QuadPart;
}

void PrintSummary(const char* classification, const char* reason,
                  const char* collectionState, const char* keywordMask,
                  const Counters& c, bool truncated, bool apiCleanupPassed) {
    std::cout << "P0G2_CLASSIFICATION=" << classification << "\n";
    std::cout << "P0G2_REASON=" << reason << "\n";
    std::cout << "P0G2_COLLECTION_ENABLED=" << collectionState << "\n";
    std::cout << "P0G2_KEYWORD_MASK=" << keywordMask << "\n";
    std::cout << "P0G2_WINDOW_SECONDS=" << kWindowSeconds << "\n";
    std::cout << "P0G2_WINDOW_START_FILETIME=" << gWindowStartFiletime << "\n";
    std::cout << "P0G2_WINDOW_END_FILETIME=" << gWindowEndFiletime << "\n";
    std::cout << "P0G2_EVENTS_ENUMERATED=" << c.enumerated << "\n";
    std::cout << "P0G2_CLASSIFY_DROP_RECORDS=" << c.classifyDrop << "\n";
    std::cout << "P0G2_CLASSIFY_ALLOW_RECORDS=" << c.classifyAllow << "\n";
    std::cout << "P0G2_COMPLETE_CORRELATABLE_EVENTS=" << c.completeCorrelatable << "\n";
    std::cout << "P0G2_TARGET_IDENTITY_COMPLETE_EVENTS=" << c.targetIdentityComplete << "\n";
    std::cout << "P0G2_NONTARGET_IDENTITY_COMPLETE_EVENTS=" << c.nonTargetIdentityComplete << "\n";
    std::cout << "P0G2_MALFORMED_OR_INCOMPLETE_RECORDS=" << c.malformed << "\n";
    std::cout << "P0G2_ENUMERATION_TRUNCATED=" << (truncated ? "true" : "false") << "\n";
    std::cout << "P0G2_API_CLEANUP_PASSED=" << (apiCleanupPassed ? "true" : "false") << "\n";
    std::cout << "P0G2_RAW_EVENT_FIELDS_EXPORTED=false\n";
    std::cout << "P0G2_WFP_POLICY_WRITES=0\n";
    std::cout << "P0G2_WFP_OPTION_WRITES=0\n";
    std::cout << "P0G2_NETWORK_PROBES=0\n";
    std::cout << "P0G2_ATTRIBUTION_PROVED=false\n";
    std::cout << "P0G2_COMPLETED=" << (apiCleanupPassed ? "true" : "false") << "\n";
}

} // namespace

int wmain() {
    EngineHandle engine;
    DWORD code = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine.value);
    if (code != ERROR_SUCCESS) {
        Counters empty{};
        PrintSummary("UNAVAILABLE_OR_INCONCLUSIVE", "ENGINE_OPEN_FAILED",
                     "unknown", "unknown", empty, false, true);
        std::cout << "P0G2_ERROR_CODE=0x" << std::hex << code << std::dec << "\n";
        return 3;
    }

    FwpmMemory collectValue;
    code = FwpmEngineGetOption0(engine.value, FWPM_ENGINE_COLLECT_NET_EVENTS,
                                reinterpret_cast<FWP_VALUE0**>(&collectValue.value));
    if (code != ERROR_SUCCESS || !collectValue.value ||
        collectValue.as<FWP_VALUE0>()->type != FWP_UINT32 ||
        collectValue.as<FWP_VALUE0>()->uint32 > 1) {
        const DWORD closeCode = engine.CloseOnce();
        Counters empty{};
        PrintSummary("UNAVAILABLE_OR_INCONCLUSIVE",
                     closeCode == ERROR_SUCCESS ? "COLLECTION_OPTION_QUERY_FAILED_OR_UNKNOWN" : "API_CLEANUP_FAILED",
                     "unknown", "unknown", empty, false, closeCode == ERROR_SUCCESS);
        std::cout << "P0G2_ERROR_CODE=0x" << std::hex << (code != ERROR_SUCCESS ? code : closeCode) << std::dec << "\n";
        return 3;
    }
    const bool collectionEnabled = collectValue.as<FWP_VALUE0>()->uint32 == 1;
    if (!collectionEnabled) {
        Counters empty{};
        const DWORD closeCode = engine.CloseOnce();
        PrintSummary("UNAVAILABLE_OR_INCONCLUSIVE",
                     closeCode == ERROR_SUCCESS ? "NET_EVENTS_COLLECTION_DISABLED" : "API_CLEANUP_FAILED",
                     "false", "unknown", empty, false, closeCode == ERROR_SUCCESS);
        return 3;
    }

    FwpmMemory keywordValue;
    code = FwpmEngineGetOption0(engine.value, FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS,
                                reinterpret_cast<FWP_VALUE0**>(&keywordValue.value));
    if (code != ERROR_SUCCESS || !keywordValue.value ||
        keywordValue.as<FWP_VALUE0>()->type != FWP_UINT32) {
        const DWORD closeCode = engine.CloseOnce();
        Counters empty{};
        PrintSummary("UNAVAILABLE_OR_INCONCLUSIVE",
                     closeCode == ERROR_SUCCESS ? "KEYWORD_OPTION_QUERY_FAILED_OR_UNKNOWN" : "API_CLEANUP_FAILED",
                     "true", "unknown", empty, false, closeCode == ERROR_SUCCESS);
        std::cout << "P0G2_ERROR_CODE=0x" << std::hex << (code != ERROR_SUCCESS ? code : closeCode) << std::dec << "\n";
        return 3;
    }
    const UINT32 keywordMask = keywordValue.as<FWP_VALUE0>()->uint32;
    constexpr UINT32 allowedKeywords =
        FWPM_NET_EVENT_KEYWORD_INBOUND_MCAST | FWPM_NET_EVENT_KEYWORD_INBOUND_BCAST;
    if ((keywordMask & ~allowedKeywords) != 0) {
        Counters empty{};
        const DWORD closeCode = engine.CloseOnce();
        PrintSummary("UNAVAILABLE_OR_INCONCLUSIVE",
                     closeCode == ERROR_SUCCESS ? "UNKNOWN_KEYWORD_BITS" : "API_CLEANUP_FAILED",
                     "true", std::to_string(keywordMask).c_str(), empty, false, closeCode == ERROR_SUCCESS);
        return 3;
    }

    FILETIME endTime{};
    GetSystemTimeAsFileTime(&endTime);
    ULARGE_INTEGER startTicks{};
    startTicks.LowPart = endTime.dwLowDateTime;
    startTicks.HighPart = endTime.dwHighDateTime;
    gWindowEndFiletime = std::to_string(startTicks.QuadPart);
    const ULONGLONG windowTicks = static_cast<ULONGLONG>(kWindowSeconds) * 10000000ULL;
    if (startTicks.QuadPart <= windowTicks) {
        Counters empty{};
        const DWORD closeCode = engine.CloseOnce();
        PrintSummary("UNAVAILABLE_OR_INCONCLUSIVE",
                     closeCode == ERROR_SUCCESS ? "CLOCK_WINDOW_UNDERFLOW" : "API_CLEANUP_FAILED",
                     "true", std::to_string(keywordMask).c_str(), empty, false, closeCode == ERROR_SUCCESS);
        return 3;
    }
    startTicks.QuadPart -= windowTicks;
    gWindowStartFiletime = std::to_string(startTicks.QuadPart);
    FILETIME startTime{};
    startTime.dwLowDateTime = startTicks.LowPart;
    startTime.dwHighDateTime = startTicks.HighPart;

    FWPM_NET_EVENT_ENUM_TEMPLATE0 templ{};
    templ.startTime = startTime;
    templ.endTime = endTime;
    templ.numFilterConditions = 0;
    templ.filterCondition = nullptr;

    EnumHandle enumeration;
    enumeration.engine = engine.value;
    code = FwpmNetEventCreateEnumHandle0(engine.value, &templ, &enumeration.value);
    if (code != ERROR_SUCCESS || !enumeration.value) {
        // Even on a failed create call, close any handle the API may have returned
        // before closing the engine it belongs to.
        const DWORD enumCloseCode = enumeration.CloseOnce();
        const DWORD engineCloseCode = engine.CloseOnce();
        const bool cleanupPassed = enumCloseCode == ERROR_SUCCESS &&
                                   engineCloseCode == ERROR_SUCCESS;
        Counters empty{};
        PrintSummary("UNAVAILABLE_OR_INCONCLUSIVE",
                     cleanupPassed ? "ENUM_HANDLE_CREATE_FAILED" : "API_CLEANUP_FAILED",
                     "true", std::to_string(keywordMask).c_str(), empty, false, cleanupPassed);
        const DWORD reportedCode = code != ERROR_SUCCESS ? code :
            (enumCloseCode != ERROR_SUCCESS ? enumCloseCode : engineCloseCode);
        std::cout << "P0G2_ERROR_CODE=0x" << std::hex << reportedCode << std::dec << "\n";
        return 3;
    }

    Counters counters{};
    bool truncated = false;
    bool enumerationError = false;
    DWORD enumerationErrorCode = ERROR_SUCCESS;
    bool exhausted = false;

    while (!exhausted && counters.enumerated < kMaxEvents) {
        const UINT32 request = (std::min)(kPageSize, kMaxEvents - counters.enumerated);
        FWPM_NET_EVENT2** entries = nullptr;
        UINT32 returned = 0;
        code = FwpmNetEventEnum2(engine.value, enumeration.value, request, &entries, &returned);
        if (code != ERROR_SUCCESS || returned > request || (returned > 0 && entries == nullptr)) {
            if (entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
            enumerationError = true;
            enumerationErrorCode = code;
            break;
        }

        for (UINT32 i = 0; i < returned; ++i) {
            FWPM_NET_EVENT2* event = entries[i];
            if (!event || !TimestampInWindow(event->header.timeStamp, startTime, endTime)) {
                ++counters.malformed;
                continue;
            }

            bool targetIdentity = false;
            bool nonTargetIdentity = false;
            const bool appIdWellFormed = AppIdIdentity(event->header, targetIdentity, nonTargetIdentity);
            if (!appIdWellFormed) {
                ++counters.malformed;
                continue;
            }

            UINT64 filterId = 0;
            UINT16 layerId = 0;
            bool classifyRecord = false;
            if (event->type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP) {
                ++counters.classifyDrop;
                if (event->classifyDrop) {
                    filterId = event->classifyDrop->filterId;
                    layerId = event->classifyDrop->layerId;
                    classifyRecord = true;
                }
            } else if (event->type == FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW) {
                ++counters.classifyAllow;
                if (event->classifyAllow) {
                    filterId = event->classifyAllow->filterId;
                    layerId = event->classifyAllow->layerId;
                    classifyRecord = true;
                }
            }
            if (!classifyRecord) continue;

            const bool headerComplete =
                (event->header.flags & kRequiredHeaderFlags) == kRequiredHeaderFlags;
            if (filterId == 0 || layerId == 0 || !headerComplete) continue;
            if (targetIdentity || nonTargetIdentity) {
                ++counters.completeCorrelatable;
                if (targetIdentity) ++counters.targetIdentityComplete;
                if (nonTargetIdentity) ++counters.nonTargetIdentityComplete;
            }
        }
        counters.enumerated += returned;
        if (entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
        if (returned < request) exhausted = true;
        else if (counters.enumerated >= kMaxEvents) truncated = true;
    }

    DWORD enumCloseCode = enumeration.CloseOnce();
    DWORD engineCloseCode = engine.CloseOnce();
    const bool cleanupPassed = enumCloseCode == ERROR_SUCCESS && engineCloseCode == ERROR_SUCCESS;

    if (enumerationError || !cleanupPassed) {
        PrintSummary("UNAVAILABLE_OR_INCONCLUSIVE",
                     enumerationError ? "EVENT_ENUMERATION_FAILED" : "API_CLEANUP_FAILED",
                     "true", std::to_string(keywordMask).c_str(), counters, truncated, cleanupPassed);
        std::cout << "P0G2_ERROR_CODE=0x" << std::hex
                  << (enumerationError ? enumerationErrorCode : (enumCloseCode != ERROR_SUCCESS ? enumCloseCode : engineCloseCode))
                  << std::dec << "\n";
        return 3;
    }

    const char* classification = truncated
        ? "UNAVAILABLE_OR_INCONCLUSIVE"
        : (counters.completeCorrelatable > 0
            ? "AVAILABLE_FOR_FUTURE_CASE_REVIEW"
            : "NO_USABLE_EXISTING_EVENTS");
    const char* reason = truncated ? "EVENT_CAP_REACHED" :
        (counters.completeCorrelatable > 0 ? "REQUIRED_FIELDS_PRESENT_IN_EXISTING_EVENTS" :
         "NO_EXISTING_EVENT_MATCHED_REQUIRED_TYPED_FIELDS");
    PrintSummary(classification, reason, "true", std::to_string(keywordMask).c_str(), counters, truncated, true);
    return (std::string(classification) == "AVAILABLE_FOR_FUTURE_CASE_REVIEW" ||
            std::string(classification) == "NO_USABLE_EXISTING_EVENTS") ? 0 : 3;
}
