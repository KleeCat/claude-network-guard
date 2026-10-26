#pragma once
#include "windows.h"
#include "rpcdce.h"
// This surrogate type model is restricted to the subset used by CNG-WfpLab.cpp.
// Windows SDK, struct ABI, calling conventions and filter semantics are NOT modeled.
constexpr UINT32 FWPM_SESSION_FLAG_DYNAMIC = 1;
constexpr UINT32 FWP_MATCH_EQUAL = 0;
constexpr UINT32 FWP_MATCH_NOT_EQUAL = 1;
constexpr UINT32 FWP_BYTE_BLOB_TYPE = 12;
constexpr UINT32 FWP_UINT32 = 3;
constexpr UINT32 FWP_UINT16 = 2;
constexpr UINT32 FWP_UINT8 = 1;
constexpr UINT32 FWP_EMPTY = 0;
constexpr UINT32 FWP_ACTION_BLOCK = 1;
constexpr UINT32 FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT = 0x00000008;
struct FWPM_DISPLAY_DATA0 { wchar_t* name = nullptr; wchar_t* description = nullptr; };
struct FWPM_SESSION0 { GUID sessionKey{}; FWPM_DISPLAY_DATA0 displayData{}; UINT32 flags = 0; };
struct FWP_BYTE_BLOB { UINT32 size = 0; UINT8* data = nullptr; };
struct FWP_CONDITION_VALUE0 {
    UINT32 type = 0;
    union { UINT8 uint8; UINT16 uint16; UINT32 uint32; FWP_BYTE_BLOB* byteBlob; };
    FWP_CONDITION_VALUE0() : type(0), uint32(0) {}
};
struct FWPM_FILTER_CONDITION0 { GUID fieldKey{}; UINT32 matchType = 0; FWP_CONDITION_VALUE0 conditionValue{}; };
struct FWPM_SUBLAYER0 { GUID subLayerKey{}; FWPM_DISPLAY_DATA0 displayData{}; UINT16 weight = 0; };
struct FWP_VALUE0 { UINT32 type = 0; };
struct FWPM_FILTER0 {
    GUID filterKey{}; FWPM_DISPLAY_DATA0 displayData{}; UINT32 flags = 0;
    GUID layerKey{}; GUID subLayerKey{}; FWP_VALUE0 weight{};
    UINT32 numFilterConditions = 0; FWPM_FILTER_CONDITION0* filterCondition = nullptr;
    struct { UINT32 type = 0; } action;
};
extern const GUID FWPM_CONDITION_ALE_APP_ID;
extern const GUID FWPM_CONDITION_IP_REMOTE_ADDRESS;
extern const GUID FWPM_CONDITION_IP_REMOTE_PORT;
extern const GUID FWPM_CONDITION_IP_PROTOCOL;
extern const GUID FWPM_LAYER_ALE_AUTH_CONNECT_V4;
extern const GUID FWPM_LAYER_ALE_AUTH_CONNECT_V6;
DWORD FwpmEngineOpen0(const wchar_t*, UINT32, void*, const FWPM_SESSION0*, HANDLE*);
DWORD FwpmEngineClose0(HANDLE);
DWORD FwpmGetAppIdFromFileName0(const wchar_t*, FWP_BYTE_BLOB**);
void FwpmFreeMemory0(void**);
DWORD FwpmTransactionBegin0(HANDLE, UINT32);
DWORD FwpmTransactionCommit0(HANDLE);
DWORD FwpmTransactionAbort0(HANDLE);
DWORD FwpmSubLayerAdd0(HANDLE, const FWPM_SUBLAYER0*, void*);
DWORD FwpmFilterAdd0(HANDLE, const FWPM_FILTER0*, void*, void*);
