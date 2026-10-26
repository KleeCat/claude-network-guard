#pragma once
// Minimal NON-WINDOWS mock declarations solely for Linux-hosted C++ control-flow tests.
// These are NOT Windows SDK definitions and cannot validate ABI or on-device WFP.
#include <cstddef>
#include <cstdint>
#include <cwchar>
using DWORD = std::uint32_t;
using UINT8 = std::uint8_t;
using UINT16 = std::uint16_t;
using UINT32 = std::uint32_t;
using UINT64 = std::uint64_t;
using HANDLE = void*;
using HKEY = void*;
constexpr int MAX_PATH = 260;
constexpr DWORD ERROR_SUCCESS = 0;
constexpr DWORD RRF_RT_REG_SZ = 2;
constexpr DWORD INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF;
constexpr DWORD FILE_ATTRIBUTE_DIRECTORY = 0x10;
constexpr HKEY HKEY_LOCAL_MACHINE = nullptr;
struct GUID { UINT32 Data1; UINT16 Data2; UINT16 Data3; UINT8 Data4[8]; };
DWORD GetTempPathW(DWORD bufferLength, wchar_t* buffer);
DWORD GetEnvironmentVariableW(const wchar_t* name, wchar_t* buffer, DWORD length);
DWORD GetFileAttributesW(const wchar_t* path);
DWORD RegGetValueW(HKEY, const wchar_t*, const wchar_t*, DWORD, DWORD*, void*, DWORD*);
void Sleep(DWORD milliseconds);
