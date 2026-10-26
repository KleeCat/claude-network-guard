#pragma once
#include "windows.h"
using UUID = GUID;
using RPC_STATUS = DWORD;
constexpr RPC_STATUS RPC_S_OK = 0;
constexpr RPC_STATUS RPC_S_UUID_LOCAL_ONLY = 1824;
constexpr RPC_STATUS RPC_S_UUID_NO_ADDRESS = 1739;
constexpr UINT32 RPC_C_AUTHN_WINNT = 10;
RPC_STATUS UuidCreate(UUID* uuid);
