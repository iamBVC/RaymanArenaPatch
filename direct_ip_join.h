#pragma once

#include <cstdint>
#include <windows.h>

struct DirectJoinTarget
{
    std::uint32_t addressV4NetworkOrder;
    std::uint16_t publicPortHostOrder;
};

bool ShowDirectJoinDialog(DirectJoinTarget& outTarget, std::uint16_t defaultPortHostOrder);
void InitializeDirectIpJoin(HINSTANCE moduleInstance);
void SetDirectIpJoinAdapter(std::uint32_t addressHostOrder, std::uint8_t prefixLength);
void ShutdownDirectIpJoin();
