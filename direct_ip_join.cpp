#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <string>
#include <vector>

#include "direct_ip_join.h"

namespace
{
constexpr std::uint16_t kDefaultDiscoveryPort = 41000;
constexpr int kMaxHostLength = 254;
constexpr std::uint16_t kLobbyJoinTcpPort = 41500;
constexpr std::uint16_t kGameplayHostUdpPort = 41501;
constexpr std::uint16_t kGameplayClientUdpPort = 41504;
constexpr DWORD kTcpDiagnosticsIntervalMs = 250;
constexpr int kLoggedPacketBytes = 512;
constexpr ULONGLONG kGameplayRouteLifetime = 120000;
constexpr std::uint16_t kMinimumBasePort = 1025;
constexpr std::uint16_t kMaximumBasePort = 65533;
constexpr int kAddressControlId = 1001;
constexpr int kPortControlId = 1002;
constexpr int kJoinControlId = 1003;
constexpr int kCancelControlId = 1004;
constexpr int kLanControlId = 1005;
constexpr int kHotkeyId = 0x4A01;
constexpr wchar_t kWindowClassName[] = L"RaymanArenaDirectIpJoin";

using SendToFunction = int (WSAAPI*)(SOCKET, const char*, int, int, const sockaddr*, int);
using RecvFromFunction = int (WSAAPI*)(SOCKET, char*, int, int, sockaddr*, int*);
using SendFunction = int (WSAAPI*)(SOCKET, const char*, int, int);
using RecvFunction = int (WSAAPI*)(SOCKET, char*, int, int);
using BindFunction = int (WSAAPI*)(SOCKET, const sockaddr*, int);
using ConnectFunction = int (WSAAPI*)(SOCKET, const sockaddr*, int);

SRWLOCK g_stateLock = SRWLOCK_INIT;
std::atomic<bool> g_joinTargetArmed{false};
std::atomic<bool> g_shutdownRequested{false};
std::atomic<DWORD> g_hotkeyThreadId{0};
HINSTANCE g_moduleInstance{};
SendToFunction g_originalSendTo{};
RecvFromFunction g_originalRecvFrom{};
SendFunction g_originalSend{};
RecvFunction g_originalRecv{};
BindFunction g_originalBind{};
ConnectFunction g_originalConnect{};
SOCKET g_discoverySocket = INVALID_SOCKET;
struct LobbyRoute
{
    std::uint32_t advertisedAddress{};
    sockaddr_in peer{};
    SOCKET listener = INVALID_SOCKET;
    ULONGLONG expires{};
};
LobbyRoute g_lobbyRoutes[32]{};
struct GameplayRoute
{
    std::uint32_t advertisedAddress{};
    std::uint32_t publicAddress{};
    std::uint16_t discoveryPort{};
    std::uint16_t publicPort{};
    ULONGLONG expires{};
};
GameplayRoute g_gameplayRoutes[32]{};
std::uint32_t g_targetAddressNetworkOrder{};
std::uint32_t g_advertisedHostAddress{};
std::uint16_t g_targetBasePortHostOrder{};
std::uint32_t g_adapterAddressHostOrder{};
std::uint8_t g_adapterPrefixLength{};
bool g_adapterConfigured{};
bool g_hooksReady{};

SRWLOCK g_logLock = SRWLOCK_INIT;
HANDLE g_logFile = INVALID_HANDLE_VALUE;
std::atomic<DWORD> g_logBytes{};
std::uint64_t g_logSequence{};
constexpr DWORD kLogLimit = 8 * 1024 * 1024;

void NetLog(const char* format, ...)
{
    if (g_logBytes.load(std::memory_order_relaxed) >= kLogLimit)
        return;
    const DWORD lastError = GetLastError();
    char message[1400]{};
    va_list args;
    va_start(args, format);
    vsnprintf(message, sizeof(message), format, args);
    va_end(args);

    AcquireSRWLockExclusive(&g_logLock);
    if (g_logFile != INVALID_HANDLE_VALUE && g_logBytes.load(std::memory_order_relaxed) < kLogLimit)
    {
        const auto sequence = ++g_logSequence;
        SYSTEMTIME now{};
        GetSystemTime(&now);
        char line[1536]{};
        const int size = snprintf(line, sizeof(line),
            "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ [seq=%llu tid=%lu] %s\r\n",
            unsigned(now.wYear), unsigned(now.wMonth), unsigned(now.wDay),
            unsigned(now.wHour), unsigned(now.wMinute), unsigned(now.wSecond), unsigned(now.wMilliseconds),
            static_cast<unsigned long long>(sequence), GetCurrentThreadId(), message);
        DWORD written = 0;
        if (size > 0 && size < static_cast<int>(sizeof(line))
            && WriteFile(g_logFile, line, static_cast<DWORD>(size), &written, nullptr))
            g_logBytes.fetch_add(written, std::memory_order_relaxed);
        else
            g_logBytes.store(kLogLimit, std::memory_order_relaxed);
        if (g_logBytes.load(std::memory_order_relaxed) >= kLogLimit)
        {
            constexpr char limit[] = "Log size limit reached.\r\n";
            WriteFile(g_logFile, limit, sizeof(limit) - 1, &written, nullptr);
        }
    }
    ReleaseSRWLockExclusive(&g_logLock);
    SetLastError(lastError);
}

void LogRuntimeContext()
{
    char executablePath[MAX_PATH] = "unknown";
    const DWORD executableLength = GetModuleFileNameA(nullptr, executablePath, MAX_PATH);
    if (executableLength == 0)
        executablePath[0] = '\0';
    else if (executableLength >= MAX_PATH)
        executablePath[MAX_PATH - 1] = '\0';

    char workingDirectory[MAX_PATH] = "unknown";
    const DWORD directoryLength = GetCurrentDirectoryA(MAX_PATH, workingDirectory);
    if (directoryLength == 0)
        workingDirectory[0] = '\0';
    else if (directoryLength >= MAX_PATH)
        workingDirectory[MAX_PATH - 1] = '\0';

    NetLog("runtime exe=%s cwd=%s", executablePath, workingDirectory);
}

void LogAdapterSelection()
{
    std::uint32_t addressHostOrder = 0;
    std::uint8_t prefixLength = 0;
    bool configured = false;
    AcquireSRWLockShared(&g_stateLock);
    addressHostOrder = g_adapterAddressHostOrder;
    prefixLength = g_adapterPrefixLength;
    configured = g_adapterConfigured;
    ReleaseSRWLockShared(&g_stateLock);

    if (!configured)
    {
        NetLog("adapter selected not configured");
        return;
    }

    NetLog("adapter selected ipv4=%u.%u.%u.%u prefix=%u",
        unsigned((addressHostOrder >> 24) & 0xFF), unsigned((addressHostOrder >> 16) & 0xFF),
        unsigned((addressHostOrder >> 8) & 0xFF), unsigned(addressHostOrder & 0xFF), unsigned(prefixLength));
}

void FormatEndpoint(const sockaddr_in& endpoint, char (&text)[24])
{
    const auto* ip = reinterpret_cast<const unsigned char*>(&endpoint.sin_addr.s_addr);
    snprintf(text, sizeof(text), "%u.%u.%u.%u:%u", unsigned(ip[0]), unsigned(ip[1]), unsigned(ip[2]),
        unsigned(ip[3]), unsigned(ntohs(endpoint.sin_port)));
}

void FormatPacketPrefix(const char* buffer, int length, char (&hex)[kLoggedPacketBytes * 2 + 1])
{
    hex[0] = '\0';
    if (!buffer || length <= 0)
        return;

    const int count = length < kLoggedPacketBytes ? length : kLoggedPacketBytes;
    for (int index = 0; index < count; ++index)
    {
        const auto byte = static_cast<unsigned char>(buffer[index]);
        snprintf(hex + index * 2, sizeof(hex) - index * 2, "%02X", unsigned(byte));
    }
}

struct TcpConnectionSnapshot
{
    DWORD state{};
    DWORD localAddress{};
    std::uint16_t localPort{};
    DWORD remoteAddress{};
    std::uint16_t remotePort{};
};

bool SameTcpEndpoint(const TcpConnectionSnapshot& left, const TcpConnectionSnapshot& right)
{
    return left.localAddress == right.localAddress && left.localPort == right.localPort
        && left.remoteAddress == right.remoteAddress && left.remotePort == right.remotePort;
}

const char* TcpStateName(DWORD state)
{
    switch (state)
    {
    case MIB_TCP_STATE_CLOSED: return "CLOSED";
    case MIB_TCP_STATE_LISTEN: return "LISTEN";
    case MIB_TCP_STATE_SYN_SENT: return "SYN_SENT";
    case MIB_TCP_STATE_SYN_RCVD: return "SYN_RCVD";
    case MIB_TCP_STATE_ESTAB: return "ESTABLISHED";
    case MIB_TCP_STATE_FIN_WAIT1: return "FIN_WAIT1";
    case MIB_TCP_STATE_FIN_WAIT2: return "FIN_WAIT2";
    case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
    case MIB_TCP_STATE_CLOSING: return "CLOSING";
    case MIB_TCP_STATE_LAST_ACK: return "LAST_ACK";
    case MIB_TCP_STATE_TIME_WAIT: return "TIME_WAIT";
    case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
    default: return "UNKNOWN";
    }
}

bool QueryTcpConnections(std::vector<TcpConnectionSnapshot>& connections, DWORD& error)
{
    connections.clear();
    DWORD bufferSize = 0;
    DWORD result = GetExtendedTcpTable(nullptr, &bufferSize, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (result == ERROR_NO_DATA)
    {
        error = NO_ERROR;
        return true;
    }
    if (result != ERROR_INSUFFICIENT_BUFFER && result != NO_ERROR)
    {
        error = result;
        return false;
    }
    if (bufferSize == 0)
    {
        error = NO_ERROR;
        return true;
    }

    std::vector<std::uint8_t> buffer(bufferSize);
    for (int attempt = 0; attempt < 2; ++attempt)
    {
        result = GetExtendedTcpTable(buffer.data(), &bufferSize, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (result == ERROR_INSUFFICIENT_BUFFER)
        {
            buffer.resize(bufferSize);
            continue;
        }
        if (result == ERROR_NO_DATA)
        {
            error = NO_ERROR;
            return true;
        }
        if (result != NO_ERROR)
        {
            error = result;
            return false;
        }

        const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buffer.data());
        const DWORD processId = GetCurrentProcessId();
        for (DWORD index = 0; index < table->dwNumEntries; ++index)
        {
            const auto& row = table->table[index];
            if (row.dwOwningPid != processId)
                continue;

            const auto localPort = static_cast<std::uint16_t>(ntohs(static_cast<u_short>(row.dwLocalPort)));
            const auto remotePort = static_cast<std::uint16_t>(ntohs(static_cast<u_short>(row.dwRemotePort)));
            if (localPort != kLobbyJoinTcpPort && remotePort != kLobbyJoinTcpPort)
                continue;

            connections.push_back({row.dwState, row.dwLocalAddr, localPort, row.dwRemoteAddr, remotePort});
        }
        std::sort(connections.begin(), connections.end(), [](const auto& left, const auto& right)
        {
            if (left.localAddress != right.localAddress) return left.localAddress < right.localAddress;
            if (left.localPort != right.localPort) return left.localPort < right.localPort;
            if (left.remoteAddress != right.remoteAddress) return left.remoteAddress < right.remoteAddress;
            if (left.remotePort != right.remotePort) return left.remotePort < right.remotePort;
            return left.state < right.state;
        });
        error = NO_ERROR;
        return true;
    }

    error = ERROR_INSUFFICIENT_BUFFER;
    return false;
}

void LogTcpConnection(const TcpConnectionSnapshot& connection)
{
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = connection.localAddress;
    local.sin_port = htons(connection.localPort);
    sockaddr_in remote{};
    remote.sin_family = AF_INET;
    remote.sin_addr.s_addr = connection.remoteAddress;
    remote.sin_port = htons(connection.remotePort);

    char localText[24], remoteText[24];
    FormatEndpoint(local, localText);
    FormatEndpoint(remote, remoteText);
    if (connection.state == MIB_TCP_STATE_ESTAB && connection.localPort == kLobbyJoinTcpPort)
        NetLog("tcp accepted state=ESTABLISHED local=%s peer=%s", localText, remoteText);
    else
        NetLog("tcp state=%s local=%s remote=%s", TcpStateName(connection.state), localText, remoteText);
}

struct DialogContext
{
    DirectJoinTarget* output{};
    std::wstring defaultAddress;
    std::uint16_t defaultPort{};
    HWND addressEdit{};
    HWND portEdit{};
    bool finished{};
    bool accepted{};
};

bool IsValidBasePort(const std::uint32_t port)
{
    return port >= kMinimumBasePort && port <= kMaximumBasePort;
}

bool ParseIpv4(const wchar_t* text, std::uint32_t& addressNetworkOrder)
{
    if (!text || !*text)
        return false;

    std::uint32_t addressHostOrder = 0;
    const wchar_t* cursor = text;

    for (int component = 0; component < 4; ++component)
    {
        if (*cursor < L'0' || *cursor > L'9')
            return false;

        std::uint32_t octet = 0;
        int digits = 0;
        while (*cursor >= L'0' && *cursor <= L'9')
        {
            octet = octet * 10 + static_cast<std::uint32_t>(*cursor - L'0');
            if (octet > 255 || ++digits > 3)
                return false;
            ++cursor;
        }

        addressHostOrder = (addressHostOrder << 8) | octet;
        if (component < 3)
        {
            if (*cursor != L'.')
                return false;
            ++cursor;
        }
        else if (*cursor != L'\0')
        {
            return false;
        }
    }

    const std::uint8_t firstOctet = static_cast<std::uint8_t>(addressHostOrder >> 24);
    if (firstOctet == 0 || firstOctet >= 224 || addressHostOrder == 0xFFFFFFFFU)
        return false;

    addressNetworkOrder = htonl(addressHostOrder);
    return true;
}

bool ResolveHostIpv4(const wchar_t* text, std::uint32_t& addressNetworkOrder)
{
    if (ParseIpv4(text, addressNetworkOrder))
        return true;

    bool hasLetter = false;
    for (const wchar_t* ch = text; *ch; ++ch)
    {
        const bool letter = (*ch >= L'a' && *ch <= L'z') || (*ch >= L'A' && *ch <= L'Z');
        if (!letter && !(*ch >= L'0' && *ch <= L'9') && *ch != L'.' && *ch != L'-')
            return false;
        hasLetter |= letter;
    }
    if (!hasLetter)
        return false;

    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0)
        return false;

    ADDRINFOW hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    ADDRINFOW* results = nullptr;
    bool found = false;
    if (GetAddrInfoW(text, nullptr, &hints, &results) == 0)
    {
        for (const auto* entry = results; entry; entry = entry->ai_next)
        {
            if (entry->ai_family != AF_INET || !entry->ai_addr || entry->ai_addrlen < sizeof(sockaddr_in))
                continue;
            const auto address = reinterpret_cast<const sockaddr_in*>(entry->ai_addr)->sin_addr.s_addr;
            const auto firstOctet = ntohl(address) >> 24;
            if (firstOctet == 0 || firstOctet >= 224)
                continue;
            addressNetworkOrder = address;
            found = true;
            break;
        }
        FreeAddrInfoW(results);
    }
    WSACleanup();
    return found;
}

bool ParseBasePort(const wchar_t* text, std::uint16_t& portHostOrder)
{
    if (!text || !*text)
        return false;

    std::uint32_t port = 0;
    for (const wchar_t* cursor = text; *cursor; ++cursor)
    {
        if (*cursor < L'0' || *cursor > L'9')
            return false;

        port = port * 10 + static_cast<std::uint32_t>(*cursor - L'0');
        if (port > kMaximumBasePort)
            return false;
    }

    if (!IsValidBasePort(port))
        return false;

    portHostOrder = static_cast<std::uint16_t>(port);
    return true;
}

std::wstring GetGameFilePath(const wchar_t* name)
{
    wchar_t executablePath[MAX_PATH]{};
    const DWORD pathLength = GetModuleFileNameW(nullptr, executablePath, MAX_PATH);
    if (pathLength == 0 || pathLength >= MAX_PATH)
        return {};

    std::wstring configPath(executablePath, pathLength);
    const auto separator = configPath.find_last_of(L"\\/");
    if (separator == std::wstring::npos)
        return {};

    configPath.resize(separator + 1);
    configPath += name;
    return configPath;
}

struct DirectIpDefaults
{
    std::wstring addressText;
    DirectJoinTarget target{};
    bool canJoinAutomatically{};
};

DirectIpDefaults LoadDirectIpDefaults(std::uint16_t fallbackPort)
{
    DirectIpDefaults defaults{};
    defaults.target.publicPortHostOrder = fallbackPort;
    const std::wstring configPath = GetGameFilePath(L"arenaPatchDirectIp.ini");
    if (configPath.empty())
        return defaults;

    wchar_t address[kMaxHostLength + 2]{};
    const DWORD addressLength = GetPrivateProfileStringW(L"DirectIP", L"ServerIP", L"", address,
        static_cast<DWORD>(std::size(address)), configPath.c_str());
    if (addressLength <= kMaxHostLength)
        defaults.addressText = address;

    wchar_t port[16]{};
    const auto fallbackText = std::to_wstring(fallbackPort);
    const DWORD portLength = GetPrivateProfileStringW(L"DirectIP", L"DiscoveryPort", fallbackText.c_str(), port,
        static_cast<DWORD>(std::size(port)), configPath.c_str());
    const bool validPort = portLength < std::size(port) - 1
        && ParseBasePort(port, defaults.target.publicPortHostOrder);
    if (!validPort)
        OutputDebugStringW(L"RaymanArenaPatch: invalid DiscoveryPort in arenaPatchDirectIp.ini; using the default port.\n");

    defaults.canJoinAutomatically = !defaults.addressText.empty() && validPort;
    return defaults;
}

bool IsAdapterBroadcast(const std::uint32_t addressNetworkOrder)
{
    const std::uint32_t addressHostOrder = ntohl(addressNetworkOrder);
    if (addressHostOrder == 0xFFFFFFFFU)
        return true;

    if (!g_adapterConfigured || g_adapterPrefixLength >= 31)
        return false;

    const std::uint32_t mask = g_adapterPrefixLength == 0
        ? 0U
        : 0xFFFFFFFFU << (32 - g_adapterPrefixLength);
    const std::uint32_t subnet = g_adapterAddressHostOrder & mask;
    return (addressHostOrder & mask) == subnet && (addressHostOrder | mask) == 0xFFFFFFFFU;
}

bool HookImport(HMODULE image, const char* dllName, const char* functionName, FARPROC functionAddress,
    FARPROC detourAddress, FARPROC* originalFunction)
{
    if (!image || !functionAddress || !detourAddress || !originalFunction)
        return false;

    auto* base = reinterpret_cast<std::uint8_t*>(image);
    auto* dosHeader = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        return false;

    auto* ntHeaders = reinterpret_cast<IMAGE_NT_HEADERS32*>(base + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE || ntHeaders->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        return false;

    const IMAGE_DATA_DIRECTORY& importsDirectory = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!importsDirectory.VirtualAddress || importsDirectory.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR))
        return false;

    auto* imports = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + importsDirectory.VirtualAddress);
    const std::size_t importCount = importsDirectory.Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);
    bool found = false;

    for (std::size_t importIndex = 0; importIndex < importCount && imports[importIndex].Name; ++importIndex)
    {
        const char* importedDll = reinterpret_cast<const char*>(base + imports[importIndex].Name);
        if (lstrcmpiA(importedDll, dllName) != 0 || !imports[importIndex].FirstThunk)
            continue;

        const DWORD lookupRva = imports[importIndex].OriginalFirstThunk
            ? imports[importIndex].OriginalFirstThunk
            : imports[importIndex].FirstThunk;
        auto* lookup = reinterpret_cast<IMAGE_THUNK_DATA32*>(base + lookupRva);
        auto* addressTable = reinterpret_cast<IMAGE_THUNK_DATA32*>(base + imports[importIndex].FirstThunk);
        const std::size_t thunkLimit = (ntHeaders->OptionalHeader.SizeOfImage - imports[importIndex].FirstThunk)
            / sizeof(IMAGE_THUNK_DATA32);

        for (std::size_t thunkIndex = 0; thunkIndex < thunkLimit && addressTable[thunkIndex].u1.Function; ++thunkIndex)
        {
            bool matchesName = false;
            if (imports[importIndex].OriginalFirstThunk && !IMAGE_SNAP_BY_ORDINAL32(lookup[thunkIndex].u1.Ordinal))
            {
                const DWORD nameRva = lookup[thunkIndex].u1.AddressOfData;
                const auto* importedName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + nameRva);
                matchesName = std::strcmp(reinterpret_cast<const char*>(importedName->Name), functionName) == 0;
            }

            const DWORD currentAddress = addressTable[thunkIndex].u1.Function;
            const DWORD targetAddress = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(functionAddress));
            const DWORD replacementAddress = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(detourAddress));
            if (!matchesName && currentAddress != targetAddress && currentAddress != replacementAddress)
                continue;

            if (currentAddress == replacementAddress)
            {
                found = true;
                continue;
            }

            auto* slot = reinterpret_cast<PVOID volatile*>(&addressTable[thunkIndex].u1.Function);
            DWORD oldProtection = 0;
            if (!VirtualProtect(const_cast<PVOID*>(slot), sizeof(PVOID), PAGE_READWRITE, &oldProtection))
                continue;

            const PVOID previousAddress = InterlockedExchangePointer(slot, reinterpret_cast<PVOID>(detourAddress));
            DWORD ignoredProtection = 0;
            VirtualProtect(const_cast<PVOID*>(slot), sizeof(PVOID), oldProtection, &ignoredProtection);

            if (previousAddress && previousAddress != reinterpret_cast<PVOID>(detourAddress))
                *originalFunction = reinterpret_cast<FARPROC>(previousAddress);
            found = true;
        }
    }

    return found;
}

void ArmJoinTarget(const DirectJoinTarget& target)
{
    AcquireSRWLockExclusive(&g_stateLock);
    g_joinTargetArmed.store(false, std::memory_order_release);
    g_targetAddressNetworkOrder = target.addressV4NetworkOrder;
    g_advertisedHostAddress = 0;
    g_targetBasePortHostOrder = target.publicPortHostOrder;
    g_joinTargetArmed.store(true, std::memory_order_release);
    ReleaseSRWLockExclusive(&g_stateLock);
    sockaddr_in endpoint{};
    endpoint.sin_addr.s_addr = target.addressV4NetworkOrder;
    endpoint.sin_port = htons(target.publicPortHostOrder);
    char text[24];
    FormatEndpoint(endpoint, text);
    NetLog("direct target=%s", text);
}

bool GetSocketEndpoint(SOCKET socket, sockaddr_in& local)
{
    int size = sizeof(local);
    return socket != INVALID_SOCKET
        && getsockname(socket, reinterpret_cast<sockaddr*>(&local), &size) == 0
        && size == sizeof(local) && local.sin_family == AF_INET;
}

bool IsBoundToPort(SOCKET socket, std::uint16_t port)
{
    sockaddr_in local{};
    return GetSocketEndpoint(socket, local) && ntohs(local.sin_port) == port;
}

bool GetTcpEndpoints(SOCKET socket, sockaddr_in& local, sockaddr_in& remote)
{
    if (!GetSocketEndpoint(socket, local))
        return false;

    int remoteLength = sizeof(remote);
    if (getpeername(socket, reinterpret_cast<sockaddr*>(&remote), &remoteLength) != 0
        || remoteLength != sizeof(remote) || remote.sin_family != AF_INET)
        return false;

    return true;
}

void LogTcpPacket(const char* direction, SOCKET socket, const char* buffer, int length)
{
    sockaddr_in local{}, remote{};
    if (!GetTcpEndpoints(socket, local, remote))
        return;

    char localText[24], remoteText[24], hex[kLoggedPacketBytes * 2 + 1];
    FormatEndpoint(local, localText);
    FormatEndpoint(remote, remoteText);
    FormatPacketPrefix(buffer, length, hex);
    NetLog("tcp %s socket=%llu local=%s remote=%s bytes=%d hex=%s%s",
        direction, static_cast<unsigned long long>(socket), localText, remoteText, length, hex,
        length > kLoggedPacketBytes ? "..." : "");
}

void LogTcpError(const char* operation, SOCKET socket, int error)
{
    sockaddr_in local{}, remote{};
    if (!GetTcpEndpoints(socket, local, remote))
        return;

    char localText[24], remoteText[24];
    FormatEndpoint(local, localText);
    FormatEndpoint(remote, remoteText);
    NetLog("tcp %s error=%d local=%s remote=%s", operation, error, localText, remoteText);
}

bool IsDiscoverySocket(SOCKET socket)
{
    return IsBoundToPort(socket, kDefaultDiscoveryPort);
}

void RememberGameplayPeer(std::uint32_t advertised, std::uint32_t publicAddress,
    std::uint16_t discoveryPort, ULONGLONG now)
{
    GameplayRoute* freeRoute = nullptr;
    for (auto& route : g_gameplayRoutes)
    {
        if (route.expires > now && route.advertisedAddress == advertised && route.publicAddress == publicAddress)
        {
            route.discoveryPort = discoveryPort;
            route.expires = now + kGameplayRouteLifetime;
            return;
        }
        if (!freeRoute && route.expires <= now)
            freeRoute = &route;
    }
    if (freeRoute)
        *freeRoute = {advertised, publicAddress, discoveryPort, 0, now + kGameplayRouteLifetime};
}

void TranslateGameplayClient(sockaddr_in& peer)
{
    const auto now = GetTickCount64();
    AcquireSRWLockExclusive(&g_stateLock);
    GameplayRoute* match = nullptr;
    bool ambiguous = false;
    for (auto& route : g_gameplayRoutes)
    {
        if (route.expires <= now || route.publicAddress != peer.sin_addr.s_addr
            || (route.publicPort && route.publicPort != peer.sin_port))
            continue;
        if (match)
        {
            ambiguous = true;
            match = nullptr;
            break;
        }
        match = &route;
    }
    if (match)
    {
        for (const auto& route : g_gameplayRoutes)
        {
            if (&route != match && route.expires > now && route.advertisedAddress == match->advertisedAddress)
            {
                ambiguous = true;
                match = nullptr;
                break;
            }
        }
    }

    const bool learned = match && match->publicPort == 0;
    const auto advertised = match ? match->advertisedAddress : 0U;
    if (match)
    {
        match->publicPort = peer.sin_port;
        match->expires = now + kGameplayRouteLifetime;
    }
    ReleaseSRWLockExclusive(&g_stateLock);
    if (advertised)
    {
        char actual[24], presented[24];
        FormatEndpoint(peer, actual);
        peer.sin_addr.s_addr = advertised;
        peer.sin_port = htons(kGameplayClientUdpPort);
        FormatEndpoint(peer, presented);
        NetLog("gameplay rx peer=%s presented=%s route=%s", actual, presented, learned ? "learned" : "matched");
    }
    else if (ambiguous)
        NetLog("gameplay rx route ambiguous; source unchanged");
}

void TranslateGameplayHost(sockaddr_in& peer)
{
    if (ntohs(peer.sin_port) != kGameplayHostUdpPort)
        return;

    AcquireSRWLockShared(&g_stateLock);
    const auto advertised = g_joinTargetArmed.load(std::memory_order_acquire)
        && peer.sin_addr.s_addr == g_targetAddressNetworkOrder ? g_advertisedHostAddress : 0U;
    ReleaseSRWLockShared(&g_stateLock);
    if (!advertised || advertised == peer.sin_addr.s_addr)
        return;

    char actual[24], presented[24];
    FormatEndpoint(peer, actual);
    peer.sin_addr.s_addr = advertised;
    FormatEndpoint(peer, presented);
    NetLog("gameplay rx host=%s presented=%s", actual, presented);
}

bool LobbyAddress(const char* buffer, int length, std::uint32_t& address, int* fieldEnd = nullptr)
{
    // Lobby LAN framing: network-order message length, then 's' and an IPv4 string.
    if (!buffer || length < 14 || length > 1024 || buffer[3] != 's')
        return false;
    const auto* bytes = reinterpret_cast<const unsigned char*>(buffer);
    const int declared = (bytes[0] << 16) | (bytes[1] << 8) | bytes[2];
    if (declared != length)
        return false;

    wchar_t text[16]{};
    int count = 0;
    for (int i = 4; i < length && count < 16; ++i)
    {
        if (buffer[i] == '-' || buffer[i] == '\0')
        {
            if (fieldEnd)
                *fieldEnd = i;
            return count > 0 && count < 16 && ParseIpv4(text, address);
        }
        if (count == 15 || (buffer[i] != '.' && (buffer[i] < '0' || buffer[i] > '9')))
            return false;
        text[count++] = static_cast<wchar_t>(buffer[i]);
    }
    return false;
}

char LobbyMessageKind(const char* buffer, int length, int addressEnd)
{
    while (addressEnd < length && buffer[addressEnd] != '\0')
        ++addressEnd;
    return length - addressEnd >= 5 && buffer[addressEnd + 1] == '['
        && buffer[addressEnd + 2] == 's' && buffer[addressEnd + 4] == '\0'
        ? buffer[addressEnd + 3] : '\0';
}

bool IsStartGameAnnouncement(const char* buffer, int length)
{
    constexpr char field[] = "Start=1";
    constexpr int fieldLength = sizeof(field) - 1;
    if (!buffer || length < fieldLength)
        return false;

    for (int index = 0; index <= length - fieldLength; ++index)
    {
        if (std::memcmp(buffer + index, field, fieldLength) != 0)
            continue;

        const bool hasFieldBoundaryBefore = index == 0 || buffer[index - 1] == 'T'
            || buffer[index - 1] == '|' || buffer[index - 1] == '\0';
        const int fieldEnd = index + fieldLength;
        const bool hasFieldBoundaryAfter = fieldEnd == length || buffer[fieldEnd] == '|'
            || buffer[fieldEnd] == '\0';
        if (hasFieldBoundaryBefore && hasFieldBoundaryAfter)
            return true;
    }
    return false;
}

int ReplaceLobbyAddress(char* buffer, int received, int capacity, int addressEnd, const in_addr& address)
{
    const auto* octets = reinterpret_cast<const unsigned char*>(&address.s_addr);
    char replacement[16]{};
    int size = 0;
    for (int i = 0; i < 4; ++i)
    {
        const unsigned octet = octets[i];
        if (i)
            replacement[size++] = '.';
        if (octet >= 100)
            replacement[size++] = static_cast<char>('0' + octet / 100);
        if (octet >= 10)
            replacement[size++] = static_cast<char>('0' + (octet / 10) % 10);
        replacement[size++] = static_cast<char>('0' + octet % 10);
    }

    constexpr int addressStart = 4;
    const int newLength = received - (addressEnd - addressStart) + size;
    if (newLength > capacity)
        return received;

    std::memmove(buffer + addressStart + size, buffer + addressEnd, received - addressEnd);
    std::memcpy(buffer + addressStart, replacement, size);
    buffer[0] = static_cast<char>((newLength >> 16) & 0xFF);
    buffer[1] = static_cast<char>((newLength >> 8) & 0xFF);
    buffer[2] = static_cast<char>(newLength & 0xFF);
    return newLength;
}

int WSAAPI HookBind(SOCKET socket, const sockaddr* address, int length)
{
    const int result = g_originalBind(socket, address, length);
    const int error = result == SOCKET_ERROR ? WSAGetLastError() : 0;
    if (address && length == sizeof(sockaddr_in) && address->sa_family == AF_INET)
    {
        char requested[24], bound[24] = "unknown";
        FormatEndpoint(*reinterpret_cast<const sockaddr_in*>(address), requested);
        sockaddr_in actual{};
        if (result == 0 && GetSocketEndpoint(socket, actual))
            FormatEndpoint(actual, bound);
        NetLog("bind socket=%llu requested=%s bound=%s result=%d wsa=%d",
            static_cast<unsigned long long>(socket), requested, bound, result, error);
    }
    if (result == 0 && address && length == sizeof(sockaddr_in) && address->sa_family == AF_INET
        && ntohs(reinterpret_cast<const sockaddr_in*>(address)->sin_port) == kDefaultDiscoveryPort)
    {
        AcquireSRWLockExclusive(&g_stateLock);
        g_discoverySocket = socket;
        for (auto& route : g_lobbyRoutes)
            route.expires = 0;
        ReleaseSRWLockExclusive(&g_stateLock);
    }
    if (result == SOCKET_ERROR)
        WSASetLastError(error);
    return result;
}

int WSAAPI HookRecvFrom(SOCKET socket, char* buffer, int length, int flags, sockaddr* source, int* sourceLength)
{
    const int result = g_originalRecvFrom(socket, buffer, length, flags, source, sourceLength);
    const int error = result == SOCKET_ERROR ? WSAGetLastError() : 0;
    if (result == SOCKET_ERROR)
    {
        if (error != WSAEWOULDBLOCK && error != WSAEINTR)
        {
            sockaddr_in local{};
            char localText[24] = "unknown";
            if (GetSocketEndpoint(socket, local))
                FormatEndpoint(local, localText);
            NetLog("udp rx error socket=%llu local=%s error=%d",
                static_cast<unsigned long long>(socket), localText, error);
        }
        WSASetLastError(error);
        return result;
    }

    std::uint32_t advertised{};
    int fieldEnd = 0;
    if (!source || !sourceLength || *sourceLength < sizeof(sockaddr_in)
        || source->sa_family != AF_INET)
        return result;

    auto& peer = *reinterpret_cast<sockaddr_in*>(source);
    sockaddr_in local{};
    const bool hasLocal = GetSocketEndpoint(socket, local);
    if (hasLocal)
    {
        char from[24], to[24];
        FormatEndpoint(peer, from);
        FormatEndpoint(local, to);
        char hex[kLoggedPacketBytes * 2 + 1];
        FormatPacketPrefix(buffer, result, hex);
        NetLog("udp rx socket=%llu from=%s local=%s bytes=%d hex=%s%s",
            static_cast<unsigned long long>(socket), from, to, result, hex,
            result > kLoggedPacketBytes ? "..." : "");
    }
    if (!hasLocal || ntohs(local.sin_port) != kDefaultDiscoveryPort)
    {
        if (peer.sin_port && hasLocal && ntohs(local.sin_port) == kGameplayHostUdpPort)
            TranslateGameplayClient(peer);
        else if (hasLocal && ntohs(local.sin_port) == kGameplayClientUdpPort)
            TranslateGameplayHost(peer);
        return result;
    }
    if (!LobbyAddress(buffer, result, advertised, &fieldEnd))
        return result;

    const char messageKind = LobbyMessageKind(buffer, result, fieldEnd);
    const bool isRequest = messageKind == '4' || messageKind == '5';

    AcquireSRWLockExclusive(&g_stateLock);
    g_discoverySocket = socket;
    const bool isSelectedHost = g_joinTargetArmed.load(std::memory_order_acquire)
        && peer.sin_addr.s_addr == g_targetAddressNetworkOrder
        && ntohs(peer.sin_port) == g_targetBasePortHostOrder;
    if (messageKind == '6' && isSelectedHost)
        g_advertisedHostAddress = advertised;
    if (isRequest && peer.sin_addr.s_addr != advertised && peer.sin_port != 0)
    {
        const auto now = GetTickCount64();
        LobbyRoute* available = nullptr;
        for (auto& route : g_lobbyRoutes)
        {
            if (route.expires <= now)
            {
                if (!available)
                    available = &route;
            }
            else if (route.advertisedAddress == advertised)
            {
                if (route.peer.sin_addr.s_addr == peer.sin_addr.s_addr && route.peer.sin_port == peer.sin_port)
                    available = &route;
                else
                {
                    route.listener = INVALID_SOCKET;
                    available = nullptr;
                }
                break;
            }
        }
        if (available)
        {
            *available = {advertised, peer, socket, now + 2000};
            RememberGameplayPeer(advertised, peer.sin_addr.s_addr, peer.sin_port, now);
        }
    }
    ReleaseSRWLockExclusive(&g_stateLock);
    if (messageKind == '6' && isSelectedHost && advertised != peer.sin_addr.s_addr)
    {
        const int updated = ReplaceLobbyAddress(buffer, result, length, fieldEnd, peer.sin_addr);
        sockaddr_in lan{};
        lan.sin_addr.s_addr = advertised;
        char from[24], to[24];
        FormatEndpoint(lan, from);
        FormatEndpoint(peer, to);
        NetLog("lobby selected advertised=%s observed=%s bytes=%d->%d", from, to, result, updated);
        return updated;
    }
    return result;
}

int WSAAPI HookConnect(SOCKET socket, const sockaddr* destination, int length)
{
    const sockaddr* requested = destination;
    sockaddr_in rewritten{};
    if (destination && length == sizeof(sockaddr_in) && destination->sa_family == AF_INET
        && g_joinTargetArmed.load(std::memory_order_acquire))
    {
        const auto& ipv4 = *reinterpret_cast<const sockaddr_in*>(destination);
        if (ntohs(ipv4.sin_port) == kLobbyJoinTcpPort)
        {
            AcquireSRWLockShared(&g_stateLock);
            if (g_joinTargetArmed.load(std::memory_order_acquire) && g_advertisedHostAddress != 0
                && ipv4.sin_addr.s_addr == g_advertisedHostAddress
                && ipv4.sin_addr.s_addr != g_targetAddressNetworkOrder)
            {
                rewritten = ipv4;
                rewritten.sin_addr.s_addr = g_targetAddressNetworkOrder;
            }
            ReleaseSRWLockShared(&g_stateLock);

            if (rewritten.sin_family == AF_INET)
            {
                int type = 0;
                int size = sizeof(type);
                if (getsockopt(socket, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&type), &size) == 0
                    && type == SOCK_STREAM)
                    destination = reinterpret_cast<const sockaddr*>(&rewritten);
            }
        }
    }

    const int result = g_originalConnect(socket, destination, length);
    const int error = result == SOCKET_ERROR ? WSAGetLastError() : 0;
    if (requested && length == sizeof(sockaddr_in) && requested->sa_family == AF_INET)
    {
        char from[24], to[24];
        FormatEndpoint(*reinterpret_cast<const sockaddr_in*>(requested), from);
        FormatEndpoint(*reinterpret_cast<const sockaddr_in*>(destination), to);
        NetLog("connect socket=%llu requested=%s actual=%s result=%d wsa=%d",
            static_cast<unsigned long long>(socket), from, to, result, error);
    }
    else
        NetLog("connect socket=%llu family=%d length=%d result=%d wsa=%d",
            static_cast<unsigned long long>(socket), destination ? int(destination->sa_family) : -1,
            length, result, error);
    if (result == SOCKET_ERROR)
        WSASetLastError(error);
    return result;
}

int WSAAPI HookSend(SOCKET socket, const char* buffer, int length, int flags)
{
    if (!g_originalSend)
    {
        WSASetLastError(WSAEINVAL);
        return SOCKET_ERROR;
    }

    const int result = g_originalSend(socket, buffer, length, flags);
    const int error = result == SOCKET_ERROR ? WSAGetLastError() : 0;
    if (result > 0)
        LogTcpPacket("tx", socket, buffer, result);
    else if (result == 0 && length > 0)
        LogTcpPacket("tx-zero", socket, buffer, result);
    else if (result == SOCKET_ERROR && error != WSAEWOULDBLOCK && error != WSAEINTR)
        LogTcpError("tx", socket, error);

    if (result == SOCKET_ERROR)
        WSASetLastError(error);
    return result;
}

int WSAAPI HookRecv(SOCKET socket, char* buffer, int length, int flags)
{
    if (!g_originalRecv)
    {
        WSASetLastError(WSAEINVAL);
        return SOCKET_ERROR;
    }

    const int result = g_originalRecv(socket, buffer, length, flags);
    const int error = result == SOCKET_ERROR ? WSAGetLastError() : 0;
    if (result > 0)
        LogTcpPacket("rx", socket, buffer, result);
    else if (result == 0)
        LogTcpPacket("rx-eof", socket, nullptr, 0);
    else if (result == SOCKET_ERROR && error != WSAEWOULDBLOCK && error != WSAEINTR)
        LogTcpError("rx", socket, error);

    if (result == SOCKET_ERROR)
        WSASetLastError(error);
    return result;
}

int WSAAPI HookSendTo(SOCKET socket, const char* buffer, int length, int flags, const sockaddr* destination, int destinationLength)
{
    if (!g_originalSendTo)
    {
        WSASetLastError(WSAEINVAL);
        return SOCKET_ERROR;
    }

    sockaddr_in rewrittenDestination{};
    const sockaddr* actualDestination = destination;
    SOCKET actualSocket = socket;
    sockaddr_in relayDestinations[32]{};
    std::size_t relayDestinationCount = 0;
    SOCKET relaySocket = INVALID_SOCKET;

    if (destination && destinationLength == sizeof(sockaddr_in) && destination->sa_family == AF_INET)
    {
        const auto& ipv4 = *reinterpret_cast<const sockaddr_in*>(destination);
        const auto port = ntohs(ipv4.sin_port);
        if (port == kGameplayHostUdpPort || port == kGameplayClientUdpPort)
        {
            const auto now = GetTickCount64();
            AcquireSRWLockShared(&g_stateLock);
            if (port == kGameplayHostUdpPort
                && g_joinTargetArmed.load(std::memory_order_acquire) && g_advertisedHostAddress != 0
                && ipv4.sin_addr.s_addr == g_advertisedHostAddress
                && IsBoundToPort(socket, kGameplayClientUdpPort))
            {
                rewrittenDestination = ipv4;
                rewrittenDestination.sin_addr.s_addr = g_targetAddressNetworkOrder;
                actualDestination = reinterpret_cast<const sockaddr*>(&rewrittenDestination);
            }
            else if (port == kGameplayClientUdpPort && IsBoundToPort(socket, kGameplayHostUdpPort))
            {
                const GameplayRoute* match = nullptr;
                for (const auto& route : g_gameplayRoutes)
                {
                    // The game can keep the TCP peer's public IP with the client's LAN UDP port.
                    if (route.expires <= now
                        || (route.advertisedAddress != ipv4.sin_addr.s_addr
                            && route.publicAddress != ipv4.sin_addr.s_addr))
                        continue;
                    if (match)
                    {
                        match = nullptr;
                        break;
                    }
                    match = &route;
                }
                if (match && match->publicPort)
                {
                    rewrittenDestination = ipv4;
                    rewrittenDestination.sin_addr.s_addr = match->publicAddress;
                    rewrittenDestination.sin_port = match->publicPort;
                    actualDestination = reinterpret_cast<const sockaddr*>(&rewrittenDestination);
                }
            }
            ReleaseSRWLockShared(&g_stateLock);
        }
    }

    if (destination && destinationLength == sizeof(sockaddr_in) && destination->sa_family == AF_INET
        && reinterpret_cast<const sockaddr_in*>(destination)->sin_port == htons(kDefaultDiscoveryPort))
    {
        const auto& ipv4 = *reinterpret_cast<const sockaddr_in*>(destination);
        const auto now = GetTickCount64();
        AcquireSRWLockExclusive(&g_stateLock);
        if (IsAdapterBroadcast(ipv4.sin_addr.s_addr))
        {
            std::uint32_t advertised{};
            int addressEnd = 0;
            const bool hasLobbyAddress = LobbyAddress(buffer, length, advertised, &addressEnd);
            const char kind = hasLobbyAddress ? LobbyMessageKind(buffer, length, addressEnd) : '\0';
            if (kind == '6' && IsStartGameAnnouncement(buffer, length)
                && IsDiscoverySocket(g_discoverySocket))
            {
                relaySocket = g_discoverySocket;
                for (const auto& route : g_gameplayRoutes)
                {
                    if (route.expires <= now || !route.discoveryPort || !route.publicPort)
                        continue;

                    const bool alreadyAdded = std::any_of(relayDestinations,
                        relayDestinations + relayDestinationCount, [&route](const sockaddr_in& endpoint)
                    {
                        return endpoint.sin_addr.s_addr == route.publicAddress
                            && endpoint.sin_port == route.discoveryPort;
                    });
                    if (alreadyAdded || relayDestinationCount >= std::size(relayDestinations))
                        continue;

                    auto& endpoint = relayDestinations[relayDestinationCount++];
                    endpoint.sin_family = AF_INET;
                    endpoint.sin_addr.s_addr = route.publicAddress;
                    endpoint.sin_port = route.discoveryPort;
                }
            }
            if (g_joinTargetArmed.load(std::memory_order_acquire)
                && (kind == '4' || kind == '5')
                && IsDiscoverySocket(g_discoverySocket))
            {
                rewrittenDestination = ipv4;
                rewrittenDestination.sin_addr.s_addr = g_targetAddressNetworkOrder;
                rewrittenDestination.sin_port = htons(g_targetBasePortHostOrder);
                actualDestination = reinterpret_cast<const sockaddr*>(&rewrittenDestination);
                actualSocket = g_discoverySocket;
            }
        }
        else
        {
            std::uint32_t advertised{};
            if (LobbyAddress(buffer, length, advertised) && advertised == htonl(g_adapterAddressHostOrder))
            {
                for (auto& route : g_lobbyRoutes)
                {
                    if (route.expires > now && route.advertisedAddress == ipv4.sin_addr.s_addr
                        && IsDiscoverySocket(route.listener))
                    {
                        rewrittenDestination = route.peer;
                        actualDestination = reinterpret_cast<const sockaddr*>(&rewrittenDestination);
                        actualSocket = route.listener;
                        route.expires = 0;
                        break;
                    }
                }
            }
        }
        ReleaseSRWLockExclusive(&g_stateLock);
    }

    const int result = g_originalSendTo(actualSocket, buffer, length, flags, actualDestination, destinationLength);
    const int originalLastError = WSAGetLastError();
    const int error = result == SOCKET_ERROR ? originalLastError : 0;
    sockaddr_in local{};
    const bool hasLocal = GetSocketEndpoint(actualSocket, local);
    char localText[24] = "unknown";
    if (hasLocal)
        FormatEndpoint(local, localText);
    if (destination && destinationLength == sizeof(sockaddr_in) && destination->sa_family == AF_INET)
    {
        char requested[24], actual[24], hex[kLoggedPacketBytes * 2 + 1];
        FormatEndpoint(*reinterpret_cast<const sockaddr_in*>(destination), requested);
        FormatEndpoint(*reinterpret_cast<const sockaddr_in*>(actualDestination), actual);
        FormatPacketPrefix(buffer, result > 0 ? result : length, hex);
        NetLog("udp tx socket=%llu->%llu local=%s requested=%s actual=%s bytes=%d result=%d wsa=%d hex=%s%s",
            static_cast<unsigned long long>(socket), static_cast<unsigned long long>(actualSocket),
            localText, requested, actual, length, result, error, hex,
            length > kLoggedPacketBytes ? "..." : "");
    }
    else
    {
        char hex[kLoggedPacketBytes * 2 + 1];
        FormatPacketPrefix(buffer, result > 0 ? result : length, hex);
        NetLog("udp tx socket=%llu->%llu local=%s family=%d length=%d bytes=%d result=%d wsa=%d hex=%s%s",
            static_cast<unsigned long long>(socket), static_cast<unsigned long long>(actualSocket), localText,
            destination ? int(destination->sa_family) : -1, destinationLength, length, result, error, hex,
            length > kLoggedPacketBytes ? "..." : "");
    }

    if (relaySocket != INVALID_SOCKET)
    {
        NetLog("lobby relay kind=6 start=1 candidates=%u socket=%llu",
            static_cast<unsigned>(relayDestinationCount), static_cast<unsigned long long>(relaySocket));
        for (std::size_t index = 0; index < relayDestinationCount; ++index)
        {
            const auto& endpoint = relayDestinations[index];
            const int relayResult = g_originalSendTo(relaySocket, buffer, length, flags,
                reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint));
            const int relayError = relayResult == SOCKET_ERROR ? WSAGetLastError() : 0;
            char peerText[24];
            FormatEndpoint(endpoint, peerText);
            NetLog("lobby relay kind=6 start=1 peer=%s bytes=%d result=%d wsa=%d",
                peerText, length, relayResult, relayError);
        }
    }

    WSASetLastError(originalLastError);
    return result;
}

bool MakeControl(HWND parent, const wchar_t* className, const wchar_t* text, DWORD style,
    int x, int y, int width, int height, int controlId, HWND& output)
{
    output = CreateWindowExW(0, className, text, style, x, y, width, height, parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(controlId)), g_moduleInstance, nullptr);
    if (!output)
        return false;

    SendMessageW(output, WM_SETFONT, reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)), TRUE);
    return true;
}

LRESULT CALLBACK DirectJoinWindowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    auto* context = reinterpret_cast<DialogContext*>(GetWindowLongPtrW(window, GWLP_USERDATA));

    switch (message)
    {
    case WM_NCCREATE:
    {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(create->lpCreateParams));
        return TRUE;
    }

    case WM_CREATE:
    {
        context = reinterpret_cast<DialogContext*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        HWND unused{};
        if (!context
            || !MakeControl(window, L"STATIC", L"Host IP or name:", WS_CHILD | WS_VISIBLE, 18, 20, 130, 22, 0, unused)
            || !MakeControl(window, L"EDIT", context->defaultAddress.c_str(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL,
                150, 17, 245, 24, kAddressControlId, context->addressEdit)
            || !MakeControl(window, L"STATIC", L"Discovery UDP port:", WS_CHILD | WS_VISIBLE, 18, 58, 130, 22, 0, unused)
            || !MakeControl(window, L"EDIT", std::to_wstring(context->defaultPort).c_str(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL,
                150, 55, 100, 24, kPortControlId, context->portEdit)
            || !MakeControl(window, L"STATIC",
                L"After clicking Join by IP, return to the LAN browser and refresh or wait for the host session to appear.",
                WS_CHILD | WS_VISIBLE, 18, 91, 375, 40, 0, unused)
            || !MakeControl(window, L"BUTTON", L"Join by IP", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                215, 145, 88, 27, kJoinControlId, unused)
            || !MakeControl(window, L"BUTTON", L"Use LAN", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                115, 145, 88, 27, kLanControlId, unused)
            || !MakeControl(window, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                307, 145, 88, 27, kCancelControlId, unused))
        {
            return -1;
        }

        SetFocus(context->addressEdit);
        return 0;
    }

    case WM_COMMAND:
        if (!context)
            return 0;

        if (LOWORD(wParam) == kLanControlId && HIWORD(wParam) == BN_CLICKED)
        {
            AcquireSRWLockExclusive(&g_stateLock);
            g_joinTargetArmed.store(false, std::memory_order_release);
            g_advertisedHostAddress = 0;
            ReleaseSRWLockExclusive(&g_stateLock);
            NetLog("LAN mode selected");
            DestroyWindow(window);
            return 0;
        }

        if (LOWORD(wParam) == kCancelControlId && HIWORD(wParam) == BN_CLICKED)
        {
            DestroyWindow(window);
            return 0;
        }

        if (LOWORD(wParam) == kJoinControlId && HIWORD(wParam) == BN_CLICKED)
        {
            wchar_t addressText[kMaxHostLength + 1]{};
            wchar_t portText[16]{};
            DirectJoinTarget target{};

            if (GetWindowTextLengthW(context->addressEdit) > kMaxHostLength)
            {
                MessageBoxW(window, L"The server name is too long.", L"Invalid direct-IP target", MB_OK | MB_ICONWARNING);
                return 0;
            }
            GetWindowTextW(context->addressEdit, addressText, static_cast<int>(std::size(addressText)));
            GetWindowTextW(context->portEdit, portText, static_cast<int>(std::size(portText)));
            if (!ParseBasePort(portText, target.publicPortHostOrder)
                || !ResolveHostIpv4(addressText, target.addressV4NetworkOrder))
            {
                MessageBoxW(window,
                    L"Enter an IPv4 address or a hostname that resolves to IPv4, and a UDP port from 1025 through 65533.",
                    L"Invalid direct-IP target", MB_OK | MB_ICONWARNING);
                return 0;
            }

            *context->output = target;
            context->accepted = true;
            DestroyWindow(window);
            return 0;
        }
        return 0;

    case WM_CLOSE:
        DestroyWindow(window);
        return 0;

    case WM_DESTROY:
        if (context)
            context->finished = true;
        return 0;

    case WM_NCDESTROY:
        SetWindowLongPtrW(window, GWLP_USERDATA, 0);
        break;
    }

    return DefWindowProcW(window, message, wParam, lParam);
}

DWORD WINAPI HotkeyThread(LPVOID)
{
    MSG message{};
    PeekMessageW(&message, nullptr, WM_USER, WM_USER, PM_NOREMOVE);

    if (!RegisterHotKey(nullptr, kHotkeyId, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, 'J'))
    {
        OutputDebugStringW(L"RaymanArenaPatch: unable to register Ctrl+Alt+J for direct IP join.\n");
        MessageBoxW(nullptr,
            L"The Ctrl+Alt+J direct-IP shortcut could not be registered. Another application may already use it.",
            L"Direct-IP shortcut unavailable", MB_OK | MB_ICONWARNING | MB_TOPMOST);
        return 0;
    }

    while (!g_shutdownRequested.load(std::memory_order_acquire))
    {
        const BOOL result = GetMessageW(&message, nullptr, 0, 0);
        if (result <= 0)
        {
            if (result == 0)
                g_shutdownRequested.store(true, std::memory_order_release);
            break;
        }

        if (message.message != WM_HOTKEY || message.wParam != kHotkeyId)
            continue;

        HWND foreground = GetForegroundWindow();
        DWORD foregroundProcessId = 0;
        if (foreground)
            GetWindowThreadProcessId(foreground, &foregroundProcessId);
        if (foregroundProcessId != GetCurrentProcessId())
            continue;

        DirectJoinTarget target{};
        if (ShowDirectJoinDialog(target, kDefaultDiscoveryPort))
            ArmJoinTarget(target);
    }

    UnregisterHotKey(nullptr, kHotkeyId);
    return 0;
}

bool StartHotkeyThread()
{
    DWORD threadId = 0;
    HANDLE thread = CreateThread(nullptr, 0, HotkeyThread, nullptr, 0, &threadId);
    if (!thread)
    {
        OutputDebugStringW(L"RaymanArenaPatch: unable to start the direct-IP hotkey thread.\n");
        MessageBoxW(GetForegroundWindow(),
            L"The direct-IP shortcut could not start. Restart the game and try again.",
            L"Direct-IP join unavailable", MB_OK | MB_ICONERROR | MB_TOPMOST);
        return false;
    }

    g_hotkeyThreadId.store(threadId, std::memory_order_release);
    CloseHandle(thread);
    return true;
}

DWORD WINAPI TcpDiagnosticsThread(LPVOID)
{
    NetLog("tcp monitor started pid=%lu port=%u interval_ms=%lu", GetCurrentProcessId(),
        unsigned(kLobbyJoinTcpPort), static_cast<unsigned long>(kTcpDiagnosticsIntervalMs));

    std::vector<TcpConnectionSnapshot> previous;
    bool hasSnapshot = false;
    bool errorReported = false;
    DWORD lastError = NO_ERROR;
    while (!g_shutdownRequested.load(std::memory_order_acquire))
    {
        std::vector<TcpConnectionSnapshot> current;
        DWORD error = NO_ERROR;
        bool success = false;
        try
        {
            success = QueryTcpConnections(current, error);
        }
        catch (...)
        {
            error = ERROR_NOT_ENOUGH_MEMORY;
        }

        if (!success)
        {
            if (!errorReported || error != lastError)
                NetLog("tcp snapshot failed error=%lu", static_cast<unsigned long>(error));
            errorReported = true;
            lastError = error;
        }
        else
        {
            if (errorReported)
                NetLog("tcp snapshot recovered");
            errorReported = false;
            if (!hasSnapshot)
                NetLog("tcp snapshot initialized port=%u sockets=%lu", unsigned(kLobbyJoinTcpPort),
                    static_cast<unsigned long>(current.size()));

            for (const auto& connection : current)
            {
                const auto old = std::find_if(previous.begin(), previous.end(), [&](const auto& candidate)
                {
                    return SameTcpEndpoint(candidate, connection);
                });
                if (!hasSnapshot || old == previous.end() || old->state != connection.state)
                    LogTcpConnection(connection);
            }

            if (hasSnapshot)
            {
                for (const auto& old : previous)
                {
                    const auto active = std::find_if(current.begin(), current.end(), [&](const auto& candidate)
                    {
                        return SameTcpEndpoint(candidate, old);
                    });
                    if (active == current.end())
                    {
                        sockaddr_in local{};
                        local.sin_family = AF_INET;
                        local.sin_addr.s_addr = old.localAddress;
                        local.sin_port = htons(old.localPort);
                        sockaddr_in remote{};
                        remote.sin_family = AF_INET;
                        remote.sin_addr.s_addr = old.remoteAddress;
                        remote.sin_port = htons(old.remotePort);
                        char localText[24], remoteText[24];
                        FormatEndpoint(local, localText);
                        FormatEndpoint(remote, remoteText);
                        NetLog("tcp closed last_state=%s local=%s remote=%s",
                            TcpStateName(old.state), localText, remoteText);
                    }
                }
            }

            previous.swap(current);
            hasSnapshot = true;
        }

        Sleep(kTcpDiagnosticsIntervalMs);
    }

    NetLog("tcp monitor stopped");
    return 0;
}

bool StartTcpDiagnosticsThread()
{
    HANDLE thread = CreateThread(nullptr, 0, TcpDiagnosticsThread, nullptr, 0, nullptr);
    if (!thread)
    {
        const DWORD error = GetLastError();
        NetLog("tcp monitor could not start error=%lu", static_cast<unsigned long>(error));
        return false;
    }

    CloseHandle(thread);
    return true;
}
}

bool ShowDirectJoinDialog(DirectJoinTarget& outTarget, std::uint16_t defaultPortHostOrder)
{
    if (!g_hooksReady)
    {
        MessageBoxW(GetForegroundWindow(),
            L"Direct-IP networking did not initialize. Check that the installed game executable and patch are supported.",
            L"Direct-IP join unavailable", MB_OK | MB_ICONERROR | MB_TOPMOST);
        return false;
    }

    if (!IsValidBasePort(defaultPortHostOrder))
        defaultPortHostOrder = kDefaultDiscoveryPort;

    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = DirectJoinWindowProc;
    windowClass.hInstance = g_moduleInstance;
    windowClass.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    windowClass.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    windowClass.lpszClassName = kWindowClassName;
    if (!RegisterClassW(&windowClass) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
        return false;

    DialogContext context{};
    context.output = &outTarget;
    const auto defaults = LoadDirectIpDefaults(defaultPortHostOrder);
    context.defaultAddress = defaults.addressText;
    context.defaultPort = defaults.target.publicPortHostOrder;

    const int screenWidth = GetSystemMetrics(SM_CXSCREEN);
    const int screenHeight = GetSystemMetrics(SM_CYSCREEN);
    HWND window = CreateWindowExW(WS_EX_TOPMOST, kWindowClassName, L"Join Rayman Arena by IP",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, (screenWidth - 430) / 2, (screenHeight - 220) / 2,
        430, 220, GetForegroundWindow(), nullptr, g_moduleInstance, &context);
    if (!window)
        return false;

    ShowWindow(window, SW_SHOWNORMAL);
    UpdateWindow(window);
    SetForegroundWindow(window);

    MSG message{};
    while (!context.finished && !g_shutdownRequested.load(std::memory_order_acquire))
    {
        const BOOL result = GetMessageW(&message, nullptr, 0, 0);
        if (result <= 0)
        {
            if (result == 0)
                g_shutdownRequested.store(true, std::memory_order_release);
            break;
        }

        if (!IsDialogMessageW(window, &message))
        {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }

    if (IsWindow(window))
        DestroyWindow(window);

    if (!context.accepted)
        return false;

    return true;
}

void InitializeDirectIpJoin(HINSTANCE moduleInstance)
{
    const auto path = GetGameFilePath(L"rayman-network.log");
    if (!path.empty())
    {
        g_logFile = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL, nullptr);
        if (g_logFile != INVALID_HANDLE_VALUE)
        {
            // Close automatically when the game process exits.
            NetLog("network diagnostics v8 pid=%lu build=%s %s (UTC) packet_dump_limit=%d log_limit=%lu",
                GetCurrentProcessId(), __DATE__, __TIME__, kLoggedPacketBytes, kLogLimit);
            LogRuntimeContext();
            LogAdapterSelection();
        }
        else
            OutputDebugStringW(L"RaymanArenaPatch: could not open rayman-network.log.\n");
    }
    if (g_logFile == INVALID_HANDLE_VALUE)
        g_logBytes.store(kLogLimit, std::memory_order_relaxed);
    g_moduleInstance = moduleInstance;
    HMODULE image = GetModuleHandleW(nullptr);
    HMODULE winsock = GetModuleHandleA("WS2_32.dll");
    if (!image || !winsock)
    {
        OutputDebugStringW(L"RaymanArenaPatch: required modules for direct-IP hooks were not found.\n");
        StartHotkeyThread();
        return;
    }

    const FARPROC sendToAddress = GetProcAddress(winsock, "sendto");
    const FARPROC recvFromAddress = GetProcAddress(winsock, "recvfrom");
    const FARPROC sendAddress = GetProcAddress(winsock, "send");
    const FARPROC recvAddress = GetProcAddress(winsock, "recv");
    const FARPROC bindAddress = GetProcAddress(winsock, "bind");
    const FARPROC connectAddress = GetProcAddress(winsock, "connect");
    FARPROC originalSendTo{};
    FARPROC originalRecvFrom{};
    FARPROC originalSend{};
    FARPROC originalRecv{};
    FARPROC originalBind{};
    FARPROC originalConnect{};

    g_originalBind = reinterpret_cast<BindFunction>(bindAddress);
    g_originalRecvFrom = reinterpret_cast<RecvFromFunction>(recvFromAddress);
    g_originalSendTo = reinterpret_cast<SendToFunction>(sendToAddress);
    g_originalSend = reinterpret_cast<SendFunction>(sendAddress);
    g_originalRecv = reinterpret_cast<RecvFunction>(recvAddress);
    g_originalConnect = reinterpret_cast<ConnectFunction>(connectAddress);
    const bool bindInstalled = HookImport(image, "WS2_32.dll", "bind", bindAddress,
        reinterpret_cast<FARPROC>(HookBind), &originalBind);
    const bool recvFromInstalled = HookImport(image, "WS2_32.dll", "recvfrom", recvFromAddress,
        reinterpret_cast<FARPROC>(HookRecvFrom), &originalRecvFrom);
    const bool sendToInstalled = HookImport(image, "WS2_32.dll", "sendto", sendToAddress,
        reinterpret_cast<FARPROC>(HookSendTo), &originalSendTo);
    const bool sendInstalled = HookImport(image, "WS2_32.dll", "send", sendAddress,
        reinterpret_cast<FARPROC>(HookSend), &originalSend);
    const bool recvInstalled = HookImport(image, "WS2_32.dll", "recv", recvAddress,
        reinterpret_cast<FARPROC>(HookRecv), &originalRecv);
    const bool connectInstalled = HookImport(image, "WS2_32.dll", "connect", connectAddress,
        reinterpret_cast<FARPROC>(HookConnect), &originalConnect);
    g_hooksReady = bindInstalled && recvFromInstalled && sendToInstalled && connectInstalled;
    NetLog("hooks bind=%d recvfrom=%d sendto=%d recv=%d send=%d connect=%d",
        bindInstalled, recvFromInstalled, sendToInstalled, recvInstalled, sendInstalled, connectInstalled);

    if (!g_hooksReady)
    {
        OutputDebugStringW(L"RaymanArenaPatch: one or more direct-IP import hooks could not be installed.\n");
    }
    else
    {
        auto defaults = LoadDirectIpDefaults(kDefaultDiscoveryPort);
        NetLog("direct config server='%ls' discovery_port=%u auto_join=%d",
            defaults.addressText.c_str(), unsigned(defaults.target.publicPortHostOrder),
            defaults.canJoinAutomatically);
        if (defaults.canJoinAutomatically)
        {
            if (ResolveHostIpv4(defaults.addressText.c_str(), defaults.target.addressV4NetworkOrder))
                ArmJoinTarget(defaults.target);
            else
            {
                OutputDebugStringW(L"RaymanArenaPatch: ServerIP could not be resolved to IPv4.\n");
                NetLog("configured name did not resolve to IPv4");
            }
        }
    }

    StartTcpDiagnosticsThread();
    StartHotkeyThread();
}

void SetDirectIpJoinAdapter(std::uint32_t addressHostOrder, std::uint8_t prefixLength)
{
    AcquireSRWLockExclusive(&g_stateLock);
    g_adapterAddressHostOrder = addressHostOrder;
    g_adapterPrefixLength = prefixLength > 32 ? 32 : prefixLength;
    g_adapterConfigured = true;
    ReleaseSRWLockExclusive(&g_stateLock);
    LogAdapterSelection();
}

void ShutdownDirectIpJoin()
{
    g_shutdownRequested.store(true, std::memory_order_release);
    const DWORD threadId = g_hotkeyThreadId.load(std::memory_order_acquire);
    if (threadId)
        PostThreadMessageW(threadId, WM_QUIT, 0, 0);
}
