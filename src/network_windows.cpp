#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <array>
#include <memory>
#include <stdexcept>
#include <utility>
#include "network.hpp"

namespace rrs {
static constexpr const char* target = "1.1.1.1";
static std::string ip(ULONG address) {
    IN_ADDR a{};
    a.S_un.S_addr = address;
    char buffer[INET_ADDRSTRLEN]{};
    return InetNtopA(AF_INET, &a, buffer, sizeof(buffer)) ? buffer : "";
}
static std::string utf8(const wchar_t* value) {
    if (!value) return "";
    int length = WideCharToMultiByte(CP_UTF8, 0, value, -1, nullptr, 0, nullptr, nullptr);
    if (length <= 1) return "";
    std::string result(static_cast<size_t>(length), '\0');
    if (!WideCharToMultiByte(CP_UTF8, 0, value, -1, result.data(), length, nullptr, nullptr))
        return "";
    result.pop_back();
    return result;
}
Network::Network() {
    WSADATA data{};
    int error = WSAStartup(MAKEWORD(2, 2), &data);
    if (error) throw std::runtime_error("WSAStartup: " + std::to_string(error));
}
Network::~Network() { WSACleanup(); }

struct Echo {
    Check check;
    std::string responder;
    bool reached = false;
};
static Echo echo(const std::string& address, unsigned ttl, unsigned timeout) {
    IN_ADDR dest{};
    if (InetPtonA(AF_INET, address.c_str(), &dest) != 1)
        return {{State::error, "Invalid IPv4 address"}, "", false};
    HANDLE h = IcmpCreateFile();
    if (h == INVALID_HANDLE_VALUE)
        return {{State::error, "IcmpCreateFile: " + std::to_string(GetLastError())}, "", false};
    struct Guard { HANDLE h; ~Guard() { IcmpCloseHandle(h); } } guard{h};
    char data[] = "NetCheck RRS";
    alignas(ICMP_ECHO_REPLY) std::array<unsigned char, sizeof(ICMP_ECHO_REPLY) + sizeof(data) + 64> buffer{};
    IP_OPTION_INFORMATION opts{};
    opts.Ttl = static_cast<UCHAR>(ttl);
    DWORD count = IcmpSendEcho(h, dest.S_un.S_addr, data, static_cast<WORD>(sizeof(data)), &opts,
                               buffer.data(), static_cast<DWORD>(buffer.size()), timeout);
    auto* reply = reinterpret_cast<const ICMP_ECHO_REPLY*>(buffer.data());
    DWORD code = count ? reply->Status : GetLastError();
    const std::string responder = count ? ip(reply->Address) : "";
    if (count && code == IP_SUCCESS)
        return {{State::ok, "Echo reply", static_cast<int>(reply->RoundTripTime)}, responder, true};
    if (code == IP_TTL_EXPIRED_TRANSIT || code == IP_TTL_EXPIRED_REASSEM)
        return {{State::hop_reached, "TTL expired", count ? static_cast<int>(reply->RoundTripTime) : -1}, responder, false};
    if (code == IP_REQ_TIMED_OUT) return {{State::no_response, "ICMP timeout"}, responder, false};
    if (code == IP_DEST_NET_UNREACHABLE ||
        code == IP_DEST_HOST_UNREACHABLE || code == IP_DEST_PROT_UNREACHABLE ||
        code == IP_DEST_PORT_UNREACHABLE)
        return {{State::fail, "ICMP status " + std::to_string(code)}, responder, false};
    return {{State::error, "ICMP status " + std::to_string(code)}, responder, false};
}
Check Network::ping(const std::string& address, unsigned ttl, unsigned timeout) {
    auto check = echo(address, ttl, timeout).check;
    if (check.state == State::hop_reached || check.state == State::no_response) check.state = State::fail;
    return check;
}

static Check adapters(std::vector<Interface>& result) {
    ULONG size = 15000;
    for (int attempt = 0; attempt < 4; ++attempt) {
        // Heap storage is suitably aligned for the adapter structures.
        std::unique_ptr<unsigned char[]> storage(new unsigned char[size]);
        auto* first = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.get());
        ULONG code = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS, nullptr, first, &size);
        if (code == ERROR_BUFFER_OVERFLOW) continue;
        if (code == ERROR_NO_DATA) return {State::ok, "No IPv4 adapters"};
        if (code != NO_ERROR) return {State::error, "GetAdaptersAddresses: " + std::to_string(code)};
        for (auto* a = first; a; a = a->Next) {
            if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            Interface i;
            i.name = utf8(a->FriendlyName);
            i.up = a->OperStatus == IfOperStatusUp;
            for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
                auto* addr = u->Address.lpSockaddr;
                if (addr && addr->sa_family == AF_INET) {
                    if (!i.ipv4.empty()) i.ipv4 += ";";
                    i.ipv4 += ip(reinterpret_cast<sockaddr_in*>(addr)->sin_addr.S_un.S_addr);
                }
            }
            for (auto* g = a->FirstGatewayAddress; g; g = g->Next) {
                auto* addr = g->Address.lpSockaddr;
                if (addr && addr->sa_family == AF_INET) {
                    if (!i.gateway.empty()) i.gateway += ";";
                    i.gateway += ip(reinterpret_cast<sockaddr_in*>(addr)->sin_addr.S_un.S_addr);
                }
            }
            result.push_back(std::move(i));
        }
        return {State::ok, "Adapters collected"};
    }
    return {State::error, "Adapter list changed during collection"};
}

static Check route(std::string& gateway) {
    IN_ADDR dest{};
    InetPtonA(AF_INET, target, &dest);
    MIB_IPFORWARDROW row{};
    DWORD code = GetBestRoute(dest.S_un.S_addr, 0, &row);
    if (code == ERROR_NETWORK_UNREACHABLE || code == ERROR_HOST_UNREACHABLE || code == ERROR_NOT_FOUND)
        return {State::fail, "No IPv4 route: " + std::to_string(code)};
    if (code != NO_ERROR) return {State::error, "GetBestRoute: " + std::to_string(code)};
    gateway = ip(row.dwForwardNextHop);
    if (gateway == "0.0.0.0") gateway.clear();
    return {State::ok, gateway.empty() ? "On-link route" : gateway};
}

static Check dns() {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* result = nullptr;
    int code = getaddrinfo("example.com", nullptr, &hints, &result);
    if (result) freeaddrinfo(result);
    if (code == 0) return {State::ok, "example.com resolved"};
    if (code == WSAHOST_NOT_FOUND || code == WSATRY_AGAIN || code == WSANO_DATA || code == WSANO_RECOVERY)
        return {State::fail, "DNS resolver status " + std::to_string(code)};
    return {State::error, "getaddrinfo: " + std::to_string(code)};
}

static Check tcp() {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return {State::error, "socket: " + std::to_string(WSAGetLastError())};
    struct Guard { SOCKET s; ~Guard() { closesocket(s); } } guard{s};
    u_long nonblocking = 1;
    if (ioctlsocket(s, FIONBIO, &nonblocking) == SOCKET_ERROR)
        return {State::error, "ioctlsocket: " + std::to_string(WSAGetLastError())};
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(443);
    InetPtonA(AF_INET, target, &addr.sin_addr);
    if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0)
        return {State::ok, "TCP 1.1.1.1:443"};
    int code = WSAGetLastError();
    if (code != WSAEWOULDBLOCK)
        return {State::fail, "connect: " + std::to_string(code)};
    fd_set writable, errors;
    FD_ZERO(&writable); FD_ZERO(&errors);
    FD_SET(s, &writable); FD_SET(s, &errors);
    timeval timeout{2, 0};
    int ready = select(0, nullptr, &writable, &errors, &timeout);
    if (ready == 0) return {State::fail, "TCP timeout"};
    if (ready == SOCKET_ERROR) return {State::error, "select: " + std::to_string(WSAGetLastError())};
    int status = 0, len = sizeof(status);
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&status), &len) == SOCKET_ERROR)
        return {State::error, "getsockopt: " + std::to_string(WSAGetLastError())};
    return status == 0 && FD_ISSET(s, &writable) ? Check{State::ok, "TCP 1.1.1.1:443"}
        : Check{State::fail, "TCP status " + std::to_string(status)};
}

Diagnosis Network::diagnose(bool force_trace) {
    Diagnosis d;
    d.interfaces_status = adapters(d.interfaces);
    std::string gateway;
    d.route = route(gateway);
    d.gateway = gateway.empty() ? Check{State::unavailable, "No next-hop gateway identified"} : ping(gateway);
    d.internet = ping(target);
    d.dns = dns();
    d.tcp = tcp();
    if (force_trace || d.internet.state != State::ok || d.tcp.state != State::ok) {
        for (unsigned ttl = 1; ttl <= 12; ++ttl) {
            auto e = echo(target, ttl, 500);
            if (e.reached) e.check.state = State::destination_reached;
            d.hops.push_back({ttl, e.responder, e.check});
            if (e.reached || e.check.state == State::error) break;
        }
    }
    return d;
}

bool Network::flush_dns() {
    // Fixed executable and arguments; no shell or user-supplied command.
    wchar_t directory[MAX_PATH]{};
    UINT length = GetSystemDirectoryW(directory, MAX_PATH);
    if (!length || length >= MAX_PATH) return false;
    std::wstring executable = std::wstring(directory) + L"\\ipconfig.exe";
    std::wstring command = L"\"" + executable + L"\" /flushdns";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE, 0,
                        nullptr, nullptr, &startup, &process)) return false;
    CloseHandle(process.hThread);
    DWORD status = 1;
    bool success = WaitForSingleObject(process.hProcess, INFINITE) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(process.hProcess, &status) && status == 0;
    CloseHandle(process.hProcess);
    return success;
}
}
#endif
