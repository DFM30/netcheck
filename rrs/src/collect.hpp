#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <winevt.h>
#include "report.hpp"

namespace rrs {
inline wstring error(DWORD code) {
    return L"Consulta indisponível (Windows " + std::to_wstring(code) + L").";
}
inline wstring numeric(const SOCKADDR* addr) {
    wchar_t buf[64]{};
    if (!addr) return L"?";
    if (addr->sa_family == AF_INET) {
        auto a = reinterpret_cast<const sockaddr_in*>(addr);
        if (InetNtopW(AF_INET, &a->sin_addr, buf, 64)) return buf;
    } else if (addr->sa_family == AF_INET6) {
        auto a = reinterpret_cast<const sockaddr_in6*>(addr);
        if (InetNtopW(AF_INET6, &a->sin6_addr, buf, 64)) {
            if (a->sin6_scope_id) return wstring(buf) + L"%" + std::to_wstring(a->sin6_scope_id);
            return buf;
        }
    }
    return L"?";
}
template<class T> wstring addresses(T* item) {
    wstring result;
    for (; item; item = item->Next) {
        if (!result.empty()) result += L", ";
        result += numeric(item->Address.lpSockaddr);
    }
    return result.empty() ? L"sem registro" : result;
}
inline void adapters(Snapshot& s) {
    ULONG size = 16384;
    std::vector<BYTE> data;
    for (int i = 0; i < 4; ++i) {
        data.resize(size);
        auto first = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(data.data());
        ULONG rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS |
            GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_ANYCAST, nullptr, first, &size);
        if (rc == ERROR_BUFFER_OVERFLOW) continue;
        if (rc == ERROR_NO_DATA) return;
        if (rc != NO_ERROR) { s.networkError = error(rc); return; }
        for (auto a = first; a; a = a->Next) {
            if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            bool up = a->OperStatus == IfOperStatusUp;
            s.active += up;
            wstring name = a->FriendlyName ? a->FriendlyName : L"Interface";
            s.adapters.push_back(name + (up ? L"  /  ativa" : L"  /  inativa") +
                L"\r\n  IP       " + addresses(a->FirstUnicastAddress) +
                L"\r\n  Gateway  " + addresses(a->FirstGatewayAddress) +
                L"\r\n  DNS      " + addresses(a->FirstDnsServerAddress) + L"\r\n");
        }
        return;
    }
    s.networkError = error(ERROR_BUFFER_OVERFLOW);
}
inline wstring ipv4(DWORD addr) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = addr;
    return numeric(reinterpret_cast<SOCKADDR*>(&a));
}
inline void tcp(Snapshot& s) {
    DWORD size = 8192;
    std::vector<BYTE> data;
    for (int i = 0; i < 4; ++i) {
        data.resize(size);
        DWORD rc = GetExtendedTcpTable(data.data(), &size, TRUE, AF_INET,
                                       TCP_TABLE_OWNER_PID_ALL, 0);
        if (rc == ERROR_INSUFFICIENT_BUFFER) continue;
        if (rc != NO_ERROR) { s.tcpError = error(rc); return; }
        auto table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(data.data());
        for (DWORD j = 0; j < table->dwNumEntries; ++j) {
            const auto& r = table->table[j];
            bool listen = r.dwState == MIB_TCP_STATE_LISTEN;
            if (!listen && r.dwState != MIB_TCP_STATE_ESTAB) continue;
            if (listen) ++s.listeners; else ++s.established;
            auto ip = ipv4(r.dwLocalAddr);
            auto line = L"PID " + std::to_wstring(r.dwOwningPid) +
                (listen ? L"  ESCUTA  " : L"  ATIVA   ") +
                endpoint(ip, ntohs(static_cast<u_short>(r.dwLocalPort)));
            if (listen) line += bindNote(ip);
            else line += L"  ->  " + endpoint(ipv4(r.dwRemoteAddr), ntohs(static_cast<u_short>(r.dwRemotePort)));
            s.connections.push_back(line);
        }
        return;
    }
    s.tcpError = error(ERROR_INSUFFICIENT_BUFFER);
}
inline wstring defenderHistory() {
    auto query = EvtQuery(nullptr, L"Microsoft-Windows-Windows Defender/Operational",
        L"*[System[(EventID=1116) and TimeCreated[timediff(@SystemTime) <= 86400000]]]",
        EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!query) return error(GetLastError());
    EVT_HANDLE event{};
    DWORD count{};
    BOOL ok = EvtNext(query, 1, &event, 1500, 0, &count);
    DWORD rc = ok ? ERROR_SUCCESS : GetLastError();
    if (event) EvtClose(event);
    EvtClose(query);
    if (ok && count) return L"Atenção: há registro de detecção nas últimas 24 h (1116). Consulte o Defender.";
    if (rc == ERROR_NO_MORE_ITEMS) return L"Nenhum evento 1116 encontrado nas últimas 24 h.";
    return error(rc);
}
}
