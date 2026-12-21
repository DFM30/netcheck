#pragma once
#include <string>
#include <vector>
#include <sstream>

namespace rrs {
using std::wstring;
struct Snapshot {
    std::vector<wstring> adapters, connections;
    unsigned active = 0, listeners = 0, established = 0;
    wstring networkError, tcpError, defender;
    wstring render() const {
        std::wostringstream out;
        out << L"REDE  /  IPv4 e IPv6\r\n";
        if (!networkError.empty()) out << networkError << L"\r\n";
        else {
            out << active << L" de " << adapters.size() << L" interfaces ativas\r\n";
            for (const auto& a : adapters) out << L"\r\n" << a;
        }
        out << L"\r\nDEFENDER  /  Histórico local\r\n" << defender
            << L"\r\nSem varredura de arquivos. O histórico não confirma o estado atual.\r\n"
            << L"\r\nTCP  /  IPv4\r\n";
        if (!tcpError.empty()) out << tcpError << L"\r\n";
        else {
            out << listeners << L" em escuta   |   " << established << L" estabelecidas\r\n";
            for (const auto& c : connections) out << c << L"\r\n";
        }
        return out.str();
    }
};
inline wstring endpoint(const wstring& ip, unsigned port) {
    return ip + L":" + std::to_wstring(port);
}
inline wstring bindNote(const wstring& ip) {
    if (ip == L"0.0.0.0") return L"  [todas as interfaces IPv4]";
    if (ip.rfind(L"127.", 0) == 0) return L"  [loopback]";
    return L"";
}
}
