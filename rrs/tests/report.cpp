#include "../src/report.hpp"
#include <cassert>
int main() {
    using namespace rrs;
    Snapshot s;
    assert(s.render().find(L"0 de 0") != wstring::npos);
    s.adapters.push_back(L"Wi-Fi\r\n");
    s.active = 1;
    s.listeners = 1;
    s.connections.push_back(endpoint(L"127.0.0.1", 80));
    assert(s.render().find(L"1 de 1") != wstring::npos);
    assert(s.render().find(L"127.0.0.1:80") != wstring::npos);
    assert(!bindNote(L"0.0.0.0").empty());
    assert(!bindNote(L"127.1.2.3").empty());
    assert(bindNote(L"192.168.0.1").empty());
    s.tcpError = s.networkError = L"Indisponível";
    assert(s.render().find(L"1 em escuta") == wstring::npos);
    assert(s.render().find(L"Wi-Fi") == wstring::npos);
}
