#pragma once
#include <string>
namespace rrs {
enum class Command { monitor, stop, diagnose, simulate, flush, help, clear, hardware, security, antivirus, firewall, summary, folder, panelView, termView, state, version, unknown };
struct MonitorOptions { unsigned interval=2000,limit=0; };
inline Command parse_command(std::wstring input, MonitorOptions* options=nullptr) {
    if(options) *options=MonitorOptions{};
    auto start = input.find_first_not_of(L" \t");
    if (start == std::wstring::npos) return Command::unknown;
    input = input.substr(start, input.find_last_not_of(L" \t") - start + 1);
    for (auto& c : input) if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
    if (input == L"monitorar") return Command::monitor;
    if(input.rfind(L"monitorar ",0)==0) {
        auto split=input.find(L' ',10);
        if(split==std::wstring::npos) return Command::unknown;
        auto number=[](const std::wstring& value,unsigned maximum) {
            unsigned n=0;
            for(auto c:value) {
                if(c<L'0' || c>L'9') return 0u;
                n=n*10+static_cast<unsigned>(c-L'0');
                if(n>maximum) return 0u;
            }
            return n;
        };
        MonitorOptions args{number(input.substr(10,split-10),3600000),number(input.substr(split+1),1000000)};
        if(args.interval<1000 || !args.limit) return Command::unknown;
        if(options) *options=args;
        return Command::monitor;
    }
    if (input == L"parar") return Command::stop;
    if (input == L"diagnosticar") return Command::diagnose;
    if (input == L"simular") return Command::simulate;
    if (input == L"limpar dns") return Command::flush;
    if (input == L"ajuda" || input == L"?") return Command::help;
    if (input == L"cls") return Command::clear;
    if (input == L"inventario") return Command::hardware;
    if (input == L"seguranca") return Command::security;
    if (input == L"defender") return Command::antivirus;
    if (input == L"firewall") return Command::firewall;
    if (input == L"relatorio") return Command::summary;
    if (input == L"pasta") return Command::folder;
    if (input == L"painel") return Command::panelView;
    if (input == L"terminal") return Command::termView;
    if (input == L"status") return Command::state;
    if (input == L"versao") return Command::version;
    return Command::unknown;
}
}
