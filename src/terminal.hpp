#pragma once
#include <sstream>
#include <string>
#include <utility>

namespace rrs {
enum class Command { monitor, stop, diagnose, simulate, flush, help, clear, hardware, security,
    antivirus, firewall, summary, folder, panelView, termView, state, version, unknown };
struct MonitorOptions { unsigned interval=2000,limit=0; };
struct CommandInfo {
    Command command;
    const wchar_t* pt;
    const wchar_t* en;
    const wchar_t* description;
};
inline constexpr CommandInfo commands[]={
    {Command::monitor,L"monitorar",L"monitor",L"Acompanhar conexão / Monitor connection"},
    {Command::stop,L"parar",L"stop",L"Interromper operação / Stop operation"},
    {Command::diagnose,L"diagnosticar",L"diagnose",L"Diagnóstico e rota / Network diagnosis and trace"},
    {Command::simulate,L"simular",L"simulate",L"Simular incidente / Simulate incident"},
    {Command::flush,L"limpar dns",L"flush dns",L"Limpar cache com confirmação / Confirm DNS cache flush"},
    {Command::hardware,L"inventario",L"inventory",L"CPU, memória e disco / CPU, memory and disk"},
    {Command::security,L"seguranca",L"security",L"Secure Boot, UAC, DEP"},
    {Command::antivirus,L"defender",L"defender",L"Consultar Defender / Check Defender"},
    {Command::firewall,L"firewall",L"firewall",L"Consultar perfis / Check profiles"},
    {Command::summary,L"relatorio",L"report",L"Último diagnóstico / Latest diagnosis"},
    {Command::folder,L"pasta",L"folder",L"Pasta dos relatórios / Report folder"},
    {Command::panelView,L"painel",L"dashboard",L"Abrir painel / Open dashboard"},
    {Command::termView,L"terminal",L"terminal",L"Abrir terminal / Open terminal"},
    {Command::state,L"estado",L"status",L"Estado da sessão / Session status"},
    {Command::version,L"versao",L"version",L"Versão / Version"},
    {Command::clear,L"limpar tela",L"clear",L"Limpar histórico visível / Clear display"},
    {Command::help,L"ajuda",L"help",L"Listar comandos / List commands"}
};
inline std::wstring normalize_command(std::wstring input) {
    for(auto& c:input) {
        if(c>=L'A' && c<=L'Z') c+=L'a'-L'A';
        switch(c) {
            case L'á': case L'Á': case L'ã': case L'Ã': c=L'a'; break;
            case L'é': case L'É': c=L'e'; break;
            case L'í': case L'Í': c=L'i'; break;
            case L'ó': case L'Ó': c=L'o'; break;
            case L'ç': case L'Ç': c=L'c'; break;
            default: break;
        }
    }
    std::wstring out;
    bool space=false;
    for(auto c:input) {
        if(c==L' ' || c==L'\t') { space=!out.empty(); continue; }
        if(space) { out+=L' '; space=false; }
        out+=c;
    }
    return out;
}
inline unsigned bounded_number(const std::wstring& value,unsigned maximum) {
    unsigned n=0;
    for(auto c:value) {
        if(c<L'0' || c>L'9') return 0;
        unsigned digit=static_cast<unsigned>(c-L'0');
        if(n>maximum/10 || (n==maximum/10 && digit>maximum%10)) return 0;
        n=n*10+digit;
    }
    return n;
}
inline Command parse_command(std::wstring input,MonitorOptions* options=nullptr) {
    if(options) *options=MonitorOptions{};
    if(input.find_first_of(L"\r\n\v\f")!=std::wstring::npos) return Command::unknown;
    input=normalize_command(std::move(input));
    for(const auto& entry:commands)
        if(input==entry.pt || input==entry.en) return entry.command;
    if(input==L"?") return Command::help;
    if(input==L"cls") return Command::clear;
    if(input==L"flush-dns") return Command::flush;
    std::wistringstream tokens(input);
    std::wstring verb, interval, limit, extra;
    if(tokens>>verb && (verb==L"monitorar" || verb==L"monitor") &&
       tokens>>interval>>limit && !(tokens>>extra)) {
        MonitorOptions args{bounded_number(interval,3600000),bounded_number(limit,1000000)};
        if(args.interval>=1000 && args.limit) {
            if(options) *options=args;
            return Command::monitor;
        }
    }
    return Command::unknown;
}
}
