#pragma once
#include <string>
namespace rrs {
enum class Command { monitor, stop, diagnose, simulate, flush, help, clear, hardware, security, antivirus, firewall, summary, folder, unknown };
inline Command parse_command(std::wstring input) {
    auto start = input.find_first_not_of(L" \t");
    if (start == std::wstring::npos) return Command::unknown;
    input = input.substr(start, input.find_last_not_of(L" \t") - start + 1);
    for (auto& c : input) if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
    if (input == L"monitorar") return Command::monitor;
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
    return Command::unknown;
}
}
