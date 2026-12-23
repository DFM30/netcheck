#include "../src/terminal.hpp"
#include "../src/summary.hpp"
#include "../src/diagnostic.hpp"
#include "../src/report.hpp"
#include "../src/gui_model.hpp"
#include "../src/demo.hpp"
#include <cassert>
using namespace rrs;
int main() {
    using rrs::parse_command; using rrs::Command;
    assert(parse_command(L"  MONITORAR ") == Command::monitor);
    assert(parse_command(L"parar") == Command::stop);
    assert(parse_command(L"diagnosticar") == Command::diagnose);
    assert(parse_command(L"Simular") == Command::simulate);
    assert(parse_command(L"limpar DNS") == Command::flush);
    assert(parse_command(L"inventario") == Command::hardware);
    assert(parse_command(L"seguranca") == Command::security);
    assert(parse_command(L"defender") == Command::antivirus);
    assert(parse_command(L"firewall") == Command::firewall);
    assert(parse_command(L"relatorio") == Command::summary);
    assert(parse_command(L"pasta") == Command::folder);
    assert(parse_command(L"painel") == Command::panelView);
    assert(parse_command(L"terminal") == Command::termView);
    assert(parse_command(L"status") == Command::state);
    assert(parse_command(L"versao") == Command::version);
    rrs::MonitorOptions args;
    assert(parse_command(L"MONITORAR 5000 12",&args)==Command::monitor);
    assert(args.interval==5000 && args.limit==12);
    for(auto invalid:{L"monitorar 999 12",L"monitorar 5000 0",L"monitorar 5000 2 extra",L"monitorar 9999999999999 1"})
        assert(parse_command(invalid)==Command::unknown);
    assert(parse_command(L"?") == Command::help);
    assert(parse_command(L"cls") == Command::clear);
    assert(parse_command(L" ") == Command::unknown);
    assert(parse_command(L"simular && limpar dns") == Command::unknown);
    for (auto entry:commands) {
        assert(parse_command(entry.pt)==entry.command);
        assert(parse_command(entry.en)==entry.command);
    }
    assert(parse_command(L"  INVENTÁRIO ")==Command::hardware);
    assert(parse_command(L"SEGURANÇA")==Command::security);
    assert(parse_command(L"RELATÓRIO")==Command::summary);
    assert(parse_command(L"VERSÃO")==Command::version);
    assert(parse_command(L"   FLUSH   DNS   ")==Command::flush);
    assert(parse_command(L"monitor 1000 1000000",&args)==Command::monitor);
    assert(args.interval==1000 && args.limit==1000000);
    assert(parse_command(L"MONITOR\t3600000  1",&args)==Command::monitor);
    assert(args.interval==3600000 && args.limit==1);
    for(auto invalid:{L"monitor 0 12",L"monitor 5000 1000001",L"monitor 3600001 2",L"monitor 5000 4294967296",
        L"monitor 5000",L"simulate && flush dns",L"flush dns; stop",L"monitor 1000\n2",L"monitor 1000 1 help"}) {
        assert(parse_command(invalid,&args)==Command::unknown);
        assert(args.interval==2000 && args.limit==0);
    }
    Monitor m;
    assert(m.update(State::fail).empty());
    assert(m.update(State::error) == "CHECK_ERROR");
    assert(m.update(State::fail).empty());
    assert(m.update(State::fail).empty());
    assert(m.update(State::fail) == "ALERT");
    assert(m.update(State::fail).empty());
    assert(m.update(State::error) == "CHECK_ERROR");
    assert(m.active);
    assert(m.update(State::ok) == "RECOVERED");
    assert(m.update(State::ok).empty());
    Diagnosis d;
    assert(d.classify() == "INCONCLUSIVE");
    d.route.state = State::fail;
    assert(d.classify() == "NO_IPV4_ROUTE");
    d.route.state = State::ok;
    d.internet.state = d.tcp.state = State::ok;
    d.dns.state = State::fail;
    assert(d.classify() == "POSSIBLE_DNS_FAILURE");
    d.internet.state = State::fail;
    assert(d.classify() == "POSSIBLE_ICMP_FILTERING");
    d.tcp.state = d.gateway.state = State::fail;
    assert(d.classify() == "POSSIBLE_LOCAL_OR_UPSTREAM_FAILURE");
    d.gateway.state = State::ok;
    assert(d.classify() == "POSSIBLE_UPSTREAM_OR_TARGET_FAILURE");
    d.internet.state = State::ok;
    assert(d.classify() == "TCP_SERVICE_UNREACHABLE");
    d.tcp.state = d.dns.state = State::ok;
    assert(d.classify() == "CHECKS_OK");
    assert(csv_field("a,\"b") == "\"a,\"\"b\"");
    assert(csv_field("=1+1") == "\"'=1+1\"");
    Dashboard dashboard;
    assert(dashboard.latency() == "--");
    dashboard.update(Check{State::ok, "reply", 40}, false);
    assert(dashboard.latency() == "40 ms");
    assert(dashboard.samples == 1 && dashboard.replies == 1);
    dashboard.update(Check{State::fail, "timeout"}, true);
    assert(dashboard.latency() == "--" && dashboard.alert);
    auto demo = demo_diagnosis();
    assert(technical_report(demo,true,"UTC").find("SIMULACAO")!=std::string::npos);
    assert(technical_report(demo,false,"UTC").find("REDE REAL")!=std::string::npos);
    dashboard.update(demo);
    assert(dashboard.adapter() == "Demo adapter");
    assert(dashboard.gateway_latency() == "2 ms");
    assert(dashboard.trace() == "2 sondas");
    demo.hops.push_back({3, "1.1.1.1", {State::destination_reached, "reply", 12}});
    dashboard.update(demo);
    assert(dashboard.trace() == "3 saltos");
    assert(std::string(name(State::hop_reached)) == "HOP_REACHED");
    assert(std::string(name(State::no_response)) == "NO_RESPONSE");
}
