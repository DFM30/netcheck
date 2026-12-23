#pragma once
#include "report.hpp"
namespace rrs {
inline std::string technical_report(const Diagnosis& d,bool demo,const std::string& utc) {
    std::ostringstream out;
    out<<"NetCheck RRS | "<<(demo?"SIMULACAO":"REDE REAL")<<" | UTC "<<utc<<"\n";
    auto row=[&](const std::string& label,const Check& c) {
        out<<label<<" | "<<name(c.state);
        if(c.rtt>=0) out<<" | "<<c.rtt<<" ms";
        out<<" | "<<c.detail<<"\n";
    };
    row("Interfaces",d.interfaces_status);
    for(const auto& i:d.interfaces)
        out<<i.name<<" | "<<(i.up?"UP":"DOWN")<<" | "<<i.ipv4<<" | "<<i.gateway<<"\n";
    row("Rota",d.route); row("Gateway",d.gateway); row("Internet",d.internet);
    row("DNS",d.dns); row("TCP",d.tcp);
    for(const auto& h:d.hops) row("Salto "+std::to_string(h.ttl)+" "+h.address,h.check);
    out<<"RRS | "<<d.classify()<<"\n"<<advice(d)<<"\n\n";
    return out.str();
}
}
