#pragma once
#include "diagnostic.hpp"
namespace rrs {
inline Diagnosis demo_diagnosis() {
    Diagnosis d;
    d.interfaces_status = {State::ok, "Simulated interfaces"};
    d.interfaces.push_back({"Demo adapter", "192.0.2.10", "192.0.2.1", true});
    d.route = {State::ok, "192.0.2.1"};
    d.gateway = {State::ok, "Simulated gateway", 2};
    d.internet = {State::fail, "Simulated timeout"};
    d.dns = {State::fail, "Simulated resolver failure"};
    d.tcp = {State::fail, "Simulated TCP timeout"};
    d.hops = {{1, "192.0.2.1", {State::hop_reached, "Simulated TTL expired", 2}},
              {2, "", {State::no_response, "Simulated timeout"}}};
    return d;
}

}
