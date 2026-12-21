#pragma once
#include <string>
#include <vector>

namespace rrs {
enum class State { ok, fail, unavailable, error, hop_reached, no_response, destination_reached };
struct Check {
    State state = State::unavailable;
    std::string detail;
    int rtt = -1;
};
inline const char* name(State s) {
    switch (s) {
        case State::ok: return "OK";
        case State::fail: return "FAIL";
        case State::unavailable: return "UNAVAILABLE";
        case State::error: return "ERROR";
        case State::hop_reached: return "HOP_REACHED";
        case State::no_response: return "NO_RESPONSE";
        case State::destination_reached: return "DESTINATION_REACHED";
    }
    return "ERROR";
}
struct Interface {
    std::string name, ipv4, gateway;
    bool up = false;
};
struct Hop {
    unsigned ttl;
    std::string address;
    Check check;
};
struct Diagnosis {
    Check interfaces_status, route, gateway, internet, dns, tcp;
    std::vector<Interface> interfaces;
    std::vector<Hop> hops;
    std::string classify() const {
        if (route.state == State::fail) return "NO_IPV4_ROUTE";
        if (internet.state == State::ok && tcp.state == State::ok && dns.state == State::fail)
            return "POSSIBLE_DNS_FAILURE";
        if (internet.state == State::fail && tcp.state == State::ok)
            return "POSSIBLE_ICMP_FILTERING";
        if (internet.state == State::ok && tcp.state == State::fail)
            return "TCP_SERVICE_UNREACHABLE";
        if (gateway.state == State::fail && internet.state == State::fail && tcp.state == State::fail)
            return "POSSIBLE_LOCAL_OR_UPSTREAM_FAILURE";
        if (gateway.state == State::ok && internet.state == State::fail && tcp.state == State::fail)
            return "POSSIBLE_UPSTREAM_OR_TARGET_FAILURE";
        if (internet.state == State::ok && tcp.state == State::ok && dns.state == State::ok)
            return "CHECKS_OK";
        return "INCONCLUSIVE";
    }
};

struct Monitor {
    unsigned failures = 0;
    bool active = false;
    std::string update(State state) {
        if (state == State::ok) {
            failures = 0;
            if (active) {
                active = false;
                return "RECOVERED";
            }
        } else if (state == State::fail) {
            if (failures < 3) ++failures;
            if (failures == 3 && !active) {
                active = true;
                return "ALERT";
            }
        } else {
            failures = 0;
            return "CHECK_ERROR";
        }
        return "";
    }
};
inline std::string advice(const Diagnosis& d) {
    const auto cause = d.classify();
    if (cause == "POSSIBLE_DNS_FAILURE") return "Verify DNS settings; optionally run --flush-dns and retest.";
    if (cause == "NO_IPV4_ROUTE") return "Check cable, Wi-Fi, adapter state and IPv4 route configuration.";
    if (cause == "POSSIBLE_ICMP_FILTERING") return "TCP works; ICMP may be filtered. Do not reset the network.";
    if (cause == "CHECKS_OK") return "No failure found by these checks.";
    if (cause == "TCP_SERVICE_UNREACHABLE") return "Verify the destination service, proxy and firewall rules.";
    return "Review interfaces and trace; compare with another known reachable destination.";
}
}
