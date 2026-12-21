#pragma once
#include "diagnostic.hpp"
#include <optional>
#include <utility>
namespace rrs {
struct Dashboard {
    std::optional<Check> ping;
    std::optional<Diagnosis> last;
    unsigned long long samples = 0, replies = 0;
    bool alert = false;
    void update(Check probe, bool active) {
        ++samples;
        if (probe.state == State::ok) ++replies;
        ping = std::move(probe);
        alert = active;
    }
    void update(Diagnosis diagnosis) { last = std::move(diagnosis); }
    std::string latency() const {
        const Check* check = ping ? &*ping : last ? &last->internet : nullptr;
        return check && check->rtt >= 0 ? std::to_string(check->rtt) + " ms" : "--";
    }
    std::string adapter() const {
        if (last) {
            for (const auto& i : last->interfaces)
                if (i.up && !i.gateway.empty() && last->route.detail == i.gateway) return i.name;
            for (const auto& i : last->interfaces) if (i.up) return i.name;
        }
        return "--";
    }
    std::string gateway_latency() const {
        return last && last->gateway.rtt >= 0 ? std::to_string(last->gateway.rtt) + " ms" : "--";
    }
    std::string trace() const {
        if (!last || last->hops.empty()) return "--";
        for (const auto& h : last->hops)
            if (h.check.state == State::destination_reached) return std::to_string(h.ttl) + " saltos";
        return std::to_string(last->hops.size()) + " sondas";
    }
};
}
