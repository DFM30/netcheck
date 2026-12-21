#pragma once
#include "diagnostic.hpp"
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <sstream>

namespace rrs {
inline std::string timestamp() {
    auto now = std::time(nullptr);
    std::ostringstream out;
    out << std::put_time(std::gmtime(&now), "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}
inline std::string csv_field(const std::string& value) {
    // Quote and escape a CSV field. Prefix spreadsheet formula-like text.
    std::string out = "\"";
    if (!value.empty() && (value[0] == '=' || value[0] == '+' ||
        value[0] == '-' || value[0] == '@' || value[0] == '\t' || value[0] == '\r')) out += "'";
    for (char c : value) {
        if (c == '"') out += '"';
        out += c;
    }
    return out + '"';
}
class Report {
    std::ofstream file;
public:
    explicit Report(const std::string& path) {
        file.exceptions(std::ios::badbit | std::ios::failbit);
        file.open(path, std::ios::binary | std::ios::app);
        file.seekp(0, std::ios::end);
        if (file.tellp() == 0) file << "utc,module,status,rtt_ms,detail,event\n";
    }
    void record(const std::string& module, const Check& check, const std::string& event = "") {
        auto stamp = timestamp();
        file << stamp << ',' << csv_field(module) << ',' << name(check.state) << ',';
        if (check.rtt >= 0) file << check.rtt;
        file << ',' << csv_field(check.detail) << ',' << csv_field(event) << std::endl;
        std::cout << stamp << " [" << module << "] " << name(check.state);
        if (check.rtt >= 0) std::cout << " " << check.rtt << " ms";
        std::cout << " " << check.detail;
        if (!event.empty()) std::cout << " | " << event;
        std::cout << std::endl;
    }
    void diagnosis(const Diagnosis& d) {
        record("interfaces", d.interfaces_status);
        for (const auto& i : d.interfaces)
            record("adapter", {State::ok, i.name + " | " + (i.up ? "UP" : "DOWN") +
                " | IPv4=" + i.ipv4 + " | gateway=" + i.gateway});
        record("route", d.route);
        record("gateway", d.gateway);
        record("internet", d.internet);
        record("dns", d.dns);
        record("tcp", d.tcp);
        for (const auto& h : d.hops)
            record("trace/" + std::to_string(h.ttl),
                {h.check.state, h.address + " " + h.check.detail, h.check.rtt});
        record("rrs", {State::ok, advice(d)}, d.classify());
    }
};
}
