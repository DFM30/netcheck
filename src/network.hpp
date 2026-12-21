#pragma once
#include "diagnostic.hpp"
namespace rrs {
class Network {
public:
    Network();
    ~Network();
    Network(const Network&) = delete;
    Network& operator=(const Network&) = delete;
    Check ping(const std::string& address, unsigned ttl = 128, unsigned timeout = 1000);
    Diagnosis diagnose(bool force_trace = false);
    bool flush_dns();
};
}
