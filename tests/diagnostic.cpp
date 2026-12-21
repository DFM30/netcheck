#include "../src/diagnostic.hpp"
#include "../src/report.hpp"
#include <cassert>
using namespace rrs;
int main() {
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
}
