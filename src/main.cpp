#include "network.hpp"
#include "report.hpp"
#include <algorithm>
#include <charconv>
#include <chrono>
#include <csignal>
#include <optional>
#include <thread>

using namespace rrs;
using namespace std::chrono;
volatile std::sig_atomic_t stopped = 0;
void stop(int) { stopped = 1; }

static int number(const std::string& value, int min, int max) {
    int n = 0;
    const auto* end = value.data() + value.size();
    auto result = std::from_chars(value.data(), end, n);
    if (result.ec != std::errc{} || result.ptr != end || n < min || n > max)
        throw std::invalid_argument("Invalid numeric argument: " + value);
    return n;
}

static Diagnosis demo_diagnosis() {
    Diagnosis d;
    d.interfaces_status = {State::ok, "Simulated interfaces"};
    d.interfaces.push_back({"Demo adapter", "192.0.2.10", "192.0.2.1", true});
    d.route = {State::ok, "192.0.2.1"};
    d.gateway = {State::ok, "Simulated gateway", 2};
    d.internet = {State::fail, "Simulated timeout"};
    d.dns = {State::fail, "Simulated resolver failure"};
    d.tcp = {State::fail, "Simulated TCP timeout"};
    d.hops = {{1, "192.0.2.1", {State::fail, "Simulated TTL expired", 2}},
              {2, "", {State::fail, "Simulated timeout"}}};
    return d;
}

int main(int argc, char** argv) try {
    int interval = 2000, limit = 0;
    bool demo = false, diagnose = false, flush = false;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--demo") demo = true;
        else if (arg == "--diagnose") diagnose = true;
        else if (arg == "--flush-dns") flush = true;
        else if (arg == "--intervalo" && i + 1 < argc) interval = number(argv[++i], 1000, 3600000);
        else if (arg == "--testes" && i + 1 < argc) limit = number(argv[++i], 1, 1000000);
        else if (arg == "--ajuda" || arg == "--help") {
            std::cout << "NetCheck RRS 0.2.0\n"
                      << "netcheck [--intervalo MS] [--testes N]\n"
                      << "netcheck --diagnose | --demo | --flush-dns\n";
            return 0;
        } else throw std::invalid_argument("Invalid or incomplete argument: " + arg);
    }
    if ((demo || diagnose || flush) && argc != 2)
        throw std::invalid_argument("Use a standalone mode by itself.");
    std::signal(SIGINT, stop);
    if (demo) {
        Report report("netcheck-rrs-demo.csv");
        Monitor m;
        for (State s : {State::ok, State::fail, State::fail, State::fail, State::fail, State::ok}) {
            auto event = m.update(s);
            report.record("ping", {s, "Simulated 1.1.1.1", s == State::ok ? 12 : -1}, event);
            if (event == "ALERT") report.diagnosis(demo_diagnosis());
        }
        return 0;
    }
#ifdef _WIN32
    Network network;
    Report report("netcheck-rrs.csv");
    if (flush) {
        // Explicit operator request only.
        bool ok = network.flush_dns();
        report.record("recovery", {ok ? State::ok : State::error, "Requested DNS cache flush"},
                      ok ? "ACTION_COMPLETED" : "ACTION_FAILED");
        if (!ok) return 2;
        report.diagnosis(network.diagnose());
        return 0;
    }
    if (diagnose) {
        report.diagnosis(network.diagnose(true));
        return 0;
    }
    Monitor monitor;
    unsigned long long total = 0;
    bool errors = false;
    auto next_diagnosis = steady_clock::now() + seconds(60);
    while (!stopped && (!limit || total < static_cast<unsigned>(limit))) {
        auto next = steady_clock::now() + milliseconds(interval);
        Check probe = network.ping("1.1.1.1");
        ++total;
        errors = errors || probe.state == State::error;
        auto event = monitor.update(probe.state);
        report.record("ping", probe, event);
        if (!stopped && (event == "ALERT" || steady_clock::now() >= next_diagnosis)) {
            report.diagnosis(network.diagnose());
            next_diagnosis = steady_clock::now() + seconds(60);
        }
        if (limit && total >= static_cast<unsigned>(limit)) break;
        while (!stopped && steady_clock::now() < next)
            std::this_thread::sleep_until(std::min(next, steady_clock::now() + milliseconds(100)));
    }
    return errors ? 2 : 0;
#else
    (void)interval; (void)limit;
    throw std::runtime_error("Live diagnostics require Windows; --demo is available on this platform.");
#endif
} catch (const std::exception& e) {
    std::cerr << "NetCheck: " << e.what() << std::endl;
    return 1;
}
