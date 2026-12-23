#include "network.hpp"
#include "report.hpp"
#include "demo.hpp"
#include "portable.hpp"
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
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

int main(int argc, char** argv) try {
#ifdef _WIN32
    if(!portable_directory()) throw std::runtime_error("Executable directory unavailable");
    SetConsoleOutputCP(CP_UTF8);
#endif
    int interval = 2000, limit = 0;
    bool demo = false, diagnose = false, flush = false;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "--demo" || arg == "--simular" || arg == "--simulate")) demo = true;
        else if ((arg == "--diagnose" || arg == "--diagnosticar")) diagnose = true;
        else if ((arg == "--flush-dns" || arg == "--limpar-dns")) flush = true;
        else if ((arg == "--intervalo" || arg == "--interval") && i + 1 < argc) interval = number(argv[++i], 1000, 3600000);
        else if ((arg == "--testes" || arg == "--tests") && i + 1 < argc) limit = number(argv[++i], 1, 1000000);
        else if (arg == "--versao" || arg == "--version") { std::cout << "NetCheck RRS 1.0.1\n"; return 0; }
        else if (arg == "--ajuda" || arg == "--help") {
            std::cout << "NetCheck RRS 1.0.1\n"
                      << "netcheck [--intervalo/--interval MS] [--testes/--tests N]\n"
                      << "netcheck --diagnosticar/--diagnose | --simular/--simulate | --limpar-dns/--flush-dns\n";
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
