#include <algorithm>
#include <optional>
#include <iterator>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <charconv>
#include <chrono>
#include <csignal>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#endif

using namespace std::chrono;
volatile std::sig_atomic_t stopped = 0;
void stop(int) { stopped = 1; }

struct Sample {
    std::string status;
    int rtt = -1;
    unsigned long code = 0;
};

#ifdef _WIN32
class Ping {
    HANDLE handle = IcmpCreateFile();
public:
    Ping() {
        if (handle == INVALID_HANDLE_VALUE)
            throw std::runtime_error("IcmpCreateFile: " + std::to_string(GetLastError()));
    }
    ~Ping() { IcmpCloseHandle(handle); }
    Ping(const Ping&) = delete;
    Ping& operator=(const Ping&) = delete;

    Sample send() {
        char data[] = "NetCheck RRS";
        alignas(ICMP_ECHO_REPLY) unsigned char buffer[sizeof(ICMP_ECHO_REPLY) + sizeof(data) + 8]{};
        DWORD count = IcmpSendEcho(handle, 0x01010101, data, sizeof(data), nullptr,
                                   buffer, sizeof(buffer), 1000);
        auto reply = reinterpret_cast<ICMP_ECHO_REPLY*>(buffer);
        DWORD code = count ? reply->Status : GetLastError();
        if (count && code == IP_SUCCESS)
            return {"OK", static_cast<int>(reply->RoundTripTime)};
        if (code == IP_REQ_TIMED_OUT) return {"TIMEOUT", -1, code};
        if (code == IP_DEST_NET_UNREACHABLE || code == IP_DEST_HOST_UNREACHABLE ||
            code == IP_TTL_EXPIRED_TRANSIT) return {"INALCANCAVEL", -1, code};
        return {"ERRO", -1, code};
    }
};
#endif

struct Monitor {
    unsigned failures = 0;
    bool alert = false;
    std::string update(const Sample& s) {
        if (s.status == "ERRO") {
            failures = 0;
            return "ERRO_LOCAL_OU_ICMP";
        }
        if (s.status == "OK") {
            failures = 0;
            if (!alert) return "";
            alert = false;
            return "RECUPERADO";
        }
        if (++failures < 3 || alert) return "";
        alert = true;
        return "ALERTA";
    }
};

int number(const std::string& value, int max) {
    int n = 0;
    auto end = value.data() + value.size();
    auto result = std::from_chars(value.data(), end, n);
    if (result.ec != std::errc{} || result.ptr != end || n < 1 || n > max)
        throw std::invalid_argument("Valor fora do intervalo: " + value);
    return n;
}

int main(int argc, char** argv) try {
    int interval = 2000, limit = 0;
    bool demo = false;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--demo") demo = true;
        else if (arg == "--intervalo" && i + 1 < argc) interval = number(argv[++i], 3600000);
        else if (arg == "--testes" && i + 1 < argc) limit = number(argv[++i], 1000000);
        else if (arg == "--ajuda") {
            std::cout << "netcheck [--intervalo MS] [--testes N] | --demo\n";
            return 0;
        } else throw std::invalid_argument("Argumento invalido ou incompleto: " + arg);
    }
    if (interval < 1000) throw std::invalid_argument("Intervalo minimo de 1000 ms");
    if (demo && argc != 2) throw std::invalid_argument("Use --demo isoladamente");
#ifdef _WIN32
    std::optional<Ping> ping;
    if (!demo) ping.emplace();
#else
    if (!demo) throw std::runtime_error("Ping requer Windows. Use --demo.");
#endif
    const Sample samples[] = {{"OK", 12}, {"TIMEOUT"}, {"TIMEOUT"}, {"TIMEOUT"},
                              {"TIMEOUT"}, {"OK", 18}};
    if (demo) limit = std::size(samples);
    const char* path = demo ? "netcheck-demo.csv" : "netcheck.csv";
    std::ofstream csv(path, std::ios::app | std::ios::binary);
    csv.exceptions(std::ios::badbit | std::ios::failbit);
    csv.seekp(0, std::ios::end);
    if (csv.tellp() == 0)
        csv << "utc,destino,status,rtt_ms,codigo,falhas_seguidas,alerta_ativo,evento\n";
    std::signal(SIGINT, stop);
    std::cout << "NetCheck RRS 0.1.0 | " << (demo ? "SIMULACAO" : "1.1.1.1")
              << " | " << path << std::endl;
    Monitor monitor;
    unsigned long long total = 0, success = 0, errors = 0;
    while (!stopped && (!limit || total < static_cast<unsigned>(limit))) {
        auto next = steady_clock::now() + milliseconds(interval);
        Sample s;
        if (demo) s = samples[total];
#ifdef _WIN32
        else s = ping->send();
#endif
        ++total;
        success += s.status == "OK";
        errors += s.status == "ERRO";
        auto event = monitor.update(s);
        auto now = std::time(nullptr);
        auto stamp = std::put_time(std::gmtime(&now), "%Y-%m-%dT%H:%M:%SZ");
        std::string latency = s.rtt < 0 ? "" : std::to_string(s.rtt);
        csv << stamp << ",1.1.1.1," << s.status << ',' << latency << ',' << s.code
            << ',' << monitor.failures << ',' << monitor.alert << ',' << event << std::endl;
        std::cout << stamp << "  " << s.status;
        if (s.rtt >= 0) std::cout << "  " << latency << " ms";
        if (s.code) std::cout << "  codigo " << s.code;
        std::cout << "  " << event << std::endl;
        if (demo || total == static_cast<unsigned>(limit)) continue;
        while (!stopped && steady_clock::now() < next)
            std::this_thread::sleep_until(std::min(next, steady_clock::now() + milliseconds(100)));
    }
    std::cout << "Testes: " << total << " | Respostas: " << success
              << " | Falhas: " << total-success-errors << " | Erros: " << errors << '\n';
    return errors ? 2 : 0;
} catch (const std::exception& e) {
    std::cerr << "NetCheck: " << e.what() << '\n';
    return 1;
}
