# NetCheck RRS — Rapid Response System

**0.2.0 Alpha** • C++17 • Windows 10/11 IPv4 • Davi Freire Machado

A console network monitor and local incident diagnosis tool. The previous ping-only version is preserved in the branch `rrs-v0.1.0`.

## Modules

| Module | Responsibility |
|---|---|
| Ping | ICMP echo to 1.1.1.1 every 2 seconds, 1-second timeout |
| Interfaces | List non-loopback IPv4 adapters, link state, addresses and gateways |
| Route/Gateway | Find the Windows route to 1.1.1.1 and probe its next hop |
| DNS | Resolve example.com using the system resolver |
| TCP | Nonblocking TCP connection to 1.1.1.1:443, 2-second connect timeout |
| Traceroute | Up to 12 IPv4 hops using ICMP TTL, 500 ms timeout per hop |
| RRS | Detect ping incidents, correlate results, suggest next steps and record recovery |
| Report | Show results in the console and append to CSV |

## Build on Windows

Open the MSYS2 UCRT64 terminal with G++ installed, navigate to the project directory and run:

```bash
g++ -std=c++17 -O2 -Wall -Wextra src/main.cpp src/network_windows.cpp -o netcheck.exe -liphlpapi -lws2_32
./netcheck.exe --demo
./netcheck.exe --diagnose
./netcheck.exe
```

Alternatively, use the x64 Native Tools Command Prompt for Visual Studio 2022:

```bat
build.cmd
```

## Modes

- No arguments: continuous ping and a full diagnosis every 60 seconds or on a new alert (three consecutive failed pings). A successful ping closes the ICMP alert. Local probe errors are distinguished from failed replies.
- `--intervalo 5000 --testes 12`: 12 ping measurements with a five-second nominal interval.
- `--diagnose`: run all diagnostic modules and trace once, even when the ping works.
- `--demo`: simulated measurements, no network access and a separate CSV.
- `--flush-dns`: explicitly request Windows to clear the DNS resolver cache, record whether the command succeeded, and repeat diagnosis on success. This may require elevation. No automatic reset, adapter changes, firewall changes or route changes.
- `--help` or `--ajuda`: help.

The monitor uses one thread: full diagnostics pause the ping loop, and DNS resolution uses the operating system's timeout. The interval is a target, not a hard real-time guarantee. Ctrl+C stops further measurements after any in-progress operation returns.

## Reports

Live and demo logs are separate (`netcheck-rrs.csv` and `netcheck-rrs-demo.csv`) so the earlier CSV schema is preserved. Times are UTC, RTT values are milliseconds, and empty RTT means no measured reply. Reports may contain local IPs, gateway addresses and adapter names; they remain local unless the operator shares them.

Diagnostic classifications are hypotheses based on the selected targets. Ping or traceroute may be filtered; successful TCP confirms a connection to one IP and port, not an HTTPS transaction. DNS may use cached answers. The application supports IPv4 only; multiple adapters, VPNs and IPv6-only networks require interpretation. An ICMP recovery does not prove all other services recovered. DNS and TCP failures are reported by periodic/manual diagnosis even when ping succeeds; they do not currently maintain independent incident state. No automatic network changes are made.

## Code map

- `src/main.cpp` — CLI, scheduler and incident flow.
- `src/diagnostic.hpp` — result types, state transitions, diagnostic hypotheses and advice.
- `src/network.hpp` — interface to live networking.
- `src/network_windows.cpp` — Windows APIs and explicit DNS cache recovery.
- `src/report.hpp` — CSV and console reporting.
- `tests/diagnostic.cpp` — rules, state transitions and CSV escaping tests.
- `tests/demo.py` — offline end-to-end test of the executable.

## Verify

```bash
g++ -std=c++17 -Wall -Wextra tests/diagnostic.cpp -o diagnostic-test.exe
./diagnostic-test.exe
python tests/demo.py ./netcheck.exe
```

On Linux the same build without Windows libraries produces a demo-only executable:

```bash
g++ -std=c++17 -Wall -Wextra src/main.cpp src/network_windows.cpp -o netcheck
g++ -std=c++17 -Wall -Wextra tests/diagnostic.cpp -o diagnostic-test
./diagnostic-test
python3 tests/demo.py ./netcheck
```

Windows continuous monitoring, interface detection and DNS recovery still require live validation. Offline tests never flush DNS or modify the network.
