# NetCheck RRS — Rapid Response System

**1.0.1** • C++17 • Windows 10/11 IPv4 • Davi Freire Machado

A Windows graphical and console network monitor and local incident diagnosis tool. Previous versions are preserved in branches `rrs-v0.1.0`, `rrs-v0.2.0` and `rrs-v0.3.0` até `rrs-v1.0.0`.

## Modo portátil no Windows x64

Extraia o ZIP em uma pasta gravável no computador ou pendrive. Execute netcheck-gui.exe. Use pasta para localizar os relatórios. Os dois executáveis usam o runtime C++ estático na compilação MSVC. Feche o app antes de remover o dispositivo. Não há instalação nem início automático.

## Terminal retrô no Windows

Abra **netcheck-gui.exe** e digite `simular` para testar a tela sem acesso à rede.
Alterne entre **Painel** e **Terminal** pelos botões, Ctrl+Tab ou comandos painel/dashboard e terminal. Ambas as abas compartilham a sessão. Use Enter para executar, ↑ e ↓ para navegar pelos últimos 50 comandos válidos e Esc para apagar a entrada.

Use monitorar para acompanhamento contínuo ou monitorar 5000 12 para 12 pings após o diagnóstico inicial. Intervalo de 1000 a 3600000 ms e quantidade de 1 a 1000000. A consulta ao Defender ou Firewall requer que o acompanhamento seja interrompido. Dados locais indisponíveis podem indicar falta de permissão ou provedor ausente. A consulta de proteção é local, sem alterar políticas. Os arquivos TXT documentam apenas a rede.
Os botões e as teclas de função acionam as mesmas operações.

| Tecla | Português | English | Função |
|---|---|---|---|
| F1 | monitorar | monitor | Acompanhar conexão |
| | monitorar 5000 12 | monitor 5000 12 | Medições limitadas |
| F2 | parar | stop | Interromper operação |
| F3 | diagnosticar | diagnose | Diagnóstico e rota |
| F4 | simular | simulate | Simular incidente e recuperação |
| F5 | limpar dns | flush dns | Limpar cache mediante confirmação |
| | inventario | inventory | CPU, RAM e espaço |
| | seguranca | security | Secure Boot, UAC e DEP |
| | defender | defender | Consultar Defender |
| | firewall | firewall | Consultar perfis |
| | relatorio | report | Último diagnóstico |
| | pasta | folder | Pasta dos relatórios |
| | painel | dashboard | Painel de diagnóstico |
| | terminal | terminal | Terminal integrado |
| | estado | status | Estado e contadores |
| | versao | version | Versão |
| | limpar tela | clear | Limpar apenas o histórico visível |
| | ajuda | help | Lista bilíngue de comandos |

O interpretador aceita maiúsculas, acentos dos comandos e espaços repetidos. Os aliases cls, ? e flush-dns continuam disponíveis. Todos os botões operacionais, incluindo inventário, segurança, Defender, Firewall, relatório e pasta, usam o mesmo despachante do terminal; as duas telas compartilham uma sessão e um único histórico.

O console externo também aceita --diagnosticar/--diagnose, --simular/--simulate (ou --demo), --limpar-dns/--flush-dns, --intervalo/--interval, --testes/--tests, --versao/--version e --ajuda/--help.

O teste integrado oculto do Windows verifica navegação, preservação do histórico, comandos bilíngues, controles, consultas de proteção, monitoramento e cancelamento. Diagnóstico, ping e limpeza DNS utilizam dados de teste nesse modo. O teste não modifica a rede e não grava os relatórios de rede real.

O campo aceita apenas os comandos internos. Não executa comandos do sistema.
A tela mantém um histórico limitado entre operações. Os dados simulados ficam em CSV separado.

## Graphical interface

Open `netcheck-gui.exe`. The dashboard displays the latest latency, estimated active interface, gateway latency, traceroute, diagnostic checks, and session history.

- **Monitorar** starts a full baseline diagnosis followed by continuous ping and periodic/incident diagnostics.
- **Diagnosticar** runs all checks including traceroute; **Simular** exercises the incident and recovery flow with synthetic data only.
- **Parar** requests a stop after the current operation completes. The interface stays responsive while diagnostic work runs on a background thread.
- **Limpar DNS** requires an explicit confirmation. No other network configuration is changed.
- The GUI appends reports to `netcheck-gui.csv`; demo reports are isolated in `netcheck-gui-demo.csv`. On Windows both executables write beside the EXE. Extract into a writable folder. The UI history is bounded and selectable/copyable.
- The interface uses Wide Win32 APIs for UTF-8 adapter names; the terminal version requests UTF-8 output. Traceroute distinguishes an intermediate hop, no response and destination reached from actual failed probes.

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
g++ -std=c++17 -O2 -Wall -Wextra src/gui_windows.cpp src/network_windows.cpp -o netcheck-gui.exe -mwindows -liphlpapi -lws2_32 -luser32 -lgdi32 -ladvapi32 -lole32 -loleaut32 -lwbemuuid -luuid
./netcheck-gui.exe
./netcheck.exe --demo
./netcheck.exe --diagnose
./netcheck.exe
```

Alternatively, use the x64 Native Tools Command Prompt for Visual Studio 2022:

```bat
build.cmd
```

The MSVC script builds both executables in `build\`, and runs unit, console simulation and GUI simulation tests.

## Modes (console)

- No arguments: continuous ping and a full diagnosis every 60 seconds or on a new alert (three consecutive failed pings). A successful ping closes the ICMP alert. Local probe errors are distinguished from failed replies.
- `--intervalo 5000 --testes 12`: 12 ping measurements with a five-second nominal interval.
- `--diagnose`: run all diagnostic modules and trace once, even when the ping works.
- `--demo`: simulated measurements, no network access and a separate CSV.
- `--flush-dns`: explicitly request Windows to clear the DNS resolver cache, record whether the command succeeded, and repeat diagnosis on success. This may require elevation. No automatic reset, adapter changes, firewall changes or route changes.
- `--help` or `--ajuda`: help.

The monitor uses one thread: full diagnostics pause the ping loop, and DNS resolution uses the operating system's timeout. The interval is a target, not a hard real-time guarantee. Ctrl+C stops further measurements after any in-progress operation returns.

## Reports

A interface acrescenta cada diagnóstico completo em netcheck-rede.txt ou netcheck-demo.txt, com horário UTC, interfaces, testes, saltos e orientação. O comando relatorio só reexibe o último resultado. Os arquivos crescem durante o monitoramento. Verifique o espaço livre e remova dados de rede antes de compartilhar.

Live and demo logs are separate (`netcheck-rrs.csv` and `netcheck-rrs-demo.csv`) so the earlier CSV schema is preserved. Times are UTC, RTT values are milliseconds, and empty RTT means no measured reply. Reports may contain local IPs, gateway addresses and adapter names; they remain local unless the operator shares them.

Diagnostic classifications are hypotheses based on the selected targets. Ping or traceroute may be filtered; successful TCP confirms a connection to one IP and port, not an HTTPS transaction. DNS may use cached answers. The application supports IPv4 only; multiple adapters, VPNs and IPv6-only networks require interpretation. An ICMP recovery does not prove all other services recovered. DNS and TCP failures are reported by periodic/manual diagnosis even when ping succeeds; they do not currently maintain independent incident state. No automatic network changes are made.

## Code map

- `src/main.cpp` — CLI, scheduler and incident flow.
- `src/gui_windows.cpp` — native Win32 dashboard, events, buttons and background worker.
- `src/gui_model.hpp` — dashboard state and display metrics.
- `src/demo.hpp` — shared synthetic diagnosis.
- `src/diagnostic.hpp` — result types, state transitions, diagnostic hypotheses and advice.
- `src/network.hpp` — interface to live networking.
- `src/network_windows.cpp` — Windows APIs and explicit DNS cache recovery.
- `src/report.hpp` — CSV and console reporting.
- `tests/diagnostic.cpp` — rules, state transitions and CSV escaping tests.
- `tests/demo.py` — offline end-to-end test of the console executable.
- `tests/gui_smoke.py` — starts the GUI with a hidden window and verifies its simulated CSV; no live network calls.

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

The previous version passed a real one-shot connectivity test on Windows. Continuous incidents, DNS recovery and graphical appearance still require field validation. Offline tests never flush DNS or modify the network.
