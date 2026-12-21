# NetCheck RRS — Rapid Response System

Versão 0.1.0 • C++17 • Windows • Davi Freire Machado

Monitor de terminal para acompanhar a resposta de 1.1.1.1 ao ping ICMP. Esta é uma implementação nova baseada nos requisitos do protótipo.

## Compilar e executar

No terminal MSYS2 UCRT64 com G++ instalado, a partir da raiz do projeto, execute

```bash
g++ -std=c++17 -O2 -Wall -Wextra src/main.cpp -o netcheck.exe -liphlpapi
./netcheck.exe --testes 10
```

Sem argumentos, o monitor roda até Ctrl+C. O padrão é iniciar um teste a cada 2 segundos, com limite de espera de 1 segundo. Para testar a cada 5 segundos durante 12 medições, use `./netcheck.exe --intervalo 5000 --testes 12`. O intervalo aceita de 1000 a 3600000 ms e a quantidade aceita de 1 a 1000000.

## Interpretar o registro

Cada execução acrescenta linhas a `netcheck.csv` no diretório atual. O cabeçalho aparece uma vez. O horário é UTC e a latência fica vazia quando não há resposta válida. A coluna codigo guarda o retorno da API do Windows.

- Três resultados consecutivos TIMEOUT ou INALCANCAVEL geram um ALERTA no terminal e no CSV.
- O primeiro OK após o alerta gera RECUPERADO. O estado é reiniciado a cada execução.
- ERRO indica outra condição local ou ICMP. Interrompe a sequência de falhas e mantém eventual alerta ativo.

Um destino pode filtrar ICMP. O alerta sozinho não comprova queda geral da internet. O programa não altera configurações da rede nem envia notificações externas.

## Verificar sem rede

`./netcheck.exe --demo` simula seis medições e grava em `netcheck-demo.csv`. Com Python 3, rode `python tests/demo.py ./netcheck.exe` para conferir os eventos, a validação de parâmetros e o histórico em pasta temporária.

No Linux, apenas a demonstração está disponível. Compile com `g++ -std=c++17 src/main.cpp -o netcheck` e rode `python3 tests/demo.py ./netcheck`.
