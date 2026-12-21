# NetCheck

## [NetCheck RRS 0.1.0 · Desktop para Windows](rrs/)

Diagnóstico portátil em C++20. Ao abrir o programa, consulte interfaces de rede, TCP IPv4 e histórico do Defender sem enviar tráfego de teste. [Uso, limites e compilação](rrs/README.md).

## Histórico do protótipo de conectividade

Projeto de utilitário C++ para diagnóstico contínuo de conectividade.

**Estado:** protótipo inicial. O último executável confirmado apenas exibia uma mensagem de inicialização; o código completo de monitoramento ainda não foi recuperado.

## Requisitos planejados
- Testes periódicos por ping.
- Registro de resultados em CSV.
- Intervalo configurável, inicialmente 2 segundos.
- Timeout de referência: 1 segundo.
- Destino de referência: 1.1.1.1.

## Ambiente
C++17, GCC/G++ via MSYS2 e GDB no Windows.

## Próximos passos
Recuperar o código local, implementar ou verificar ping e CSV, adicionar testes, documentar compilação e avaliar portabilidade.

Autor: Davi Freire Machado.
