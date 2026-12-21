# NetCheck RRS · Rapid Response System

**0.1.0 · Windows 10/11 x64 · C++20 · Davi Freire Machado**

Triagem local para uso em pendrive. Extraia o pacote e abra NetCheck.exe. A coleta começa ao abrir a janela. Use **Atualizar** para repetir. Nenhum serviço, instalador, ping, resolução de nomes ou acesso à nuvem é necessário. As conexões exibidas pertencem ao sistema observado.

- Interfaces ativas e inativas, IPs, gateways e servidores DNS IPv4/IPv6. A interface de loopback fica fora da contagem.
- Conexões TCP IPv4 estabelecidas e portas em escuta por PID. Um serviço ligado a todas as interfaces pode estar protegido pelo firewall.
- Consulta ao evento 1116 no log operacional do Microsoft Defender nas últimas 24 horas. Uma ocorrência pode já ter sido tratada. Sem registros não significa ausência de malware. O aplicativo não verifica arquivos, CVEs ou outros computadores.

**Salvar TXT** grava um relatório UTF-16 com data e hora ao lado do executável. Proteja o arquivo, pois contém endereços da rede e identificadores de processos. Em mídia somente leitura, use a seleção e cópia do texto na janela. A coleta não requer elevação. Permissões e logs indisponíveis podem limitar o resultado.

## Compilação

No prompt x64 Native Tools do Visual Studio 2022, com ferramentas de C++ e Windows SDK, entre na pasta rrs e rode `build.cmd`. O script usa runtime estático, testa o relatório, gera `build\NetCheck.exe` e executa `--self-test`. O autoteste verifica as consultas de rede e se o Defender retornou um estado, inclusive indisponível. Para uso portátil leve apenas o EXE.

O teste de formatação também roda em Linux com `g++ -std=c++20 tests/report.cpp -o /tmp/report-test && /tmp/report-test`.

## Verificação manual antes do uso em campo

1. Abra o EXE pelo pendrive em uma conta comum, sem internet. Compare os IPs com ipconfig /all.
2. Compare as escutas IPv4 com netstat -ano. As tabelas podem mudar entre as leituras.
3. Clique em Atualizar, salve dois relatórios e confira se ambos ficaram na mídia.
4. Repita com mídia protegida contra escrita e confirme a mensagem de falha ao salvar.
