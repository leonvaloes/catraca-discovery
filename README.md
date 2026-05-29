# catraca-discovery

Ferramenta em Go para descoberta e auditoria defensiva de possiveis catracas na rede local. Ela usa apenas tecnicas leves: tabela ARP local, conexao TCP simples, GET `/` em HTTP/HTTPS e inspecao basica de certificado TLS.

## Uso autorizado

Use somente em rede propria ou onde voce tem autorizacao explicita. A ferramenta nao tenta login, nao testa senhas, nao faz brute force, nao executa payloads, nao explora vulnerabilidades, nao faz fuzzing e nao altera dispositivos.

## Instalacao

Requisitos:

- Go 1.22 ou superior.
- Windows, Linux ou macOS.

Rode no diretorio do projeto:

```bash
go run . --auto
```

Ou compile:

```bash
go build -o catraca-discovery .
```

## Exemplos

```bash
go run . --auto
go run . --target 192.168.15.0/24
go run . --target 192.168.15.87
go run . --target 192.168.15.0/24 --ports 22,23,80,443,8080,1883
go run . --auto --output relatorio-catraca.md --json resultado.json
go run . --watch-http --watch-duration 30s
go run . --watch-http --watch-interface 5 --watch-duration 2m
```

Arquivo local opcional de vendors/OUI:

```bash
go run . --auto --vendors vendors.txt
```

Formato aceito em `vendors.txt`:

```text
001122 Fabricante Exemplo
AA:BB:CC Outro Fabricante
```

## O que a ferramenta faz

1. Detecta interfaces de rede IPv4 ativas.
2. Seleciona uma rede provavel ou usa `--target`.
3. Le tabela ARP local quando disponivel.
4. Procura hosts ativos por conexoes TCP leves.
5. Verifica portas comuns.
6. Faz GET `/` em HTTP/HTTPS quando houver painel web.
7. Inspeciona validade, expiracao e identidade basica do certificado HTTPS.
8. Lista endpoints anunciados pela propria pagina raiz e pelo metodo `OPTIONS /`.
9. Pontua possiveis candidatos a catraca.
10. Gera relatorios Markdown e JSON.

## Inventario de endpoints

A ferramenta nao usa wordlist e nao tenta adivinhar endpoints. Ela registra somente:

- links `href` e recursos `src` anunciados no HTML de `/`;
- formularios declarados no HTML de `/`;
- metodos expostos no header `Allow` de `OPTIONS /`;
- apenas caminhos da mesma origem;
- sem query string, corpo de requisicao, cookie, token ou credencial.

Esse inventario serve para pedir documentacao ao fornecedor e revisar superficie exposta. Ele nao identifica endpoint de liberacao de catraca nem tenta executar acao administrativa.

## Observacao de HTTP GET em tempo real

O modo `--watch-http` mostra requisicoes HTTP GET observadas na interface local usando `tshark`.

Requisitos:

- Wireshark/TShark instalado.
- Npcap instalado no Windows.
- Permissao para captura na interface.

Exemplos:

```bash
go run . --watch-http --watch-duration 30s
go run . --watch-http --watch-interface 5 --watch-duration 2m
```

Esse modo mostra somente metadados:

- horario;
- IP e porta de origem;
- IP e porta de destino;
- host HTTP;
- path da requisicao.

Query strings sao redigidas como `?[redacted]`. A ferramenta nao coleta headers, cookies, tokens, corpos de requisicao, credenciais, payloads, HTTPS descriptografado, MITM ou downgrade.

## Portas padrao

- 21 FTP
- 22 SSH
- 23 Telnet
- 80 HTTP
- 443 HTTPS
- 8000 HTTP alternativo
- 8080 HTTP alternativo
- 5000 API/dev server
- 1883 MQTT
- 3306 MySQL
- 5432 PostgreSQL
- 6379 Redis

## Riscos avaliados

- Telnet aberto: Alto
- FTP aberto: Alto
- Banco de dados aberto: Alto
- Redis aberto: Alto
- MQTT aberto: Medio/Alto
- HTTP sem HTTPS: Medio
- Painel administrativo exposto: Medio/Alto
- HTTPS com certificado invalido: Baixo/Medio
- Possivel catraca acessivel pela mesma rede Wi-Fi: Medio/Alto

## Se nada for encontrado

Isso pode ser bom sinal: a catraca pode estar em VLAN separada, rede cabeada isolada ou atras de firewall. Confirme com o fornecedor ou responsavel tecnico e registre evidencias da segmentacao.

## Se encontrar Telnet, FTP, HTTP ou painel web

- Isole a catraca em VLAN ou rede separada.
- Bloqueie acesso a partir do Wi-Fi de clientes.
- Restrinja painel administrativo por IP ou VPN.
- Desative Telnet e FTP.
- Use HTTPS com certificado documentado.
- Troque senhas padrao manualmente, sem usar esta ferramenta para testa-las.
- Solicite documentacao tecnica ao desenvolvedor.
- Confirme se integracoes externas passam por backend intermediario.

## Limitacoes

Hosts que nao respondem a conexoes TCP e nao aparecem na ARP local podem nao ser listados. O vendor depende da tabela ARP e de um arquivo OUI local opcional. A pontuacao indica suspeita defensiva, nao prova identidade do equipamento.
