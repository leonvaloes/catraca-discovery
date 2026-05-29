Posso montar um prompt **passo a passo para uma aplicação de descoberta/auditoria defensiva**, sem exploração, sem bypass, sem força bruta e sem ataque ao TotalPass.

Copie e cole este prompt:

```text
Crie uma aplicação em Go chamada "catraca-discovery" para simular uma etapa inicial de red team autorizado em uma academia, focada somente em descoberta e auditoria defensiva de ativos na rede local.

Contexto:
Sou proprietário da academia e quero avaliar se minha catraca está exposta na mesma rede Wi-Fi. Não tenho acesso ao roteador, não tenho acesso ao código-fonte da integração e não sei o IP da catraca. A aplicação deve ajudar a descobrir candidatos a catraca na rede local e gerar um relatório de risco.

Regras obrigatórias de segurança:
- Não explorar vulnerabilidades.
- Não tentar login.
- Não fazer força bruta.
- Não testar senhas padrão automaticamente.
- Não burlar autenticação.
- Não clonar cartão, tag, QR code ou biometria.
- Não atacar TotalPass ou qualquer API externa.
- Não fazer fuzzing.
- Não executar payloads.
- Não alterar nenhum dispositivo.
- Não causar negação de serviço.
- Usar somente técnicas leves de descoberta de rede local.

Objetivo da aplicação:
Criar um passo a passo automatizado para:
1. Descobrir a faixa de rede local do computador.
2. Identificar hosts ativos nessa rede.
3. Coletar tabela ARP quando possível.
4. Identificar possíveis dispositivos candidatos à catraca.
5. Verificar portas comuns em cada candidato.
6. Fazer checagem HTTP/HTTPS básica quando houver serviço web.
7. Gerar relatório em Markdown e JSON.
8. Explicar achados e próximos passos defensivos.

Funcionalidades obrigatórias:

1. Descobrir rede local automaticamente
- No Windows, Linux e macOS.
- Listar interfaces de rede ativas.
- Ignorar loopback, Docker, VPNs e interfaces sem IPv4 quando possível.
- Mostrar IP local, máscara, gateway se possível e rede CIDR provável.
- Exemplo: se o IP for 192.168.15.42 e máscara 255.255.255.0, detectar 192.168.15.0/24.

2. Permitir entrada manual
Adicionar flags:
- --target 192.168.15.0/24
- --target 192.168.15.87
- --timeout 800ms
- --ports 22,23,80,443,8080,8000,5000,1883
- --output relatorio-catraca.md
- --json resultado.json

3. Descoberta leve de hosts ativos
Implementar descoberta por:
- tentativa de conexão TCP em portas comuns;
- leitura de ARP quando disponível;
- ping ICMP apenas se for simples e seguro, com fallback caso não tenha permissão.

Não usar técnicas agressivas.

4. Portas padrão para checar
Usar por padrão:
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

5. Identificação básica de serviço
Para cada host ativo:
- testar conexão TCP simples;
- registrar porta aberta, fechada ou sem resposta;
- para HTTP e HTTPS, fazer apenas GET /;
- coletar status code;
- coletar header Server;
- coletar título HTML da página;
- coletar redirecionamento, se houver;
- não tentar diretórios adicionais;
- não tentar login;
- não enviar payloads.

6. Checagem HTTPS
Para portas HTTPS:
- verificar validade do certificado;
- verificar data de expiração;
- verificar CN/SAN quando possível;
- indicar se o certificado é inválido, expirado ou autoassinado;
- não tentar downgrade ou exploração.

7. Identificação de candidatos à catraca
Criar uma pontuação de suspeita para cada host.

Aumentar pontuação quando:
- há painel HTTP/HTTPS;
- há porta 8080, 8000 ou 5000 aberta;
- há Telnet aberto;
- há MQTT aberto;
- o título da página contém palavras como:
  "catraca", "access", "controle", "control", "turnstile", "rfid", "biometria", "henry", "topdata", "dimep", "control id", "controlid", "intelbras", "hikvision";
- o MAC/vendor indicar fabricante de controle de acesso, automação, IoT ou dispositivo embarcado;
- o host tem poucas portas abertas e parece appliance.

Diminuir pontuação quando:
- parece celular;
- parece notebook;
- parece impressora;
- parece smart TV;
- parece roteador/gateway;
- parece servidor comum.

8. Coleta de MAC/vendor
Quando possível:
- ler ARP local;
- associar IP a MAC;
- mostrar prefixo OUI;
- permitir arquivo local opcional de vendors, sem depender obrigatoriamente da internet;
- se não conseguir identificar fabricante, mostrar "desconhecido".

9. Relatório de risco
Gerar relatório Markdown com:

Título:
"Relatório de Descoberta e Auditoria Defensiva da Catraca"

Seções:
- Escopo
- Data/hora
- Interface usada
- Rede analisada
- Hosts encontrados
- Candidatos prováveis à catraca
- Portas abertas
- Serviços HTTP/HTTPS encontrados
- Riscos identificados
- Evidências técnicas
- Recomendações defensivas
- Limitações do teste
- Próximos passos

10. Classificação de risco
Classificar:
- Telnet aberto: Alto
- FTP aberto: Alto
- Banco de dados aberto: Alto
- Redis aberto: Alto
- MQTT aberto: Médio/Alto
- HTTP sem HTTPS: Médio
- Painel administrativo exposto: Médio/Alto
- HTTPS com certificado inválido: Baixo/Médio
- Catraca acessível pela mesma rede Wi-Fi: Médio/Alto
- Nenhum host encontrado além do gateway: possível isolamento de rede, informar como boa prática

11. Recomendações automáticas
Para cada risco, gerar recomendação:
- Isolar catraca em VLAN ou rede separada.
- Bloquear acesso a partir do Wi-Fi de clientes.
- Restringir painel administrativo por IP ou VPN.
- Desativar Telnet/FTP.
- Usar HTTPS.
- Trocar senhas padrão manualmente, sem testá-las automaticamente.
- Revisar modo offline.
- Solicitar documentação técnica ao desenvolvedor.
- Confirmar se a integração TotalPass passa por backend intermediário.
- Registrar logs de liberação manual e eventos de acesso.

12. Modo passo a passo no terminal
A aplicação deve exibir no terminal:

Passo 1: Detectando interfaces de rede.
Passo 2: Selecionando rede provável.
Passo 3: Descobrindo hosts ativos.
Passo 4: Coletando ARP/MAC quando possível.
Passo 5: Verificando portas comuns.
Passo 6: Checando HTTP/HTTPS básico.
Passo 7: Pontuando candidatos à catraca.
Passo 8: Gerando relatório.

13. Saída resumida
Ao final, exibir:

- Total de hosts encontrados.
- Top 5 candidatos à catraca.
- IP mais provável.
- Portas abertas do candidato.
- Principais riscos.
- Caminho do relatório gerado.

14. Estrutura do projeto
Criar:

- main.go
- internal/network/interfaces.go
- internal/discovery/hosts.go
- internal/scanner/ports.go
- internal/httpcheck/httpcheck.go
- internal/arp/arp.go
- internal/scoring/scoring.go
- internal/report/markdown.go
- internal/report/json.go
- README.md

15. README
O README deve conter:

- Objetivo da ferramenta.
- Aviso de uso somente em ambiente próprio/autorizado.
- Instalação.
- Exemplos de uso.
- Explicação dos riscos.
- Limitações.
- O que fazer se nada for encontrado.
- O que fazer se encontrar Telnet, FTP, HTTP ou painel web.

Exemplos de uso:

go run . --auto

go run . --target 192.168.15.0/24

go run . --target 192.168.15.87

go run . --target 192.168.15.0/24 --ports 22,23,80,443,8080,1883

go run . --auto --output relatorio-catraca.md --json resultado.json

16. Qualidade do código
- Código idiomático Go.
- Usar context.Context com timeout.
- Concorrência limitada com worker pool.
- Não disparar milhares de conexões simultâneas.
- Tratamento de erro claro.
- Código comentado onde necessário.
- Sem dependências desnecessárias.
- Compatível com Windows, Linux e macOS.

17. Fora do escopo obrigatório
Não incluir funcionalidades ofensivas ou intrusivas, incluindo:
- capturar credenciais;
- capturar token;
- reproduzir requisição autenticada;
- procurar payload de liberação;
- interceptar tráfego da catraca;
- fazer MITM;
- forçar downgrade de HTTPS;
- coletar dados de alunos.

Também não capturar pacotes brutos. Quando houver evidências de rede, limitar a metadados obtidos por chamadas locais seguras ou consultas leves, como:
- IP de origem quando for o IP local da interface usada;
- IP de destino do host analisado;
- porta de destino verificada;
- protocolo usado na checagem leve;
- entradas ARP já presentes na tabela local;
- nomes anunciados por mDNS/SSDP somente se implementado de forma passiva/leve e sem captura de conteúdo sensível.
Entregue o código completo do projeto e explique como rodar passo a passo.
```

Esse prompt deve gerar uma ferramenta que faz o que você precisa para a fase inicial: **achar o possível IP da catraca, listar exposição e montar evidência técnica** sem atravessar para invasão real.
