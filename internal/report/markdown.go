package report

import (
	"fmt"
	"os"
	"strings"
	"time"

	"catraca-discovery/internal/model"
)

func WriteMarkdown(path string, result model.ScanResult) error {
	if path == "" {
		return nil
	}
	return os.WriteFile(path, []byte(Markdown(result)), 0644)
}

func Markdown(result model.ScanResult) string {
	var b strings.Builder
	b.WriteString("# Relatorio de Descoberta e Auditoria Defensiva da Catraca\n\n")
	b.WriteString("## Escopo\n")
	b.WriteString("Descoberta leve e auditoria defensiva de ativos em rede local autorizada. Nao foram executados login, brute force, fuzzing, payloads, bypass ou alteracao de dispositivos.\n\n")
	b.WriteString("## Data/hora\n")
	b.WriteString(fmt.Sprintf("- Inicio: %s\n- Fim: %s\n\n", formatTime(result.StartedAt), formatTime(result.FinishedAt)))
	b.WriteString("## Interface usada\n")
	if result.Interface != nil {
		b.WriteString(fmt.Sprintf("- Nome: %s\n- IP local: %s\n- Mascara: %s\n- Gateway provavel: %s\n- CIDR: %s\n\n",
			result.Interface.Name, result.Interface.IP, result.Interface.Mask, valueOr(result.Interface.Gateway, "desconhecido"), result.Interface.CIDR))
	} else {
		b.WriteString("- Entrada manual ou interface nao identificada.\n\n")
	}
	b.WriteString("## Rede analisada\n")
	b.WriteString(fmt.Sprintf("- Alvo: %s\n- Rede: %s\n- Portas: %s\n\n", result.Scope, result.Network, intList(result.Ports)))

	b.WriteString("## Hosts encontrados\n")
	if len(result.Hosts) == 0 {
		b.WriteString("Nenhum host encontrado alem do que ja constava na rede local. Isso pode indicar isolamento de rede, o que e uma boa pratica quando intencional.\n\n")
	} else {
		b.WriteString("| IP | MAC | Vendor | Score | Fontes |\n|---|---|---|---:|---|\n")
		for _, h := range result.Hosts {
			b.WriteString(fmt.Sprintf("| %s | %s | %s | %d | %s |\n", h.IP, valueOr(h.MAC, "-"), valueOr(h.Vendor, "desconhecido"), h.Score, strings.Join(h.ActiveSources, ", ")))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Candidatos provaveis a catraca\n")
	candidates := 0
	for _, h := range result.Hosts {
		if h.Score <= 0 {
			continue
		}
		candidates++
		b.WriteString(fmt.Sprintf("### %s - score %d\n", h.IP, h.Score))
		for _, reason := range h.ScoreReasons {
			b.WriteString("- " + reason + "\n")
		}
		b.WriteString("\n")
		if candidates == 5 {
			break
		}
	}
	if candidates == 0 {
		b.WriteString("Nenhum candidato com evidencias suficientes foi identificado.\n\n")
	}

	b.WriteString("## Portas abertas\n")
	for _, h := range result.Hosts {
		open := openPorts(h.Ports)
		if len(open) == 0 {
			continue
		}
		b.WriteString(fmt.Sprintf("### %s\n", h.IP))
		for _, p := range open {
			b.WriteString(fmt.Sprintf("- %d/%s: %s\n", p.Port, p.Service, p.State))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Servicos HTTP/HTTPS encontrados\n")
	httpCount := 0
	endpointCount := 0
	for _, h := range result.Hosts {
		for _, web := range h.HTTP {
			httpCount++
			b.WriteString(fmt.Sprintf("- %s: status %d, server `%s`, titulo `%s`", web.URL, web.StatusCode, valueOr(web.Server, "-"), valueOr(web.Title, "-")))
			if web.RedirectURL != "" {
				b.WriteString(", redireciona para " + web.RedirectURL)
			}
			if web.TLS != nil {
				b.WriteString(fmt.Sprintf(", TLS valido: %t, expira: %s", web.TLS.Valid, formatTime(web.TLS.NotAfter)))
			}
			b.WriteString("\n")
			endpointCount += len(web.Endpoints)
		}
	}
	if httpCount == 0 {
		b.WriteString("Nenhum servico HTTP/HTTPS basico encontrado nas portas verificadas.\n")
	}
	b.WriteString("\n")

	b.WriteString("## Endpoints anunciados\n")
	if endpointCount == 0 {
		b.WriteString("Nenhum endpoint foi anunciado pela pagina raiz ou pelo metodo OPTIONS. A ferramenta nao tentou adivinhar rotas.\n\n")
	} else {
		for _, h := range result.Hosts {
			for _, web := range h.HTTP {
				if len(web.Endpoints) == 0 {
					continue
				}
				b.WriteString(fmt.Sprintf("### %s\n", web.URL))
				for _, endpoint := range web.Endpoints {
					b.WriteString(fmt.Sprintf("- %s %s (%s)\n", valueOr(endpoint.Method, "-"), endpoint.Path, endpoint.Source))
				}
				b.WriteString("\n")
			}
		}
	}

	b.WriteString("## Riscos identificados\n")
	writeRisks(&b, result)
	b.WriteString("\n## Evidencias tecnicas\n")
	for _, h := range result.Hosts {
		b.WriteString(fmt.Sprintf("### %s\n", h.IP))
		b.WriteString(fmt.Sprintf("- MAC/vendor: %s / %s\n", valueOr(h.MAC, "-"), valueOr(h.Vendor, "desconhecido")))
		b.WriteString(fmt.Sprintf("- Fontes de atividade: %s\n", strings.Join(h.ActiveSources, ", ")))
		for _, p := range h.Ports {
			if p.State == "open" {
				b.WriteString(fmt.Sprintf("- Porta aberta: %d (%s)\n", p.Port, p.Service))
			}
		}
		b.WriteString("\n")
	}

	b.WriteString("## Recomendacoes defensivas\n")
	recs := collectRecommendations(result.Hosts)
	if len(recs) == 0 {
		recs = []string{"Manter a catraca isolada de redes Wi-Fi de clientes e registrar evidencias de segmentacao."}
	}
	for _, rec := range recs {
		b.WriteString("- " + rec + "\n")
	}

	b.WriteString("\n## Limitacoes do teste\n")
	for _, item := range result.Limitations {
		b.WriteString("- " + item + "\n")
	}
	b.WriteString("\n## Proximos passos\n")
	b.WriteString("- Confirmar fisicamente o IP/MAC do equipamento com o fornecedor ou responsavel tecnico.\n")
	b.WriteString("- Revisar segmentacao de rede e regras de firewall.\n")
	b.WriteString("- Executar testes autenticados somente com autorizacao formal e documentacao do fabricante.\n")
	return b.String()
}

func writeRisks(b *strings.Builder, result model.ScanResult) {
	wrote := false
	for _, h := range result.Hosts {
		for _, risk := range h.Risks {
			wrote = true
			b.WriteString(fmt.Sprintf("- %s: %s em %s\n", risk.Level, risk.Description, h.IP))
		}
	}
	if !wrote {
		b.WriteString("- Nenhum risco direto identificado pelas checagens leves.\n")
	}
}

func collectRecommendations(hosts []model.HostResult) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range hosts {
		for _, rec := range h.Recommendations {
			if !seen[rec] {
				out = append(out, rec)
				seen[rec] = true
			}
		}
	}
	return out
}

func openPorts(ports []model.PortResult) []model.PortResult {
	var out []model.PortResult
	for _, p := range ports {
		if p.State == "open" {
			out = append(out, p)
		}
	}
	return out
}

func intList(items []int) string {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		parts = append(parts, fmt.Sprint(item))
	}
	return strings.Join(parts, ",")
}

func valueOr(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format(time.RFC3339)
}
