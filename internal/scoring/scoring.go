package scoring

import (
	"sort"
	"strings"

	"catraca-discovery/internal/model"
)

var keywords = []string{
	"catraca", "access", "controle", "control", "turnstile", "rfid", "biometria",
	"henry", "topdata", "dimep", "control id", "controlid", "intelbras", "hikvision",
}

var applianceVendors = []string{"henry", "topdata", "dimep", "control", "intelbras", "hikvision", "zkteco", "hid", "rfid", "iot"}
var consumerVendors = []string{"apple", "samsung", "motorola", "xiaomi", "lg", "roku", "epson", "hp", "canon", "brother"}

func Score(host *model.HostResult) {
	score := 0
	var reasons []string

	open := openMap(host.Ports)
	if hasAny(open, 80, 443) {
		score += 15
		reasons = append(reasons, "possui painel HTTP/HTTPS")
	}
	if hasAny(open, 8080, 8000, 5000) {
		score += 20
		reasons = append(reasons, "porta HTTP alternativa aberta")
	}
	if open[23] {
		score += 25
		reasons = append(reasons, "Telnet aberto")
	}
	if open[1883] {
		score += 20
		reasons = append(reasons, "MQTT aberto")
	}
	for _, h := range host.HTTP {
		text := strings.ToLower(h.Title + " " + h.Server + " " + h.RedirectURL)
		for _, keyword := range keywords {
			if strings.Contains(text, keyword) {
				score += 25
				reasons = append(reasons, "HTTP contem indicio: "+keyword)
				break
			}
		}
	}
	vendor := strings.ToLower(host.Vendor)
	for _, word := range applianceVendors {
		if strings.Contains(vendor, word) {
			score += 20
			reasons = append(reasons, "fabricante sugere controle de acesso/IoT")
			break
		}
	}
	for _, word := range consumerVendors {
		if strings.Contains(vendor, word) {
			score -= 15
			reasons = append(reasons, "fabricante sugere dispositivo comum")
			break
		}
	}
	openCount := 0
	for _, isOpen := range open {
		if isOpen {
			openCount++
		}
	}
	if openCount > 0 && openCount <= 3 {
		score += 10
		reasons = append(reasons, "poucas portas abertas, perfil de appliance")
	}
	if open[3306] || open[5432] || open[6379] {
		score -= 10
		reasons = append(reasons, "parece servidor de dados comum")
	}
	if score < 0 {
		score = 0
	}
	host.Score = score
	host.ScoreReasons = unique(reasons)
	host.Risks = Risks(host)
	host.Recommendations = Recommendations(host.Risks)
}

func SortHosts(hosts []model.HostResult) {
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].Score == hosts[j].Score {
			return hosts[i].IP < hosts[j].IP
		}
		return hosts[i].Score > hosts[j].Score
	})
}

func Risks(host *model.HostResult) []model.Risk {
	open := openMap(host.Ports)
	var risks []model.Risk
	if open[23] {
		risks = append(risks, model.Risk{Level: "Alto", Description: "Telnet aberto"})
	}
	if open[21] {
		risks = append(risks, model.Risk{Level: "Alto", Description: "FTP aberto"})
	}
	if open[3306] {
		risks = append(risks, model.Risk{Level: "Alto", Description: "MySQL aberto"})
	}
	if open[5432] {
		risks = append(risks, model.Risk{Level: "Alto", Description: "PostgreSQL aberto"})
	}
	if open[6379] {
		risks = append(risks, model.Risk{Level: "Alto", Description: "Redis aberto"})
	}
	if open[1883] {
		risks = append(risks, model.Risk{Level: "Medio/Alto", Description: "MQTT aberto"})
	}
	if open[80] && !open[443] {
		risks = append(risks, model.Risk{Level: "Medio", Description: "HTTP sem HTTPS aparente"})
	}
	if hasAny(open, 80, 443, 8000, 8080, 5000) {
		risks = append(risks, model.Risk{Level: "Medio/Alto", Description: "Painel web ou API acessivel na rede"})
	}
	for _, h := range host.HTTP {
		if h.TLS != nil && !h.TLS.Valid {
			risks = append(risks, model.Risk{Level: "Baixo/Medio", Description: "HTTPS com certificado invalido ou nao confiavel"})
		}
	}
	if host.Score >= 40 {
		risks = append(risks, model.Risk{Level: "Medio/Alto", Description: "Possivel catraca acessivel pela mesma rede Wi-Fi"})
	}
	return uniqueRisks(risks)
}

func Recommendations(risks []model.Risk) []string {
	recs := []string{
		"Isolar catraca em VLAN ou rede separada.",
		"Bloquear acesso a partir do Wi-Fi de clientes.",
		"Restringir painel administrativo por IP ou VPN.",
		"Solicitar documentacao tecnica ao desenvolvedor.",
		"Confirmar se a integracao TotalPass passa por backend intermediario.",
		"Registrar logs de liberacao manual e eventos de acesso.",
	}
	for _, risk := range risks {
		text := strings.ToLower(risk.Description)
		if strings.Contains(text, "telnet") || strings.Contains(text, "ftp") {
			recs = append(recs, "Desativar Telnet/FTP.")
		}
		if strings.Contains(text, "http sem https") || strings.Contains(text, "painel web") {
			recs = append(recs, "Usar HTTPS e revisar exposicao do painel administrativo.")
		}
		if strings.Contains(text, "certificado") {
			recs = append(recs, "Substituir certificado invalido por certificado confiavel ou documentar excecao interna.")
		}
		if strings.Contains(text, "mqtt") {
			recs = append(recs, "Restringir MQTT a hosts autorizados e revisar autenticacao manualmente.")
		}
	}
	recs = append(recs, "Trocar senhas padrao manualmente, sem testa-las automaticamente.")
	recs = append(recs, "Revisar modo offline do equipamento.")
	return unique(recs)
}

func openMap(ports []model.PortResult) map[int]bool {
	out := map[int]bool{}
	for _, p := range ports {
		out[p.Port] = p.State == "open"
	}
	return out
}

func hasAny(open map[int]bool, ports ...int) bool {
	for _, port := range ports {
		if open[port] {
			return true
		}
	}
	return false
}

func unique(items []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, item := range items {
		if item != "" && !seen[item] {
			out = append(out, item)
			seen[item] = true
		}
	}
	return out
}

func uniqueRisks(items []model.Risk) []model.Risk {
	seen := map[string]bool{}
	var out []model.Risk
	for _, item := range items {
		key := item.Level + "|" + item.Description
		if !seen[key] {
			out = append(out, item)
			seen[key] = true
		}
	}
	return out
}
