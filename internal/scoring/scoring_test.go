package scoring

import (
	"strings"
	"testing"

	"catraca-discovery/internal/model"
)

func TestScoreFindsLikelyTurnstileSignals(t *testing.T) {
	host := model.HostResult{
		IP:     "192.168.15.20",
		Vendor: "Henry",
		Ports: []model.PortResult{
			{Port: 80, Service: "HTTP", State: "open"},
			{Port: 8080, Service: "HTTP alternativo", State: "open"},
			{Port: 23, Service: "Telnet", State: "open"},
		},
		HTTP: []model.HTTPResult{
			{Port: 80, Title: "Controle de Acesso"},
		},
	}

	Score(&host)

	if host.Score < 90 {
		t.Fatalf("score too low for likely turnstile: got %d", host.Score)
	}
	if !containsRisk(host.Risks, "Telnet aberto") {
		t.Fatalf("expected Telnet risk, got %#v", host.Risks)
	}
	if !containsRecommendation(host.Recommendations, "Desativar Telnet/FTP.") {
		t.Fatalf("expected Telnet recommendation, got %#v", host.Recommendations)
	}
}

func TestScoreReducesConsumerDeviceVendor(t *testing.T) {
	host := model.HostResult{
		IP:     "192.168.15.30",
		Vendor: "Apple",
		Ports: []model.PortResult{
			{Port: 80, Service: "HTTP", State: "open"},
		},
	}

	Score(&host)

	if host.Score != 10 {
		t.Fatalf("unexpected score for consumer-like device: got %d", host.Score)
	}
}

func containsRisk(risks []model.Risk, text string) bool {
	for _, risk := range risks {
		if risk.Description == text {
			return true
		}
	}
	return false
}

func containsRecommendation(recs []string, text string) bool {
	for _, rec := range recs {
		if strings.EqualFold(rec, text) {
			return true
		}
	}
	return false
}
