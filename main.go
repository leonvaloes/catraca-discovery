package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"catraca-discovery/internal/arp"
	"catraca-discovery/internal/discovery"
	"catraca-discovery/internal/httpcheck"
	"catraca-discovery/internal/model"
	"catraca-discovery/internal/network"
	"catraca-discovery/internal/passive"
	"catraca-discovery/internal/report"
	"catraca-discovery/internal/scanner"
	"catraca-discovery/internal/scoring"
)

func main() {
	var (
		auto       = flag.Bool("auto", false, "detectar automaticamente a rede local")
		target     = flag.String("target", "", "alvo IPv4 ou CIDR, exemplo 192.168.15.0/24")
		timeoutRaw = flag.Duration("timeout", 800*time.Millisecond, "timeout por tentativa, exemplo 800ms")
		portsRaw   = flag.String("ports", "", "portas separadas por virgula")
		output     = flag.String("output", "relatorio-catraca.md", "caminho do relatorio Markdown")
		jsonOut    = flag.String("json", "resultado.json", "caminho do relatorio JSON")
		vendors    = flag.String("vendors", "", "arquivo local opcional de OUI/vendors")
		watchHTTP  = flag.Bool("watch-http", false, "observar HTTP GET em tempo real com tshark")
		watchDur   = flag.Duration("watch-duration", 2*time.Minute, "duracao da observacao HTTP, exemplo 30s ou 2m")
		watchIface = flag.String("watch-interface", "", "interface do tshark, exemplo 5 ou Wi-Fi")
	)
	flag.Parse()

	if *watchHTTP {
		ctx := context.Background()
		err := passive.WatchHTTPGets(ctx, passive.HTTPWatchOptions{
			Interface: *watchIface,
			Duration:  *watchDur,
			Writer:    os.Stdout,
		})
		exitIf(err)
		return
	}

	if !*auto && strings.TrimSpace(*target) == "" {
		*auto = true
	}

	ports, err := scanner.ParsePorts(*portsRaw)
	exitIf(err)

	started := time.Now()
	result := model.ScanResult{
		StartedAt: started,
		Scope:     "auto",
		Ports:     ports,
		Limitations: []string{
			"Descoberta baseada em TCP leve e tabela ARP local; hosts silenciosos podem nao aparecer.",
			"ICMP privilegiado nao e necessario e nao foi usado como dependencia.",
			"Vendor depende da tabela ARP e de arquivo OUI local opcional.",
			"Nenhuma credencial, payload, fuzzing ou exploracao foi executada.",
		},
		GeneratedFiles: map[string]string{},
	}

	fmt.Println("Passo 1: Detectando interfaces de rede.")
	var iface *model.InterfaceInfo
	if *auto {
		iface, err = network.SelectInterface()
		exitIf(err)
		*target = network.LightweightTarget(iface)
		result.Interface = iface
	} else {
		result.Scope = *target
	}

	fmt.Println("Passo 2: Selecionando rede provavel.")
	ips, networkCIDR, err := network.ExpandTarget(*target)
	exitIf(err)
	result.Scope = *target
	result.Network = networkCIDR
	fmt.Printf("Alvo: %s (%d IPs candidatos)\n", networkCIDR, len(ips))

	fmt.Println("Passo 3: Descobrindo hosts ativos.")
	fmt.Println("Passo 4: Coletando ARP/MAC quando possivel.")
	vendorMap := arp.LoadVendors(*vendors)
	arpEntries := arp.ReadTable(vendorMap)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	candidates := discovery.Discover(ctx, ips, ports, arpEntries, *timeoutRaw)

	fmt.Println("Passo 5: Verificando portas comuns.")
	hosts := make([]model.HostResult, 0, len(candidates))
	for _, candidate := range candidates {
		entry := arpEntries[candidate.IP]
		host := model.HostResult{
			IP:            candidate.IP,
			MAC:           entry.MAC,
			Vendor:        entry.Vendor,
			ActiveSources: candidate.Sources,
			Ports:         scanner.ScanHost(ctx, candidate.IP, ports, *timeoutRaw, 8),
		}
		hosts = append(hosts, host)
	}

	fmt.Println("Passo 6: Checando HTTP/HTTPS basico.")
	for i := range hosts {
		for _, p := range scanner.OpenPorts(hosts[i].Ports) {
			if httpcheck.IsHTTPPort(p.Port) {
				web := httpcheck.Check(ctx, hosts[i].IP, p.Port, *timeoutRaw)
				if web.Error == "" || web.StatusCode > 0 || web.TLS != nil {
					hosts[i].HTTP = append(hosts[i].HTTP, web)
				}
			}
		}
	}

	fmt.Println("Passo 7: Pontuando candidatos a catraca.")
	for i := range hosts {
		scoring.Score(&hosts[i])
	}
	scoring.SortHosts(hosts)
	result.Hosts = hosts
	result.FinishedAt = time.Now()

	fmt.Println("Passo 8: Gerando relatorio.")
	if *output != "" {
		result.GeneratedFiles["markdown"] = *output
	}
	if *jsonOut != "" {
		result.GeneratedFiles["json"] = *jsonOut
	}
	if *output != "" {
		exitIf(report.WriteMarkdown(*output, result))
	}
	if *jsonOut != "" {
		exitIf(report.WriteJSON(*jsonOut, result))
	}

	printSummary(result, *output)
}

func printSummary(result model.ScanResult, output string) {
	fmt.Println()
	fmt.Println("Resumo:")
	fmt.Printf("- Total de hosts encontrados: %d\n", len(result.Hosts))
	fmt.Println("- Top 5 candidatos a catraca:")
	limit := 5
	if len(result.Hosts) < limit {
		limit = len(result.Hosts)
	}
	for i := 0; i < limit; i++ {
		h := result.Hosts[i]
		fmt.Printf("  %d. %s (score %d) portas: %s\n", i+1, h.IP, h.Score, openPortList(h.Ports))
	}
	if len(result.Hosts) > 0 {
		best := result.Hosts[0]
		fmt.Printf("- IP mais provavel: %s (score %d)\n", best.IP, best.Score)
		fmt.Printf("- Portas abertas do candidato: %s\n", openPortList(best.Ports))
		fmt.Printf("- Principais riscos: %s\n", riskList(best.Risks))
	} else {
		fmt.Println("- IP mais provavel: nenhum")
		fmt.Println("- Principais riscos: nenhum host ativo identificado")
	}
	fmt.Printf("- Caminho do relatorio gerado: %s\n", output)
}

func openPortList(ports []model.PortResult) string {
	var parts []string
	for _, p := range ports {
		if p.State == "open" {
			parts = append(parts, fmt.Sprintf("%d/%s", p.Port, p.Service))
		}
	}
	if len(parts) == 0 {
		return "nenhuma"
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

func riskList(risks []model.Risk) string {
	if len(risks) == 0 {
		return "nenhum risco direto"
	}
	var parts []string
	for _, risk := range risks {
		parts = append(parts, risk.Level+": "+risk.Description)
	}
	return strings.Join(parts, "; ")
}

func exitIf(err error) {
	if err == nil {
		return
	}
	fmt.Fprintln(os.Stderr, "erro:", err)
	os.Exit(1)
}
