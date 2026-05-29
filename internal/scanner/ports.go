package scanner

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"catraca-discovery/internal/model"
)

var DefaultPorts = []int{21, 22, 23, 80, 443, 8000, 8080, 5000, 1883, 3306, 5432, 6379}

func ParsePorts(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return DefaultPorts, nil
	}
	seen := map[int]bool{}
	var ports []int
	for _, part := range strings.Split(raw, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("porta invalida: %q", part)
		}
		if !seen[n] {
			ports = append(ports, n)
			seen[n] = true
		}
	}
	sort.Ints(ports)
	return ports, nil
}

func ServiceName(port int) string {
	switch port {
	case 21:
		return "FTP"
	case 22:
		return "SSH"
	case 23:
		return "Telnet"
	case 80:
		return "HTTP"
	case 443:
		return "HTTPS"
	case 1883:
		return "MQTT"
	case 3306:
		return "MySQL"
	case 5432:
		return "PostgreSQL"
	case 6379:
		return "Redis"
	case 5000, 8000, 8080:
		return "HTTP alternativo"
	default:
		return "TCP"
	}
}

func ScanHost(ctx context.Context, ip string, ports []int, timeout time.Duration, workers int) []model.PortResult {
	if workers < 1 {
		workers = 8
	}
	jobs := make(chan int)
	results := make(chan model.PortResult, len(ports))
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				results <- scanPort(ctx, ip, port, timeout)
			}
		}()
	}
enqueue:
	for _, port := range ports {
		select {
		case <-ctx.Done():
			break enqueue
		case jobs <- port:
		}
	}
	close(jobs)
	wg.Wait()
	close(results)

	var out []model.PortResult
	for r := range results {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

func OpenPorts(results []model.PortResult) []model.PortResult {
	var out []model.PortResult
	for _, r := range results {
		if r.State == "open" {
			out = append(out, r)
		}
	}
	return out
}

func scanPort(ctx context.Context, ip string, port int, timeout time.Duration) model.PortResult {
	result := model.PortResult{Port: port, Service: ServiceName(port), State: "closed"}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		result.State = "no-response"
		result.Error = compactNetError(err)
		return result
	}
	_ = conn.Close()
	result.State = "open"
	return result
}

func compactNetError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if strings.Contains(msg, "refused") {
		return "conexao recusada"
	}
	if strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline") {
		return "sem resposta"
	}
	return msg
}
