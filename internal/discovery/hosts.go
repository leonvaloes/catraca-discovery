package discovery

import (
	"context"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"time"

	"catraca-discovery/internal/model"
	"catraca-discovery/internal/scanner"
)

type HostCandidate struct {
	IP      string
	Sources []string
}

type discoveryHit struct {
	IP     string
	Source string
}

func Discover(ctx context.Context, ips []string, ports []int, arp map[string]model.ARPEntry, timeout time.Duration) []HostCandidate {
	found := map[string]map[string]bool{}
	inScope := map[string]bool{}
	for _, ip := range ips {
		inScope[ip] = true
	}
	for ip := range arp {
		if inScope[ip] {
			found[ip] = map[string]bool{"arp": true}
		}
	}

	jobs := make(chan string)
	results := make(chan discoveryHit, len(ips)*2)
	workers := 64
	if len(ips) < workers {
		workers = len(ips)
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				quickPorts := ports
				if len(quickPorts) > 4 {
					quickPorts = []int{80, 443, 8080, 22}
				}
				seenTCP := false
				for _, p := range scanner.ScanHost(ctx, ip, quickPorts, timeout, 4) {
					if p.State == "open" {
						results <- discoveryHit{IP: ip, Source: "tcp"}
						seenTCP = true
						break
					}
				}
				if !seenTCP && ping(ctx, ip, timeout) {
					results <- discoveryHit{IP: ip, Source: "ping"}
				}
			}
		}()
	}
enqueue:
	for _, ip := range ips {
		select {
		case <-ctx.Done():
			break enqueue
		case jobs <- ip:
		}
	}
	close(jobs)
	wg.Wait()
	close(results)

	for hit := range results {
		if found[hit.IP] == nil {
			found[hit.IP] = map[string]bool{}
		}
		found[hit.IP][hit.Source] = true
	}

	var out []HostCandidate
	for ip, sources := range found {
		var list []string
		for source := range sources {
			list = append(list, source)
		}
		sort.Strings(list)
		out = append(out, HostCandidate{IP: ip, Sources: list})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

func ping(ctx context.Context, ip string, timeout time.Duration) bool {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "ping", "-n", "1", "-w", strconv.Itoa(int(timeout.Milliseconds())), ip)
	} else {
		seconds := int(timeout.Seconds())
		if seconds < 1 {
			seconds = 1
		}
		cmd = exec.CommandContext(ctx, "ping", "-c", "1", "-W", strconv.Itoa(seconds), ip)
	}
	return cmd.Run() == nil
}
