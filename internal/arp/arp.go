package arp

import (
	"bufio"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"

	"catraca-discovery/internal/model"
)

var macRe = regexp.MustCompile(`(?i)([0-9a-f]{2}[:-]){5}[0-9a-f]{2}`)
var ipRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

func ReadTable(vendors map[string]string) map[string]model.ARPEntry {
	cmd := exec.Command("arp", "-a")
	if runtime.GOOS != "windows" {
		cmd = exec.Command("arp", "-an")
	}
	out, err := cmd.Output()
	if err != nil {
		return map[string]model.ARPEntry{}
	}
	entries := map[string]model.ARPEntry{}
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := scanner.Text()
		ip := ipRe.FindString(line)
		mac := macRe.FindString(line)
		if ip == "" || mac == "" {
			continue
		}
		mac = strings.ToUpper(strings.ReplaceAll(mac, "-", ":"))
		entries[ip] = model.ARPEntry{IP: ip, MAC: mac, Vendor: VendorFor(mac, vendors)}
	}
	return entries
}

func LoadVendors(path string) map[string]string {
	vendors := map[string]string{}
	if strings.TrimSpace(path) == "" {
		return vendors
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return vendors
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		prefix := normalizePrefix(parts[0])
		if prefix != "" {
			vendors[prefix] = strings.Join(parts[1:], " ")
		}
	}
	return vendors
}

func VendorFor(mac string, vendors map[string]string) string {
	prefix := normalizePrefix(mac)
	if prefix == "" {
		return "desconhecido"
	}
	if vendor, ok := vendors[prefix]; ok {
		return vendor
	}
	return "desconhecido"
}

func normalizePrefix(value string) string {
	clean := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(value, "-", ""), ":", ""))
	if len(clean) < 6 {
		return ""
	}
	return clean[:6]
}
