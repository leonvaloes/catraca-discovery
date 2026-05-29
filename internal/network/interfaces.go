package network

import (
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"sort"
	"strings"

	"catraca-discovery/internal/model"
)

func ActiveInterfaces() ([]model.InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	var result []model.InterfaceInfo
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ip, ipNet, ok := addressIPv4(addr)
			if !ok || ip.IsLoopback() {
				continue
			}
			mask := net.IP(ipNet.Mask).String()
			ones, _ := ipNet.Mask.Size()
			info := model.InterfaceInfo{
				Name:     iface.Name,
				Hardware: iface.HardwareAddr.String(),
				IP:       ip.String(),
				Mask:     mask,
				CIDR:     ipNet.String(),
				Gateway:  probableGateway(ipNet.String()),
			}
			if ones == 32 {
				continue
			}
			result = append(result, info)
		}
	}
	if len(result) == 0 {
		return nil, errors.New("nenhuma interface IPv4 ativa encontrada")
	}
	return result, nil
}

func SelectInterface() (*model.InterfaceInfo, error) {
	items, err := ActiveInterfaces()
	if err != nil {
		return nil, err
	}
	sort.SliceStable(items, func(i, j int) bool {
		return interfaceScore(items[i]) > interfaceScore(items[j])
	})
	items[0].IsDefault = true
	return &items[0], nil
}

func interfaceScore(item model.InterfaceInfo) int {
	score := 0
	ip := net.ParseIP(item.IP)
	if ip == nil {
		return score
	}
	if ip.IsPrivate() {
		score += 50
	}
	if !ip.IsLinkLocalUnicast() {
		score += 40
	}
	if strings.TrimSpace(item.Hardware) != "" {
		score += 5
	}
	name := strings.ToLower(item.Name)
	if strings.Contains(name, "wi-fi") || strings.Contains(name, "wifi") || strings.Contains(name, "ethernet") {
		score += 5
	}
	return score
}

func LightweightTarget(iface *model.InterfaceInfo) string {
	if iface == nil {
		return ""
	}
	ip, ipNet, err := net.ParseCIDR(iface.CIDR)
	if err != nil || ip.To4() == nil {
		return iface.CIDR
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones >= 20 {
		return ipNet.String()
	}
	mask := net.CIDRMask(24, 32)
	network := binary.BigEndian.Uint32(ip.To4()) & binary.BigEndian.Uint32(net.IP(mask).To4())
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], network)
	return (&net.IPNet{IP: net.IP(b[:]), Mask: mask}).String()
}

func IsSingleIP(target string) bool {
	return net.ParseIP(target) != nil && !strings.Contains(target, "/")
}

func ExpandTarget(target string) ([]string, string, error) {
	if IsSingleIP(target) {
		return []string{target}, target, nil
	}
	ip, ipNet, err := net.ParseCIDR(target)
	if err != nil {
		return nil, "", err
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		return nil, "", errors.New("somente redes IPv4 sao suportadas")
	}
	if ones < 20 {
		return nil, "", errors.New("rede muito ampla para descoberta leve; use /20 ou menor")
	}

	var ips []string
	start := binary.BigEndian.Uint32(ip.To4())
	mask := binary.BigEndian.Uint32(net.IP(ipNet.Mask).To4())
	network := start & mask
	broadcast := network | ^mask
	for n := network + 1; n < broadcast; n++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], n)
		ips = append(ips, net.IP(b[:]).String())
	}
	if len(ips) == 0 && ip.To4() != nil {
		ips = append(ips, ip.String())
	}
	return ips, ipNet.String(), nil
}

func addressIPv4(addr net.Addr) (net.IP, *net.IPNet, bool) {
	ipNet, ok := addr.(*net.IPNet)
	if !ok {
		return nil, nil, false
	}
	ip := ipNet.IP.To4()
	if ip == nil {
		return nil, nil, false
	}
	return ip, ipNet, true
}

func isVirtualInterface(name string) bool {
	n := strings.ToLower(name)
	words := []string{"docker", "veth", "vmware", "virtualbox", "hyper-v", "vpn", "tun", "tap", "loopback", "wsl"}
	if runtime.GOOS == "darwin" {
		words = append(words, "awdl", "utun", "llw")
	}
	for _, word := range words {
		if strings.Contains(n, word) {
			return true
		}
	}
	return false
}

func probableGateway(cidr string) string {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil || ip.To4() == nil {
		return ""
	}
	n := binary.BigEndian.Uint32(ip.To4()) & binary.BigEndian.Uint32(net.IP(ipNet.Mask).To4())
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n+1)
	return net.IP(b[:]).String()
}
