package network

import (
	"reflect"
	"testing"

	"catraca-discovery/internal/model"
)

func TestExpandTargetSingleIP(t *testing.T) {
	ips, networkCIDR, err := ExpandTarget("192.168.15.87")
	if err != nil {
		t.Fatalf("ExpandTarget returned error: %v", err)
	}
	if !reflect.DeepEqual(ips, []string{"192.168.15.87"}) {
		t.Fatalf("ips mismatch: got %v", ips)
	}
	if networkCIDR != "192.168.15.87" {
		t.Fatalf("network mismatch: got %q", networkCIDR)
	}
}

func TestExpandTargetCIDR(t *testing.T) {
	ips, networkCIDR, err := ExpandTarget("192.168.15.0/30")
	if err != nil {
		t.Fatalf("ExpandTarget returned error: %v", err)
	}
	want := []string{"192.168.15.1", "192.168.15.2"}
	if !reflect.DeepEqual(ips, want) {
		t.Fatalf("ips mismatch: got %v want %v", ips, want)
	}
	if networkCIDR != "192.168.15.0/30" {
		t.Fatalf("network mismatch: got %q", networkCIDR)
	}
}

func TestExpandTargetRejectsWideNetwork(t *testing.T) {
	if _, _, err := ExpandTarget("192.168.0.0/16"); err == nil {
		t.Fatal("expected wide network error")
	}
}

func TestLightweightTargetKeepsSmallNetwork(t *testing.T) {
	iface := &model.InterfaceInfo{CIDR: "192.168.15.42/24"}
	if got := LightweightTarget(iface); got != "192.168.15.0/24" {
		t.Fatalf("target mismatch: got %q", got)
	}
}

func TestLightweightTargetNarrowsWideNetwork(t *testing.T) {
	iface := &model.InterfaceInfo{CIDR: "10.20.30.40/16"}
	if got := LightweightTarget(iface); got != "10.20.30.0/24" {
		t.Fatalf("target mismatch: got %q", got)
	}
}

func TestInterfaceScorePrefersPrivateOverLinkLocal(t *testing.T) {
	private := model.InterfaceInfo{IP: "192.168.15.42", Hardware: "00:11:22:33:44:55"}
	linkLocal := model.InterfaceInfo{IP: "169.254.83.107", Hardware: "00:11:22:33:44:55"}
	if interfaceScore(private) <= interfaceScore(linkLocal) {
		t.Fatalf("expected private interface score to be higher")
	}
}
