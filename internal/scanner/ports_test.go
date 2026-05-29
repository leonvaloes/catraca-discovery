package scanner

import (
	"reflect"
	"testing"
)

func TestParsePortsDefault(t *testing.T) {
	got, err := ParsePorts("")
	if err != nil {
		t.Fatalf("ParsePorts returned error: %v", err)
	}
	if !reflect.DeepEqual(got, DefaultPorts) {
		t.Fatalf("default ports mismatch: got %v want %v", got, DefaultPorts)
	}
}

func TestParsePortsSortsAndDeduplicates(t *testing.T) {
	got, err := ParsePorts("8080, 22,8080,80")
	if err != nil {
		t.Fatalf("ParsePorts returned error: %v", err)
	}
	want := []int{22, 80, 8080}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ports mismatch: got %v want %v", got, want)
	}
}

func TestParsePortsRejectsInvalidPort(t *testing.T) {
	if _, err := ParsePorts("80,70000"); err == nil {
		t.Fatal("expected invalid port error")
	}
}
