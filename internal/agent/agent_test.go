package agent

import (
	"context"
	"testing"

	"github.com/os-info/Fetchy/internal/sender"
)

func TestSenderConfig_Keepalive(t *testing.T) {
	r := NewRunner(Config{ServerAddr: "host:9443"})
	cfg := r.senderConfig([]byte("0123456789abcdef"))
	if cfg.Keepalive != sender.DefaultKeepalive {
		t.Fatalf("senderConfig Keepalive = %v, want %v", cfg.Keepalive, sender.DefaultKeepalive)
	}
	if cfg.Case != "" {
		t.Fatalf("empty CaseNumber leaked Case=%q", cfg.Case)
	}
}

func TestSenderConfig_Case(t *testing.T) {
	r := NewRunner(Config{ServerAddr: "host:9443", CaseNumber: "2026-001"})
	cfg := r.senderConfig([]byte("0123456789abcdef"))
	if cfg.Case != "2026-001" {
		t.Fatalf("Case=%q, want 2026-001", cfg.Case)
	}
}

func TestSenderConfig_HostnameOnlyAddressUnchanged(t *testing.T) {
	r := NewRunner(Config{ServerAddr: "collect.example.com"})
	cfg := r.senderConfig([]byte("0123456789abcdef"))
	if cfg.Address != "collect.example.com" {
		t.Fatalf("Address=%q, want hostname-only front host", cfg.Address)
	}
}

func TestFrontHost_PrintsConfiguredHost(t *testing.T) {
	r := NewRunner(Config{ServerAddr: "collect.example.com"})
	if got := r.frontHost(); got != "collect.example.com" {
		t.Fatalf("frontHost=%q", got)
	}
	r2 := NewRunner(Config{ServerAddr: "collect.example.com:9443"})
	if got := r2.frontHost(); got != "collect.example.com:9443" {
		t.Fatalf("pinned frontHost=%q", got)
	}
}

func TestAgentRunner_ValidateConfig(t *testing.T) {
	r := NewRunner(Config{})
	err := r.Run(context.Background())
	if err == nil {
		t.Error("expected error for empty config")
	}
}

func TestAgentRunner_Modes(t *testing.T) {
	tests := []struct {
		mode string
		want string
	}{
		{"auto", "auto"},
		{"interactive", "interactive"},
		{"headless", "headless"},
	}
	for _, tt := range tests {
		cfg := Config{
			ServerAddr: "host:9443",
			PSKHex:     "aabbccdd",
			Profile:    "full-disk",
			Mode:       tt.mode,
		}
		r := NewRunner(cfg)
		if r.config.Mode != tt.want {
			t.Errorf("mode = %s, want %s", r.config.Mode, tt.want)
		}
	}
}

func TestProfileNeedsDisk(t *testing.T) {
	for p, want := range map[string]bool{"triage": false, "memory": false, "full-disk": true, "all": true, "recover": true} {
		if got := profileNeedsDisk(p); got != want {
			t.Errorf("profileNeedsDisk(%q) = %v, want %v", p, got, want)
		}
	}
}
