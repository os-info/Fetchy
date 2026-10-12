package agent

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestEmbeddedConfig_DefaultsToEmpty(t *testing.T) {
	cfg := GetEmbeddedConfig()
	if cfg.ServerAddr != "" {
		t.Errorf("expected empty ServerAddr, got %q", cfg.ServerAddr)
	}
	if cfg.IsEmbedded() {
		t.Error("default config should not report as embedded")
	}
	if cfg.Connections != 0 || cfg.PieceSize != 0 || cfg.BlockSize != 0 {
		t.Errorf("empty embed should leave transfer sizes at 0, got connections=%d piece=%d block=%d",
			cfg.Connections, cfg.PieceSize, cfg.BlockSize)
	}
	if cfg.PhoneHomeIncludeCase {
		t.Fatal("phone-home-include-case must default off")
	}
}

func TestConfig_IsEmbedded(t *testing.T) {
	cfg := Config{
		ServerAddr: "collect.firm.com:9443",
		PSKHex:     "abcdef1234567890",
		Profile:    "full-disk",
		Mode:       "auto",
	}
	if !cfg.IsEmbedded() {
		t.Error("config with ServerAddr should report as embedded")
	}
}

func TestConfig_Validate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name: "valid full config",
			cfg: Config{
				ServerAddr: "host:9443",
				PSKHex:     "aabbccdd",
				Profile:    "full-disk",
				Mode:       "auto",
			},
			wantErr: false,
		},
		{
			name: "missing server",
			cfg: Config{
				PSKHex:  "aabbccdd",
				Profile: "full-disk",
				Mode:    "auto",
			},
			wantErr: true,
		},
		{
			name: "missing PSK",
			cfg: Config{
				ServerAddr: "host:9443",
				Profile:    "full-disk",
				Mode:       "auto",
			},
			wantErr: true,
		},
		{
			name: "invalid mode",
			cfg: Config{
				ServerAddr: "host:9443",
				PSKHex:     "aabbccdd",
				Profile:    "full-disk",
				Mode:       "invalid",
			},
			wantErr: true,
		},
		{
			name: "invalid profile",
			cfg: Config{
				ServerAddr: "host:9443",
				PSKHex:     "aabbccdd",
				Profile:    "invalid",
				Mode:       "auto",
			},
			wantErr: true,
		},
		{
			name: "invalid server",
			cfg: Config{
				ServerAddr: ":443",
				PSKHex:     "aabbccdd",
				Profile:    "full-disk",
				Mode:       "auto",
			},
			wantErr: true,
		},
		{
			name: "hostname only",
			cfg: Config{
				ServerAddr: "collect.example.com",
				PSKHex:     "aabbccdd",
				Profile:    "triage",
				Mode:       "auto",
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAgentConfig_HostnameOnlyValid(t *testing.T) {
	cfg := Config{ServerAddr: "collect.example.com", PSKHex: hex.EncodeToString(bytes.Repeat([]byte{1}, 16)), Profile: "triage", Mode: "auto"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}
