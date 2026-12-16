package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPadSentinel(t *testing.T) {
	s := padSentinel("__BH_TEST__")
	if len(s) != sentinelWidth {
		t.Errorf("padSentinel length = %d, want %d", len(s), sentinelWidth)
	}
	if s[:11] != "__BH_TEST__" {
		t.Errorf("padSentinel prefix = %q", s[:11])
	}
	// Rest should be 'X'
	for i := 11; i < sentinelWidth; i++ {
		if s[i] != 'X' {
			t.Errorf("padSentinel[%d] = %q, want 'X'", i, s[i])
			break
		}
	}
}

func TestPadValue(t *testing.T) {
	v := padValue("hello")
	if len(v) != sentinelWidth {
		t.Errorf("padValue length = %d, want %d", len(v), sentinelWidth)
	}
	if string(v[:5]) != "hello" {
		t.Errorf("padValue prefix = %q", v[:5])
	}
	// Rest should be 0x00
	for i := 5; i < sentinelWidth; i++ {
		if v[i] != 0 {
			t.Errorf("padValue[%d] = %d, want 0", i, v[i])
			break
		}
	}
}

func TestSentinelsAreUnique(t *testing.T) {
	seen := make(map[string]string)
	for field, sentinel := range Sentinels {
		if len(sentinel) != sentinelWidth {
			t.Errorf("sentinel %q length = %d, want %d", field, len(sentinel), sentinelWidth)
		}
		// Check the first 22 chars are unique (the identifying prefix)
		prefix := sentinel[:22]
		if existing, ok := seen[prefix]; ok {
			t.Errorf("sentinel %q has same prefix as %q: %q", field, existing, prefix)
		}
		seen[prefix] = field
	}
}

func TestPatchBinary(t *testing.T) {
	dir := t.TempDir()

	// Create a fake "template binary" containing all sentinels
	var data []byte
	data = append(data, []byte("HEADER_PADDING")...)
	for _, sentinel := range Sentinels {
		data = append(data, []byte(sentinel)...)
		data = append(data, []byte("__GAP__")...)
	}
	data = append(data, []byte("FOOTER_PADDING")...)

	templatePath := filepath.Join(dir, "template.bin")
	if err := os.WriteFile(templatePath, data, 0755); err != nil {
		t.Fatal(err)
	}

	outputPath := filepath.Join(dir, "patched.bin")

	cfg := PatchConfig{
		ServerAddr: "10.0.0.1:9443",
		PSKHex:     "deadbeef01020304deadbeef01020304",
		Profile:    "full-disk",
		Mode:       "auto",
		CaseNumber: "CASE-2026-001",
		Examiner:   "J. Smith",
		Org:        "Forensics Inc",
		Notes:      "Test",
		Format:     "raw",
		PhoneHome:  "https://example.com/report",
	}

	if err := PatchBinary(templatePath, outputPath, cfg); err != nil {
		t.Fatalf("PatchBinary: %v", err)
	}

	// Read patched binary
	patched, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}

	// Verify sentinels are gone
	for field, sentinel := range Sentinels {
		if bytes.Contains(patched, []byte(sentinel)) {
			t.Errorf("sentinel for %q still present in patched binary", field)
		}
	}

	// Verify values are present
	checks := map[string]string{
		"server":   "10.0.0.1:9443",
		"psk":      "deadbeef01020304deadbeef01020304",
		"profile":  "full-disk",
		"mode":     "auto",
		"case":     "CASE-2026-001",
		"examiner": "J. Smith",
		"org":      "Forensics Inc",
		"notes":    "Test",
		"format":   "raw",
		"phone":    "https://example.com/report",
	}
	for name, value := range checks {
		if !bytes.Contains(patched, []byte(value)) {
			t.Errorf("value for %q (%q) not found in patched binary", name, value)
		}
	}

	// Verify permissions
	info, _ := os.Stat(outputPath)
	if info.Mode().Perm() != 0700 {
		t.Errorf("patched binary permissions: %o, want 0700", info.Mode().Perm())
	}
}

func TestPatchBinary_MissingSentinel(t *testing.T) {
	dir := t.TempDir()

	// Create a fake binary without sentinels
	templatePath := filepath.Join(dir, "nosent.bin")
	os.WriteFile(templatePath, []byte("just some random data"), 0755)

	outputPath := filepath.Join(dir, "output.bin")
	err := PatchBinary(templatePath, outputPath, PatchConfig{
		ServerAddr: "x",
		PSKHex:     "y",
	})
	if err == nil {
		t.Error("expected error for missing sentinel")
	}
}

func TestLdflagsForTemplate(t *testing.T) {
	ldflags := LdflagsForTemplate("github.com/os-info/Fetchy")
	if ldflags == "" {
		t.Error("LdflagsForTemplate returned empty string")
	}
	// Should contain all sentinel prefixes
	for field, sentinel := range Sentinels {
		prefix := sentinel[:20]
		if !bytes.Contains([]byte(ldflags), []byte(prefix)) {
			t.Errorf("ldflags missing sentinel prefix for %q", field)
		}
	}
}

// A patched template stores NUL-padded fields; the agent must read the
// value, not the padding. Before 1.4.6 every --patch agent failed with
// "invalid port in \"host:port\x00\x00...\"".
func TestGetEmbeddedConfig_TrimsPatchPadding(t *testing.T) {
	saveS, saveM := embeddedServerAddr, embeddedMode
	defer func() { embeddedServerAddr, embeddedMode = saveS, saveM }()
	embeddedServerAddr = string(padValue("collect.example:9443"))
	embeddedMode = string(padValue(""))
	cfg := GetEmbeddedConfig()
	if cfg.ServerAddr != "collect.example:9443" {
		t.Fatalf("ServerAddr = %q", cfg.ServerAddr)
	}
	if cfg.Mode != "" {
		t.Fatalf("Mode = %q, want empty", cfg.Mode)
	}
}

func TestPatchBinary_RefusesOverlongValue(t *testing.T) {
	dir := t.TempDir()
	tpl := filepath.Join(dir, "tpl")
	var data []byte
	for _, s := range Sentinels {
		data = append(data, s...)
	}
	if err := os.WriteFile(tpl, data, 0o600); err != nil {
		t.Fatal(err)
	}
	err := PatchBinary(tpl, filepath.Join(dir, "out"), PatchConfig{ServerAddr: "h:1", Notes: strings.Repeat("n", sentinelWidth+1)})
	if err == nil {
		t.Fatal("expected error for notes longer than the template field")
	}
}
