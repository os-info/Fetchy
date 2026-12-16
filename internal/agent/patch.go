package agent

import (
	"bytes"
	"fmt"
	"os"
)

// Sentinel field width. Each embedded variable is padded to this length.
// When building template binaries, ldflags sets each variable to its sentinel.
// PatchBinary replaces sentinels with actual values (null-padded to same length).
const sentinelWidth = 256

// Sentinels are unique markers embedded in template binaries via -ldflags.
// Each is exactly sentinelWidth bytes: "__BH_<FIELD>_" + "X" padding.
// The "__BH_" prefix and "_SENTINEL" suffix make them easy to find in binary.
var Sentinels = map[string]string{
	"server":     padSentinel("__BH_SERVER_SENTINEL__"),
	"psk":        padSentinel("__BH_PSKHEX_SENTINEL__"),
	"profile":    padSentinel("__BH_PROFILE_SENTINEL_"),
	"mode":       padSentinel("__BH_MODE_SENTINEL____"),
	"case":       padSentinel("__BH_CASE_SENTINEL____"),
	"examiner":   padSentinel("__BH_EXAMINER_SENTINEL"),
	"org":        padSentinel("__BH_ORG_SENTINEL_____"),
	"notes":      padSentinel("__BH_NOTES_SENTINEL___"),
	"format":     padSentinel("__BH_FORMAT_SENTINEL__"),
	"phone_home": padSentinel("__BH_PHONEHM_SENTINEL_"),
}

// padSentinel pads a sentinel prefix to exactly sentinelWidth bytes using 'X'.
func padSentinel(prefix string) string {
	if len(prefix) > sentinelWidth {
		return prefix[:sentinelWidth]
	}
	s := make([]byte, sentinelWidth)
	copy(s, prefix)
	for i := len(prefix); i < sentinelWidth; i++ {
		s[i] = 'X'
	}
	return string(s)
}

// padValue pads a value to exactly sentinelWidth bytes using null bytes.
// The Go runtime's string representation will read until the first null.
func padValue(value string) []byte {
	if len(value) > sentinelWidth {
		value = value[:sentinelWidth]
	}
	b := make([]byte, sentinelWidth)
	copy(b, value)
	// remaining bytes are already 0x00
	return b
}

// LdflagsForTemplate returns the ldflags string to build a template binary
// with sentinel values in all embedded config fields.
func LdflagsForTemplate(module string) string {
	if module == "" {
		return ""
	}
	agentPkg := module + "/internal/agent"
	return fmt.Sprintf(
		"-X '%s.embeddedServerAddr=%s' "+
			"-X '%s.embeddedPSKHex=%s' "+
			"-X '%s.embeddedProfile=%s' "+
			"-X '%s.embeddedMode=%s' "+
			"-X '%s.embeddedCaseNumber=%s' "+
			"-X '%s.embeddedExaminer=%s' "+
			"-X '%s.embeddedOrg=%s' "+
			"-X '%s.embeddedNotes=%s' "+
			"-X '%s.embeddedFormat=%s' "+
			"-X '%s.embeddedPhoneHome=%s'",
		agentPkg, Sentinels["server"],
		agentPkg, Sentinels["psk"],
		agentPkg, Sentinels["profile"],
		agentPkg, Sentinels["mode"],
		agentPkg, Sentinels["case"],
		agentPkg, Sentinels["examiner"],
		agentPkg, Sentinels["org"],
		agentPkg, Sentinels["notes"],
		agentPkg, Sentinels["format"],
		agentPkg, Sentinels["phone_home"],
	)
}

// PatchConfig maps sentinel field names to replacement values.
type PatchConfig struct {
	ServerAddr string
	PSKHex     string
	Profile    string
	Mode       string
	CaseNumber string
	Examiner   string
	Org        string
	Notes      string
	Format     string
	PhoneHome  string
}

// PatchBinary reads a template binary, replaces sentinel values with actual
// config values, and writes the result to outputPath.
// This allows generating agent binaries without the Go toolchain.
func PatchBinary(templatePath, outputPath string, cfg PatchConfig) error {
	data, err := os.ReadFile(templatePath)
	if err != nil {
		return fmt.Errorf("failed to read template binary: %w", err)
	}

	replacements := map[string]string{
		"server":     cfg.ServerAddr,
		"psk":        cfg.PSKHex,
		"profile":    cfg.Profile,
		"mode":       cfg.Mode,
		"case":       cfg.CaseNumber,
		"examiner":   cfg.Examiner,
		"org":        cfg.Org,
		"notes":      cfg.Notes,
		"format":     cfg.Format,
		"phone_home": cfg.PhoneHome,
	}

	for field, value := range replacements {
		sentinel, ok := Sentinels[field]
		if !ok {
			return fmt.Errorf("unknown sentinel field: %s", field)
		}

		if len(value) > sentinelWidth {
			return fmt.Errorf("%s is %d bytes; a template field holds at most %d", field, len(value), sentinelWidth)
		}
		sentinelBytes := []byte(sentinel)
		idx := bytes.Index(data, sentinelBytes)
		if idx < 0 {
			return fmt.Errorf("sentinel for %q not found in template binary (is this a valid template?)", field)
		}

		// Replace sentinel with null-padded value
		replacement := padValue(value)
		copy(data[idx:idx+sentinelWidth], replacement)
	}

	// SECURITY: Agent binaries contain PSK — restrict permissions.
	if err := os.WriteFile(outputPath, data, 0700); err != nil {
		return fmt.Errorf("failed to write patched binary: %w", err)
	}

	return nil
}
