package agent

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/os-info/Fetchy/internal/pathfind"
)

// These variables are injected at build time via -ldflags for generated agents.
// When empty, Fetchy runs in normal CLI mode.
var (
	embeddedServerAddr           = ""
	embeddedPSKHex               = ""
	embeddedProfile              = ""
	embeddedMode                 = ""
	embeddedCaseNumber           = ""
	embeddedExaminer             = ""
	embeddedOrg                  = ""
	embeddedNotes                = ""
	embeddedFormat               = ""
	embeddedPhoneHome            = ""
	embeddedPhoneHomeIncludeCase = ""
	embeddedConnections          = ""
	embeddedPieceSize            = ""
	embeddedBlockSize            = ""
	embeddedKeyID                = ""
	embeddedSlot                 = ""
)

// Config holds agent configuration
type Config struct {
	ServerAddr           string `json:"server_addr"`
	PSKHex               string `json:"psk_hex"`
	Profile              string `json:"profile"` // full-disk, triage, memory, all
	Mode                 string `json:"mode"`    // auto, interactive, headless
	CaseNumber           string `json:"case_number,omitempty"`
	Examiner             string `json:"examiner,omitempty"`
	Org                  string `json:"org,omitempty"`
	Notes                string `json:"notes,omitempty"`
	Format               string `json:"format,omitempty"`     // raw, split, e01
	PhoneHome            string `json:"phone_home,omitempty"` // HTTPS endpoint for diagnostics
	PhoneHomeIncludeCase bool   `json:"phone_home_include_case,omitempty"`
	Connections          int    `json:"connections,omitempty"`
	PieceSize            int64  `json:"piece_size,omitempty"` // bytes
	BlockSize            int64  `json:"block_size,omitempty"` // bytes
	KeyID                string `json:"key_id,omitempty"`
	Slot                 string `json:"slot,omitempty"`
}

func parseEmbeddedInt(s string) int {
	if s == "" {
		return 0
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

func untilNUL(s string) string {
	if i := strings.IndexByte(s, 0); i >= 0 {
		return s[:i]
	}
	return s
}

// GetEmbeddedConfig returns the config injected at build time.
func GetEmbeddedConfig() Config {
	// A --patch'ed template keeps each field at sentinelWidth bytes with NUL
	// padding; Go strings carry their length, so trim at the first NUL.
	cfg := Config{
		ServerAddr:           untilNUL(embeddedServerAddr),
		PSKHex:               untilNUL(embeddedPSKHex),
		Profile:              untilNUL(embeddedProfile),
		Mode:                 untilNUL(embeddedMode),
		CaseNumber:           untilNUL(embeddedCaseNumber),
		Examiner:             untilNUL(embeddedExaminer),
		Org:                  untilNUL(embeddedOrg),
		Notes:                untilNUL(embeddedNotes),
		Format:               untilNUL(embeddedFormat),
		PhoneHome:            untilNUL(embeddedPhoneHome),
		PhoneHomeIncludeCase: embeddedPhoneHomeIncludeCase == "1",
		KeyID:                embeddedKeyID,
		Slot:                 embeddedSlot,
	}
	cfg.Connections = parseEmbeddedInt(embeddedConnections)
	if n := parseEmbeddedInt(embeddedPieceSize); n > 0 {
		cfg.PieceSize = int64(n) << 20
	}
	if n := parseEmbeddedInt(embeddedBlockSize); n > 0 {
		cfg.BlockSize = int64(n) << 10
	}
	return cfg
}

// IsEmbedded returns true if this binary has embedded agent config.
func (c Config) IsEmbedded() bool {
	return c.ServerAddr != ""
}

// PSK returns the decoded pre-shared key bytes.
func (c Config) PSK() ([]byte, error) {
	if c.PSKHex == "" {
		return nil, fmt.Errorf("no PSK configured")
	}
	psk, err := hex.DecodeString(c.PSKHex)
	if err != nil {
		return nil, err
	}
	if len(psk) < 16 {
		return nil, fmt.Errorf("PSK too short (minimum 16 bytes)")
	}
	return psk, nil
}

// Validate checks that all required fields are present and valid.
func (c Config) Validate() error {
	if c.ServerAddr == "" {
		return fmt.Errorf("server address is required")
	}
	if _, err := pathfind.ParseEndpoint(c.ServerAddr); err != nil {
		return fmt.Errorf("invalid server address: %w", err)
	}
	if c.PSKHex == "" {
		return fmt.Errorf("PSK is required")
	}
	if _, err := hex.DecodeString(c.PSKHex); err != nil {
		return fmt.Errorf("invalid PSK hex: %w", err)
	}

	switch c.Profile {
	case "full-disk", "triage", "memory", "all", "recover":
		// valid
	case "":
		return fmt.Errorf("profile is required")
	default:
		return fmt.Errorf("invalid profile: %s (valid: full-disk, triage, memory, all, recover)", c.Profile)
	}

	switch c.Mode {
	case "auto", "interactive", "headless":
		// valid
	case "":
		return fmt.Errorf("mode is required")
	default:
		return fmt.Errorf("invalid mode: %s (valid: auto, interactive, headless)", c.Mode)
	}

	return nil
}
