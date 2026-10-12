package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

const stateDir = ".fetchy-state"

// Persistence errors
var (
	ErrStateNotFound = errors.New("state: state file not found")
	ErrInvalidState  = errors.New("state: invalid state file")
)

// StateFile manages persisting transfer state to disk for resume support
type StateFile struct {
	path string
}

// SECURITY: Validates manifest IDs to prevent path traversal (C4 — CRITICAL).
// Only allows alphanumeric characters, hyphens, and underscores.
var validManifestID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_\-]{0,254}$`)

// NewStateFile creates a state file manager.
// State file path is typically: <output_dir>/.fetchy-state/<manifest_id>.json
// Returns an error if manifestID contains path traversal characters.
func NewStateFile(outputDir, manifestID string) (*StateFile, error) {
	if !validManifestID.MatchString(manifestID) {
		return nil, fmt.Errorf("invalid manifest ID: %q (must be alphanumeric/dash/underscore, 1-255 chars)", manifestID)
	}
	return &StateFile{
		path: filepath.Join(outputDir, stateDir, manifestID+".json"),
	}, nil
}

// Path returns the full path to the state file
func (sf *StateFile) Path() string {
	return sf.path
}

// Save writes the current state to disk
func (sf *StateFile) Save(state *TransferState) error {
	state.mu.RLock()
	defer state.mu.RUnlock()

	// Ensure directory exists
	dir := filepath.Dir(sf.path)
	// SECURITY: State directory should be owner-only (M15 — MEDIUM).
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	// Marshal state to JSON
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}

	// SECURITY: Write to unpredictable temp file, then rename for atomicity (L7 — LOW).
	tmpFile, err := os.CreateTemp(dir, ".fetchy-state-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	// SECURITY: Don't ignore chmod errors (M16 — MEDIUM).
	if err := tmpFile.Chmod(0600); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("failed to set state file permissions: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return err
	}
	tmpFile.Close()

	return os.Rename(tmpPath, sf.path)
}

// Load reads state from disk (returns nil, ErrStateNotFound if no state file exists).
// NOTE: Resume state trusts chunk completion records without re-verifying hashes.
// This is acceptable because: (1) state files are local and 0600-permissioned,
// (2) full re-verification of multi-TB images on resume is impractical,
// (3) final transfer verification occurs in finalizeTransfer.
func (sf *StateFile) Load() (*TransferState, error) {
	data, err := os.ReadFile(sf.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrStateNotFound
		}
		return nil, err
	}

	var state TransferState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, ErrInvalidState
	}

	return &state, nil
}

// Delete removes the state file (call after successful transfer)
func (sf *StateFile) Delete() error {
	err := os.Remove(sf.path)
	if err != nil && os.IsNotExist(err) {
		return nil // Not an error if file doesn't exist
	}
	return err
}

// Exists checks if a state file exists
func (sf *StateFile) Exists() bool {
	_, err := os.Stat(sf.path)
	return err == nil
}
