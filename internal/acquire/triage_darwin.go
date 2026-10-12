//go:build darwin

package acquire

import (
	"os"
	"path/filepath"
)

// GetTriageArtifacts returns the list of forensic artifacts to collect on macOS.
func GetTriageArtifacts() []TriageArtifact {
	var artifacts []TriageArtifact

	// System identity
	for _, path := range []string{
		"/etc/passwd",
		"/etc/group",
		"/etc/hosts",
		"/etc/resolv.conf",
	} {
		artifacts = append(artifacts, TriageArtifact{
			Name:       "system",
			SourcePath: path,
			Category:   "system",
		})
	}

	// System logs
	artifacts = append(artifacts, TriageArtifact{
		Name:       "system-log",
		SourcePath: "/var/log/system.log",
		Category:   "logs",
	})
	artifacts = append(artifacts, TriageArtifact{
		Name:       "install-log",
		SourcePath: "/var/log/install.log",
		Category:   "logs",
	})

	// LaunchAgents / LaunchDaemons (persistence)
	for _, dir := range []string{
		"/Library/LaunchAgents",
		"/Library/LaunchDaemons",
		"/System/Library/LaunchAgents",
		"/System/Library/LaunchDaemons",
	} {
		artifacts = append(artifacts, TriageArtifact{
			Name:       "launch-" + filepath.Base(dir),
			SourcePath: dir,
			Category:   "persistence",
		})
	}

	// User LaunchAgents and shell history
	homeDir := "/Users"
	entries, _ := os.ReadDir(homeDir)
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == "Shared" {
			continue
		}
		userHome := filepath.Join(homeDir, entry.Name())

		// User LaunchAgents
		artifacts = append(artifacts, TriageArtifact{
			Name:       "launch-user-" + entry.Name(),
			SourcePath: filepath.Join(userHome, "Library", "LaunchAgents"),
			Category:   "persistence",
		})

		// Shell history
		for _, histFile := range []string{".bash_history", ".zsh_history", ".sh_history"} {
			artifacts = append(artifacts, TriageArtifact{
				Name:       "history-" + entry.Name(),
				SourcePath: filepath.Join(userHome, histFile),
				Category:   "execution",
			})
		}

		// SSH
		artifacts = append(artifacts, TriageArtifact{
			Name:       "ssh-" + entry.Name(),
			SourcePath: filepath.Join(userHome, ".ssh"),
			Category:   "network",
		})
	}

	// TCC database (privacy permissions)
	artifacts = append(artifacts, TriageArtifact{
		Name:       "tcc",
		SourcePath: "/Library/Application Support/com.apple.TCC/TCC.db",
		Category:   "security",
	})

	// Quarantine events database
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == "Shared" {
			continue
		}
		artifacts = append(artifacts, TriageArtifact{
			Name: "quarantine-" + entry.Name(),
			SourcePath: filepath.Join(homeDir, entry.Name(), "Library",
				"Preferences", "com.apple.LaunchServices.QuarantineEventsV2"),
			Category: "security",
		})
	}

	return artifacts
}
