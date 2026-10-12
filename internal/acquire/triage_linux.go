//go:build linux

package acquire

import (
	"os"
	"path/filepath"
)

// GetTriageArtifacts returns the list of forensic artifacts to collect on Linux.
func GetTriageArtifacts() []TriageArtifact {
	var artifacts []TriageArtifact

	// System identity
	for _, path := range []string{
		"/etc/passwd",
		"/etc/shadow",
		"/etc/group",
		"/etc/sudoers",
		"/etc/hostname",
		"/etc/os-release",
		"/etc/fstab",
	} {
		artifacts = append(artifacts, TriageArtifact{
			Name:       "system",
			SourcePath: path,
			Category:   "system",
		})
	}

	// Auth logs
	for _, path := range []string{
		"/var/log/auth.log",
		"/var/log/secure",
		"/var/log/syslog",
		"/var/log/messages",
		"/var/log/kern.log",
		"/var/log/faillog",
		"/var/log/lastlog",
		"/var/log/wtmp",
		"/var/log/btmp",
	} {
		artifacts = append(artifacts, TriageArtifact{
			Name:       "logs",
			SourcePath: path,
			Category:   "logs",
		})
	}

	// Cron
	artifacts = append(artifacts, TriageArtifact{
		Name:       "cron",
		SourcePath: "/etc/crontab",
		Category:   "persistence",
	})
	artifacts = append(artifacts, TriageArtifact{
		Name:       "cron-spool",
		SourcePath: "/var/spool/cron",
		Category:   "persistence",
	})

	// SSH (all users)
	homeDir := "/home"
	entries, _ := os.ReadDir(homeDir)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		sshDir := filepath.Join(homeDir, entry.Name(), ".ssh")
		artifacts = append(artifacts, TriageArtifact{
			Name:       "ssh-" + entry.Name(),
			SourcePath: sshDir,
			Category:   "network",
		})
	}
	// Root SSH
	artifacts = append(artifacts, TriageArtifact{
		Name:       "ssh-root",
		SourcePath: "/root/.ssh",
		Category:   "network",
	})

	// Shell history (all users)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		userHome := filepath.Join(homeDir, entry.Name())
		for _, histFile := range []string{".bash_history", ".zsh_history", ".sh_history"} {
			artifacts = append(artifacts, TriageArtifact{
				Name:       "history-" + entry.Name(),
				SourcePath: filepath.Join(userHome, histFile),
				Category:   "execution",
			})
		}
	}
	// Root shell history
	for _, histFile := range []string{".bash_history", ".zsh_history", ".sh_history"} {
		artifacts = append(artifacts, TriageArtifact{
			Name:       "history-root",
			SourcePath: filepath.Join("/root", histFile),
			Category:   "execution",
		})
	}

	// Systemd services
	for _, dir := range []string{
		"/etc/systemd/system",
		"/lib/systemd/system",
	} {
		artifacts = append(artifacts, TriageArtifact{
			Name:       "systemd",
			SourcePath: dir,
			Category:   "persistence",
		})
	}

	// Network config
	for _, path := range []string{
		"/etc/hosts",
		"/etc/resolv.conf",
		"/etc/network/interfaces",
	} {
		artifacts = append(artifacts, TriageArtifact{
			Name:       "network",
			SourcePath: path,
			Category:   "network",
		})
	}

	return artifacts
}
