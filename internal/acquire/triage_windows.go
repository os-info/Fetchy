//go:build windows

package acquire

import (
	"os"
	"path/filepath"
)

// GetTriageArtifacts returns the list of forensic artifacts to collect on Windows.
func GetTriageArtifacts() []TriageArtifact {
	systemRoot := os.Getenv("SystemRoot")
	// SECURITY: Validate env vars look like real Windows paths (L9 — LOW).
	if systemRoot == "" || !filepath.IsAbs(systemRoot) {
		systemRoot = `C:\Windows`
	}
	systemDrive := os.Getenv("SystemDrive")
	if systemDrive == "" || len(systemDrive) != 2 || systemDrive[1] != ':' {
		systemDrive = `C:`
	}

	var artifacts []TriageArtifact

	// Registry hives
	regPath := filepath.Join(systemRoot, "System32", "config")
	for _, hive := range []string{"SAM", "SYSTEM", "SOFTWARE", "SECURITY", "DEFAULT"} {
		artifacts = append(artifacts, TriageArtifact{
			Name:       "registry",
			SourcePath: filepath.Join(regPath, hive),
			Category:   "registry",
		})
	}

	// User registry hives (all user profiles)
	usersDir := filepath.Join(systemDrive, "Users")
	entries, _ := os.ReadDir(usersDir)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		userDir := filepath.Join(usersDir, entry.Name())
		artifacts = append(artifacts, TriageArtifact{
			Name:       "registry-user-" + entry.Name(),
			SourcePath: filepath.Join(userDir, "NTUSER.DAT"),
			Category:   "registry",
		})
		artifacts = append(artifacts, TriageArtifact{
			Name:       "registry-user-" + entry.Name(),
			SourcePath: filepath.Join(userDir, "AppData", "Local", "Microsoft", "Windows", "UsrClass.dat"),
			Category:   "registry",
		})
	}

	// Event logs
	artifacts = append(artifacts, TriageArtifact{
		Name:       "eventlogs",
		SourcePath: filepath.Join(systemRoot, "System32", "winevt", "Logs", "*.evtx"),
		Category:   "logs",
		IsGlob:     true,
	})

	// Prefetch
	artifacts = append(artifacts, TriageArtifact{
		Name:       "prefetch",
		SourcePath: filepath.Join(systemRoot, "Prefetch", "*.pf"),
		Category:   "execution",
		IsGlob:     true,
	})

	// Amcache
	artifacts = append(artifacts, TriageArtifact{
		Name:       "amcache",
		SourcePath: filepath.Join(systemRoot, "appcompat", "Programs", "Amcache.hve"),
		Category:   "execution",
	})

	// SRUM
	artifacts = append(artifacts, TriageArtifact{
		Name:       "srum",
		SourcePath: filepath.Join(systemRoot, "System32", "sru", "SRUDB.dat"),
		Category:   "execution",
	})

	// Scheduled tasks
	artifacts = append(artifacts, TriageArtifact{
		Name:       "scheduled-tasks",
		SourcePath: filepath.Join(systemRoot, "System32", "Tasks"),
		Category:   "persistence",
	})

	// PowerShell history (all users)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		psHistPath := filepath.Join(usersDir, entry.Name(),
			"AppData", "Roaming", "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt")
		artifacts = append(artifacts, TriageArtifact{
			Name:       "powershell-history-" + entry.Name(),
			SourcePath: psHistPath,
			Category:   "execution",
		})
	}

	// Recent files (LNK files)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		artifacts = append(artifacts, TriageArtifact{
			Name:       "recent-" + entry.Name(),
			SourcePath: filepath.Join(usersDir, entry.Name(), "AppData", "Roaming", "Microsoft", "Windows", "Recent", "*.lnk"),
			Category:   "activity",
			IsGlob:     true,
		})
	}

	return artifacts
}
