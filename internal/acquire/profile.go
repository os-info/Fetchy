package acquire

import (
	"fmt"
	"path/filepath"
	"strings"
)

// SidecarPath names a companion file next to a primary output.
// SidecarPath("image.raw", ".triage.tar.gz") → "image.triage.tar.gz".
func SidecarPath(primary, extra string) string {
	ext := filepath.Ext(primary)
	base := strings.TrimSuffix(primary, ext)
	if extra != "" && extra[0] != '.' {
		extra = "." + extra
	}
	return base + extra
}

// ParseProfile accepts a CLI/agent profile name. Empty means full-disk.
func ParseProfile(s string) (Profile, error) {
	switch Profile(s) {
	case ProfileFullDisk, ProfileTriage, ProfileMemory, ProfileAll, ProfileRecover:
		return Profile(s), nil
	case "":
		return ProfileFullDisk, nil
	default:
		return "", fmt.Errorf("invalid profile %q (valid: full-disk, triage, memory, all)", s)
	}
}

// RequiresDisk is true when the profile images a physical disk.
func RequiresDisk(p Profile) bool {
	return p == ProfileFullDisk || p == ProfileAll || p == ProfileRecover
}

// ValidateAcquireArgs checks --disk and dest (--output or --to) for a profile.
func ValidateAcquireArgs(p Profile, disk, dest string) error {
	if dest == "" {
		return fmt.Errorf("either --to (remote) or --output (local) is required")
	}
	if RequiresDisk(p) && disk == "" {
		return fmt.Errorf("--disk is required for profile %s (use --list-disks to see available)", p)
	}
	return nil
}

// ProfileOKForOS rejects profiles that cannot run on the target OS.
// --profile all is allowed everywhere: memory is skipped off Linux.
func ProfileOKForOS(p Profile, goos string) error {
	if p == ProfileMemory && goos != "linux" {
		return fmt.Errorf("memory profile is Linux-only (experimental /proc/kcore); not supported on %s", goos)
	}
	return nil
}

// MemoryPhase says whether this profile should dump RAM.
// memory on an unsupported OS is an error. all skips memory there.
func MemoryPhase(p Profile) (run bool, err error) {
	switch p {
	case ProfileMemory:
		if !MemorySupported() {
			return false, errMemoryUnsupported()
		}
		return true, nil
	case ProfileAll:
		return MemorySupported(), nil
	default:
		return false, nil
	}
}
