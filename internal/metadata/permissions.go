package metadata

import "os"

// Common permission constants
const (
	ModeReadOnly   os.FileMode = 0444
	ModeReadWrite  os.FileMode = 0644
	ModeExecutable os.FileMode = 0755
	ModeDirDefault os.FileMode = 0755
)

// NormalizeMode converts platform-specific mode to portable representation
// This strips special bits and keeps only standard permission bits
func NormalizeMode(mode os.FileMode) os.FileMode {
	// Keep only the permission bits (lower 9 bits)
	perm := mode.Perm()

	// Preserve directory bit
	if mode.IsDir() {
		perm |= os.ModeDir
	}

	return perm
}

// DenormalizeMode converts portable mode to platform-specific
// On Unix, this just returns the mode with appropriate defaults
// On Windows, this ensures read/write bits are set appropriately
func DenormalizeMode(mode os.FileMode, isDir bool) os.FileMode {
	perm := mode.Perm()

	// Ensure directories have execute bit if they have read bit
	if isDir {
		if perm&0400 != 0 {
			perm |= 0100 // user execute
		}
		if perm&0040 != 0 {
			perm |= 0010 // group execute
		}
		if perm&0004 != 0 {
			perm |= 0001 // other execute
		}
	}

	return perm
}

// MakeExecutable adds execute permission if file has read permission
func MakeExecutable(mode os.FileMode) os.FileMode {
	perm := mode.Perm()

	// Add execute bit for each read bit that's set
	if perm&0400 != 0 {
		perm |= 0100 // user execute
	}
	if perm&0040 != 0 {
		perm |= 0010 // group execute
	}
	if perm&0004 != 0 {
		perm |= 0001 // other execute
	}

	return perm
}
