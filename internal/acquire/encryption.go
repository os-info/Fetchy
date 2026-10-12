package acquire

// DetectEncryption checks for volume encryption on the given disk.
// Returns a human-readable status string.
// Platform-specific implementations detect BitLocker, FileVault, LUKS.
