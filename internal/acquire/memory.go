package acquire

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// MemoryInfo describes a memory dump result
type MemoryInfo struct {
	BytesDumped int64  `json:"bytes_dumped"`
	SourcePath  string `json:"source_path"`
	OutputPath  string `json:"output_path"`
	Error       string `json:"error,omitempty"`
}

// skipDeviceValidation is set to true in tests to allow fake device paths.
var skipDeviceValidation = false

// AcquireMemoryFromPath dumps memory from a given device path to output.
// Used internally and for testing with fake devices.
// SECURITY: Validates devicePath is under /dev/ and creates output with 0600 (C3, H7).
func AcquireMemoryFromPath(devicePath, outputPath string) (*MemoryInfo, error) {
	// SECURITY: Validate device path is under /dev/ to prevent arbitrary file reads (C3 — CRITICAL).
	if !skipDeviceValidation {
		absPath, err := filepath.Abs(devicePath)
		if err != nil {
			return nil, fmt.Errorf("invalid device path: %w", err)
		}
		if !strings.HasPrefix(absPath, "/dev/") {
			return nil, fmt.Errorf("memory device path must be under /dev/, got: %s", absPath)
		}
	}

	src, err := os.Open(devicePath)
	if err != nil {
		return nil, fmt.Errorf("failed to open memory device %s: %w", devicePath, err)
	}
	defer src.Close()

	// SECURITY: Memory dumps are sensitive — 0600 permissions (H7 — HIGH).
	dst, err := os.OpenFile(outputPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed to create output %s: %w", outputPath, err)
	}
	defer dst.Close()

	n, err := io.Copy(dst, src)
	if err != nil {
		return &MemoryInfo{
			BytesDumped: n,
			SourcePath:  devicePath,
			OutputPath:  outputPath,
			Error:       err.Error(),
		}, fmt.Errorf("memory dump incomplete: %w", err)
	}

	return &MemoryInfo{
		BytesDumped: n,
		SourcePath:  devicePath,
		OutputPath:  outputPath,
	}, nil
}
