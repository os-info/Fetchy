//go:build linux

package acquire

import (
	"fmt"
	"os"
)

// MemorySupported is true on Linux only (experimental /proc/kcore or /dev/mem).
func MemorySupported() bool { return true }

func errMemoryUnsupported() error {
	return fmt.Errorf("memory acquisition is not supported on this platform")
}

// AcquireMemory dumps physical memory to the output path.
// On Linux, reads from /proc/kcore (requires root and CONFIG_PROC_KCORE).
// Falls back to /dev/mem if kcore is unavailable.
func AcquireMemory(outputPath string) (*MemoryInfo, error) {
	// Try /proc/kcore first (full physical memory with ELF header)
	if _, err := os.Stat("/proc/kcore"); err == nil {
		info, err := AcquireMemoryFromPath("/proc/kcore", outputPath)
		if err == nil {
			return info, nil
		}
		// kcore may fail due to kernel config -- fall through
	}

	// Try /dev/mem (limited to first 1MB on most kernels)
	if _, err := os.Stat("/dev/mem"); err == nil {
		return AcquireMemoryFromPath("/dev/mem", outputPath)
	}

	return nil, fmt.Errorf("no accessible memory device found (/proc/kcore and /dev/mem unavailable); " +
		"kernel may need CONFIG_PROC_KCORE=y or CONFIG_DEVMEM=y")
}
