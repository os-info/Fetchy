//go:build !linux

package acquire

import "fmt"

// MemorySupported is false off Linux. Windows needs a signed driver;
// macOS needs a kext. Both are out of scope.
func MemorySupported() bool { return false }

func errMemoryUnsupported() error {
	return fmt.Errorf("memory acquisition is not supported on this platform; " +
		"on Windows, a signed kernel driver is required; " +
		"on macOS, a kernel extension is required")
}

// AcquireMemory is a stub for platforms where userspace memory acquisition
// is not supported or requires additional tooling.
func AcquireMemory(outputPath string) (*MemoryInfo, error) {
	return nil, errMemoryUnsupported()
}
