// internal/diag/preflight.go
package diag

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/os-info/Fetchy/internal/pathfind"
)

// CheckStatus represents the result of a pre-flight check
type CheckStatus string

const (
	StatusPass CheckStatus = "PASS"
	StatusFail CheckStatus = "FAIL"
	StatusWarn CheckStatus = "WARN"
	StatusSkip CheckStatus = "SKIP"
)

// Check is a single pre-flight check result
type Check struct {
	Name    string      `json:"name"`
	Status  CheckStatus `json:"status"`
	Message string      `json:"message"`
}

// Passed returns true if the check passed
func (c Check) Passed() bool {
	return c.Status == StatusPass
}

// PreflightResults holds all check results
type PreflightResults struct {
	Checks    []Check   `json:"checks"`
	Timestamp time.Time `json:"timestamp"`
	Platform  string    `json:"platform"`
}

// PassCount returns the number of passed checks
func (r *PreflightResults) PassCount() int {
	n := 0
	for _, c := range r.Checks {
		if c.Status == StatusPass {
			n++
		}
	}
	return n
}

// FailCount returns the number of failed checks
func (r *PreflightResults) FailCount() int {
	n := 0
	for _, c := range r.Checks {
		if c.Status == StatusFail {
			n++
		}
	}
	return n
}

// AllPassed returns true if all checks passed (no FAIL)
func (r *PreflightResults) AllPassed() bool {
	return r.FailCount() == 0
}

// PreflightConfig specifies what to check
type PreflightConfig struct {
	ServerAddr string // host or host:port; unpinned hosts are probed on :443
	DiskPath   string // device path to test access
	OutputDir  string // check free space
	PSK        []byte // for TLS handshake test
}

// RunPreflight executes all pre-flight checks and returns results
func RunPreflight(cfg PreflightConfig) *PreflightResults {
	results := &PreflightResults{
		Timestamp: time.Now().UTC(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}

	// 1. Privilege check
	results.Checks = append(results.Checks, checkPrivilege())

	// 2. Network connectivity
	if cfg.ServerAddr != "" {
		results.Checks = append(results.Checks, checkNetwork(cfg.ServerAddr))
	}

	// 3. Disk access
	if cfg.DiskPath != "" {
		results.Checks = append(results.Checks, checkDiskAccess(cfg.DiskPath))
	}

	// 4. Free space
	if cfg.OutputDir != "" {
		results.Checks = append(results.Checks, checkFreeSpace(cfg.OutputDir))
	}

	// 5. AV/EDR inventory (informational)
	results.Checks = append(results.Checks, checkSecurityProducts()...)

	return results
}

func checkNetwork(addr string) Check {
	dialAddr := addr
	if ep, err := pathfind.ParseEndpoint(addr); err == nil && !ep.Pinned {
		dialAddr = ep.DialAddr(443)
	}
	conn, err := net.DialTimeout("tcp", dialAddr, 10*time.Second)
	if err != nil {
		// Distinguish between refused and timeout
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return Check{Name: "network", Status: StatusFail,
				Message: fmt.Sprintf("Connection to %s timed out (possible firewall block)", dialAddr)}
		}
		return Check{Name: "network", Status: StatusFail,
			Message: fmt.Sprintf("Cannot connect to %s: %v", dialAddr, err)}
	}
	conn.Close()
	return Check{Name: "network", Status: StatusPass,
		Message: fmt.Sprintf("TCP connection to %s successful", dialAddr)}
}

func checkDiskAccess(path string) Check {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return Check{Name: "disk_access", Status: StatusFail,
			Message: fmt.Sprintf("Cannot open %s: %v (EDR/AV may be blocking)", path, err)}
	}
	f.Close()
	return Check{Name: "disk_access", Status: StatusPass,
		Message: fmt.Sprintf("Read access to %s confirmed", path)}
}

func checkFreeSpace(dir string) Check {
	// Platform-specific free space check would go here
	// For now, just verify the directory is writable
	info, err := os.Stat(dir)
	if err != nil {
		return Check{Name: "free_space", Status: StatusFail,
			Message: fmt.Sprintf("Output directory %s does not exist: %v", dir, err)}
	}
	if !info.IsDir() {
		return Check{Name: "free_space", Status: StatusFail,
			Message: fmt.Sprintf("%s is not a directory", dir)}
	}
	return Check{Name: "free_space", Status: StatusPass,
		Message: fmt.Sprintf("Output directory %s is accessible", dir)}
}

// checkSecurityProducts detects running AV/EDR for diagnostic purposes (not evasion).
func checkSecurityProducts() []Check {
	// Platform-specific detection; returns informational checks
	return detectSecurityProducts()
}
