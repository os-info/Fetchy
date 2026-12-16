package agent

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"time"

	"github.com/os-info/Fetchy/internal/acquire"
	"github.com/os-info/Fetchy/internal/diag"
	"github.com/os-info/Fetchy/internal/nosleep"
	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/recover/ntfs"
	"github.com/os-info/Fetchy/internal/sender"
)

// SECURITY: Sanitize CaseNumber to prevent path traversal in output filenames (C4 — CRITICAL).
var invalidCaseChars = regexp.MustCompile(`[^a-zA-Z0-9_\-]`)

func safeCaseNumber(cn string) string {
	safe := invalidCaseChars.ReplaceAllString(cn, "_")
	safe = filepath.Base(filepath.Clean(safe))
	if safe == "" || safe == "." || safe == ".." {
		safe = "unknown"
	}
	if len(safe) > 128 {
		safe = safe[:128]
	}
	return safe
}

// Runner executes the agent workflow
type Runner struct {
	config Config
	logger *log.Logger
}

// NewRunner creates a new agent runner
func NewRunner(cfg Config) *Runner {
	return &Runner{
		config: cfg,
		logger: log.New(os.Stderr, "[agent] ", log.LstdFlags),
	}
}

// frontHost is the configured collector front (hostname or host:port pin).
// Agent logs must never print a backend address; v1 candidates have no host.
func (r *Runner) frontHost() string {
	ep, err := pathfind.ParseEndpoint(r.config.ServerAddr)
	if err != nil {
		return r.config.ServerAddr
	}
	return ep.String()
}

func (r *Runner) senderConfig(psk []byte) sender.Config {
	caseTag := ""
	if r.config.CaseNumber != "" {
		caseTag = safeCaseNumber(r.config.CaseNumber)
	}
	return sender.Config{
		Address:     r.config.ServerAddr,
		PSK:         psk,
		KeyID:       r.config.KeyID,
		Slot:        r.config.Slot,
		Connections: r.config.Connections,
		PieceSize:   r.config.PieceSize,
		BlockSize:   r.config.BlockSize,
		Keepalive:   sender.DefaultKeepalive,
		Case:        caseTag,
		OnProgress: func(bytesSent, totalBytes int64, currentFile string) {
			if totalBytes > 0 {
				pct := float64(bytesSent) / float64(totalBytes) * 100
				r.logger.Printf("  %.1f%% (%d / %d bytes)", pct, bytesSent, totalBytes)
			}
		},
	}
}

// Run executes the agent workflow: pre-flight -> discover -> acquire -> transfer
func (r *Runner) Run(ctx context.Context) error {
	if err := r.config.Validate(); err != nil {
		return fmt.Errorf("invalid agent config: %w", err)
	}

	awake := nosleep.Start()
	defer awake.Release()

	r.logger.Printf("Fetchy Agent starting (mode=%s, profile=%s)", r.config.Mode, r.config.Profile)
	r.logger.Printf("Target server: %s", r.frontHost())
	r.logger.Printf("Platform: %s/%s", runtime.GOOS, runtime.GOARCH)

	startTime := time.Now()

	// Step 1: Pre-flight checks
	r.logger.Println("Running pre-flight checks...")
	if err := r.preflight(ctx); err != nil {
		r.phoneDiag("preflight_failed", err)
		return fmt.Errorf("pre-flight failed: %w", err)
	}

	// Step 2: Discover disks (triage and memory do not image a disk, so a
	// host where disk enumeration fails can still send them).
	var diskPath string
	if profileNeedsDisk(r.config.Profile) {
		r.logger.Println("Discovering disks...")
		var err error
		diskPath, err = r.discoverDisk(ctx)
		if err != nil {
			r.phoneDiag("disk_discovery_failed", err)
			return fmt.Errorf("disk discovery failed: %w", err)
		}
		r.logger.Printf("Selected disk: %s", diskPath)
	}

	// Step 3: Execute acquisition profile
	r.logger.Printf("Starting acquisition (profile=%s, format=%s)...", r.config.Profile, r.config.Format)
	if err := r.acquire(ctx, diskPath); err != nil {
		r.phoneDiag("acquisition_failed", err)
		return fmt.Errorf("acquisition failed: %w", err)
	}

	elapsed := time.Since(startTime)
	r.logger.Printf("Agent complete in %s", elapsed.Round(time.Second))
	return nil
}

func profileNeedsDisk(profile string) bool {
	switch acquire.Profile(profile) {
	case acquire.ProfileTriage, acquire.ProfileMemory:
		return false
	}
	return true
}

// preflight runs system checks (privilege, network, disk access)
func (r *Runner) preflight(ctx context.Context) error {
	cfg := diag.PreflightConfig{
		ServerAddr: r.config.ServerAddr,
	}

	results := diag.RunPreflight(cfg)

	// Log each check result
	for _, check := range results.Checks {
		switch check.Status {
		case diag.StatusPass:
			r.logger.Printf("  [PASS] %s: %s", check.Name, check.Message)
		case diag.StatusFail:
			r.logger.Printf("  [FAIL] %s: %s", check.Name, check.Message)
		case diag.StatusWarn:
			r.logger.Printf("  [WARN] %s: %s", check.Name, check.Message)
		case diag.StatusSkip:
			r.logger.Printf("  [SKIP] %s: %s", check.Name, check.Message)
		}
	}

	if !results.AllPassed() {
		return fmt.Errorf("%d pre-flight checks failed", results.FailCount())
	}
	return nil
}

// discoverDisk finds the primary disk to image
func (r *Runner) discoverDisk(ctx context.Context) (string, error) {
	disks, err := acquire.DiscoverDisks()
	if err != nil {
		return "", fmt.Errorf("disk discovery failed: %w", err)
	}

	if len(disks) == 0 {
		return "", fmt.Errorf("no disks found")
	}

	// Log all discovered disks
	for _, d := range disks {
		r.logger.Printf("  Found: %s (%s, %s, %d GB)",
			d.Path, d.Model, d.Serial, d.SizeBytes/1024/1024/1024)
	}

	switch r.config.Mode {
	case "interactive":
		return r.promptDiskSelection(disks)
	default: // auto, headless
		return r.selectPrimaryDisk(disks)
	}
}

// selectPrimaryDisk picks the largest non-removable disk.
func (r *Runner) selectPrimaryDisk(disks []acquire.DiskInfo) (string, error) {
	var best acquire.DiskInfo
	for _, d := range disks {
		if d.Removable {
			continue
		}
		if d.SizeBytes > best.SizeBytes {
			best = d
		}
	}
	if best.Path == "" {
		// Fall back to largest disk including removable
		for _, d := range disks {
			if d.SizeBytes > best.SizeBytes {
				best = d
			}
		}
	}
	if best.Path == "" {
		return "", fmt.Errorf("no suitable disk found")
	}
	return best.Path, nil
}

// promptDiskSelection shows an interactive TUI disk selector with
// arrow key navigation and confirmation prompt.
func (r *Runner) promptDiskSelection(disks []acquire.DiskInfo) (string, error) {
	return tuiSelectDisk(disks)
}

// acquire runs the configured acquisition profile
func (r *Runner) acquire(ctx context.Context, diskPath string) error {
	psk, err := r.config.PSK()
	if err != nil {
		return err
	}

	profile := acquire.Profile(r.config.Profile)
	caseInfo := acquire.CaseInfo{
		CaseNumber:   r.config.CaseNumber,
		Examiner:     r.config.Examiner,
		Organization: r.config.Org,
		Notes:        r.config.Notes,
	}

	// SECURITY: Sanitize case number for use in filenames (C4 — CRITICAL).
	caseSafe := safeCaseNumber(r.config.CaseNumber)

	switch profile {
	case acquire.ProfileAll:
		runMem, err := acquire.MemoryPhase(profile)
		if err != nil {
			return err
		}
		if runMem {
			r.logger.Println("Phase 1/3: Memory acquisition (Linux experimental)")
			memPath := "memory-" + caseSafe + ".raw"
			if info, err := acquire.AcquireMemory(memPath); err != nil {
				r.logger.Printf("Memory acquisition skipped: %v", err)
			} else {
				r.logger.Printf("Memory dump: %d bytes -> %s", info.BytesDumped, info.OutputPath)
				if err := r.sendFile(ctx, memPath, psk); err != nil {
					r.logger.Printf("WARNING: failed to send memory dump: %v", err)
				}
			}
		} else {
			r.logger.Println("Phase 1/3: Memory skipped (not supported on this OS)")
		}

		r.logger.Println("Phase 2/3: Triage artifact collection")
		triagePath := "triage-" + caseSafe + ".tar.gz"
		if result, err := acquire.CollectTriage(triagePath); err != nil {
			r.logger.Printf("Triage failed: %v", err)
		} else {
			r.logger.Printf("Triage: %d files collected, %d skipped", result.Collected, result.Skipped)
			if err := r.sendFile(ctx, triagePath, psk); err != nil {
				r.logger.Printf("WARNING: failed to send triage archive: %v", err)
			}
		}

		r.logger.Println("Phase 3/3: Full disk acquisition")
		return r.acquireDisk(ctx, diskPath, psk, caseInfo)

	case acquire.ProfileFullDisk:
		return r.acquireDisk(ctx, diskPath, psk, caseInfo)

	case acquire.ProfileTriage:
		triagePath := "triage-" + caseSafe + ".tar.gz"
		result, err := acquire.CollectTriage(triagePath)
		if err != nil {
			return err
		}
		r.logger.Printf("Triage complete: %d files (%d bytes)", result.Collected, result.TotalBytes)
		return r.sendFile(ctx, triagePath, psk)

	case acquire.ProfileMemory:
		if _, err := acquire.MemoryPhase(profile); err != nil {
			return err
		}
		memPath := "memory-" + caseSafe + ".raw"
		info, err := acquire.AcquireMemory(memPath)
		if err != nil {
			return err
		}
		r.logger.Printf("Memory dump: %d bytes -> %s", info.BytesDumped, info.OutputPath)
		return r.sendFile(ctx, memPath, psk)

	case acquire.ProfileRecover:
		return r.acquireRecover(ctx, diskPath, psk, caseSafe)

	default:
		return fmt.Errorf("unknown profile: %s", r.config.Profile)
	}
}

// sendFile transfers a local file to the configured server via the sender pipeline.
func (r *Runner) sendFile(ctx context.Context, filePath string, psk []byte) error {
	r.logger.Printf("Sending %s to %s...", filePath, r.frontHost())

	info, err := os.Stat(filePath)
	if err != nil {
		return fmt.Errorf("cannot stat file: %w", err)
	}

	s := sender.NewSender(r.senderConfig(psk))

	manifestID, err := s.Send(ctx, filePath)
	if err != nil {
		return fmt.Errorf("transfer failed: %w", err)
	}

	r.logger.Printf("Transfer complete: %s (%d bytes, manifest %s)", filePath, info.Size(), manifestID)
	return nil
}

func (r *Runner) acquireDisk(ctx context.Context, diskPath string, psk []byte, caseInfo acquire.CaseInfo) error {
	// Discover disk size
	disks, _ := acquire.DiscoverDisks()
	var diskSize int64
	for _, d := range disks {
		if d.Path == diskPath {
			diskSize = d.SizeBytes
			break
		}
	}

	diskReader, err := acquire.OpenDiskPath(diskPath, diskSize)
	if err != nil {
		return fmt.Errorf("failed to open disk: %w", err)
	}
	defer diskReader.Close()

	r.logger.Printf("Disk %s opened for acquisition (%d bytes)", diskPath, diskSize)
	r.logger.Printf("Streaming to %s...", r.frontHost())

	// Build a filename for the disk image
	caseSafe := safeCaseNumber(caseInfo.CaseNumber)
	imageName := fmt.Sprintf("disk-%s.raw", caseSafe)

	// Configure sender to stream to the receiver
	s := sender.NewSender(r.senderConfig(psk))

	if err := s.SendFromReader(ctx, diskReader, imageName, diskSize); err != nil {
		return fmt.Errorf("disk streaming failed: %w", err)
	}

	r.logger.Printf("Disk acquisition complete: %d bytes transferred", diskSize)
	return nil
}

// acquireRecover extracts MFT from NTFS volumes and streams them to the server.
// The examiner can then analyze the MFT offline to find deleted files and
// issue targeted sector reads or file recovery commands.
func (r *Runner) acquireRecover(ctx context.Context, diskPath string, psk []byte, caseSafe string) error {
	// Discover disk to find its partitions / volumes
	disks, err := acquire.DiscoverDisks()
	if err != nil {
		return fmt.Errorf("failed to discover disks: %w", err)
	}

	// Find the selected disk
	var disk acquire.DiskInfo
	for _, d := range disks {
		if d.Path == diskPath {
			disk = d
			break
		}
	}

	// Collect volume paths to extract MFT from
	var volumePaths []string

	if len(disk.Partitions) > 0 {
		// Use partition drive letters/mount points as volume paths
		for _, p := range disk.Partitions {
			// On Windows, we need \\.\C: style paths
			if p.DriveLetter != "" {
				vol := `\\.\` + p.DriveLetter
				volumePaths = append(volumePaths, vol)
			} else if p.MountPoint != "" && p.MountPoint != "/" {
				// On Linux/macOS, use the partition device directly
				// We'd need the actual /dev/ path for the partition
			}
		}
	}

	// If no partitions found, try the disk path directly (might be a volume path)
	if len(volumePaths) == 0 {
		volumePaths = append(volumePaths, diskPath)
	}

	r.logger.Printf("Recovery mode: extracting MFT from %d volume(s)", len(volumePaths))

	for _, volPath := range volumePaths {
		r.logger.Printf("Processing volume: %s", volPath)

		vol, err := os.OpenFile(volPath, os.O_RDONLY, 0)
		if err != nil {
			r.logger.Printf("  Skipping %s: %v", volPath, err)
			continue
		}

		// Try to parse as NTFS
		bs, err := ntfs.ParseBootSector(vol)
		if err != nil {
			vol.Close()
			r.logger.Printf("  %s is not NTFS: %v", volPath, err)
			continue
		}

		r.logger.Printf("  NTFS volume: cluster=%d bytes, MFT at cluster %d",
			bs.ClusterSize, bs.MFTClusterNumber)

		// Get MFT size
		mftSize, err := ntfs.MFTSize(io.ReadSeeker(vol), bs)
		if err != nil {
			vol.Close()
			r.logger.Printf("  Failed to determine MFT size: %v", err)
			continue
		}
		r.logger.Printf("  MFT size: %d bytes (%.1f MB)", mftSize, float64(mftSize)/1024/1024)

		// Extract to temp file
		tmpFile, err := os.CreateTemp("", "fetchy-mft-*.bin")
		if err != nil {
			vol.Close()
			return fmt.Errorf("failed to create temp file: %w", err)
		}
		tmpPath := tmpFile.Name()

		r.logger.Printf("  Extracting MFT...")
		written, err := ntfs.ExtractMFT(io.ReadSeeker(vol), bs, tmpFile)
		tmpFile.Close()
		vol.Close()

		if err != nil {
			os.Remove(tmpPath)
			r.logger.Printf("  MFT extraction failed: %v", err)
			continue
		}
		r.logger.Printf("  Extracted %d bytes", written)

		// Send the MFT file to the server
		if err := r.sendFile(ctx, tmpPath, psk); err != nil {
			os.Remove(tmpPath)
			r.logger.Printf("  WARNING: failed to send MFT: %v", err)
			continue
		}

		os.Remove(tmpPath)
		r.logger.Printf("  MFT from %s sent successfully", volPath)
	}

	// Also send triage artifacts (they're small and useful for context)
	r.logger.Println("Collecting triage artifacts for context...")
	triagePath := "triage-" + caseSafe + ".tar.gz"
	artifacts := acquire.GetTriageArtifacts()
	if result, err := acquire.CollectArtifacts(artifacts, triagePath); err != nil {
		r.logger.Printf("Triage collection failed: %v", err)
	} else {
		r.logger.Printf("Triage: %d files collected", result.Collected)
		if err := r.sendFile(ctx, triagePath, psk); err != nil {
			r.logger.Printf("WARNING: failed to send triage: %v", err)
		}
	}

	r.logger.Println("Recovery profile complete. Analyze MFT with:")
	r.logger.Println("  fetchy recover --scan-deleted --mft-file <mft.bin> --extensions .pst,.ost")
	return nil
}

// phoneDiag sends a diagnostic report if phone-home is configured
func (r *Runner) phoneDiag(stage string, origErr error) {
	if r.config.PhoneHome == "" {
		return
	}
	report := &diag.DiagReport{
		Stage: stage,
		Error: origErr.Error(),
	}
	if r.config.PhoneHomeIncludeCase {
		report.CaseNum = r.config.CaseNumber
	}
	// SECURITY: Use PSK as signing key for HMAC authentication (H5 — HIGH).
	psk, _ := r.config.PSK()
	opts := diag.Options{IncludeCase: r.config.PhoneHomeIncludeCase}
	if err := diag.SendDiagReportWithOptions(r.config.PhoneHome, report, nil, psk, opts); err != nil {
		r.logger.Printf("Phone-home failed: %v", err)
	}
}

// isPrivileged is defined in platform-specific files:
// - privilege_unix.go (linux, darwin)
// - privilege_windows.go
