package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/os-info/Fetchy/internal/acquire"
	"github.com/os-info/Fetchy/internal/formats"
	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/sender"
	"github.com/spf13/cobra"
)

var acquireCmd = &cobra.Command{
	Use:     "acquire",
	Short:   acquireShort,
	Long:    acquireLong,
	Example: acquireExample,
	RunE:    runAcquire,
}

func init() {
	acquireCmd.Flags().String("disk", "", "Device to image (must appear in --list-disks); required for full-disk and all")
	acquireCmd.Flags().String("to", "", "Stream to this receiver (host or host:port); exclusive with --output")
	acquireCmd.Flags().String("output", "", "Local path; exclusive with --to")
	acquireCmd.Flags().String("format", "raw", "Local full-disk format only: raw, split, e01, aff4")
	acquireCmd.Flags().StringP("key", "k", "", "PSK on the command line (visible in ps; prefer --key-file)")
	acquireCmd.Flags().String("key-file", "", "Read PSK from file (required with --to)")
	acquireCmd.Flags().String("key-id", "", "SNI tenant id (default: basename of --key-file)")
	acquireCmd.Flags().String("slot", "", "Relay collector slot (ALPN fetchy-relay.<slot>)")
	acquireCmd.Flags().String("profile", "full-disk", "full-disk, triage, memory (Linux), or all")
	acquireCmd.Flags().String("case", "", "Case tag on the report and, if remote, the manifest")
	acquireCmd.Flags().String("examiner", "", "Examiner name (report metadata)")
	acquireCmd.Flags().String("org", "", "Organization (report metadata)")
	acquireCmd.Flags().String("notes", "", "Free-text notes (report metadata)")
	acquireCmd.Flags().Bool("list-disks", false, "Print discovered disks and exit")
	registerTransferFlags(acquireCmd)

	RootCmd.AddCommand(acquireCmd)
}

func runAcquire(cmd *cobra.Command, args []string) error {
	listDisks, _ := cmd.Flags().GetBool("list-disks")
	if listDisks {
		return listAvailableDisks()
	}
	defer holdIdleSleep(cmd)()

	profileStr, _ := cmd.Flags().GetString("profile")
	profile, err := acquire.ParseProfile(profileStr)
	if err != nil {
		return err
	}
	if err := acquire.ProfileOKForOS(profile, runtime.GOOS); err != nil {
		return err
	}

	diskPath, _ := cmd.Flags().GetString("disk")
	remoteTo, _ := cmd.Flags().GetString("to")
	localOutput, _ := cmd.Flags().GetString("output")
	dest := localOutput
	if dest == "" {
		dest = remoteTo
	}
	if err := acquire.ValidateAcquireArgs(profile, diskPath, dest); err != nil {
		return err
	}

	caseTag, err := manifest.ParseCase(flagString(cmd, "case"))
	if err != nil {
		return fmt.Errorf("invalid --case: %w", err)
	}
	caseInfo := acquire.CaseInfo{
		CaseNumber:   caseTag,
		Examiner:     flagString(cmd, "examiner"),
		Organization: flagString(cmd, "org"),
		Notes:        flagString(cmd, "notes"),
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		fmt.Fprint(os.Stderr, i18n.T(i18n.KInterruptAcquire))
		fmt.Fprintln(os.Stderr)
		cancel()
	}()

	switch profile {
	case acquire.ProfileTriage:
		return runTriageAcquire(ctx, cmd, localOutput, remoteTo, caseInfo, false)
	case acquire.ProfileMemory:
		return runMemoryAcquire(ctx, cmd, localOutput, remoteTo, caseInfo, false)
	case acquire.ProfileAll:
		if run, err := acquire.MemoryPhase(profile); err != nil {
			return err
		} else if run {
			if err := runMemoryAcquire(ctx, cmd, localOutput, remoteTo, caseInfo, true); err != nil {
				fmt.Fprint(os.Stderr, i18n.T(i18n.KMemorySkipped, err))
			}
		} else {
			fmt.Fprintln(os.Stderr, i18n.T(i18n.KSkipMemory))
		}
		if err := runTriageAcquire(ctx, cmd, localOutput, remoteTo, caseInfo, true); err != nil {
			return err
		}
		return runFullDiskAcquire(ctx, cmd, diskPath, localOutput, remoteTo, caseInfo)
	default:
		return runFullDiskAcquire(ctx, cmd, diskPath, localOutput, remoteTo, caseInfo)
	}
}

func flagString(cmd *cobra.Command, name string) string {
	v, _ := cmd.Flags().GetString(name)
	return v
}

func caseFileTag(caseInfo acquire.CaseInfo) string {
	if caseInfo.CaseNumber == "" {
		return "uncased"
	}
	return caseInfo.CaseNumber
}

func runTriageAcquire(ctx context.Context, cmd *cobra.Command, localOutput, remoteTo string, caseInfo acquire.CaseInfo, sidecar bool) error {
	path := localOutput
	cleanup := func() {}
	if remoteTo != "" {
		dir, err := os.MkdirTemp("", "fetchy-triage-")
		if err != nil {
			return err
		}
		cleanup = func() { os.RemoveAll(dir) }
		path = filepath.Join(dir, "triage-"+caseFileTag(caseInfo)+".tar.gz")
	} else if sidecar {
		path = acquire.SidecarPath(localOutput, ".triage.tar.gz")
	}
	defer cleanup()

	fmt.Fprintln(os.Stderr, i18n.T(i18n.KTriageCollect))
	result, err := acquire.CollectTriage(path)
	if err != nil {
		return fmt.Errorf("triage: %w", err)
	}
	fmt.Fprint(os.Stderr, i18n.T(i18n.KTriageResult,
		result.Collected, result.TotalBytes, result.Skipped, path))
	if remoteTo != "" {
		return sendAcquiredFile(ctx, cmd, remoteTo, path, caseInfo)
	}
	return nil
}

func runMemoryAcquire(ctx context.Context, cmd *cobra.Command, localOutput, remoteTo string, caseInfo acquire.CaseInfo, sidecar bool) error {
	path := localOutput
	cleanup := func() {}
	if remoteTo != "" {
		dir, err := os.MkdirTemp("", "fetchy-memory-")
		if err != nil {
			return err
		}
		cleanup = func() { os.RemoveAll(dir) }
		path = filepath.Join(dir, "memory-"+caseFileTag(caseInfo)+".raw")
	} else if sidecar {
		path = acquire.SidecarPath(localOutput, ".memory.raw")
	}
	defer cleanup()

	fmt.Fprintln(os.Stderr, i18n.T(i18n.KDumpMemory))
	info, err := acquire.AcquireMemory(path)
	if err != nil {
		return err
	}
	fmt.Fprint(os.Stderr, i18n.T(i18n.KMemoryResult, info.BytesDumped, path))
	if remoteTo != "" {
		return sendAcquiredFile(ctx, cmd, remoteTo, path, caseInfo)
	}
	return nil
}

func sendAcquiredFile(ctx context.Context, cmd *cobra.Command, remoteTo, path string, caseInfo acquire.CaseInfo) error {
	s, psk, err := newAcquireSender(cmd, remoteTo, caseInfo)
	if err != nil {
		return err
	}
	defer zeroPSK(psk)
	if _, err := s.Send(ctx, path); err != nil {
		return fmt.Errorf("send %s: %w", filepath.Base(path), err)
	}
	return nil
}

func zeroPSK(psk []byte) {
	for i := range psk {
		psk[i] = 0
	}
}

func newAcquireSender(cmd *cobra.Command, remoteTo string, caseInfo acquire.CaseInfo) (*sender.Sender, []byte, error) {
	key, _ := cmd.Flags().GetString("key")
	keyFile, _ := cmd.Flags().GetString("key-file")
	psk, err := loadPSK(key, keyFile)
	if err != nil {
		return nil, nil, err
	}
	opts, err := transferOptsFromFlags(cmd)
	if err != nil {
		zeroPSK(psk)
		return nil, nil, err
	}
	if _, err := pathfind.ParseEndpoint(remoteTo); err != nil {
		zeroPSK(psk)
		return nil, nil, err
	}
	caseTag, err := manifest.ParseCase(caseInfo.CaseNumber)
	if err != nil {
		zeroPSK(psk)
		return nil, nil, fmt.Errorf("invalid --case: %w", err)
	}
	keyIDFlag, _ := cmd.Flags().GetString("key-id")
	keyID, err := resolveKeyID(keyIDFlag, keyFile)
	if err != nil {
		zeroPSK(psk)
		return nil, nil, fmt.Errorf("invalid --key-id: %w", err)
	}
	slot, _ := cmd.Flags().GetString("slot")
	s := sender.NewSender(sender.Config{
		Address:     remoteTo,
		PSK:         psk,
		KeyID:       keyID,
		Slot:        slot,
		Connections: opts.Connections,
		PieceSize:   opts.PieceSize,
		BlockSize:   opts.BlockSize,
		Keepalive:   opts.Keepalive,
		Persist:     opts.Persist,
		Case:        caseTag,
		OnProgress: func(bytesSent, totalBytes int64, currentFile string) {
			if totalBytes > 0 {
				pct := float64(bytesSent) / float64(totalBytes) * 100
				fmt.Fprintf(os.Stderr, "\r  %.1f%% (%d / %d bytes)", pct, bytesSent, totalBytes)
			}
		},
	})
	return s, psk, nil
}

func runFullDiskAcquire(ctx context.Context, cmd *cobra.Command, diskPath, localOutput, remoteTo string, caseInfo acquire.CaseInfo) error {
	formatStr, _ := cmd.Flags().GetString("format")

	disks, err := acquire.DiscoverDisks()
	if err != nil {
		return fmt.Errorf("failed to discover disks: %w", err)
	}

	// SECURITY: Validate --disk matches a discovered device to prevent
	// arbitrary file reads as root (C7 — CRITICAL).
	var diskSize int64
	var diskFound bool
	for _, d := range disks {
		if d.Path == diskPath {
			diskSize = d.SizeBytes
			diskFound = true
			break
		}
	}
	if !diskFound {
		return fmt.Errorf("--disk %q not found in discovered devices; use --list-disks to see available", diskPath)
	}

	reader, err := acquire.OpenDiskPath(diskPath, diskSize)
	if err != nil {
		return fmt.Errorf("failed to open disk: %w", err)
	}
	defer reader.Close()

	hasher := hash.NewMultiHasher()
	hashReader := hasher.Reader(reader)

	report := acquire.NewReport(caseInfo)
	report.SourceDevice = reader.Info()
	report.SourceDevice.EncryptionStatus = acquire.DetectEncryption(diskPath)
	report.Format = formatStr
	report.Profile = acquire.ProfileFullDisk
	report.StartTime = time.Now().UTC()

	if localOutput != "" {
		return runLocalAcquisition(ctx, localOutput, formatStr, hashReader, reader, hasher, report, diskSize, caseInfo)
	}

	s, psk, err := newAcquireSender(cmd, remoteTo, caseInfo)
	if err != nil {
		return err
	}
	defer zeroPSK(psk)

	imageName := fmt.Sprintf("disk-image-%s.raw", caseInfo.CaseNumber)
	if imageName == "disk-image-.raw" {
		imageName = "disk-image.raw"
	}

	if err := s.SendFromReader(ctx, hashReader, imageName, diskSize); err != nil {
		return fmt.Errorf("remote acquisition failed: %w", err)
	}

	report.EndTime = time.Now().UTC()
	report.Hashes = hasher.Finish()
	report.BadSectors = reader.BadSectors()
	reportPath := imageName + ".report.json"
	report.SaveJSON(reportPath)
	fmt.Fprint(os.Stderr, i18n.T(i18n.KAcquireRemoteDone, reportPath))
	return nil
}

func runLocalAcquisition(ctx context.Context, localOutput string, formatStr string, hashReader io.Reader, reader acquire.DiskReader, hasher *hash.MultiHasher, report *acquire.AcquisitionReport, diskSize int64, caseInfo acquire.CaseInfo) error {
	formatWriter, err := formats.NewFormatWriter(formatStr, localOutput, 0)
	if err != nil {
		return fmt.Errorf("failed to create format writer: %w", err)
	}

	// Set metadata on the format writer
	formatWriter.SetMetadata(formats.MetaCaseNumber, caseInfo.CaseNumber)
	formatWriter.SetMetadata(formats.MetaExaminer, caseInfo.Examiner)
	formatWriter.SetMetadata(formats.MetaOrganization, caseInfo.Organization)
	formatWriter.SetMetadata(formats.MetaDeviceModel, reader.Info().Model)
	formatWriter.SetMetadata(formats.MetaDeviceSerial, reader.Info().Serial)
	formatWriter.SetMetadata(formats.MetaAcquireDate, time.Now().UTC().Format(time.RFC3339))

	buf := make([]byte, 4*1024*1024) // 4MB buffer
	var written int64
	for {
		select {
		case <-ctx.Done():
			formatWriter.Finalize()
			report.EndTime = time.Now().UTC()
			report.Hashes = hasher.Finish()
			report.Errors = append(report.Errors, "Acquisition interrupted")
			report.SaveJSON(localOutput + ".report.json")
			return ctx.Err()
		default:
		}

		n, readErr := hashReader.Read(buf)
		if n > 0 {
			if _, werr := formatWriter.Write(buf[:n]); werr != nil {
				return fmt.Errorf("write error: %w", werr)
			}
			written += int64(n)
			if diskSize > 0 {
				pct := float64(written) / float64(diskSize) * 100
				fmt.Fprintf(os.Stderr, "\r  %.1f%% (%d / %d bytes)", pct, written, diskSize)
			}
		}
		if readErr != nil {
			if readErr != io.EOF {
				report.Errors = append(report.Errors, readErr.Error())
			}
			break
		}
	}

	if err := formatWriter.Finalize(); err != nil {
		return fmt.Errorf("failed to finalize output: %w", err)
	}

	report.EndTime = time.Now().UTC()
	report.Hashes = hasher.Finish()
	report.BadSectors = reader.BadSectors()

	reportPath := localOutput + ".report.json"
	report.SaveJSON(reportPath)
	report.SaveHTML(localOutput + ".report.html")
	report.SavePDF(localOutput + ".report.pdf")

	fmt.Fprint(os.Stderr, i18n.T(i18n.KAcquireDone, reportPath))
	return nil
}

func listAvailableDisks() error {
	disks, err := acquire.DiscoverDisks()
	if err != nil {
		return err
	}

	if len(disks) == 0 {
		fmt.Println(i18n.T(i18n.KNoDisks))
		return nil
	}

	fmt.Printf("%-30s %-20s %-20s %12s  %-5s  %s\n", "PATH", "MODEL", "SERIAL", "SIZE", "REM", "ENCRYPTION")
	fmt.Println(strings.Repeat("-", 110))
	for _, d := range disks {
		sizeStr := formatDiskSize(d.SizeBytes)
		rem := ""
		if d.Removable {
			rem = " [R]"
		}
		enc := d.EncryptionStatus
		if enc == "" || enc == "none detected" {
			enc = "-"
		}
		fmt.Printf("%-30s %-20s %-20s %12s  %-5s  %s\n",
			d.Path, truncateStr(d.Model, 20), truncateStr(d.Serial, 20), sizeStr, rem, enc)

		// Show partitions indented under the disk
		for _, p := range d.Partitions {
			partSize := formatDiskSize(p.SizeBytes)
			loc := p.MountPoint
			if p.DriveLetter != "" {
				loc = p.DriveLetter
				if p.MountPoint != "" && p.MountPoint != p.DriveLetter {
					loc += " (" + p.MountPoint + ")"
				}
			}
			if loc == "" {
				loc = "(unmounted)"
			}

			encFlag := ""
			if p.Encrypted {
				encFlag = " [encrypted]"
			}

			fsInfo := p.FSType
			if p.Label != "" {
				fsInfo = p.Label + " " + p.FSType
			}
			if fsInfo == "" {
				fsInfo = "-"
			}

			fmt.Printf("  ├─ Part %d  %-20s  %12s  %-20s  %s%s\n",
				p.Index, truncateStr(fsInfo, 20), partSize, loc, p.FSType, encFlag)
		}
	}
	return nil
}

func formatDiskSize(bytes int64) string {
	switch {
	case bytes >= 1024*1024*1024*1024:
		return fmt.Sprintf("%.1f TB", float64(bytes)/1024/1024/1024/1024)
	case bytes >= 1024*1024*1024:
		return fmt.Sprintf("%.1f GB", float64(bytes)/1024/1024/1024)
	case bytes >= 1024*1024:
		return fmt.Sprintf("%.1f MB", float64(bytes)/1024/1024)
	default:
		return fmt.Sprintf("%d B", bytes)
	}
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}
