package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/os-info/Fetchy/internal/acquire"
	"github.com/os-info/Fetchy/internal/recover/carve"
	"github.com/os-info/Fetchy/internal/recover/ntfs"
	"github.com/os-info/Fetchy/internal/sender"
	"github.com/spf13/cobra"

	recover "github.com/os-info/Fetchy/internal/recover"
)

var recoverCmd = &cobra.Command{
	Use:     "recover",
	Short:   recoverShort,
	Long:    recoverLong,
	Example: recoverExample,
	RunE:    runRecover,
}

func init() {
	recoverCmd.Flags().String("volume", "", "Device (e.g. /dev/sda1 or \\\\.\\C:)")
	recoverCmd.Flags().String("output", "", "Output file for extract/recover/sectors")
	recoverCmd.Flags().String("output-dir", "", "Directory for --carve hits")

	// Operations
	recoverCmd.Flags().Bool("extract-mft", false, "Copy $MFT from --volume")
	recoverCmd.Flags().Bool("scan-deleted", false, "List deleted MFT entries")
	recoverCmd.Flags().String("recover-file", "", "Restore this MFT entry number")
	recoverCmd.Flags().Bool("carve", false, "Signature-carve into --output-dir")
	recoverCmd.Flags().String("read-sectors", "", "Copy ranges offset:length[,…] (0:1M, 2G:512M)")

	// Scan/carve options
	recoverCmd.Flags().String("extensions", ".pst,.ost", "Extensions for scan/carve")
	recoverCmd.Flags().String("name", "", "Case-insensitive filename substring")
	recoverCmd.Flags().String("mft-file", "", "Offline $MFT for --scan-deleted")
	recoverCmd.Flags().Int64("min-size", 0, "Minimum size in bytes")
	recoverCmd.Flags().Int("max-hits", 0, "Carve cap (0 = no limit)")

	// Remote streaming
	recoverCmd.Flags().String("to", "", "Stream extract to this receiver (host or host:port)")
	recoverCmd.Flags().StringP("key", "k", "", "PSK on the command line (prefer --key-file)")
	recoverCmd.Flags().String("key-file", "", "Read PSK from file (with --to)")

	RootCmd.AddCommand(recoverCmd)
}

func runRecover(cmd *cobra.Command, args []string) error {
	extractMFT, _ := cmd.Flags().GetBool("extract-mft")
	scanDeleted, _ := cmd.Flags().GetBool("scan-deleted")
	recoverFileStr, _ := cmd.Flags().GetString("recover-file")
	doCarve, _ := cmd.Flags().GetBool("carve")
	readSectors, _ := cmd.Flags().GetString("read-sectors")

	// Count operations
	opCount := 0
	if extractMFT {
		opCount++
	}
	if scanDeleted {
		opCount++
	}
	if recoverFileStr != "" {
		opCount++
	}
	if doCarve {
		opCount++
	}
	if readSectors != "" {
		opCount++
	}

	if opCount == 0 {
		return fmt.Errorf("specify an operation: --extract-mft, --scan-deleted, --recover-file, --carve, or --read-sectors")
	}
	if opCount > 1 {
		return fmt.Errorf("specify only one operation at a time")
	}

	if extractMFT {
		return runExtractMFT(cmd)
	}
	if scanDeleted {
		return runScanDeleted(cmd)
	}
	if recoverFileStr != "" {
		return runRecoverFile(cmd, recoverFileStr)
	}
	if doCarve {
		return runCarve(cmd)
	}
	if readSectors != "" {
		return runReadSectors(cmd, readSectors)
	}

	return nil
}

func runExtractMFT(cmd *cobra.Command) error {
	volumePath, _ := cmd.Flags().GetString("volume")
	output, _ := cmd.Flags().GetString("output")
	remoteTo, _ := cmd.Flags().GetString("to")

	if volumePath == "" {
		return fmt.Errorf("--volume is required for MFT extraction")
	}

	// Validate volume is a real device
	if err := validateVolumePath(volumePath); err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Opening volume %s...\n", volumePath)
	f, err := openVolumeReadOnly(volumePath)
	if err != nil {
		return fmt.Errorf("failed to open volume: %w", err)
	}
	defer f.Close()

	// Parse boot sector
	fmt.Fprintf(os.Stderr, "Parsing NTFS boot sector...\n")
	bs, err := ntfs.ParseBootSector(f)
	if err != nil {
		return fmt.Errorf("failed to parse boot sector: %w", err)
	}

	fmt.Fprintf(os.Stderr, "  Bytes/sector:     %d\n", bs.BytesPerSector)
	fmt.Fprintf(os.Stderr, "  Sectors/cluster:  %d\n", bs.SectorsPerCluster)
	fmt.Fprintf(os.Stderr, "  Cluster size:     %d\n", bs.ClusterSize)
	fmt.Fprintf(os.Stderr, "  MFT at cluster:   %d (offset %d)\n", bs.MFTClusterNumber, bs.MFTByteOffset)
	fmt.Fprintf(os.Stderr, "  MFT record size:  %d\n", bs.MFTRecordSize)

	// Get MFT size
	mftSize, err := ntfs.MFTSize(f, bs)
	if err != nil {
		return fmt.Errorf("failed to determine MFT size: %w", err)
	}
	fmt.Fprintf(os.Stderr, "  MFT size:         %s (%d bytes)\n", formatDiskSize(mftSize), mftSize)

	if remoteTo != "" {
		return streamMFTRemote(cmd, f, bs, mftSize, remoteTo)
	}

	if output == "" {
		output = "mft.bin"
	}

	outFile, err := createPrivateFile(output)
	if err != nil {
		return fmt.Errorf("failed to create output: %w", err)
	}
	defer outFile.Close()

	fmt.Fprintf(os.Stderr, "Extracting $MFT to %s...\n", output)
	start := time.Now()
	written, err := ntfs.ExtractMFT(f, bs, outFile)
	if err != nil {
		return fmt.Errorf("MFT extraction failed: %w", err)
	}

	elapsed := time.Since(start)
	fmt.Fprintf(os.Stderr, "MFT extracted: %s (%d bytes) in %v\n", formatDiskSize(written), written, elapsed.Round(time.Millisecond))
	return nil
}

func streamMFTRemote(cmd *cobra.Command, vol io.ReadSeeker, bs *ntfs.BootSector, mftSize int64, remoteTo string) error {
	key, _ := cmd.Flags().GetString("key")
	keyFile, _ := cmd.Flags().GetString("key-file")
	psk, err := loadPSK(key, keyFile)
	if err != nil {
		return err
	}
	defer func() {
		for i := range psk {
			psk[i] = 0
		}
	}()

	// Extract MFT to a temp file first, then stream it
	tmpFile, err := os.CreateTemp("", "fetchy-mft-*.bin")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	fmt.Fprintf(os.Stderr, "Extracting MFT to temp file...\n")
	written, err := ntfs.ExtractMFT(vol, bs, tmpFile)
	tmpFile.Close()
	if err != nil {
		return fmt.Errorf("MFT extraction failed: %w", err)
	}
	fmt.Fprintf(os.Stderr, "MFT extracted: %d bytes. Streaming to %s...\n", written, remoteTo)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		cancel()
	}()

	s := sender.NewSender(sender.Config{
		Address:   remoteTo,
		PSK:       psk,
		ChunkSize: 64 * 1024 * 1024,
		OnProgress: func(bytesSent, totalBytes int64, currentFile string) {
			if totalBytes > 0 {
				pct := float64(bytesSent) / float64(totalBytes) * 100
				fmt.Fprintf(os.Stderr, "\r  %.1f%% (%d / %d bytes)", pct, bytesSent, totalBytes)
			}
		},
	})

	if _, err := s.Send(ctx, tmpPath); err != nil {
		return fmt.Errorf("streaming MFT failed: %w", err)
	}

	fmt.Fprintf(os.Stderr, "\nMFT streamed successfully.\n")
	return nil
}

func runScanDeleted(cmd *cobra.Command) error {
	mftFile, _ := cmd.Flags().GetString("mft-file")
	volumePath, _ := cmd.Flags().GetString("volume")
	extsStr, _ := cmd.Flags().GetString("extensions")
	nameFilter, _ := cmd.Flags().GetString("name")
	minSize, _ := cmd.Flags().GetInt64("min-size")

	var mftReader io.ReadCloser
	var recordSize uint32 = 1024 // Default MFT record size

	if mftFile != "" {
		// Read from extracted MFT file
		f, err := os.Open(mftFile)
		if err != nil {
			return fmt.Errorf("failed to open MFT file: %w", err)
		}
		mftReader = f
	} else if volumePath != "" {
		// Extract MFT on-the-fly from the volume
		if err := validateVolumePath(volumePath); err != nil {
			return err
		}

		vol, err := openVolumeReadOnly(volumePath)
		if err != nil {
			return fmt.Errorf("failed to open volume: %w", err)
		}
		defer vol.Close()

		bs, err := ntfs.ParseBootSector(vol)
		if err != nil {
			return fmt.Errorf("failed to parse boot sector: %w", err)
		}
		recordSize = bs.MFTRecordSize

		// Extract to temp file
		tmpFile, err := os.CreateTemp("", "fetchy-mft-scan-*.bin")
		if err != nil {
			return fmt.Errorf("failed to create temp file: %w", err)
		}
		tmpPath := tmpFile.Name()
		defer os.Remove(tmpPath)

		fmt.Fprintf(os.Stderr, "Extracting MFT for scanning...\n")
		_, err = ntfs.ExtractMFT(vol, bs, tmpFile)
		tmpFile.Close()
		if err != nil {
			return fmt.Errorf("MFT extraction failed: %w", err)
		}

		f, err := os.Open(tmpPath)
		if err != nil {
			return err
		}
		mftReader = f
	} else {
		return fmt.Errorf("--mft-file or --volume is required for scanning")
	}
	defer mftReader.Close()

	// Parse extensions
	var exts []string
	for _, e := range strings.Split(extsStr, ",") {
		e = strings.TrimSpace(e)
		if e != "" {
			if !strings.HasPrefix(e, ".") {
				e = "." + e
			}
			exts = append(exts, e)
		}
	}

	search := ntfs.SearchDeleted{
		NameContains: nameFilter,
		Extensions:   exts,
		MinSize:      minSize,
	}

	fmt.Fprintf(os.Stderr, "Scanning for deleted entries")
	if len(exts) > 0 {
		fmt.Fprintf(os.Stderr, " (extensions: %s)", strings.Join(exts, ", "))
	}
	if nameFilter != "" {
		fmt.Fprintf(os.Stderr, " (name contains: %q)", nameFilter)
	}
	fmt.Fprintf(os.Stderr, "...\n")

	results, err := ntfs.ScanDeletedEntries(mftReader, recordSize, search)
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	if len(results) == 0 {
		fmt.Println("No matching deleted files found.")
		return nil
	}

	fmt.Printf("\nFound %d deleted file(s):\n\n", len(results))
	fmt.Printf("%-10s %-40s %15s  %s\n", "MFT#", "FILENAME", "SIZE", "FRAGMENTS")
	fmt.Println(strings.Repeat("-", 80))
	for _, r := range results {
		frag := "contiguous"
		if r.Fragmented {
			frag = fmt.Sprintf("%d fragments", len(r.DataRuns))
		}
		if len(r.DataRuns) == 0 {
			frag = "no data runs (resident or wiped)"
		}
		fmt.Printf("%-10d %-40s %15s  %s\n",
			r.MFTEntryIndex, truncateStr(r.FileName, 40),
			formatDiskSize(r.FileSize), frag)
	}

	fmt.Fprintf(os.Stderr, "\nUse --recover-file <MFT#> to recover a specific file.\n")
	return nil
}

func runRecoverFile(cmd *cobra.Command, mftEntryStr string) error {
	volumePath, _ := cmd.Flags().GetString("volume")
	output, _ := cmd.Flags().GetString("output")
	remoteTo, _ := cmd.Flags().GetString("to")

	if volumePath == "" {
		return fmt.Errorf("--volume is required for file recovery")
	}

	if err := validateVolumePath(volumePath); err != nil {
		return err
	}

	var targetEntry uint32
	_, err := fmt.Sscanf(mftEntryStr, "%d", &targetEntry)
	if err != nil {
		return fmt.Errorf("invalid MFT entry number: %q", mftEntryStr)
	}

	vol, err := openVolumeReadOnly(volumePath)
	if err != nil {
		return fmt.Errorf("failed to open volume: %w", err)
	}
	defer vol.Close()

	bs, err := ntfs.ParseBootSector(vol)
	if err != nil {
		return fmt.Errorf("failed to parse boot sector: %w", err)
	}

	// Read the specific MFT entry
	mftEntryOffset := int64(bs.MFTByteOffset) + int64(targetEntry)*int64(bs.MFTRecordSize)
	if _, err := vol.Seek(mftEntryOffset, io.SeekStart); err != nil {
		return fmt.Errorf("failed to seek to MFT entry %d: %w", targetEntry, err)
	}

	rec := make([]byte, bs.MFTRecordSize)
	if _, err := io.ReadFull(vol, rec); err != nil {
		return fmt.Errorf("failed to read MFT entry %d: %w", targetEntry, err)
	}

	entry, err := ntfs.ParseMFTEntry(rec)
	if err != nil {
		return fmt.Errorf("failed to parse MFT entry %d: %w", targetEntry, err)
	}

	fmt.Fprintf(os.Stderr, "MFT Entry #%d:\n", targetEntry)
	fmt.Fprintf(os.Stderr, "  Filename:  %s\n", entry.FileName)
	fmt.Fprintf(os.Stderr, "  Size:      %s (%d bytes)\n", formatDiskSize(entry.FileSize), entry.FileSize)
	fmt.Fprintf(os.Stderr, "  In use:    %v\n", entry.InUse)
	fmt.Fprintf(os.Stderr, "  Data runs: %d\n", len(entry.DataRuns))

	if len(entry.DataRuns) == 0 {
		return fmt.Errorf("file has no data runs — it may be resident (small file stored in MFT) or clusters already reassigned")
	}

	df := ntfs.DeletedFile{
		MFTEntryIndex: targetEntry,
		FileName:      entry.FileName,
		FileSize:      entry.FileSize,
		DataRuns:      entry.DataRuns,
	}

	if remoteTo != "" {
		return streamRecoveredFileRemote(cmd, vol, bs, df, remoteTo)
	}

	output, err = safeRecoverOutput(output, entry.FileName, fmt.Sprintf("recovered_mft_%d.bin", targetEntry))
	if err != nil {
		return err
	}

	outFile, err := createPrivateFile(output)
	if err != nil {
		return fmt.Errorf("failed to create output: %w", err)
	}
	defer outFile.Close()

	fmt.Fprintf(os.Stderr, "Recovering to %s...\n", output)
	start := time.Now()
	written, err := ntfs.RecoverFile(vol, bs, df, outFile, ntfs.DefaultMaxRecoverBytes)
	if err != nil {
		return fmt.Errorf("recovery failed: %w", err)
	}

	elapsed := time.Since(start)
	fmt.Fprintf(os.Stderr, "Recovered %s (%d bytes) in %v\n", formatDiskSize(written), written, elapsed.Round(time.Millisecond))
	return nil
}

func streamRecoveredFileRemote(cmd *cobra.Command, vol io.ReadSeeker, bs *ntfs.BootSector, df ntfs.DeletedFile, remoteTo string) error {
	key, _ := cmd.Flags().GetString("key")
	keyFile, _ := cmd.Flags().GetString("key-file")
	psk, err := loadPSK(key, keyFile)
	if err != nil {
		return err
	}
	defer func() {
		for i := range psk {
			psk[i] = 0
		}
	}()

	// Recover to temp file, then stream
	tmpFile, err := os.CreateTemp("", "fetchy-recover-*.bin")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	fmt.Fprintf(os.Stderr, "Recovering file to temp...\n")
	written, err := ntfs.RecoverFile(vol, bs, df, tmpFile, ntfs.DefaultMaxRecoverBytes)
	tmpFile.Close()
	if err != nil {
		return fmt.Errorf("recovery failed: %w", err)
	}
	fmt.Fprintf(os.Stderr, "Recovered %d bytes. Streaming to %s...\n", written, remoteTo)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := sender.NewSender(sender.Config{
		Address:   remoteTo,
		PSK:       psk,
		ChunkSize: 64 * 1024 * 1024,
		OnProgress: func(bytesSent, totalBytes int64, currentFile string) {
			if totalBytes > 0 {
				pct := float64(bytesSent) / float64(totalBytes) * 100
				fmt.Fprintf(os.Stderr, "\r  %.1f%% (%d / %d bytes)", pct, bytesSent, totalBytes)
			}
		},
	})

	if _, err := s.Send(ctx, tmpPath); err != nil {
		return fmt.Errorf("streaming failed: %w", err)
	}

	fmt.Fprintf(os.Stderr, "\nFile streamed successfully.\n")
	return nil
}

func runCarve(cmd *cobra.Command) error {
	volumePath, _ := cmd.Flags().GetString("volume")
	outputDir, _ := cmd.Flags().GetString("output-dir")
	extsStr, _ := cmd.Flags().GetString("extensions")
	maxHits, _ := cmd.Flags().GetInt("max-hits")

	if volumePath == "" {
		return fmt.Errorf("--volume is required for carving")
	}
	if outputDir == "" {
		return fmt.Errorf("--output-dir is required for carving")
	}

	if err := validateVolumePath(volumePath); err != nil {
		return err
	}

	// Create output directory
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	vol, err := openVolumeReadOnly(volumePath)
	if err != nil {
		return fmt.Errorf("failed to open volume: %w", err)
	}
	defer vol.Close()

	// Select signatures
	var exts []string
	for _, e := range strings.Split(extsStr, ",") {
		e = strings.TrimSpace(e)
		if e != "" {
			if !strings.HasPrefix(e, ".") {
				e = "." + e
			}
			exts = append(exts, e)
		}
	}

	sigs := carve.BuiltinSignatures()
	if len(exts) > 0 {
		sigs = carve.SignaturesByExtension(sigs, exts)
	}
	if len(sigs) == 0 {
		return fmt.Errorf("no matching signatures for extensions: %s", extsStr)
	}

	fmt.Fprintf(os.Stderr, "Carving with %d signature(s): ", len(sigs))
	for i, s := range sigs {
		if i > 0 {
			fmt.Fprint(os.Stderr, ", ")
		}
		fmt.Fprintf(os.Stderr, "%s (%s)", s.Name, s.Extension)
	}
	fmt.Fprintln(os.Stderr)

	scanner := carve.NewScanner(vol, carve.Config{
		Signatures: sigs,
		OutputDir:  outputDir,
		CarveFiles: true,
		MaxHits:    maxHits,
		OnHit: func(hit carve.Hit) {
			status := "found"
			if hit.Recovered {
				status = "carved"
			}
			fmt.Fprintf(os.Stderr, "  [%s] %s at offset %d (%s)\n",
				status, hit.Signature.Name, hit.DiskOffset, formatDiskSize(hit.Size))
		},
	})

	fmt.Fprintf(os.Stderr, "Scanning volume...\n")
	start := time.Now()
	hits, err := scanner.Scan()
	elapsed := time.Since(start)

	if err != nil {
		fmt.Fprintf(os.Stderr, "Scan completed with error: %v\n", err)
	}

	fmt.Fprintf(os.Stderr, "\nScan complete in %v: %d hit(s) found\n", elapsed.Round(time.Millisecond), len(hits))

	recovered := 0
	for _, h := range hits {
		if h.Recovered {
			recovered++
		}
	}
	if recovered > 0 {
		fmt.Fprintf(os.Stderr, "  %d file(s) carved to %s\n", recovered, outputDir)
	}

	return nil
}

func runReadSectors(cmd *cobra.Command, rangeSpec string) error {
	volumePath, _ := cmd.Flags().GetString("volume")
	output, _ := cmd.Flags().GetString("output")
	remoteTo, _ := cmd.Flags().GetString("to")

	if volumePath == "" {
		return fmt.Errorf("--volume is required for sector reading")
	}
	if output == "" && remoteTo == "" {
		return fmt.Errorf("--output or --to is required")
	}

	if err := validateVolumePath(volumePath); err != nil {
		return err
	}

	ranges, err := recover.ParseSectorRanges(rangeSpec)
	if err != nil {
		return fmt.Errorf("invalid sector range: %w", err)
	}

	var totalBytes int64
	for _, r := range ranges {
		totalBytes += r.Length
	}
	fmt.Fprintf(os.Stderr, "Reading %d range(s), total %s\n", len(ranges), formatDiskSize(totalBytes))

	vol, err := openVolumeReadOnly(volumePath)
	if err != nil {
		return fmt.Errorf("failed to open volume: %w", err)
	}
	defer vol.Close()

	if remoteTo != "" {
		return streamSectorsRemote(cmd, vol, ranges, totalBytes, remoteTo)
	}

	if output == "" {
		output = "sectors.bin"
	}

	outFile, err := createPrivateFile(output)
	if err != nil {
		return fmt.Errorf("failed to create output: %w", err)
	}
	defer outFile.Close()

	start := time.Now()
	written, err := recover.ReadSectorRanges(vol, outFile, ranges)
	if err != nil {
		return fmt.Errorf("read failed: %w", err)
	}

	elapsed := time.Since(start)
	fmt.Fprintf(os.Stderr, "Read %s (%d bytes) in %v\n", formatDiskSize(written), written, elapsed.Round(time.Millisecond))
	return nil
}

func streamSectorsRemote(cmd *cobra.Command, vol io.ReadSeeker, ranges []recover.SectorRange, totalBytes int64, remoteTo string) error {
	key, _ := cmd.Flags().GetString("key")
	keyFile, _ := cmd.Flags().GetString("key-file")
	psk, err := loadPSK(key, keyFile)
	if err != nil {
		return err
	}
	defer func() {
		for i := range psk {
			psk[i] = 0
		}
	}()

	// Read to temp file, then stream
	tmpFile, err := os.CreateTemp("", "fetchy-sectors-*.bin")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	written, err := recover.ReadSectorRanges(vol, tmpFile, ranges)
	tmpFile.Close()
	if err != nil {
		return fmt.Errorf("sector read failed: %w", err)
	}
	fmt.Fprintf(os.Stderr, "Read %d bytes. Streaming to %s...\n", written, remoteTo)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := sender.NewSender(sender.Config{
		Address:   remoteTo,
		PSK:       psk,
		ChunkSize: 64 * 1024 * 1024,
		OnProgress: func(bytesSent, totalBytes int64, currentFile string) {
			if totalBytes > 0 {
				pct := float64(bytesSent) / float64(totalBytes) * 100
				fmt.Fprintf(os.Stderr, "\r  %.1f%% (%d / %d bytes)", pct, bytesSent, totalBytes)
			}
		},
	})

	if _, err := s.Send(ctx, tmpPath); err != nil {
		return fmt.Errorf("streaming failed: %w", err)
	}

	fmt.Fprintf(os.Stderr, "\nSectors streamed successfully.\n")
	return nil
}

// validateVolumePath checks that the volume path looks like a device path.
func validateVolumePath(path string) error {
	// On Windows: \\.\C: or \\.\PhysicalDriveN
	// On Linux: /dev/sdXN or /dev/nvme0n1pN
	// On macOS: /dev/diskN or /dev/rdiskNsN
	if strings.HasPrefix(path, `\\.\`) || strings.HasPrefix(path, "/dev/") {
		return nil
	}

	// Check if it's a discovered device
	disks, err := acquire.DiscoverDisks()
	if err == nil {
		for _, d := range disks {
			if d.Path == path {
				return nil
			}
		}
	}

	return fmt.Errorf("volume path %q doesn't look like a device path; use \\\\.\\ prefix on Windows or /dev/ on Linux/macOS", path)
}

// openVolumeReadOnly opens a volume for direct read-only access.
func openVolumeReadOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY, 0)
}

func safeRecoverOutput(output, evidenceName, fallback string) (string, error) {
	if output != "" {
		return output, nil // operator-chosen; still OpenFile 0600
	}
	base := filepath.Base(filepath.Clean(strings.ReplaceAll(evidenceName, "\\", "/")))
	if base == "" || base == "." || base == ".." {
		base = fallback
	}
	if strings.ContainsAny(base, `/\`) || strings.Contains(base, ":") {
		base = fallback
	}
	return base, nil
}

func createPrivateFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
}
