package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/os-info/Fetchy/internal/compress"
	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/peer"
	"github.com/os-info/Fetchy/internal/ratelimit"
	"github.com/os-info/Fetchy/internal/sender"
	"github.com/os-info/Fetchy/internal/transport"
	"github.com/os-info/Fetchy/internal/walker"
	"github.com/os-info/Fetchy/internal/xferlog"
	"github.com/spf13/cobra"
)

var sendCmd = &cobra.Command{
	Use:     "send <path>",
	Short:   sendShort,
	Long:    sendLong,
	Example: sendExample,
	Args:    cobra.ExactArgs(1),
	RunE:    runSend,
}

var (
	sendTo         string
	sendKey        string
	sendKeyFile    string
	sendChunkSize  int
	sendNoProgress bool
	sendRateLimit  string
	sendCompress   string
	sendDigest     string
	sendCase       string
	sendKeyID      string
	sendSlot       string
	sendLog        string
	sendExclude    []string
)

func init() {
	sendCmd.Flags().StringVarP(&sendTo, "to", "t", "", "Receiver (host = :443 pathfind; host:port = pin one TCP path)")
	sendCmd.Flags().StringVarP(&sendKey, "key", "k", "", "PSK on the command line (visible in ps; prefer --key-file or BH_PSK)")
	sendCmd.Flags().StringVar(&sendKeyFile, "key-file", "", "Read PSK from file (one line, newline stripped; chmod 600)")
	sendCmd.Flags().IntVar(&sendChunkSize, "chunk-size", 64, "Removed; use --piece-size and --block-size")
	_ = sendCmd.Flags().MarkHidden("chunk-size")
	sendCmd.Flags().BoolVar(&sendNoProgress, "no-progress", false, "Disable the progress bar")
	sendCmd.Flags().StringVarP(&sendRateLimit, "rate-limit", "r", "", "Accepted but unused on v2 (e.g. 10MB, 1GB)")
	sendCmd.Flags().StringVarP(&sendCompress, "compress", "c", "auto", "Accepted but unused on v2 (auto, gzip, none)")
	sendCmd.Flags().StringVar(&sendDigest, "digest", "", "Whole-file hash after transfer: sha256, sha3-256, or both")
	sendCmd.Flags().StringVar(&sendCase, "case", "", "Tag on the manifest; receiver writes <output>/<case>/ (not a password)")
	sendCmd.Flags().StringVar(&sendKeyID, "key-id", "", "SNI tenant id (default: basename of --key-file without .key)")
	sendCmd.Flags().StringVar(&sendSlot, "slot", "", "Relay collector slot (ALPN fetchy-relay.<slot>)")
	sendCmd.Flags().StringVar(&sendLog, "log", "", "Write a JSON transfer record (file, or directory for a timestamped name)")
	sendCmd.Flags().StringArrayVar(&sendExclude, "exclude", nil, "Skip matching paths in a directory send (glob or name; repeatable; quote globs)")
	registerTransferFlags(sendCmd)

	sendCmd.MarkFlagRequired("to")

	RootCmd.AddCommand(sendCmd)
}

func runSend(cmd *cobra.Command, args []string) error {
	path := args[0]

	// Validate path exists
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%s", i18n.T(i18n.KPathMissing, path))
		}
		return fmt.Errorf("failed to access path: %w", err)
	}

	// Load PSK
	psk, err := loadPSK(sendKey, sendKeyFile)
	if err != nil {
		return err
	}
	// SECURITY: Zero PSK when done (M3 — MEDIUM).
	defer func() {
		for i := range psk {
			psk[i] = 0
		}
	}()

	// Parse rate limit if specified
	var limiter *ratelimit.Limiter
	if sendRateLimit != "" {
		bytesPerSecond, err := parseByteSize(sendRateLimit)
		if err != nil {
			return fmt.Errorf("invalid rate limit: %w", err)
		}
		limiter = ratelimit.NewLimiter(bytesPerSecond, 0)
		if !sendNoProgress {
			fmt.Printf("Rate limit: %s/s\n", sendRateLimit)
		}
	} else {
		limiter = ratelimit.Unlimited()
	}

	// Parse compression setting
	compressionType, err := parseCompression(sendCompress)
	if err != nil {
		return fmt.Errorf("invalid compression setting: %w", err)
	}
	if !sendNoProgress && compressionType != compress.None {
		fmt.Printf("Compression: %s\n", compressionType)
	}

	opts, err := transferOptsFromFlags(cmd)
	if err != nil {
		return err
	}

	ep, err := pathfind.ParseEndpoint(sendTo)
	if err != nil {
		return err
	}

	digestAlgos, err := hash.ParseAlgos(sendDigest)
	if err != nil {
		return fmt.Errorf("invalid --digest: %w", err)
	}

	caseTag, err := manifest.ParseCase(sendCase)
	if err != nil {
		return fmt.Errorf("invalid --case: %w", err)
	}

	keyID, err := resolveKeyID(sendKeyID, sendKeyFile)
	if err != nil {
		return fmt.Errorf("invalid --key-id: %w", err)
	}

	rec := xferlog.New(xferlog.RoleSender)
	rec.User, rec.Hostname, rec.Platform = xferlog.Actor()
	rec.Command = xferlog.CommandLine(os.Args)
	rec.Case = caseTag
	rec.KeyID = keyID
	rec.SourcePath = path
	rec.DestHost = sendTo
	if info.IsDir() {
		if sz, err := getDirSize(path, sendExclude); err == nil {
			rec.TotalBytes = sz
		}
	} else {
		rec.TotalBytes = info.Size()
		rec.Files = []xferlog.FileEntry{{Path: filepath.Base(path), Size: info.Size()}}
		rec.FilesCount = 1
	}

	// Create sender config
	config := sender.Config{
		Address:     sendTo,
		PSK:         psk,
		KeyID:       keyID,
		Slot:        sendSlot,
		Limiter:     limiter,
		Connections: opts.Connections,
		PieceSize:   opts.PieceSize,
		BlockSize:   opts.BlockSize,
		DigestAlgos: digestAlgos,
		Case:        caseTag,
		Exclude:     sendExclude,
		OnDigest: func(d hash.FileDigest) {
			rec.SourceDigests = append(rec.SourceDigests, d)
			fmt.Println(hash.FormatLine("source", d))
		},
		OnPeer: func(p string) {
			fmt.Print(i18n.T(i18n.KConnected, p))
		},
		OnStatus: func(msg string) {
			fmt.Printf("\r\033[K%s\n", i18n.T(msg))
		},
		OnWaitTick: func(msg string) {
			fmt.Printf("\r\033[K%s", i18n.T(msg))
		},
		Keepalive: opts.Keepalive,
		Persist:   opts.Persist,
	}

	// Set up progress tracking
	var progress *ProgressBar
	if sendNoProgress {
		progress = NewDisabledProgressBar()
	} else {
		// Get total size for progress bar
		var totalSize int64
		if info.IsDir() {
			totalSize, err = getDirSize(path, sendExclude)
			if err != nil {
				return fmt.Errorf("failed to calculate directory size: %w", err)
			}
		} else {
			totalSize = info.Size()
		}
		progress = NewProgressBar(totalSize)
	}

	config.OnProgress = progress.Update

	// Create sender
	s := sender.NewSender(config)

	defer holdIdleSleep(cmd)()

	// Set up context with cancellation on interrupt
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Print(i18n.T(i18n.KInterruptSend))
		fmt.Println()
		cancel()
	}()

	// Print transfer info
	if !sendNoProgress {
		if caseTag != "" {
			fmt.Print(i18n.T(i18n.KSendingCase, path, peer.DescribeHost(ep.Host), caseTag))
		} else {
			fmt.Print(i18n.T(i18n.KSending, path, peer.DescribeHost(ep.Host)))
		}
	}

	// Send the file/directory
	manifestID, err := s.Send(ctx, path)
	rec.TransferID = manifestID
	status := xferlog.StatusComplete
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
		if ctx.Err() != nil {
			status = xferlog.StatusInterrupted
		} else {
			status = xferlog.StatusFailed
		}
	}
	xferlog.Finish(rec, status, errMsg)
	if sendLog != "" {
		logPath, lerr := xferlog.ResolveLogPath(sendLog)
		if lerr != nil {
			fmt.Fprintf(os.Stderr, "fetchy: warning: log path: %v\n", lerr)
		} else if werr := xferlog.WriteJSON(logPath, rec); werr != nil {
			fmt.Fprintf(os.Stderr, "fetchy: warning: write log: %v\n", werr)
		} else if !sendNoProgress {
			fmt.Print(i18n.T(i18n.KTransferLog, logPath))
		}
	}
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.T(i18n.KTransferFailed), err)
	}

	// Print summary
	progress.Finish()
	fmt.Print(i18n.T(i18n.KXferID, manifestID))

	return nil
}

// loadPSK loads the pre-shared key from a string, file, or environment variable.
// NOTE: When loaded from --key or BH_PSK, the source Go string cannot be zeroed
// (Go strings are immutable). The returned []byte is zeroed by the caller after use.
// For maximum security, use --key-file with restricted permissions.
func resolveKeyID(flag, keyFile string) (string, error) {
	if flag != "" {
		id, err := transport.ParseKeyID(flag)
		if err != nil {
			return "", err
		}
		return string(id), nil
	}
	if keyFile == "" {
		return "", nil
	}
	id, err := transport.KeyIDFromFilename(keyFile)
	if err != nil || id == "default" {
		return "", nil
	}
	return string(id), nil
}

func loadPSK(key, keyFile string) ([]byte, error) {
	// SECURITY: Support BH_PSK environment variable to avoid exposing PSK in process list (H1 — HIGH).
	if envKey := os.Getenv("BH_PSK"); envKey != "" && key == "" && keyFile == "" {
		return []byte(envKey), nil
	}

	if key == "" && keyFile == "" {
		return nil, fmt.Errorf("either --key or --key-file must be specified")
	}

	if key != "" && keyFile != "" {
		return nil, fmt.Errorf("cannot specify both --key and --key-file")
	}

	if key != "" {
		fmt.Fprint(os.Stderr, i18n.T(i18n.KKeyWarn))
		return []byte(key), nil
	}

	info, err := os.Stat(keyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to stat key file: %w", err)
	}
	if err := transport.CheckKeyFileMode(keyFile, info.Mode()); err != nil {
		return nil, err
	}

	data, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read key file: %w", err)
	}

	// Trim trailing newline if present
	if len(data) > 0 && data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	if len(data) > 0 && data[len(data)-1] == '\r' {
		data = data[:len(data)-1]
	}

	return data, nil
}

// getDirSize calculates the total size of a directory recursively.
func getDirSize(path string, exclude []string) (int64, error) {
	matcher := walker.NewMatcher(exclude)
	var size int64
	err := filepath.Walk(path, func(filePath string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, relErr := filepath.Rel(path, filePath)
		if relErr != nil {
			return relErr
		}
		if rel != "." && matcher.Match(rel) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !info.IsDir() {
			size += info.Size()
		}
		return nil
	})
	return size, err
}

// parseByteSize parses a human-readable byte size string (e.g., "10MB", "1GB", "500KB")
// and returns the size in bytes.
func parseByteSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty size string")
	}

	// Match number followed by optional unit
	re := regexp.MustCompile(`^(\d+(?:\.\d+)?)\s*([KMGT]?B?)$`)
	matches := re.FindStringSubmatch(strings.ToUpper(s))
	if matches == nil {
		return 0, fmt.Errorf("invalid size format: %s (expected format: 10MB, 1GB, 500KB)", s)
	}

	value, err := strconv.ParseFloat(matches[1], 64)
	if err != nil {
		return 0, fmt.Errorf("invalid number: %s", matches[1])
	}

	unit := matches[2]
	var multiplier float64 = 1

	switch unit {
	case "", "B":
		multiplier = 1
	case "K", "KB":
		multiplier = 1024
	case "M", "MB":
		multiplier = 1024 * 1024
	case "G", "GB":
		multiplier = 1024 * 1024 * 1024
	case "T", "TB":
		multiplier = 1024 * 1024 * 1024 * 1024
	default:
		return 0, fmt.Errorf("unknown unit: %s", unit)
	}

	return int64(value * multiplier), nil
}

// parseCompression parses the compression flag value.
// Returns the compression type to use.
func parseCompression(s string) (compress.Type, error) {
	switch strings.ToLower(s) {
	case "auto", "":
		// Auto mode: compression will be determined per-file based on content
		return compress.None, nil
	case "gzip":
		return compress.Gzip, nil
	case "lz4":
		return compress.LZ4, nil
	case "none", "off", "disabled":
		return compress.None, nil
	default:
		return compress.None, fmt.Errorf("unknown compression type: %s (valid: auto, gzip, lz4, none)", s)
	}
}
