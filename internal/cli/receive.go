package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/relaytoken"
	"github.com/os-info/Fetchy/internal/sender"
	"github.com/os-info/Fetchy/internal/transport"
	"github.com/spf13/cobra"
)

var receiveCmd = &cobra.Command{
	Use:     "receive",
	Short:   receiveShort,
	Long:    receiveLong,
	Example: receiveExample,
	RunE:    runReceive,
}

var (
	receivePort           int
	receiveListen         string
	receiveKey            string
	receiveKeyFile        string
	receiveOutput         string
	receiveOnce           bool
	receiveNoProgress     bool
	receiveRunningHash    bool
	receiveMaxConnections int
	receiveKeyDir         string
	receiveDepot          string
	receiveRelay          string
	receiveTokenFile      string
	receiveSlot           string
)

// Prefer 80/443 (host-only send). tcp/9443 is an unprivileged fallback so
// `receive` with no flags still binds when CAP_NET_BIND_SERVICE is missing.
const defaultListenSpec = "tcp/443,tcp/80,udp/443,tcp/9443"

func init() {
	receiveCmd.Flags().IntVarP(&receivePort, "port", "p", 0, "Pin one TCP listen port (no pathfind; omit for default profile)")
	receiveCmd.Flags().StringVar(&receiveListen, "listen", "", "Listen spec (e.g. tcp/443,tcp/80,udp/443); cannot combine with --port")
	receiveCmd.Flags().StringVarP(&receiveKey, "key", "k", "", "PSK on the command line (visible in ps; prefer --key-file or BH_PSK)")
	receiveCmd.Flags().StringVar(&receiveKeyFile, "key-file", "", "Read PSK from file (one line, newline stripped; chmod 600)")
	receiveCmd.Flags().StringVarP(&receiveOutput, "output", "o", ".", "Directory for files and .fetchy-state (default .)")
	receiveCmd.Flags().BoolVar(&receiveOnce, "once", false, "Exit after one transfer (default: stay up)")
	receiveCmd.Flags().BoolVar(&receiveNoProgress, "no-progress", false, "Disable the progress bar")
	receiveCmd.Flags().BoolVar(&receiveRunningHash, "running-hash", false, "Hash large files while they arrive; skip the final full read when every piece landed this session (else full read)")
	receiveCmd.Flags().IntVar(&receiveMaxConnections, "max-connections", 0, "Max concurrent joins, not transfers (0 = 16, max 256; ~4 joins/sender)")
	receiveCmd.Flags().StringVar(&receiveKeyDir, "key-dir", "", "Directory of *.key files (multi-PSK; exclusive with --key/--key-file)")
	receiveCmd.Flags().StringVar(&receiveDepot, "depot", "", "Read-only tool locker; enables fetchy get on this listener")
	receiveCmd.Flags().StringVar(&receiveRelay, "relay", "", "Reverse-connect to this relay (host or host:port; comma-separate several to park on each for failover); exclusive with --listen/--port")
	receiveCmd.Flags().StringVar(&receiveTokenFile, "token-file", "", "Relay token file (required with --relay)")
	receiveCmd.Flags().StringVar(&receiveSlot, "slot", "", "Relay slot id (default: stem of --token-file)")

	RootCmd.AddCommand(receiveCmd)
}

func runReceive(cmd *cobra.Command, args []string) error {
	if receivePort != 0 && (receivePort < 1 || receivePort > 65535) {
		return fmt.Errorf("invalid port: %d (must be 1-65535)", receivePort)
	}
	if receivePort != 0 && receiveListen != "" {
		return fmt.Errorf("cannot specify both --port and --listen")
	}
	if receiveRelay != "" && (receivePort != 0 || receiveListen != "") {
		return fmt.Errorf("cannot combine --relay with --port or --listen")
	}
	if receiveRelay != "" && receiveTokenFile == "" {
		return fmt.Errorf("--relay requires --token-file")
	}
	if receiveRelay == "" && receiveTokenFile != "" {
		return fmt.Errorf("--token-file requires --relay")
	}

	if receiveKeyDir != "" && (receiveKey != "" || receiveKeyFile != "") {
		return fmt.Errorf("cannot combine --key-dir with --key or --key-file")
	}
	noteKernelBuffers(os.Stderr)

	config := receiver.Config{
		OutputDir:      receiveOutput,
		MaxConnections: receiveMaxConnections,
		RunningHash:    receiveRunningHash,
		DepotRoot:      receiveDepot,
		Relay:          receiveRelay,
		OnDepotSend: func(ctx context.Context, conn transport.Framer, sessionID string, piece, block uint32, absPath string) error {
			snd := sender.NewSender(sender.Config{Connections: 1, PieceSize: int64(piece), BlockSize: int64(block)})
			return snd.SendOn(ctx, conn, sessionID, piece, block, absPath)
		},
	}
	if receiveKeyDir != "" {
		store, err := transport.LoadKeyStore(receiveKeyDir)
		if err != nil {
			return err
		}
		config.KeyStore = store
	} else {
		psk, err := loadPSK(receiveKey, receiveKeyFile)
		if err != nil {
			return err
		}
		config.PSK = psk
	}

	// Validate output directory
	info, err := os.Stat(receiveOutput)
	if err != nil {
		if os.IsNotExist(err) {
			// Create the output directory
			if err := os.MkdirAll(receiveOutput, 0755); err != nil {
				return fmt.Errorf("failed to create output directory: %w", err)
			}
		} else {
			return fmt.Errorf("failed to access output directory: %w", err)
		}
	} else if !info.IsDir() {
		return fmt.Errorf("output path is not a directory: %s", receiveOutput)
	}

	if receiveMaxConnections < 0 || receiveMaxConnections > 256 {
		return fmt.Errorf("--max-connections must be between 0 and 256 (0 = default 16)")
	}

	if receiveRelay != "" {
		tok, err := relaytoken.ParseFile(receiveTokenFile)
		if err != nil {
			return err
		}
		if receiveSlot != "" {
			id, err := relaytoken.ParseID(receiveSlot)
			if err != nil {
				return fmt.Errorf("--slot: %w", err)
			}
			tok.ID = id
		}
		config.RelayToken = tok
	}

	switch {
	case receiveRelay != "":
		// reverse-connect; no local bind
	case receiveListen != "":
		spec, err := receiver.ParseListenSpec(receiveListen)
		if err != nil {
			return err
		}
		config.Listen = spec
	case receivePort > 0:
		config.ListenAddr = fmt.Sprintf(":%d", receivePort)
	default:
		spec, err := receiver.ParseListenSpec(defaultListenSpec)
		if err != nil {
			return err
		}
		config.Listen = spec
	}

	// Set up progress tracking
	var progress *ProgressBar
	if receiveNoProgress {
		progress = NewDisabledProgressBar()
	} else {
		// We don't know total size yet, will be updated when transfer starts
		progress = NewProgressBar(0)
	}

	var lastPeer, lastCase string
	config.OnProgress = progress.Update
	var lastKey string
	config.OnStart = func(peerAddr, id, keyID, caseTag string, files int, total int64) {
		lastPeer = peerAddr
		lastCase = caseTag
		lastKey = keyID
		switch {
		case keyID != "" && caseTag != "":
			fmt.Print(i18n.T(i18n.KIncomingFull,
				peerAddr, id, keyID, caseTag, files, formatBytes(total)))
		case keyID != "":
			fmt.Print(i18n.T(i18n.KIncomingKey,
				peerAddr, id, keyID, files, formatBytes(total)))
		case caseTag != "":
			fmt.Print(i18n.T(i18n.KIncomingCase,
				peerAddr, id, caseTag, files, formatBytes(total)))
		default:
			fmt.Print(i18n.T(i18n.KIncoming,
				peerAddr, id, files, formatBytes(total)))
		}
	}
	config.OnStatus = func(msg string) {
		fmt.Println()
		fmt.Println(msg)
	}
	config.OnHashProgress = func(done, total int64, _ string) {
		fmt.Print(i18n.T(i18n.KHashedProgress, formatBytes(done), formatBytes(total)))
	}
	config.OnDigest = func(role string, d hash.FileDigest) {
		fmt.Println()
		fmt.Println(hash.FormatLine(role, d))
	}
	config.OnComplete = func(id string, total int64) {
		if total > 0 {
			progress.Update(total, total, "")
		}
		progress.Finish()
		if !receiveNoProgress {
			switch {
			case lastPeer != "" && lastKey != "" && lastCase != "":
				fmt.Print(i18n.T(i18n.KXferIDFull, id, lastKey, lastCase, lastPeer))
			case lastPeer != "" && lastCase != "":
				fmt.Print(i18n.T(i18n.KXferIDCase, id, lastCase, lastPeer))
			case lastPeer != "":
				fmt.Print(i18n.T(i18n.KXferIDFrom, id, lastPeer))
			default:
				fmt.Print(i18n.T(i18n.KXferID, id))
			}
			if !receiveOnce {
				progress.Reset()
				lastPeer = ""
				lastCase = ""
				lastKey = ""
				fmt.Println(i18n.T(i18n.KWaiting))
			}
		}
	}

	// Create receiver
	r := receiver.NewReceiver(config)
	if err := r.Listen(); err != nil {
		if receiveRelay == "" && receiveListen == "" && receivePort == 0 {
			return fmt.Errorf("%s: %w\n(need root/CAP_NET_BIND_SERVICE for 80/443, or pass --port / --listen)", i18n.T(i18n.KReceiveFailed), err)
		}
		return fmt.Errorf("%s: %w", i18n.T(i18n.KReceiveFailed), err)
	}

	// Set up context with cancellation on interrupt
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Print(i18n.T(i18n.KInterruptRecv))
		fmt.Println()
		cancel()
	}()

	// Print listen info
	if !receiveNoProgress {
		if config.KeyStore != nil {
			fmt.Print(i18n.T(i18n.KListeningKeys, r.BoundSummary(), receiveOutput, config.KeyStore.Len()))
		} else {
			fmt.Print(i18n.T(i18n.KListening, r.BoundSummary(), receiveOutput))
		}
		if receiveRelay != "" {
			fmt.Printf("Relaying via %s slot=%s\n", receiveRelay, config.RelayToken.ID)
		}
		sum := r.BoundSummary()
		if receiveRelay == "" && receivePort == 0 && receiveListen == "" && !strings.Contains(sum, "/443") {
			fmt.Println(i18n.T(i18n.KNoBind443))
		}
		if receiveOnce {
			fmt.Println(i18n.T(i18n.KOnce))
		}
		fmt.Println(i18n.T(i18n.KWaiting))
	}

	// Start receiving
	var receiveErr error
	if receiveOnce {
		receiveErr = r.ReceiveOne(ctx)
	} else {
		receiveErr = r.Start(ctx)
	}

	if receiveErr != nil && receiveErr != context.Canceled {
		return fmt.Errorf("%s: %w", i18n.T(i18n.KReceiveFailed), receiveErr)
	}
	if ctx.Err() != nil {
		// Interrupted: do not print a "Transfer complete" line.
		return nil
	}

	// Print summary
	progress.Finish()

	return nil
}
