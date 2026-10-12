package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/relay"
	"github.com/os-info/Fetchy/internal/relaytoken"
	"github.com/spf13/cobra"
)

var (
	relayFront     string
	relayTokenDir  string
	relayTokenFile string
	relayMaxCon    int
)

var relayCmd = &cobra.Command{
	Use:     "relay",
	Short:   relayShort,
	Long:    relayLong,
	Example: relayExample,
	RunE:    runRelay,
}

func init() {
	relayCmd.Flags().StringVar(&relayFront, "front", "tcp/443,tcp/80", "Listen spec on this host (tcp only)")
	relayCmd.Flags().StringVar(&relayTokenDir, "token-dir", "", "Directory of *.token files (one per collector)")
	relayCmd.Flags().StringVar(&relayTokenFile, "token-file", "", "Single token file (exclusive with --token-dir)")
	relayCmd.Flags().IntVar(&relayMaxCon, "max-connections", 256, "Max spliced TCP connections (1-4096)")
	RootCmd.AddCommand(relayCmd)
}

func runRelay(cmd *cobra.Command, args []string) error {
	if relayMaxCon < 1 || relayMaxCon > 4096 {
		return fmt.Errorf("--max-connections must be between 1 and 4096")
	}
	if relayTokenDir != "" && relayTokenFile != "" {
		return fmt.Errorf("cannot combine --token-dir with --token-file")
	}
	var store *relaytoken.Store
	switch {
	case relayTokenDir != "":
		s, err := relaytoken.LoadStore(relayTokenDir)
		if err != nil {
			return err
		}
		store = s
	case relayTokenFile != "":
		tok, err := relaytoken.ParseFile(relayTokenFile)
		if err != nil {
			return err
		}
		store = relaytoken.StoreFromToken(tok)
	default:
		return fmt.Errorf("relay requires --token-dir or --token-file")
	}
	spec, err := receiver.ParseListenSpec(relayFront)
	if err != nil {
		return fmt.Errorf("--front: %w", err)
	}
	if len(spec.UDP) > 0 {
		return fmt.Errorf("relay: UDP/QUIC splice is not implemented; use tcp/443,tcp/80")
	}
	r, err := relay.New(relay.Config{
		ListenTCP: spec.TCP,
		Tokens:    store,
		MaxConns:  relayMaxCon,
	})
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		fmt.Println(i18n.T(i18n.KInterruptRedir))
		cancel()
	}()

	errCh := make(chan error, 1)
	go func() { errCh <- r.Start(ctx) }()
	for r.FirstAddr() == "" {
		select {
		case err := <-errCh:
			return err
		case <-time.After(10 * time.Millisecond):
		}
	}
	fmt.Printf("Relaying %s tokens=%d (no customer PSK)\n", r.Bound(), store.Len())
	err = <-errCh
	if err == context.Canceled {
		return nil
	}
	return err
}
