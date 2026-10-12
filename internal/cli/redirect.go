package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/redirect"
	"github.com/spf13/cobra"
)

var (
	redirectFront  string
	redirectBack   string
	redirectMaxCon int
)

var redirectCmd = &cobra.Command{
	Use:     "redirect",
	Short:   redirectShort,
	Long:    redirectLong,
	Example: redirectExample,
	RunE:    runRedirect,
}

func init() {
	redirectCmd.Flags().StringVar(&redirectFront, "front", "tcp/443,tcp/80", "Listen spec on this host (tcp only)")
	redirectCmd.Flags().StringVar(&redirectBack, "backend", "", "Collector host or host:port (required)")
	redirectCmd.Flags().IntVar(&redirectMaxCon, "max-connections", 256, "Max spliced TCP connections (1-4096)")
	_ = redirectCmd.MarkFlagRequired("backend")
	RootCmd.AddCommand(redirectCmd)
}

func runRedirect(cmd *cobra.Command, args []string) error {
	if redirectMaxCon < 1 || redirectMaxCon > 4096 {
		return fmt.Errorf("--max-connections must be between 1 and 4096")
	}
	spec, err := receiver.ParseListenSpec(redirectFront)
	if err != nil {
		return fmt.Errorf("--front: %w", err)
	}
	if _, err := pathfind.ParseEndpoint(redirectBack); err != nil {
		return fmt.Errorf("--backend: %w", err)
	}
	r, err := redirect.New(redirect.Config{
		Listen:   spec,
		Backend:  redirectBack,
		MaxConns: redirectMaxCon,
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
	// Wait until bound or Start failed.
	for r.FirstAddr() == "" {
		select {
		case err := <-errCh:
			return err
		case <-time.After(10 * time.Millisecond):
		}
	}
	fmt.Print(i18n.T(i18n.KRedirecting, r.Bound()))
	err = <-errCh
	if err == context.Canceled {
		return nil
	}
	return err
}
