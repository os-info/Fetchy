package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/os-info/Fetchy/internal/agent"
	"github.com/os-info/Fetchy/internal/cli"
)

func main() {
	// Check for embedded agent config -- if present, run as agent
	cfg := agent.GetEmbeddedConfig()
	if cfg.IsEmbedded() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-sigCh
			fmt.Fprintln(os.Stderr, "\nAgent interrupted, saving state...")
			cancel()
		}()

		runner := agent.NewRunner(cfg)
		if err := runner.Run(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "Agent error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// Normal CLI mode
	cli.Execute()
}
