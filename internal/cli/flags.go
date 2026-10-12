package cli

import (
	"fmt"
	"time"

	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/os-info/Fetchy/internal/nosleep"
	"github.com/spf13/cobra"
)

func registerTransferFlags(cmd *cobra.Command) {
	cmd.Flags().IntP("connections", "n", 4, "Parallel data streams (1-16, default 4)")
	cmd.Flags().Int("piece-size", 4, "Piece size in MiB, power of two 1-16 (default 4)")
	cmd.Flags().Int("block-size", 256, "Block size in KiB, power of two 16-1024, ≤ piece (default 256)")
	cmd.Flags().Int("keepalive", 120, "Silence before a keepalive write, seconds (0 disables, default 120)")
	cmd.Flags().Int("parallel", 4, "Alias for --connections")
	_ = cmd.Flags().MarkHidden("parallel")
	registerAllowSleepFlag(cmd)
	registerPersistFlag(cmd)
}

func registerPersistFlag(cmd *cobra.Command) {
	cmd.Flags().Bool("persist", false, i18n.PersistFlagEN)
}

func registerAllowSleepFlag(cmd *cobra.Command) {
	cmd.Flags().Bool("allow-sleep", false, "Permit idle OS sleep (default: hold sleep until the command exits)")
}

func holdIdleSleep(cmd *cobra.Command) func() {
	allow, _ := cmd.Flags().GetBool("allow-sleep")
	if allow {
		return func() {}
	}
	g := nosleep.Start()
	return g.Release
}

type transferOpts struct {
	Connections int
	PieceSize   int64
	BlockSize   int64
	Keepalive   time.Duration
	Persist     bool
}

func isPowerOfTwoInt(n int) bool {
	return n > 0 && n&(n-1) == 0
}

func transferOptsFromFlags(cmd *cobra.Command) (transferOpts, error) {
	if f := cmd.Flags().Lookup("chunk-size"); f != nil && cmd.Flags().Changed("chunk-size") {
		return transferOpts{}, fmt.Errorf("--chunk-size is removed; use --piece-size and --block-size")
	}

	conns, err := cmd.Flags().GetInt("connections")
	if err != nil {
		return transferOpts{}, err
	}
	if cmd.Flags().Changed("parallel") && !cmd.Flags().Changed("connections") {
		conns, err = cmd.Flags().GetInt("parallel")
		if err != nil {
			return transferOpts{}, err
		}
	}
	if conns < 1 || conns > 16 {
		return transferOpts{}, fmt.Errorf("--connections must be between 1 and 16")
	}

	pieceMiB, err := cmd.Flags().GetInt("piece-size")
	if err != nil {
		return transferOpts{}, err
	}
	if !isPowerOfTwoInt(pieceMiB) || pieceMiB < 1 || pieceMiB > 16 {
		return transferOpts{}, fmt.Errorf("--piece-size must be a power of two between 1 and 16")
	}

	blockKiB, err := cmd.Flags().GetInt("block-size")
	if err != nil {
		return transferOpts{}, err
	}
	if !isPowerOfTwoInt(blockKiB) || blockKiB < 16 || blockKiB > 1024 {
		return transferOpts{}, fmt.Errorf("--block-size must be a power of two between 16 and 1024")
	}

	pieceBytes := int64(pieceMiB) << 20
	blockBytes := int64(blockKiB) << 10
	if blockBytes > pieceBytes {
		return transferOpts{}, fmt.Errorf("--block-size must be ≤ --piece-size")
	}

	ka, err := cmd.Flags().GetInt("keepalive")
	if err != nil {
		return transferOpts{}, err
	}
	if ka < 0 {
		return transferOpts{}, fmt.Errorf("--keepalive must be >= 0")
	}
	// NewSender treats 0 as the 120s default. Negative disables.
	kaDur := time.Duration(ka) * time.Second
	if ka == 0 {
		kaDur = -1
	}

	persist, err := cmd.Flags().GetBool("persist")
	if err != nil {
		return transferOpts{}, err
	}

	return transferOpts{
		Connections: conns,
		PieceSize:   pieceBytes,
		BlockSize:   blockBytes,
		Keepalive:   kaDur,
		Persist:     persist,
	}, nil
}
