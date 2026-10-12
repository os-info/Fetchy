package cli

import (
	"fmt"
	"os"

	"github.com/os-info/Fetchy/internal/relaytoken"
	"github.com/os-info/Fetchy/internal/transport"
	"github.com/spf13/cobra"
)

var tokengenCmd = &cobra.Command{
	Use:     "tokengen",
	Short:   tokengenShort,
	Long:    tokengenLong,
	Example: tokengenExample,
	RunE:    runTokengen,
}

var (
	tokengenLength int
	tokengenOutput string
	tokengenHex    bool
)

func init() {
	tokengenCmd.Flags().IntVarP(&tokengenLength, "length", "l", 32, "Raw entropy bytes before encoding (16-1024, default 32)")
	tokengenCmd.Flags().StringVarP(&tokengenOutput, "output", "o", "", "Write the token (mode 0600); default is stdout")
	tokengenCmd.Flags().BoolVar(&tokengenHex, "hex", false, "Encode the secret as hex instead of base64")

	RootCmd.AddCommand(tokengenCmd)
}

func runTokengen(cmd *cobra.Command, args []string) error {
	if tokengenLength < 16 {
		return fmt.Errorf("token length must be at least 16 bytes")
	}
	if tokengenLength > 1024 {
		return fmt.Errorf("token length must not exceed 1024 bytes")
	}

	secret, err := transport.GeneratePSK(tokengenLength)
	if err != nil {
		return fmt.Errorf("failed to generate token: %w", err)
	}
	raw, err := relaytoken.Format(secret, tokengenHex)
	if err != nil {
		return err
	}

	if tokengenOutput != "" {
		if err := os.WriteFile(tokengenOutput, raw, 0600); err != nil {
			return fmt.Errorf("failed to write token file: %w", err)
		}
		fmt.Printf("Token written to %s\n", tokengenOutput)
		return nil
	}
	_, err = cmd.OutOrStdout().Write(raw)
	return err
}
