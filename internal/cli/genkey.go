package cli

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/os-info/Fetchy/internal/transport"
	"github.com/spf13/cobra"
)

var genkeyCmd = &cobra.Command{
	Use:     "genkey",
	Short:   genkeyShort,
	Long:    genkeyLong,
	Example: genkeyExample,
	RunE:    runGenkey,
}

var (
	genkeyLength int
	genkeyOutput string
	genkeyHex    bool
)

func init() {
	genkeyCmd.Flags().IntVarP(&genkeyLength, "length", "l", 32, "Raw entropy bytes before encoding (16-1024, default 32)")
	genkeyCmd.Flags().StringVarP(&genkeyOutput, "output", "o", "", "Write the key (mode 0600); default is stdout")
	genkeyCmd.Flags().BoolVar(&genkeyHex, "hex", false, "Encode as hex instead of base64")

	RootCmd.AddCommand(genkeyCmd)
}

func runGenkey(cmd *cobra.Command, args []string) error {
	// Validate length
	if genkeyLength < 16 {
		return fmt.Errorf("key length must be at least 16 bytes")
	}
	if genkeyLength > 1024 {
		return fmt.Errorf("key length must not exceed 1024 bytes")
	}

	// Generate the PSK
	psk, err := transport.GeneratePSK(genkeyLength)
	if err != nil {
		return fmt.Errorf("failed to generate key: %w", err)
	}

	// Encode the key
	var encoded string
	if genkeyHex {
		encoded = hex.EncodeToString(psk)
	} else {
		encoded = base64.StdEncoding.EncodeToString(psk)
	}

	// Output the key
	if genkeyOutput != "" {
		// Write to file
		if err := os.WriteFile(genkeyOutput, []byte(encoded+"\n"), 0600); err != nil {
			return fmt.Errorf("failed to write key file: %w", err)
		}
		fmt.Printf("Key written to %s\n", genkeyOutput)
	} else {
		// Print to stdout
		fmt.Println(encoded)
	}

	return nil
}
