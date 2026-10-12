package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/os-info/Fetchy/internal/getter"
	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/spf13/cobra"
)

var (
	getFrom    string
	getKey     string
	getKeyFile string
	getKeyID   string
	getOut     string
	getList    bool
)

var getCmd = &cobra.Command{
	Use:     "get [path]",
	Short:   getShort,
	Long:    getLong,
	Example: getExample,
	RunE:    runGet,
}

func init() {
	registerAllowSleepFlag(getCmd)
	getCmd.Flags().StringVar(&getFrom, "from", "", "Depot host (same as send --to)")
	getCmd.Flags().StringVarP(&getKey, "key", "k", "", "PSK (prefer --key-file)")
	getCmd.Flags().StringVar(&getKeyFile, "key-file", "", "Read PSK from file")
	getCmd.Flags().StringVar(&getKeyID, "key-id", "", "SNI tenant id")
	getCmd.Flags().StringVarP(&getOut, "output", "o", ".", "Directory to write the file")
	getCmd.Flags().BoolVar(&getList, "list", false, "List locker paths instead of downloading")
	_ = getCmd.MarkFlagRequired("from")
	RootCmd.AddCommand(getCmd)
}

func runGet(cmd *cobra.Command, args []string) error {
	defer holdIdleSleep(cmd)()
	psk, err := loadPSK(getKey, getKeyFile)
	if err != nil {
		return err
	}
	keyID, err := resolveKeyID(getKeyID, getKeyFile)
	if err != nil {
		return err
	}
	cfg := getter.Config{Address: getFrom, PSK: psk, KeyID: keyID, Output: getOut}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		cancel()
	}()

	if getList {
		ents, err := getter.List(ctx, cfg)
		if err != nil {
			return err
		}
		for _, e := range ents {
			kind := "f"
			if e.Dir {
				kind = "d"
			}
			fmt.Printf("%s\t%d\t%s\n", kind, e.Size, e.Path)
		}
		return nil
	}
	if len(args) != 1 {
		return fmt.Errorf("get: path required (or use --list)")
	}
	if err := getter.Get(ctx, cfg, args[0]); err != nil {
		return err
	}
	fmt.Println(i18n.T(i18n.KGot, args[0], getOut))
	return nil
}
