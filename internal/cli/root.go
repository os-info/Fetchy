package cli

import (
	"fmt"
	"os"

	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/os-info/Fetchy/pkg/version"
	"github.com/spf13/cobra"
)

// RootCmd is the base command for the CLI
var RootCmd = &cobra.Command{
	Use:           "fetchy",
	Short:         rootShort,
	Long:          i18n.RootLongEN,
	SilenceErrors: true,
	Version:       version.Version,
}

func init() {
	RootCmd.PersistentPreRun = func(cmd *cobra.Command, args []string) {
		cmd.SilenceUsage = true
		applyUILocale(cmd)
	}
	RootCmd.PersistentFlags().String("lang", "", "UI language (BCP-47); default FETCHY_LANG or LANG")
	origHelp := RootCmd.HelpFunc()
	RootCmd.SetHelpFunc(func(cmd *cobra.Command, args []string) {
		applyUILocale(cmd)
		origHelp(cmd, args)
	})
}

// Execute runs the root command
func Execute() {
	if err := RootCmd.Execute(); err != nil {
		fmt.Fprint(os.Stderr, i18n.T(i18n.KError, err))
		os.Exit(1)
	}
}
