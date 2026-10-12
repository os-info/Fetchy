package cli

import (
	"fmt"

	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/os-info/Fetchy/pkg/version"
	"github.com/spf13/cobra"
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: versionShort,
	Long:  versionLong,
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("fetchy %s (commit: %s, built: %s)\n%s\n",
			version.Version, version.GitCommit, version.BuildTime,
			i18n.T(i18n.KBuiltBy))
	},
}

func init() {
	RootCmd.AddCommand(versionCmd)
}
