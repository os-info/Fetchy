package cli

import (
	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/spf13/cobra"
)

func applyUILocale(cmd *cobra.Command) {
	lang := ""
	if cmd != nil {
		root := cmd.Root()
		if f := root.PersistentFlags().Lookup("lang"); f != nil && f.Value.String() != "" {
			lang = f.Value.String()
		}
	}
	if lang != "" {
		i18n.Set(i18n.Parse(lang))
	} else {
		i18n.Set(i18n.FromEnv())
	}
	applyHelpLocale()
}

func applyHelpLocale() {
	RootCmd.Short = i18n.T(rootShort)
	RootCmd.Long = i18n.T(i18n.RootLongEN)
	sendCmd.Short = i18n.T(sendShort)
	sendCmd.Long = i18n.T(sendLong)
	sendCmd.Example = i18n.T(sendExample)
	receiveCmd.Short = i18n.T(receiveShort)
	receiveCmd.Long = i18n.T(receiveLong)
	receiveCmd.Example = i18n.T(receiveExample)
	acquireCmd.Short = i18n.T(acquireShort)
	acquireCmd.Long = i18n.T(acquireLong)
	acquireCmd.Example = i18n.T(acquireExample)
	genkeyCmd.Short = i18n.T(genkeyShort)
	genkeyCmd.Long = i18n.T(genkeyLong)
	genkeyCmd.Example = i18n.T(genkeyExample)
	tokengenCmd.Short = i18n.T(tokengenShort)
	tokengenCmd.Long = i18n.T(tokengenLong)
	tokengenCmd.Example = i18n.T(tokengenExample)
	verifyCmd.Short = i18n.T(verifyShort)
	verifyCmd.Long = i18n.T(verifyLong)
	verifyCmd.Example = i18n.T(verifyExample)
	generateCmd.Short = i18n.T(generateShort)
	generateCmd.Long = i18n.T(generateLong)
	generateCmd.Example = i18n.T(generateExample)
	recoverCmd.Short = i18n.T(recoverShort)
	recoverCmd.Long = i18n.T(recoverLong)
	recoverCmd.Example = i18n.T(recoverExample)
	getCmd.Short = i18n.T(getShort)
	getCmd.Long = i18n.T(getLong)
	getCmd.Example = i18n.T(getExample)
	redirectCmd.Short = i18n.T(redirectShort)
	redirectCmd.Long = i18n.T(redirectLong)
	redirectCmd.Example = i18n.T(redirectExample)
	relayCmd.Short = i18n.T(relayShort)
	relayCmd.Long = i18n.T(relayLong)
	relayCmd.Example = i18n.T(relayExample)
	versionCmd.Short = i18n.T(versionShort)
	versionCmd.Long = i18n.T(versionLong)
	docsCmd.Short = i18n.T(docsShort)
	docsCmd.Long = i18n.T(docsLong)
	allowSleep := i18n.T(i18n.AllowSleepFlagEN)
	persist := i18n.T(i18n.PersistFlagEN)
	for _, c := range []*cobra.Command{sendCmd, acquireCmd, getCmd} {
		if f := c.Flags().Lookup("allow-sleep"); f != nil {
			f.Usage = allowSleep
		}
		if f := c.Flags().Lookup("persist"); f != nil {
			f.Usage = persist
		}
	}
}
