package i18n

import "golang.org/x/text/language"

// AllowSleepFlagEN is cobra Usage for --allow-sleep (flag name stays English).
const AllowSleepFlagEN = "Permit idle OS sleep (default: hold sleep until the command exits)"

// PersistFlagEN is cobra Usage for --persist (flag name stays English).
const PersistFlagEN = "Keep redialing with backoff until the transfer completes (Ctrl-C still cancels)"

func init() {
	register(language.Russian, cmdRU)
	register(language.German, cmdDE)
	register(language.French, cmdFR)
	register(language.Spanish, cmdES)
	register(language.SimplifiedChinese, cmdZH)
	register(language.MustParse("pt-BR"), cmdPT)
	register(language.Japanese, cmdJA)
	register(language.Korean, cmdKO)
	register(language.Italian, cmdIT)
}
