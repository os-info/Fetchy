package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/os-info/Fetchy/internal/i18n"
	"golang.org/x/text/language"
)

func TestCommandLongsTranslated(t *testing.T) {
	langs := []language.Tag{
		language.Russian, language.German, language.French, language.Spanish,
		language.SimplifiedChinese, language.MustParse("pt-BR"),
		language.Japanese, language.Korean, language.Italian,
	}
	pages := []struct {
		name string
		en   string
	}{
		{"send", sendLong},
		{"acquire", acquireLong},
		{"get", getLong},
		{"generate-agent", generateLong},
	}
	for _, tag := range langs {
		i18n.Set(tag)
		for _, p := range pages {
			got := i18n.T(p.en)
			if got == p.en {
				t.Errorf("%s %s help still English", tag, p.name)
			}
		}
	}
	i18n.Set(language.English)
}

func TestHelp_ManPageSections(t *testing.T) {
	t.Setenv("FETCHY_LANG", "en")
	t.Setenv("LANG", "C")
	t.Setenv("LC_ALL", "C")
	i18n.Set(language.English)
	applyHelpLocale()

	cases := []struct {
		args     []string
		contains []string
	}{
		{[]string{"--lang", "en", "--help"}, []string{"send", "receive", "redirect", "relay", "tokengen", "get", "Addressing", "Keys", "fetchy <command> --help", "osinfo.com", "Apache", "--key-dir", "--lang", "zh-Hans", "HOWTO-relay"}},
		{[]string{"--lang", "en", "send", "--help"}, []string{"--to host", "--case", "Resume", "seeks past", "--digest", "BH_PSK", "pathfind", "--log", "collect.osinfo.com", "--exclude", "HOWTO-keys", "--slot", "--allow-sleep", "--persist"}},
		{[]string{"--lang", "ru", "send", "--help"}, []string{"Resume scan", "Простой-сон", "--allow-sleep", "Разрешить простой-сон"}},
		{[]string{"--lang", "de", "send", "--help"}, []string{"Resume scan", "Leerlauf-Schlaf", "--allow-sleep"}},
		{[]string{"--lang", "zh-Hans", "send", "--help"}, []string{"Resume scan", "空闲睡眠", "--allow-sleep"}},
		{[]string{"--lang", "fr", "send", "--help"}, []string{"Resume scan", "Veille", "--allow-sleep"}},
		{[]string{"--lang", "ja", "send", "--help"}, []string{"Resume scan", "アイドルスリープ", "--allow-sleep"}},
		{[]string{"--lang", "en", "receive", "--help"}, []string{"tcp/443", "--max-connections", ".fetchy-state", "--once", "--key-dir", "transfers.jsonl", "--depot", "Enrolling a customer", "default.key", "HOWTO-keys", "--relay", "HOWTO-relay"}},
		{[]string{"--lang", "en", "get", "--help"}, []string{"--from", "--list", "--depot", "redirect", "--allow-sleep"}},
		{[]string{"--lang", "en", "send", "--help"}, []string{"--key-id"}},
		{[]string{"--lang", "en", "acquire", "--help"}, []string{"--list-disks", "--to", "--output", "wire manifest", "triage", "Linux only", "does not unlock", "--allow-sleep"}},
		{[]string{"--lang", "en", "genkey", "--help"}, []string{"base64", "chmod 600", "--hex", "HOWTO-keys", "/etc/fetchy/keys/acme.key"}},
		{[]string{"--lang", "en", "tokengen", "--help"}, []string{"fetchy-relay-token-v1", "chmod 600", "HOWTO-relay", "--token-dir"}},
		{[]string{"--lang", "en", "verify", "--help"}, []string{"manifest", "<case>"}},
		{[]string{"--lang", "en", "generate-agent", "--help"}, []string{"--server", "--patch", "embedded", "Linux experimental", "idle OS sleep"}},
		{[]string{"--lang", "en", "recover", "--help"}, []string{"--extract-mft", "--carve", "--read-sectors"}},
		{[]string{"--lang", "en", "redirect", "--help"}, []string{"--backend", "--front", "PSK", "Spectrum"}},
		{[]string{"--lang", "en", "relay", "--help"}, []string{"token-dir", "tokengen", "PSK", "HOWTO-relay"}},
		{[]string{"--lang", "en", "version", "--help"}, []string{"git commit", "build time", "osinfo.com"}},
		{[]string{"--lang", "ru", "--help"}, []string{"передаёт", "osinfo.com", "--key-dir", "Язык"}},
		{[]string{"--lang", "de", "--help"}, []string{"überträgt", "Befehle", "Sprache"}},
		{[]string{"--lang", "fr", "--help"}, []string{"transfère", "Commandes", "Langue"}},
		{[]string{"--lang", "es", "--help"}, []string{"transfiere", "Comandos", "Idioma"}},
		{[]string{"--lang", "zh-Hans", "--help"}, []string{"预共享", "命令", "语言"}},
		{[]string{"--lang", "pt-BR", "--help"}, []string{"transfere", "Comandos", "Idioma"}},
		{[]string{"--lang", "ja", "--help"}, []string{"事前共有", "コマンド", "言語"}},
		{[]string{"--lang", "ko", "--help"}, []string{"사전 공유", "명령", "언어"}},
		{[]string{"--lang", "it", "--help"}, []string{"trasferisce", "Comandi", "Lingua"}},
	}
	for _, tc := range cases {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			buf := new(bytes.Buffer)
			RootCmd.SetOut(buf)
			RootCmd.SetErr(buf)
			RootCmd.SetArgs(tc.args)
			if err := RootCmd.Execute(); err != nil {
				t.Fatalf("help: %v\n%s", err, buf.String())
			}
			got := buf.String()
			for _, want := range tc.contains {
				if !strings.Contains(got, want) {
					t.Errorf("help missing %q\n%s", want, got)
				}
			}
		})
	}
}
