package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/os-info/Fetchy/internal/i18n"
	"golang.org/x/text/language"
)

// runDocsCmd runs fetchy with args and resets the docs flags, which cobra
// keeps between Execute calls.
func runDocsCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	reset := func() {
		docsHTML, docsMan, docsRaw, docsNoPager = "", "", false, false
		_ = RootCmd.Flags().Set("help", "false")
		_ = docsCmd.Flags().Set("help", "false")
	}
	reset()
	t.Cleanup(reset)
	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs(append([]string{"--lang", "en"}, args...))
	err := RootCmd.Execute()
	return buf.String(), err
}

func TestDocs_ListsTopics(t *testing.T) {
	t.Setenv("FETCHY_LANG", "en")
	out, err := runDocsCmd(t, "docs")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"overview", "usage", "keys", "relay", "tuning", "--html", "--man"} {
		if !strings.Contains(out, want) {
			t.Errorf("topic list lacks %q:\n%s", want, out)
		}
	}
}

func TestDocs_ReadTopic(t *testing.T) {
	t.Setenv("FETCHY_LANG", "en")
	out, err := runDocsCmd(t, "docs", "keys")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "HOWTO: CUSTOMER KEYS ON ONE COLLECTOR") || strings.Contains(out, "```") {
		t.Errorf("keys not rendered for the terminal:\n%.400s", out)
	}
	raw, err := runDocsCmd(t, "docs", "--raw", "relay")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, "# HOWTO: reverse-connect relay") {
		t.Errorf("--raw is not the Markdown source:\n%.200s", raw)
	}
	if _, err := runDocsCmd(t, "docs", "nope"); err == nil || !strings.Contains(err.Error(), "fetchy docs") {
		t.Errorf("unknown topic error = %v", err)
	}
}

func TestDocs_HTMLAndMan(t *testing.T) {
	t.Setenv("FETCHY_LANG", "en")
	dir := t.TempDir()
	html := filepath.Join(dir, "manual.html")
	man := filepath.Join(dir, "man")
	out, err := runDocsCmd(t, "docs", "--html", html, "--man", man)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b, err := os.ReadFile(html)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<title>Fetchy manual", `<nav class="toc">`, `id="tuning"`} {
		if !bytes.Contains(b, []byte(want)) {
			t.Errorf("manual lacks %q", want)
		}
	}
	for _, page := range []string{"fetchy.1", "fetchy-send.1", "fetchy-receive.1", "fetchy-docs.1"} {
		p, err := os.ReadFile(filepath.Join(man, page))
		if err != nil {
			t.Errorf("man page %s: %v", page, err)
			continue
		}
		if !bytes.Contains(p, []byte(".TH \"FETCHY\" \"1\"")) {
			t.Errorf("%s has no FETCHY(1) header:\n%.200s", page, p)
		}
	}
	if _, err := runDocsCmd(t, "docs", "--html", html, "keys"); err == nil {
		t.Error("--html with a topic must be refused")
	}
	stdout, err := runDocsCmd(t, "docs", "--html", "-")
	if err != nil || !strings.HasPrefix(stdout, "<!DOCTYPE html>") {
		t.Errorf("--html - wrote %.80q, err %v", stdout, err)
	}
}

// The docs command's help is translated like every other command; the
// manual itself stays English.
func TestDocs_HelpTranslated(t *testing.T) {
	t.Cleanup(func() { i18n.Set(language.English) })
	for _, tag := range []language.Tag{
		language.Russian, language.German, language.French, language.Spanish,
		language.SimplifiedChinese, language.MustParse("pt-BR"),
		language.Japanese, language.Korean, language.Italian,
	} {
		i18n.Set(tag)
		if i18n.T(docsShort) == docsShort {
			t.Errorf("%s: docs short help still English", tag)
		}
		if i18n.T(docsLong) == docsLong {
			t.Errorf("%s: docs long help still English", tag)
		}
	}
}
