package docs

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

func TestTopics_AllEmbeddedInOrder(t *testing.T) {
	want := []string{"overview", "usage", "keys", "relay", "tuning"}
	got := Topics()
	if len(got) != len(want) {
		t.Fatalf("topics = %v, want %v", got, want)
	}
	for i, tp := range got {
		if tp.Name != want[i] {
			t.Errorf("topic %d = %s, want %s", i, tp.Name, want[i])
		}
		if tp.Title == "" {
			t.Errorf("%s has no # title", tp.Name)
		}
		if _, md, ok := Read(tp.Name); !ok || len(md) < 200 {
			t.Errorf("%s: read ok=%v len=%d", tp.Name, ok, len(md))
		}
	}
}

func TestRead_ByFileNameAndUnknown(t *testing.T) {
	for _, name := range []string{"HOWTO-keys", "readme", " Usage ", "TUNING"} {
		if _, _, ok := Read(name); !ok {
			t.Errorf("Read(%q) not found", name)
		}
	}
	if _, _, ok := Read("nope"); ok {
		t.Error("unknown topic found")
	}
}

func TestRenderTerminal(t *testing.T) {
	md := "# Title\n\nSee **bold** and `code` in [keys](HOWTO-keys.md).\n\n## Part\n\n```sh\nfetchy  send x\n```\n\n| a | b |\n| --- | --- |\n| 1 | 2 |\n"
	got := RenderTerminal(md)
	for _, want := range []string{"TITLE\n=====", "Part\n----", "See bold and code in keys (HOWTO-keys.md).", "    fetchy  send x", "| 1 | 2 |"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, bad := range []string{"**", "```", "| --- |"} {
		if strings.Contains(got, bad) {
			t.Errorf("left %q in:\n%s", bad, got)
		}
	}
}

func manual(t *testing.T) string {
	t.Helper()
	var b bytes.Buffer
	if err := WriteHTML(&b, Stamp{Version: "v9.8.7", Commit: "abc1234", BuildDate: "2026-12-01T10:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestWriteHTML_StampedWithContents(t *testing.T) {
	h := manual(t)
	for _, want := range []string{
		"<!DOCTYPE html>", "<title>Fetchy manual v9.8.7</title>",
		"v9.8.7, commit abc1234, built 2026-12-01T10:00:00Z",
		`<nav class="toc">`, `<a href="#keys">HOWTO: customer keys on one collector</a>`,
		`<section class="topic" id="tuning">`, "@media print", "<table>",
	} {
		if !strings.Contains(h, want) {
			t.Errorf("manual lacks %q", want)
		}
	}
	for _, tp := range Topics() {
		if !strings.Contains(h, `<a href="#`+tp.Name+`">`) {
			t.Errorf("contents lack %s", tp.Name)
		}
	}
}

func TestWriteHTML_SelfContained(t *testing.T) {
	h := manual(t)
	for _, bad := range []string{"<script", "<link", "<img", "<iframe", "src=", "@import", "url("} {
		if strings.Contains(h, bad) {
			t.Errorf("manual contains %q: it must load nothing", bad)
		}
	}
	// Relative links to files outside the manual become text.
	for _, bad := range []string{`href="CHANGELOG.md"`, `href="LICENSE"`, `href="docs/`, `.md"`, `.md#`} {
		if strings.Contains(h, bad) {
			t.Errorf("manual links outside itself: %q", bad)
		}
	}
}

var (
	reID   = regexp.MustCompile(`\sid="([^"]+)"`)
	reHref = regexp.MustCompile(`href="#([^"]*)"`)
)

func TestWriteHTML_AnchorsResolve(t *testing.T) {
	h := manual(t)
	ids := map[string]int{}
	for _, m := range reID.FindAllStringSubmatch(h, -1) {
		ids[m[1]]++
	}
	for id, n := range ids {
		if n > 1 {
			t.Errorf("id %q used %d times", id, n)
		}
	}
	hrefs := reHref.FindAllStringSubmatch(h, -1)
	if len(hrefs) < 20 {
		t.Fatalf("only %d anchors", len(hrefs))
	}
	for _, m := range hrefs {
		if ids[m[1]] == 0 {
			t.Errorf("anchor #%s has no target", m[1])
		}
	}
	// README links docs/HOWTO-keys.md; USAGE links HOWTO-relay.md.
	for _, want := range []string{`href="#keys"`, `href="#relay"`, `href="#usage"`} {
		if !strings.Contains(h, want) {
			t.Errorf("cross-topic link %s missing", want)
		}
	}
}

func TestWriteHTML_Deterministic(t *testing.T) {
	first, second := manual(t), manual(t)
	if first != second {
		t.Fatal("two renders differ")
	}
}

func TestResolve(t *testing.T) {
	cases := []struct{ from, dest, want string }{
		{"README.md", "docs/USAGE.md", "usage"},
		{"README.md", "docs/HOWTO-keys.md#layout", "keys-layout"},
		{"docs/USAGE.md", "HOWTO-relay.md", "relay"},
		{"docs/HOWTO-keys.md", "../README.md", "overview"},
		{"docs/USAGE.md", "#resume", "usage-resume"},
	}
	for _, c := range cases {
		got, ok := resolve(c.from, c.dest)
		if !ok || got != c.want {
			t.Errorf("resolve(%s, %s) = %q %v, want %q", c.from, c.dest, got, ok, c.want)
		}
	}
	for _, dest := range []string{"CHANGELOG.md", "https://osinfo.com", "docs/README.md", "mailto:a@b"} {
		if got, ok := resolve("README.md", dest); ok {
			t.Errorf("resolve(README.md, %s) = %q, want not in manual", dest, got)
		}
	}
}
