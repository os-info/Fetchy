// Package docs serves the built-in manual: the README and guides embedded
// in the binary (manual.go at the repository root). It lists topics, reads
// one, renders it as plain text for a terminal, and writes the whole manual
// as one self-contained HTML file for printing or saving as PDF. The manual
// is English only; command help (fetchy <command> --help) is translated.
package docs

import (
	"strings"

	fetchy "github.com/os-info/Fetchy"
)

// Topic is one page of the manual.
type Topic struct {
	Name  string // what fetchy docs <topic> takes, e.g. "keys"
	Path  string // path inside the embedded files, e.g. "docs/HOWTO-keys.md"
	Title string // the page's first "# " heading
}

// order is the manual's reading order: overview first, then the guides.
var order = []struct{ name, path string }{
	{"overview", "README.md"},
	{"usage", "docs/USAGE.md"},
	{"keys", "docs/HOWTO-keys.md"},
	{"relay", "docs/HOWTO-relay.md"},
	{"tuning", "docs/tuning.md"},
}

// Topics lists the manual's pages in reading order.
func Topics() []Topic {
	out := make([]Topic, 0, len(order))
	for _, o := range order {
		b, err := fetchy.Manual.ReadFile(o.path)
		if err != nil {
			continue
		}
		out = append(out, Topic{Name: o.name, Path: o.path, Title: firstHeading(string(b))})
	}
	return out
}

// Read returns a topic and its Markdown. name is a topic name or the file
// name without .md ("HOWTO-keys", "README"), in any case.
func Read(name string) (Topic, string, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, t := range Topics() {
		base := strings.ToLower(strings.TrimSuffix(t.Path[strings.LastIndex(t.Path, "/")+1:], ".md"))
		if name == t.Name || name == base {
			b, err := fetchy.Manual.ReadFile(t.Path)
			if err != nil {
				return t, "", false
			}
			return t, string(b), true
		}
	}
	return Topic{}, "", false
}

// byPath finds the topic for an embedded file path.
func byPath(p string) (Topic, bool) {
	for _, t := range Topics() {
		if t.Path == p {
			return t, true
		}
	}
	return Topic{}, false
}

func firstHeading(md string) string {
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "# ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "# "))
		}
	}
	return ""
}
