package docs

import (
	"bytes"
	"fmt"
	"html"
	"io"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
)

// Stamp identifies the build a manual was written from; it is printed on
// the cover so a printed or saved copy says which release it describes.
type Stamp struct {
	Version   string // e.g. "v1.4.5"
	Commit    string
	BuildDate string
}

// heading is one entry of the table of contents.
type heading struct {
	level int
	id    string
	text  string
}

// WriteHTML writes the whole manual as one self-contained HTML file: a
// cover stamped with the build, a table of contents, then every topic. It
// has no scripts and loads nothing: the styles are inline, links between
// topics are anchors, and links to files outside the manual become plain
// text, as do images. Raw HTML in the Markdown is not passed through.
func WriteHTML(w io.Writer, st Stamp) error {
	md := goldmark.New(
		goldmark.WithExtensions(extension.Table, extension.Strikethrough),
		goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	)
	var body bytes.Buffer
	var toc []struct {
		t     Topic
		heads []heading
	}
	for _, t := range Topics() {
		_, src, ok := Read(t.Name)
		if !ok {
			return fmt.Errorf("docs: topic %s is missing from the build", t.Name)
		}
		ids := &prefixIDs{prefix: t.Name, seen: map[string]int{}}
		ctx := parser.NewContext(parser.WithIDs(ids))
		doc := md.Parser().Parse(text.NewReader([]byte(src)), parser.WithContext(ctx))
		heads := relink(doc, []byte(src), t)
		fmt.Fprintf(&body, "<section class=\"topic\" id=\"%s\">\n", html.EscapeString(t.Name))
		if err := md.Renderer().Render(&body, []byte(src), doc); err != nil {
			return fmt.Errorf("docs: render %s: %w", t.Name, err)
		}
		body.WriteString("</section>\n")
		toc = append(toc, struct {
			t     Topic
			heads []heading
		}{t, heads})
	}

	var b bytes.Buffer
	stamp := strings.TrimSpace(st.Version)
	if st.Commit != "" {
		stamp += ", commit " + st.Commit
	}
	if st.BuildDate != "" {
		stamp += ", built " + st.BuildDate
	}
	fmt.Fprintf(&b, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="fetchy docs --html">
<title>Fetchy manual %s</title>
<style>%s</style>
</head>
<body>
<header class="cover">
<h1 class="title">Fetchy manual</h1>
<p class="stamp">%s</p>
<p class="hint">Written by <code>fetchy docs --html</code> from the documentation built into this program. Print it, or save it as PDF from the browser's print dialog. Command help: <code>fetchy &lt;command&gt; --help</code>.</p>
</header>
<nav class="toc">
<h2>Contents</h2>
<ol>
`, html.EscapeString(st.Version), css, html.EscapeString(stamp))
	for _, e := range toc {
		fmt.Fprintf(&b, "<li><a href=\"#%s\">%s</a>", html.EscapeString(e.t.Name), html.EscapeString(e.t.Title))
		var subs []heading
		for _, h := range e.heads {
			if h.level == 2 {
				subs = append(subs, h)
			}
		}
		if len(subs) > 0 {
			b.WriteString("\n<ol>\n")
			for _, h := range subs {
				fmt.Fprintf(&b, "<li><a href=\"#%s\">%s</a></li>\n", html.EscapeString(h.id), html.EscapeString(h.text))
			}
			b.WriteString("</ol>\n")
		}
		b.WriteString("</li>\n")
	}
	b.WriteString("</ol>\n</nav>\n<main>\n")
	b.Write(body.Bytes())
	fmt.Fprintf(&b, "</main>\n<footer><p>%s</p></footer>\n</body>\n</html>\n", html.EscapeString("Fetchy manual, "+stamp))
	_, err := w.Write(b.Bytes())
	return err
}

// relink rewrites the links of one topic and collects its headings. A
// relative link to another page of the manual becomes an anchor into it; a
// relative link to any other file becomes its text, since the file is not
// in the manual. Absolute URLs and in-page anchors are kept.
func relink(doc ast.Node, src []byte, t Topic) []heading {
	var heads []heading
	var drop []ast.Node
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n := n.(type) {
		case *ast.Heading:
			id, _ := n.AttributeString("id")
			idb, _ := id.([]byte)
			heads = append(heads, heading{level: n.Level, id: string(idb), text: plainText(n, src)})
		case *ast.Link:
			dest := string(n.Destination)
			switch target, ok := resolve(t.Path, dest); {
			case ok:
				n.Destination = []byte("#" + target)
			case isRelative(dest):
				drop = append(drop, n)
			}
		case *ast.Image:
			// The manual loads nothing; an image becomes its alt text.
			drop = append(drop, n)
		}
		return ast.WalkContinue, nil
	})
	for _, l := range drop {
		parent := l.Parent()
		for c := l.FirstChild(); c != nil; {
			next := c.NextSibling()
			parent.InsertBefore(parent, l, c)
			c = next
		}
		parent.RemoveChild(parent, l)
	}
	return heads
}

// resolve maps a link in the page at from to an anchor in the manual: the
// topic's section, or a heading in it. ok is false when the target is not a
// page of the manual.
func resolve(from, dest string) (anchor string, ok bool) {
	if !isRelative(dest) {
		return "", false
	}
	if strings.HasPrefix(dest, "#") {
		// An anchor in the same page: the page's IDs carry its topic prefix.
		t, found := byPath(from)
		if !found || len(dest) == 1 {
			return "", false
		}
		return t.Name + "-" + dest[1:], true
	}
	file, frag, _ := strings.Cut(dest, "#")
	file, err := url.PathUnescape(file)
	if err != nil {
		return "", false
	}
	t, found := byPath(path.Clean(path.Join(path.Dir(from), file)))
	if !found {
		return "", false
	}
	if frag != "" {
		return t.Name + "-" + frag, true
	}
	return t.Name, true
}

func isRelative(dest string) bool {
	if dest == "" {
		return false
	}
	u, err := url.Parse(dest)
	return err == nil && u.Scheme == "" && u.Host == "" && !strings.HasPrefix(dest, "//")
}

func plainText(n ast.Node, src []byte) string {
	var b strings.Builder
	_ = ast.Walk(n, func(c ast.Node, entering bool) (ast.WalkStatus, error) {
		if entering {
			if t, ok := c.(*ast.Text); ok {
				b.Write(t.Segment.Value(src))
			}
			if s, ok := c.(*ast.String); ok {
				b.Write(s.Value)
			}
		}
		return ast.WalkContinue, nil
	})
	return b.String()
}

// prefixIDs gives every heading of a topic an ID "<topic>-<slug>", unique
// within the topic, so headings with the same text in two pages (each has
// "Usage" or "Examples") do not collide, and links "page.md#slug" resolve.
type prefixIDs struct {
	prefix string
	seen   map[string]int
}

var reSlugDrop = regexp.MustCompile(`[^\p{L}\p{N} _-]+`)

func (p *prefixIDs) Generate(value []byte, _ ast.NodeKind) []byte {
	s := strings.ToLower(strings.TrimSpace(string(value)))
	s = reSlugDrop.ReplaceAllString(s, "")
	// GitHub's style: every space a hyphen, so links written for the
	// repository's web view ("page.md#a--b") resolve here too.
	s = strings.ReplaceAll(s, " ", "-")
	if s == "" {
		s = "section"
	}
	id := p.prefix + "-" + s
	if n := p.seen[id]; n > 0 {
		p.seen[id] = n + 1
		id += "-" + strconv.Itoa(n)
	} else {
		p.seen[id] = 1
	}
	return []byte(id)
}

func (p *prefixIDs) Put(value []byte) { p.seen[string(value)]++ }

const css = `
:root { color-scheme: light; }
body { font: 11pt/1.5 -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; color: #1a1a1a; max-width: 52rem; margin: 2rem auto; padding: 0 1.25rem; }
h1, h2, h3, h4 { line-height: 1.25; }
.cover { border-bottom: 2px solid #1a1a1a; margin-bottom: 1.5rem; }
.title { font-size: 2.2rem; margin: 0 0 .25rem; }
.stamp { font-weight: 600; margin: 0 0 .5rem; }
.hint { color: #555; font-size: .9rem; }
.toc ol { padding-left: 1.4rem; }
.toc > ol > li { margin: .35rem 0; font-weight: 600; }
.toc ol ol { font-weight: normal; }
.topic { border-top: 1px solid #ccc; margin-top: 2.5rem; padding-top: 1rem; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .92em; }
pre { background: #f5f5f5; border: 1px solid #e0e0e0; padding: .6rem .8rem; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
p code, li code, td code { background: #f2f2f2; padding: 0 .2em; border-radius: 3px; }
table { border-collapse: collapse; margin: .8rem 0; }
th, td { border: 1px solid #ccc; padding: .3rem .5rem; vertical-align: top; text-align: left; }
blockquote { border-left: 3px solid #bbb; margin-left: 0; padding-left: 1rem; color: #444; }
a { color: #0645ad; }
footer { border-top: 1px solid #ccc; margin-top: 3rem; color: #555; font-size: .85rem; }
@media print {
  body { max-width: none; margin: 0; font-size: 10pt; }
  .topic { page-break-before: always; border-top: none; margin-top: 0; }
  .toc { page-break-after: always; }
  a { color: inherit; text-decoration: none; }
  pre, table, blockquote { page-break-inside: avoid; }
  h1, h2, h3 { page-break-after: avoid; }
}
`
