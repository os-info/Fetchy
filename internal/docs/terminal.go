package docs

import (
	"regexp"
	"strings"
)

var (
	reH1     = regexp.MustCompile(`(?m)^# (.+)$`)
	reH2     = regexp.MustCompile(`(?m)^## (.+)$`)
	reH3     = regexp.MustCompile(`(?m)^#{3,6} (.+)$`)
	reBold   = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	reCode   = regexp.MustCompile("`([^`]+)`")
	reFence  = regexp.MustCompile("(?m)^\\s*```.*$\\n?")
	reQuote  = regexp.MustCompile(`(?m)^> ?`)
	reTblSep = regexp.MustCompile(`(?m)^\|[-:| ]+\|\s*$\n`)
	reLink   = regexp.MustCompile(`\[([^\]]+)\]\(([^)\s]+)\)`)
)

// RenderTerminal turns Markdown into plain text for a terminal: headings
// in capitals and underlined, emphasis and code markers removed, links as
// "text (target)", code blocks and tables kept as they are written.
func RenderTerminal(md string) string {
	var out []string
	inFence := false
	// Split at ``` fence lines: even items are prose, odd items are the
	// insides of code blocks.
	for _, block := range reFence.Split(md, -1) {
		if inFence {
			out = append(out, indent(block))
		} else {
			out = append(out, renderProse(block))
		}
		inFence = !inFence
	}
	return strings.TrimLeft(strings.Join(out, ""), "\n")
}

func indent(code string) string {
	lines := strings.SplitAfter(code, "\n")
	for i, l := range lines {
		if l != "" && l != "\n" {
			lines[i] = "    " + l
		}
	}
	return strings.Join(lines, "")
}

func renderProse(s string) string {
	s = reTblSep.ReplaceAllString(s, "")
	s = reH1.ReplaceAllStringFunc(s, func(m string) string {
		t := strings.ToUpper(reH1.FindStringSubmatch(m)[1])
		return t + "\n" + strings.Repeat("=", len([]rune(t)))
	})
	s = reH2.ReplaceAllStringFunc(s, func(m string) string {
		t := reH2.FindStringSubmatch(m)[1]
		return t + "\n" + strings.Repeat("-", len([]rune(t)))
	})
	s = reH3.ReplaceAllStringFunc(s, func(m string) string { return reH3.FindStringSubmatch(m)[1] + ":" })
	s = reLink.ReplaceAllStringFunc(s, func(m string) string {
		sm := reLink.FindStringSubmatch(m)
		if sm[1] == sm[2] {
			return sm[1]
		}
		return sm[1] + " (" + sm[2] + ")"
	})
	s = reBold.ReplaceAllString(s, "$1")
	s = reCode.ReplaceAllString(s, "$1")
	s = reQuote.ReplaceAllString(s, "    ")
	return s
}
