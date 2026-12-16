package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/os-info/Fetchy/internal/docs"
	"github.com/os-info/Fetchy/pkg/version"
	"github.com/spf13/cobra"
	"github.com/spf13/cobra/doc"
)

var (
	docsHTML    string
	docsMan     string
	docsRaw     bool
	docsNoPager bool
)

var docsCmd = &cobra.Command{
	Use:     "docs [topic]",
	Short:   docsShort,
	Long:    docsLong,
	Example: docsExample,
	Args:    cobra.MaximumNArgs(1),
	RunE:    runDocs,
}

func init() {
	docsCmd.Flags().StringVar(&docsHTML, "html", "", "write the whole manual as one HTML file (- for stdout)")
	docsCmd.Flags().StringVar(&docsMan, "man", "", "write man pages for every command into DIR")
	docsCmd.Flags().BoolVar(&docsRaw, "raw", false, "print the Markdown source of a topic")
	docsCmd.Flags().BoolVar(&docsNoPager, "no-pager", false, "do not page the output through $PAGER")
	RootCmd.AddCommand(docsCmd)
}

func runDocs(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	if docsHTML != "" || docsMan != "" {
		if len(args) > 0 {
			return fmt.Errorf("--html and --man write the whole manual; leave out the topic %q", args[0])
		}
		if docsHTML != "" {
			if err := writeManualHTML(out, docsHTML); err != nil {
				return err
			}
		}
		if docsMan != "" {
			if err := writeManPages(out, docsMan); err != nil {
				return err
			}
		}
		return nil
	}
	if len(args) == 0 {
		return listDocTopics(out)
	}
	_, md, ok := docs.Read(args[0])
	if !ok {
		return fmt.Errorf("unknown topic %q; run `fetchy docs` to list topics", args[0])
	}
	text := md
	if !docsRaw {
		text = docs.RenderTerminal(md)
	}
	return pageText(out, text, docsNoPager || docsRaw)
}

func listDocTopics(w io.Writer) error {
	_, _ = fmt.Fprintf(w, "Fetchy manual (%s). Topics, read with: fetchy docs <topic>\n\n", version.Display())
	for _, t := range docs.Topics() {
		_, _ = fmt.Fprintf(w, "  %-16s %s\n", t.Name, t.Title)
	}
	_, _ = fmt.Fprintln(w, "\nWhole manual for printing or PDF: fetchy docs --html fetchy-manual.html")
	_, _ = fmt.Fprintln(w, "Man pages: fetchy docs --man DIR    Command help: fetchy <command> --help")
	return nil
}

func manualStamp() docs.Stamp {
	return docs.Stamp{Version: version.Display(), Commit: version.Commit, BuildDate: version.BuildDate}
}

func writeManualHTML(w io.Writer, dest string) error {
	var buf bytes.Buffer
	if err := docs.WriteHTML(&buf, manualStamp()); err != nil {
		return err
	}
	if dest == "-" {
		_, err := w.Write(buf.Bytes())
		return err
	}
	if err := os.WriteFile(dest, buf.Bytes(), 0o644); err != nil { // #nosec G306 -- a manual for reading, not a secret
		return err
	}
	_, _ = fmt.Fprintln(w, "manual written to", dest)
	return nil
}

func writeManPages(w io.Writer, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- man pages are world-readable
		return err
	}
	hdr := &doc.GenManHeader{
		Title:   "FETCHY",
		Section: "1",
		Source:  "fetchy " + version.Display(),
		Manual:  "Fetchy Manual",
	}
	// The build time, not the clock, so the same build writes the same pages.
	if t, err := time.Parse(time.RFC3339, version.BuildDate); err == nil {
		hdr.Date = &t
	}
	if err := doc.GenManTree(RootCmd, hdr, dir); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(w, "man pages written to", dir)
	return nil
}

// pageText writes text through $PAGER (or less, or more) when stdout is a
// terminal, and straight through otherwise.
func pageText(w io.Writer, text string, noPager bool) error {
	f, isFile := w.(*os.File)
	if noPager || !isFile {
		_, err := io.WriteString(w, text)
		return err
	}
	if fi, err := f.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		_, err := io.WriteString(w, text)
		return err
	}
	pager := strings.TrimSpace(os.Getenv("PAGER"))
	if pager == "" {
		for _, c := range []string{"less", "more"} {
			if p, err := exec.LookPath(c); err == nil {
				pager = p
				break
			}
		}
	}
	if pager == "" {
		_, err := io.WriteString(w, text)
		return err
	}
	args := strings.Fields(pager)
	if filepath.Base(args[0]) == "less" && len(args) == 1 {
		args = append(args, "-R")
	}
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- the operator's own $PAGER, run as git and man do
	c := exec.Command(args[0], args[1:]...) // #nosec G204 -- the operator's own $PAGER
	c.Stdin = strings.NewReader(text)
	c.Stdout = f
	c.Stderr = os.Stderr
	return c.Run()
}
