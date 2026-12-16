package cli

import (
	"fmt"

	"github.com/os-info/Fetchy/internal/custody"
	"github.com/spf13/cobra"
)

var logCmd = &cobra.Command{
	Use:   "log",
	Short: "Work with Fetchy's hash-chained custody logs",
	Long: `Fetchy writes a hash-chained custody log on both ends of a transfer:
the receiver always, under <output>/.fetchy-state/custody.jsonl, and the
sender with --log or --custody-log. Each record carries the SHA-256 of the
previous record, so an edited, removed or reordered record breaks the chain.`,
}

var logVerifyCmd = &cobra.Command{
	Use:   "verify <custody.jsonl>...",
	Short: "Check the hash chain of custody log files",
	Long: `Checks every record of each custody log: JSON with the fetchy-custody-v1
schema, a sequence number one more than the previous record, a valid
timestamp, and a prev hash equal to the SHA-256 of the previous line.

A line cut off by a crash is accepted only when the next record is the
log_repair record Fetchy writes for it. Records cut off the end of a file
cannot be detected from the file alone: compare the printed head with the
head recorded elsewhere (the transfer summary, or the receiver head in the
sender's verify record).

Exit status is 0 when every file verifies and 1 otherwise.`,
	Args: cobra.MinimumNArgs(1),
	RunE: runLogVerify,
}

func init() {
	logCmd.AddCommand(logVerifyCmd)
	RootCmd.AddCommand(logCmd)
}

func runLogVerify(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	say := func(format string, a ...any) { _, _ = fmt.Fprintf(out, format, a...) }
	failed := 0
	for _, p := range args {
		res, err := custody.VerifyFile(p)
		if err != nil {
			failed++
			say("FAIL %s: %v\n", p, err)
			continue
		}
		say("OK   %s: %d records, head %s\n", p, res.Records, res.Head)
		if res.Records > 0 {
			say("     first %s, last %s\n", res.First, res.Last)
		}
		if res.Repairs > 0 {
			say("     %d torn record(s) from a crash, each covered by a log_repair record\n", res.Repairs)
		}
	}
	if failed > 0 {
		return fmt.Errorf("custody log verify: %d of %d file(s) failed", failed, len(args))
	}
	return nil
}
