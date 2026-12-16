package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/os-info/Fetchy/internal/custody"
	"github.com/os-info/Fetchy/internal/sender"
)

func TestExitCodes(t *testing.T) {
	if exitCodeOf(nil) != ExitOK || exitCodeOf(errors.New("x")) != ExitFailure {
		t.Fatal("base codes")
	}
	if exitCodeOf(withExitCode(ExitMismatch, errors.New("m"))) != 3 {
		t.Fatal("mismatch")
	}
	if err := reportVerdict(&sender.Verdict{Result: sender.VerdictUnconfirmed, Reason: "older"}, false); exitCodeOf(err) != ExitUnconfirmed {
		t.Fatalf("unconfirmed -> %v", err)
	}
	if err := reportVerdict(&sender.Verdict{Result: sender.VerdictUnconfirmed, Reason: "older"}, true); err != nil {
		t.Fatalf("allow-unconfirmed -> %v", err)
	}
	if err := reportVerdict(&sender.Verdict{Result: sender.VerdictVerified}, false); err != nil {
		t.Fatal(err)
	}
}

func TestLogVerifyCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.jsonl")
	l, err := custody.Open(path, "sender")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_ = l.Append(custody.EventConnect, "t", "", map[string]any{"i": i})
	}
	_ = l.Close()
	var out bytes.Buffer
	logVerifyCmd.SetOut(&out)
	if err := runLogVerify(logVerifyCmd, []string{path}); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	data, _ := os.ReadFile(path)
	_ = os.WriteFile(path, bytes.Replace(data, []byte("\"i\":1"), []byte("\"i\":9"), 1), 0600)
	out.Reset()
	if err := runLogVerify(logVerifyCmd, []string{path}); err == nil {
		t.Fatalf("tampered log verified: %s", out.String())
	}
	if !bytes.Contains(out.Bytes(), []byte("FAIL")) {
		t.Fatalf("output %s", out.String())
	}
}
