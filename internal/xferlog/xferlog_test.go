package xferlog

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRedactArgs_HidesKeyFlagValues(t *testing.T) {
	got := RedactArgs([]string{
		"fetchy", "send", "img.bin",
		"--to", "fetchy.osinfo.com",
		"--key", "supersecret",
		"-k", "also-secret",
		"--key-file", "/etc/fetchy/key",
		"--case", "pikes_202608",
	})
	joined := strings.Join(got, " ")
	if strings.Contains(joined, "supersecret") || strings.Contains(joined, "also-secret") {
		t.Fatalf("PSK leaked: %q", joined)
	}
	if !strings.Contains(joined, "--key <redacted>") || !strings.Contains(joined, "-k <redacted>") {
		t.Fatalf("expected redacted key flags, got %q", joined)
	}
	if !strings.Contains(joined, "--key-file /etc/fetchy/key") {
		t.Fatalf("key-file path should remain: %q", joined)
	}
}

func TestWriteJSON_AndAppendJSONL(t *testing.T) {
	dir := t.TempDir()
	rec := New(RoleSender)
	rec.Case = "CASE1"
	rec.TransferID = "abc"
	rec.SourcePath = "img.bin"
	Finish(rec, StatusComplete, "")

	path := filepath.Join(dir, "send.json")
	if err := WriteJSON(path, rec); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got Record
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Schema != Schema || got.Role != RoleSender || got.Status != StatusComplete {
		t.Fatalf("record %+v", got)
	}
	if got.StartedUTC == "" || got.EndedUTC == "" {
		t.Fatal("missing timestamps")
	}
	if got.Tool == "" || got.Version == "" {
		t.Fatal("missing tool identity")
	}

	jl := filepath.Join(dir, ".fetchy-state", "transfers.jsonl")
	rec.Role = RoleReceiver
	if err := AppendJSONL(jl, rec); err != nil {
		t.Fatal(err)
	}
	if err := AppendJSONL(jl, rec); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(jl)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		n++
		var line Record
		if err := json.Unmarshal(sc.Bytes(), &line); err != nil {
			t.Fatal(err)
		}
		if line.TransferID != "abc" {
			t.Fatalf("line %+v", line)
		}
	}
	if n != 2 {
		t.Fatalf("jsonl lines=%d", n)
	}
}

func TestFinish_SetsDuration(t *testing.T) {
	rec := New(RoleSender)
	rec.started = time.Now().Add(-2 * time.Second)
	rec.StartedUTC = rec.started.UTC().Format(time.RFC3339)
	Finish(rec, StatusFailed, "boom")
	if rec.Error != "boom" || rec.Status != StatusFailed {
		t.Fatalf("%+v", rec)
	}
	if rec.Duration == "" {
		t.Fatal("empty duration")
	}
}

func TestResolveLogPath_DirGetsTimestampedFile(t *testing.T) {
	dir := t.TempDir()
	p, err := ResolveLogPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(p) != dir {
		t.Fatalf("path %s not in %s", p, dir)
	}
	if !strings.Contains(filepath.Base(p), "fetchy-send-") {
		t.Fatalf("base %s", p)
	}
}
