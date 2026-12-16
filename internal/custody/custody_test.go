package custody

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeSome(t *testing.T, path string, n int) *Log {
	t.Helper()
	l, err := Open(path, "receiver")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := l.Append(EventConnect, "t1", "s1", map[string]any{"i": i, "peer": "203.0.113.5:443"}); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func mustVerifyFail(t *testing.T, path string, wantLine int) {
	t.Helper()
	_, err := VerifyFile(path)
	var ve *VerifyError
	if !errors.As(err, &ve) {
		t.Fatalf("verify = %v, want VerifyError", err)
	}
	if wantLine > 0 && ve.Line != wantLine {
		t.Fatalf("verify failed at line %d (%s), want %d", ve.Line, ve.Reason, wantLine)
	}
}

func lines(t *testing.T, path string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.SplitAfter(data, []byte("\n"))
}

func TestChainVerifiesAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", FileName)
	l := writeSome(t, path, 3)
	head1 := l.Head()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l = writeSome(t, path, 2)
	head := l.Head()
	_ = l.Close()
	res, err := VerifyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if res.Records != 5 || res.Head != head || head == head1 || res.Repairs != 0 {
		t.Fatalf("res=%+v head=%s", res, head)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
}

func TestEmptyLogVerifies(t *testing.T) {
	res, err := Verify(strings.NewReader(""))
	if err != nil || res.Records != 0 || res.Head != Genesis {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestTamperDetected(t *testing.T) {
	cases := map[string]struct {
		edit func([][]byte) [][]byte
		line int
	}{
		"edit a value": {func(ls [][]byte) [][]byte {
			ls[1] = bytes.Replace(ls[1], []byte("203.0.113.5"), []byte("198.51.100.9"), 1)
			return ls
		}, 3},
		"delete a record": {func(ls [][]byte) [][]byte {
			return append(ls[:1], ls[2:]...)
		}, 2},
		"swap two records": {func(ls [][]byte) [][]byte {
			ls[1], ls[2] = ls[2], ls[1]
			return ls
		}, 2},
		"insert a forged record": {func(ls [][]byte) [][]byte {
			forged := []byte("{\"schema\":\"fetchy-custody-v1\",\"seq\":2,\"ts\":\"2026-12-14T00:00:00Z\",\"role\":\"receiver\",\"event\":\"verify\",\"prev\":\"" + Genesis + "\"}\n")
			return append(ls[:1], append([][]byte{forged}, ls[1:]...)...)
		}, 2},
		"garbage line": {func(ls [][]byte) [][]byte {
			return append(ls[:2], append([][]byte{[]byte("not json\n")}, ls[2:]...)...)
		}, 3},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), FileName)
			_ = writeSome(t, path, 4).Close()
			ls := tc.edit(lines(t, path))
			if err := os.WriteFile(path, bytes.Join(ls, nil), 0600); err != nil {
				t.Fatal(err)
			}
			mustVerifyFail(t, path, tc.line)
		})
	}
}

func TestTornLineRepairedOnOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	_ = writeSome(t, path, 2).Close()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("{\"schema\":\"fetchy-custody-v1\",\"seq\":3,\"ts\":"))
	_ = f.Close()
	// A torn tail on its own fails verification...
	mustVerifyFail(t, path, 3)
	// ...and the next open records the repair, so the chain verifies again
	// and still shows that a record was cut off.
	l := writeSome(t, path, 1)
	_ = l.Close()
	res, err := VerifyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if res.Records != 4 || res.Repairs != 1 {
		t.Fatalf("res=%+v", res)
	}
	// Editing the torn line afterwards is detected.
	ls := lines(t, path)
	ls[2] = []byte("{\"schema\":\"fetchy-custody-v1\",\"seq\":3,\"ts\":\"x\"\n")
	_ = os.WriteFile(path, bytes.Join(ls, nil), 0600)
	mustVerifyFail(t, path, 3)
}

func TestSecretsRedacted(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	l, err := Open(path, "sender")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(EventStart, "", "", map[string]any{
		"psk": "hunter2-psk-value", "key": "raw-key-value", "relay_token": "tok-value",
		"private_key": "pk-value", "key_id": "acme",
	}); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	data, _ := os.ReadFile(path)
	for _, s := range []string{"hunter2-psk-value", "raw-key-value", "tok-value", "pk-value"} {
		if bytes.Contains(data, []byte(s)) {
			t.Errorf("secret %q logged: %s", s, data)
		}
	}
	if !bytes.Contains(data, []byte("acme")) {
		t.Error("key_id must stay")
	}
}

func TestSharedWriterKeepsOneChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := Open(path, "receiver")
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = l.Close() }()
			for i := 0; i < 25; i++ {
				if err := l.Append(EventConnect, "t", "", nil); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	res, err := VerifyFile(path)
	if err != nil || res.Records != 100 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestAppendAfterCloseIsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	l := writeSome(t, path, 1)
	_ = l.Close()
	if err := l.Append(EventEnd, "", "", nil); err != nil {
		t.Fatal(err)
	}
	var nilLog *Log
	if err := nilLog.Append(EventEnd, "", "", nil); err != nil {
		t.Fatal(err)
	}
	if res, _ := VerifyFile(path); res.Records != 1 {
		t.Fatalf("records %d", res.Records)
	}
}

// AppendWith hands build the head of the record just before the new one, and
// holds the log's lock meanwhile: a record appended from another goroutine
// during build cannot come between the head and the new record.
func TestAppendWith_HeadIsPrevOfNewRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custody.jsonl")
	l, err := Open(path, "receiver")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if err := l.Append("one", "t", "s", nil); err != nil {
		t.Fatal(err)
	}
	var got string
	other := make(chan struct{})
	err = l.AppendWith("ack", "t", "s", func(prev string) map[string]any {
		got = prev
		go func() { _ = l.Append("late", "t", "s", nil); close(other) }()
		time.Sleep(50 * time.Millisecond) // the other append must wait for the lock
		return map[string]any{"head": prev}
	})
	if err != nil {
		t.Fatal(err)
	}
	<-other
	var recs []Record
	for _, ln := range lines(t, path) {
		if len(bytes.TrimSpace(ln)) == 0 {
			continue
		}
		var r Record
		if err := json.Unmarshal(ln, &r); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	if len(recs) != 3 || recs[1].Event != "ack" || recs[2].Event != "late" {
		t.Fatalf("records %+v", recs)
	}
	if recs[1].Prev != got {
		t.Fatalf("ack prev %s, build saw %s", recs[1].Prev, got)
	}
	if _, err := VerifyFile(path); err != nil {
		t.Fatal(err)
	}
	// A nil log still runs build.
	var nl *Log
	called := false
	if err := nl.AppendWith("x", "t", "s", func(string) map[string]any { called = true; return nil }); err != nil || !called {
		t.Fatalf("nil log: err=%v called=%v", err, called)
	}
}
