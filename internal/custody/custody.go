// Package custody writes the hash-chained, append-only transfer event log
// (P10). Each line is one JSON record whose "prev" field is the SHA-256 of
// the previous line's exact bytes, so deleting, reordering or editing any
// record breaks the chain at that point. Every append is fsynced. The log
// records the outage timeline of a transfer (connect, disconnect with the
// reason, redial, resume point, per-file final hash, verify result) and
// never holds key material.
package custody

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Schema names the record format.
const Schema = "fetchy-custody-v1"

// FileName is the receiver log under <session>/.fetchy-state/.
const FileName = "custody.jsonl"

// Genesis is the prev value of the first record.
var Genesis = strings.Repeat("0", 64)

// Event names.
const (
	EventStart      = "start"
	EventConnect    = "connect"
	EventDisconnect = "disconnect"
	EventRedial     = "redial"
	EventResume     = "resume"
	EventFileHash   = "file_hash"
	EventComplete   = "complete_sent"
	EventVerify     = "verify"
	EventEnd        = "end"
	EventRepair     = "log_repair"
)

// Record is one log line.
type Record struct {
	Schema     string         `json:"schema"`
	Seq        uint64         `json:"seq"`
	TS         string         `json:"ts"`
	Role       string         `json:"role"`
	Event      string         `json:"event"`
	TransferID string         `json:"transfer_id,omitempty"`
	Session    string         `json:"session,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
	Prev       string         `json:"prev"`
}

// LineHash is the chain hash of one record line (without its newline).
func LineHash(line []byte) string {
	s := sha256.Sum256(line)
	return hex.EncodeToString(s[:])
}

// Log is a handle on an open custody log. Handles opened on the same path in
// one process share one writer, so concurrent sessions keep a single chain.
type Log struct {
	w      *writer
	role   string
	closed atomic.Bool
}

type writer struct {
	path string
	mu   sync.Mutex
	f    *os.File
	seq  uint64
	head string
	refs int
}

var (
	regMu sync.Mutex
	reg   = map[string]*writer{}
)

// now is replaced by tests.
var now = func() time.Time { return time.Now().UTC() }

// Open opens (or creates) the log at path for role. The directory is created
// 0700 and the file 0600. If the file ends in a torn line (a crash during an
// append), a log_repair record that names the torn line and its hash is
// appended, so the chain stays verifiable and the damage stays visible.
func Open(path, role string) (*Log, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	regMu.Lock()
	defer regMu.Unlock()
	if w := reg[abs]; w != nil {
		w.mu.Lock()
		w.refs++
		w.mu.Unlock()
		return &Log{w: w, role: role}, nil
	}
	w, err := openNew(abs, role)
	if err != nil {
		return nil, err
	}
	reg[abs] = w
	return &Log{w: w, role: role}, nil
}

func openNew(abs, role string) (*writer, error) {
	dir := filepath.Dir(abs)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	created := false
	if _, err := os.Stat(abs); errors.Is(err, os.ErrNotExist) {
		created = true
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	w := &writer{path: abs, f: f, head: Genesis, refs: 1}
	tail, err := scanTail(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	w.seq, w.head = tail.seq, tail.head
	if created {
		syncDir(dir)
	}
	if tail.torn != nil {
		if _, err := f.Write([]byte{'\n'}); err != nil {
			_ = f.Close()
			return nil, err
		}
		if err := w.appendLocked(role, EventRepair, "", "", map[string]any{
			"torn_line":   tail.tornLine,
			"torn_sha256": LineHash(tail.torn),
			"torn_bytes":  len(tail.torn),
			"note":        "previous append was cut off (crash or power loss); the torn line is kept and excluded from the chain",
		}); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return w, nil
}

type tailInfo struct {
	seq      uint64
	head     string
	torn     []byte
	tornLine int
}

// scanTail reads the log to find the last record. A last line without a
// newline is torn.
func scanTail(f *os.File) (tailInfo, error) {
	t := tailInfo{head: Genesis}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return t, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return t, err
	}
	lineNo := 0
	for len(data) > 0 {
		lineNo++
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			t.torn = append([]byte(nil), data...)
			t.tornLine = lineNo
			break
		}
		line := data[:i]
		data = data[i+1:]
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r Record
		if err := json.Unmarshal(line, &r); err != nil {
			// A complete but unparsable line: leave it for Verify to report.
			continue
		}
		t.seq = r.Seq
		t.head = LineHash(line)
	}
	return t, nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// Append writes one record and fsyncs the file. data must not contain key
// material; values under key-like names are replaced with "<redacted>".
// A nil or closed Log ignores the call.
func (h *Log) Append(event, transferID, session string, data map[string]any) error {
	if h == nil || h.w == nil || h.closed.Load() {
		return nil
	}
	h.w.mu.Lock()
	defer h.w.mu.Unlock()
	return h.w.appendLocked(h.role, event, transferID, session, data)
}

// AppendWith appends one record whose data is built by build, which gets the
// hash of the record just before it (the log head) and runs with the log
// locked, so no other record can land between that head and this record.
// Use it when a value derived from the head must be sent out and then
// anchored in the record that follows it. build always runs, with "" when
// the log is nil or closed, so the caller's work is never skipped. Keep
// build short: every other writer of this log waits for it.
func (h *Log) AppendWith(event, transferID, session string, build func(prev string) map[string]any) error {
	if h == nil || h.w == nil || h.closed.Load() {
		build("")
		return nil
	}
	h.w.mu.Lock()
	defer h.w.mu.Unlock()
	return h.w.appendLocked(h.role, event, transferID, session, build(h.w.head))
}

func (w *writer) appendLocked(role, event, transferID, session string, data map[string]any) error {
	if w.f == nil {
		return fmt.Errorf("custody log %s: closed", w.path)
	}
	r := Record{
		Schema:     Schema,
		Seq:        w.seq + 1,
		TS:         now().Format(time.RFC3339Nano),
		Role:       role,
		Event:      event,
		TransferID: transferID,
		Session:    session,
		Data:       redact(data),
		Prev:       w.head,
	}
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, err := w.f.Write(append(line, '\n')); err != nil {
		return err
	}
	if err := w.f.Sync(); err != nil {
		return err
	}
	w.seq = r.Seq
	w.head = LineHash(line)
	return nil
}

// Head returns the hash of the last record (Genesis for an empty log).
func (h *Log) Head() string {
	if h == nil || h.w == nil {
		return ""
	}
	h.w.mu.Lock()
	defer h.w.mu.Unlock()
	return h.w.head
}

// Path returns the log file path.
func (h *Log) Path() string {
	if h == nil || h.w == nil {
		return ""
	}
	return h.w.path
}

// Close releases this handle; the file closes with the last handle.
func (h *Log) Close() error {
	if h == nil || h.w == nil || !h.closed.CompareAndSwap(false, true) {
		return nil
	}
	w := h.w
	regMu.Lock()
	defer regMu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.refs--
	if w.refs > 0 {
		return nil
	}
	if reg[w.path] == w {
		delete(reg, w.path)
	}
	f := w.f
	w.f = nil
	if f == nil {
		return nil
	}
	return f.Close()
}

// secretWords mark data keys whose values must never be logged.
var secretWords = []string{"psk", "secret", "password", "passphrase", "token", "private"}

func redact(data map[string]any) map[string]any {
	if len(data) == 0 {
		return nil
	}
	out := make(map[string]any, len(data))
	for k, v := range data {
		lk := strings.ToLower(k)
		bad := lk == "key" || strings.HasSuffix(lk, "_key")
		for _, w := range secretWords {
			if strings.Contains(lk, w) {
				bad = true
			}
		}
		if bad {
			out[k] = "<redacted>"
			continue
		}
		out[k] = v
	}
	return out
}

// VerifyResult summarizes a chain check.
type VerifyResult struct {
	Records int
	Head    string
	Repairs int
	First   string // ts of the first record
	Last    string // ts of the last record
}

// VerifyError names the first line that breaks the chain.
type VerifyError struct {
	Line   int
	Reason string
}

func (e *VerifyError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Reason) }

// Verify checks every record: valid JSON with the expected schema, seq one
// more than the previous record, a parsable timestamp, and prev equal to the
// SHA-256 of the previous line. A torn line (cut off by a crash) is accepted
// only when the next record is a log_repair that names that line and its hash.
// Verify cannot detect records cut off the end of the file; compare Head with
// a copy recorded elsewhere (the sender records the receiver's head in its
// own log, and the head is printed at the end of a transfer).
func Verify(rd io.Reader) (VerifyResult, error) {
	var res VerifyResult
	br := bufio.NewReaderSize(rd, 64<<10)
	prev := Genesis
	var seq uint64
	lineNo := 0
	var pendingTorn []byte
	pendingTornLine := 0
	for {
		raw, err := br.ReadBytes('\n')
		if len(raw) == 0 && err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return res, err
		}
		lineNo++
		complete := len(raw) > 0 && raw[len(raw)-1] == '\n'
		line := bytes.TrimSuffix(raw, []byte{'\n'})
		if !complete {
			return res, &VerifyError{Line: lineNo, Reason: "torn last line (no newline): the log was cut off mid-record"}
		}
		var r Record
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&r); err != nil || r.Schema != Schema {
			if pendingTorn != nil {
				return res, &VerifyError{Line: pendingTornLine, Reason: "unparsable record"}
			}
			pendingTorn = append([]byte(nil), line...)
			pendingTornLine = lineNo
			continue
		}
		if pendingTorn != nil {
			if r.Event != EventRepair || !repairNames(r, pendingTornLine, pendingTorn) {
				return res, &VerifyError{Line: pendingTornLine, Reason: "unparsable record (edited or corrupted)"}
			}
			pendingTorn = nil
			res.Repairs++
		}
		if r.Seq != seq+1 {
			return res, &VerifyError{Line: lineNo, Reason: fmt.Sprintf("seq %d, want %d (record removed, inserted or reordered)", r.Seq, seq+1)}
		}
		if r.Prev != prev {
			return res, &VerifyError{Line: lineNo, Reason: "prev hash does not match the previous record (record edited, removed or reordered)"}
		}
		if _, err := time.Parse(time.RFC3339Nano, r.TS); err != nil {
			return res, &VerifyError{Line: lineNo, Reason: "bad timestamp"}
		}
		if res.Records == 0 {
			res.First = r.TS
		}
		res.Last = r.TS
		res.Records++
		seq = r.Seq
		prev = LineHash(line)
	}
	if pendingTorn != nil {
		return res, &VerifyError{Line: pendingTornLine, Reason: "unparsable record (edited or corrupted)"}
	}
	res.Head = prev
	return res, nil
}

func repairNames(r Record, line int, torn []byte) bool {
	if r.Data == nil {
		return false
	}
	h, _ := r.Data["torn_sha256"].(string)
	var n int64
	switch v := r.Data["torn_line"].(type) {
	case json.Number:
		n, _ = v.Int64()
	case float64:
		n = int64(v)
	}
	return h == LineHash(torn) && int(n) == line
}

// VerifyFile runs Verify on a file.
func VerifyFile(path string) (VerifyResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return VerifyResult{}, err
	}
	defer func() { _ = f.Close() }()
	return Verify(f)
}
