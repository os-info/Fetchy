// Package xferlog writes sender and receiver transfer records for chain of custody.
// Sender records are optional (--log). Receiver records are always appended
// under <session>/.fetchy-state/transfers.jsonl. The two sides bind by
// transfer_id and matching digests. Receiver never treats sender user/host
// as authenticated fact.
package xferlog

import (
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/pkg/version"
)

const (
	Schema = "fetchy-xferlog-v1"

	RoleSender   = "sender"
	RoleReceiver = "receiver"

	StatusStarted     = "started"
	StatusComplete    = "complete"
	StatusInterrupted = "interrupted"
	StatusFailed      = "failed"

	StateDirName = ".fetchy-state"
	JSONLName    = "transfers.jsonl"
)

// FileEntry is one path in the transfer.
type FileEntry struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

// Record is one transfer attempt. JSON field names are the forensic log.
type Record struct {
	Schema    string `json:"schema"`
	Role      string `json:"role"`
	Tool      string `json:"tool"`
	Version   string `json:"version"`
	GitCommit string `json:"git_commit,omitempty"`

	StartedUTC string `json:"started_utc"`
	EndedUTC   string `json:"ended_utc,omitempty"`
	Duration   string `json:"duration,omitempty"`
	Status     string `json:"status"`
	Error      string `json:"error,omitempty"`

	// Sender-only claimed identity (not verified by the receiver).
	User     string `json:"user,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	Platform string `json:"platform,omitempty"`
	Command  string `json:"command,omitempty"`

	Case       string `json:"case,omitempty"`
	TransferID string `json:"transfer_id,omitempty"`
	KeyID      string `json:"key_id,omitempty"`

	SourcePath string `json:"source_path,omitempty"`
	DestHost   string `json:"dest_host,omitempty"`
	DestPath   string `json:"dest_path,omitempty"`
	Peer       string `json:"peer,omitempty"`

	Files       []FileEntry `json:"files,omitempty"`
	FilesCount  int         `json:"files_count"`
	TotalBytes  int64       `json:"total_bytes"`
	HavePieces  int         `json:"have_pieces,omitempty"`
	TotalPieces int         `json:"total_pieces,omitempty"`

	SourceDigests []hash.FileDigest `json:"source_digests,omitempty"`
	DestDigests   []hash.FileDigest `json:"dest_digests,omitempty"`

	// End-to-end completion result (P6): verified, mismatch, failed, or
	// unconfirmed (sender only: no answer from the receiver).
	VerifyResult string `json:"verify_result,omitempty"`
	// FinalHash is the receiver's final hash over the dest digests (or the
	// piece hashes when no digests were announced).
	FinalHash string `json:"final_hash,omitempty"`
	// ReceiverLogHead is the receiver's custody log head as reported in its
	// final verify answer (sender only).
	ReceiverLogHead string `json:"receiver_log_head,omitempty"`
	// CustodyLog and CustodyHead name this side's hash-chained event log and
	// the hash of its last record when this summary was written (P10).
	CustodyLog  string `json:"custody_log,omitempty"`
	CustodyHead string `json:"custody_head,omitempty"`

	started time.Time `json:"-"`
}

// New starts a record. StartedUTC is now.
func New(role string) *Record {
	now := time.Now().UTC()
	return &Record{
		Schema:     Schema,
		Role:       role,
		Tool:       "fetchy",
		Version:    version.Version,
		GitCommit:  version.Commit,
		StartedUTC: now.Format(time.RFC3339),
		Status:     StatusStarted,
		started:    now,
	}
}

// Actor returns the local username, hostname, and GOOS/GOARCH.
func Actor() (userName, host, platform string) {
	host, _ = os.Hostname()
	platform = runtime.GOOS + "/" + runtime.GOARCH
	if u, err := user.Current(); err == nil {
		userName = u.Username
	}
	return userName, host, platform
}

// RedactArgs copies argv and replaces values of --key / -k with <redacted>.
func RedactArgs(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)
	for i := 0; i < len(out); i++ {
		a := out[i]
		name, _, hasEq := strings.Cut(a, "=")
		secret := a == "--key" || a == "-k" || name == "--key" || name == "-k"
		if !secret {
			continue
		}
		if hasEq {
			out[i] = name + "=<redacted>"
			continue
		}
		out[i] = a
		if i+1 < len(out) && !strings.HasPrefix(out[i+1], "-") {
			out[i+1] = "<redacted>"
		}
	}
	return out
}

// CommandLine is a single redacted argv string.
func CommandLine(args []string) string {
	return strings.Join(RedactArgs(args), " ")
}

// Finish sets status, error, end time, and duration.
func Finish(rec *Record, status, errMsg string) {
	if rec == nil {
		return
	}
	end := time.Now().UTC()
	rec.EndedUTC = end.Format(time.RFC3339)
	rec.Status = status
	rec.Error = errMsg
	start := rec.started
	if start.IsZero() {
		if t, err := time.Parse(time.RFC3339, rec.StartedUTC); err == nil {
			start = t
		} else {
			start = end
		}
	}
	rec.Duration = end.Sub(start).Round(time.Millisecond).String()
}

// ResolveLogPath returns PATH, or PATH/fetchy-send-<utc>.json if PATH is a directory.
func ResolveLogPath(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("empty log path")
	}
	if strings.HasSuffix(path, string(filepath.Separator)) {
		if err := os.MkdirAll(path, 0700); err != nil {
			return "", err
		}
	}
	st, err := os.Stat(path)
	if err == nil && st.IsDir() {
		name := "fetchy-send-" + time.Now().UTC().Format("20060102T150405Z") + ".json"
		return filepath.Join(path, name), nil
	}
	return path, nil
}

// WriteJSON writes rec as indented JSON, mode 0600.
func WriteJSON(path string, rec *Record) error {
	if rec == nil {
		return fmt.Errorf("nil record")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil && filepath.Dir(path) != "." {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0600)
}

// JSONLPath is <sessionDir>/.fetchy-state/transfers.jsonl.
func JSONLPath(sessionDir string) string {
	return filepath.Join(sessionDir, StateDirName, JSONLName)
}

// AppendJSONL appends one JSON object as a line. Directory is 0700, file 0600.
func AppendJSONL(path string, rec *Record) error {
	if rec == nil {
		return fmt.Errorf("nil record")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, werr := f.Write(append(data, '\n'))
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}
