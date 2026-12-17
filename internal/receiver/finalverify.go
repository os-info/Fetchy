package receiver

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/os-info/Fetchy/internal/custody"
	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/peer"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/transport"
	"github.com/os-info/Fetchy/internal/xferlog"
)

// finalKeepalive is how often the receiver writes a keepalive on the
// connection that asked for a final verify while it hashes dest files, so
// the sender's idle timeout does not fire during a long final hash. It is a
// variable so tests can shorten it.
var finalKeepalive = 20 * time.Second

// mismatchError lists every file whose dest digest differs from the source.
type mismatchError struct {
	paths []string
	first string
}

func (e *mismatchError) Error() string {
	if len(e.paths) <= 1 {
		return e.first
	}
	return fmt.Sprintf("%s (and %d more file(s) mismatched)", e.first, len(e.paths)-1)
}

// lockFinalize serializes the final hash and finalize of one transfer in one
// output directory across sessions: a sender that redials while the first
// session is still hashing waits here and then gets the stored result
// instead of hashing the dest again.
func (r *Receiver) lockFinalize(dir, id string) func() {
	if r == nil {
		return func() {}
	}
	key := dir + "\x00" + id
	r.finalMu.Lock()
	if r.finalLocks == nil {
		r.finalLocks = make(map[string]*sync.Mutex)
	}
	mu := r.finalLocks[key]
	if mu == nil {
		mu = &sync.Mutex{}
		r.finalLocks[key] = mu
	}
	r.finalMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

// finalRecord is the persisted final verify result of a transfer:
// <session>/.fetchy-state/<id>.final.json. It lets a sender that lost its
// connection while waiting for the result ask again (by sending complete on a
// new connection) without the receiver hashing the dest files a second time.
// It is only reused while the transfer id, the source digests and every dest
// file's size and mtime are unchanged.
type finalRecord struct {
	TransferID  string               `json:"transfer_id"`
	SourceSet   string               `json:"source_set,omitempty"`
	Files       []finalFileStat      `json:"files"`
	Verify      protocol.FinalVerify `json:"verify"`
	DestDigests []hash.FileDigest    `json:"dest_digests,omitempty"`
	CreatedUTC  string               `json:"created_utc"`
}

type finalFileStat struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	MtimeNs int64  `json:"mtime_ns"`
}

func finalRecordPath(dir, id string) string {
	return filepath.Join(dir, xferlog.StateDirName, id+".final.json")
}

func sourceSetHash(sources map[string]hash.FileDigest) string {
	ds := make([]hash.FileDigest, 0, len(sources))
	for _, d := range sources {
		ds = append(ds, d)
	}
	sum, _ := protocol.DigestSetHash(ds)
	return sum
}

// destStats returns size and mtime of every non-directory file.
func (s *v2Session) destStats() ([]finalFileStat, error) {
	var out []finalFileStat
	for _, f := range s.m.Files {
		if f.IsDir {
			continue
		}
		p := filepath.Join(s.sessionDir(), f.Path)
		if err := destWithinRoot(s.sessionDir(), p); err != nil {
			return nil, err
		}
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		out = append(out, finalFileStat{Path: f.Path, Size: st.Size(), MtimeNs: st.ModTime().UnixNano()})
	}
	return out, nil
}

// cachedFinal returns the stored result when it still applies.
func (s *v2Session) cachedFinal(sources map[string]hash.FileDigest) (*protocol.FinalVerify, bool) {
	data, err := os.ReadFile(finalRecordPath(s.sessionDir(), s.m.ID))
	if err != nil {
		return nil, false
	}
	var rec finalRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, false
	}
	if rec.TransferID != s.m.ID || rec.SourceSet != sourceSetHash(sources) {
		return nil, false
	}
	cur, err := s.destStats()
	if err != nil || len(cur) != len(rec.Files) {
		return nil, false
	}
	for i := range cur {
		if cur[i] != rec.Files[i] {
			return nil, false
		}
	}
	byPath := make(map[string]hash.FileDigest, len(rec.DestDigests))
	for _, d := range rec.DestDigests {
		byPath[d.Path] = d
	}
	for i := range s.m.Files {
		f := &s.m.Files[i]
		if d, ok := byPath[f.Path]; ok {
			dc := d
			f.DestDigest = &dc
		}
		if src, ok := sources[f.Path]; ok && !src.DestOnly {
			sc := src
			f.SourceDigest = &sc
		}
	}
	fv := rec.Verify
	fv.Cached = true
	// The stored hash is under the labels of the sender that asked first;
	// hash the stored dest digests again under this sender's labels.
	if fv.FinalHashKind == protocol.FinalHashDigests {
		s.mu.Lock()
		labels := make(map[string]string, len(s.digestLabels))
		for k, v := range s.digestLabels {
			labels[k] = v
		}
		s.mu.Unlock()
		if sum, ok := protocol.DigestSetHash(labelDigests(rec.DestDigests, labels)); ok {
			fv.FinalHash = sum
		}
	}
	return &fv, true
}

// labelDigests returns ds with each path replaced by the path the sender
// announced its digest under (labels: normalized -> wire), so the final hash
// equals the sender's DigestSetHash over its own digests. ds is returned
// unchanged when no label applies (every current sender).
func labelDigests(ds []hash.FileDigest, labels map[string]string) []hash.FileDigest {
	if len(labels) == 0 {
		return ds
	}
	out := make([]hash.FileDigest, len(ds))
	copy(out, ds)
	for i := range out {
		if l, ok := labels[out[i].Path]; ok {
			out[i].Path = l
		}
	}
	return out
}

// storeFinal persists a verified or mismatch result (temp file, fsync,
// rename, directory fsync). Failures are transient and are not stored.
func (s *v2Session) storeFinal(fv *protocol.FinalVerify, sources map[string]hash.FileDigest) {
	if fv == nil || fv.Result == protocol.VerifyFailed {
		return
	}
	stats, err := s.destStats()
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetchy: warning: final result not stored: %v\n", err)
		return
	}
	rec := finalRecord{
		TransferID:  s.m.ID,
		SourceSet:   sourceSetHash(sources),
		Files:       stats,
		Verify:      *fv,
		DestDigests: s.destDigests(),
		CreatedUTC:  time.Now().UTC().Format(time.RFC3339Nano),
	}
	rec.Verify.LogHead = ""
	rec.Verify.Cached = false
	data, err := json.Marshal(rec)
	if err != nil {
		return
	}
	path := finalRecordPath(s.sessionDir(), s.m.ID)
	if err := writeFileSync(path, data); err != nil {
		fmt.Fprintf(os.Stderr, "fetchy: warning: final result not stored: %v\n", err)
	}
}

func writeFileSync(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".final-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (s *v2Session) destDigests() []hash.FileDigest {
	var out []hash.FileDigest
	for i := range s.m.Files {
		if d := s.m.Files[i].DestDigest; d != nil {
			out = append(out, *d)
		}
	}
	return out
}

// buildFinal assembles the result frame. Call with the manifest stable
// (completeMu held).
func (s *v2Session) buildFinal(result string, err error) *protocol.FinalVerify {
	fv := &protocol.FinalVerify{
		Version:    protocol.FinalVerifyVersion,
		TransferID: s.m.ID,
		Result:     result,
	}
	if s.have != nil {
		fv.Pieces = s.have.N()
	}
	dest := s.destDigests()
	fv.Files = dest
	if sum, ok := protocol.DigestSetHash(labelDigests(dest, s.digestLabels)); ok {
		fv.FinalHash, fv.FinalHashKind = sum, protocol.FinalHashDigests
	} else if result == protocol.VerifyVerified {
		fv.FinalHash, fv.FinalHashKind = protocol.PieceSetHash(s.hashes), protocol.FinalHashPieces
	}
	var me *mismatchError
	if errors.As(err, &me) {
		fv.Mismatched = append([]string(nil), me.paths...)
	}
	if err != nil {
		fv.Error = err.Error()
	}
	return fv
}

// setFinal records the result on the session and in the custody log.
func (s *v2Session) setFinal(fv *protocol.FinalVerify) {
	s.final = fv
	data := map[string]any{
		"result": fv.Result,
		"pieces": fv.Pieces,
	}
	if fv.FinalHash != "" {
		data["final_hash"] = fv.FinalHash
		data["final_hash_kind"] = fv.FinalHashKind
	}
	if len(fv.Mismatched) > 0 {
		data["mismatched"] = fv.Mismatched
	}
	if fv.Error != "" {
		data["error"] = fv.Error
	}
	if fv.Cached {
		data["cached"] = true
	}
	s.logEvent(custody.EventVerify, data)
}

// logEvent appends to the receiver custody log; failures only warn.
func (s *v2Session) logEvent(event string, data map[string]any) {
	if s == nil || s.custody == nil {
		return
	}
	id := ""
	if s.m != nil {
		id = s.m.ID
	}
	if err := s.custody.Append(event, id, s.sessionID, data); err != nil {
		fmt.Fprintf(os.Stderr, "fetchy: warning: custody log: %v\n", err)
	}
}

func (s *v2Session) openCustody() {
	if s == nil || s.outDir == "" {
		return
	}
	l, err := custody.Open(filepath.Join(s.outDir, xferlog.StateDirName, custody.FileName), xferlog.RoleReceiver)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetchy: warning: custody log: %v\n", err)
		return
	}
	s.custody = l
}

// wantsFinalVerify reports whether a complete payload asks for a result.
func (s *v2Session) wantsFinalVerify(payload []byte) bool {
	if s.r != nil && s.r.config.DisableFinalVerify {
		return false
	}
	return len(payload) == 1 && payload[0] == protocol.CompleteWantVerify
}

// startFinalKeepalive writes keepalives on conn until stop is called. stop
// returns after the writer goroutine exits, so the caller can write next.
func startFinalKeepalive(conn transport.Framer) (stop func()) {
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(finalKeepalive)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
				if err := conn.WriteMessage(nil); err != nil {
					return
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(quit) })
		<-done
	}
}

// sendFinalVerify answers complete on conn. completeErr is what
// handleComplete returned; with no stored result and no error nothing is
// sent (the sender redials and asks again).
func (s *v2Session) sendFinalVerify(conn transport.Framer, completeErr error) {
	s.mu.Lock()
	var fv protocol.FinalVerify
	have := s.final != nil
	if have {
		fv = *s.final
	}
	s.mu.Unlock()
	if !have {
		if completeErr == nil || errors.Is(completeErr, errSessionEnded) {
			return
		}
		fv = protocol.FinalVerify{Version: protocol.FinalVerifyVersion, Result: protocol.VerifyFailed, Error: completeErr.Error()}
		if s.m != nil {
			fv.TransferID = s.m.ID
		}
	}
	// The log head in the answer must be the record just before ack_sent. Take
	// it and write ack_sent under one lock of the custody log, so a record
	// from another connection (a disconnect, say) cannot land in between.
	build := func(head string) map[string]any {
		fv.LogHead = head
		payload, err := protocol.EncodeFinalVerify(fv)
		if err == nil {
			_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			err = writeFrame(conn, protocol.FrameFinalVerify, payload)
		}
		data := map[string]any{"result": fv.Result, "peer": peer.Format(conn.RemoteAddr())}
		if err != nil {
			data["error"] = err.Error()
		}
		return data
	}
	if s.custody == nil {
		build("")
		return
	}
	id := ""
	if s.m != nil {
		id = s.m.ID
	}
	if err := s.custody.AppendWith("ack_sent", id, s.sessionID, build); err != nil {
		fmt.Fprintf(os.Stderr, "fetchy: warning: custody log: %v\n", err)
	}
}
