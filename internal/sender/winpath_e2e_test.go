package sender

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/state"
	"github.com/os-info/Fetchy/internal/transport"
)

// oldWindowsWire makes the sender put on the wire what a Windows sender
// before the separator fix sent: every "path" in the manifest and in the
// digest frames uses '\'. noFinalVerify also drops the final-verify offer
// (senders before 1.4.5 did not have it).
type oldWindowsWire struct {
	transport.Framer
	noFinalVerify bool
	manifests     *atomic.Int32 // manifest messages rewritten
	digests       *atomic.Int32 // digest frames rewritten
}

var wirePathField = regexp.MustCompile(`"path":"((?:[^"\\]|\\.)*)"`)

func backslashPaths(b []byte) ([]byte, bool) {
	changed := false
	out := wirePathField.ReplaceAllFunc(b, func(m []byte) []byte {
		if !bytes.Contains(m, []byte("/")) {
			return m
		}
		changed = true
		// JSON-escaped backslash.
		return bytes.ReplaceAll(m, []byte("/"), []byte(`\\`))
	})
	return out, changed
}

func (w *oldWindowsWire) WriteMessage(b []byte) error {
	switch {
	case len(b) > 0 && b[0] == '{':
		if w.noFinalVerify {
			b = bytes.ReplaceAll(b, []byte(`"`+protocol.FeatureFinalVerify+`"`), []byte(`"final-verify/0"`))
		}
		if out, ok := backslashPaths(b); ok {
			b = out
			w.manifests.Add(1)
		}
	case len(b) > 0 && b[0] == byte(protocol.FrameDigest):
		if out, ok := backslashPaths(b[1:]); ok {
			b = append([]byte{b[0]}, out...)
			w.digests.Add(1)
		}
	}
	return w.Framer.WriteMessage(b)
}

type winTree struct {
	root  string
	files map[string][]byte // '/' relative path -> content
	dirs  []string
}

// makeWinTree builds a source tree shaped like the reported drive: files
// in nested directories with spaces and '&', and an empty directory.
func makeWinTree(t *testing.T, pieceSize int) winTree {
	t.Helper()
	root := filepath.Join(t.TempDir(), "I")
	tr := winTree{root: root, files: map[string][]byte{
		"Jira/Rambler&Co 2020-10-22T10_03_52+0300.html": []byte("<html>ticket</html>"),
		"Artifactory/sub/b.bin":                         bytes.Repeat([]byte("artf"), pieceSize), // 4 pieces
		"System Volume Information/EDP/c.txt":           []byte("edp"),
		"top.txt":                                       []byte("top"),
	}, dirs: []string{"Jira", "Artifactory", "Artifactory/sub", "System Volume Information", "System Volume Information/EDP", "Empty"}}
	for _, d := range tr.dirs {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(d)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for p, b := range tr.files {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(p)), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return tr
}

// checkLanded asserts every file and directory landed nested under dst and
// nothing anywhere has a backslash in its name.
func checkLanded(t *testing.T, tr winTree, dst string) {
	t.Helper()
	for p, want := range tr.files {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(p)))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: err=%v len=%d want len=%d", p, err, len(got), len(want))
		}
	}
	for _, d := range tr.dirs {
		if st, err := os.Stat(filepath.Join(dst, filepath.FromSlash(d))); err != nil || !st.IsDir() {
			t.Errorf("dir %s: %v", d, err)
		}
	}
	_ = filepath.WalkDir(dst, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.Contains(d.Name(), `\`) {
			t.Errorf("name with a backslash on disk: %q", p)
		}
		return nil
	})
}

func TestV2Loopback_OldWindowsSenderBackslashPaths(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	const pieceSize = 256 << 10
	tr := makeWinTree(t, pieceSize)
	dst := t.TempDir()

	var mu sync.Mutex
	src, dest := map[string]bool{}, map[string]bool{}
	recv := receiverWithDigests(t, dst, psk, &mu, src, dest)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(ctx) }()

	var manifests, digests atomic.Int32
	s := NewSender(Config{
		Address: recv.Addr(), PSK: psk, PieceSize: pieceSize, BlockSize: 16 << 10, Connections: 1,
		DigestAlgos: []string{hash.AlgoSHA256},
	})
	s.wrapConn = func(fr transport.Framer) transport.Framer {
		return &oldWindowsWire{Framer: fr, noFinalVerify: true, manifests: &manifests, digests: &digests}
	}
	if _, err := s.Send(ctx, tr.root); err != nil {
		t.Fatalf("send: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("receive: %v", err)
	}
	if manifests.Load() == 0 || digests.Load() == 0 {
		t.Fatalf("simulation did not rewrite the wire: manifests=%d digests=%d", manifests.Load(), digests.Load())
	}
	checkLanded(t, tr, dst)
	mu.Lock()
	defer mu.Unlock()
	for p := range tr.files {
		if !src[p] || !dest[p] {
			t.Errorf("%s: source digest seen=%v dest digest seen=%v (receiver keys: src=%v dest=%v)", p, src[p], dest[p], src, dest)
		}
	}
}

// The reported case included a resume under a second transfer id. An old
// Windows sender that is interrupted and sends again must resume into the
// same nested files; so must a current sender picking up the same transfer.
func TestV2Loopback_OldWindowsSenderResume(t *testing.T) {
	for _, resumer := range []string{"old-windows", "current"} {
		t.Run(resumer, func(t *testing.T) {
			psk := bytes.Repeat([]byte("k"), 32)
			const pieceSize = 256 << 10
			tr := makeWinTree(t, pieceSize)
			dst := t.TempDir()
			var manifests, digests atomic.Int32
			wrap := func(fr transport.Framer) transport.Framer {
				return &oldWindowsWire{Framer: fr, noFinalVerify: true, manifests: &manifests, digests: &digests}
			}

			// First send: interrupted after the first piece lands.
			recv, recvCancel, errCh := startLoopbackReceiver(t, dst, psk)
			defer recvCancel()
			sendCtx, sendCancel := context.WithCancel(context.Background())
			defer sendCancel()
			var once sync.Once
			s := NewSender(Config{
				Address: recv.Addr(), PSK: psk, PieceSize: pieceSize, BlockSize: 16 << 10, Connections: 1,
				DigestAlgos: []string{hash.AlgoSHA256},
				SendWindow:  2 * pieceSize,
				OnHave:      func(uint32) { once.Do(sendCancel) },
			})
			s.wrapConn = wrap
			id1, err := s.Send(sendCtx, tr.root)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("first send err = %v, want context.Canceled", err)
			}
			if err := <-errCh; err == nil {
				t.Fatal("receiver: expected an incomplete transfer")
			}
			if manifests.Load() == 0 {
				t.Fatal("simulation did not rewrite the manifest")
			}
			// The receiver keyed its resume state by the normalized
			// manifest: the same key a current sender's manifest has.
			info, err := os.Stat(tr.root)
			if err != nil {
				t.Fatal(err)
			}
			km, err := NewSender(Config{PieceSize: pieceSize, BlockSize: 16 << 10}).buildManifest(tr.root, info)
			if err != nil {
				t.Fatal(err)
			}
			if err := km.Validate(); err != nil {
				t.Fatal(err)
			}
			journal := filepath.Join(dst, ".fetchy-state", state.ResumeKey(km)+".journal")
			if _, err := os.Stat(journal); err != nil {
				t.Fatalf("resume journal under the normalized key: %v", err)
			}
			checkNoBackslashNames(t, dst)

			// Second send: a new transfer id, resumes the pieces on disk.
			recv2, recv2Cancel, errCh2 := startLoopbackReceiver(t, dst, psk)
			defer recv2Cancel()
			var msgMu sync.Mutex
			var msgs []string
			note := func(m string) { msgMu.Lock(); msgs = append(msgs, m); msgMu.Unlock() }
			s2 := NewSender(Config{
				Address: recv2.Addr(), PSK: psk, PieceSize: pieceSize, BlockSize: 16 << 10, Connections: 1,
				DigestAlgos: []string{hash.AlgoSHA256},
				OnStatus:    note, OnWaitTick: note,
			})
			if resumer == "old-windows" {
				s2.wrapConn = wrap
			}
			ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel2()
			id2, err := s2.Send(ctx2, tr.root)
			if err != nil {
				t.Fatalf("resume send: %v", err)
			}
			if err := <-errCh2; err != nil {
				t.Fatalf("resume receive: %v", err)
			}
			if id1 == id2 {
				t.Fatalf("second send reused transfer id %s", id1)
			}
			msgMu.Lock()
			joined := strings.Join(msgs, "\n")
			msgMu.Unlock()
			if !strings.Contains(joined, "Resume scan") {
				t.Fatalf("second send did not resume (no Resume scan): %q", joined)
			}
			checkLanded(t, tr, dst)
		})
	}
}

func checkNoBackslashNames(t *testing.T, dst string) {
	t.Helper()
	_ = filepath.WalkDir(dst, func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.Contains(d.Name(), `\`) {
			t.Errorf("name with a backslash on disk: %q", p)
		}
		return nil
	})
}

// receiverWithDigests listens on loopback and records, by path, every source
// and dest digest the receiver reports.
func receiverWithDigests(t *testing.T, dst string, psk []byte, mu *sync.Mutex, src, dest map[string]bool) *receiver.Receiver {
	t.Helper()
	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  dst,
		PSK:        psk,
		OnDigest: func(role string, d hash.FileDigest) {
			mu.Lock()
			defer mu.Unlock()
			if role == "dest" {
				dest[d.Path] = true
			} else {
				src[d.Path] = true
			}
		},
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	return recv
}
