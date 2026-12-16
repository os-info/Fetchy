package sender

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
)

// TestResumeCost measures what a --digest resume reads from the source on a
// large sparse file, with the saved source hash state and without it (the
// pre-1.4.3 full re-read, which is also the fallback when no state exists).
// Opt-in: FETCHY_RESUME_COST_GB=4 go test -run TestResumeCost -v ./internal/sender
func TestResumeCost(t *testing.T) {
	gbs := os.Getenv("FETCHY_RESUME_COST_GB")
	if gbs == "" {
		t.Skip("set FETCHY_RESUME_COST_GB to run")
	}
	gb, err := strconv.Atoi(gbs)
	if err != nil || gb < 1 {
		t.Fatalf("FETCHY_RESUME_COST_GB=%q", gbs)
	}
	const pieceSize = 16 << 20
	size := int64(gb) << 30
	pieces := size / pieceSize
	src := filepath.Join(t.TempDir(), "sparse.img")
	f, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	marker := make([]byte, 1<<20)
	for i := int64(0); i < 8; i++ { // some non-zero data spread over the image
		_, _ = rand.Read(marker)
		if _, err := f.WriteAt(marker, i*size/8); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.Close()

	psk := bytes.Repeat([]byte("k"), 32)
	type row struct {
		cut          float64
		state        bool
		held         int
		read         int64
		elapsed      time.Duration
		receiverRead string
	}
	var rows []row
	for _, cut := range []float64{0.25, 0.5, 0.75} {
		for _, withState := range []bool{true, false} {
			dst, stateDir := t.TempDir(), t.TempDir()
			r1 := startDigestRecv(t, dst, psk, 30*time.Minute)
			sendUntil(t, r1.recv.Addr(), psk, src, stateDir, pieceSize, int32(float64(pieces)*cut))
			if err := <-r1.errCh; err == nil {
				t.Fatal("partial receive should be incomplete")
			}
			if !withState {
				_ = os.RemoveAll(stateDir)
				stateDir = t.TempDir()
			}
			read := countingOpen(t)
			r2 := startDigestRecv(t, dst, psk, 30*time.Minute)
			var mu sync.Mutex
			var status []string
			s := NewSender(Config{
				Address: r2.recv.Addr(), PSK: psk, PieceSize: pieceSize, BlockSize: 64 << 10, Connections: 1,
				DigestAlgos: []string{hash.AlgoSHA256}, StateDir: stateDir,
				OnStatus: func(m string) { mu.Lock(); status = append(status, m); mu.Unlock() },
			})
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			start := time.Now()
			_, err := s.Send(ctx, src)
			el := time.Since(start)
			cancel()
			if err != nil {
				t.Fatalf("resume: %v", err)
			}
			if err := <-r2.errCh; err != nil {
				t.Fatalf("receiver: %v", err)
			}
			mu.Lock()
			held := bitfieldCount(status)
			mu.Unlock()
			rows = append(rows, row{cut, withState, held, read.Load(), el, fmt.Sprintf("%d MiB once at complete", size>>20)})
			_ = os.RemoveAll(dst)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\nfile %d GiB sparse, %d MiB pieces, 1 connection, sha256\n", gb, pieceSize>>20)
	fmt.Fprintf(&b, "%-5s %-12s %-14s %-16s %-16s %-10s %s\n", "cut", "hash state", "held at resume", "missing (MiB)", "source read MiB", "resume s", "receiver dest read (by design)")
	for _, r := range rows {
		st := "saved"
		if !r.state {
			st = "none (old)"
		}
		missing := (size - int64(r.held)*pieceSize) >> 20
		fmt.Fprintf(&b, "%-5.2f %-12s %-14d %-16d %-16d %-10.1f %s\n", r.cut, st, r.held, missing, r.read>>20, r.elapsed.Seconds(), r.receiverRead)
	}
	t.Log(b.String())
}
