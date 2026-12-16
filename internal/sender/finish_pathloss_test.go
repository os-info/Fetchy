package sender

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/state"
	"github.com/os-info/Fetchy/internal/transport"
)

func finishedXfer(t *testing.T, digests bool) (*v2xfer, *atomic.Int32) {
	t.Helper()
	have := state.NewBitfield(1)
	have.Set(0)
	var reported atomic.Int32
	s := NewSender(Config{OnPathFailed: func() { reported.Add(1) }})
	a, b := newPipePair()
	_ = b.Close()
	_ = a.Close() // the data connection died after the last have
	x := &v2xfer{s: s, sched: NewScheduler(have, 1, 100), conns: []transport.Framer{a}}
	if digests {
		x.digests = []hash.FileDigest{{Path: "f", Algos: map[string]string{hash.AlgoSHA256: "00"}}}
	}
	return x, &reported
}

// When every piece is acknowledged but the data connection dies before the
// complete (or digests) can be written, that is path loss, not a failed
// transfer: finish reports ErrPathFailed so Send redials and sends them
// again, and tells pathfind the path died.
func TestFinish_WriteFailureIsPathLoss(t *testing.T) {
	for _, digests := range []bool{false, true} {
		x, reported := finishedXfer(t, digests)
		err := x.finish()
		if !errors.Is(err, ErrPathFailed) {
			t.Fatalf("digests=%v: finish() = %v, want ErrPathFailed", digests, err)
		}
		if reported.Load() != 1 {
			t.Errorf("digests=%v: OnPathFailed calls = %d, want 1", digests, reported.Load())
		}
		want := "failed to send complete"
		if digests {
			want = "failed to send digest"
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("digests=%v: error %q lacks %q", digests, err, want)
		}
	}
}
