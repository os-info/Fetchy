package sender

import (
	"time"

	"github.com/os-info/Fetchy/internal/i18n"
)

const gib = float64(1 << 30)

// prefixHaveBytes is the contiguous have-run from global piece `from`
// (bytes, not pieces). The first missing piece stops the count — that is
// how long a resume scan must read locally before the first new send.
func (x *v2xfer) prefixHaveBytes(from uint32) int64 {
	if x.m == nil || x.sched == nil {
		return 0
	}
	var n int64
	for i := int(from); i < x.sched.pieceCount; i++ {
		if !x.sched.hasPiece(uint32(i)) {
			break
		}
		_, _, length, ok := x.m.PieceSpan(uint32(i))
		if ok {
			n += length
		}
	}
	return n
}

// resumeScan is the sender-side in-place line while streamReader walks
// already-have pieces. It does not move sent/OnProgress (those are network
// have/acks). skipTotal is prefixHaveBytes for the current file.
type resumeScan struct {
	x         *v2xfer
	skipTotal int64
	skipped   int64
	start     time.Time
	last      time.Time
	minTick   time.Duration
	finished  bool
}

func (x *v2xfer) newResumeScan(skipTotal int64) *resumeScan {
	if skipTotal <= 0 || x == nil || x.s == nil {
		return nil
	}
	if x.s.config.OnWaitTick == nil && x.s.config.OnStatus == nil {
		return nil
	}
	tick := 2 * time.Second
	if x.scanTick > 0 {
		tick = x.scanTick
	}
	now := time.Now()
	return &resumeScan{
		x:         x,
		skipTotal: skipTotal,
		start:     now,
		last:      now.Add(-tick),
		minTick:   tick,
	}
}

func (s *resumeScan) note(n int64) {
	if s == nil || s.finished || n <= 0 {
		return
	}
	s.skipped += n
	if s.skipped > s.skipTotal {
		s.skipped = s.skipTotal
	}
	now := time.Now()
	if now.Sub(s.last) < s.minTick {
		return
	}
	s.last = now
	s.emitTick(now)
}

func (s *resumeScan) finish() {
	if s == nil || s.finished {
		return
	}
	s.finished = true
	if s.skipped == 0 || s.x.s.config.OnStatus == nil {
		return
	}
	now := time.Now()
	s.x.s.config.OnStatus(i18n.T(i18n.KResumeScanDone,
		float64(s.skipped)/gib,
		now.Sub(s.start).Round(time.Second)))
}

func (s *resumeScan) emitTick(now time.Time) {
	if s.x.s.config.OnWaitTick == nil {
		return
	}
	elapsed := now.Sub(s.start).Seconds()
	// A rate needs time to mean anything: a prefix skipped in well under a
	// second would show an absurd figure (hundreds of millions of MB/s).
	var rate float64
	if elapsed >= 1 {
		rate = float64(s.skipped) / elapsed
	}
	eta := "unknown"
	if rate > 0 && s.skipTotal > s.skipped {
		eta = (time.Duration(float64(s.skipTotal-s.skipped)/rate) * time.Second).Round(time.Second).String()
	}
	pct := float64(0)
	if s.skipTotal > 0 {
		pct = float64(s.skipped) * 100 / float64(s.skipTotal)
	}
	s.x.s.config.OnWaitTick(i18n.T(i18n.KResumeScan,
		float64(s.skipped)/gib,
		float64(s.skipTotal)/gib,
		pct,
		rate/1e6,
		eta))
}
