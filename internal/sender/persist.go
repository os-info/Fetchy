package sender

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/os-info/Fetchy/internal/i18n"
)

// persistBackoffCap is the longest wait between redials. With the old 1 h cap
// a sender could sit idle for up to an hour after the network came back; now
// it is back within about two minutes.
const persistBackoffCap = 2 * time.Minute

// persistBackoff is the base wait after N consecutive failed dials (1-based):
// 2s, 5s, 15s, 30s, 1m, then the 2m cap. waitPersist adds jitter.
func persistBackoff(failN int) time.Duration {
	if failN < 1 {
		failN = 1
	}
	steps := [...]time.Duration{
		2 * time.Second,
		5 * time.Second,
		15 * time.Second,
		30 * time.Second,
		time.Minute,
	}
	i := failN - 1
	if i >= len(steps) {
		return persistBackoffCap
	}
	return steps[i]
}

// persistJitter takes up to 20% off d (r in [0,1)), so senders that lost the
// same link do not all redial at the same instant. It never adds, so a wait
// never exceeds persistBackoffCap.
func persistJitter(d time.Duration, r float64) time.Duration {
	if r < 0 {
		r = 0
	}
	if r >= 1 {
		r = 0.999
	}
	return d - time.Duration(float64(d)*0.2*r)
}

// jitterFraction returns a uniform value in [0,1) from crypto/rand (0 if the
// read fails, which keeps the full wait).
func jitterFraction() float64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return float64(binary.LittleEndian.Uint64(b[:])>>11) / (1 << 53)
}

func persistRetryable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	// A receiver that hashed the dest and answered mismatch or failed has
	// spoken: retrying the same data cannot change that.
	if errors.Is(err, ErrVerifyMismatch) || errors.Is(err, ErrReceiverFailed) {
		return false
	}
	if errors.Is(err, ErrPathFailed) || errors.Is(err, io.EOF) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	for _, e := range []error{
		syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.ETIMEDOUT,
		syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EPIPE,
	} {
		if errors.Is(err, e) {
			return true
		}
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "does not match expected") ||
		strings.Contains(s, "invalid manifest") ||
		strings.Contains(s, "psk too short") {
		return false
	}
	for _, p := range []string{
		"timeout", "reset", "refused", "unreachable", "no such host",
		"broken pipe", "connection failed", "network is down",
		"temporarily unavailable", "i/o timeout", "eof",
	} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

func (s *Sender) notePersistProgress() {
	if s == nil {
		return
	}
	s.persistMu.Lock()
	s.persistFails = 0
	s.pathRetries = 0
	s.persistMu.Unlock()
}

func (s *Sender) waitPersist(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.persistMu.Lock()
	s.persistFails++
	fails := s.persistFails
	s.persistMu.Unlock()
	d := persistJitter(persistBackoff(fails), jitterFraction())
	s.event("redial", map[string]any{"kind": "persist", "failures": fails, "wait": d.String()})
	if s.config.OnStatus != nil {
		s.config.OnStatus(i18n.T(i18n.KPersistRetry, d.Round(time.Second).String()))
	}
	sleep := s.persistSleep
	if sleep == nil {
		sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	return sleep(ctx, d)
}

func (s *Sender) persistOrReturn(ctx context.Context, err error, wrap string) error {
	if s.config.Persist && persistRetryable(err) && ctx.Err() == nil {
		s.close()
		s.manifestSent = false
		if waitErr := s.waitPersist(ctx); waitErr != nil {
			return waitErr
		}
		return nil
	}
	s.close()
	return fmt.Errorf(wrap, err)
}
