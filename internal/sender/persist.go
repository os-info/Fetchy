package sender

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/os-info/Fetchy/internal/i18n"
)

// persistBackoff is the wait after N consecutive failed dials (1-based).
// 2s, 5s, 15s, 30s, 1m, 2m, 10m, 30m, then 1h cap.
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
		2 * time.Minute,
		10 * time.Minute,
		30 * time.Minute,
	}
	i := failN - 1
	if i >= len(steps) {
		return time.Hour
	}
	return steps[i]
}

func persistRetryable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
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
	s.persistFails = 0
	s.pathRetries = 0
}

func (s *Sender) waitPersist(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.persistFails++
	d := persistBackoff(s.persistFails)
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
