package sender

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPersistBackoff_Schedule(t *testing.T) {
	want := []time.Duration{
		2 * time.Second,
		5 * time.Second,
		15 * time.Second,
		30 * time.Second,
		time.Minute,
		2 * time.Minute,
		10 * time.Minute,
		30 * time.Minute,
		time.Hour,
		time.Hour,
	}
	for i, d := range want {
		got := persistBackoff(i + 1)
		if got != d {
			t.Fatalf("fail %d: backoff=%s want %s", i+1, got, d)
		}
	}
}

func TestPersistRetryable_NetworkYesAuthNo(t *testing.T) {
	if persistRetryable(nil) {
		t.Fatal("nil must not retry")
	}
	if persistRetryable(context.Canceled) {
		t.Fatal("cancel must not retry")
	}
	if persistRetryable(errors.New("peer certificate public key does not match expected PSK-derived key")) {
		t.Fatal("bad PSK must not retry")
	}
	if persistRetryable(errors.New("sender: invalid manifest: empty")) {
		t.Fatal("invalid manifest must not retry")
	}
	if !persistRetryable(ErrPathFailed) {
		t.Fatal("path failed must retry")
	}
	if !persistRetryable(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}) {
		t.Fatal("conn refused must retry")
	}
	if !persistRetryable(fmtTimeout("i/o timeout")) {
		t.Fatal("timeout must retry")
	}
	if !persistRetryable(io.EOF) {
		t.Fatal("EOF must retry")
	}
}

type timeoutErr string

func fmtTimeout(s string) error      { return timeoutErr(s) }
func (e timeoutErr) Error() string   { return string(e) }
func (e timeoutErr) Timeout() bool   { return strings.Contains(string(e), "timeout") }
func (e timeoutErr) Temporary() bool { return true }

func TestRetryAfterPathLoss_PersistPastMax(t *testing.T) {
	s := NewSender(Config{Address: "x", PSK: make([]byte, 32), Persist: true})
	s.pathRetries = maxPathRetries
	if !s.retryAfterPathLoss(context.Background(), ErrPathFailed) {
		t.Fatal("persist must keep retrying after maxPathRetries")
	}
}

func TestRetryAfterPathLoss_NoPersistStillStops(t *testing.T) {
	s := NewSender(Config{Address: "x", PSK: make([]byte, 32)})
	s.pathRetries = maxPathRetries
	if s.retryAfterPathLoss(context.Background(), ErrPathFailed) {
		t.Fatal("without persist, maxPathRetries still stops")
	}
}

func TestWaitPersist_StatusAndBackoffThenReset(t *testing.T) {
	var waits []time.Duration
	var status []string
	s := NewSender(Config{
		Address: "x", PSK: make([]byte, 32), Persist: true,
		OnStatus: func(msg string) { status = append(status, msg) },
	})
	s.persistSleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	if err := s.waitPersist(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.waitPersist(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 2 || waits[0] != 2*time.Second || waits[1] != 5*time.Second {
		t.Fatalf("waits=%v", waits)
	}
	if len(status) != 2 || !strings.Contains(status[0], "retry in") {
		t.Fatalf("status %q", status)
	}
	s.notePersistProgress()
	if err := s.waitPersist(context.Background()); err != nil {
		t.Fatal(err)
	}
	if waits[2] != 2*time.Second {
		t.Fatalf("after progress backoff should reset, got %s", waits[2])
	}
}

func TestWaitPersist_HonorsCancel(t *testing.T) {
	s := NewSender(Config{Address: "x", PSK: make([]byte, 32), Persist: true})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.waitPersist(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}
