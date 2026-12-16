package sender

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/relay"
	"github.com/os-info/Fetchy/internal/relaytoken"
)

type testRelay struct {
	*relay.Relay
	stop context.CancelFunc
}

// kill stops the relay like a crash or a lost uplink: listeners closed and
// every spliced session cut.
func (r testRelay) kill() { r.stop(); _ = r.Close() }

func startKillableRelay(t *testing.T, store *relaytoken.Store) testRelay {
	t.Helper()
	r, err := relay.New(relay.Config{ListenTCP: []int{0}, Tokens: store})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { _ = r.Close() })
	go func() { _ = r.Start(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for r.FirstAddr() == "" {
		if time.Now().After(deadline) {
			t.Fatal("relay did not bind")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return testRelay{Relay: r, stop: cancel}
}

// twoRelayCollector starts two relays and a collector parked on both
// (--relay A,B) running as a daemon. It returns the relays, the output dir
// and a channel that receives each completed transfer's byte count.
func twoRelayCollector(t *testing.T, psk []byte) (relA, relB testRelay, dstDir string, done chan int64) {
	t.Helper()
	dir := t.TempDir()
	tok := writeRelayToken(t, dir, "lab-ams")
	store, err := relaytoken.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, b := startKillableRelay(t, store), startKillableRelay(t, store)
	dstDir = t.TempDir()
	done = make(chan int64, 4)
	recv := receiver.NewReceiver(receiver.Config{
		OutputDir:  dstDir,
		PSK:        psk,
		Relay:      a.FirstAddr() + "," + b.FirstAddr(),
		RelayToken: tok,
		OnComplete: func(_ string, n int64) { done <- n },
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { _ = recv.Close() })
	go func() { _ = recv.Start(ctx) }()
	waitRelayParked(t, a.Relay, "lab-ams")
	waitRelayParked(t, b.Relay, "lab-ams")
	return a, b, dstDir, done
}

type statusLog struct {
	mu  sync.Mutex
	all []string
}

func (l *statusLog) add(m string) { l.mu.Lock(); l.all = append(l.all, m); l.mu.Unlock() }
func (l *statusLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.all, "\n")
}

// The first relay is down: the sender moves on to --relay-fallback and the
// collector, parked on both, takes the transfer there.
func TestRelayFailover_FirstRelayDown(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	relA, relB, dstDir, done := twoRelayCollector(t, psk)
	addrA := relA.FirstAddr()
	relA.kill()
	waitClosed(t, addrA)

	payload := bytes.Repeat([]byte("fail"), 50_000)
	src := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}
	var st statusLog
	s := NewSender(Config{
		Address:     addrA,
		PSK:         psk,
		Slot:        "lab-ams",
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 2,
		OnStatus:    st.add,
	})
	s.config.RelayFallbacks = []string{relB.FirstAddr()}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatalf("send: %v\nstatus:\n%s", err, st.String())
	}
	waitDone(t, done)
	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch err=%v n=%d", err, len(got))
	}
	if !strings.Contains(st.String(), "connected through "+relB.FirstAddr()) {
		t.Fatalf("no failover status:\n%s", st.String())
	}
}

// The relay carrying the transfer goes away mid-transfer: the --persist
// redial fails on it, moves to the next relay, and the transfer resumes
// there and completes with the right content.
func TestRelayFailover_MidTransferResumesOnNextRelay(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	relA, relB, dstDir, done := twoRelayCollector(t, psk)
	addrA := relA.FirstAddr()

	payload := make([]byte, 24<<20)
	_, _ = rand.Read(payload)
	src := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}
	var st statusLog
	var haves atomic.Int64 // counts every have, resume bitfield included
	var killed atomic.Bool
	s := NewSender(Config{
		Address:     addrA,
		PSK:         psk,
		Slot:        "lab-ams",
		PieceSize:   256 << 10,
		BlockSize:   64 << 10,
		Connections: 2,
		Persist:     true,
		OnStatus:    st.add,
	})
	s.config.RelayFallbacks = []string{relB.FirstAddr()}
	s.config.OnHave = func(piece uint32) {
		if haves.Add(1) == 8 && killed.CompareAndSwap(false, true) {
			go relA.kill()
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatalf("send: %v\nstatus:\n%s", err, st.String())
	}
	if !killed.Load() {
		t.Fatal("relay A was never closed mid-transfer")
	}
	waitDone(t, done)
	got, err := os.ReadFile(filepath.Join(dstDir, "big.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("content mismatch after failover err=%v n=%d", err, len(got))
	}
	log := st.String()
	if !strings.Contains(log, "connected through "+relB.FirstAddr()) {
		t.Fatalf("no failover to relay B:\n%s", log)
	}
	// The transfer resumed on relay B: a join answered there after the kill.
	// How many pieces that resume skips depends on the receiver's resume
	// state at that moment (with the resume journal, only pieces already
	// committed count), so it is not asserted here; the content check above
	// proves the result.
	i := strings.Index(log, "connected through "+relB.FirstAddr())
	if !strings.Contains(log[i:], "Receiver bitfield: ") {
		t.Fatalf("no resume on relay B:\n%s", log)
	}
}

func waitClosed(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return
		}
		_ = c.Close()
		if time.Now().After(deadline) {
			t.Fatalf("%s still accepting", addr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func waitDone(t *testing.T, done chan int64) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("collector never completed the transfer")
	}
}
