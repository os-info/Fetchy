package sender

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/custody"
	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/receiver"
)

const fvName = "evidence-final.bin"

func fvSource(t *testing.T) (string, []byte) {
	t.Helper()
	dir := t.TempDir()
	payload := make([]byte, 700<<10)
	for i := range payload {
		payload[i] = byte(i*7 + i/1024)
	}
	p := filepath.Join(dir, fvName)
	if err := os.WriteFile(p, payload, 0600); err != nil {
		t.Fatal(err)
	}
	return p, payload
}

type eventLog struct {
	mu  sync.Mutex
	evs []string
	dat []map[string]any
}

func (e *eventLog) add(name string, data map[string]any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.evs = append(e.evs, name)
	e.dat = append(e.dat, data)
}

func (e *eventLog) has(name string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, n := range e.evs {
		if n == name {
			return true
		}
	}
	return false
}

func fvSender(addr string, psk []byte, digests bool, ev *eventLog) *Sender {
	cfg := Config{
		Address:     addr,
		PSK:         psk,
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 2,
		StateDir:    "",
	}
	if digests {
		cfg.DigestAlgos = []string{hash.AlgoSHA256}
	}
	if ev != nil {
		cfg.OnEvent = ev.add
	}
	return NewSender(cfg)
}

func readCustody(t *testing.T, path string) []custody.Record {
	t.Helper()
	if _, err := custody.VerifyFile(path); err != nil {
		t.Fatalf("custody chain %s: %v", path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []custody.Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var r custody.Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func custodyEvents(recs []custody.Record, name string) []custody.Record {
	var out []custody.Record
	for _, r := range recs {
		if r.Event == name {
			out = append(out, r)
		}
	}
	return out
}

func recvCustodyPath(dst string) string {
	return filepath.Join(dst, ".fetchy-state", custody.FileName)
}

func TestFinalVerify_Verified(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	src, payload := fvSource(t)
	dst := t.TempDir()
	recv, cancel, errCh := startLoopbackReceiver(t, dst, psk)
	defer cancel()
	ev := &eventLog{}
	s := fvSender(recv.Addr(), psk, true, ev)
	ctx, done := context.WithTimeout(context.Background(), 15*time.Second)
	defer done()
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	v := s.Verdict()
	if v == nil || v.Result != VerdictVerified {
		t.Fatalf("verdict = %+v, want verified", v)
	}
	if !v.HashCompared || v.Final == nil || v.Final.FinalHash != v.ExpectedHash || v.Final.FinalHashKind != protocol.FinalHashDigests {
		t.Fatalf("final hash not compared: %+v final=%+v", v, v.Final)
	}
	got, _ := os.ReadFile(filepath.Join(dst, fvName))
	if !bytes.Equal(got, payload) {
		t.Fatal("dest differs")
	}
	for _, name := range []string{"connect", "complete_sent", "verify"} {
		if !ev.has(name) {
			t.Errorf("sender event %q missing (got %v)", name, ev.evs)
		}
	}
	recs := readCustody(t, recvCustodyPath(dst))
	vs := custodyEvents(recs, custody.EventVerify)
	if len(vs) != 1 || vs[0].Data["result"] != protocol.VerifyVerified {
		t.Fatalf("receiver verify records = %+v", vs)
	}
	acks := custodyEvents(recs, "ack_sent")
	if len(acks) != 1 || acks[0].Data["error"] != nil {
		t.Fatalf("ack_sent = %+v", acks)
	}
	// The head the receiver reported is the record just before ack_sent,
	// which anchors the receiver's log in the sender's records.
	if acks[0].Prev != v.Final.LogHead {
		t.Fatalf("log head %s, ack_sent prev %s", v.Final.LogHead, acks[0].Prev)
	}
	if len(custodyEvents(recs, custody.EventFileHash)) != 1 || len(custodyEvents(recs, custody.EventEnd)) != 1 {
		t.Fatalf("receiver records: %+v", recs)
	}
}

func TestFinalVerify_VerifiedWithoutDigests(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	src, _ := fvSource(t)
	dst := t.TempDir()
	recv, cancel, errCh := startLoopbackReceiver(t, dst, psk)
	defer cancel()
	s := fvSender(recv.Addr(), psk, false, nil)
	ctx, done := context.WithTimeout(context.Background(), 15*time.Second)
	defer done()
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	v := s.Verdict()
	if v == nil || v.Result != VerdictVerified || v.Final.FinalHashKind != protocol.FinalHashPieces || v.HashCompared {
		t.Fatalf("verdict = %+v final=%+v", v, v.Final)
	}
}

// corruptOnHash flips one dest byte when the receiver starts its final
// hash of fvName: every piece was verified on arrival, so only the final
// whole-file hash can catch it.
func corruptOnHash(t *testing.T, dst string) func(string) {
	return func(msg string) {
		if !strings.Contains(msg, fvName) {
			return
		}
		f, err := os.OpenFile(filepath.Join(dst, fvName), os.O_RDWR, 0)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = f.Close() }()
		b := make([]byte, 1)
		_, _ = f.ReadAt(b, 1000)
		b[0] ^= 0xff
		_, _ = f.WriteAt(b, 1000)
	}
}

func TestFinalVerify_Mismatch(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	src, _ := fvSource(t)
	dst := t.TempDir()
	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0", OutputDir: dst, PSK: psk,
		OnStatus: corruptOnHash(t, dst),
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(rctx) }()

	s := fvSender(recv.Addr(), psk, true, nil)
	s.config.Persist = true // a mismatch must not be retried
	ctx, done := context.WithTimeout(context.Background(), 15*time.Second)
	defer done()
	_, err := s.Send(ctx, src)
	if !errors.Is(err, ErrVerifyMismatch) {
		t.Fatalf("Send = %v, want ErrVerifyMismatch", err)
	}
	if errors.Is(err, ErrUnconfirmed) {
		t.Fatal("mismatch reported as unconfirmed")
	}
	v := s.Verdict()
	if v == nil || v.Result != VerdictMismatch || v.Final == nil || len(v.Final.Mismatched) != 1 || v.Final.Mismatched[0] != fvName {
		t.Fatalf("verdict = %+v", v)
	}
	if rerr := <-errCh; rerr == nil || !strings.Contains(rerr.Error(), "digest mismatch") {
		t.Fatalf("receiver = %v", rerr)
	}
	vs := custodyEvents(readCustody(t, recvCustodyPath(dst)), custody.EventVerify)
	if len(vs) != 1 || vs[0].Data["result"] != protocol.VerifyMismatch {
		t.Fatalf("receiver verify records = %+v", vs)
	}
}

// cutProxy forwards TCP to target. cut drops every live connection; with
// refuse set it also closes new connections at once (receiver down).
type cutProxy struct {
	ln     net.Listener
	target string
	refuse atomic.Bool
	mu     sync.Mutex
	conns  []net.Conn
}

func newCutProxy(t *testing.T, target string) *cutProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &cutProxy{ln: ln, target: target}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if p.refuse.Load() {
				_ = c.Close()
				continue
			}
			u, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, c, u)
			p.mu.Unlock()
			go func() { _, _ = io.Copy(u, c); _ = u.Close() }()
			go func() { _, _ = io.Copy(c, u); _ = c.Close() }()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); p.cut() })
	return p
}

func (p *cutProxy) addr() string { return p.ln.Addr().String() }

func (p *cutProxy) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

// The receiver goes away (crash, power loss) after every piece is
// acknowledged and before it answers complete: the sender must not report
// success, and says the transfer is unconfirmed.
func TestFinalVerify_ReceiverCrashBeforeAck(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	src, _ := fvSource(t)
	dst := t.TempDir()
	var proxy *cutProxy
	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0", OutputDir: dst, PSK: psk,
		OnStatus: func(msg string) {
			if strings.Contains(msg, fvName) {
				proxy.refuse.Store(true)
				proxy.cut()
			}
		},
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	proxy = newCutProxy(t, recv.Addr())
	rctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	accDone := make(chan struct{})
	go func() { _ = recv.AcceptOne(rctx); close(accDone) }()
	// The receiver keeps finalizing after the send ends: wait for it before
	// the temp dir is removed.
	defer func() { cancel(); <-accDone; recv.WaitHandlers() }()

	ev := &eventLog{}
	s := fvSender(proxy.addr(), psk, true, ev)
	ctx, done := context.WithTimeout(context.Background(), 15*time.Second)
	defer done()
	_, err := s.Send(ctx, src)
	if !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("Send = %v, want ErrUnconfirmed", err)
	}
	if v := s.Verdict(); v == nil || v.Result != VerdictUnconfirmed {
		t.Fatalf("verdict = %+v", v)
	}
	if !ev.has("disconnect") || !ev.has("complete_sent") {
		t.Fatalf("events %v", ev.evs)
	}
}

// The connection drops while the receiver hashes the dest. The sender
// redials; the receiver sees every piece already there (nothing is sent
// again) and answers the repeated complete from the result of the first
// final hash, without hashing the dest a second time.
func TestFinalVerify_ReconnectDuringFinalize(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	src, payload := fvSource(t)
	dst := t.TempDir()
	var proxy *cutProxy
	var hashes atomic.Int32
	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0", OutputDir: dst, PSK: psk,
		OnStatus: func(msg string) {
			if strings.Contains(msg, fvName) && hashes.Add(1) == 1 {
				proxy.cut()
				time.Sleep(300 * time.Millisecond) // the redial arrives while this hash runs
			}
		},
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	proxy = newCutProxy(t, recv.Addr())
	rctx, cancel := context.WithCancel(context.Background())
	recvDone := make(chan struct{})
	go func() { _ = recv.Start(rctx); close(recvDone) }()
	defer func() { cancel(); <-recvDone; recv.WaitHandlers() }()

	ev := &eventLog{}
	s := fvSender(proxy.addr(), psk, true, ev)
	ctx, done := context.WithTimeout(context.Background(), 20*time.Second)
	defer done()
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatal(err)
	}
	v := s.Verdict()
	if v == nil || v.Result != VerdictVerified || v.Final == nil || !v.Final.Cached || !v.HashCompared {
		t.Fatalf("verdict = %+v final=%+v", v, v.Final)
	}
	if n := hashes.Load(); n != 1 {
		t.Fatalf("dest hashed %d times, want 1", n)
	}
	if !ev.has("disconnect") || !ev.has("redial") {
		t.Fatalf("events %v", ev.evs)
	}
	got, _ := os.ReadFile(filepath.Join(dst, fvName))
	if !bytes.Equal(got, payload) {
		t.Fatal("dest differs")
	}
	// Wait for the receiver to write its end records, then check the
	// second session resumed with every piece.
	deadline := time.Now().Add(5 * time.Second)
	var recs []custody.Record
	for time.Now().Before(deadline) {
		recs = readCustody(t, recvCustodyPath(dst))
		if len(custodyEvents(recs, custody.EventEnd)) >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(custodyEvents(recs, custody.EventStart)) != 2 {
		t.Fatalf("want two receiver sessions, records %+v", recs)
	}
	res := custodyEvents(recs, custody.EventResume)
	if len(res) != 1 || res[0].Data["have_pieces"] != res[0].Data["total_pieces"] {
		t.Fatalf("resume records = %+v", res)
	}
	vs := custodyEvents(recs, custody.EventVerify)
	if len(vs) != 2 || vs[1].Data["cached"] != true {
		t.Fatalf("verify records = %+v", vs)
	}
}

// An older receiver does not offer the feature: the data arrives, the send
// succeeds, and the verdict says unconfirmed instead of claiming success.
func TestFinalVerify_OldReceiver(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	src, payload := fvSource(t)
	dst := t.TempDir()
	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0", OutputDir: dst, PSK: psk, DisableFinalVerify: true,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(rctx) }()
	s := fvSender(recv.Addr(), psk, true, nil)
	ctx, done := context.WithTimeout(context.Background(), 15*time.Second)
	defer done()
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	v := s.Verdict()
	if v == nil || v.Result != VerdictUnconfirmed || !strings.Contains(v.Reason, "older") {
		t.Fatalf("verdict = %+v", v)
	}
	got, _ := os.ReadFile(filepath.Join(dst, fvName))
	if !bytes.Equal(got, payload) {
		t.Fatal("dest differs")
	}
	if len(custodyEvents(readCustody(t, recvCustodyPath(dst)), "ack_sent")) != 0 {
		t.Fatal("old-mode receiver must not answer complete")
	}
}

func TestPersistRetryable_VerifyResultsAreFinal(t *testing.T) {
	for _, err := range []error{ErrVerifyMismatch, ErrReceiverFailed} {
		if persistRetryable(errors.Join(err, errors.New("connection reset"))) {
			t.Errorf("%v must not be retried", err)
		}
	}
}
