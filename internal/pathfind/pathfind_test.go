package pathfind

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNegotiate_FirstCandidateWins(t *testing.T) {
	ctrl := newPipeControl()
	srv := &Server{Bound: []Candidate{
		{ProtoTCP, 443, 1},
		{ProtoTCP, 80, 2},
	}, Mux: true}
	go srv.ServeConn(context.Background(), ctrl.Server)
	sel, err := (&Client{
		Ctrl:  ctrl.Client,
		Probe: func(_ context.Context, c Candidate) Class { return ClassOpen },
	}).Negotiate(context.Background(), Hello{Version: 1, ClientID: "c", Nonce: "n"})
	if err != nil || sel.Proto != ProtoTCP || sel.Port != 443 {
		t.Fatalf("sel=%+v err=%v", sel, err)
	}
}

func TestNegotiate_AllDedicatedFailUsesMux(t *testing.T) {
	ctrl := newPipeControl()
	srv := &Server{Bound: []Candidate{{ProtoTCP, 443, 1}}, Mux: true}
	go srv.ServeConn(context.Background(), ctrl.Server)
	sel, err := (&Client{
		Ctrl:  ctrl.Client,
		Probe: func(context.Context, Candidate) Class { return ClassFiltered },
	}).Negotiate(context.Background(), Hello{Version: 1, ClientID: "c", Nonce: "n"})
	if err != nil || sel.Proto != ProtoHTTPS || sel.Port != 0 {
		t.Fatalf("sel=%+v err=%v", sel, err)
	}
}

func TestNegotiate_ControlPSKFailStopsWithZeroProbes(t *testing.T) {
	// Client.Negotiate is not called if control never comes up.
	// Test Server.ServeConn is never reached: Client.Negotiate returns
	// when Ctrl.ReadJSON returns a permanent ErrorMsg before Candidates.
	ctrl := newPipeControl()
	go func() {
		_ = ctrl.Server.WriteJSON(ErrorMsg{Code: "psk", Reason: "wrong-peer", Permanent: true})
	}()
	probes := 0
	_, err := (&Client{
		Ctrl:  ctrl.Client,
		Probe: func(context.Context, Candidate) Class { probes++; return ClassOpen },
	}).Negotiate(context.Background(), Hello{Version: 1, ClientID: "c", Nonce: "n"})
	if err == nil || probes != 0 {
		t.Fatalf("err=%v probes=%d", err, probes)
	}
}

func TestNegotiate_PathFailedSelectsNext(t *testing.T) {
	ctrl := newPipeControl()
	srv := &Server{Bound: []Candidate{
		{ProtoTCP, 443, 1},
		{ProtoTCP, 80, 2},
	}, Mux: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.ServeConn(ctx, ctrl.Server)
	cli := &Client{Ctrl: ctrl.Client, Probe: func(context.Context, Candidate) Class { return ClassOpen }}
	sel, err := cli.Negotiate(ctx, Hello{Version: 1, ClientID: "c", Nonce: "n"})
	if err != nil || sel.Port != 443 {
		t.Fatal(sel, err)
	}
	next, err := cli.ReportFailed(ctx, PathFailed{SessionID: sel.SessionID, Proto: sel.Proto, Port: sel.Port, Reason: "rst"})
	if err != nil || next.Port != 80 {
		t.Fatalf("next=%+v err=%v", next, err)
	}
}

func TestServer_OmitsUnboundPort(t *testing.T) {
	ctrl := newPipeControl()
	srv := &Server{Bound: []Candidate{{ProtoTCP, 443, 1}}, Mux: false} // 80 did not bind
	go srv.ServeConn(context.Background(), ctrl.Server)
	// intercept: after Negotiate, the Probe should only be called for 443
	seen := []int{}
	_, err := (&Client{
		Ctrl: ctrl.Client,
		Probe: func(_ context.Context, c Candidate) Class {
			seen = append(seen, c.Port)
			return ClassOpen
		},
	}).Negotiate(context.Background(), Hello{Version: 1, ClientID: "c", Nonce: "n"})
	if err != nil || len(seen) != 1 || seen[0] != 443 {
		t.Fatalf("seen=%v err=%v", seen, err)
	}
}

func TestNegotiate_SelectsByPriNotAdvertisedOrder(t *testing.T) {
	ctrl := newPipeControl()
	srv := &Server{Bound: []Candidate{
		{ProtoTCP, 80, 2},
		{ProtoTCP, 443, 1},
	}, Mux: false}
	go srv.ServeConn(context.Background(), ctrl.Server)
	sel, err := (&Client{
		Ctrl:  ctrl.Client,
		Probe: func(context.Context, Candidate) Class { return ClassOpen },
	}).Negotiate(context.Background(), Hello{Version: 1, ClientID: "c", Nonce: "n"})
	if err != nil || sel.Proto != ProtoTCP || sel.Port != 443 {
		t.Fatalf("sel=%+v err=%v", sel, err)
	}
}

func TestNegotiate_SelectsQUICWhenTCPFiltered(t *testing.T) {
	ctrl := newPipeControl()
	srv := &Server{Bound: []Candidate{
		{ProtoTCP, 1, 1},
		{ProtoQUIC, 443, 2},
	}, Mux: true}
	go srv.ServeConn(context.Background(), ctrl.Server)
	sel, err := (&Client{
		Ctrl: ctrl.Client,
		Probe: func(_ context.Context, c Candidate) Class {
			if c.Proto == ProtoQUIC {
				return ClassOpen
			}
			return ClassFiltered
		},
	}).Negotiate(context.Background(), Hello{Version: 1, ClientID: "c", Nonce: "n"})
	if err != nil || sel.Proto != ProtoQUIC || sel.Port != 443 {
		t.Fatalf("sel=%+v err=%v", sel, err)
	}
}

func TestNegotiate_PrefersTCP443OverQUIC(t *testing.T) {
	ctrl := newPipeControl()
	srv := &Server{Bound: []Candidate{
		{ProtoQUIC, 443, 2},
		{ProtoTCP, 443, 1},
		{ProtoTCP, 80, 3},
	}, Mux: true}
	go srv.ServeConn(context.Background(), ctrl.Server)
	// Dedicated probes run in parallel (Client.probeDedicated), so the
	// recorder needs a lock.
	var (
		mu     sync.Mutex
		probed []Proto
	)
	sel, err := (&Client{
		Ctrl: ctrl.Client,
		Probe: func(_ context.Context, c Candidate) Class {
			mu.Lock()
			probed = append(probed, c.Proto)
			mu.Unlock()
			return ClassOpen
		},
	}).Negotiate(context.Background(), Hello{Version: 1, ClientID: "c", Nonce: "n"})
	mu.Lock()
	defer mu.Unlock()
	if err != nil || sel.Proto != ProtoTCP || sel.Port != 443 {
		t.Fatalf("sel=%+v err=%v probed=%v", sel, err, probed)
	}
	if len(probed) != 3 {
		t.Fatalf("probed=%v, want tcp+quic+tcp", probed)
	}
}

func TestNegotiate_QUICBeatsTCP80(t *testing.T) {
	ctrl := newPipeControl()
	srv := &Server{Bound: []Candidate{
		{ProtoTCP, 80, 3},
		{ProtoQUIC, 443, 2},
	}, Mux: false}
	go srv.ServeConn(context.Background(), ctrl.Server)
	sel, err := (&Client{
		Ctrl:  ctrl.Client,
		Probe: func(context.Context, Candidate) Class { return ClassOpen },
	}).Negotiate(context.Background(), Hello{Version: 1, ClientID: "c", Nonce: "n"})
	if err != nil || sel.Proto != ProtoQUIC || sel.Port != 443 {
		t.Fatalf("sel=%+v err=%v", sel, err)
	}
}

func TestClassifyDial(t *testing.T) {
	if got := ClassifyDial(nil); got != ClassOpen {
		t.Fatalf("nil: %s", got)
	}
	if got := ClassifyDial(context.DeadlineExceeded); got != ClassFiltered {
		t.Fatalf("deadline: %s", got)
	}
	if got := ClassifyDial(errors.New("connect: connection refused")); got != ClassRefused {
		t.Fatalf("refused: %s", got)
	}
	if got := ClassifyDial(errors.New("QUIC handshake failed: peer certificate")); got != ClassWrongPeer {
		t.Fatalf("psk: %s", got)
	}
	if got := ClassifyDial(errors.New("https: status 404")); got != ClassWrongPeer {
		t.Fatalf("https status: %s", got)
	}
}

func TestNegotiate_ResumeSkipsFailed(t *testing.T) {
	srv := &Server{Bound: []Candidate{
		{ProtoTCP, 443, 1},
		{ProtoTCP, 80, 2},
	}, Mux: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ctrl1 := newPipeControl()
	go srv.ServeConn(ctx, ctrl1.Server)
	cli := &Client{Ctrl: ctrl1.Client, Probe: func(context.Context, Candidate) Class { return ClassOpen }}
	sel, err := cli.Negotiate(ctx, Hello{Version: 1, ClientID: "c", Nonce: "n"})
	if err != nil || sel.Port != 443 {
		t.Fatal(sel, err)
	}
	if _, err := cli.ReportFailed(ctx, PathFailed{SessionID: sel.SessionID, Proto: sel.Proto, Port: sel.Port, Reason: "rst"}); err != nil {
		t.Fatal(err)
	}

	ctrl2 := newPipeControl()
	go srv.ServeConn(ctx, ctrl2.Server)
	var seen []int
	next, err := (&Client{
		Ctrl: ctrl2.Client,
		Probe: func(_ context.Context, c Candidate) Class {
			seen = append(seen, c.Port)
			return ClassOpen
		},
	}).Negotiate(ctx, Hello{Version: 1, ClientID: "c", Nonce: "n", SessionID: sel.SessionID})
	if err != nil || next.Port != 80 || len(seen) != 1 || seen[0] != 80 {
		t.Fatalf("next=%+v seen=%v err=%v", next, seen, err)
	}
}

func TestCandidate_JSONOmitsHost(t *testing.T) {
	b, err := json.Marshal(Candidate{Proto: ProtoTCP, Port: 443, Pri: 1})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["host"]; ok {
		t.Fatalf("host field present: %s", b)
	}
	if _, ok := m["ip"]; ok {
		t.Fatalf("ip field present: %s", b)
	}
}

func TestNegotiate_ResumeAfterMuxSelectsMuxAgain(t *testing.T) {
	srv := &Server{Bound: []Candidate{{ProtoTCP, 443, 1}}, Mux: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ctrl1 := newPipeControl()
	go srv.ServeConn(ctx, ctrl1.Server)
	sel, err := (&Client{
		Ctrl:  ctrl1.Client,
		Probe: func(context.Context, Candidate) Class { return ClassFiltered },
	}).Negotiate(ctx, Hello{Version: 1, ClientID: "c", Nonce: "n"})
	if err != nil || sel.Proto != ProtoHTTPS || sel.Port != 0 {
		t.Fatalf("sel=%+v err=%v", sel, err)
	}

	ctrl2 := newPipeControl()
	go srv.ServeConn(ctx, ctrl2.Server)
	next, err := (&Client{
		Ctrl:  ctrl2.Client,
		Probe: func(context.Context, Candidate) Class { return ClassFiltered },
	}).Negotiate(ctx, Hello{Version: 1, ClientID: "c", Nonce: "n", SessionID: sel.SessionID})
	if err != nil || next.Proto != ProtoHTTPS || next.Port != 0 {
		t.Fatalf("next=%+v err=%v", next, err)
	}
}

func TestNegotiate_PathFailedOnMuxIsNoPath(t *testing.T) {
	ctrl := newPipeControl()
	srv := &Server{Bound: []Candidate{{ProtoTCP, 443, 1}}, Mux: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.ServeConn(ctx, ctrl.Server)
	cli := &Client{Ctrl: ctrl.Client, Probe: func(context.Context, Candidate) Class { return ClassFiltered }}
	sel, err := cli.Negotiate(ctx, Hello{Version: 1, ClientID: "c", Nonce: "n"})
	if err != nil || sel.Proto != ProtoHTTPS || sel.Port != 0 {
		t.Fatal(sel, err)
	}
	_, err = cli.ReportFailed(ctx, PathFailed{SessionID: sel.SessionID, Proto: sel.Proto, Port: sel.Port, Reason: "rst"})
	var em ErrorMsg
	if !errors.As(err, &em) || em.Code != "no_path" {
		t.Fatalf("err=%v", err)
	}
}

func TestControl_RejectsOversizeJSON(t *testing.T) {
	ctrl := newPipeControl()
	go func() {
		_ = ctrl.Server.WriteJSON(map[string]string{"pad": strings.Repeat("x", MaxControlJSON)})
	}()
	_, err := (&Client{Ctrl: ctrl.Client}).Negotiate(context.Background(), Hello{Version: 1, ClientID: "c", Nonce: "n"})
	if !errors.Is(err, errControlTooLarge) {
		t.Fatalf("err=%v", err)
	}
}

func TestServer_RejectsOversizeJSON(t *testing.T) {
	ctrl := newPipeControl()
	errCh := make(chan error, 1)
	go func() {
		errCh <- (&Server{Bound: []Candidate{{ProtoTCP, 443, 1}}}).ServeConn(context.Background(), ctrl.Server)
	}()
	if err := ctrl.Client.WriteJSON(Hello{Version: 1, ClientID: "c", Nonce: strings.Repeat("x", MaxControlJSON)}); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; !errors.Is(err, errControlTooLarge) {
		t.Fatalf("err=%v", err)
	}
}

func TestServer_SessionCapEvictsOldest(t *testing.T) {
	srv := &Server{}
	base := time.Now()
	for i := 0; i < maxSessions; i++ {
		id := fmt.Sprintf("s-%04d", i)
		se := srv.getOrCreate(Hello{SessionID: id})
		if se.id != id {
			t.Fatalf("id=%s got %s", id, se.id)
		}
		se.last = base.Add(time.Duration(i) * time.Millisecond)
	}
	if n := len(srv.sessions); n != maxSessions {
		t.Fatalf("before flood: sessions=%d", n)
	}
	_ = srv.getOrCreate(Hello{SessionID: "s-new"})
	if n := len(srv.sessions); n != maxSessions {
		t.Fatalf("after flood: sessions=%d want %d", n, maxSessions)
	}
	if _, ok := srv.sessions["s-0000"]; ok {
		t.Fatal("oldest session s-0000 not evicted")
	}
	if _, ok := srv.sessions["s-new"]; !ok {
		t.Fatal("new session missing")
	}
	if _, ok := srv.sessions[fmt.Sprintf("s-%04d", maxSessions-1)]; !ok {
		t.Fatal("newest pre-flood session missing")
	}
}

func TestServer_SessionTTLSweep(t *testing.T) {
	srv := &Server{}
	_ = srv.getOrCreate(Hello{SessionID: "old-session"})
	srv.sessions["old-session"].last = time.Now().Add(-sessionTTL - time.Second)
	_ = srv.getOrCreate(Hello{SessionID: "new-session"})
	if _, ok := srv.sessions["old-session"]; ok {
		t.Fatal("expired session not swept")
	}
	if _, ok := srv.sessions["new-session"]; !ok {
		t.Fatal("new session missing")
	}
}

func TestServer_RejectsBadSessionID(t *testing.T) {
	srv := &Server{}
	se := srv.getOrCreate(Hello{SessionID: "has space"})
	if se.id == "has space" || !validSessionID(se.id) {
		t.Fatalf("accepted bad id %q", se.id)
	}
	long := strings.Repeat("a", maxSessionID+1)
	se = srv.getOrCreate(Hello{SessionID: long})
	if se.id == long {
		t.Fatal("accepted oversized id")
	}
	se = srv.getOrCreate(Hello{SessionID: "ok_id.1-2"})
	if se.id != "ok_id.1-2" {
		t.Fatalf("rejected valid id: %s", se.id)
	}
}

func TestNegotiate_DropsOutOfRangePort(t *testing.T) {
	ctrl := newPipeControl()
	srv := &Server{Bound: []Candidate{
		{ProtoTCP, 443, 1},
		{ProtoTCP, 70000, 2},
	}, Mux: false}
	go srv.ServeConn(context.Background(), ctrl.Server)
	seen := []int{}
	sel, err := (&Client{
		Ctrl: ctrl.Client,
		Probe: func(_ context.Context, c Candidate) Class {
			seen = append(seen, c.Port)
			return ClassOpen
		},
	}).Negotiate(context.Background(), Hello{Version: 1, ClientID: "c", Nonce: "n"})
	if err != nil || sel.Port != 443 {
		t.Fatalf("sel=%+v err=%v", sel, err)
	}
	if len(seen) != 1 || seen[0] != 443 {
		t.Fatalf("seen=%v, want only 443 (70000 dropped)", seen)
	}
}

func TestParseIncoming_DropsInvalidPort(t *testing.T) {
	raw, err := json.Marshal(Candidates{
		SessionID: "s",
		Candidates: []Candidate{
			{ProtoTCP, 443, 1},
			{ProtoTCP, 70000, 2},
			{ProtoTCP, 0, 3},
			{ProtoHTTPS, 0, 4},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, cands, _, err := parseIncoming(raw)
	if err != nil || cands == nil {
		t.Fatalf("cands=%v err=%v", cands, err)
	}
	if len(cands.Candidates) != 2 {
		t.Fatalf("candidates=%v, want 443 and https/0", cands.Candidates)
	}
	if cands.Candidates[0].Port != 443 || cands.Candidates[1].Proto != ProtoHTTPS || cands.Candidates[1].Port != 0 {
		t.Fatalf("candidates=%v", cands.Candidates)
	}

	selRaw, err := json.Marshal(Select{SessionID: "s", Proto: ProtoTCP, Port: 70000})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := parseIncoming(selRaw); err == nil {
		t.Fatal("select port 70000 accepted")
	}
}

func TestDialAddr_SkipsInvalidPort(t *testing.T) {
	e := Endpoint{Host: "example.com"}
	if got := e.DialAddr(70000); got != "" {
		t.Fatalf("70000: got %q", got)
	}
	if got := e.DialAddr(0); got != "" {
		t.Fatalf("0: got %q", got)
	}
	if got := e.DialAddr(-1); got != "" {
		t.Fatalf("-1: got %q", got)
	}
	if got := e.DialAddr(443); got != "example.com:443" {
		t.Fatalf("443: got %q", got)
	}
}

func TestServer_FailIgnoresUnboundPort(t *testing.T) {
	srv := &Server{Bound: []Candidate{{ProtoTCP, 443, 1}}}
	se := srv.getOrCreate(Hello{SessionID: "s1"})
	srv.fail(se, ProtoTCP, 70000)
	if _, ok := se.failed[candKey{ProtoTCP, 70000}]; ok {
		t.Fatal("unbound port recorded")
	}
	srv.fail(se, ProtoTCP, 80)
	if _, ok := se.failed[candKey{ProtoTCP, 80}]; ok {
		t.Fatal("unbound port 80 recorded")
	}
	srv.fail(se, ProtoTCP, 443)
	if _, ok := se.failed[candKey{ProtoTCP, 443}]; !ok {
		t.Fatal("bound port not recorded")
	}
}

// pipePair is two buffered JSON halves so a writer does not block when the
// peer has not yet ReadJSON (io.Pipe is unbuffered and deadlocks that case).
type pipePair struct {
	Client ControlConn
	Server ControlConn
}

func newPipeControl() *pipePair {
	c2s := make(chan json.RawMessage, 8)
	s2c := make(chan json.RawMessage, 8)
	return &pipePair{
		Client: &jsonChan{in: s2c, out: c2s},
		Server: &jsonChan{in: c2s, out: s2c},
	}
}

type jsonChan struct {
	in  <-chan json.RawMessage
	out chan<- json.RawMessage
}

func (c *jsonChan) WriteJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.out <- append(json.RawMessage(nil), b...)
	return nil
}

func (c *jsonChan) ReadJSON(v any) error {
	raw := <-c.in
	return json.Unmarshal(raw, v)
}
