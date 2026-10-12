package pathfind

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	maxSessions  = 1024
	sessionTTL   = 30 * time.Minute
	maxSessionID = 128
)

// Candidates advertised here are same-host only: proto, port, and priority.
// They must never grow a host or IP field without a protocol bump.
//
// A later listening-post redirector terminates control+data on a front
// hostname and forwards to the real collector. Agents store only that front
// name. Because Select and Candidate carry no host, the redirector can be
// added without changing the agent protocol or leaking a backend address.
//
// fetchy redirect is not implemented in v1. Do not add a host field here.
type Server struct {
	Bound []Candidate // only what actually bound; never include a host
	Mux   bool

	mu       sync.Mutex
	sessions map[string]*sess
}

type sess struct {
	id      string
	open    []Candidate
	failed  map[candKey]struct{}
	mux     bool
	muxUsed bool
	last    time.Time
}

type candKey struct {
	proto Proto
	port  int
}

func newSess(id string, mux bool) *sess {
	return &sess{id: id, failed: make(map[candKey]struct{}), mux: mux, last: time.Now()}
}

func validSessionID(id string) bool {
	if id == "" || len(id) > maxSessionID {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// ServeConn speaks the control protocol on conn. Production conn is the
// HTTPS adapter from transport.NewHTTPSControlServer.AcceptControl.
func (s *Server) ServeConn(ctx context.Context, conn ControlConn) error {
	var hello Hello
	if err := recvJSON(ctx, conn, &hello); err != nil {
		return err
	}
	se := s.getOrCreate(hello)
	offered := s.remaining(se)
	if err := conn.WriteJSON(Candidates{SessionID: se.id, Candidates: offered, Mux: se.mux}); err != nil {
		return err
	}

	var report ProbeReport
	if err := recvJSON(ctx, conn, &report); err != nil {
		return err
	}
	s.record(se, report)
	cont, err := s.writePick(conn, se)
	if err != nil || !cont {
		return err
	}

	for {
		var fail PathFailed
		if err := recvJSON(ctx, conn, &fail); err != nil {
			return err
		}
		s.fail(se, fail.Proto, fail.Port)
		cont, err := s.writePick(conn, se)
		if err != nil || !cont {
			return err
		}
	}
}

func recvJSON(ctx context.Context, conn ControlConn, v any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := readRaw(conn)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

func (s *Server) getOrCreate(hello Hello) *sess {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions == nil {
		s.sessions = make(map[string]*sess)
	}
	now := time.Now()
	s.sweepLocked(now)

	id := hello.SessionID
	if !validSessionID(id) {
		id = uuid.New().String()
	} else if se, ok := s.sessions[id]; ok {
		se.last = now
		return se
	}
	s.evictOldestLocked()
	se := newSess(id, s.Mux)
	se.last = now
	s.sessions[id] = se
	return se
}

func (s *Server) sweepLocked(now time.Time) {
	for id, se := range s.sessions {
		if now.Sub(se.last) >= sessionTTL {
			delete(s.sessions, id)
		}
	}
}

func (s *Server) evictOldestLocked() {
	if len(s.sessions) < maxSessions {
		return
	}
	var oldestID string
	var oldest time.Time
	first := true
	for id, se := range s.sessions {
		if first || se.last.Before(oldest) {
			oldestID = id
			oldest = se.last
			first = false
		}
	}
	if oldestID != "" {
		delete(s.sessions, oldestID)
	}
}

func (s *Server) remaining(se *sess) []Candidate {
	s.mu.Lock()
	defer s.mu.Unlock()
	se.last = time.Now()
	out := make([]Candidate, 0, len(s.Bound))
	for _, c := range s.Bound {
		if !validPort(c.Proto, c.Port) {
			continue
		}
		if _, failed := se.failed[candKey{c.Proto, c.Port}]; failed {
			continue
		}
		out = append(out, c)
	}
	return out
}

func (s *Server) record(se *sess, report ProbeReport) {
	s.mu.Lock()
	defer s.mu.Unlock()
	se.last = time.Now()
	advertised := make(map[candKey]Candidate, len(s.Bound))
	for _, c := range s.Bound {
		if !validPort(c.Proto, c.Port) {
			continue
		}
		advertised[candKey{c.Proto, c.Port}] = c
	}
	open := se.open[:0]
	for _, r := range report.Results {
		k := candKey{r.Proto, r.Port}
		c, ok := advertised[k]
		if !ok {
			continue
		}
		if r.Class != ClassOpen || !dedicatedProto(r.Proto) {
			se.failed[k] = struct{}{}
			continue
		}
		open = append(open, c)
	}
	se.open = open
}

func (s *Server) fail(se *sess, proto Proto, port int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	se.last = time.Now()
	if proto == ProtoHTTPS && port == 0 {
		se.muxUsed = true
		return
	}
	if !validPort(proto, port) {
		return
	}
	for _, c := range s.Bound {
		if c.Proto == proto && c.Port == port {
			se.failed[candKey{proto, port}] = struct{}{}
			return
		}
	}
}

func (s *Server) writePick(conn ControlConn, se *sess) (bool, error) {
	sel, ok := s.pick(se)
	if !ok {
		return false, conn.WriteJSON(ErrorMsg{Code: "no_path", Reason: "no remaining path", Permanent: false})
	}
	return true, conn.WriteJSON(sel)
}

func (s *Server) pick(se *sess) (Select, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	se.last = time.Now()
	var open []Candidate
	for _, c := range se.open {
		if !validPort(c.Proto, c.Port) {
			continue
		}
		if _, failed := se.failed[candKey{c.Proto, c.Port}]; failed {
			continue
		}
		if !dedicatedProto(c.Proto) {
			continue
		}
		open = append(open, c)
	}
	sort.SliceStable(open, func(i, j int) bool { return open[i].Pri < open[j].Pri })
	if len(open) > 0 {
		return Select{SessionID: se.id, Proto: open[0].Proto, Port: open[0].Port}, true
	}
	if se.mux && !se.muxUsed {
		return Select{SessionID: se.id, Proto: ProtoHTTPS, Port: 0}, true
	}
	return Select{}, false
}
