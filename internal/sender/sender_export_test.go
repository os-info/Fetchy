package sender

import "sync/atomic"

func (s *Sender) LastCredit() uint32 { return s.lastCredit }

func (s *Sender) MaxTrackedPieces() int32 { return s.maxTracked }

// SessionID is the current protocol session ID, safe from any goroutine
// (tests call it from OnHave, on the v2 read loop).
func (s *Sender) SessionID() string {
	if id := s.sessionID.Load(); id != nil {
		return *id
	}
	return ""
}

func (s *Sender) ProbesSent() int64 { return atomic.LoadInt64(&s.probes) }
