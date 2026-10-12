package sender

func (s *Sender) LastCredit() uint32 { return s.lastCredit }

func (s *Sender) MaxTrackedPieces() int32 { return s.maxTracked }

func (s *Sender) SessionID() string {
	if s.session == nil {
		return ""
	}
	return s.session.ID
}
