package pathfind

import (
	"encoding/json"
	"errors"
	"fmt"
)

// MaxControlJSON is the maximum accepted control-message size.
const MaxControlJSON = 64 << 10

var errControlTooLarge = errors.New("pathfind: control JSON exceeds 64 KiB")

type Proto string

const (
	ProtoTCP   Proto = "tcp"
	ProtoQUIC  Proto = "quic"
	ProtoHTTPS Proto = "https"
)

type Class string

const (
	ClassOpen      Class = "open"
	ClassRefused   Class = "refused"
	ClassFiltered  Class = "filtered"
	ClassWrongPeer Class = "wrong-peer"
)

// Candidate is a same-host data path. No host or IP field: the control peer is implicit.
type Candidate struct {
	Proto Proto `json:"proto"`
	Port  int   `json:"port"`
	Pri   int   `json:"pri"`
}

type Hello struct {
	Version   int    `json:"version"`
	ClientID  string `json:"client_id"`
	Nonce     string `json:"nonce"`
	SessionID string `json:"session_id,omitempty"`
}

type Candidates struct {
	SessionID  string      `json:"session_id"`
	Candidates []Candidate `json:"candidates"`
	Mux        bool        `json:"mux"`
}

type ProbeResult struct {
	Proto Proto `json:"proto"`
	Port  int   `json:"port"`
	Class Class `json:"class"`
}

type ProbeReport struct {
	SessionID string        `json:"session_id"`
	Results   []ProbeResult `json:"results"`
}

type Select struct {
	SessionID string `json:"session_id"`
	Proto     Proto  `json:"proto"`
	Port      int    `json:"port"` // 0 + proto https = mux
}

type PathFailed struct {
	SessionID string `json:"session_id"`
	Proto     Proto  `json:"proto"`
	Port      int    `json:"port"`
	Reason    string `json:"reason"`
}

type ErrorMsg struct {
	Code      string `json:"code"`
	Reason    string `json:"reason"`
	Permanent bool   `json:"permanent"`
}

func (e ErrorMsg) Error() string {
	if e.Permanent {
		return fmt.Sprintf("pathfind: permanent %s: %s", e.Code, e.Reason)
	}
	return fmt.Sprintf("pathfind: %s: %s", e.Code, e.Reason)
}

type ControlConn interface {
	WriteJSON(v any) error
	ReadJSON(v any) error
}

func dedicatedProto(p Proto) bool {
	return p == ProtoTCP || p == ProtoQUIC
}

// validPort reports whether port is usable for proto.
// 1..65535 is always ok; 0 is allowed only with proto https (mux).
func validPort(proto Proto, port int) bool {
	if port == 0 {
		return proto == ProtoHTTPS
	}
	return port >= 1 && port <= 65535
}

func readRaw(conn ControlConn) (json.RawMessage, error) {
	var raw json.RawMessage
	if err := conn.ReadJSON(&raw); err != nil {
		return nil, err
	}
	if len(raw) > MaxControlJSON {
		return nil, errControlTooLarge
	}
	return raw, nil
}

func parseIncoming(raw json.RawMessage) (*ErrorMsg, *Candidates, *Select, error) {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return nil, nil, nil, fmt.Errorf("pathfind: invalid control JSON: %w", err)
	}
	if _, ok := keys["code"]; ok {
		var e ErrorMsg
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, nil, nil, err
		}
		return &e, nil, nil, nil
	}
	if _, ok := keys["candidates"]; ok {
		var c Candidates
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, nil, nil, err
		}
		n := 0
		for _, cand := range c.Candidates {
			if validPort(cand.Proto, cand.Port) {
				c.Candidates[n] = cand
				n++
			}
		}
		c.Candidates = c.Candidates[:n]
		return nil, &c, nil, nil
	}
	var s Select
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, nil, nil, err
	}
	if !validPort(s.Proto, s.Port) {
		return nil, nil, nil, fmt.Errorf("pathfind: port %d out of range", s.Port)
	}
	return nil, nil, &s, nil
}
