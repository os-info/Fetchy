package pathfind

import (
	"context"
	"fmt"
	"sync"
	"time"
)

type Prober func(ctx context.Context, c Candidate) Class

// Client runs pathfind over Ctrl. Production Ctrl is the HTTPS adapter
// from transport.NewHTTPSControlClient (httpsJSONConn).
type Client struct {
	Ctrl  ControlConn
	Probe Prober
	Now   func() time.Time // optional
}

func (c *Client) Negotiate(ctx context.Context, hello Hello) (Select, error) {
	if err := ctx.Err(); err != nil {
		return Select{}, err
	}
	if err := c.Ctrl.WriteJSON(hello); err != nil {
		return Select{}, err
	}
	raw, err := readRaw(c.Ctrl)
	if err != nil {
		return Select{}, err
	}
	em, cands, _, err := parseIncoming(raw)
	if err != nil {
		return Select{}, err
	}
	if em != nil {
		return Select{}, *em
	}
	if cands == nil {
		return Select{}, fmt.Errorf("pathfind: expected candidates")
	}

	// Dedicated probes may run in parallel. Mux is not probed here;
	// the server may select it only after these results are reported.
	results := c.probeDedicated(ctx, cands.Candidates)
	if err := c.Ctrl.WriteJSON(ProbeReport{SessionID: cands.SessionID, Results: results}); err != nil {
		return Select{}, err
	}
	return c.readSelect()
}

func (c *Client) ReportFailed(ctx context.Context, fail PathFailed) (Select, error) {
	if err := ctx.Err(); err != nil {
		return Select{}, err
	}
	if err := c.Ctrl.WriteJSON(fail); err != nil {
		return Select{}, err
	}
	return c.readSelect()
}

func (c *Client) readSelect() (Select, error) {
	raw, err := readRaw(c.Ctrl)
	if err != nil {
		return Select{}, err
	}
	em, _, sel, err := parseIncoming(raw)
	if err != nil {
		return Select{}, err
	}
	if em != nil {
		return Select{}, *em
	}
	if sel == nil {
		return Select{}, fmt.Errorf("pathfind: expected select")
	}
	return *sel, nil
}

func (c *Client) probeDedicated(ctx context.Context, cands []Candidate) []ProbeResult {
	var dedicated []Candidate
	for _, cand := range cands {
		if dedicatedProto(cand.Proto) && validPort(cand.Proto, cand.Port) {
			dedicated = append(dedicated, cand)
		}
	}
	results := make([]ProbeResult, len(dedicated))
	var wg sync.WaitGroup
	for i, cand := range dedicated {
		wg.Add(1)
		go func(i int, cand Candidate) {
			defer wg.Done()
			class := ClassFiltered
			if c.Probe != nil {
				class = c.Probe(ctx, cand)
			}
			results[i] = ProbeResult{Proto: cand.Proto, Port: cand.Port, Class: class}
		}(i, cand)
	}
	wg.Wait()
	return results
}
