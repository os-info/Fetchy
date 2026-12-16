package sender

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/transport"
)

// End-to-end completion results (see Verdict).
const (
	VerdictVerified    = protocol.VerifyVerified
	VerdictMismatch    = protocol.VerifyMismatch
	VerdictFailed      = protocol.VerifyFailed
	VerdictUnconfirmed = "unconfirmed"
)

var (
	// ErrVerifyMismatch: the receiver hashed the dest and it does not match
	// the source (or its final hash differs from the sender's).
	ErrVerifyMismatch = errors.New("sender: receiver final verify: MISMATCH")
	// ErrReceiverFailed: the receiver answered that it could not finalize.
	ErrReceiverFailed = errors.New("sender: receiver could not finalize the transfer")
	// ErrUnconfirmed: every piece was acknowledged and complete was sent,
	// but no final verify answer arrived (connection lost, receiver crashed
	// or timed out, and redial did not get an answer).
	ErrUnconfirmed = errors.New("sender: transfer UNCONFIRMED: no final verify from the receiver")
)

// Verdict is the sender's view of the end-to-end completion of the last Send.
type Verdict struct {
	Result string // verified, mismatch, failed or unconfirmed
	Reason string // why, for anything but verified
	// Final is the receiver's answer; nil when unconfirmed.
	Final *protocol.FinalVerify
	// ExpectedHash is the sender's own final hash over its source digests;
	// empty when it has none to compare (no --digest, or a resumed file
	// without saved source hash state).
	ExpectedHash string
	// HashCompared is true when the receiver's final hash was checked
	// against ExpectedHash.
	HashCompared bool
}

// Verdict returns the completion result of the last Send (nil before
// complete was sent).
func (s *Sender) Verdict() *Verdict {
	if s == nil {
		return nil
	}
	return s.verdict
}

// minAckTimeout is the floor of the automatic final verify wait.
var minAckTimeout = 10 * time.Minute

// ackTimeout bounds the wait for the final verify after complete. The
// receiver sends keepalives while it hashes, so a dead receiver is noticed
// by the idle timeout well before this; the bound only catches a receiver
// that keeps the connection alive but never answers. Automatic: 10 minutes
// plus the time to read the transfer at 50 MB/s.
func (s *Sender) ackTimeout(m *manifest.Manifest) time.Duration {
	if s.config.AckTimeout > 0 {
		return s.config.AckTimeout
	}
	d := minAckTimeout
	if m != nil && m.TotalSize > 0 {
		d += time.Duration(m.TotalSize/(50_000_000)) * time.Second
	}
	return d
}

// event reports a custody event to Config.OnEvent.
func (s *Sender) event(name string, data map[string]any) {
	if s == nil || s.config.OnEvent == nil {
		return
	}
	s.config.OnEvent(name, data)
}

// awaitFinalVerify waits for the receiver's answer to complete on fc. A lost
// connection or a timeout is reported as path loss, so Send redials: the
// receiver then sees every piece already there, nothing is sent again, and
// the repeated complete is answered from the receiver's stored result (or
// after its final hash finishes).
func (x *v2xfer) awaitFinalVerify(fc transport.Framer) error {
	timeout := x.s.ackTimeout(x.m)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	ctx := x.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	w := x.watchOf(fc)
	for {
		select {
		case fv := <-x.finalCh:
			return x.acceptFinal(fv)
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			x.signalPathFailed()
			return fmt.Errorf("no final verify from the receiver within %s: %w", timeout, ErrPathFailed)
		case <-tick.C:
			if w != nil && w.closed.Load() {
				select {
				case fv := <-x.finalCh:
					return x.acceptFinal(fv)
				default:
				}
				x.signalPathFailed()
				return fmt.Errorf("connection lost while waiting for the receiver's final verify: %w", ErrPathFailed)
			}
		}
	}
}

// expectedFinalHash is the sender's digest-set hash, when every digest has a
// source value.
func (x *v2xfer) expectedFinalHash() (string, bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(x.digests) == 0 {
		return "", false
	}
	for _, d := range x.digests {
		if d.DestOnly {
			return "", false
		}
	}
	return protocol.DigestSetHash(x.digests)
}

func (x *v2xfer) acceptFinal(fv protocol.FinalVerify) error {
	v := &Verdict{Result: fv.Result, Final: &fv}
	if fv.TransferID != "" && x.m != nil && fv.TransferID != x.m.ID {
		v.Result = VerdictFailed
		v.Reason = fmt.Sprintf("final verify names transfer %s, not %s", fv.TransferID, x.m.ID)
	}
	if exp, ok := x.expectedFinalHash(); ok {
		v.ExpectedHash = exp
		if fv.FinalHashKind == protocol.FinalHashDigests {
			v.HashCompared = true
			if v.Result == VerdictVerified && fv.FinalHash != exp {
				v.Result = VerdictMismatch
				v.Reason = fmt.Sprintf("receiver final hash %s does not match the sender's %s", fv.FinalHash, exp)
			}
		} else if v.Result == VerdictVerified {
			v.Result = VerdictMismatch
			v.Reason = "receiver did not hash the dest digests the sender announced"
		}
	}
	if v.Reason == "" && fv.Error != "" {
		v.Reason = fv.Error
	}
	x.s.verdict = v
	data := map[string]any{
		"result":        v.Result,
		"final_hash":    fv.FinalHash,
		"hash_kind":     fv.FinalHashKind,
		"hash_compared": v.HashCompared,
		"pieces":        fv.Pieces,
	}
	if v.ExpectedHash != "" {
		data["expected_hash"] = v.ExpectedHash
	}
	if fv.LogHead != "" {
		data["receiver_log_head"] = fv.LogHead
	}
	if fv.Cached {
		data["receiver_cached"] = true
	}
	if len(fv.Mismatched) > 0 {
		data["mismatched"] = fv.Mismatched
	}
	if v.Reason != "" {
		data["reason"] = v.Reason
	}
	x.s.event("verify", data)
	switch v.Result {
	case VerdictVerified:
		return nil
	case VerdictMismatch:
		return fmt.Errorf("%w: %s", ErrVerifyMismatch, v.Reason)
	default:
		return fmt.Errorf("%w: %s", ErrReceiverFailed, v.Reason)
	}
}

// noteUnconfirmed records that the receiver cannot acknowledge (older build).
func (x *v2xfer) noteUnconfirmed(reason string) {
	x.s.verdict = &Verdict{Result: VerdictUnconfirmed, Reason: reason}
	x.s.event("verify", map[string]any{"result": VerdictUnconfirmed, "reason": reason})
}
