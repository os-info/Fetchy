package pathfind

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestExplainReach_Nil(t *testing.T) {
	if err := ExplainReach("demo-c3:443", nil); err != nil {
		t.Fatalf("nil err: %v", err)
	}
}

func TestExplainReach_WrongPeerTLS(t *testing.T) {
	cause := errors.New("peer certificate public key does not match expected PSK-derived key")
	err := ExplainReach("demo-c3:443", cause)
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	for _, want := range []string{
		"demo-c3:443",
		"not a Fetchy receiver",
		"PSK",
		"9443",
		cause.Error(),
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("missing %q in:\n%s", want, msg)
		}
	}
	if !errors.Is(err, cause) {
		t.Fatal("must unwrap cause")
	}
	var re *ReachError
	if !errors.As(err, &re) || re.Class != ClassWrongPeer {
		t.Fatalf("class = %v", re)
	}
}

func TestExplainReach_HTTPStatusIsWrongPeer(t *testing.T) {
	err := ExplainReach("demo-c3:443", errors.New("https: status 404"))
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "not a Fetchy") && !strings.Contains(msg, "reverse proxy") {
		t.Fatalf("http status should explain wrong service:\n%s", msg)
	}
	var re *ReachError
	if !errors.As(err, &re) || re.Class != ClassWrongPeer {
		t.Fatalf("https status class = %+v", re)
	}
}

func TestExplainReach_Refused(t *testing.T) {
	err := ExplainReach("jump-host:443", errors.New("dial tcp 100.1.2.3:443: connect: connection refused"))
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	for _, want := range []string{"jump-host:443", "connection refused", "receive"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("missing %q in:\n%s", want, msg)
		}
	}
	var re *ReachError
	if !errors.As(err, &re) || re.Class != ClassRefused {
		t.Fatalf("class = %+v", re)
	}
}

func TestExplainReach_Timeout(t *testing.T) {
	err := ExplainReach("demo-c3:443", context.DeadlineExceeded)
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "timed out") && !strings.Contains(msg, "filtered") {
		t.Fatalf("timeout hint missing:\n%s", msg)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("must unwrap deadline")
	}
}

func TestExplainTLSHandshake_EOF(t *testing.T) {
	err := ExplainTLSHandshake(io.EOF)
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "peer closed") && !strings.Contains(msg, "not a Fetchy") {
		t.Fatalf("eof hint missing:\n%s", msg)
	}
	if !errors.Is(err, io.EOF) {
		t.Fatal("must unwrap EOF")
	}
}
