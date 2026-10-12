package cli

import (
	"testing"
	"time"
)

func TestMovedThisRun_IgnoresResumeBaseline(t *testing.T) {
	p := NewProgressBar(1000)
	p.Update(400, 1000, "f.bin")
	time.Sleep(5 * time.Millisecond)
	p.currentBytes = 700
	delta, elapsed := p.movedThisRun(700)
	if delta != 300 {
		t.Fatalf("delta=%d want 300 (must not count the 400 already at dest)", delta)
	}
	if elapsed <= 0 {
		t.Fatal("elapsed")
	}
}

func TestMovedThisRun_ResetClearsBaseline(t *testing.T) {
	p := NewProgressBar(100)
	p.Update(50, 100, "a")
	p.Reset()
	delta, _ := p.movedThisRun(50)
	if delta != 0 {
		t.Fatalf("after reset delta=%d", delta)
	}
	p.Update(10, 100, "b")
	p.currentBytes = 40
	delta, _ = p.movedThisRun(40)
	if delta != 30 {
		t.Fatalf("second run delta=%d", delta)
	}
}
