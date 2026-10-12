package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestProgressBar_ShouldPaintCompletionInsideThrottle(t *testing.T) {
	p := NewProgressBar(250 << 20)
	p.lastUpdate = time.Now()
	p.currentBytes = 248 << 20
	p.totalBytes = 250 << 20
	if p.shouldPaint(time.Now()) {
		t.Fatal("in-progress update inside 100ms window should throttle")
	}
	p.currentBytes = 250 << 20
	if !p.shouldPaint(time.Now()) {
		t.Fatal("100% must paint even inside the throttle window")
	}
}

func TestProgressBar_CapsOvershoot(t *testing.T) {
	p := NewProgressBar(250 << 20)
	p.currentBytes = 279 << 20
	p.totalBytes = 250 << 20
	got, tot := p.displayBytes()
	if got != p.totalBytes || tot != p.totalBytes {
		t.Fatalf("display %d/%d", got, tot)
	}
	if p.shouldPaint(time.Now()) && float64(got)/float64(tot) > 1 {
		t.Fatal("percent would exceed 100")
	}
}

func TestProgressBar_ResetClearsCounters(t *testing.T) {
	p := NewProgressBar(100)
	p.currentBytes = 100
	p.currentFile = "bf"
	p.Reset()
	if p.currentBytes != 0 || p.currentFile != "" || p.totalBytes != 0 {
		t.Fatalf("reset leftover bytes=%d file=%q total=%d", p.currentBytes, p.currentFile, p.totalBytes)
	}
}

func TestProgressBar_RenderStaysOnOneLine(t *testing.T) {
	var buf bytes.Buffer
	p := NewProgressBar(5 << 30)
	p.out = &buf
	p.width = 72
	p.currentBytes = 4 << 20
	p.currentFile = strings.Repeat("evidence.bin/", 8) + "big"
	p.render()
	got := buf.String()
	if strings.Contains(got, "\n") {
		t.Fatalf("progress must not print a newline: %q", got)
	}
	if !strings.HasPrefix(got, "\r") {
		t.Fatalf("progress must start with CR: %q", got)
	}
	visible := stripProgressCtl(got)
	if len(visible) > 72 {
		t.Fatalf("progress line %d runes/bytes > width 72: %q", len(visible), visible)
	}
	buf.Reset()
	p.currentBytes = 8 << 20
	p.render()
	if strings.Count(buf.String(), "\n") != 0 {
		t.Fatal("second paint added a newline")
	}
}

func stripProgressCtl(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\033[2K", "")
	s = strings.ReplaceAll(s, "\033[K", "")
	return s
}
