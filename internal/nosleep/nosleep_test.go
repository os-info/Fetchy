package nosleep

import (
	"testing"
	"time"
)

func TestStart_ReturnsGuard(t *testing.T) {
	g := Start()
	if g == nil {
		t.Fatal("Start() returned nil")
	}
	g.Release()
}

func TestRelease_NilGuard(t *testing.T) {
	var g *Guard
	g.Release() // must not panic
}

func TestRelease_Idempotent(t *testing.T) {
	g := Start()
	g.Release()
	g.Release()
	g.Release()
}

func TestStart_AfterRelease(t *testing.T) {
	g1 := Start()
	g1.Release()
	g2 := Start()
	if g2 == nil {
		t.Fatal("Start() after Release returned nil")
	}
	g2.Release()
}

func TestRelease_Concurrent(t *testing.T) {
	g := Start()
	done := make(chan struct{}, 8)
	for i := 0; i < 8; i++ {
		go func() {
			g.Release()
			done <- struct{}{}
		}()
	}
	timeout := time.After(2 * time.Second)
	for i := 0; i < 8; i++ {
		select {
		case <-done:
		case <-timeout:
			t.Fatal("timed out waiting for concurrent Release")
		}
	}
}
