package sender

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestV2Loopback_ExcludeSkipsGitAndTmp(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, ".git", "HEAD"), []byte("ref"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "skip.tmp"), []byte("tmp"), 0600); err != nil {
		t.Fatal(err)
	}
	keep := bytes.Repeat([]byte("keep"), 1000)
	if err := os.WriteFile(filepath.Join(srcDir, "keep.bin"), keep, 0600); err != nil {
		t.Fatal(err)
	}

	recv, cancel, errCh := startLoopbackReceiver(t, dstDir, psk)
	defer cancel()

	s := NewSender(Config{
		Address:     recv.Addr(),
		PSK:         psk,
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 1,
		Exclude:     []string{".git", "*.tmp"},
	})
	ctx, sendCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer sendCancel()
	if _, err := s.Send(ctx, srcDir); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "keep.bin"))
	if err != nil || !bytes.Equal(got, keep) {
		t.Fatalf("keep.bin: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstDir, "skip.tmp")); !os.IsNotExist(err) {
		t.Fatal("skip.tmp must not arrive")
	}
	if _, err := os.Stat(filepath.Join(dstDir, ".git")); !os.IsNotExist(err) {
		t.Fatal(".git must not arrive")
	}
}
