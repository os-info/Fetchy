package receiver

import (
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
)

// recFramer records written frames.
type recFramer struct {
	mu   sync.Mutex
	msgs [][]byte
}

func (f *recFramer) WriteMessage(b []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgs = append(f.msgs, append([]byte(nil), b...))
	return nil
}
func (f *recFramer) ReadMessageWithLimit(uint32) ([]byte, error) { return nil, net.ErrClosed }
func (f *recFramer) Close() error                                { return nil }
func (f *recFramer) SetReadDeadline(time.Time) error             { return nil }
func (f *recFramer) SetWriteDeadline(time.Time) error            { return nil }
func (f *recFramer) RemoteAddr() net.Addr                        { return &net.TCPAddr{} }

func (f *recFramer) types(t *testing.T) []protocol.FrameType {
	t.Helper()
	var out []protocol.FrameType
	for _, m := range f.msgs {
		fr, err := protocol.DecodeFrame(m)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fr.Type)
	}
	return out
}

const hintPiece = 64 << 10

// hintSession has one file of 4 pieces in dir; data says which pieces get
// bytes on disk (the rest stay holes) and size how long the file is.
func hintSession(t *testing.T, data []int, size int64) *v2Session {
	t.Helper()
	dir := t.TempDir()
	m := manifest.NewManifest()
	m.AddFile(manifest.FileMeta{Path: "f.bin", Size: 4 * hintPiece, Mode: 0o644, ModTime: time.Now(), PieceCount: 4})
	m.PieceSize, m.BlockSize, m.TotalPieces = hintPiece, 16<<10, 4
	if size >= 0 {
		f, err := os.Create(filepath.Join(dir, "f.bin"))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(size); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, hintPiece)
		for i := range buf {
			buf[i] = 0x5a
		}
		for _, p := range data {
			if _, err := f.WriteAt(buf, int64(p)*hintPiece); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return &v2Session{m: m, outDir: dir, have: state.NewBitfield(4), writer: NewChunkWriter(dir, m), credit: 4 << 20}
}

func hintBits(t *testing.T, s *v2Session) (exact bool, maybe []bool) {
	t.Helper()
	flags, bits, err := protocol.DecodeProbeHint(s.probeHintPayload(), 4)
	if err != nil {
		t.Fatal(err)
	}
	if flags&protocol.ProbeHintExact == 0 {
		return false, nil
	}
	bf, err := state.ParseBitfield(4, bits)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		maybe = append(maybe, bf.Has(uint32(i)))
	}
	return true, maybe
}

func TestProbeHint_FreshDestHasNoData(t *testing.T) {
	exact, maybe := hintBits(t, hintSession(t, nil, -1))
	if !exact {
		t.Fatal("absent dest: want an exact hint")
	}
	for i, m := range maybe {
		if m {
			t.Fatalf("absent dest: piece %d marked as possibly present", i)
		}
	}
}

func TestProbeHint_HolesAndHave(t *testing.T) {
	s := hintSession(t, []int{0, 2}, 3*hintPiece) // piece 3 beyond EOF
	f, err := os.Open(filepath.Join(s.outDir, "f.bin"))
	if err != nil {
		t.Fatal(err)
	}
	ext, ok := dataExtents(f, 3*hintPiece)
	_ = f.Close()
	if !ok || (len(ext) == 1 && ext[0] == [2]int64{0, 3 * hintPiece}) {
		t.Skip("file system reports no holes here; nothing to check")
	}
	s.have.Set(2)
	exact, maybe := hintBits(t, s)
	if !exact {
		t.Fatal("want an exact hint")
	}
	want := []bool{true, false, false, false} // 1 hole, 2 have, 3 beyond EOF
	for i := range want {
		if maybe[i] != want[i] {
			t.Fatalf("maybe=%v, want %v", maybe, want)
		}
	}
}

// Only a join that asks for the hint gets it, before the bitfield; an
// older sender (role 1) sees bitfield then credit, as before.
func TestSendBitfieldCredit_ProbeHintOnlyWhenAsked(t *testing.T) {
	s := hintSession(t, nil, -1)
	old := &recFramer{}
	if err := s.sendBitfieldCredit(old, protocol.JoinRoleSender); err != nil {
		t.Fatal(err)
	}
	if got := old.types(t); len(got) != 2 || got[0] != protocol.FrameBitfield || got[1] != protocol.FrameCredit {
		t.Fatalf("old sender frames %v, want bitfield, credit", got)
	}
	nw := &recFramer{}
	if err := s.sendBitfieldCredit(nw, protocol.JoinRoleSender|protocol.JoinCapProbeHint); err != nil {
		t.Fatal(err)
	}
	if got := nw.types(t); len(got) != 3 || got[0] != protocol.FrameProbeHint || got[1] != protocol.FrameBitfield {
		t.Fatalf("new sender frames %v, want probe hint, bitfield, credit", got)
	}
}
