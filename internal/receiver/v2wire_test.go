package receiver

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/compress"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
)

const wirePiece, wireBlock = 256 << 10, 64 << 10

// wireSession is a one-file, one-piece session whose dest already holds
// stale bytes (0xAA), as a resumed file can.
func wireSession(t *testing.T, feat protocol.DataFeatures) (*v2Session, string) {
	t.Helper()
	dir := t.TempDir()
	dest := filepath.Join(dir, "f.bin")
	if err := os.WriteFile(dest, bytes.Repeat([]byte{0xAA}, wirePiece), 0o644); err != nil {
		t.Fatal(err)
	}
	m := manifest.NewManifest()
	m.AddFile(manifest.FileMeta{Path: "f.bin", Size: wirePiece, Mode: 0o644, ModTime: time.Now(), PieceCount: 1})
	m.PieceSize, m.BlockSize, m.TotalPieces = wirePiece, wireBlock, 1
	w := NewChunkWriter(dir, m)
	t.Cleanup(func() { _ = w.Finalize() })
	return &v2Session{m: m, outDir: dir, writer: w, have: state.NewBitfield(1), feat: feat}, dest
}

func readDest(t *testing.T, s *v2Session, dest string) []byte {
	t.Helper()
	if err := s.writer.Sync(0); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func lz4Of(t *testing.T, src []byte) []byte {
	t.Helper()
	var enc compress.LZ4Block
	out, ok := enc.Encode(src)
	if !ok {
		t.Fatal("block did not compress")
	}
	return append([]byte(nil), out...)
}

func textData(n int) []byte {
	return bytes.Repeat([]byte("evidence log line 0123456789\n"), n/29+1)[:n]
}

// A receiver that did not grant a feature rejects its frame outright.
func TestCodedFramesNeedNegotiation(t *testing.T) {
	s, dest := wireSession(t, protocol.DataFeatures{})
	src := textData(wireBlock)
	if err := s.handleCodedPiece(protocol.FramePieceLZ4, protocol.EncodePieceLZ4(0, 0, wireBlock, lz4Of(t, src))); err == nil {
		t.Fatal("lz4 frame accepted without negotiation")
	}
	if err := s.handleCodedPiece(protocol.FrameZero, protocol.EncodeZero(0, 0, wireBlock)); err == nil {
		t.Fatal("zero frame accepted without negotiation")
	}
	if got := readDest(t, s, dest); !bytes.Equal(got, bytes.Repeat([]byte{0xAA}, wirePiece)) {
		t.Fatal("dest changed by a rejected frame")
	}
}

func TestLZ4FrameDecodedBeforeWrite(t *testing.T) {
	s, dest := wireSession(t, protocol.DataFeatures{LZ4: true})
	src := textData(wireBlock)
	if err := s.handleCodedPiece(protocol.FramePieceLZ4, protocol.EncodePieceLZ4(0, wireBlock, wireBlock, lz4Of(t, src))); err != nil {
		t.Fatal(err)
	}
	got := readDest(t, s, dest)
	if !bytes.Equal(got[wireBlock:2*wireBlock], src) {
		t.Fatal("decoded block not written at its offset")
	}
}

// Malformed LZ4 input ends the session and writes nothing.
func TestLZ4FrameMalformedRejected(t *testing.T) {
	src := textData(wireBlock)
	good := lz4Of(t, src)
	junk := make([]byte, 4096)
	if _, err := rand.Read(junk); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"truncated":        protocol.EncodePieceLZ4(0, 0, wireBlock, good[:len(good)/2]),
		"short declared":   protocol.EncodePieceLZ4(0, 0, wireBlock-1, good),
		"long declared":    protocol.EncodePieceLZ4(0, 0, wireBlock/2, good),
		"over block size":  protocol.EncodePieceLZ4(0, 0, wireBlock*2, good),
		"past piece end":   protocol.EncodePieceLZ4(0, wirePiece-wireBlock/2, wireBlock, good),
		"unknown piece":    protocol.EncodePieceLZ4(9, 0, wireBlock, good),
		"garbage":          protocol.EncodePieceLZ4(0, 0, wireBlock, junk),
		"empty body":       protocol.EncodePiece(0, 0, wireBlock, nil),
		"not smaller":      protocol.EncodePieceLZ4(0, 0, 100, bytes.Repeat([]byte{0}, 100)),
		"zero over block":  nil,
		"zero zero length": nil,
	}
	for name, payload := range cases {
		s, dest := wireSession(t, protocol.DataFeatures{LZ4: true, ZeroBlocks: true})
		var err error
		switch name {
		case "zero over block":
			err = s.handleCodedPiece(protocol.FrameZero, protocol.EncodeZero(0, 0, wireBlock*2))
		case "zero zero length":
			err = s.handleCodedPiece(protocol.FrameZero, protocol.EncodeZero(0, 0, 0))
		default:
			err = s.handleCodedPiece(protocol.FramePieceLZ4, payload)
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		if name == "garbage" || name == "truncated" || name == "short declared" {
			if !errors.Is(err, compress.ErrBadLZ4Block) {
				t.Errorf("%s: err = %v, want ErrBadLZ4Block", name, err)
			}
		}
		if got := readDest(t, s, dest); !bytes.Equal(got, bytes.Repeat([]byte{0xAA}, wirePiece)) {
			t.Errorf("%s: dest changed", name)
		}
	}
}

// A zero frame overwrites stale dest bytes with zeros; the piece verify
// (re-read and SHA-256) then sees exactly the original all-zero block.
func TestZeroFrameWritesZerosOverStaleData(t *testing.T) {
	s, dest := wireSession(t, protocol.DataFeatures{ZeroBlocks: true})
	for off := uint32(0); off < wirePiece; off += wireBlock {
		if err := s.handleCodedPiece(protocol.FrameZero, protocol.EncodeZero(0, off, wireBlock)); err != nil {
			t.Fatal(err)
		}
	}
	got := readDest(t, s, dest)
	if !compress.IsZero(got) {
		t.Fatal("stale bytes survived a zero frame")
	}
	buf := make([]byte, wirePiece)
	if _, err := s.writer.ReadAt(0, 0, buf); err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(buf) != sha256.Sum256(make([]byte, wirePiece)) {
		t.Fatal("verify read does not hash as zeros")
	}
}
