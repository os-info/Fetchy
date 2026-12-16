package compress

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/pierrec/lz4/v4"
)

func textBlock(n int) []byte {
	line := []byte("2026-12-14T10:00:00Z host sshd[123]: Accepted publickey for evidence from 10.0.0.1\n")
	return bytes.Repeat(line, n/len(line)+1)[:n]
}

func randBlock(t testing.TB, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLZ4BlockRoundTrip(t *testing.T) {
	var enc LZ4Block
	for name, src := range map[string][]byte{
		"text":  textBlock(256 << 10),
		"zeros": make([]byte, 256<<10),
		"mixed": append(textBlock(128<<10), randBlock(t, 128<<10)...),
	} {
		out, ok := enc.Encode(src)
		if !ok {
			t.Fatalf("%s: expected compression", name)
		}
		if len(out) >= len(src) {
			t.Fatalf("%s: %d >= %d", name, len(out), len(src))
		}
		got, err := DecodeLZ4Block(append([]byte(nil), out...), len(src), 256<<10)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(got, src) {
			t.Fatalf("%s: round trip mismatch", name)
		}
	}
}

func TestLZ4BlockSkipsIncompressible(t *testing.T) {
	var enc LZ4Block
	if _, ok := enc.Encode(randBlock(t, 256<<10)); ok {
		t.Fatal("random block should go raw")
	}
	if SampleWorthCompressing(randBlock(t, 256<<10)) {
		t.Fatal("sample check should reject random data")
	}
	if _, ok := enc.Encode(textBlock(1000)); ok {
		t.Fatal("tiny block should go raw")
	}
}

// Low byte entropy but no repeats LZ4 can use: the sample passes, LZ4
// does not save 1/32, so the block goes raw.
func TestLZ4BlockNotSmallerGoesRaw(t *testing.T) {
	src := randBlock(t, 64<<10)
	for i := range src {
		src[i] &= 0x3f // 6 bits per byte, no long matches
	}
	if !SampleWorthCompressing(src) {
		t.Skip("sample rejected; nothing to test")
	}
	var enc LZ4Block
	if out, ok := enc.Encode(src); ok && len(out) >= len(src)-len(src)/32 {
		t.Fatalf("accepted a block that saves too little: %d of %d", len(out), len(src))
	}
}

func TestDecodeLZ4BlockRejects(t *testing.T) {
	src := textBlock(64 << 10)
	var enc LZ4Block
	out, ok := enc.Encode(src)
	if !ok {
		t.Fatal("expected compression")
	}
	comp := append([]byte(nil), out...)
	cases := map[string]func() ([]byte, error){
		"declared too long":   func() ([]byte, error) { return DecodeLZ4Block(comp, len(src)+1, 1<<20) },
		"declared too short":  func() ([]byte, error) { return DecodeLZ4Block(comp, len(src)-1, 1<<20) },
		"over cap":            func() ([]byte, error) { return DecodeLZ4Block(comp, len(src), len(src)-1) },
		"zero length":         func() ([]byte, error) { return DecodeLZ4Block(comp, 0, 1<<20) },
		"empty input":         func() ([]byte, error) { return DecodeLZ4Block(nil, 10, 1<<20) },
		"not smaller":         func() ([]byte, error) { return DecodeLZ4Block(make([]byte, 100), 100, 1<<20) },
		"truncated":           func() ([]byte, error) { return DecodeLZ4Block(comp[:len(comp)/2], len(src), 1<<20) },
		"garbage":             func() ([]byte, error) { return DecodeLZ4Block(randBlock(t, 4096), 64<<10, 1<<20) },
		"bad offset sequence": func() ([]byte, error) { return DecodeLZ4Block([]byte{0x0f, 0xff, 0xff, 0xff}, 1<<20, 1<<20) },
	}
	for name, f := range cases {
		if _, err := f(); !errors.Is(err, ErrBadLZ4Block) {
			t.Errorf("%s: err = %v, want ErrBadLZ4Block", name, err)
		}
	}
}

func TestIsZero(t *testing.T) {
	b := make([]byte, 1027)
	if !IsZero(b) || !IsZero(nil) {
		t.Fatal("zero not detected")
	}
	for _, i := range []int{0, 7, 8, 1023, 1026} {
		b[i] = 1
		if IsZero(b) {
			t.Fatalf("nonzero at %d missed", i)
		}
		b[i] = 0
	}
}

func FuzzDecodeLZ4Block(f *testing.F) {
	dst := make([]byte, lz4.CompressBlockBound(4096))
	var c lz4.Compressor
	n, _ := c.CompressBlock(textBlock(4096), dst)
	f.Add(dst[:n], 4096)
	f.Add([]byte{0xf0, 0x00}, 100)
	f.Fuzz(func(t *testing.T, src []byte, rawLen int) {
		out, err := DecodeLZ4Block(src, rawLen, 64<<10)
		if err == nil && len(out) != rawLen {
			t.Fatalf("len %d != %d", len(out), rawLen)
		}
	})
}

// Cost per 256 KiB block of the adaptive path, by data kind.
func BenchmarkLZ4BlockEncode(b *testing.B) {
	for name, src := range map[string][]byte{
		"text":   textBlock(256 << 10),
		"random": randBlock(b, 256<<10),
		"zeros":  make([]byte, 256<<10),
	} {
		b.Run(name, func(b *testing.B) {
			var enc LZ4Block
			b.SetBytes(int64(len(src)))
			for i := 0; i < b.N; i++ {
				enc.Encode(src)
			}
		})
	}
}

func BenchmarkLZ4BlockDecode(b *testing.B) {
	src := textBlock(256 << 10)
	var enc LZ4Block
	out, _ := enc.Encode(src)
	comp := append([]byte(nil), out...)
	b.SetBytes(int64(len(src)))
	for i := 0; i < b.N; i++ {
		if _, err := DecodeLZ4Block(comp, len(src), 1<<20); err != nil {
			b.Fatal(err)
		}
	}
}
