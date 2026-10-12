package protocol

import (
	"testing"

	"github.com/os-info/Fetchy/internal/hash"
)

func TestEncodeDecodeDigest(t *testing.T) {
	in := hash.FileDigest{
		Path:        "bf",
		Bytes:       250,
		StartedUTC:  "2026-08-14T14:17:02Z",
		FinishedUTC: "2026-08-14T14:17:36Z",
		Algos:       map[string]string{hash.AlgoSHA256: "abc"},
	}
	raw, err := EncodeDigest(in)
	if err != nil {
		t.Fatal(err)
	}
	f, err := DecodeFrame(mustEncode(t, FrameDigest, raw))
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != FrameDigest {
		t.Fatalf("type %d", f.Type)
	}
	out, err := DecodeDigest(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if out.Path != "bf" || out.Algos[hash.AlgoSHA256] != "abc" || out.Bytes != 250 {
		t.Fatalf("%+v", out)
	}
}

func TestEncodeDecodeDigest_DestOnly(t *testing.T) {
	in := hash.FileDigest{
		Path:     "f.bin",
		Algos:    map[string]string{hash.AlgoSHA256: ""},
		DestOnly: true,
	}
	raw, err := EncodeDigest(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeDigest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !out.DestOnly || out.Path != "f.bin" {
		t.Fatalf("%+v", out)
	}
}
