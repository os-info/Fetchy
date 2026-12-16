package protocol

import (
	"strings"
	"testing"

	"github.com/os-info/Fetchy/internal/hash"
)

func TestFinalVerifyRoundTrip(t *testing.T) {
	in := FinalVerify{TransferID: "t", Result: VerifyMismatch, FinalHash: "ab", FinalHashKind: FinalHashDigests,
		Pieces: 3, Mismatched: []string{"a"}, Error: "a: digest mismatch", LogHead: "cd"}
	p, err := EncodeFinalVerify(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeFinalVerify(p)
	if err != nil {
		t.Fatal(err)
	}
	if out.Version != FinalVerifyVersion || out.Result != in.Result || out.Mismatched[0] != "a" || out.LogHead != "cd" {
		t.Fatalf("out=%+v", out)
	}
	if _, err := DecodeFinalVerify([]byte("{\"v\":1,\"result\":\"ok?\"}")); err == nil {
		t.Fatal("unknown result accepted")
	}
	if _, err := DecodeFinalVerify([]byte("{\"result\":\"verified\"}")); err == nil {
		t.Fatal("missing version accepted")
	}
}

func TestFinalVerifyTruncatesToFrame(t *testing.T) {
	var files []hash.FileDigest
	for i := 0; i < 20000; i++ {
		files = append(files, hash.FileDigest{Path: strings.Repeat("d/", 20) + string(rune('a'+i%26)), Algos: map[string]string{"sha256": strings.Repeat("0", 64)}})
	}
	p, err := EncodeFinalVerify(FinalVerify{Result: VerifyVerified, Files: files})
	if err != nil {
		t.Fatal(err)
	}
	if len(p)+1 > MaxV2Payload {
		t.Fatalf("payload %d over the frame cap", len(p))
	}
	out, _ := DecodeFinalVerify(p)
	if !out.FilesTruncated || len(out.Files) == 0 || len(out.Files) >= len(files) {
		t.Fatalf("truncated=%v files=%d", out.FilesTruncated, len(out.Files))
	}
}

func TestDigestSetHash(t *testing.T) {
	a := hash.FileDigest{Path: "a", Algos: map[string]string{"sha256": "AA", "sha3-256": "bb"}}
	b := hash.FileDigest{Path: "b", Algos: map[string]string{"sha256": "cc"}}
	h1, ok1 := DigestSetHash([]hash.FileDigest{a, b})
	h2, ok2 := DigestSetHash([]hash.FileDigest{b, a})
	if !ok1 || !ok2 || h1 != h2 {
		t.Fatal("order must not matter")
	}
	b2 := hash.FileDigest{Path: "b", Algos: map[string]string{"sha256": "cd"}}
	if h3, _ := DigestSetHash([]hash.FileDigest{a, b2}); h3 == h1 {
		t.Fatal("changed digest, same hash")
	}
	if _, ok := DigestSetHash([]hash.FileDigest{{Path: "x", Algos: map[string]string{"sha256": ""}, DestOnly: true}}); ok {
		t.Fatal("dest-only digests have no value to hash")
	}
}

func TestFeatureIntersection(t *testing.T) {
	if got := intersectFeatures([]string{FeatureFinalVerify, "x"}, []string{"y", FeatureFinalVerify}); len(got) != 1 || got[0] != FeatureFinalVerify {
		t.Fatalf("got %v", got)
	}
	if got := intersectFeatures(nil, []string{FeatureFinalVerify}); len(got) != 0 {
		t.Fatalf("peer cannot opt us in: %v", got)
	}
	if got := intersectFeatures([]string{FeatureFinalVerify}, nil); len(got) != 0 {
		t.Fatalf("older peer: %v", got)
	}
}
