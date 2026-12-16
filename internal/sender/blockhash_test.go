package sender

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"io"
	"math/rand"
	"strings"
	"testing"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/hash"
)

// The hashing stage gives the same piece sums and whole-file digests as
// hashing the blocks inline, for sizes that do and do not fill the last
// block and piece, and for every algorithm combination.
func TestBlockHasher_MatchesInline(t *testing.T) {
	for _, algos := range [][]string{nil, {hash.AlgoSHA256}, {hash.AlgoSHA3_256}, {hash.AlgoSHA256, hash.AlgoSHA3_256}} {
		for _, size := range []int64{1, 100, 4096, 4097, 3*4096 + 5, 64 << 10} {
			const pieceSize, blockSize = 4096, 1000
			data := make([]byte, size)
			rand.New(rand.NewSource(size)).Read(data)
			s := &Sender{config: Config{DigestAlgos: algos}}
			var sh *srcHash
			if len(algos) > 0 {
				var err error
				if sh, err = s.openSrcHash(memSourceIdent("f"), size, pieceSize); err != nil {
					t.Fatal(err)
				}
			}
			bh := newBlockHasher(sh)
			br := chunk.NewBlockReader(bytes.NewReader(data), size, pieceSize, blockSize, 0)
			pieces := 0
			for {
				blk, err := br.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				start := int64(blk.Piece) * pieceSize
				bh.add(start+int64(blk.Offset), blk.Data)
				if blk.LastInPiece {
					sum, err := bh.seal()
					if err != nil {
						t.Fatal(err)
					}
					end := min(start+pieceSize, size)
					if want := sha256.Sum256(data[start:end]); sum != want {
						t.Fatalf("algos %v size %d piece %d: sum mismatch", algos, size, blk.Piece)
					}
					if sh != nil {
						if err := sh.piece(int64(blk.Piece), start, end, sum); err != nil {
							t.Fatal(err)
						}
					}
					pieces++
				}
			}
			bh.close()
			if want := int((size + pieceSize - 1) / pieceSize); pieces != want {
				t.Fatalf("pieces %d, want %d", pieces, want)
			}
			if sh == nil {
				continue
			}
			d, ok := sh.finish("f", size)
			sh.close()
			if !ok {
				t.Fatalf("algos %v size %d: digest incomplete", algos, size)
			}
			s2, s3 := sha256.Sum256(data), sha3.Sum256(data)
			want := map[string]string{hash.AlgoSHA256: hex.EncodeToString(s2[:]), hash.AlgoSHA3_256: hex.EncodeToString(s3[:])}
			for _, a := range algos {
				if d.Algos[a] != want[a] {
					t.Fatalf("algos %v size %d: %s=%s want %s", algos, size, a, d.Algos[a], want[a])
				}
			}
		}
	}
}

// A feed error (a gap in the hashed stream) surfaces at the next seal.
func TestBlockHasher_FeedErrorAtSeal(t *testing.T) {
	s := &Sender{config: Config{DigestAlgos: []string{hash.AlgoSHA256}}}
	sh, err := s.openSrcHash(memSourceIdent("g"), 100, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer sh.close()
	bh := newBlockHasher(sh)
	defer bh.close()
	bh.add(0, make([]byte, 10))
	if _, err := bh.seal(); err != nil {
		t.Fatal(err)
	}
	bh.add(20, make([]byte, 10)) // skips 10..20
	if _, err := bh.seal(); err == nil || !strings.Contains(err.Error(), "gap") {
		t.Fatalf("seal err %v, want gap", err)
	}
}

// close mid-piece (a cancelled stream) stops the stages without a seal.
func TestBlockHasher_CloseMidPiece(t *testing.T) {
	s := &Sender{config: Config{DigestAlgos: []string{hash.AlgoSHA3_256}}}
	sh, err := s.openSrcHash(memSourceIdent("h"), 1<<20, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	bh := newBlockHasher(sh)
	for i := 0; i < 3*blockHashDepth; i++ {
		bh.add(int64(i)*1000, make([]byte, 1000))
	}
	bh.close()
	if got := sh.h.Bytes(); got != 3*blockHashDepth*1000 {
		t.Fatalf("hashed %d", got)
	}
	sh.close()
}
