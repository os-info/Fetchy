package sender

import (
	"bytes"
	"crypto/sha256"
	"io"
	"math/rand"
	"testing"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/hash"
)

// BenchmarkSenderHashing runs the read-and-hash part of streamReader over an
// in-memory 256 MiB source (4 MiB pieces, 256 KiB blocks, --digest sha256):
// "inline" hashes on the read goroutine as before, "stage" uses blockHasher.
// It measures hashing overlap only; there is no disk or network.
func BenchmarkSenderHashing(b *testing.B) {
	const size, pieceSize, blockSize = 256 << 20, 4 << 20, 256 << 10
	data := make([]byte, size)
	rand.New(rand.NewSource(1)).Read(data)
	for _, algos := range [][]string{{hash.AlgoSHA256}, {hash.AlgoSHA256, hash.AlgoSHA3_256}} {
		name := algos[len(algos)-1]
		if len(algos) > 1 {
			name = "sha256+sha3-256"
		}
		b.Run("inline/"+name, func(b *testing.B) {
			b.SetBytes(size)
			for b.Loop() {
				s := &Sender{config: Config{DigestAlgos: algos}}
				sh, _ := s.openSrcHash(memSourceIdent("b"), size, pieceSize)
				br := chunk.NewBlockReader(bytes.NewReader(data), size, pieceSize, blockSize, 0)
				var cur [][]byte
				for {
					blk, err := br.Next()
					if err == io.EOF {
						break
					}
					start := int64(blk.Piece) * pieceSize
					_ = sh.feed(start+int64(blk.Offset), blk.Data)
					cur = append(cur, blk.Data)
					if blk.LastInPiece {
						h := sha256.New()
						for _, d := range cur {
							h.Write(d)
						}
						var sum [32]byte
						h.Sum(sum[:0])
						_ = sh.piece(int64(blk.Piece), start, start+pieceSize, sum)
						cur = nil
					}
				}
				sh.close()
			}
		})
		b.Run("stage/"+name, func(b *testing.B) {
			b.SetBytes(size)
			for b.Loop() {
				s := &Sender{config: Config{DigestAlgos: algos}}
				sh, _ := s.openSrcHash(memSourceIdent("b"), size, pieceSize)
				bh := newBlockHasher(sh)
				br := chunk.NewBlockReader(bytes.NewReader(data), size, pieceSize, blockSize, 0)
				for {
					blk, err := br.Next()
					if err == io.EOF {
						break
					}
					start := int64(blk.Piece) * pieceSize
					bh.add(start+int64(blk.Offset), blk.Data)
					if blk.LastInPiece {
						sum, _ := bh.seal()
						_ = sh.piece(int64(blk.Piece), start, start+pieceSize, sum)
					}
				}
				bh.close()
				sh.close()
			}
		})
	}
}
