package hash

import (
	"context"
	"fmt"
	"testing"
)

// BenchmarkFileHash compares the old serial whole-file pass (io.Copy, 32 KiB
// reads, algorithms one after the other) with the pipelined one. The file
// is written first, so it is usually in the page cache: this measures the
// hashing pipeline, not the disk.
//
//	go test -run x -bench FileHash -benchtime 5x ./internal/hash/
func BenchmarkFileHash(b *testing.B) {
	const size = 256 << 20
	p := writeRandom(b, b.TempDir(), "bench", size, 42)
	for _, algos := range [][]string{{AlgoSHA256}, {AlgoSHA3_256}, {AlgoSHA256, AlgoSHA3_256}} {
		name := fmt.Sprint(algos)
		b.Run("old/"+name, func(b *testing.B) {
			b.SetBytes(size)
			for b.Loop() {
				if _, err := legacyHashFile(p, algos); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("new/"+name, func(b *testing.B) {
			b.SetBytes(size)
			for b.Loop() {
				if _, err := HashFileContext(context.Background(), p, algos, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkHashFiles hashes 64 files of 1 MiB with sha256: one after the
// other (old) and through HashFiles.
func BenchmarkHashFiles(b *testing.B) {
	const n, size = 64, 1 << 20
	dir := b.TempDir()
	var jobs []FileJob
	for i := 0; i < n; i++ {
		jobs = append(jobs, FileJob{Path: writeRandom(b, dir, fmt.Sprintf("s%02d", i), size, int64(i)), Algos: []string{AlgoSHA256}})
	}
	b.Run("old", func(b *testing.B) {
		b.SetBytes(n * size)
		for b.Loop() {
			for _, j := range jobs {
				if _, err := legacyHashFile(j.Path, j.Algos); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("new", func(b *testing.B) {
		b.SetBytes(n * size)
		for b.Loop() {
			if _, err := HashFiles(context.Background(), jobs, FilesHooks{}); err != nil {
				b.Fatal(err)
			}
		}
	})
}
