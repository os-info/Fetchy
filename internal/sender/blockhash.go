package sender

import (
	"crypto/sha256"
	"sync"
)

// blockHasher takes the hashing out of streamReader's read loop. One
// goroutine keeps the SHA-256 of the current piece, another feeds the
// whole-file --digest (srcHash), so reading the next block overlaps hashing
// this one and the two hashes run side by side instead of one after the
// other on the reader goroutine.
//
// The read loop calls add for every block in file order and seal at each
// piece end. seal waits until both stages have hashed everything added so
// far: after it returns, the piece sum is final and srcHash is idle and in
// step with the stream, so the loop may use it (piece, finish) until the
// next add. Blocks are not copied; Block.Data is never written after
// BlockReader.Next returns it. The piece hasher is reused across pieces.
type blockHasher struct {
	pieceIn chan hashJob
	wholeIn chan hashJob // nil without --digest
	sums    chan [32]byte
	acks    chan error
	sh      *srcHash
	wg      sync.WaitGroup
}

type hashJob struct {
	off  int64 // file offset of data
	data []byte
	seal bool
}

// blockHashDepth bounds the blocks queued ahead of the hashers: 4 MiB at the
// default 256 KiB block. The queued blocks are already held by the stream.
const blockHashDepth = 16

func newBlockHasher(sh *srcHash) *blockHasher {
	bh := &blockHasher{
		pieceIn: make(chan hashJob, blockHashDepth),
		sums:    make(chan [32]byte),
		sh:      sh,
	}
	bh.wg.Add(1)
	go bh.pieceLoop()
	if sh != nil {
		bh.wholeIn = make(chan hashJob, blockHashDepth)
		bh.acks = make(chan error)
		bh.wg.Add(1)
		go bh.wholeLoop()
	}
	return bh
}

func (bh *blockHasher) pieceLoop() {
	defer bh.wg.Done()
	h := sha256.New()
	for j := range bh.pieceIn {
		if j.seal {
			var sum [32]byte
			h.Sum(sum[:0])
			h.Reset()
			bh.sums <- sum
			continue
		}
		h.Write(j.data)
	}
}

func (bh *blockHasher) wholeLoop() {
	defer bh.wg.Done()
	var err error
	for j := range bh.wholeIn {
		if j.seal {
			bh.acks <- err
			continue
		}
		if err == nil {
			err = bh.sh.feed(j.off, j.data)
		}
	}
}

// add queues the block at file offset off.
func (bh *blockHasher) add(off int64, data []byte) {
	bh.pieceIn <- hashJob{off: off, data: data}
	if bh.wholeIn != nil {
		bh.wholeIn <- hashJob{off: off, data: data}
	}
}

// seal waits for every queued block and returns the SHA-256 of the blocks
// added since the previous seal, and the first whole-file feed error.
func (bh *blockHasher) seal() ([32]byte, error) {
	bh.pieceIn <- hashJob{seal: true}
	if bh.wholeIn != nil {
		bh.wholeIn <- hashJob{seal: true}
	}
	sum := <-bh.sums
	var err error
	if bh.wholeIn != nil {
		err = <-bh.acks
	}
	return sum, err
}

// close stops the stages after they hash what is queued. It must be called
// once, by the read loop, before srcHash is closed.
func (bh *blockHasher) close() {
	close(bh.pieceIn)
	if bh.wholeIn != nil {
		close(bh.wholeIn)
	}
	bh.wg.Wait()
}
