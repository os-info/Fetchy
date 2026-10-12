package chunk

import (
	"io"
)

// DefaultPieceSize is the default BitTorrent-style piece size (4 MiB).
const DefaultPieceSize int64 = 4 << 20

// DefaultBlockSize is the default request/block size within a piece (256 KiB).
const DefaultBlockSize int64 = 256 << 10

// Block is one sequential unit of piece data read from a file or stream.
// Data is owned by the caller (fresh allocation per Next call).
type Block struct {
	Piece       uint32
	Offset      uint32
	Length      uint32
	Data        []byte
	LastInPiece bool
}

// BlockReader reads an io.Reader sequentially as piece/block units.
// It does not hash; hashing is handled elsewhere.
type BlockReader struct {
	r          io.Reader
	fileSize   int64
	pieceSize  int64
	blockSize  int64
	globalBase uint32

	fileOffset    int64
	pieceInFile   uint32
	offsetInPiece int64
}

// NewBlockReader creates a sequential piece/block reader over r.
// fileSize is the total number of bytes to read; pieceSize and blockSize
// control how those bytes are split. Piece numbers are globalBase + index-in-file.
func NewBlockReader(r io.Reader, fileSize, pieceSize, blockSize int64, globalBase uint32) *BlockReader {
	return NewBlockReaderAt(r, fileSize, pieceSize, blockSize, globalBase, 0)
}

// NewBlockReaderAt is NewBlockReader starting at startOffset in the file
// (piece-aligned for resume seek). r must already be positioned at that offset.
func NewBlockReaderAt(r io.Reader, fileSize, pieceSize, blockSize int64, globalBase uint32, startOffset int64) *BlockReader {
	if startOffset < 0 {
		startOffset = 0
	}
	if startOffset > fileSize {
		startOffset = fileSize
	}
	var pieceInFile uint32
	var offsetInPiece int64
	if pieceSize > 0 {
		pieceInFile = uint32(startOffset / pieceSize)
		offsetInPiece = startOffset % pieceSize
	}
	return &BlockReader{
		r:             r,
		fileSize:      fileSize,
		pieceSize:     pieceSize,
		blockSize:     blockSize,
		globalBase:    globalBase,
		fileOffset:    startOffset,
		pieceInFile:   pieceInFile,
		offsetInPiece: offsetInPiece,
	}
}

// Next returns the next block. Data is a fresh allocation owned by the caller.
// Returns io.EOF after the last block. Last piece of a file and last block of a
// piece may be short; they are not zero-padded.
func (b *BlockReader) Next() (Block, error) {
	if b.fileOffset >= b.fileSize {
		return Block{}, io.EOF
	}

	remainingInFile := b.fileSize - b.fileOffset
	remainingInPiece := b.pieceSize - b.offsetInPiece
	toRead := b.blockSize
	if remainingInPiece < toRead {
		toRead = remainingInPiece
	}
	if remainingInFile < toRead {
		toRead = remainingInFile
	}

	data := make([]byte, toRead)
	n, err := io.ReadFull(b.r, data)
	if err != nil {
		return Block{}, err
	}
	// ReadFull either fills the buffer or errors (except empty buffer).
	data = data[:n]

	offset := uint32(b.offsetInPiece)
	b.offsetInPiece += int64(n)
	b.fileOffset += int64(n)

	lastInPiece := b.offsetInPiece >= b.pieceSize || b.fileOffset >= b.fileSize
	piece := b.globalBase + b.pieceInFile

	if b.offsetInPiece >= b.pieceSize {
		b.offsetInPiece = 0
		b.pieceInFile++
	}

	return Block{
		Piece:       piece,
		Offset:      offset,
		Length:      uint32(n),
		Data:        data,
		LastInPiece: lastInPiece,
	}, nil
}
