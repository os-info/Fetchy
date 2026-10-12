package chunk

import (
	"bytes"
	"io"
	"testing"
)

func TestBlockReader_SplitsAndShortLast(t *testing.T) {
	piece := int64(8)
	block := int64(3)
	src := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9} // 10 bytes → 2 pieces (8 + 2)
	br := NewBlockReader(bytes.NewReader(src), int64(len(src)), piece, block, 0)
	var got []Block
	for {
		b, err := br.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, b)
	}
	// piece 0: [0:3][3:6][6:8]; piece 1: [0:2]
	if len(got) != 4 {
		t.Fatalf("blocks=%d", len(got))
	}
	if !got[2].LastInPiece || got[2].Length != 2 || got[2].Piece != 0 {
		t.Fatalf("last of piece0: %+v", got[2])
	}
	if !got[3].LastInPiece || got[3].Piece != 1 || got[3].Length != 2 {
		t.Fatalf("piece1: %+v", got[3])
	}
}

func TestBlockReader_StartOffsetSkipsPrefix(t *testing.T) {
	src := []byte{0, 1, 2, 3, 4, 5, 6, 7}
	br := NewBlockReaderAt(bytes.NewReader(src[4:]), 8, 4, 4, 0, 4)
	b, err := br.Next()
	if err != nil {
		t.Fatal(err)
	}
	if b.Piece != 1 || b.Offset != 0 || !b.LastInPiece || !bytes.Equal(b.Data, src[4:]) {
		t.Fatalf("piece1 %+v data=%v", b, b.Data)
	}
	if _, err := br.Next(); err != io.EOF {
		t.Fatalf("want EOF after skipped prefix, got %v", err)
	}
}

func TestBlockReader_GlobalBase(t *testing.T) {
	src := []byte{1, 2, 3, 4}
	br := NewBlockReader(bytes.NewReader(src), 4, 4, 4, 9)
	b, err := br.Next()
	if err != nil || b.Piece != 9 || !b.LastInPiece {
		t.Fatalf("got %+v err=%v", b, err)
	}
}
