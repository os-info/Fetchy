package ntfs

// TestSecMFTFileNameTraversal documents parser behavior (raw $FILE_NAME).
// H-3 is closed in CLI safeRecoverOutput; the parser must still return the
// on-disk name. M-14 is closed: ParseBootSector rejects huge records.

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestSecBootSectorHugeMFTRecord(t *testing.T) {
	buf := make([]byte, 512)
	copy(buf[3:11], []byte("NTFS    "))
	binary.LittleEndian.PutUint16(buf[0x0B:0x0D], 512)
	buf[0x0D] = 8
	buf[0x40] = 0xE1 // int8(-31); MFTRecordSize = 1<<31 = 2GiB
	_, err := ParseBootSector(bytes.NewReader(buf))
	if err == nil {
		t.Fatal("ParseBootSector accepted MFTRecordSize=2GiB; expected rejection")
	}
}

func TestSecMFTFileNameTraversal(t *testing.T) {
	name := "../etc/cron.d/pwn"
	rec := craftFILENameRecord(t, name)
	entry, err := ParseMFTEntry(rec)
	if err != nil {
		t.Fatalf("ParseMFTEntry: %v", err)
	}
	if entry.FileName != name {
		t.Fatalf("FileName=%q want %q", entry.FileName, name)
	}
	if filepath.Base(entry.FileName) == entry.FileName && !strings.Contains(entry.FileName, "..") {
		t.Fatal("expected unsanitized traversal name")
	}
	t.Logf("parser FileName=%q (filepath.Base=%q); CLI safeRecoverOutput jails this (H-3 closed)",
		entry.FileName, filepath.Base(entry.FileName))
}

func craftFILENameRecord(t *testing.T, name string) []byte {
	t.Helper()
	u := utf16.Encode([]rune(name))
	nameBytes := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(nameBytes[i*2:], c)
	}
	// Resident $FILE_NAME content: 66-byte header + name
	content := make([]byte, 0x42+len(nameBytes))
	content[0x40] = byte(len(u))
	content[0x41] = NamespacePosix
	copy(content[0x42:], nameBytes)

	const attrOff = 0x38
	attr := make([]byte, 0x18+len(content))
	binary.LittleEndian.PutUint32(attr[0:4], AttrFileName)
	binary.LittleEndian.PutUint32(attr[4:8], uint32(len(attr)))
	attr[8] = 0 // resident
	binary.LittleEndian.PutUint32(attr[0x10:0x14], uint32(len(content)))
	binary.LittleEndian.PutUint16(attr[0x14:0x16], 0x18)
	copy(attr[0x18:], content)

	rec := make([]byte, 1024)
	copy(rec[0:4], "FILE")
	binary.LittleEndian.PutUint16(rec[0x06:0x08], 0) // no fixups
	binary.LittleEndian.PutUint16(rec[0x14:0x16], attrOff)
	copy(rec[attrOff:], attr)
	end := attrOff + len(attr)
	binary.LittleEndian.PutUint32(rec[end:end+4], AttrEnd)
	return rec
}
