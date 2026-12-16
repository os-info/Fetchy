package receiver

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/state"
	"github.com/os-info/Fetchy/internal/transport"
)

func TestRestoreHave_CorruptCacheContinues(t *testing.T) {
	dir := t.TempDir()
	data := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if err := os.WriteFile(filepath.Join(dir, "img.bin"), data, 0600); err != nil {
		t.Fatal(err)
	}
	m := manifest.NewManifest()
	m.PieceSize = 8
	m.BlockSize = 8
	m.AddFile(manifest.FileMeta{Path: "img.bin", Size: 8, Mode: 0644, ModTime: time.Now()})
	if m.TotalPieces != 1 {
		t.Fatalf("TotalPieces=%d, want 1", m.TotalPieces)
	}

	st, err := state.NewStore(dir, m.ID, m.TotalPieces, m.PieceSize)
	if err != nil {
		t.Fatal(err)
	}
	cache := state.NewBitfield(1)
	cache.Set(0)
	if err := st.Save(cache, state.Sidecar{ManifestID: m.ID, PieceSize: 8, PieceCount: 1}); err != nil {
		t.Fatal(err)
	}

	r := NewReceiver(Config{OutputDir: dir})
	sum := sha256.Sum256(data)
	hashes := [][32]byte{sum}

	// Truncated bitfield must not fail the session.
	bfPath := filepath.Join(dir, ".fetchy-state", m.ID+".bitfield")
	if err := os.WriteFile(bfPath, []byte{}, 0600); err != nil {
		t.Fatal(err)
	}
	have, _, err := r.restoreHave(st, m, hashes, dir)
	if err != nil {
		t.Fatalf("truncated bitfield: restoreHave: %v", err)
	}
	if have == nil || have.N() != 1 {
		t.Fatalf("truncated bitfield: have n=%v", have)
	}

	// Wrong sidecar identity must not fail the session.
	if err := st.Save(cache, state.Sidecar{ManifestID: m.ID, PieceSize: 8, PieceCount: 1}); err != nil {
		t.Fatal(err)
	}
	scPath := filepath.Join(dir, ".fetchy-state", m.ID+".sidecar.json")
	bad, err := json.Marshal(state.Sidecar{ManifestID: "other-id", PieceSize: 8, PieceCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scPath, bad, 0600); err != nil {
		t.Fatal(err)
	}
	have, _, err = r.restoreHave(st, m, hashes, dir)
	if err != nil {
		t.Fatalf("identity mismatch: restoreHave: %v", err)
	}
	if have == nil || have.N() != 1 {
		t.Fatalf("identity mismatch: have n=%v", have)
	}
}

func TestRestoreHave_ResumeKeySurvivesNewManifestID(t *testing.T) {
	dir := t.TempDir()
	data := []byte("resume-me!")
	out := SessionOutputDir(dir, "", "DE_20260815")
	if err := os.MkdirAll(out, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "big"), data, 0600); err != nil {
		t.Fatal(err)
	}
	mk := func() *manifest.Manifest {
		m := manifest.NewManifest()
		m.Case = "DE_20260815"
		m.PieceSize = 16
		m.BlockSize = 16
		m.AddFile(manifest.FileMeta{Path: "big", Size: int64(len(data)), Mode: 0644, ModTime: time.Now()})
		return m
	}
	m1 := mk()
	st1, err := state.NewStore(out, state.ResumeKey(m1), m1.TotalPieces, m1.PieceSize)
	if err != nil {
		t.Fatal(err)
	}
	cache := state.NewBitfield(m1.TotalPieces)
	cache.Set(0)
	if err := st1.Save(cache, state.Sidecar{
		ManifestID: st1.ID(), PieceSize: m1.PieceSize, PieceCount: m1.TotalPieces,
		DirtyFromPiece: 1,
	}); err != nil {
		t.Fatal(err)
	}

	m2 := mk()
	if m1.ID == m2.ID {
		t.Fatal("need a new transfer id")
	}
	st2, err := state.NewStore(out, state.ResumeKey(m2), m2.TotalPieces, m2.PieceSize)
	if err != nil {
		t.Fatal(err)
	}
	r := NewReceiver(Config{OutputDir: dir})
	have, _, err := r.restoreHave(st2, m2, make([][32]byte, m2.TotalPieces), out)
	if err != nil {
		t.Fatal(err)
	}
	if have == nil || !have.Has(0) {
		t.Fatal("second send must inherit have-bits from dest resume key")
	}
}

func TestV2Session_WritesTransferJSONL(t *testing.T) {
	dir := t.TempDir()
	m := manifest.NewManifest()
	m.Case = "CASE1"
	m.AddFile(manifest.FileMeta{Path: "img.bin", Size: 8, Mode: 0644, ModTime: time.Now()})
	s := &v2Session{
		outDir: dir,
		m:      m,
		have:   state.NewBitfield(1),
		logRec: newReceiverLog(nil, "acme", m, dir, nil),
	}
	s.appendXferLog()
	s.finishXferLog(nil)
	raw, err := os.ReadFile(filepath.Join(dir, ".fetchy-state", "transfers.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := 0
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		lines++
		if !strings.Contains(line, `"role":"receiver"`) || !strings.Contains(line, "CASE1") {
			t.Fatalf("line %s", line)
		}
	}
	if lines != 2 {
		t.Fatalf("jsonl lines=%d, want started+finished", lines)
	}
}

func TestRestoreHave_SidecarPrefixDoesNotScanTail(t *testing.T) {
	dir := t.TempDir()
	const pieces = 256
	const pieceSize = 1 << 20 // 1 MiB → 256 MiB sparse dest
	path := filepath.Join(dir, "big")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(int64(pieces) * pieceSize); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("head"), 0); err != nil {
		t.Fatal(err)
	}
	f.Close()

	m := manifest.NewManifest()
	m.PieceSize = pieceSize
	m.BlockSize = pieceSize
	m.AddFile(manifest.FileMeta{Path: "big", Size: int64(pieces) * pieceSize, Mode: 0644, ModTime: time.Now()})
	st, err := state.NewStore(dir, state.ResumeKey(m), m.TotalPieces, m.PieceSize)
	if err != nil {
		t.Fatal(err)
	}
	cache := state.NewBitfield(m.TotalPieces)
	cache.Set(0)
	if err := st.Save(cache, state.Sidecar{
		ManifestID: st.ID(), PieceSize: m.PieceSize, PieceCount: m.TotalPieces,
		DirtyFromPiece: 1,
	}); err != nil {
		t.Fatal(err)
	}

	r := NewReceiver(Config{OutputDir: dir})
	start := time.Now()
	have, _, err := r.restoreHave(st, m, make([][32]byte, m.TotalPieces), dir)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if have == nil || !have.Has(0) {
		t.Fatal("sidecar prefix must survive reconnect")
	}
	if have.Count() != 1 {
		t.Fatalf("have count=%d, want 1 (only sidecar prefix)", have.Count())
	}
	// Hashing 255 MiB of sparse zeros is hundreds of ms+; overlay-only is ms.
	if elapsed > 2*time.Second {
		t.Fatalf("restoreHave took %v — reconnect hashed the unread tail", elapsed)
	}
}

func TestFillHaveHashes_OnlyUnknownHaveBits(t *testing.T) {
	dir := t.TempDir()
	p0 := []byte("abcdefgh")
	p1 := []byte("ijklmnop")
	if err := os.WriteFile(filepath.Join(dir, "img.bin"), append(p0, p1...), 0600); err != nil {
		t.Fatal(err)
	}
	m := manifest.NewManifest()
	m.PieceSize = 8
	m.BlockSize = 8
	m.AddFile(manifest.FileMeta{Path: "img.bin", Size: 16, Mode: 0644, ModTime: time.Now()})
	have := state.NewBitfield(m.TotalPieces)
	have.Set(0)
	have.Set(1)
	known := sha256.Sum256(p0)
	hashes := [][32]byte{known, {}}
	fillHaveHashes(dir, m, have, hashes)
	if hashes[0] != known {
		t.Fatal("known hash must stay")
	}
	if hashes[1] != sha256.Sum256(p1) {
		t.Fatal("unknown have-bit must be filled from dest")
	}
}

func TestSessionCredit_SixteenMiBTimesN(t *testing.T) {
	// Default 4 MiB pieces: 16 MiB per connection, capped at 256 MiB.
	cases := []struct {
		conns uint8
		want  uint32
	}{
		{1, 16 << 20},
		{4, 64 << 20},
		{8, 128 << 20},
		{16, 256 << 20},
		{32, 256 << 20},
		{0, 64 << 20}, // unknown: treated as the default 4 connections
	}
	for _, c := range cases {
		if got := sessionCredit(c.conns, 4<<20); got != c.want {
			t.Fatalf("N=%d credit=%d, want %d", c.conns, got, c.want)
		}
	}
}

func TestConfigValidate(t *testing.T) {
	validPSK := make([]byte, 32)
	for i := range validPSK {
		validPSK[i] = byte(i)
	}

	shortPSK := make([]byte, 8)

	tests := []struct {
		name    string
		config  Config
		wantErr error
	}{
		{
			name: "valid config",
			config: Config{
				ListenAddr: "localhost:8080",
				OutputDir:  "/tmp/output",
				PSK:        validPSK,
			},
			wantErr: nil,
		},
		{
			name: "empty listen address",
			config: Config{
				ListenAddr: "",
				OutputDir:  "/tmp/output",
				PSK:        validPSK,
			},
			wantErr: ErrEmptyListenAddr,
		},
		{
			name: "empty output dir",
			config: Config{
				ListenAddr: "localhost:8080",
				OutputDir:  "",
				PSK:        validPSK,
			},
			wantErr: ErrEmptyOutputDir,
		},
		{
			name: "empty PSK",
			config: Config{
				ListenAddr: "localhost:8080",
				OutputDir:  "/tmp/output",
				PSK:        nil,
			},
			wantErr: ErrEmptyPSK,
		},
		{
			name: "PSK too short",
			config: Config{
				ListenAddr: "localhost:8080",
				OutputDir:  "/tmp/output",
				PSK:        shortPSK,
			},
			wantErr: ErrInvalidPSKSize,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if err != tt.wantErr {
				t.Errorf("Config.Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestConfigValidate_KeyStoreXOR(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "acme.key"), []byte("0123456789abcdef"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := transport.LoadKeyStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{ListenAddr: "localhost:8080", OutputDir: "/tmp", KeyStore: store}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.PSK = make([]byte, 32)
	if err := cfg.Validate(); err == nil {
		t.Fatal("PSK and KeyStore together must fail")
	}
}

func TestBindProfile_ContinuesWhen443Fails(t *testing.T) {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = 'k'
	}
	r := NewReceiver(Config{
		Listen:    ListenSpec{TCP: []int{443, 0}},
		OutputDir: t.TempDir(),
		PSK:       psk,
	})
	if err := r.Listen(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Addr() == "" {
		t.Fatal("expected a bound listen address after 443 bind failure or success")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := r.ReceiveOne(ctx)
	if err != nil && err != context.DeadlineExceeded && err != context.Canceled {
		// A timeout waiting for a sender is success: we did not nil-deref.
		if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
			t.Fatalf("ReceiveOne: %v", err)
		}
	}
}

func TestParseListenSpec(t *testing.T) {
	spec, err := ParseListenSpec("tcp/443,tcp/80,udp/443")
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.TCP) != 2 || spec.TCP[0] != 443 || spec.TCP[1] != 80 {
		t.Fatalf("TCP=%v", spec.TCP)
	}
	if len(spec.UDP) != 1 || spec.UDP[0] != 443 {
		t.Fatalf("UDP=%v", spec.UDP)
	}
	if _, err := ParseListenSpec(""); err == nil {
		t.Fatal("expected error for empty spec")
	}
	if _, err := ParseListenSpec("foo/443"); err == nil {
		t.Fatal("expected error for unknown proto")
	}
	if _, err := ParseListenSpec("tcp/99999"); err == nil {
		t.Fatal("expected error for bad port")
	}
}

func TestBindProfile_QUICAcceptsAfterListen(t *testing.T) {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = 'k'
	}
	r := NewReceiver(Config{
		Listen:    ListenSpec{TCP: []int{0}, UDP: []int{0}},
		OutputDir: t.TempDir(),
		PSK:       psk,
	})
	if err := r.Listen(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var quicLn transport.Accepter
	for _, ln := range r.dataLns {
		if _, ok := ln.Addr().(*net.UDPAddr); ok {
			quicLn = ln
			break
		}
	}
	if quicLn == nil {
		t.Fatal("expected a QUIC listener")
	}
	errCh := make(chan error, 1)
	go func() {
		c, err := quicLn.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		b, err := c.ReadMessageWithLimit(64)
		if err != nil {
			errCh <- err
			return
		}
		errCh <- c.WriteMessage(b)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := transport.QUICDialer{PSK: psk}.Dial(ctx, quicLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if err := cli.WriteMessage([]byte("quic")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestCandidatePri_Defaults(t *testing.T) {
	var tcpSeq, quicSeq int
	if got := candidatePri(pathfind.ProtoTCP, 443, &tcpSeq, &quicSeq); got != 1 {
		t.Fatalf("tcp/443 pri=%d", got)
	}
	if got := candidatePri(pathfind.ProtoQUIC, 443, &tcpSeq, &quicSeq); got != 2 {
		t.Fatalf("udp/443 pri=%d", got)
	}
	if got := candidatePri(pathfind.ProtoTCP, 80, &tcpSeq, &quicSeq); got != 3 {
		t.Fatalf("tcp/80 pri=%d", got)
	}
	if got := candidatePri(pathfind.ProtoTCP, 9443, &tcpSeq, &quicSeq); got != 11 {
		t.Fatalf("other tcp pri=%d", got)
	}
	if got := candidatePri(pathfind.ProtoQUIC, 9443, &tcpSeq, &quicSeq); got != 21 {
		t.Fatalf("other quic pri=%d", got)
	}
}

func TestBindProfile_WellKnownPriorities(t *testing.T) {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = 'k'
	}
	r := NewReceiver(Config{
		Listen:    ListenSpec{TCP: []int{443, 80}, UDP: []int{443}},
		OutputDir: t.TempDir(),
		PSK:       psk,
	})
	if err := r.Listen(); err != nil {
		t.Skipf("cannot bind default profile: %v", err)
	}
	defer r.Close()
	got := map[string]int{}
	for _, c := range r.Bound() {
		got[string(c.Proto)+"/"+strconv.Itoa(c.Port)] = c.Pri
	}
	if pri, ok := got["tcp/443"]; ok && pri != 1 {
		t.Fatalf("tcp/443 pri=%d, want 1", pri)
	}
	if pri, ok := got["quic/443"]; ok && pri != 2 {
		t.Fatalf("quic/443 pri=%d, want 2", pri)
	}
	if pri, ok := got["tcp/80"]; ok && pri != 3 {
		t.Fatalf("tcp/80 pri=%d, want 3", pri)
	}
	if len(got) == 0 {
		t.Skip("cannot bind 443/80")
	}
}

func TestConfigValidate_ListenSpec(t *testing.T) {
	psk := make([]byte, 32)
	cfg := Config{Listen: ListenSpec{TCP: []int{443, 80}}, OutputDir: "/tmp", PSK: psk}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestNewReceiver(t *testing.T) {
	psk := make([]byte, 32)
	config := Config{
		ListenAddr: "localhost:8080",
		OutputDir:  "/tmp/output",
		PSK:        psk,
	}

	r := NewReceiver(config)
	if r == nil {
		t.Fatal("NewReceiver returned nil")
	}
	if r.config.ListenAddr != config.ListenAddr {
		t.Errorf("Expected ListenAddr=%s, got %s", config.ListenAddr, r.config.ListenAddr)
	}
	if r.config.OutputDir != config.OutputDir {
		t.Errorf("Expected OutputDir=%s, got %s", config.OutputDir, r.config.OutputDir)
	}
}

func TestChunkWriterCreateDirectories(t *testing.T) {
	// Create temp directory for test
	tmpDir, err := os.MkdirTemp("", "fetchy-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create a manifest with directories
	m := &manifest.Manifest{
		ID:        "test-manifest",
		Created:   time.Now(),
		ChunkSize: 1024,
		Files: []manifest.FileMeta{
			{
				Path:  "subdir1",
				IsDir: true,
				Mode:  0755,
			},
			{
				Path:  "subdir1/subdir2",
				IsDir: true,
				Mode:  0755,
			},
			{
				Path:  "subdir1/file.txt",
				Size:  100,
				Mode:  0644,
				IsDir: false,
				Chunks: []manifest.ChunkMeta{
					{Index: 0, Offset: 0, Size: 100, Hash: "abc123"},
				},
			},
		},
	}

	writer := NewChunkWriter(tmpDir, m)
	defer writer.Finalize()

	// Create directories
	if err := writer.CreateDirectories(); err != nil {
		t.Fatalf("CreateDirectories() error = %v", err)
	}

	// Verify directories exist
	subdir1 := filepath.Join(tmpDir, "subdir1")
	if _, err := os.Stat(subdir1); os.IsNotExist(err) {
		t.Errorf("Directory %s was not created", subdir1)
	}

	subdir2 := filepath.Join(tmpDir, "subdir1", "subdir2")
	if _, err := os.Stat(subdir2); os.IsNotExist(err) {
		t.Errorf("Directory %s was not created", subdir2)
	}
}

func TestCreateDirectories_DoesNotPrecreateEmptyFiles(t *testing.T) {
	tmpDir := t.TempDir()
	m := &manifest.Manifest{
		ID:      "test-manifest",
		Created: time.Now(),
		Files: []manifest.FileMeta{
			{Path: "empty.txt", Size: 0, Mode: 0644},
			{Path: "nested/empty.txt", Size: 0, Mode: 0644},
		},
	}
	writer := NewChunkWriter(tmpDir, m)
	if err := writer.CreateDirectories(); err != nil {
		t.Fatalf("CreateDirectories() error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "empty.txt")); !os.IsNotExist(err) {
		t.Fatal("empty file must not be pre-created")
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "nested")); err != nil {
		t.Fatalf("parent dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "nested", "empty.txt")); !os.IsNotExist(err) {
		t.Fatal("nested empty file must not be pre-created")
	}
}

func TestFinalizeTransferV2_CreatesEmptyFiles(t *testing.T) {
	tmpDir := t.TempDir()
	m := &manifest.Manifest{
		ID:        "empty-complete",
		Created:   time.Now(),
		PieceSize: 256 << 10,
		BlockSize: 16 << 10,
		Files: []manifest.FileMeta{
			{Path: "empty.txt", Size: 0, Mode: 0644},
			{Path: "nested/empty.txt", Size: 0, Mode: 0644},
		},
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	writer := NewChunkWriter(tmpDir, m)
	if err := writer.CreateDirectories(); err != nil {
		t.Fatal(err)
	}
	r := NewReceiver(Config{OutputDir: tmpDir})
	have := state.NewBitfield(m.TotalPieces)
	if err := r.finalizeTransferV2(m, have, tmpDir); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"empty.txt", filepath.Join("nested", "empty.txt")} {
		info, err := os.Stat(filepath.Join(tmpDir, rel))
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		if info.Size() != 0 {
			t.Fatalf("%s size %d", rel, info.Size())
		}
	}
}

func TestChunkWriterWriteChunk(t *testing.T) {
	// Create temp directory for test
	tmpDir, err := os.MkdirTemp("", "fetchy-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create a manifest with a file
	m := &manifest.Manifest{
		ID:        "test-manifest",
		Created:   time.Now(),
		ChunkSize: 100,
		Files: []manifest.FileMeta{
			{
				Path:  "testfile.bin",
				Size:  200,
				Mode:  0644,
				IsDir: false,
				Chunks: []manifest.ChunkMeta{
					{Index: 0, Offset: 0, Size: 100, Hash: "hash1"},
					{Index: 1, Offset: 100, Size: 100, Hash: "hash2"},
				},
			},
		},
	}

	writer := NewChunkWriter(tmpDir, m)

	// Write first chunk
	chunk1 := make([]byte, 100)
	for i := range chunk1 {
		chunk1[i] = 0xAA
	}
	if err := writer.WriteChunk(0, 0, chunk1); err != nil {
		t.Fatalf("WriteChunk(0, 0) error = %v", err)
	}

	// Write second chunk
	chunk2 := make([]byte, 100)
	for i := range chunk2 {
		chunk2[i] = 0xBB
	}
	if err := writer.WriteChunk(0, 1, chunk2); err != nil {
		t.Fatalf("WriteChunk(0, 1) error = %v", err)
	}

	// Finalize
	if err := writer.Finalize(); err != nil {
		t.Fatalf("Finalize() error = %v", err)
	}

	// Read the file and verify contents
	filePath := filepath.Join(tmpDir, "testfile.bin")
	data, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("Failed to read file: %v", err)
	}

	if len(data) != 200 {
		t.Errorf("Expected file size 200, got %d", len(data))
	}

	// Verify first 100 bytes are 0xAA
	for i := 0; i < 100; i++ {
		if data[i] != 0xAA {
			t.Errorf("Expected byte %d to be 0xAA, got 0x%X", i, data[i])
			break
		}
	}

	// Verify next 100 bytes are 0xBB
	for i := 100; i < 200; i++ {
		if data[i] != 0xBB {
			t.Errorf("Expected byte %d to be 0xBB, got 0x%X", i, data[i])
			break
		}
	}
}

func TestChunkWriterOutOfOrderWrites(t *testing.T) {
	// Create temp directory for test
	tmpDir, err := os.MkdirTemp("", "fetchy-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create a manifest with a file with 3 chunks
	m := &manifest.Manifest{
		ID:        "test-manifest",
		Created:   time.Now(),
		ChunkSize: 100,
		Files: []manifest.FileMeta{
			{
				Path:  "testfile.bin",
				Size:  300,
				Mode:  0644,
				IsDir: false,
				Chunks: []manifest.ChunkMeta{
					{Index: 0, Offset: 0, Size: 100, Hash: "hash1"},
					{Index: 1, Offset: 100, Size: 100, Hash: "hash2"},
					{Index: 2, Offset: 200, Size: 100, Hash: "hash3"},
				},
			},
		},
	}

	writer := NewChunkWriter(tmpDir, m)

	// Write chunks out of order: 2, 0, 1
	chunk2 := make([]byte, 100)
	for i := range chunk2 {
		chunk2[i] = 0x03
	}
	if err := writer.WriteChunk(0, 2, chunk2); err != nil {
		t.Fatalf("WriteChunk(0, 2) error = %v", err)
	}

	chunk0 := make([]byte, 100)
	for i := range chunk0 {
		chunk0[i] = 0x01
	}
	if err := writer.WriteChunk(0, 0, chunk0); err != nil {
		t.Fatalf("WriteChunk(0, 0) error = %v", err)
	}

	chunk1 := make([]byte, 100)
	for i := range chunk1 {
		chunk1[i] = 0x02
	}
	if err := writer.WriteChunk(0, 1, chunk1); err != nil {
		t.Fatalf("WriteChunk(0, 1) error = %v", err)
	}

	// Finalize
	if err := writer.Finalize(); err != nil {
		t.Fatalf("Finalize() error = %v", err)
	}

	// Read the file and verify contents
	filePath := filepath.Join(tmpDir, "testfile.bin")
	data, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("Failed to read file: %v", err)
	}

	// Verify chunks are in correct positions despite out-of-order writes
	for i := 0; i < 100; i++ {
		if data[i] != 0x01 {
			t.Errorf("Chunk 0: Expected byte %d to be 0x01, got 0x%X", i, data[i])
			break
		}
	}
	for i := 100; i < 200; i++ {
		if data[i] != 0x02 {
			t.Errorf("Chunk 1: Expected byte %d to be 0x02, got 0x%X", i, data[i])
			break
		}
	}
	for i := 200; i < 300; i++ {
		if data[i] != 0x03 {
			t.Errorf("Chunk 2: Expected byte %d to be 0x03, got 0x%X", i, data[i])
			break
		}
	}
}

func TestChunkWriterInvalidIndices(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "fetchy-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	m := &manifest.Manifest{
		ID:      "test-manifest",
		Created: time.Now(),
		Files: []manifest.FileMeta{
			{
				Path:  "testfile.bin",
				Size:  100,
				Mode:  0644,
				IsDir: false,
				Chunks: []manifest.ChunkMeta{
					{Index: 0, Offset: 0, Size: 100, Hash: "hash1"},
				},
			},
		},
	}

	writer := NewChunkWriter(tmpDir, m)
	defer writer.Finalize()

	tests := []struct {
		name       string
		fileIndex  int
		chunkIndex int
	}{
		{"negative file index", -1, 0},
		{"file index out of range", 10, 0},
		{"negative chunk index", 0, -1},
		{"chunk index out of range", 0, 10},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := writer.WriteChunk(tt.fileIndex, tt.chunkIndex, []byte{0x00})
			if err == nil {
				t.Error("Expected error for invalid indices")
			}
		})
	}
}

func TestChunkWriterOutputPath(t *testing.T) {
	tmpDir := "/tmp/fetchy-output"

	m := &manifest.Manifest{
		ID:      "test-manifest",
		Created: time.Now(),
		Files: []manifest.FileMeta{
			{Path: "file1.txt"},
			{Path: "subdir/file2.txt"},
		},
	}

	writer := NewChunkWriter(tmpDir, m)

	path, err := writer.OutputPath(0)
	if err != nil {
		t.Fatalf("OutputPath(0) error = %v", err)
	}
	expected := filepath.Join(tmpDir, "file1.txt")
	if path != expected {
		t.Errorf("OutputPath(0) = %s, want %s", path, expected)
	}

	path, err = writer.OutputPath(1)
	if err != nil {
		t.Fatalf("OutputPath(1) error = %v", err)
	}
	expected = filepath.Join(tmpDir, "subdir/file2.txt")
	if path != expected {
		t.Errorf("OutputPath(1) = %s, want %s", path, expected)
	}

	_, err = writer.OutputPath(-1)
	if err == nil {
		t.Error("Expected error for negative index")
	}

	_, err = writer.OutputPath(100)
	if err == nil {
		t.Error("Expected error for out of range index")
	}
}

func TestChunkWriterRejectsSymlink(t *testing.T) {
	// Create temp directory for test
	tmpDir, err := os.MkdirTemp("", "fetchy-symlink-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create a target file that the symlink will point to
	targetFile := filepath.Join(tmpDir, "target.txt")
	if err := os.WriteFile(targetFile, []byte("sensitive data"), 0644); err != nil {
		t.Fatalf("Failed to create target file: %v", err)
	}

	// Create a symlink that points to the target
	symlinkPath := filepath.Join(tmpDir, "output", "malicious.txt")
	if err := os.MkdirAll(filepath.Dir(symlinkPath), 0755); err != nil {
		t.Fatalf("Failed to create output dir: %v", err)
	}
	if err := os.Symlink(targetFile, symlinkPath); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	// Create a manifest that tries to write to the symlink location
	m := &manifest.Manifest{
		ID:        "test-manifest",
		Created:   time.Now(),
		ChunkSize: 100,
		Files: []manifest.FileMeta{
			{
				Path:  "malicious.txt",
				Size:  100,
				Mode:  0644,
				IsDir: false,
				Chunks: []manifest.ChunkMeta{
					{Index: 0, Offset: 0, Size: 100, Hash: "hash1"},
				},
			},
		},
	}

	outputDir := filepath.Join(tmpDir, "output")
	writer := NewChunkWriter(outputDir, m)
	defer writer.Finalize()

	// Attempt to write to the symlink - should fail
	chunk := make([]byte, 100)
	err = writer.WriteChunk(0, 0, chunk)
	if err == nil {
		t.Error("Expected error when writing to symlink, but got none")
	}
	if err != nil && !strings.Contains(err.Error(), "symlink") {
		t.Errorf("Expected error message to mention symlink, got: %v", err)
	}
}

func TestReceiverProgressCallback(t *testing.T) {
	var progressCalled bool
	var lastBytes int64
	var lastTotal int64
	var lastFile string

	callback := func(bytesReceived, totalBytes int64, currentFile string) {
		progressCalled = true
		lastBytes = bytesReceived
		lastTotal = totalBytes
		lastFile = currentFile
	}

	psk := make([]byte, 32)
	config := Config{
		ListenAddr: "localhost:8080",
		OutputDir:  "/tmp/output",
		PSK:        psk,
		OnProgress: callback,
	}

	r := NewReceiver(config)

	// Verify callback is set
	if r.config.OnProgress == nil {
		t.Error("Expected OnProgress callback to be set")
	}

	// Call the callback directly to verify it works
	r.config.OnProgress(500, 1000, "received.txt")

	if !progressCalled {
		t.Error("Expected progress callback to be called")
	}
	if lastBytes != 500 {
		t.Errorf("Expected lastBytes=500, got %d", lastBytes)
	}
	if lastTotal != 1000 {
		t.Errorf("Expected lastTotal=1000, got %d", lastTotal)
	}
	if lastFile != "received.txt" {
		t.Errorf("Expected lastFile='received.txt', got %s", lastFile)
	}
}

func TestReceiverOnStartCallback(t *testing.T) {
	var gotPeer, gotID string
	var files int
	var total int64
	r := NewReceiver(Config{
		ListenAddr: "localhost:8080",
		OutputDir:  "/tmp/output",
		PSK:        make([]byte, 32),
		OnStart: func(peer, id, keyID, caseTag string, n int, sz int64) {
			gotPeer, gotID, files, total = peer, id, n, sz
		},
	})
	r.config.OnStart("host.example (100.1.2.3:9)", "abc", "", "", 1, 100)
	if gotPeer != "host.example (100.1.2.3:9)" || gotID != "abc" || files != 1 || total != 100 {
		t.Fatalf("OnStart %+v %s %d %d", gotPeer, gotID, files, total)
	}
}

func TestRestoreHave_UsesKeyPrefixedDir(t *testing.T) {
	base := t.TempDir()
	data := []byte("tenant-a-bytes")
	out := SessionOutputDir(base, "acme", "CASE1")
	if err := os.MkdirAll(out, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "big"), data, 0600); err != nil {
		t.Fatal(err)
	}
	// Shared <base>/<case> must not be treated as this tenant's dest.
	shared := SessionOutputDir(base, "", "CASE1")
	if err := os.MkdirAll(shared, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shared, "big"), []byte("other-tenant"), 0600); err != nil {
		t.Fatal(err)
	}

	m := manifest.NewManifest()
	m.Case = "CASE1"
	m.PieceSize = int64(len(data))
	m.BlockSize = int64(len(data))
	m.AddFile(manifest.FileMeta{Path: "big", Size: int64(len(data)), Mode: 0644, ModTime: time.Now()})
	st, err := state.NewStore(out, state.ResumeKey(m), m.TotalPieces, m.PieceSize)
	if err != nil {
		t.Fatal(err)
	}
	cache := state.NewBitfield(m.TotalPieces)
	cache.Set(0)
	if err := st.Save(cache, state.Sidecar{
		ManifestID: st.ID(), PieceSize: m.PieceSize, PieceCount: m.TotalPieces,
		DirtyFromPiece: 1,
	}); err != nil {
		t.Fatal(err)
	}

	r := NewReceiver(Config{OutputDir: base})
	have, _, err := r.restoreHave(st, m, make([][32]byte, m.TotalPieces), out)
	if err != nil {
		t.Fatal(err)
	}
	if have == nil || !have.Has(0) {
		t.Fatal("resume must keep have-bits from the key-prefixed dest, not <output>/<case>")
	}
}

func TestFinalizeTransferV2_UsesKeyPrefixedDir(t *testing.T) {
	base := t.TempDir()
	out := SessionOutputDir(base, "acme", "CASE1")
	if err := os.MkdirAll(out, 0755); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(out, "f.txt")
	if err := os.WriteFile(dest, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	canaryDir := SessionOutputDir(base, "", "CASE1")
	if err := os.MkdirAll(canaryDir, 0755); err != nil {
		t.Fatal(err)
	}
	canary := filepath.Join(canaryDir, "f.txt")
	if err := os.WriteFile(canary, []byte("canary"), 0600); err != nil {
		t.Fatal(err)
	}

	m := manifest.NewManifest()
	m.Case = "CASE1"
	m.PieceSize = 4
	m.BlockSize = 4
	m.AddFile(manifest.FileMeta{Path: "f.txt", Size: 2, Mode: 0644, ModTime: time.Now()})
	have := state.NewBitfield(m.TotalPieces)
	for i := 0; i < m.TotalPieces; i++ {
		have.Set(uint32(i))
	}
	r := NewReceiver(Config{OutputDir: base})
	if err := r.finalizeTransferV2(m, have, out); err != nil {
		t.Fatal(err)
	}
	canaryInfo, err := os.Stat(canary)
	if err != nil {
		t.Fatal(err)
	}
	if canaryInfo.Mode().Perm() != 0600 {
		t.Fatalf("finalize must not chmod the unprefixed canary, mode=%o", canaryInfo.Mode().Perm())
	}
	destInfo, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if destInfo.Mode().Perm() != 0644 && destInfo.Mode().Perm() != 0755&0644 {
		// safeFileMode(0644) is 0644
		if destInfo.Mode().Perm()&0777 != 0644 {
			t.Fatalf("key-prefixed dest mode=%o, want 0644", destInfo.Mode().Perm())
		}
	}
}

func TestSameTenant_RejectsForeignKey(t *testing.T) {
	dir := t.TempDir()
	acmePSK := []byte("0123456789abcdef")
	globexPSK := []byte("globex-psk-16byt!")
	if err := os.WriteFile(filepath.Join(dir, "acme.key"), acmePSK, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "globex.key"), globexPSK, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := transport.LoadKeyStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := NewReceiver(Config{OutputDir: t.TempDir(), KeyStore: store})
	sess := &v2Session{authID: "acme"}
	if err := r.sameTenant(sess, sniFramer{sni: "acme"}); err != nil {
		t.Fatalf("same key: %v", err)
	}
	if err := r.sameTenant(sess, sniFramer{sni: "globex"}); err == nil {
		t.Fatal("foreign key join must be rejected")
	}
}

type sniFramer struct{ sni string }

func (f sniFramer) WriteMessage([]byte) error                   { return nil }
func (f sniFramer) ReadMessageWithLimit(uint32) ([]byte, error) { return nil, errors.New("unused") }
func (f sniFramer) Close() error                                { return nil }
func (f sniFramer) SetReadDeadline(time.Time) error             { return nil }
func (f sniFramer) SetWriteDeadline(time.Time) error            { return nil }
func (f sniFramer) RemoteAddr() net.Addr                        { return nil }
func (f sniFramer) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{ServerName: f.sni}
}

func TestChunkWriterRejectsParentSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	outside := filepath.Join(tmpDir, "outside")
	if err := os.MkdirAll(outside, 0755); err != nil {
		t.Fatal(err)
	}
	outputDir := filepath.Join(tmpDir, "output")
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(outputDir, "nested")); err != nil {
		t.Fatal(err)
	}

	m := &manifest.Manifest{
		ID:      "test-manifest",
		Created: time.Now(),
		Files: []manifest.FileMeta{{
			Path: "nested/escaped.txt",
			Size: 4,
			Mode: 0644,
			Chunks: []manifest.ChunkMeta{
				{Index: 0, Offset: 0, Size: 4, Hash: "hash1"},
			},
		}},
	}
	writer := NewChunkWriter(outputDir, m)
	defer writer.Finalize()
	err := writer.WriteChunk(0, 0, []byte("data"))
	if err == nil {
		t.Fatal("parent symlink leaving output dir must be rejected")
	}
	if _, err := os.Stat(filepath.Join(outside, "escaped.txt")); err == nil {
		t.Fatal("must not create a file outside the output directory")
	}
}

func TestSessionOutputDir(t *testing.T) {
	if got := SessionOutputDir("/data/incoming", "", ""); got != "/data/incoming" {
		t.Fatalf("empty: %s", got)
	}
	if got := SessionOutputDir("/data/incoming", "", "2026-001"); got != "/data/incoming/2026-001" {
		t.Fatalf("case: %s", got)
	}
	if got := SessionOutputDir("/data/incoming", "acme", "2026-001"); got != "/data/incoming/acme/2026-001" {
		t.Fatalf("key+case: %s", got)
	}
	if got := SessionOutputDir("/data/incoming", "globex", "acme"); got != "/data/incoming/globex/acme" {
		t.Fatalf("case cannot escape key: %s", got)
	}
	if got := SessionOutputDir("/data/incoming", "acme.prod", "c"); got != "/data/incoming/acme.prod/c" {
		t.Fatalf("key id dots must not collapse: %s", got)
	}
	if SessionOutputDir("/data/incoming", "acme.prod", "") == SessionOutputDir("/data/incoming", "acme_prod", "") {
		t.Fatal("acme.prod and acme_prod must not share a dest dir")
	}
	if got := SessionOutputDir("/data/incoming", "", "../etc"); !strings.HasSuffix(got, "/___etc") {
		t.Fatalf("traversal sanitized: %s", got)
	}
}

func TestConfigMaxConns(t *testing.T) {
	if got := (Config{}).maxConns(); got != defaultMaxConcurrentConnections {
		t.Fatalf("default maxConns=%d", got)
	}
	if got := (Config{MaxConnections: 64}).maxConns(); got != 64 {
		t.Fatalf("set maxConns=%d", got)
	}
	if got := (Config{MaxConnections: 9999}).maxConns(); got != maxMaxConcurrentConnections {
		t.Fatalf("clamped maxConns=%d", got)
	}
}
