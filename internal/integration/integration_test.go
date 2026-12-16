//go:build integration

// Package integration provides end-to-end integration tests for Fetchy.
package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/sender"
	"github.com/os-info/Fetchy/internal/state"
	"github.com/os-info/Fetchy/internal/transport"
	"github.com/os-info/Fetchy/internal/verify"
)

const (
	// testPieceSize is the handshake-minimum piece size (256 KiB).
	testPieceSize = 256 * 1024
	// testBlockSize is a small v2 block size for faster tests (16 KiB).
	testBlockSize = 16 * 1024
	// testTimeout is the default timeout for test operations
	testTimeout = 60 * time.Second
	// testPSKSize is the size of the pre-shared key for tests
	testPSKSize = 32
)

// testPSK is a deterministic PSK for tests (32 bytes)
var testPSK = []byte("integration-test-psk-32-bytes!!")

// TestEndToEndSmallFile tests transferring a small file (< 1 chunk)
func TestEndToEndSmallFile(t *testing.T) {
	t.Parallel()

	// Create temp directories
	senderDir := t.TempDir()
	receiverDir := t.TempDir()

	// Create a small test file (1KB)
	testFileName := "small.txt"
	testFileSize := int64(1024)
	testFilePath := createTestFile(t, senderDir, testFileName, testFileSize)

	// Build manifest for the file
	m := buildManifestForFile(t, testFilePath, testFileName, testPieceSize)

	// Perform transfer
	performTransfer(t, senderDir, receiverDir, m, testFileName)

	// Verify received file
	receivedPath := filepath.Join(receiverDir, testFileName)
	compareFiles(t, testFilePath, receivedPath)
}

// TestEndToEndLargeFile tests transferring a file spanning multiple chunks
func TestEndToEndLargeFile(t *testing.T) {
	t.Parallel()

	senderDir := t.TempDir()
	receiverDir := t.TempDir()

	// Create a file of 1 MiB (4 pieces at 256 KiB each)
	testFileName := "large.bin"
	testFileSize := int64(1024 * 1024)
	testFilePath := createTestFile(t, senderDir, testFileName, testFileSize)

	// Build manifest
	m := buildManifestForFile(t, testFilePath, testFileName, testPieceSize)

	// Verify we have the expected number of pieces
	if len(m.Files) != 1 {
		t.Fatalf("expected 1 file in manifest, got %d", len(m.Files))
	}
	expectedPieces := 4
	if m.Files[0].PieceCount != expectedPieces {
		t.Fatalf("expected %d pieces, got %d", expectedPieces, m.Files[0].PieceCount)
	}
	if len(m.Files[0].Chunks) != 0 {
		t.Fatalf("v2 wire manifest must not carry Chunks, got %d", len(m.Files[0].Chunks))
	}

	// Perform transfer
	performTransfer(t, senderDir, receiverDir, m, testFileName)

	// Verify received file
	receivedPath := filepath.Join(receiverDir, testFileName)
	compareFiles(t, testFilePath, receivedPath)
}

// TestEndToEndDirectory tests transferring a directory with nested structure
func TestEndToEndDirectory(t *testing.T) {
	t.Parallel()

	senderDir := t.TempDir()
	receiverDir := t.TempDir()

	// Create directory structure
	testDirPath := createTestDirectory(t, senderDir)

	// Build manifest for directory
	m := buildManifestForDirectory(t, testDirPath, testPieceSize)

	// Perform transfer
	performTransferDirectory(t, testDirPath, receiverDir, m)

	// Verify received directory structure
	compareDirectories(t, testDirPath, receiverDir)
}

// TestEndToEndResume tests resuming an interrupted v2 transfer (resume journal kept).
func TestEndToEndResume(t *testing.T) {
	t.Parallel()

	senderDir := t.TempDir()
	receiverDir := t.TempDir()

	testFileName := "resume.bin"
	testFileSize := int64(1024 * 1024) // 4 pieces at 256 KiB
	testFilePath := createTestFile(t, senderDir, testFileName, testFileSize)

	m := buildManifestForFile(t, testFilePath, testFileName, testPieceSize)

	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  receiverDir,
		PSK:        testPSK,
	})
	if err := recv.Listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(ctx) }()

	sendCtx, sendCancel := context.WithCancel(ctx)
	defer sendCancel()
	var cancelOnce sync.Once
	s := sender.NewSender(sender.Config{
		Address:     recv.Addr(),
		PSK:         testPSK,
		PieceSize:   testPieceSize,
		BlockSize:   testBlockSize,
		Connections: 1,
		SendWindow:  2 * testPieceSize, // in flight at the first have: the transfer stays incomplete
		OnHave: func(uint32) {
			cancelOnce.Do(sendCancel)
		},
	})
	if err := s.SendWithManifest(sendCtx, m, senderDir); !errors.Is(err, context.Canceled) {
		t.Fatalf("sender err = %v, want context.Canceled", err)
	}
	if recvErr := <-errCh; recvErr == nil {
		t.Fatal("receiver: expected incomplete error")
	}

	jPath := filepath.Join(receiverDir, ".fetchy-state", state.ResumeKey(m)+".journal")
	if info, err := os.Stat(jPath); err != nil || info.Size() <= 32 {
		t.Fatalf("expected resume journal with records at %s: %v", jPath, err)
	}

	recv2 := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  receiverDir,
		PSK:        testPSK,
	})
	if err := recv2.Listen(); err != nil {
		t.Fatalf("listen resume: %v", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), testTimeout)
	defer cancel2()
	errCh2 := make(chan error, 1)
	go func() { errCh2 <- recv2.AcceptOne(ctx2) }()

	s2 := sender.NewSender(sender.Config{
		Address:     recv2.Addr(),
		PSK:         testPSK,
		PieceSize:   testPieceSize,
		BlockSize:   testBlockSize,
		Connections: 1,
	})
	if err := s2.SendWithManifest(ctx2, m, senderDir); err != nil {
		t.Fatalf("resume send: %v", err)
	}
	if err := <-errCh2; err != nil {
		t.Fatalf("resume receive: %v", err)
	}

	compareFiles(t, testFilePath, filepath.Join(receiverDir, testFileName))
}

// TestEndToEndVerify tests the verify command after transfer
func TestEndToEndVerify(t *testing.T) {
	t.Parallel()

	senderDir := t.TempDir()
	receiverDir := t.TempDir()

	// Create and transfer a file
	testFileName := "verify-test.bin"
	testFileSize := int64(512 * 1024) // 2 pieces at 256 KiB
	testFilePath := createTestFile(t, senderDir, testFileName, testFileSize)

	// Build manifest
	m := buildManifestForFile(t, testFilePath, testFileName, testPieceSize)

	// Perform transfer
	performTransfer(t, senderDir, receiverDir, m, testFileName)

	// Verify with correct data (persisted piece hashes)
	verifier := verifierFromPersisted(t, receiverDir)
	results, err := verifier.Verify()
	if err != nil {
		t.Fatalf("verification failed: %v", err)
	}

	if results.FilesOK != 1 {
		t.Errorf("expected 1 file OK, got %d", results.FilesOK)
	}
	if results.FilesCorrupt != 0 {
		t.Errorf("expected 0 corrupt files, got %d", results.FilesCorrupt)
	}

	// Corrupt the file (change one byte)
	receivedPath := filepath.Join(receiverDir, testFileName)
	corruptFile(t, receivedPath)

	// Verify again - should report corruption
	results, err = verifier.Verify()
	if err != nil {
		t.Fatalf("verification failed: %v", err)
	}

	if results.FilesCorrupt != 1 {
		t.Errorf("expected 1 corrupt file after corruption, got %d", results.FilesCorrupt)
	}
}

// TestEndToEndMismatchedPSK tests that mismatched PSK fails
func TestEndToEndMismatchedPSK(t *testing.T) {
	t.Parallel()

	// Generate two different PSKs
	serverPSK := []byte("server-psk-at-least-16-bytes!!")
	clientPSK := []byte("client-psk-at-least-16-bytes!!")

	// Start receiver with PSK "A"
	listener, err := transport.NewServerListener("127.0.0.1:0", serverPSK)
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	serverAddr := listener.Addr().String()

	// Channel to capture server result
	serverDone := make(chan error, 1)
	go func() {
		_, err := listener.Accept()
		serverDone <- err
	}()

	// Try to connect with mismatched PSK - should fail
	_, err = transport.ConnectWithTimeout(serverAddr, clientPSK, 3*time.Second)
	if err == nil {
		t.Error("expected connection to fail with mismatched PSK")
	}

	// Server should also have failed
	select {
	case serverErr := <-serverDone:
		// Server should have failed with handshake error
		if serverErr == nil {
			t.Error("expected server to fail with mismatched PSK")
		}
	case <-time.After(5 * time.Second):
		t.Error("timeout waiting for server to fail")
	}
}

// TestEndToEndProgress tests that progress callbacks work
func TestEndToEndProgress(t *testing.T) {
	t.Parallel()

	senderDir := t.TempDir()
	receiverDir := t.TempDir()

	// Create a multi-piece file
	testFileName := "progress.bin"
	testFileSize := int64(768 * 1024) // 3 pieces at 256 KiB
	testFilePath := createTestFile(t, senderDir, testFileName, testFileSize)

	// Build manifest
	m := buildManifestForFile(t, testFilePath, testFileName, testPieceSize)

	// Track progress
	var progressCalls []int64
	var mu sync.Mutex

	onProgress := func(bytesReceived, totalBytes int64, currentFile string) {
		mu.Lock()
		progressCalls = append(progressCalls, bytesReceived)
		mu.Unlock()
	}

	// Perform transfer with progress tracking
	performTransferWithProgress(t, senderDir, receiverDir, m, testFileName, onProgress)

	// Verify progress was called
	mu.Lock()
	defer mu.Unlock()

	if len(progressCalls) == 0 {
		t.Error("expected progress callbacks, got none")
	}

	// Verify progress is monotonically increasing
	for i := 1; i < len(progressCalls); i++ {
		if progressCalls[i] < progressCalls[i-1] {
			t.Errorf("progress not monotonically increasing at index %d: %d < %d",
				i, progressCalls[i], progressCalls[i-1])
		}
	}

	// Verify final progress matches total
	if progressCalls[len(progressCalls)-1] != testFileSize {
		t.Errorf("final progress %d doesn't match total size %d",
			progressCalls[len(progressCalls)-1], testFileSize)
	}
}

// TestEndToEndEmptyFile tests transferring an empty file
func TestEndToEndEmptyFile(t *testing.T) {
	t.Parallel()

	senderDir := t.TempDir()
	receiverDir := t.TempDir()

	// Create an empty file
	testFileName := "empty.txt"
	testFilePath := filepath.Join(senderDir, testFileName)
	if err := os.WriteFile(testFilePath, []byte{}, 0644); err != nil {
		t.Fatalf("failed to create empty file: %v", err)
	}

	// Build manifest for empty file
	m := buildManifestForFile(t, testFilePath, testFileName, testPieceSize)

	if len(m.Files) != 1 {
		t.Fatalf("expected 1 file in manifest, got %d", len(m.Files))
	}
	if m.Files[0].PieceCount != 0 {
		t.Errorf("expected 0 pieces for empty file, got %d", m.Files[0].PieceCount)
	}
	if len(m.Files[0].Chunks) != 0 {
		t.Errorf("expected 0 chunks for empty file, got %d", len(m.Files[0].Chunks))
	}

	performTransfer(t, senderDir, receiverDir, m, testFileName)

	receivedPath := filepath.Join(receiverDir, testFileName)
	compareFiles(t, testFilePath, receivedPath)

	verifier := verify.NewVerifier(m, receiverDir)
	results, err := verifier.Verify()
	if err != nil {
		t.Fatalf("verification failed: %v", err)
	}

	if results.FilesOK != 1 {
		t.Errorf("expected 1 file OK, got %d", results.FilesOK)
	}
}

// TestEndToEndProtocolHandshake tests the protocol handshake
func TestEndToEndProtocolHandshake(t *testing.T) {
	t.Parallel()

	// Start server
	listener, err := transport.NewServerListener("127.0.0.1:0", testPSK)
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	serverAddr := listener.Addr().String()

	// Channel for results
	serverResult := make(chan struct {
		clientID  string
		sessionID string
		err       error
	}, 1)

	// Start server handshake
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverResult <- struct {
				clientID  string
				sessionID string
				err       error
			}{err: err}
			return
		}
		defer conn.Close()

		handshaker := protocol.NewHandshaker(conn)
		clientID, sessionID, err := handshaker.ServerHandshake()
		serverResult <- struct {
			clientID  string
			sessionID string
			err       error
		}{clientID, sessionID, err}
	}()

	// Client handshake
	clientConn, err := transport.Connect(serverAddr, testPSK)
	if err != nil {
		t.Fatalf("client connection failed: %v", err)
	}
	defer clientConn.Close()

	clientHandshaker := protocol.NewHandshaker(clientConn)
	clientID := "test-client-123"
	sessionID, _, _, _, err := clientHandshaker.ClientHandshake(clientID, 4<<20, 256<<10, 4)
	if err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}

	if sessionID == "" {
		t.Error("expected non-empty session ID")
	}

	// Check server result
	select {
	case result := <-serverResult:
		if result.err != nil {
			t.Fatalf("server handshake failed: %v", result.err)
		}
		if result.clientID != clientID {
			t.Errorf("client ID mismatch: expected %q, got %q", clientID, result.clientID)
		}
		if result.sessionID != sessionID {
			t.Errorf("session ID mismatch: expected %q, got %q", sessionID, result.sessionID)
		}
	case <-time.After(testTimeout):
		t.Fatal("timeout waiting for server handshake")
	}
}

// TestEndToEndMessageExchange tests sending and receiving protocol messages
func TestEndToEndMessageExchange(t *testing.T) {
	t.Parallel()

	listener, err := transport.NewServerListener("127.0.0.1:0", testPSK)
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	serverAddr := listener.Addr().String()

	var serverConn transport.Framer
	var wg sync.WaitGroup
	wg.Add(1)

	go func() {
		defer wg.Done()
		var err error
		serverConn, err = listener.Accept()
		if err != nil {
			t.Errorf("server accept failed: %v", err)
		}
	}()

	clientConn, err := transport.Connect(serverAddr, testPSK)
	if err != nil {
		t.Fatalf("client connection failed: %v", err)
	}
	defer clientConn.Close()

	wg.Wait()
	defer serverConn.Close()

	// Create sessions
	clientSession := protocol.NewSession("test-session", "test-client", clientConn)
	serverSession := protocol.NewSession("test-session", "test-server", serverConn)

	// Test sending ChunkData message
	testChunkData := &protocol.ChunkData{
		FileIndex:  0,
		ChunkIndex: 1,
		Data:       []byte("test chunk data content"),
		Hash:       "abc123",
	}

	// Send from client
	if err := clientSession.SendMessage(&protocol.Message{
		Type:    protocol.MsgChunkData,
		Payload: testChunkData,
	}); err != nil {
		t.Fatalf("failed to send chunk data: %v", err)
	}

	// Receive on server
	msg, err := serverSession.ReceiveMessage()
	if err != nil {
		t.Fatalf("failed to receive message: %v", err)
	}

	if msg.Type != protocol.MsgChunkData {
		t.Errorf("expected MsgChunkData, got %d", msg.Type)
	}

	receivedChunk, ok := msg.Payload.(*protocol.ChunkData)
	if !ok {
		t.Fatal("failed to cast payload to ChunkData")
	}

	if receivedChunk.FileIndex != testChunkData.FileIndex {
		t.Errorf("FileIndex mismatch: expected %d, got %d", testChunkData.FileIndex, receivedChunk.FileIndex)
	}
	if receivedChunk.ChunkIndex != testChunkData.ChunkIndex {
		t.Errorf("ChunkIndex mismatch: expected %d, got %d", testChunkData.ChunkIndex, receivedChunk.ChunkIndex)
	}
	if !bytes.Equal(receivedChunk.Data, testChunkData.Data) {
		t.Error("Data mismatch")
	}
}

// TestEndToEndConcurrentTransfers tests multiple concurrent transfers
func TestEndToEndConcurrentTransfers(t *testing.T) {
	t.Parallel()

	const numTransfers = 3
	var wg sync.WaitGroup
	errors := make(chan error, numTransfers)

	for i := 0; i < numTransfers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()

			senderDir := t.TempDir()
			receiverDir := t.TempDir()

			testFileName := fmt.Sprintf("concurrent-%d.bin", idx)
			testFileSize := int64((idx + 1) * 64 * 1024) // Varying sizes
			testFilePath := createTestFile(t, senderDir, testFileName, testFileSize)

			m := buildManifestForFile(t, testFilePath, testFileName, testPieceSize)

			performTransfer(t, senderDir, receiverDir, m, testFileName)

			receivedPath := filepath.Join(receiverDir, testFileName)
			if !filesEqual(testFilePath, receivedPath) {
				errors <- fmt.Errorf("transfer %d: files don't match", idx)
			}
		}(i)
	}

	wg.Wait()
	close(errors)

	for err := range errors {
		t.Error(err)
	}
}

// Helper functions

// createTestFile creates a test file with random content
func createTestFile(t *testing.T, dir, name string, size int64) string {
	t.Helper()

	filePath := filepath.Join(dir, name)

	// Create random content
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatalf("failed to generate random data: %v", err)
	}

	if err := os.WriteFile(filePath, data, 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	return filePath
}

// createTestDirectory creates a test directory structure:
//
//	testdir/
//	  file1.txt
//	  subdir/
//	    file2.txt
//	    file3.bin
//	  empty/
func createTestDirectory(t *testing.T, baseDir string) string {
	t.Helper()

	testDir := filepath.Join(baseDir, "testdir")

	// Create directories
	dirs := []string{
		testDir,
		filepath.Join(testDir, "subdir"),
		filepath.Join(testDir, "empty"),
	}

	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatalf("failed to create directory %s: %v", dir, err)
		}
	}

	// Create files
	files := []struct {
		path string
		size int64
	}{
		{filepath.Join(testDir, "file1.txt"), 1024},
		{filepath.Join(testDir, "subdir", "file2.txt"), 2048},
		{filepath.Join(testDir, "subdir", "file3.bin"), 4096},
	}

	for _, f := range files {
		data := make([]byte, f.size)
		if _, err := rand.Read(data); err != nil {
			t.Fatalf("failed to generate random data: %v", err)
		}
		if err := os.WriteFile(f.path, data, 0644); err != nil {
			t.Fatalf("failed to write file %s: %v", f.path, err)
		}
	}

	return testDir
}

// buildManifestForFile creates a v2 metadata-only manifest for a single file.
func buildManifestForFile(t *testing.T, filePath, relPath string, pieceSize int64) *manifest.Manifest {
	t.Helper()

	info, err := os.Stat(filePath)
	if err != nil {
		t.Fatalf("failed to stat file: %v", err)
	}
	if pieceSize <= 0 {
		pieceSize = testPieceSize
	}

	m := manifest.NewManifest()
	m.PieceSize = pieceSize
	m.BlockSize = testBlockSize
	m.AddFile(manifest.FileMeta{
		Path:       relPath,
		Size:       info.Size(),
		Mode:       uint32(info.Mode()),
		ModTime:    info.ModTime(),
		IsDir:      false,
		PieceCount: manifest.PieceCountFor(info.Size(), pieceSize),
	})
	return m
}

// buildManifestForDirectory creates a v2 metadata-only manifest for a directory.
func buildManifestForDirectory(t *testing.T, dirPath string, pieceSize int64) *manifest.Manifest {
	t.Helper()

	if pieceSize <= 0 {
		pieceSize = testPieceSize
	}
	m := manifest.NewManifest()
	m.PieceSize = pieceSize
	m.BlockSize = testBlockSize

	err := filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		relPath, err := filepath.Rel(dirPath, path)
		if err != nil {
			return err
		}

		// Skip root
		if relPath == "." {
			return nil
		}

		fileMeta := manifest.FileMeta{
			Path:    relPath,
			Size:    info.Size(),
			Mode:    uint32(info.Mode()),
			ModTime: info.ModTime(),
			IsDir:   info.IsDir(),
		}
		if !info.IsDir() {
			fileMeta.PieceCount = manifest.PieceCountFor(info.Size(), pieceSize)
		}
		m.AddFile(fileMeta)
		return nil
	})

	if err != nil {
		t.Fatalf("failed to walk directory: %v", err)
	}

	return m
}

// performTransfer performs a simulated transfer of a single file
func performTransfer(t *testing.T, senderDir, receiverDir string, m *manifest.Manifest, fileName string) {
	t.Helper()
	performTransferWithProgress(t, senderDir, receiverDir, m, fileName, nil)
}

// performTransferWithProgress performs a real v2 Send + ReceiveOne with optional progress.
func performTransferWithProgress(t *testing.T, senderDir, receiverDir string, m *manifest.Manifest, fileName string, onProgress func(bytesReceived, totalBytes int64, currentFile string)) {
	t.Helper()

	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  receiverDir,
		PSK:        testPSK,
		OnProgress: onProgress,
	})
	if err := recv.Listen(); err != nil {
		t.Fatalf("failed to listen: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(ctx) }()

	pieceSize := m.PieceSize
	if pieceSize <= 0 {
		pieceSize = testPieceSize
	}
	blockSize := m.BlockSize
	if blockSize <= 0 {
		blockSize = testBlockSize
	}
	s := sender.NewSender(sender.Config{
		Address:     recv.Addr(),
		PSK:         testPSK,
		PieceSize:   pieceSize,
		BlockSize:   blockSize,
		Connections: 1,
	})
	if err := s.SendWithManifest(ctx, m, senderDir); err != nil {
		t.Fatalf("sender.SendWithManifest failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("receiver error: %v", err)
	}
	_ = fileName
}

// performTransferDirectory performs a real v2 directory transfer.
func performTransferDirectory(t *testing.T, sourceDir, receiverDir string, m *manifest.Manifest) {
	t.Helper()

	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  receiverDir,
		PSK:        testPSK,
	})
	if err := recv.Listen(); err != nil {
		t.Fatalf("failed to listen: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(ctx) }()

	pieceSize := m.PieceSize
	if pieceSize <= 0 {
		pieceSize = testPieceSize
	}
	blockSize := m.BlockSize
	if blockSize <= 0 {
		blockSize = testBlockSize
	}
	s := sender.NewSender(sender.Config{
		Address:     recv.Addr(),
		PSK:         testPSK,
		PieceSize:   pieceSize,
		BlockSize:   blockSize,
		Connections: 1,
	})
	if err := s.SendWithManifest(ctx, m, sourceDir); err != nil {
		t.Fatalf("sender.SendWithManifest failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("receiver error: %v", err)
	}
}

// compareFiles verifies two files are identical
func compareFiles(t *testing.T, path1, path2 string) {
	t.Helper()

	if !filesEqual(path1, path2) {
		t.Errorf("files don't match: %s vs %s", path1, path2)
	}
}

// filesEqual checks if two files have the same content
func filesEqual(path1, path2 string) bool {
	hash1, err := hashFile(path1)
	if err != nil {
		return false
	}

	hash2, err := hashFile(path2)
	if err != nil {
		return false
	}

	return hash1 == hash2
}

// compareDirectories verifies two directories have identical structure and content
func compareDirectories(t *testing.T, dir1, dir2 string) {
	t.Helper()

	// Walk dir1 and check each file/dir exists in dir2
	err := filepath.Walk(dir1, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		relPath, err := filepath.Rel(dir1, path)
		if err != nil {
			return err
		}

		if relPath == "." {
			return nil
		}

		// Check corresponding path in dir2
		path2 := filepath.Join(dir2, relPath)
		info2, err := os.Stat(path2)
		if os.IsNotExist(err) {
			t.Errorf("missing in destination: %s", relPath)
			return nil
		}
		if err != nil {
			return err
		}

		// Check type matches
		if info.IsDir() != info2.IsDir() {
			t.Errorf("type mismatch for %s: src isDir=%v, dst isDir=%v", relPath, info.IsDir(), info2.IsDir())
			return nil
		}

		// For files, check content
		if !info.IsDir() {
			if !filesEqual(path, path2) {
				t.Errorf("content mismatch for %s", relPath)
			}
		}

		return nil
	})

	if err != nil {
		t.Fatalf("failed to compare directories: %v", err)
	}
}

// hashFile computes the SHA256 hash of a file
func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

// corruptFile modifies a byte in the file to simulate corruption
func corruptFile(t *testing.T, path string) {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read file: %v", err)
	}

	if len(data) == 0 {
		t.Fatal("cannot corrupt empty file")
	}

	// Flip a bit in the middle
	idx := len(data) / 2
	data[idx] ^= 0xFF

	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatalf("failed to write corrupted file: %v", err)
	}
}

// waitForPort waits for a port to be available
func waitForPort(address string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}

	return fmt.Errorf("timeout waiting for port %s", address)
}

// TestEndToEndManifestSerialization tests manifest JSON serialization
func TestEndToEndManifestSerialization(t *testing.T) {
	t.Parallel()

	senderDir := t.TempDir()

	// Create a test file
	testFileName := "serialize.bin"
	testFileSize := int64(128 * 1024)
	testFilePath := createTestFile(t, senderDir, testFileName, testFileSize)

	// Build manifest
	m := buildManifestForFile(t, testFilePath, testFileName, testPieceSize)

	// Serialize
	data, err := m.ToJSON()
	if err != nil {
		t.Fatalf("failed to serialize manifest: %v", err)
	}

	// Deserialize
	m2, err := manifest.FromJSON(data)
	if err != nil {
		t.Fatalf("failed to deserialize manifest: %v", err)
	}

	// Verify
	if m2.ID != m.ID {
		t.Errorf("ID mismatch: expected %s, got %s", m.ID, m2.ID)
	}
	if m2.TotalSize != m.TotalSize {
		t.Errorf("TotalSize mismatch: expected %d, got %d", m.TotalSize, m2.TotalSize)
	}
	if m2.PieceSize != m.PieceSize {
		t.Errorf("PieceSize mismatch: expected %d, got %d", m.PieceSize, m2.PieceSize)
	}
	if m2.TotalPieces != m.TotalPieces {
		t.Errorf("TotalPieces mismatch: expected %d, got %d", m.TotalPieces, m2.TotalPieces)
	}
	if len(m2.Files) != len(m.Files) {
		t.Errorf("Files count mismatch: expected %d, got %d", len(m.Files), len(m2.Files))
	}
	if len(m2.Files[0].Chunks) != 0 {
		t.Errorf("v2 manifest should not carry Chunks, got %d", len(m2.Files[0].Chunks))
	}
	if m2.Files[0].PieceCount != m.Files[0].PieceCount {
		t.Errorf("PieceCount mismatch: expected %d, got %d", m.Files[0].PieceCount, m2.Files[0].PieceCount)
	}
}

// TestEndToEndStatePersistence tests transfer state persistence
func TestEndToEndStatePersistence(t *testing.T) {
	t.Parallel()

	senderDir := t.TempDir()
	receiverDir := t.TempDir()

	// Create a test file
	testFileName := "state.bin"
	testFileSize := int64(1024 * 1024) // 4 pieces
	testFilePath := createTestFile(t, senderDir, testFileName, testFileSize)

	// Build manifest
	m := buildManifestForFile(t, testFilePath, testFileName, testPieceSize)

	store, err := state.NewStore(receiverDir, m.ID, m.TotalPieces, m.PieceSize)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	bf := state.NewBitfield(m.TotalPieces)
	bf.Set(0)
	bf.Set(1)
	sc := state.Sidecar{
		ManifestID:     m.ID,
		PieceSize:      m.PieceSize,
		PieceCount:     m.TotalPieces,
		DirtyFromPiece: 2,
	}
	if err := store.Save(bf, sc); err != nil {
		t.Fatalf("failed to save store: %v", err)
	}

	loaded, sc2, err := store.Load()
	if err != nil {
		t.Fatalf("failed to load store: %v", err)
	}
	if sc2.ManifestID != m.ID {
		t.Errorf("ManifestID mismatch: expected %s, got %s", m.ID, sc2.ManifestID)
	}
	if !loaded.Has(0) || !loaded.Has(1) {
		t.Errorf("expected pieces 0 and 1 set")
	}
	if loaded.Has(2) || loaded.Has(3) {
		t.Errorf("expected pieces 2 and 3 clear")
	}
	if loaded.Count() != 2 {
		t.Errorf("expected 2 have-bits, got %d", loaded.Count())
	}
}

// TestEndToEndFullTransfer tests a complete sender→receiver transfer over TLS
func TestEndToEndFullTransfer(t *testing.T) {
	t.Parallel()

	senderDir := t.TempDir()
	receiverDir := t.TempDir()

	// Create test file (3 pieces at 256 KiB)
	testFileName := "e2e-transfer.bin"
	testFileSize := int64(768 * 1024)
	createTestFile(t, senderDir, testFileName, testFileSize)

	psk := []byte("e2e-test-psk-at-least-32-bytes!!")

	// Set up receiver with Listen/AcceptOne pattern
	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  receiverDir,
		PSK:        psk,
	})

	if err := recv.Listen(); err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	serverAddr := recv.Addr()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	recvErr := make(chan error, 1)
	go func() {
		recvErr <- recv.AcceptOne(ctx)
	}()

	// Send
	sendConfig := sender.Config{
		PieceSize:   testPieceSize,
		BlockSize:   testBlockSize,
		Connections: 1,
		Address:     serverAddr,
		PSK:         psk,
	}
	s := sender.NewSender(sendConfig)

	filePath := filepath.Join(senderDir, testFileName)
	_, err := s.Send(ctx, filePath)
	if err != nil {
		t.Fatalf("sender.Send failed: %v", err)
	}

	// Wait for receiver
	select {
	case err := <-recvErr:
		if err != nil {
			t.Fatalf("receiver error: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("timeout waiting for receiver")
	}

	// Verify received file matches
	receivedPath := filepath.Join(receiverDir, testFileName)
	compareFiles(t, filePath, receivedPath)
}

// TestEndToEndFullTransferDirectory tests a complete sender→receiver directory transfer over TLS
func TestEndToEndFullTransferDirectory(t *testing.T) {
	t.Parallel()

	senderDir := t.TempDir()
	receiverDir := t.TempDir()

	// Create test directory structure
	testDir := createTestDirectory(t, senderDir)

	psk := []byte("e2e-dir-psk-at-least-32-bytes!!")

	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  receiverDir,
		PSK:        psk,
	})

	if err := recv.Listen(); err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	serverAddr := recv.Addr()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	recvErr := make(chan error, 1)
	go func() {
		recvErr <- recv.AcceptOne(ctx)
	}()

	sendConfig := sender.Config{
		PieceSize:   testPieceSize,
		BlockSize:   testBlockSize,
		Connections: 1,
		Address:     serverAddr,
		PSK:         psk,
	}
	s := sender.NewSender(sendConfig)

	_, err := s.Send(ctx, testDir)
	if err != nil {
		t.Fatalf("sender.Send failed: %v", err)
	}

	select {
	case err := <-recvErr:
		if err != nil {
			t.Fatalf("receiver error: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("timeout waiting for receiver")
	}

	// Verify received directory matches
	compareDirectories(t, testDir, receiverDir)
}
