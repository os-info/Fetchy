package sender

import (
	"context"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/chunk"
)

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
				Address: "localhost:8080",
				PSK:     validPSK,
			},
			wantErr: nil,
		},
		{
			name: "empty address",
			config: Config{
				Address: "",
				PSK:     validPSK,
			},
			wantErr: ErrEmptyAddress,
		},
		{
			name: "empty PSK",
			config: Config{
				Address: "localhost:8080",
				PSK:     nil,
			},
			wantErr: ErrEmptyPSK,
		},
		{
			name: "PSK too short",
			config: Config{
				Address: "localhost:8080",
				PSK:     shortPSK,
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

func TestNewSender(t *testing.T) {
	psk := make([]byte, 32)

	tests := []struct {
		name          string
		config        Config
		wantChunkSize int64
	}{
		{
			name: "default chunk size",
			config: Config{
				Address:   "localhost:8080",
				PSK:       psk,
				ChunkSize: 0,
			},
			wantChunkSize: chunk.DefaultChunkSize,
		},
		{
			name: "custom chunk size",
			config: Config{
				Address:   "localhost:8080",
				PSK:       psk,
				ChunkSize: 1024 * 1024, // 1MB
			},
			wantChunkSize: 1024 * 1024,
		},
		{
			name: "negative chunk size uses default",
			config: Config{
				Address:   "localhost:8080",
				PSK:       psk,
				ChunkSize: -100,
			},
			wantChunkSize: chunk.DefaultChunkSize,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewSender(tt.config)
			if s.config.ChunkSize != tt.wantChunkSize {
				t.Errorf("NewSender() chunk size = %d, want %d", s.config.ChunkSize, tt.wantChunkSize)
			}
		})
	}
}

func TestNewSender_DefaultKeepalive(t *testing.T) {
	s := NewSender(Config{})
	if s.config.Keepalive != DefaultKeepalive {
		t.Fatalf("Keepalive = %v, want %v", s.config.Keepalive, DefaultKeepalive)
	}
	explicit := NewSender(Config{Keepalive: 50 * time.Millisecond})
	if explicit.config.Keepalive != 50*time.Millisecond {
		t.Fatalf("explicit Keepalive = %v, want 50ms", explicit.config.Keepalive)
	}
}

func TestSenderSendValidation(t *testing.T) {
	psk := make([]byte, 32)

	tests := []struct {
		name    string
		config  Config
		path    string
		wantErr bool
	}{
		{
			name: "invalid config - empty address",
			config: Config{
				Address: "",
				PSK:     psk,
			},
			path:    "/tmp/test",
			wantErr: true,
		},
		{
			name: "path does not exist",
			config: Config{
				Address: "localhost:8080",
				PSK:     psk,
			},
			path:    "/nonexistent/path/that/should/not/exist",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewSender(tt.config)
			_, err := s.Send(nil, tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("Sender.Send() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestSenderProgressCallback(t *testing.T) {
	var progressCalled bool
	var lastBytes int64
	var lastTotal int64
	var lastFile string

	callback := func(bytesSent, totalBytes int64, currentFile string) {
		progressCalled = true
		lastBytes = bytesSent
		lastTotal = totalBytes
		lastFile = currentFile
	}

	psk := make([]byte, 32)
	config := Config{
		Address:    "localhost:8080",
		PSK:        psk,
		OnProgress: callback,
	}

	s := NewSender(config)

	// Verify callback is set
	if s.config.OnProgress == nil {
		t.Error("Expected OnProgress callback to be set")
	}

	// Call the callback directly to verify it works
	s.config.OnProgress(100, 1000, "test.txt")

	if !progressCalled {
		t.Error("Expected progress callback to be called")
	}
	if lastBytes != 100 {
		t.Errorf("Expected lastBytes=100, got %d", lastBytes)
	}
	if lastTotal != 1000 {
		t.Errorf("Expected lastTotal=1000, got %d", lastTotal)
	}
	if lastFile != "test.txt" {
		t.Errorf("Expected lastFile='test.txt', got %s", lastFile)
	}
}

func TestRetryAfterPathLoss_ReconnectsWithoutReroute(t *testing.T) {
	s := NewSender(Config{Address: "x", PSK: make([]byte, 32)})
	s.manifestSent = true
	ctx := context.Background()
	if !s.retryAfterPathLoss(ctx, ErrPathFailed) {
		t.Fatal("first path loss should retry")
	}
	if s.manifestSent {
		t.Fatal("reconnect must resend handshake+manifest")
	}
	if s.pathRetries != 1 {
		t.Fatalf("pathRetries=%d", s.pathRetries)
	}
	if s.retryAfterPathLoss(ctx, context.Canceled) {
		t.Fatal("non-path errors must not retry")
	}
}

func TestRetryAfterPathLoss_StopsAfterMax(t *testing.T) {
	s := NewSender(Config{Address: "x", PSK: make([]byte, 32)})
	ctx := context.Background()
	s.pathRetries = maxPathRetries
	if s.retryAfterPathLoss(ctx, ErrPathFailed) {
		t.Fatal("must stop after maxPathRetries")
	}
}
