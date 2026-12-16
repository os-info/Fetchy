package protocol

// MessageType identifies the type of protocol message
type MessageType uint8

const (
	MsgHandshakeRequest  MessageType = 1
	MsgHandshakeResponse MessageType = 2
	MsgManifest          MessageType = 3
	MsgResumeState       MessageType = 4
	MsgChunkRequest      MessageType = 5
	MsgChunkData         MessageType = 6
	MsgChunkAck          MessageType = 7
	MsgError             MessageType = 8
	MsgTransferComplete  MessageType = 9
)

// CompressionType represents a compression algorithm for negotiation
type CompressionType uint8

const (
	// CompressionNone indicates no compression
	CompressionNone CompressionType = 0
	// CompressionGzip indicates gzip compression
	CompressionGzip CompressionType = 1
	// CompressionLZ4 is per-block LZ4 on the v2 data plane (FramePieceLZ4).
	CompressionLZ4 CompressionType = 2
)

// DataFeatures are the optional v2 data frames a handshake can turn on.
// The sender asks only for what its flags enable; the receiver answers
// with what it accepts. Receivers that predate these fields leave them out
// of the response, so the sender falls back to plain FramePiece frames.
// The zero value adds nothing to the handshake JSON.
type DataFeatures struct {
	LZ4        bool // FramePieceLZ4: per-block LZ4, rides on Supported/SelectedCompression
	ZeroBlocks bool // FrameZero: a block of zero bytes sent as a header only
}

// HandshakeRequest is sent by sender to initiate transfer
type HandshakeRequest struct {
	ProtocolVersion      uint8             `json:"protocol_version"`
	ClientID             string            `json:"client_id"`
	ClientNonce          string            `json:"client_nonce,omitempty"` // 32-byte hex; wire compatibility, length-checked only
	SupportedCompression []CompressionType `json:"supported_compression,omitempty"`
	PreferredCompression CompressionType   `json:"preferred_compression,omitempty"`
	PieceSize            uint32            `json:"piece_size,omitempty"`
	BlockSize            uint32            `json:"block_size,omitempty"`
	MaxConnections       uint8             `json:"max_connections,omitempty"`
	Op                   string            `json:"op,omitempty"`   // ""/"send" or "get"
	Path                 string            `json:"path,omitempty"` // depot path; empty get = list
	ZeroBlocks           bool              `json:"zero_blocks,omitempty"`
	Features             []string          `json:"features,omitempty"` // optional protocol features offered (older receivers ignore it)
}

// HandshakeResponse is sent by receiver
type HandshakeResponse struct {
	ProtocolVersion      uint8             `json:"protocol_version"`
	Accepted             bool              `json:"accepted"`
	Reason               string            `json:"reason,omitempty"`
	SessionID            string            `json:"session_id"`
	ServerNonce          string            `json:"server_nonce,omitempty"` // 32-byte hex; wire compatibility, length-checked only
	SupportedCompression []CompressionType `json:"supported_compression,omitempty"`
	SelectedCompression  CompressionType   `json:"selected_compression,omitempty"`
	PieceSize            uint32            `json:"piece_size,omitempty"`
	BlockSize            uint32            `json:"block_size,omitempty"`
	MaxConnections       uint8             `json:"max_connections,omitempty"`
	Listing              []DepotEntry      `json:"listing,omitempty"`
	ZeroBlocks           bool              `json:"zero_blocks,omitempty"`
	Features             []string          `json:"features,omitempty"` // features both sides support (absent from older receivers)
}

// DepotEntry is one locker path in a get --list response.
type DepotEntry struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	Dir  bool   `json:"dir,omitempty"`
}

// ResumeState tells sender which chunks receiver already has
type ResumeState struct {
	ManifestID     string    `json:"manifest_id"`
	ReceivedChunks []ChunkID `json:"received_chunks"` // list of received chunk identifiers
}

// ChunkID uniquely identifies a chunk within a transfer
type ChunkID struct {
	FileIndex  int `json:"file_index"`
	ChunkIndex int `json:"chunk_index"`
}

// ChunkRequest requests a specific chunk (optional, for pull mode)
type ChunkRequest struct {
	FileIndex  int `json:"file_index"`
	ChunkIndex int `json:"chunk_index"`
}

// ChunkData contains the actual chunk payload
type ChunkData struct {
	FileIndex   int             `json:"file_index"`
	ChunkIndex  int             `json:"chunk_index"`
	Data        []byte          `json:"data"`
	Hash        string          `json:"hash"`        // SHA256 for verification
	Compression CompressionType `json:"compression"` // Compression used for this chunk
}

// ChunkAck acknowledges receipt of chunk(s)
type ChunkAck struct {
	FileIndex  int    `json:"file_index"`
	ChunkIndex int    `json:"chunk_index"`
	Success    bool   `json:"success"`
	Error      string `json:"error,omitempty"`
}

// TransferComplete signals end of transfer
type TransferComplete struct {
	Success     bool  `json:"success"`
	TotalBytes  int64 `json:"total_bytes"`
	TotalChunks int   `json:"total_chunks"`
	Duration    int64 `json:"duration_ms"`
}

// Message is the envelope for all protocol messages
type Message struct {
	Type    MessageType `json:"type"`
	Payload interface{} `json:"payload"`
}
