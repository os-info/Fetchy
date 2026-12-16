package protocol

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net"
	"sort"
	"testing"
	"time"
)

// memFramer is one end of an in-memory framed pipe. It records every
// message it writes so tests can check the exact bytes on the wire.
type memFramer struct {
	in, out chan []byte
	sent    [][]byte
}

func memPipe() (*memFramer, *memFramer) {
	a, b := make(chan []byte, 8), make(chan []byte, 8)
	return &memFramer{in: a, out: b}, &memFramer{in: b, out: a}
}

func (m *memFramer) WriteMessage(p []byte) error {
	c := append([]byte(nil), p...)
	m.sent = append(m.sent, c)
	m.out <- c
	return nil
}
func (m *memFramer) ReadMessageWithLimit(uint32) ([]byte, error) { return <-m.in, nil }
func (m *memFramer) Close() error                                { return nil }
func (m *memFramer) SetReadDeadline(time.Time) error             { return nil }
func (m *memFramer) SetWriteDeadline(time.Time) error            { return nil }
func (m *memFramer) RemoteAddr() net.Addr                        { return &net.TCPAddr{} }

func payloadKeys(t *testing.T, msg []byte) []string {
	t.Helper()
	var raw struct {
		Payload map[string]json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(msg, &raw); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range raw.Payload {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func handshakePair(t *testing.T, want DataFeatures) (client, server *Handshaker, cf, sf *memFramer) {
	t.Helper()
	cf, sf = memPipe()
	client, server = NewHandshaker(cf), NewHandshaker(sf)
	// Isolate the data-frame fields from the final-verify feature list
	// which a default Handshaker offers.
	client.SetFeatures(nil)
	server.SetFeatures(nil)
	client.RequestFeatures(want)
	errc := make(chan error, 1)
	go func() { _, _, err := server.ServerHandshake(); errc <- err }()
	if _, _, _, _, err := client.ClientHandshake("c", 4<<20, 256<<10, 4); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	return client, server, cf, sf
}

// With no feature asked for, request and response carry exactly the keys
// they carried before data features existed, so old peers see no change.
func TestHandshakeDefaultUnchanged(t *testing.T) {
	client, server, cf, sf := handshakePair(t, DataFeatures{})
	if got, want := payloadKeys(t, cf.sent[0]), []string{"block_size", "client_id", "client_nonce", "max_connections", "piece_size", "protocol_version"}; !equalStrings(got, want) {
		t.Fatalf("request keys = %v, want %v", got, want)
	}
	if got, want := payloadKeys(t, sf.sent[0]), []string{"accepted", "block_size", "max_connections", "piece_size", "protocol_version", "server_nonce", "session_id"}; !equalStrings(got, want) {
		t.Fatalf("response keys = %v, want %v", got, want)
	}
	if client.Features() != (DataFeatures{}) || server.Features() != (DataFeatures{}) {
		t.Fatalf("features on: client %+v server %+v", client.Features(), server.Features())
	}
}

func TestHandshakeFeaturesNegotiated(t *testing.T) {
	for _, want := range []DataFeatures{{LZ4: true}, {ZeroBlocks: true}, {LZ4: true, ZeroBlocks: true}} {
		client, server, _, _ := handshakePair(t, want)
		if client.Features() != want || server.Features() != want {
			t.Fatalf("want %+v: client %+v server %+v", want, client.Features(), server.Features())
		}
	}
}

// oldServerReply answers a handshake the way a receiver from before data
// features does: it ignores the feature fields and sends none back.
func oldServerReply(t *testing.T, sf *memFramer, extra map[string]any) {
	t.Helper()
	req := <-sf.in
	var raw struct {
		Payload map[string]json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(req, &raw); err != nil {
		t.Error(err)
		return
	}
	payload := map[string]any{
		"protocol_version": ProtocolVersion,
		"accepted":         true,
		"session_id":       "11111111-2222-3333-4444-555555555555",
		"server_nonce":     hex.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		"piece_size":       4 << 20,
		"block_size":       256 << 10,
		"max_connections":  4,
	}
	for k, v := range extra {
		payload[k] = v
	}
	b, err := json.Marshal(map[string]any{"type": MsgHandshakeResponse, "payload": payload})
	if err != nil {
		t.Error(err)
		return
	}
	sf.out <- b
}

func TestHandshakeOldReceiverGetsNoFeatures(t *testing.T) {
	cf, sf := memPipe()
	client := NewHandshaker(cf)
	client.RequestFeatures(DataFeatures{LZ4: true, ZeroBlocks: true})
	go oldServerReply(t, sf, nil)
	if _, _, _, _, err := client.ClientHandshake("c", 4<<20, 256<<10, 4); err != nil {
		t.Fatal(err)
	}
	if client.Features() != (DataFeatures{}) {
		t.Fatalf("old receiver must not enable features: %+v", client.Features())
	}
}

// A receiver cannot turn on a frame the sender did not ask for.
func TestHandshakeUnaskedFeatureIgnored(t *testing.T) {
	cf, sf := memPipe()
	client := NewHandshaker(cf)
	go oldServerReply(t, sf, map[string]any{"selected_compression": CompressionLZ4, "zero_blocks": true})
	if _, _, _, _, err := client.ClientHandshake("c", 4<<20, 256<<10, 4); err != nil {
		t.Fatal(err)
	}
	if client.Features() != (DataFeatures{}) {
		t.Fatalf("unasked features enabled: %+v", client.Features())
	}
}

func TestPieceLZ4AndZeroFrames(t *testing.T) {
	p := EncodePieceLZ4(7, 4096, 65536, []byte{1, 2, 3})
	piece, off, raw, data, err := DecodePieceLZ4(p)
	if err != nil || piece != 7 || off != 4096 || raw != 65536 || !bytes.Equal(data, []byte{1, 2, 3}) {
		t.Fatalf("lz4 round trip: %d %d %d %v %v", piece, off, raw, data, err)
	}
	if _, _, _, _, err := DecodePieceLZ4(p[:12]); err == nil {
		t.Fatal("empty lz4 body accepted")
	}
	z := EncodeZero(3, 0, 1<<18)
	piece, off, n, err := DecodeZero(z)
	if err != nil || piece != 3 || off != 0 || n != 1<<18 {
		t.Fatalf("zero round trip: %d %d %d %v", piece, off, n, err)
	}
	if _, _, _, err := DecodeZero(append(z, 0)); err == nil {
		t.Fatal("long zero frame accepted")
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
