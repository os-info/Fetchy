# Fetchy Documentation

## Project Overview

Fetchy is a high-performance, cross-platform bulk file transfer tool for moving multi-terabyte datasets. It is aimed at remote forensic image collection and OS image distribution: TLS 1.3 with a pre-shared key, a binary v2 data plane, and resume that treats on-disk piece hashes as the source of truth.

### Key Features

- **TB-scale files**: 4 MiB pieces / 256 KiB blocks by default; no JSON/base64 payload
- **Resilient transfers**: Reconstructible bitfield; interrupt does not delete resume state. File resume seeks past the have-prefix (even with `--digest`, which continues from saved hash state); dest is hashed once when complete and compared with the source digest. Non-seekable sources still print Resume scan while walking that prefix
- **Stay awake**: client commands hold idle OS sleep until they exit (`--allow-sleep` to opt out)
- **Persist**: `send --persist` redials with backoff through ISP drops until complete
- **Integrity**: Receiver SHA-256s piece bytes from disk before setting a have-bit
- **Secure by default**: TLS 1.3 and PSK authentication
- **Minimal overhead**: Single binary; generated agents embed the collector address and key

### Typical Use Cases

- Remote collection of forensic disk images
- Distribution of golden OS images
- Evidence gathering across distributed infrastructure
- Backup and archival of large snapshots

## Architecture

Host-only `--to` / `--server` opens HTTPS control on `:443` and negotiates a data path; `host:port` pins a single TCP path.

### Components

```
Fetchy/
├── cmd/fetchy/       # Application entry point
├── internal/
│   ├── cli/            # Command-line interface (cobra)
│   ├── chunk/          # Sequential piece/block reader
│   ├── manifest/       # File list, piece map, wire-safe copy
│   ├── protocol/       # v2 handshake (JSON) and binary frames
│   ├── transport/      # TLS 1.3 + length-prefixed framing
│   ├── sender/         # Client: N connections, scheduler, hash-first
│   ├── receiver/       # Server: multi-join, write-at, hash-from-disk
│   ├── state/          # Bitfield cache + reconstruct-from-disk
│   ├── verify/         # Post-transfer verification
│   ├── acquire/        # Disk imaging
│   ├── agent/          # Embedded collector
│   ├── walker/         # Directory traversal
│   ├── nosleep/        # Idle-sleep inhibit (send/acquire/get/agent)
│   ├── metadata/       # File metadata preservation
│   ├── redirect/       # L4 splice to a dialable collector (no PSK)
│   ├── relay/          # Reverse-connect rendezvous (double NAT)
│   └── relaytoken/     # Labeled collector↔relay tokens (not customer PSKs)
└── pkg/version/        # Build-time version information
```

### Protocol flow (v2)

1. Sender dials `host:port` over TLS 1.3 and completes the PSK handshake (protocol version 2, piece/block/connection limits).
2. Sender sends a **metadata-only** JSON manifest (`WireCopy`: sizes and paths, empty `pieces[]`) so a 2 TiB file stays under the 1 MiB control-message cap.
3. Sender opens N data connections (default 4). Each extra connection sends a binary `join` with the session id.
4. Receiver reconstructs a bitfield from dest files + `.fetchy-state` cache and sends `bitfield` + `credit`.
5. Sender hashes each source piece, may send a `hash` probe first, then streams `piece` blocks for missing pieces. Matching dest bytes get an immediate `have`.
6. Receiver writes blocks with `WriteAt`, then SHA-256s the piece from disk, `fsync`s, and sets the have-bit.
7. When the bitfield is full the sender sends `complete`. The receiver writes `<output>/.fetchy-state/<id>.manifest.json`.

Handshake and the initial manifest stay JSON. Payload frames are binary: `[uint32 length][type][payload]`, 1 MiB cap, length-0 keepalive.

### Piece / block split

| Unit | Default | Role |
|---|---|---|
| Piece | 4 MiB | Hash and resume granularity |
| Block | 256 KiB | Wire unit |
| Connections | 4 (max 16) | Parallel TLS streams on the same path |

Pieces do not span files. Last piece and last block may be short. They are not padded.

### Resume

Have-bits come from SHA-256 of dest bytes, not from a trusted “this chunk arrived” list. Preallocated zeros are not “have” unless the piece hash is the hash of zeros. A crash between write and `fsync` leaves the piece dirty; reconstruct clears it. `Sender.close()` does not claim success on cancel.

## Security Considerations

### TLS 1.3

All transfers use TLS 1.3 (1-RTT handshake, modern ciphers only, forward secrecy, encrypted handshake).

### Pre-shared key

Authentication is PSK, not certificates. Share the key out of band. Use `fetchy genkey`, store keys at mode `0600`, and prefer a unique key per customer on `--key-dir` ([HOWTO-keys.md](HOWTO-keys.md)). `--case` is a folder tag, not a credential.

### Data integrity

- Receiver never trusts a sender-supplied hash as the check; it hashes the bytes it will keep.
- Constant-time compare on piece hashes.
- Final manifest records hex SHA-256 per piece for `fetchy verify`.

### Operational security

- State files under `.fetchy-state/` are `0600` in a `0700` directory. They are a cache; a corrupt file is ignored and the output is rehashed.
- Restrict the receiver listen port with host firewall rules.
- Pathfind is in-tree: host-only `--to` / `--server` opens HTTPS control on `:443`.
- `fetchy redirect` splices TCP to a **dialable** collector and does not hold a PSK.
- `fetchy relay` is a reverse-connect rendezvous for double NAT. Collectors authenticate with a labeled **token**; customer PSKs never land on the relay ([HOWTO-relay.md](HOWTO-relay.md)).
