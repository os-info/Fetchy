# Fetchy

High-performance bulk file transfer for forensic imaging and large-scale data collection.

Built by [osinfo.com](https://osinfo.com). Free software under the [Apache License 2.0](LICENSE).

Fetchy moves multi-terabyte datasets across networks where a single dropped TCP stream would otherwise restart from byte zero. It is built for remote forensic image collection and OS image distribution: TLS 1.3 with a pre-shared key, binary piece/block transfer, and resume that reconstructs progress from disk.

Latest release: **v1.4.6**. The version is the git tag: `fetchy version` prints it.

## Key Features

- **TB-scale files**: Pieces and blocks, not 64 MiB JSON chunks
- **Resilient transfers**: Interrupt and resume; completed pieces whose hashes still match are not resent. File resume seeks past the have-prefix (even with `--digest`, whose source hash continues from saved state); dest is hashed once when the transfer completes and compared with the source digest
- **Stay awake**: `send` / `acquire` / `get` and generated agents hold idle OS sleep until they exit (`--allow-sleep` to opt out)
- **Persist**: `send --persist` redials with backoff through ISP drops until every piece is on dest (Ctrl-C still cancels)
- **Parallel connections**: Default four TLS streams on the same path
- **Integrity**: SHA-256 per piece, hashed on the receiver from bytes on disk
- **Multi-PSK collector**: one `receive --key-dir` process; senders pick `--key-id`
- **Redirector**: `fetchy redirect` splices TCP to a backend (no PSK; TLS is not terminated)
- **Relay**: `fetchy relay` for double NAT — both sides dial out; tokens are not customer keys (`docs/HOWTO-relay.md`)
- **Tool locker**: `receive --depot` plus `fetchy get` (dials out, works through a redirector)
- **Remote collection**: `acquire --disk` raw image (and `--profile triage`); `generate-agent` embeds a collector
- **Custody logs**: sender `--log`; receiver always writes `.fetchy-state/transfers.jsonl` and a hash-chained `custody.jsonl` (`fetchy log verify`)
- **End-to-end confirmation**: `send` exits 0 only after the receiver confirms the final hash (3 = mismatch, 4 = unconfirmed)
- **Secure by default**: TLS 1.3 and PSK authentication

## Typical Use Cases

- Remote collection of forensic disk images
- Distribution of golden OS images to endpoints
- Evidence gathering across distributed infrastructure
- Pulling examiner tools from the same collector (`get`)
- Backup and archival of large system snapshots

## Quick Start

### Generate a Key

```bash
fetchy genkey > mykey.txt
chmod 600 mykey.txt
```

### Receive

```bash
# Default profile: tcp/443, tcp/80, udp/443; tcp/9443 if privileged ports fail
fetchy receive --key-file mykey.txt --output ./received

# Public collector
fetchy receive --key-file /etc/fetchy/key --output /data/incoming --max-connections 64

# Multi-customer: one process, many keys (*.key files)
fetchy receive --key-dir /etc/fetchy/keys --output /data/incoming --max-connections 64

# Same listener also serves a read-only tool locker
fetchy receive --key-file mykey.txt -o /data/incoming --depot /opt/fetchy/tools

# Pin a single TCP port
fetchy receive --port 9000 --key-file mykey.txt --output ./received
```

`--case` is a folder tag, not a credential. Multi-PSK files land under `<output>/<key-id>/[<case>/]`. Enroll a customer by adding a `*.key` and restarting receive — [docs/HOWTO-keys.md](docs/HOWTO-keys.md). A systemd unit is in `deploy/fetchy-receive.service`.

### Send

```bash
# Host-only: HTTPS control on :443, then negotiate a data path
fetchy send myfile.zip --to collect.example.com --key-file mykey.txt

# Pin a single TCP path
fetchy send myfile.zip --to 192.168.1.10:9000 --key-file mykey.txt
fetchy send ./mydata --to server:9000 --key-file mykey.txt

# Tag the transfer so the receiver stores it under <output>/<case>/
fetchy send ./evidence.bin --to collect.example.com --key-file mykey.txt --case 2026-001

# Tenant on a --key-dir collector (default is the key-file basename)
fetchy send ./evidence.bin --to collect.example.com --key-file acme.key --key-id acme --case 2026-001

# Sender chain-of-custody file (receiver always logs on its side)
fetchy send ./evidence.bin --to collect.example.com --key-file mykey.txt --digest sha256 --log ./logs/

# Directory drop; skip VCS and temp files (nothing is skipped unless you pass --exclude)
fetchy send ./case --to collect.example.com --key-file mykey.txt --exclude '.git' --exclude '*.tmp'
```

If a redirector, reverse-connect relay, or Cloudflare Spectrum sits in front, `--to` is that public hostname only — never the collector IP.

### Get (tool locker)

```bash
fetchy get --list --from collect.example.com --key-file mykey.txt
fetchy get win/winpmem.exe --from collect.example.com --key-file mykey.txt -o .
```

`get` dials out over the same TLS path as `send`, so it works through `fetchy redirect` and Spectrum. `--depot` on receive is read-only; `get` cannot write into the locker.

### Redirect

```bash
fetchy redirect --front tcp/443,tcp/80 --backend fetchy.osinfo.com
```

The front waits for the first client byte, then splices TCP to the backend. It does not hold a PSK and does not terminate TLS. A unit is in `deploy/fetchy-redirect.service`. Cloudflare Spectrum TCP passthrough is the anycast alternative (not orange-cloud HTTP proxy).

Use `redirect` only when the collector **can be dialed**. If the collector is behind NAT as well, use `relay` (next).

### Relay (double NAT)

Both sides dial a public host. The relay authenticates collectors with a **token**, not a customer PSK. Team steps: [docs/HOWTO-relay.md](docs/HOWTO-relay.md).

```bash
# once per collector (copy this file to the collector and the relay only)
fetchy tokengen --output /etc/fetchy/tokens/lab-ams.token

# public VPS
fetchy relay --front tcp/443,tcp/80 --token-dir /etc/fetchy/tokens

# NAT’d collector (does not bind 80/443)
fetchy receive --key-dir /etc/fetchy/keys --output /data/incoming \
  --relay relay.example.com --token-file /etc/fetchy/lab-ams.token

# field — same customer key as today; --to is the relay
fetchy send ./image.dd --to relay.example.com --key-file acme.key \
  --slot lab-ams --case 2026-001
```

`--slot` is the token filename stem (`lab-ams.token` → `lab-ams`). It can be omitted when only one collector is parked. `generate-agent --server` / `acquire --to` take the same hostname and `--slot`. `fetchy get` does not have `--slot` yet.

A unit is in `deploy/fetchy-relay.service`. Do not put `*.key` files on the relay or `*.token` files in `--key-dir`.

### Acquire

```bash
fetchy acquire --list-disks
fetchy acquire --disk /dev/sda --output image.raw --case 2026-001
fetchy acquire --disk /dev/sda --to collect.example.com --key-file mykey.txt --case 2026-001
fetchy acquire --profile triage --output triage.tar.gz --case 2026-001
```

`--profile` is `full-disk` (default), `triage` (live artifacts; Windows uses VSS for locked hives), `memory` (Linux experimental only), or `all` (memory if Linux, then triage, then disk). Fetchy detects BitLocker/FileVault/LUKS; it does not unlock them. A field live ISO is not a released artifact yet. `make iso` builds one from antiX-23-net (BIOS and UEFI boot, console login root/root, then run `fetchy acquire`); see docs/USAGE.md.

### Resume

Re-run the same `send` and `receive` commands (same path, `--to`, and `--case` if you used one). Resume is keyed by the dest files, not the transfer UUID. The receiver reconstructs a bitfield from on-disk piece hashes and a cache under `.fetchy-state/`. Matching pieces are skipped. A live `send` also reconnects on a dead data path (up to 8 times).

`send`, `acquire`, `get`, and generated agents hold idle OS sleep for the run (Windows, macOS, Linux). The screen may still blank. Closing the lid or choosing Sleep still suspends the machine — re-run the same command. `--allow-sleep` turns the hold off. `--list-disks` and `receive` do not hold sleep.

### Verify

After a transfer the receiver writes `<output>/.fetchy-state/<id>.manifest.json` (under the case directory when `--case` was set):

```bash
fetchy verify ./received --manifest ./received/.fetchy-state/<id>.manifest.json
fetchy verify ./received/2026-001 --manifest ./received/2026-001/.fetchy-state/<id>.manifest.json
```

For command reference, run `fetchy <command> --help` (the built-in text is the man page) or see [docs/USAGE.md](docs/USAGE.md). `--lang` / `FETCHY_LANG` / `LANG` select the UI: `en`, `ru`, `de`, `fr`, `es`, `zh-Hans`, `pt-BR`, `ja`, `ko`, `it`. Flags, protocol, and forensic JSON stay English; missing strings fall back to English.

## Transfer defaults

| Setting | Default | Flag |
|---|---|---|
| Data connections | 4 (1–16) | `--connections` / `-n` |
| Piece size | 4 MiB | `--piece-size` (MiB, power of two, 1–16) |
| Block size | 256 KiB | `--block-size` (KiB, power of two, 16–1024) |
| Keepalive | 120 s | `--keepalive` (0 disables) |
| Idle sleep hold | on (`send` / `acquire` / `get`) | `--allow-sleep` to permit sleep |
| Receive join cap | 16 (max 256) | `--max-connections` (sockets, not transfers) |

`--chunk-size` is removed. `--parallel` is a hidden alias for `--connections`. `--to` / `--from` / `--server` is `host` or `host:port`. Host-only is the agility path (HTTPS control on `:443`); `:port` remains a pin.

## License

Copyright 2026 OSINFO (https://osinfo.com). Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Tests

Building from source (and `generate-agent`, which runs `go build` on the operator machine) needs Go 1.27.5 or newer. Any Go 1.21+ fetches it automatically from the `go` line in `go.mod` unless `GOTOOLCHAIN=local` is set.

```bash
make test              # unit tests
make test-integration  # e2e (build tag integration, 180s)
make test-race         # race detector on sender/receiver/state/cli
make test-cross        # compile tests for windows/darwin
make test-all          # unit + integration + race
```

## Documentation

The guides below marked *built in* ship inside the program for offline
reading: `fetchy docs` lists them, `fetchy docs <topic>` reads one,
`fetchy docs --html fetchy-manual.html` writes them as one printable HTML
manual (save as PDF from the browser), and `fetchy docs --man DIR` writes man
pages for every command. The manual is English; command help
(`fetchy <command> --help`) follows `--lang`.

- [Usage Guide](docs/USAGE.md) (built in: `usage`) — commands, flags, resume, acquire, agents
- [Customer keys](docs/HOWTO-keys.md) (built in: `keys`) — enroll / rotate / revoke on `--key-dir`
- [Relay (double NAT)](docs/HOWTO-relay.md) (built in: `relay`) — `tokengen`, `relay`, `receive --relay`, `--slot`
- [Tuning for long-distance links](docs/tuning.md) (built in: `tuning`) — kernel buffers, recommended values, operational defaults
- [Architecture & Security](docs/README.md) — protocol overview and security
