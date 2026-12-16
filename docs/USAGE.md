# Fetchy Usage Guide

The built-in help is the full reference: `fetchy --help` and `fetchy <command> --help`.
This file is a short tour of the same material.

This guide, the README, [HOWTO-keys.md](HOWTO-keys.md), [HOWTO-relay.md](HOWTO-relay.md) and
[tuning.md](tuning.md) are also built into the program, in English, for offline
reading: `fetchy docs` lists them, `fetchy docs usage` reads this one,
`fetchy docs --html fetchy-manual.html` writes the whole manual as one HTML file with a table of
contents and the program's version (print it or save it as PDF), and `fetchy docs --man DIR`
writes man pages for every command.

Fetchy is built by [osinfo.com](https://osinfo.com) and licensed Apache-2.0 (`LICENSE`). `--lang` / `FETCHY_LANG` / `LANG` select the UI (`en`, `ru`, `de`, `fr`, `es`, `zh-Hans`, `pt-BR`, `ja`, `ko`, `it`). Flags, protocol, and forensic JSON stay English.

Logical copy of a file or directory is `fetchy send <path>`. Disk image is `fetchy acquire --disk`. Fetchy does not brute-force BitLocker or FileVault.

A multi-customer collector uses `fetchy receive --key-dir /etc/fetchy/keys`. Senders pass `--key-id acme` or name the file `acme.key`. Files land under `<output>/<key-id>/`. Team steps: [HOWTO-keys.md](HOWTO-keys.md).

Transfers use protocol v2: TLS 1.3 + PSK, a small JSON handshake and metadata-only manifest, then binary piece/block frames on one or more connections.

`--to host` (no port) opens HTTPS control on `:443` and negotiates a data path (TCP, QUIC, or HTTPS mux). `--to host:port` pins a single TCP path and skips pathfind. The same rule applies to `acquire --to` and `generate-agent --server`.

A VPS in front of a **dialable** collector is `fetchy redirect --front tcp/443,tcp/80 --backend fetchy.osinfo.com` (no PSK; TLS is not terminated). Point `--to` / `--server` at the front hostname only. Cloudflare Spectrum TCP passthrough is the anycast alternative.

When **both** sender and collector are behind NAT, run a reverse-connect relay instead of `redirect`. Team steps: [HOWTO-relay.md](HOWTO-relay.md).

The same listener can serve a tool locker: `receive --depot /opt/fetchy/tools`. Analysts pull with `fetchy get --list --from collect.osinfo.com` / `fetchy get win/tool.exe --from collect.osinfo.com -o .`. Get dials out, so it works through `fetchy redirect`. `get` has no `--slot` yet (do not point it at a reverse-connect relay). `get` holds idle OS sleep like `send` (`--allow-sleep` to opt out).

## Generating a Key

```bash
fetchy genkey --output mykey.txt          # mode 0600
fetchy genkey --hex --output case.key
fetchy genkey --length 64 > mykey.txt
chmod 600 mykey.txt
```

`--output` is preferred over shell redirect (mode 0600, no scrollback copy).

## Customer keys (multi-PSK)

One receive process. One `*.key` file per customer. `--case` is a folder
tag, not a credential. The redirector and reverse-connect relay never get a key. Full steps:
[HOWTO-keys.md](HOWTO-keys.md).

```bash
install -d -m 700 /etc/fetchy/keys
# Keep old SNI-localhost senders: copy the former --key-file to default.key
fetchy genkey --output /etc/fetchy/keys/acme.key
sudo systemctl restart fetchy-receive    # keys load at start only
```

Field (same bytes, out of band — not git, not `--depot`, not the redirector or relay):

```bash
fetchy send ./image.dd --to collect.example.com --key-file acme.key --case 2026-001
```

`--key-id` defaults to the basename (`acme.key` → `acme`). Files land under
`<output>/acme/2026-001/`. Rotate = new file + restart + re-issue. Revoke =
delete the file + restart.

`--key`, `--key-file`, and `--key-dir` cannot be combined. Id is not
`localhost` (reserved).

## Sending Files

`--to` is `host` or `host:port`. Host-only is the agility path: the sender opens HTTPS control on `:443` and uses whatever data path the receiver actually bound. `:port` remains a pin (today's single TCP dial, no probe).

```bash
# Host-only: HTTPS control on :443, then negotiate a data path
fetchy send myfile.zip --to collect.example.com --key-file mykey.txt

# Pin a single TCP path
fetchy send myfile.zip --to 192.168.1.10:9000 --key-file mykey.txt
fetchy send ./mydata --to server:9000 --key-file mykey.txt
fetchy send ./forensic-image --to 10.0.0.5:9000 --key-file mykey.txt --connections 4
fetchy send ./evidence.bin --to nas-jump --key-file mykey.txt --digest sha256,sha3-256
fetchy send ./evidence.bin --to fetchy.osinfo.com --key-file mykey.txt --case 2026-001

# Reverse-connect relay (double NAT)
fetchy send ./image.dd --to relay.example.com --key-file acme.key --slot lab-ams --case 2026-001
```

### Send options

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--to` | `-t` | required | Receiver address (`host` or `host:port`) |
| `--key` | `-k` | | Pre-shared key (inline) |
| `--key-file` | | | Path to the key file |
| `--key-id` | | | SNI tenant id for `--key-dir` (default: `.key` basename) |
| `--slot` | | | Relay collector slot (`fetchy-relay.<slot>` ALPN). Optional if only one collector is parked |
| `--relay-fallback` | | | Another relay the collector also parks on (repeatable). Tried in order when `--to` cannot be reached, on the first connect and on every `--persist` redial; the transfer resumes through it |
| `--connections` | `-n` | 4 | Parallel data connections (1–16) |
| `--piece-size` | | 4 | Piece size in MiB (power of two, 1–16) |
| `--block-size` | | 256 | Block size in KiB (power of two, 16–1024, ≤ piece) |
| `--keepalive` | | 120 | Keepalive interval in seconds (`0` disables) |
| `--no-progress` | | false | Disable the progress bar |
| `--allow-sleep` | | false | Permit idle OS sleep (default: hold sleep until send exits) |
| `--persist` | | false | Keep redialing with backoff until every piece is have (Ctrl-C still cancels) |
| `--digest` | | | Whole-file forensic hash: `sha256`, `sha3-256`, or both comma-separated |
| `--case` | | | Operator tag (letters, digits, hyphen, underscore). Receiver writes under `<output>/<case>/` |
| `--log` | | | Write a JSON transfer summary (file, or directory for a timestamped name) |
| `--custody-log` | | with `--log`: `<log>.custody.jsonl` | Append hash-chained custody events (see Custody log) |
| `--ack-timeout` | | 0 (auto) | Longest wait for the receiver's final verify after the last piece; auto is 10 min plus the size at 50 MB/s |
| `--allow-unconfirmed` | | false | Exit 0 instead of 4 when an older receiver cannot confirm the final hash (the warning still prints) |

`--exclude GLOB` (repeatable) skips matching names in a directory send (`*.tmp`, `.git`). Quote globs. Nothing is skipped unless you pass the flag.

`--chunk-size` is removed; use `--piece-size` and `--block-size`. `--parallel` is a hidden alias for `--connections`.

Use the same `--case` when resuming. The tag is stored on the manifest and shown in receiver logs (`case=2026-001`). `acquire --case` and generated agents with an embedded case number send the same tag.

`--rate-limit RATE` caps the sum of all data connections of one send, in bytes per second with binary units (`512KB`, `10MB` = 10 MiB/s, optional `/s`; minimum `16KB`). It applies to the sender only. Example: `--rate-limit 5MB` keeps a field laptop's uplink usable.

`--compress lz4` (also `auto` or `on`; default `none`) compresses each block with LZ4 only when a quick sample says it may pay and the result is at least about 3% smaller; other blocks go as they are. `--skip-zero` sends all-zero blocks as a short header and the receiver writes the zeros (it never leaves a hole or trusts old dest bytes). Both are off by default and must be supported by the receiver: an older receiver gets plain blocks and the sender prints one note. Piece hashes, the per-piece verify and `--digest` are always over the original bytes, so the evidence hashes are the same with or without these flags. They only help on link-bound sends of compressible or zero-heavy data; encrypted or already-compressed images gain nothing.

For long-distance links (kernel buffer limits, recommended defaults) see [Tuning for long-distance links](tuning.md).

`send` holds idle OS sleep until it exits (Windows `SetThreadExecutionState`, macOS `caffeinate -i`, Linux `systemd-inhibit`). The screen may still blank. Closing the lid or choosing Sleep still suspends the machine. `--allow-sleep` turns the hold off. `acquire` and `get` do the same; generated agents always hold sleep. `receive` and `acquire --list-disks` do not.

## Receiving Files

Omit `--port` and `--listen` to bind the default profile `tcp/443,tcp/80,udp/443` (HTTPS control on 443). Bind failures are logged and that candidate is omitted. `--port N` pins a single TCP listen (no control). `--listen` sets an explicit profile.

```bash
# Default profile (needs privilege for 80/443)
fetchy receive --key-file mykey.txt --output ./received

# High ports when 80/443 cannot bind
fetchy receive --listen tcp/18443,tcp/18080 --key-file mykey.txt --output ./received

# Pin a single TCP port
fetchy receive --port 9000 --key-file mykey.txt --output ./received
fetchy receive -p 9000 -k "my-secret-key" -o ./received --once
```

`--once` exits after one transfer. Without it, the receiver stays up for further sessions.

With no `--port` or `--listen`, Fetchy tries `tcp/443`, `tcp/80`, `udp/443`, then **`tcp/9443`**. Unprivileged processes usually only get 9443; senders should use `--to host:9443`. Host-only `--to host` still requires 443 (root or `CAP_NET_BIND_SERVICE`).

### Receive options

| Option | Short | Description |
|--------|-------|-------------|
| `--port` | `-p` | Pin one TCP listen port (omit for default profile) |
| `--listen` | | Listen profile (e.g. `tcp/443,tcp/80,udp/443`) |
| `--key` | `-k` | Pre-shared key (inline) |
| `--key-file` | | Path to the key file |
| `--key-dir` | | Directory of `*.key` files (exclusive with `--key` / `--key-file`) |
| `--relay` | | Reverse-connect to this relay (`host` or `host:port`). Comma-separate several relays to park on each (failover). Exclusive with `--port` / `--listen` |
| `--token-file` | | Relay token (required with `--relay`). Not a customer PSK |
| `--slot` | | Relay slot id (default: stem of `--token-file`) |
| `--output` | `-o` | Output directory (default `.`) |
| `--once` | | Exit after one transfer |
| `--no-progress` | | Disable the progress bar |
| `--max-connections` | | Max concurrent joins (default 16, max 256). Counts connections, not transfers (~4 joins per sender) |
| `--running-hash` | | With a sender `--digest`: hash files of 16 MiB or more while they arrive, so the final dest digest needs no full re-read when every piece of the file arrived in this session (see below). Off by default |

The receiver accepts up to 16 data joins by default (`--max-connections` raises this). Connection count per transfer is chosen by the sender. Operators who cannot bind 80/443 use `--listen tcp/9443` and tell senders `--to host:9443`.

A sender `--case` tag lands files and resume state under `<output>/<case>/` (for example `/data/incoming/2026-001/`). Transfers without `--case` still write to `--output` directly. Verify against the case directory:

```bash
fetchy verify ./received/2026-001 --manifest ./received/2026-001/.fetchy-state/<id>.manifest.json
```

## Resuming Interrupted Transfers

1. Leave the partial files in the output directory.
2. Start `receive` on the same `--output`.
3. Re-run the same `send` (same path, same `--to`, same `--case` if you used one).

Resume does not depend on why the first run stopped (Ctrl-C, network timeout, process crash). The receiver remembers finished pieces by the dest files, not the transfer id. A live `send` also reconnects on a dead data path (up to 8 times). `--persist` keeps that process running through ISP outages: backoff redial (2s … 2m, with jitter) until the bitfield is full, or you Ctrl-C. Bad key and dest I/O still exit.

The receiver records each finished piece in an append-only resume journal:

```
<output>/.fetchy-state/<resume-key>.journal
```

A piece is recorded only after it matched the sender's SHA-256 and its data was synced to disk; data and journal are synced in batches (about every 64 MiB or every second). Each record carries a CRC, so after a crash or power loss the receiver keeps every whole record and ignores a torn or damaged tail. A resume trusts the journal and reads nothing back. Pieces verified in the last moments before a crash may be missing from the journal: when the sender offers their hashes, the receiver checks just those pieces against the bytes on disk. If the journal is missing, older state (<resume-key>.bitfield, .sidecar.json and .hashes, from versions before the journal) is read once and moved into a new journal; those files are no longer updated. Ctrl-C does not mark the transfer complete and does not delete resume state. Once the journal passes 4 MiB and has grown by a quarter since it was last rewritten, the receiver rewrites it as a compact snapshot (about 32 bytes per piece instead of 45): it writes `<resume-key>.journal.compact.tmp`, syncs it, renames it over the journal and syncs the directory, so a crash at any point leaves either the old journal or the new one, both complete. The receiver reserves each destination file's full size when it opens it (fallocate on Linux, F_PREALLOCATE on macOS, FileAllocationInfo on Windows, where the filesystem supports it; otherwise a sparse file), so a full disk is reported before that file's first piece is written, and the pieces already recorded are kept for the next run.

A new `send` creates a new manifest id. Resume still works: the sender hashes each source piece, the receiver compares dest bytes, and matching pieces are skipped.

On a large resume the sender **seeks** past the contiguous already-have prefix (typical forensic image) and sends only missing pieces. `--digest` does not re-read that prefix either: the sender saves its running whole-file hash at piece boundaries (under the user cache directory, `fetchy/source-state`, deleted when the send finishes; state left by an abandoned send is removed after 30 days untouched, at the start of a later `--digest` send) and a resume continues it, so the source digest is still a true whole-file digest. Each piece is verified on arrival against its SHA-256 and the collector keeps those hashes with the resume state, so a resume reads nothing back. The collector hashes the whole destination once, when the bitfield is full, and compares it with the source digest. From 1.4.2 a non-seekable source still prints an in-place **Resume scan** line. From 1.4.3 seek-skip is the default for file sends, with or without `--digest`.

With `--digest` and `receive --running-hash`, the collector hashes each file of 16 MiB or more while it arrives instead of all at once at the end. Every byte is read back from the destination file in order, after its piece matched the sender's SHA-256, and must match that SHA-256 again before it is hashed, so the digest is the same as a full read of the finished file. A file uses the running digest only if every byte was hashed that way in the current session and nothing wrote into the hashed part afterwards; otherwise (a resume, a crash, a different digest set, any doubt) the collector does the normal full read at the end. The digest is compared with the source digest as always, and a running digest that disagrees is re-checked with a full read before any mismatch is reported. The log line says `running hash covered all N bytes` when it was used, and the digest is recorded with `"running": true`.

With `--digest`, a transfer is only finalized once the collector holds the source digest for every non-empty file. If the digests never arrive (for example the connection drops after the last piece), the collector reports `transfer unverified: source digest not received for <file>`, keeps the received pieces and resume state, and does not log the transfer as complete. Run the same `send` command again to resume: it delivers the digests and the collector compares them. If the saved hash state is gone (another machine or user, a cleared cache, or a transfer started before this version), the sender reads the already-sent part of the source once, without sending it, to rebuild the hash.

## Verifying Transfers

The receiver writes a final manifest when the bitfield is full:

```
<output>/.fetchy-state/<manifest-id>.manifest.json
```

```bash
fetchy verify ./received --manifest ./received/.fetchy-state/<id>.manifest.json
fetchy verify ./received --manifest ./received/.fetchy-state/<id>.manifest.json --verbose
```

| Option | Short | Description |
|--------|-------|-------------|
| `--manifest` | `-m` | Path to the manifest (required) |
| `--verbose` | `-v` | Per-file detail |
| `--quiet` | `-q` | Errors only |

## End-to-end confirmation

After the last piece, the sender sends `complete` and waits for the receiver's
final verify: the receiver hashes every dest file (`--digest`), compares with
the source digests, finalizes, and answers with the result and its final hash
(SHA-256 over the sorted list of whole-file digests, or over the piece hashes
when no `--digest` was given). The sender compares that final hash with its own.
The receiver keeps the connection alive while it hashes.

If the connection drops while the sender waits, it redials. The receiver
already has every piece, so no data is sent again, and it answers from the
result of its first final hash (stored in `.fetchy-state/<id>.final.json`)
instead of hashing the dest again.

| Exit code | Meaning |
|-----------|---------|
| 0 | Verified: the receiver confirmed the final hash |
| 1 | Failed (connection, receiver could not finalize, other errors) |
| 3 | Mismatch: the receiver's dest hash differs from the source; not retried, even with `--persist` |
| 4 | Unconfirmed: every piece was acknowledged but no final verify arrived (receiver crashed or unreachable), or the receiver is an older Fetchy without the feature |

An older receiver (no `final-verify/1` in the handshake) gets the old `complete`,
and the sender prints `WARNING: transfer UNCONFIRMED` and exits 4, or 0 with
`--allow-unconfirmed`. An older sender talking to a new receiver works as before.

## Custody log

Both ends write a hash-chained, append-only JSONL event log. The receiver
always writes `<output>/.fetchy-state/custody.jsonl`; the sender writes one with
`--log` (next to the summary) or `--custody-log PATH`. Every record is fsynced.

```json
{"schema":"fetchy-custody-v1","seq":7,"ts":"2026-12-14T21:03:11.52Z","role":"receiver","event":"disconnect","transfer_id":"...","session":"...","data":{"peer":"203.0.113.5:51522","reason":"EOF"},"prev":"<sha256 of line 6>"}
```

Events: `start`, `connect`, `connect_failed`, `disconnect` (with the reason), `redial`,
`resume` (pieces already there), `file_hash` (source or dest whole-file hash),
`complete_sent`, `verify`, `ack_sent`, `end`, and `log_repair` (a record cut off by a
crash). Keys and tokens are never logged. The sender's `verify` record holds the
receiver's log head, so each side's log anchors the other.

```bash
fetchy log verify ./received/.fetchy-state/custody.jsonl
```

`log verify` checks the schema, the sequence, the timestamps and every `prev` hash,
and prints the head. Records cut off the end of a file cannot be seen from the
file alone: compare the head with the one in the transfer summary
(`custody_head`) or in the other side's log.

## Forensic acquire

`send` copies files. `acquire` images a disk, packs live triage, or (Linux) dumps memory.

```bash
fetchy acquire --list-disks
fetchy acquire --disk /dev/sda --to collect.example.com --key-file case.key --case 2026-001
fetchy acquire --disk /dev/sda --output image.raw --case 2026-001
fetchy acquire --profile triage --output triage.tar.gz --case 2026-001
```

`--profile`:

| Profile | Needs `--disk` | What it does |
|---|---|---|
| `full-disk` (default) | yes | Raw image. Remote is always raw. |
| `triage` | no | Live artifacts (hives, logs, history) as tar.gz. Windows uses VSS for locked hives. |
| `memory` | no | Linux only (`/proc/kcore` or `/dev/mem`). Experimental. Refused on Windows/macOS. |
| `all` | yes | Memory if Linux, then triage, then full-disk. Off Linux, memory is skipped. |

`--to` is `host` or `host:port`, same as send. `--slot` is the same as send when the destination is a reverse-connect relay. `--format` is local full-disk only (`raw`, `split`, `aff4`; `e01` is refused until the EWF writer produces images libewf can open). Encryption is detected and recorded; Fetchy does not unlock BitLocker or FileVault. Idle sleep is held for the run (same as send); `--allow-sleep` turns it off. `--list-disks` does not hold sleep.

A field live ISO is not a released product yet. `make iso` (needs `squashfs-tools`, `xorriso`, and root for `unsquashfs`/`chroot`) builds `dist/fetchy-live.iso` from the pinned antiX-23-net base and writes `dist/fetchy-live.iso.sha256`. The ISO keeps the base image's BIOS and UEFI boot entries. It boots to a console login (`root` / `root`); run `fetchy acquire --list-disks`, then `fetchy acquire --disk /dev/… --to …` or `--output …`. The live system does not mount internal disks. `--boot-mode auto` is refused until a headless acquire exists. The ISO is not signed; check the `.sha256` file.

UEFI firmware can rewrite a damaged backup GPT on any disk it can see (OVMF did this in testing). Boot the evidence machine in legacy BIOS mode, or put the disk behind a write blocker, when the partition table must stay untouched, and hash the image you acquire.

## Generating an agent

```bash
# Host-only embed: agent opens HTTPS control on collect.example.com:443
fetchy generate-agent --os windows --arch amd64 \
  --server collect.example.com --key-file case.key \
  --profile full-disk --mode auto --output agent.exe \
  --connections 4 --piece-size 4 --block-size 256

# Pin a collector port
fetchy generate-agent --os linux --arch arm64 \
  --server collect.firm.com:9443 --key-file case.key \
  --profile triage --output agent-linux

# Reverse-connect relay as --server
fetchy generate-agent --os windows --arch amd64 \
  --server relay.example.com --key-file acme.key --slot lab-ams \
  --case 2026-001 -o agent.exe
```

`--server` is `host` or `host:port`. Host-only is the agility path; `:port` remains a pin. If a redirector, reverse-connect relay, or Cloudflare Spectrum sits in front, `--server` is that public hostname only. For a relay, also pass `--slot` (same as send). Omitted connection/piece/block flags use agent defaults (same as send: 4 / 4 MiB / 256 KiB). Keepalive on a generated agent is 120 s. The agent logs the front host only, never a backend. Generated agents hold idle OS sleep for the run (no `--allow-sleep` on the agent).

## Relay (double NAT)

`fetchy redirect` **dials** a collector. If that collector is also behind NAT, use `fetchy relay` instead: both sides dial a public host. The relay never holds a customer PSK. Full steps: [HOWTO-relay.md](HOWTO-relay.md).

```bash
install -d -m 700 /etc/fetchy/tokens
fetchy tokengen --output /etc/fetchy/tokens/lab-ams.token

# public VPS (needs root or CAP_NET_BIND_SERVICE for 443/80)
fetchy relay --front tcp/443,tcp/80 --token-dir /etc/fetchy/tokens

# NAT’d collector — exclusive with --port / --listen
fetchy receive --key-dir /etc/fetchy/keys --output /data/incoming \
  --relay relay.example.com --token-file /etc/fetchy/lab-ams.token

fetchy send ./image.dd --to relay.example.com --key-file acme.key \
  --slot lab-ams --case 2026-001
```

`tokengen` writes a labeled file (`fetchy-relay-token-v1` then entropy). `--key-dir` refuses that magic. `--token-dir` refuses a bare PSK. Tokens and keys load at process start; restart after adding a file.

`--slot` is the token filename stem. Omit it only when a single collector is parked on that relay. `acquire --to` and `generate-agent --server` take the same hostname and `--slot`.

`fetchy get` has no `--slot` yet.

systemd: `deploy/fetchy-relay.service`.

## Example Workflows

### Forensic image collection

Receiver:

```bash
fetchy receive --key-file transfer.key -o /evidence/case-001/
# or: fetchy receive -p 9000 --key-file transfer.key -o /evidence/case-001/
```

Sender (or agent):

```bash
fetchy genkey > /tmp/transfer.key
fetchy send /path/to/image.dd --to collector.example.com --key-file /tmp/transfer.key
# or pin: --to collector.example.com:9000
```

Verify:

```bash
ls /evidence/case-001/.fetchy-state/*.manifest.json
fetchy verify /evidence/case-001/ --manifest /evidence/case-001/.fetchy-state/<id>.manifest.json
```

### OS image distribution

```bash
# Targets
fetchy receive -p 9000 -k "deployment-key" -o /images/ --once

# Image server
fetchy send ./golden-image/ --to workstation1:9000 --key "deployment-key"
```

## Troubleshooting

### Connection refused

- Host-only `--to host` must reach TCP/443 on that host (control). A failure here is permanent; Fetchy does not walk other ports.
- For a pin, confirm `receive` is listening on the port in `--to host:port`
- Check host firewalls allow 443 (host-only) or the pinned TCP port
- If the receiver cannot bind 80/443, use `--listen` high ports and a matching `--to host:port` pin
- Double NAT: collector must `--relay` a public `fetchy relay`, and `--to` must be that relay hostname (not the collector)

### Authentication failed

- Sender and receiver must use the same PSK (same file bytes)
- Check for trailing whitespace in key files
- On `--key-dir`: `--key-id` (or the `.key` basename) must match a loaded file; restart after adding a key
- Old senders (SNI localhost) need `default.key`
- Relay park handshake fails: token file on the collector does not match `--token-dir` (restart `relay` after adding a token)
- `key-dir … looks like a relay token`: a `.token` was copied into `--key-dir`; use `--token-dir`
- `not a .token file`: a customer PSK was passed as `--token-file`

### Transfer restarts from the beginning

- Confirm `--output` is the same directory as the interrupted run
- Confirm the dest files were not truncated or overwritten
- Look under `<output>/.fetchy-state/` for bitfield/sidecar/manifest files

### Transfer stalls

- Default keepalive is 120 s; a silent peer is torn down after 180 s idle
- Check disk space on the receiver (the free-space preflight is still a writability check, not a byte count)
- `--connections 1` can help isolate a single-stream problem
- Through a relay: confirm the collector is parked (`Relaying via … slot=…`) before send; a missing `--slot` on a multi-collector relay never matches

### Sender gone / machine slept

- Receiver log `transfer incomplete: sender gone` usually means the field box idle-slept, lost power, or the process was killed
- From 1.4.1, `send` / `acquire` / `get` and generated agents hold idle OS sleep until they exit. Lid-close and the Sleep button still suspend
- From 1.4.2, a resume with a long already-have prefix prints `Resume scan` on the sender (local read rate / ETA) instead of a frozen rx/tx bar when the source cannot seek
- From 1.4.3, file resume seeks past the have-prefix even with `--digest`; dest is hashed when the transfer completes (`fetchy verify` still checks piece hashes). The source digest continues from saved hash state, so it is compared too
- From 1.4.4, `send --persist` (and acquire `--to --persist`) redials with backoff through ISP drops until the bitfield is full. Ctrl-C still cancels. Lid-close and power-off still stop the process
- Re-run the **same** command (same `--to`, `--key-file`, `--case`). Finished pieces are not resent
- `--allow-sleep` disables the hold (lab VMs you intend to suspend)
