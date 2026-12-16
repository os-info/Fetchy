package i18n

// English command man pages. CLI aliases these; catalogs key off the same text.

const SendLongEN = `Send a file or directory to a Fetchy receiver (protocol v2).

The path argument is a file or a directory. Directories are walked; relative
paths inside the tree are preserved on the receiver. Re-run the same command
to resume: the receiver reconstructs a have-bitfield from on-disk piece
hashes and only missing pieces are sent.

Addressing
  --to host          Open HTTPS control on host:443 and negotiate a data path
                     (tcp/443, tcp/80, quic/443, or https-mux). Failure to
                     reach :443 is fatal; Fetchy does not try other ports.
  --to host:port     Dial that TCP port only (no pathfind).

Authentication
  The PSK must match the receiver. Prefer --key-file. --key prints a warning
  because the secret appears in ps. BH_PSK is read when both flags are empty.
  The key file is used as-is (trailing newline stripped). genkey output is
  valid. Minimum 16 bytes.
  --key-id ID  SNI tenant name for a --key-dir collector. Default is the
               --key-file basename without .key (acme.key → acme). Omit for
               1.2.x single-key collectors.
  A teammate enrolls you by handing a copy of that customer's .key file
  (same bytes as on the collector). See docs/HOWTO-keys.md.
  --slot ID  Collector slot on a fetchy relay (optional if the relay has
             one collector). Not a password. See docs/HOWTO-relay.md.
  --relay-fallback HOST  Another relay the collector parks on, tried in order
             when --to cannot be reached (repeatable). See docs/HOWTO-relay.md.

Case tag
  --case TAG   Optional. Letters, digits, hyphen, underscore; max 128.
               Written on the manifest. The receiver stores the transfer under
               <output>/<TAG>/ (and resume state there). Use the same --case
               to resume. Without --case, files land in --output as usual.
               --case is not a credential; anyone with the PSK can pick any tag.

Data plane
  --connections N    Parallel TLS streams (default 4, range 1-16).
  --piece-size MiB   Power of two, 1-16 (default 4 MiB).
  --block-size KiB   Power of two, 16-1024, not larger than the piece
                     (default 256 KiB).
  --keepalive SEC    Length-0 write after this much silence (default 120;
                     0 disables).
  --digest LIST      Whole-file forensic hash after the transfer: sha256,
                     sha3-256, or both comma-separated. Printed on both sides.
  --log PATH         Write a JSON transfer record at the end of the run
                     (user, host, UTC start/end, path, case, dest, transfer
                     id, digests). Directory PATH gets a timestamped file.
                     Does not log the PSK. The collector always writes its
                     own record; this flag is only the sender copy.
  --exclude GLOB     Directory send only. Repeatable. Skip names or
                     globs (*.tmp, .git, logs). Quote globs from the
                     shell. Not applied unless you pass the flag;
                     forensic drops keep .git unless you exclude it.
  --chunk-size       Removed. Use --piece-size and --block-size.
  --rate-limit RATE  Cap on all data connections together, bytes per
                     second in binary units (512KB, 10MB = 10 MiB/s;
                     minimum 16KB). Applies to the sender only.
  --compress lz4     Per-block LZ4, only on blocks where it pays. Off by
                     default (auto and on mean lz4; none turns it off).
                     Hashes stay over the original bytes. An older
                     receiver gets plain blocks and a note is printed.
  --skip-zero        All-zero blocks travel as a short header; the
                     receiver writes the zeros. Off by default.

Resume
  Any drop (Ctrl-C, idle timeout, NAT reset, path fail) is the same: dest
  bytes and <output>/.fetchy-state/ stay. Re-run the same send (same path,
  --to, --case). The receiver keys resume by the files, not the transfer
  UUID, and ACKs pieces it already has. Mid-send path loss reconnects up
  to 8 times without you re-running.

  --persist keeps that send running through ISP drops: backoff redial
  (2s … 2m) until every piece is have, or you Ctrl-C. Bad key and dest
  I/O still exit. Lid-close and power-off still stop the process.

  On resume the sender seeks past the contiguous already-have prefix and
  sends only missing pieces. --digest does not re-read that prefix; dest is
  hashed when the transfer completes. If the source is not seekable, the
  sender still scans sequentially and prints a Resume scan line.

Signals
  SIGINT / SIGTERM cancel the send. Partial dest state is kept for resume.

Idle sleep
  send holds idle OS sleep until it exits (Windows, macOS, Linux). The
  screen may still blank. Closing the lid or choosing Sleep still works.
  --allow-sleep turns this off.

See also
  fetchy receive --help, fetchy verify --help, fetchy genkey --help`

const AcquireLongEN = `Collect what the examiner can already read. Logical copy of files is
fetchy send. This command is physical image, live triage, or (Linux)
experimental memory.

Profiles
  full-disk   Raw image of --disk (default). --disk is required.
  triage      Pack live artifacts (hives, logs, history) into a tar.gz.
              --disk is not required. On Windows, VSS is used so locked
              registry hives can be copied.
  memory      Linux only: dump /proc/kcore or /dev/mem. Experimental.
              Windows and macOS refuse this profile (need a signed
              driver / kext — out of scope).
  all         Memory if Linux, then triage, then full-disk. Off Linux
              memory is skipped, not faked.

Destination
  --output PATH   Local file. For all: PATH is the disk image; triage
                  is PATH with .triage.tar.gz, memory is .memory.raw.
  --to HOST       Same v2 send path as fetchy send. Remote full-disk is
                  always raw. --format is local only (raw, split, aff4).

--list-disks prints devices and exits; it does not require a key.
--disk must be a path from that list (blocks arbitrary file reads as
root). Linux /dev/sda; Windows \\\\.\\PhysicalDrive0.

--case is recorded on the local report and, for a remote acquire, on the
wire manifest so the receiver stores files under <output>/<case>/.
Remote disk name is disk-image-<case>.raw (or disk-image.raw).

Encryption is detected (BitLocker / FileVault / LUKS) and written on the
report. Fetchy does not unlock volumes.

SIGINT / SIGTERM stop the read and write a report when possible.

Idle sleep is held for the run (same as send). --allow-sleep turns this
off. --list-disks does not hold sleep.

See also
  fetchy send --help, fetchy generate-agent --help, fetchy recover --help`

const GetLongEN = `Pull a file from a Fetchy locker (receive --depot) over the same TLS path
as send. The field box always dials out, so this works through
fetchy redirect and Cloudflare Spectrum.

  --from HOST      Same addressing as send --to (host or host:port).
  --list           Print locker paths (d/f, size, path). No download.
  --output DIR     Where to write the file (default .).
  --key-file, --key-id   Same as send.

--depot on receive is a read-only tree. get cannot write into the locker.
Paths cannot escape that root.

Idle sleep is held for the run (same as send). --allow-sleep turns this
off.

See also
  fetchy receive --help, fetchy send --help, fetchy redirect --help`

const GenerateLongEN = `Build a standalone Fetchy agent with the collector address, PSK, and
optional case tag compiled in. The on-site user runs the binary with no
flags (double-click on Windows). It discovers disks, acquires per
--profile, and sends to --server.

--server is host or host:port (same addressing as send --to). Host-only
opens HTTPS control on :443. The agent logs that front host only, never
a backend address.

Three build modes
  Default              Compile with the Go toolchain on this machine.
  --build-template     Compile a placeholder binary for later --patch.
  --patch FILE         Stamp config into a template (no Go required).

--key / --key-file are the same PSK as receive. --case is embedded and
sent on the wire so the collector writes <output>/<case>/.

Profiles: full-disk, triage, memory (Linux experimental), all.
  On Windows/macOS, --profile memory is rejected. --profile all is
  triage + full-disk (memory is skipped, not faked).
Modes: auto, interactive, headless.

Omitted --connections / --piece-size / --block-size use send defaults
(4 / 4 MiB / 256 KiB). Agent keepalive is 120s.

The agent holds idle OS sleep until it exits (same as send). There is no
--allow-sleep on the generated binary.

See also
  fetchy acquire --help, fetchy send --help, fetchy genkey --help`
