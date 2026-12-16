package cli

import "github.com/os-info/Fetchy/internal/i18n"

// Long help is the built-in man page: fetchy <command> --help.
// Keep flag lists here in prose; cobra still prints the generated FLAGS section.
// These English strings are i18n.T keys (see internal/i18n/catalog_ru.go).

const (
	rootShort     = "Encrypted, resumable large-file and disk-image transfer"
	sendShort     = "Send a file or directory to a receiver"
	receiveShort  = "Listen for incoming transfers and write them to disk"
	acquireShort  = "Image a local disk or collect triage/memory to a file or a receiver"
	genkeyShort   = "Generate a pre-shared key file"
	tokengenShort = "Generate a relay token file (not a customer PSK)"
	verifyShort   = "Check dest files against a receiver manifest"
	generateShort = "Build a click-to-run agent with embedded collector config"
	recoverShort  = "Extract NTFS $MFT, carve, or read sectors from a volume"
	getShort      = "Pull a file from a receive --depot locker"
	redirectShort = "Splice front TCP ports to a backend collector (no PSK)"
	relayShort    = "Public rendezvous both NAT'd sides dial out to (no customer PSK)"
	versionShort  = "Print version, git commit, and build time"
	docsShort     = i18n.DocsShortEN
)

var sendLong = i18n.SendLongEN

const sendExample = `  # Host-only: control on :443, then whatever the receiver bound
  fetchy send myfile.zip --to collect.example.com --key-file ~/.fetchy/key

  # Pin a single TCP port
  fetchy send ./data --to 192.168.1.10:9000 --key-file mykey.txt

  # Tag the drop so the collector writes <output>/2026-001/
  fetchy send ./evidence.bin --to fetchy.osinfo.com --key-file ~/.fetchy/key --case 2026-001

  # Four streams and a dest-side digest
  fetchy send ./image.dd --to collect.example.com --key-file key --connections 4 --digest sha256,sha3-256

  # Sender chain-of-custody file (receiver always logs on its side)
  fetchy send ./image.dd --to collect.example.com --key-file key --digest sha256 --log ./logs/

  # Through a listening post or Cloudflare Spectrum (front hostname only)
  fetchy send ./image.dd --to collect.osinfo.com --key-file key

  # Folder drop, skip junk
  fetchy send ./case --to collect.example.com --key-file key --exclude '.git' --exclude '*.tmp'

  # Tenant on a --key-dir collector (acme.key → --key-id acme)
  fetchy send ./image.dd --to collect.example.com --key-file acme.key --case 2026-001`

const receiveLong = `Listen for Fetchy v2 senders (TLS 1.3 + PSK) and write files to --output.

Without --once the process stays up: it prints Transfer complete, then
Waiting for sender...  Use this on a collector. --once exits after one
transfer (handy for scripts).

Listen profile
  Default (no --port / --listen):
    tcp/443, tcp/80, udp/443, and tcp/9443 if the privileged ports fail.
  443 is HTTPS control (pathfind) plus mux. 80 and QUIC/443 are data
  candidates. 9443 is the unprivileged fallback so an unprivileged
  receive still binds something.
  --port N         Pin one TCP port; no pathfind control.
  --listen SPEC    Explicit list, e.g. tcp/18443,tcp/18080 or tcp/443,udp/443.
  --port and --listen cannot be combined.
  Binding 80/443 needs root or CAP_NET_BIND_SERVICE. If those fail, senders
  must pin --to host:9443 (or whatever did bind). Host-only --to host still
  requires 443.

Relay (double NAT)
  When this collector cannot be dialed, reverse-connect to a public
  fetchy relay instead of binding 80/443:
    --relay HOST         Relay hostname (or host:port). Exclusive with
                         --port and --listen. Comma-separate several
                         relays to park on each (failover).
    --token-file PATH    Labeled token from fetchy tokengen. Not a PSK.
    --slot ID            Optional; default is the token filename stem.
  Senders use --to RELAY_HOST --slot ID and the customer --key-file,
  and --relay-fallback OTHER_RELAY for each further relay.
  The relay never gets a *.key. See docs/HOWTO-relay.md.

Authentication
  Single-key: --key-file, --key, or BH_PSK. Every sender uses that same key.
  Multi-PSK: --key-dir DIR of *.key files (non-recursive). One file per
  customer; the stem is the id (acme.key → acme). Ids: letters, digits,
  dot, hyphen, underscore; 1-63 chars; not localhost.
  The sender sets --key-id (or names the file acme.key). Files land under
  <output>/<key-id>/[<case>/]. --case is never a password.
  Old senders (SNI localhost) work only if default.key is present.

Enrolling a customer
  1. fetchy genkey --output /etc/fetchy/keys/acme.key   (mode 0600)
  2. Restart receive (keys load at start; no SIGHUP reload).
  3. Confirm the listen line shows keys=N.
  4. Hand that same file to the field out of band. Never put it on a
     redirector, in git, or in --depot.
  5. Field: fetchy send PATH --to FRONT --key-file acme.key --case TAG
     (basename sets --key-id). Agents: generate-agent --key-file acme.key.
  Rotate: replace the file, restart, re-issue. Old agents fail until they
  get the new bytes. Remove: delete the file and restart.
  Team copy: docs/HOWTO-keys.md.

Output and resume
  Files go to --output, or --output/<case>/ when the sender set --case.
  Resume cache and the final manifest:
    <that-dir>/.fetchy-state/<resume-key>.journal   # finished pieces
    <that-dir>/.fetchy-state/<manifest-id>.manifest.json
    <that-dir>/.fetchy-state/transfers.jsonl   # always-on transfer records
  --depot DIR      Read-only tool locker on this same listener. Enables
                   fetchy get (and get --list) through the same host,
                   redirector, and key. Paths cannot leave DIR.

  Re-run receive on the same --output. Verify against the case directory
  when a tag was used:
    fetchy verify ./in/2026-001 --manifest ./in/2026-001/.fetchy-state/<id>.manifest.json

Concurrency
  --max-connections N   Cap on concurrent joins (default 16, max 256).
                        This counts TCP/QUIC/mux sockets, not customers.
                        Default send uses 4 joins, so 16 ≈ 4 overlapping
                        transfers. A public collector typically uses 64.

Signals
  SIGINT / SIGTERM stop listening. In-flight sessions are interrupted;
  resume state on disk is kept.

See also
  fetchy send --help, fetchy genkey --help, fetchy relay --help,
  docs/HOWTO-keys.md, docs/HOWTO-relay.md,
  deploy/fetchy-receive.service, fetchy verify --help`

const receiveExample = `  # Collector profile (needs privilege for 80/443)
  fetchy receive --key-file /etc/fetchy/key --output /data/incoming --max-connections 64

  # High ports when 80/443 cannot bind
  fetchy receive --listen tcp/18443,tcp/18080 --key-file mykey -o ./received

  # Pin one TCP port and exit after a single transfer
  fetchy receive --port 9000 --key-file mykey.txt --output ./received --once

  # Multi-customer collector (add a *.key, then restart this process)
  fetchy receive --key-dir /etc/fetchy/keys --output /data/incoming --max-connections 64
  fetchy genkey --output /etc/fetchy/keys/acme.key

  # Same listener also serves a tool locker (fetchy get)
  fetchy receive --key-file /etc/fetchy/key -o /data/incoming --depot /opt/fetchy/tools

  # NAT'd collector: reverse-connect to a public relay
  fetchy receive --key-dir /etc/fetchy/keys --relay relay.example.com \
    --token-file /etc/fetchy/lab-ams.token --output /data/incoming`

var acquireLong = i18n.AcquireLongEN

const acquireExample = `  fetchy acquire --list-disks

  # Local raw image plus report JSON
  fetchy acquire --disk /dev/sda --output image.raw --case 2026-001 --examiner Ada

  # Live triage (no --disk)
  fetchy acquire --profile triage --output triage.tar.gz --case 2026-001

  # Stream a disk to a public collector
  fetchy acquire --disk /dev/sda --to fetchy.osinfo.com --key-file case.key --case 2026-001

  # Pin a collector port
  fetchy acquire --disk /dev/sda --to collector:9443 --key-file case.key`

const genkeyLong = `Create a cryptographically random pre-shared key for Fetchy.

The file (or stdout) holds an encoding of the random bytes: base64 by
default, hex with --hex. Fetchy uses those characters as the PSK (it does
not decode them again). Both sides must have the same file contents.

Default length is 32 bytes of raw entropy (before encoding). Minimum 16,
maximum 1024. --output writes mode 0600. Prefer that over copying from
a terminal scrollback.

Distribute the file with the sender or embed it with generate-agent.
Do not commit it. Rotating a collector key breaks every outstanding
sender and agent until they get the new file.

For a multi-PSK collector write the file into the key directory, then
restart receive (keys load at start):

  fetchy genkey --output /etc/fetchy/keys/acme.key

The stem is the tenant id (acme). Not localhost. See docs/HOWTO-keys.md.

See also
  fetchy receive --help, fetchy send --help, fetchy generate-agent --help,
  docs/HOWTO-keys.md`

const genkeyExample = `  fetchy genkey --output /etc/fetchy/key
  chmod 600 /etc/fetchy/key

  fetchy genkey --output /etc/fetchy/keys/acme.key
  fetchy genkey --hex --output case.key
  fetchy genkey --length 64 > mykey.txt`

const tokengenLong = `Create a labeled relay token. This is not a customer PSK.

The file starts with fetchy-relay-token-v1 so receive --key-dir will
refuse it. The stem is the collector slot id (lab-ams.token → lab-ams).
Copy the file to that collector and to the relay --token-dir only.
Do not give it to the field. Do not put it in --key-dir.

Default length is 32 bytes of raw entropy (before encoding). Minimum 16,
maximum 1024. --output writes mode 0600.

See also
  fetchy relay --help, fetchy receive --help, docs/HOWTO-relay.md`

const tokengenExample = `  fetchy tokengen --output /etc/fetchy/tokens/lab-ams.token
  chmod 600 /etc/fetchy/tokens/lab-ams.token

  fetchy tokengen --hex --output lab-nyc.token`

const verifyLong = `Check that files on disk match a receiver-written manifest.

After a successful transfer the receiver writes
  <dir>/.fetchy-state/<manifest-id>.manifest.json
where <dir> is --output or --output/<case>. Point verify at that directory
and that manifest. Piece hashes and optional whole-file digests are
compared. Mismatches and missing files are errors.

<path> is a directory (compare every file in the manifest) or a single
file. --verbose lists each file; --quiet prints only failures.

See also
  fetchy receive --help, fetchy send --help`

const verifyExample = `  fetchy verify ./received --manifest ./received/.fetchy-state/<id>.manifest.json
  fetchy verify ./received/2026-001 --manifest ./received/2026-001/.fetchy-state/<id>.manifest.json --verbose`

var generateLong = i18n.GenerateLongEN

const generateExample = `  fetchy generate-agent --os windows --arch amd64 \
    --server collect.example.com --key-file case.key \
    --profile full-disk --mode auto --case 2026-001 --output agent.exe

  fetchy generate-agent --os linux --arch arm64 \
    --server collect.firm.com:9443 --key-file case.key \
    --profile triage --output agent-linux

  # Embed the front hostname, never the DC collector
  fetchy generate-agent --server collect.osinfo.com --key-file case.key -o agent`

const recoverLong = `Forensic recovery from a raw volume: NTFS $MFT, deleted entries, carving,
or raw sector ranges. One operation per invocation.

Operations
  --extract-mft      Copy $MFT from --volume to --output or --to
  --scan-deleted     List deleted MFT rows (--mft-file or live --volume)
  --recover-file N   Restore MFT entry N from --volume to --output
  --carve            Signature scan; write hits under --output-dir
  --read-sectors     Copy offset:length ranges to --output
                     (examples: 0:1M, 2G:512M)

--volume is a device (\\\\.\\C: or /dev/sda1). Remote streaming (--to plus
a key) uses the v2 sender, same as acquire.

See also
  fetchy acquire --help, fetchy send --help`

const recoverExample = `  fetchy recover --volume /dev/sda1 --extract-mft --output mft.bin
  fetchy recover --scan-deleted --mft-file mft.bin --extensions .pst,.ost
  fetchy recover --volume /dev/sda1 --recover-file 12345 --output recovered.pst
  fetchy recover --volume /dev/sda1 --carve --extensions .pst --output-dir ./carved/
  fetchy recover --volume /dev/sda1 --extract-mft --to collector:9443 --key-file key`

var getLong = i18n.GetLongEN

const getExample = `  fetchy get --list --from collect.osinfo.com --key-file key
  fetchy get win/winpmem.exe --from collect.osinfo.com --key-file key -o .`

const redirectLong = `Splice TCP from this machine to a Fetchy collector without terminating TLS.

This is the listening-post / VPS front. Senders and agents use this host
only (--to collect.example.com). They never see the backend address.
The PSK handshake still happens with the collector. The redirector does
not take a key.

  --front SPEC     Listen spec, TCP only (default tcp/443,tcp/80).
                   Front port N dials backend:N unless --backend is host:port
                   (then every front port uses that one collector port).
  --backend HOST    Collector hostname, or host:port to pin the origin port.
  --max-connections  Cap on spliced sockets (default 256, max 4096).

UDP/QUIC splice is not in this command. For anycast, Cloudflare Spectrum
TCP passthrough on 443 is the alternative; this binary is for a VPS.

Needs root or CAP_NET_BIND_SERVICE to bind 443/80.

See also
  fetchy receive --help, deploy/fetchy-redirect.service`

const redirectExample = `  # VPS in front of the public collector
  fetchy redirect --front tcp/443,tcp/80 --backend fetchy.osinfo.com

  # Front 443 only, collector pinned on 443
  fetchy redirect --front tcp/443 --backend fetchy.osinfo.com:443

  # Then senders use the front hostname only
  fetchy send ./image.dd --to collect.osinfo.com --key-file key`

const relayLong = `Public rendezvous for double NAT. Collectors reverse-connect with a
relay token and park sockets. Senders dial this host as --to. Fetchy
TLS (the customer PSK) is spliced through; this process never loads a
*.key file.

  --front SPEC       Listen spec, TCP only (default tcp/443,tcp/80).
  --token-dir DIR    *.token files, one per collector (slot = filename stem).
  --token-file PATH  Single token (exclusive with --token-dir).
  --max-connections  Cap on spliced sockets (default 256, max 4096).

Enroll a collector with fetchy tokengen. Copy that file to the collector
and this host only — not the field. Senders still use --key-file and
--slot <stem>. See docs/HOWTO-relay.md.

UDP/QUIC is not in this command. fetchy redirect remains the one-sided
front when the collector is dialable.

Needs root or CAP_NET_BIND_SERVICE to bind 443/80.

See also
  fetchy tokengen --help, fetchy receive --help, docs/HOWTO-relay.md`

const relayExample = `  fetchy tokengen --output /etc/fetchy/tokens/lab-ams.token
  fetchy relay --front tcp/443,tcp/80 --token-dir /etc/fetchy/tokens

  # collector (behind NAT)
  fetchy receive --key-dir /etc/fetchy/keys --relay relay.example.com \
    --token-file /etc/fetchy/lab-ams.token --output /data/incoming

  # field
  fetchy send ./image.dd --to relay.example.com --key-file acme.key --slot lab-ams`

const versionLong = `Print the version string, git commit, and UTC build time.

  fetchy version
  fetchy --version

Also prints that Fetchy is built by osinfo.com and licensed Apache-2.0.

Release archives set these via ldflags. A local make build
does the same from the current checkout.`

// docs help is translated (internal/i18n/catalog_cmd_docs.go); the manual
// it shows is English only.
const docsLong = i18n.DocsLongEN

const docsExample = `  fetchy docs keys
  fetchy docs --html fetchy-manual.html
  fetchy docs --man ./man && man ./man/fetchy-send.1`
