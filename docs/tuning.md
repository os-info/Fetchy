# Tuning for long-distance links

Fetchy works with default host settings, but on a high-latency link (for
example Europe to the US, about 100 ms round trip) the kernel's TCP buffer
limits can cap each connection well below what the link carries. This page
explains the settings, gives recommended values, and lists the operational
defaults to use until the faster send pipeline ships.

Changing kernel settings needs root and affects every program on the host.
Only change hosts you administer, and agree changes to collector hosts with
the collector's owner first. Fetchy never changes these settings itself.

## Why buffers matter

A TCP connection can have at most one buffer's worth of data in flight per
round trip. The most one connection can move is roughly:

    throughput ≈ buffer size / round-trip time

With a 4 MiB limit and a 100 ms round trip that is about 42 MB/s per
connection, whatever the link speed. A 1 Gbit/s link at 100 ms needs about
12.5 MB in flight (the bandwidth-delay product), and a 10 Gbit/s link about
125 MB. Linux grows each socket's buffer automatically, but only up to the
maximum in `net.ipv4.tcp_rmem` (receive) and `net.ipv4.tcp_wmem` (send).
Many distributions ship a 4 MiB `tcp_wmem` maximum.

QUIC (the UDP data path) is limited by `net.core.rmem_max` and
`net.core.wmem_max` instead, because quic-go sets its socket buffer sizes
explicitly. quic-go asks for about 7 MiB; with the common 4 MiB limit it
gets less and logs a warning.

## What was measured

On a test host with a simulated 100 ms round trip, one 1 GiB file,
default Fetchy settings (4 connections, 4 MiB pieces), TCP path:

| Setting | Fetchy | Plain TCP, 1 connection | Plain TCP, 4 connections |
|---------|--------|-------------------------|--------------------------|
| Default (`tcp_wmem` max 4 MiB) | 16.3 MB/s | 37.4 MB/s | 124.4 MB/s |
| `tcp_rmem` / `tcp_wmem` max 64 MiB | 26.6 MB/s | 184.8 MB/s | 267.9 MB/s |

Fetchy's own send pipeline is the larger limit today (it keeps only two
pieces in flight), so raising the buffers gives a moderate gain now and a
large one once the pipeline is widened. Single runs; treat differences under
about 15% as noise. BBR and QUIC were not measured.

## Check the current values (Linux)

    sysctl net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.core.rmem_max net.core.wmem_max

`tcp_rmem` and `tcp_wmem` print three numbers: minimum, default and maximum.
The maximum is the one that matters here.

On Linux, `fetchy send` and `fetchy receive` print a one-line note at start
when the `tcp_rmem` or `tcp_wmem` maximum is below 16 MiB. It only reads
`/proc/sys`; it changes nothing.

## Recommended values (Linux)

For senders and collectors that move data over long or fast links:

| Setting | Recommended | Why |
|---------|-------------|-----|
| `net.ipv4.tcp_rmem` | `4096 131072 67108864` | receive window can grow to 64 MiB |
| `net.ipv4.tcp_wmem` | `4096 16384 67108864` | send buffer can grow to 64 MiB |
| `net.core.rmem_max` | `16777216` | room for quic-go's receive buffer (QUIC path) |
| `net.core.wmem_max` | `16777216` | room for quic-go's send buffer (QUIC path) |

Only the maximum grows; the minimum and default stay small, so idle
connections do not use more memory. A busy connection uses more memory only
when the link needs it.

Try them until the next reboot:

    sudo sysctl -w net.ipv4.tcp_rmem="4096 131072 67108864" \
        net.ipv4.tcp_wmem="4096 16384 67108864" \
        net.core.rmem_max=16777216 net.core.wmem_max=16777216

Keep them across reboots in `/etc/sysctl.d/90-fetchy.conf`:

    net.ipv4.tcp_rmem = 4096 131072 67108864
    net.ipv4.tcp_wmem = 4096 16384 67108864
    net.core.rmem_max = 16777216
    net.core.wmem_max = 16777216

then run `sudo sysctl --system`.

Both ends matter: the receiver's `tcp_rmem` limits what the sender may put
in flight, and the sender's `tcp_wmem` limits what it can keep in flight.

Optional, not measured with Fetchy: the BBR congestion control
(`net.ipv4.tcp_congestion_control = bbr` with `net.core.default_qdisc = fq`)
usually does better than the default Cubic on long paths with some packet
loss. Check that the kernel offers it first
(`sysctl net.ipv4.tcp_available_congestion_control`).

## macOS and Windows

macOS: check `sysctl kern.ipc.maxsockbuf net.inet.tcp.autorcvbufmax
net.inet.tcp.autosndbufmax`. If the auto-tuning maxima are 4 MiB or less,
the same per-connection limit applies.

Windows: receive window auto-tuning should be `normal` (the default). Check
with `netsh interface tcp show global`.

## Receiver credit

Besides the kernel buffers, Fetchy has its own flow control: the receiver
grants the sender *credit*, the number of bytes it may have in flight that
the receiver has not yet verified. Credit comes back as each piece is
verified. If the grant is smaller than the bandwidth-delay product, senders
stop and wait for it even when the link and the buffers have room.

The receiver grants 16 MiB per connection at join, at least four pieces,
and at most 256 MiB:

| Connections | 4 MiB pieces | 16 MiB pieces |
|-------------|--------------|---------------|
| 1 | 16 MiB | 64 MiB |
| 4 (default) | 64 MiB | 64 MiB |
| 8 | 128 MiB | 128 MiB |
| 16 | 256 MiB | 256 MiB |

Earlier versions granted 4 MiB per connection, capped at 64 MiB. At 100 ms
round trip with 4 connections, senders then spent most of the transfer
waiting for credit.

Memory: credit does not size the receiver's heap. The receiver reads one
block frame per connection at a time, writes it straight to disk, and reads
one piece back to verify it, so its own memory stays at about connections ×
block size plus one piece per verifying connection whatever the grant. The
bytes credit lets into flight sit in kernel socket buffers (bounded by
BTtcp_rmemBT/BTtcp_wmemBT) and on the wire. The 256 MiB cap bounds how much a
single sender can have outstanding against one receiver.

Mixed versions: a sender older than this change caps its outstanding credit
at 64 MiB, so it simply uses less of a larger grant. A newer sender talking
to an older receiver gets that receiver's smaller grant. Nothing to
configure either way.

Measured on a test host (512 MiB file, simulated round trip on loopback, single
runs, host shared with other jobs, load average 4–17 during the runs).
"Integration" is a build with all pending performance changes merged; on its
own this change does not help, because the older send pipeline keeps only
two pieces in flight:

| Round trip | Connections | This change alone, before → after | Integration, before → after |
|------------|-------------|-------------------------------|-----------------------------|
| 50 ms | 1 | 28.8 → 23.9 MB/s | 54.6 → 48.5 MB/s |
| 50 ms | 4 | 31.6 → 30.4 MB/s | 106.5 → 103.6 MB/s |
| 50 ms | 16 | 17.0 → 15.2 MB/s | 122.2 → 133.4 MB/s |
| 100 ms | 1 | 16.8 → 17.7 MB/s | 32.1 → 32.4 MB/s |
| 100 ms | 4 | 16.1 → 15.1 MB/s | 55.1 → 81.6 MB/s |
| 100 ms | 16 | 7.7 → 7.6 MB/s | 63.6 → 69.2 MB/s |

At 100 ms with 4 connections the integration sender's writers spent 14.1 s
(summed) waiting for credit before and none after. Differences under about
15% are noise on this host.

## Operational defaults

Until the faster send pipeline ships:

- Keep the defaults: 4 connections (`--connections 4`) and 4 MiB pieces
  (`--piece-size 4`). More connections do not help today, and 16 is slower.
- Do not use `--piece-size 16` unless the receiver runs a Fetchy release
  that sizes credit from the piece size. Older receivers grant only 4 MiB
  per connection, and two 16 MiB pieces in flight can each hold half of it
  and stall until the 30 s piece deadline (3.6 MB/s measured at 100 ms).
- Do not rely on `--compress` or `--rate-limit`. Both are accepted but not
  applied on the v2 data plane.
- Expect about 15–20 MB/s per send at 100 ms round trip with default host
  settings. Several sends in parallel (separate cases) scale roughly
  linearly until the link or the disk is full.
- `send --persist` redials after a drop with a backoff of 2 s, 5 s, 15 s,
  30 s, 1 min, then at most 2 min (with up to 20% jitter), so a transfer
  continues within about two minutes of the network coming back.

See the [Usage Guide](USAGE.md) for every flag and how resume works.
