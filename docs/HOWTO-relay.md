# HOWTO: reverse-connect relay (double NAT)

Share this with operators who run a public rendezvous. Customer PSKs
stay on the collector and in the field. The relay only has **tokens**.

## Redirect or relay

| Collector | Command |
|---|---|
| Public, or reachable from a VPS you control | `fetchy redirect --backend collector` |
| Behind NAT / inbound firewall (cannot be dialed) | `fetchy relay` + `receive --relay` |
| Public, senders also dial it | neither; `receive` binds 80/443 |

`redirect` **dials** `--backend`. That is why it cannot reach a NAT’d
collector. Cloudflare Spectrum TCP passthrough is the anycast option for
the redirector case, not for double NAT.

## Two secrets

| File | Command | Who holds it |
|---|---|---|
| `acme.key` | `fetchy genkey` | field + collector |
| `lab-ams.token` | `fetchy tokengen` | collector + relay operator |

Do not put tokens in `--key-dir`. Do not put keys in `--token-dir`.
Do not give a token to the field.

Token file (mode 0600):

```
fetchy-relay-token-v1
<base64 of 32 random bytes>
```

`--key-dir` refuses that header. `--token-file` / `--token-dir` refuse a
file without it (a customer PSK is not a token).

## Layout

```
/etc/fetchy/tokens/        # mode 0700, on the **relay**
  lab-ams.token
  lab-nyc.token
```

```
# collector (NAT)
/etc/fetchy/lab-ams.token  # copy of that one file
/etc/fetchy/keys/          # customer PSKs as usual
```

The filename stem is the **slot** (`lab-ams`). Senders pass `--slot lab-ams`.

## Enroll a collector

1. On the relay (or a laptop, then copy both ways):

   ```bash
   install -d -m 700 /etc/fetchy/tokens
   fetchy tokengen --output /etc/fetchy/tokens/lab-ams.token
   chmod 600 /etc/fetchy/tokens/lab-ams.token
   ```

2. Copy **that file** to the collector. Restart or start the relay
   (tokens load at start only):

   ```bash
   fetchy relay --front tcp/443,tcp/80 --token-dir /etc/fetchy/tokens
   ```

   Binding 443/80 needs root or `CAP_NET_BIND_SERVICE`. systemd:
   `deploy/fetchy-relay.service`. One-token relay: `--token-file` instead
   of `--token-dir` (they cannot be combined).

3. Collector (no public bind). `--relay` cannot be combined with
   `--port` or `--listen`:

   ```bash
   fetchy receive --key-dir /etc/fetchy/keys --output /data/incoming \
     --relay relay.example.com --token-file /etc/fetchy/lab-ams.token
   ```

   `--slot` defaults to the token filename stem. Override only when the
   filename is not the slot id.

4. Field — `--to` is the **relay** hostname. Same customer key as today:

   ```bash
   fetchy send ./image.dd --to relay.example.com --key-file acme.key \
     --slot lab-ams --case 2026-001
   fetchy acquire --disk /dev/sda --to relay.example.com --key-file acme.key \
     --slot lab-ams --case 2026-001
   fetchy generate-agent --os windows --arch amd64 \
     --server relay.example.com --key-file acme.key --slot lab-ams \
     --case 2026-001 -o agent.exe
   ```

   If the relay has only one collector parked, `--slot` can be omitted.

## Failover: more than one relay

A collector can park on several relays at once, so it stays reachable when
one relay, its host or its uplink goes down:

    fetchy receive --relay relay-a.example.com,relay-b.example.com --token-file lab-ams.token -o /evidence

Every relay must hold the collector's token (`fetchy relay --token-dir ...`
on each). The collector redials each relay with backoff on its own; it only
fails at start if every relay refuses it.

Senders list the other relays with `--relay-fallback`:

    fetchy send ./image.dd --to relay-a.example.com --relay-fallback relay-b.example.com       --slot lab-ams --key-file acme.key --persist

If `--to` cannot be reached, the sender tries the fallbacks in order. With
`--persist`, a transfer whose relay drops mid-way redials (the relay that
worked last first, then the others) and resumes through the next relay from
the pieces already on the collector. The data stays end-to-end encrypted with
the customer key whichever relay carries it.

## Rotate or revoke

- Rotate: new `tokengen` for that slot, copy to the collector, restart
  `relay` (tokens load at start).
- Revoke: delete `lab-ams.token` on the relay and restart. That collector
  cannot park. Customer keys are unchanged.

## Limits (1.4.0)

- TCP only (`tcp/443,tcp/80`). No QUIC/UDP splice.
- One `receive` process = one slot. No collector `--token-dir`.
- `fetchy get` has no `--slot` yet (depot pull through a relay will not
  route). Use send/acquire/generate-agent.
- The peer address on the collector is the relay, not the sender
  (no PROXY protocol).

## Checks

| Symptom | Usual cause |
|---|---|
| Park handshake fails | Token file does not match `--token-dir`; forgot restart |
| Sender hangs / no park | Collector not running `--relay`, or wrong `--slot` |
| `key-dir looks like a relay token` | Token file dropped into `--key-dir` |
| `not a .token file` | Customer PSK passed as `--token-file` |
| TLS PSK mismatch | Customer `--key-file` does not match the collector |
| `cannot combine --relay with --port` | `--relay` replaces local listen |

See also: `fetchy relay --help`, `fetchy tokengen --help`,
`fetchy receive --help`, [HOWTO-keys.md](HOWTO-keys.md).
