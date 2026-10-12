# HOWTO: customer keys on one collector

Share this file with teammates. It is the operator copy of
`fetchy receive --help` (Authentication / Enrolling a customer).

One public `receive` process. One PSK per customer. `--case` is a folder
tag, not a password. The redirector never gets a key. Neither does a reverse-connect relay
(`docs/HOWTO-relay.md`).

## Layout

```
/etc/fetchy/keys/          # mode 0700, owned by the receive user
  default.key              # old senders (SNI localhost) and 1.2.x
  acme.key                 # customer "acme"
  globex.key
```

```
<output>/<key-id>/                 # authenticated tenant
<output>/<key-id>/<case>/          # if the sender passed --case
<output>/<key-id>/.fetchy-state/   # or under <case>/ when a tag is set
```

A sender who authenticates as `globex` cannot write into `acme/` by
picking `--case acme`.

## Collector

```bash
install -d -m 700 /etc/fetchy/keys
# Transition from a single --key-file:
#   cp -a /etc/fetchy/key /etc/fetchy/keys/default.key
#   chmod 600 /etc/fetchy/keys/default.key

fetchy receive --key-dir /etc/fetchy/keys --output /data/incoming --max-connections 64
```

systemd: `deploy/fetchy-receive.service` (`--key-dir /etc/fetchy/keys`).
The listen line prints `keys=N`. Keys are read at start only.

`--key`, `--key-file`, and `--key-dir` are mutually exclusive.

## Enroll a customer

1. Pick an id: letters, digits, `.` `-` `_`, 1–63 characters. Not
   `localhost` (reserved for old clients).
2. Write the file on the collector (or generate on a laptop and copy it
   in). `genkey --output` is mode 0600.

   ```bash
   fetchy genkey --output /etc/fetchy/keys/acme.key
   chmod 600 /etc/fetchy/keys/acme.key
   ```

3. Restart receive. Copying a file into the directory is not enough.

   ```bash
   sudo systemctl restart fetchy-receive
   # listen line should show keys=N one higher
   ```

4. Hand **that same file** to the field out of band (ticket, encrypted
   mail, USB). Do not commit it. Do not put it on a redirector or a
   reverse-connect relay. Do not put it in `--depot`.
5. Field send / acquire / get / generate-agent:

   ```bash
   fetchy send ./image.dd --to collect.example.com --key-file acme.key --case 2026-001
   fetchy generate-agent --os windows --arch amd64 \
     --server collect.example.com --key-file acme.key --case 2026-001 -o agent.exe
   ```

   `--key-id` defaults to the basename (`acme.key` → `acme`). Pass
   `--key-id` only when the filename is not the id.

If a redirector, reverse-connect relay, or Cloudflare Spectrum sits in
front, `--to` / `--server` is that public hostname only. On a relay,
field kits also pass `--slot` (token stem). See [HOWTO-relay.md](HOWTO-relay.md).

## Rotate or revoke

- Rotate: overwrite `acme.key` with a new `genkey`, restart receive,
  re-issue the file. Outstanding senders and agents fail until they have
  the new bytes.
- Revoke: delete `acme.key` and restart. In-flight sessions using that
  PSK fail closed.

## Checks

| Symptom | Usual cause |
|---|---|
| Handshake fails, unknown SNI | File not loaded (forgot restart) or `--key-id` ≠ stem |
| Old 1.2.x / SNI localhost fails | No `default.key` |
| Auth failed, SNI looks right | Different file bytes (trailing space; wrong copy) |
| Files under `<output>/` not `<output>/acme/` | Collector still on `--key-file` |
| `key-dir …: no *.key files` | Empty dir or files not named `*.key` |

`fetchy` warns (does not refuse) if a key is group/world readable.

The key **id** is TLS SNI. It is visible on the path. The secret is the
file contents.

## See also

`fetchy receive --help`, `fetchy genkey --help`, `fetchy send --help`,
[USAGE.md](USAGE.md), [HOWTO-relay.md](HOWTO-relay.md),
`deploy/fetchy-receive.service`.
