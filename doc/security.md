# Security

What stamp-suite trusts, how it loads and rotates HMAC keys, which file
permissions it checks, and how the packaged service is restricted.

## Threat model

stamp-suite trusts the host's filesystem, kernel and clock. It does not trust
the network: routers and peers can drop, delay, reorder, duplicate or remark
packets. Anyone who holds a shared HMAC key can forge messages authenticated
with that key.

HMAC detects changes to the bytes it covers and rejects packets injected by
someone without the key. It does not encrypt traffic, prove that a packet is
fresh, stop flooding, or help against a compromised key holder. STAMP HMAC
does not cover IP headers.

### Reflection and amplification (open mode)

An open reflector will reply to spoofed source addresses. Restrict who can
reach it with network policy, and use authenticated mode on untrusted
networks.

For Type 12, the protected profile combines authenticated mode with
`--verify-tlv-hmac` and a key source, so the HMAC also covers the extension
that controls amplification. An open reflector that verifies optional HMACs
still accepts a request with no HMAC TLV at all. The conformance matrix's
protected-profile claim does not cover that setup.

The defaults limit amplification:

- `--return-path-allow-alternate` is off. Return Address requests get the U
  flag, and replies go to the packet's source address.
- `--srv6-return-forwarding` is off. Return-path requests the reflector does
  not support get the U flag.
- `--reflected-control-max-count` defaults to 0, which disables Type 12. A
  Type 12 request then gets one normal reply with the U flag, without the
  requested padding or extra copies. Address Group filters are still checked
  first: a request whose L2 or L3 group does not match a local address is
  dropped with no reply. If you enable Type 12,
  `--reflected-control-max-rate` and `--reflected-control-max-volume` cap the
  bytes a single request can generate, and
  `--reflected-control-max-duration-ms` (default 1000) caps how long its burst
  can hold a reply queue slot.

Enable these features only inside a measurement domain you control.
Authenticated mode rejects a packet with an invalid base HMAC before it
touches session state or builds a reply. In open mode, a valid TLV HMAC does
not authenticate the base packet.

### Bounded session state

`--max-sessions` limits how many session identities the reflector tracks
(default 65536; 0 means no limit). An identity is the pair of UDP endpoints,
the SSID and, if present, the sender Micro-session ID. When the table is full,
packets that would start a new identity are dropped, and existing sessions
keep working. Space frees up when a session idles out or is expired by hand.

`--max-pps` rate-limits per source IP. Each incoming request costs one token,
charged before validation and session admission, and each extra Type 12 reply
copy costs one more. The default is 0 (no limit). `--reflector-queue-capacity`
(default 1024) is a separate cap on accepted requests that are waiting for
their replies, bursts included. It counts requests, not bytes. A burst keeps
its slot until the last copy is sent, at most
`--reflected-control-max-duration-ms` after the first. See
[Capacity, drain and shutdown](usage.md#capacity-drain-and-shutdown).

The rate limiter keeps at most 16,384 source-IP buckets, whatever
`--max-sessions` is set to. Sources that arrive after that share a single
overflow budget, while sources that already have a bucket keep it. A bucket
that has been idle for 60 s can be removed; each request scans at most four
entries for removal. The Type 12 count, size and volume caps apply on top of
this.

Replay detection keeps a window of 31 sequence numbers per session. A Type 12
request with a sequence number the session has already seen gets one reply
with the U flag. With `--drop-replayed`, ordinary duplicates are dropped too.
With [strict replay admission](usage.md#strict-replay-admission), duplicates
and packets outside the window cannot extend the session lifetime. A sender
restart can trigger either policy. Expiration discards the replay history,
and an unsigned request can still advance the window. Use authentication
and a timestamp skew limit where the clocks permit it.

## HMAC authentication

Both mechanisms use HMAC-SHA-256 truncated to 16 bytes:

| Mechanism | Coverage and behavior |
| --- | --- |
| Base authentication (`--auth-mode A`) | Covers the fixed packet fields (RFC 8762 §4.4). Without a key the process does not start. Packets with an invalid HMAC are dropped. |
| TLV HMAC (RFC 8972 §4.8, Type 8) | Covers the sequence number and every TLV before the HMAC TLV. Only Extra Padding may follow it, and that padding is outside the HMAC. The reflector frames trailing zero padding in a signed reply as Extra Padding and drops tails shorter than the four-byte TLV header. |

When processing TLVs, the reflector automatically checks incoming HMAC TLVs
with the key for the packet's SSID or its configured default. A dedicated
SSID never falls back to the default on verification failure. During an
overlap the base and TLV signatures must match the same key. If the TLV
check fails, the reflector echoes the TLVs with the I flag set on each,
preserves any failed digest and skips all requested TLV actions. The
authenticated reply's base still uses the key that verified the request.

On the sender, `--tlv-hmac auto` (the default) adds an HMAC TLV whenever a key
is configured. `on` fails without a key. `off` stops the sender from adding
the TLV, but the key is still used to verify TLV HMACs in replies, and a
reply without one is accepted. Authenticated mode does not accept `off`.

After successful TLV processing in authenticated mode, the reflector signs
the reply's TLVs unless the only TLV is Extra Padding, which RFC 8972 §4.8
exempts. In open mode it signs replies to signed requests. With
`--tlv-hmac on` it also signs processed TLVs in replies to unsigned requests
using the active key. A sender without the key cannot verify those signatures
and ignores the reply's measurement values. A reflector does not accept `off`.

### ECN measurement integrity

Someone who tampers with the CoS TLV can fake EC2 or the requested reverse
marking. To protect it, configure a shared key, leave the sender's
`--tlv-hmac` at `auto` (or set `on`), and run the reflector with
`--verify-tlv-hmac`. The base packet HMAC does not cover the CoS TLV, and
neither HMAC covers the ECN bits in the IP header, which routers are allowed
to change. A key holder can still fake measurements.

The [CoS/ECN draft §6](https://www.ietf.org/archive/id/draft-ietf-bpm-stamp-cos-ecn-00.txt)
also suggests using a destination UDP port from the dynamic range
(49152–65535), so that port-based middleboxes are less likely to spot STAMP
traffic. To do that, set the reflector's `--local-port` and the sender's
`--remote-port` to the same port and open it in your firewall and
provisioning rules. stamp-suite does not pick a random port for you. A
different port does not authenticate anything, and a middlebox can still
identify or modify the packets.

## Key sourcing and rotation

### Key sources

Configure exactly one key source:

| Source | Use |
| --- | --- |
| `--hmac-key HEX` or the `STAMP_HMAC_KEY` environment variable | Testing only. Other users can see the key in the process arguments or environment. |
| `--hmac-key-file PATH` | One key for all sessions. Use this for services. |
| `--hmac-key-dir DIR` | Reflector only: one key per SSID, plus an optional default. |

If more than one source is set, startup fails. This also holds across the
command line and the configuration file: a key given on the command line or
in the environment does not override a key file set in TOML, it conflicts
with it. The TOML file accepts `hmac_key_file` and `hmac_key_dir`, but has no
field for an inline key.

A key file contains the key either as hex text or as raw bytes, and it must
decode to at least 16 bytes. Generate new keys as 32 random bytes:

```sh
openssl rand -hex 32
```

At startup the reflector loads its key source into a single keyset. A single
key from `--hmac-key`, `STAMP_HMAC_KEY` or `--hmac-key-file` becomes the
keyset's default key. Keys never appear in debug output, and their memory is
wiped when they are dropped.

### Key directories

In a key directory, each file is named after an SSID in hexadecimal (the
extension is ignored), and `default.key` holds the fallback key:

```text
/etc/stamp/keys/
├── 002a.key      # SSID 42
├── 0100.key      # SSID 256
└── default.key   # any other SSID
```

A packet is checked with the key for its SSID, or with the default key if its
SSID has none. In authenticated mode, a packet whose SSID has no key and no
default to fall back on is dropped. Deleting a per-SSID key therefore does not
lock that SSID out while a default key exists.

At startup the reflector logs and skips invalid key files and unrecognized
names. Startup fails if the directory holds no usable key. Reloads use the
stricter checks described under [Rotation](#rotation).

### File permissions

On Unix, stamp-suite checks permissions when it opens these files:

| File | Check |
| --- | --- |
| TOML configuration | Warns if group or other can write it (`0o022`). |
| HMAC key file or control token file | Rejects any group or other permission (`0o077`). An empty or whitespace-only token file also stops startup. |
| Key directory | Rejects group or other write permission. |
| Control TLS private key (`--control-tls-key`) and certificate | Not checked; a 0644 key is accepted. |

Give the TLS private key owner-only permissions yourself (for example 0400,
owned by the service account), because stamp-suite does not enforce them.

Key and token files are checked through the file descriptor that is then read,
so nobody can swap the file between the check and the read. Symlinks are
fine as long as their target passes the check.

For the packaged `stamp` service:

```sh
sudo install -d -m 0750 -o root -g stamp /etc/stamp
sudo chown root:stamp /etc/stamp/reflector.toml
sudo chmod 0640 /etc/stamp/reflector.toml
sudo chown stamp:stamp /etc/stamp/hmac.key
sudo chmod 0400 /etc/stamp/hmac.key
```

A key file with mode 0640 is rejected even if its group is `stamp`. The
configuration file can be 0640 because only write access is checked for it.

### Rotation

On Unix, a sender using `--hmac-key-file` rereads its file on SIGHUP.
Each target switches before building its next probe. A failed load leaves
the current key in use. Inline and environment keys need a restart.
Send SIGHUP only to senders configured with a key file.

The reflector has two ways to update keys while running.

- SIGHUP on Unix rereads the key file or key directory and
  replaces the whole keyset, including any keys added through the control
  API. If the reload fails, the reflector logs a warning and keeps the keys
  it had. A reload fails when the key file is unreadable, invalid or has
  unsafe permissions, or when the directory is unreadable, writable by group
  or other, or holds no usable key. Any invalid entry named for a key
  rejects the entire reload. This includes broken symlinks, non-regular
  files and duplicate names for one SSID or the default. For example,
  `2a.bin` and `002A.key` both designate SSID 42. Unrecognized names are
  ignored. Removing a file deliberately removes that key on the next
  successful reload, so stage replacements outside the directory and
  rename them into place. A key given with `--hmac-key` or `STAMP_HMAC_KEY`
  stays unchanged.

  ```sh
  sudo systemctl kill --signal=HUP stamp-suite
  ```

- The control API (`control` feature) adds, replaces and removes keys
  with `PUT` and `DELETE` on `/v1/keys/{ssid}` and `/v1/keys/default`. These
  changes last until the process exits or the next SIGHUP, so put keys you
  want to keep in the key file or directory. See
  [Endpoints](control-plane.md#endpoints).

#### Rolling out a new key

Immediate replacement is the default. To allow old and new probes during
a rollout, choose a window long enough to switch all senders and drain
in-flight traffic. For example, start a reflector with
`--hmac-key-overlap-secs 120` or set `hmac_key_overlap_secs = 120` in its
TOML file. The setting applies to file and directory reloads. Control
requests set their own `overlap_secs`.

1. **Rotate the reflector first.** Replace the key file atomically, retaining
   owner-only permissions, then send the reflector SIGHUP. Check its reload
   log before switching senders. Alternatively, PUT the new key with
   `"overlap_secs": 120` to the [control API](control-plane.md#keys).
2. **Switch the senders.** Replace each sender's key file and send that
   sender SIGHUP. Confirm the sender reload log and successful measurements
   before the window expires. A reload failure leaves that sender on its
   previous key, so correct the file and retry while the overlap is live.
3. **Drain old probes.** Allow for network delay, the reply timeout and
   any requested burst interval. Queued replies keep the request's key.
   The sender verifies each reply against the key for its original probe,
   including late replies and later copies of a burst.
4. **Retire the old key.** The reflector stops accepting it at the
   monotonic deadline. To stop earlier, DELETE `/v1/keys/42/previous`
   for SSID 42 or `/v1/keys/default/previous` for the default. To replace
   immediately through the API, omit `overlap_secs` or set it to zero.

Each SSID and the default retain at most one previous key. A second
rotation displaces the older predecessor. Reloading unchanged material
with positive overlap preserves the original deadline. Removing a scope
revokes both generations immediately. A configured default then applies
to an SSID whose dedicated key was removed. Adding a dedicated key stops
that SSID from using either default generation.

Revocation governs new requests. A sender retains key handles for pending
probes and its 4,096-entry reply history. Old replies must still match a
retained probe's sequence and original wire timestamp. To discard all
in-flight state immediately, stop the affected sessions and restart with
the replacement keys.

## Service account (`stamp`)

The DEB and RPM packages create a `stamp` account with no login shell and no
home directory, and the service runs as `stamp:stamp`. Purging the DEB package
deletes the account; removing the RPM package leaves it in place. The account
needs read access to the configured keys and certificates.

## Systemd unit hardening

The [packaged unit](../dist/systemd/stamp-suite.service) runs
`stamp-suite --is-reflector` as `stamp:stamp` and restarts it 5 seconds after
a failure. The only capability it grants is `CAP_NET_BIND_SERVICE`, both as an
ambient capability and as the entire bounding set. It also sets:

| Setting | Effect |
| --- | --- |
| `ProtectSystem=strict` | The file system is read-only for the service. |
| `ProtectHome=yes`, `PrivateTmp=yes` | Home directories are hidden; `/tmp` is private. |
| `PrivateDevices=yes` | Only pseudo devices such as `/dev/null` are visible. |
| `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes` | The process cannot gain privileges. |
| `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `ProtectClock` | The service cannot change kernel settings, modules, cgroups or the system clock. |
| `RestrictNamespaces`, `RestrictRealtime`, `LockPersonality`, `MemoryDenyWriteExecute` | The service cannot create namespaces, use realtime scheduling, change its personality or map memory that is both writable and executable. |
| `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK` | Netlink is allowed because Linux uses it to look up route MTUs and list interface addresses. |

Normal Unix ownership and permissions still decide which files the service can
read. Some options need more than the unit allows:

- The pnet backend needs `CAP_NET_RAW` and the `AF_PACKET` address family.
- `--hwtstamp on` needs `CAP_NET_ADMIN` to configure NIC timestamping.

Add these in a drop-in (`sudo systemctl edit stamp-suite`), then review the
result with `systemd-analyze security stamp-suite.service`.

## Enabling authenticated mode on the packaged unit

The packaged service starts in open mode. To turn on authentication:

1. Create a key that only its owner can read:

   ```sh
   sudo install -d -m 0750 -o root -g stamp /etc/stamp
   sudo install -m 0400 -o stamp -g stamp /dev/null /etc/stamp/hmac.key
   openssl rand -hex 32 | sudo tee /etc/stamp/hmac.key >/dev/null
   ```

2. Run `sudo systemctl edit stamp-suite` and add:

   ```ini
   [Service]
   ExecStart=
   ExecStart=/usr/bin/stamp-suite --is-reflector --auth-mode A --hmac-key-file /etc/stamp/hmac.key --verify-tlv-hmac
   ```

   The empty `ExecStart=` line clears the packaged command. In authenticated
   mode the service will not start without a usable key.

3. Restart the service and look for startup errors:

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl restart stamp-suite
   sudo journalctl -u stamp-suite -n 50
   ```

4. Give the same key to each authorized sender and run them with
   `--auth-mode A`.

To change the key later, see [Rotation](#rotation).

## Capability model

On Linux, binding to a port below `net.ipv4.ip_unprivileged_port_start` (1024
by default) needs `CAP_NET_BIND_SERVICE`. The reflector listens on port 862 by
default; a port of 1024 or higher does not need the capability.
The nix backend needs no raw-socket capability, while the pnet backend needs
`CAP_NET_RAW`. `--hwtstamp on` needs `CAP_NET_ADMIN` and a NIC that supports
it. The service manager or container runtime must also grant whatever the
configuration needs.

## Reporting vulnerabilities

Follow [SECURITY.md](../SECURITY.md). For configuration options, see
[usage](usage.md).
