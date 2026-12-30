# Architecture

Modules, sender and reflector packet paths, and TLV processing.
For options, see [usage](usage.md); for protocol coverage, see
[conformance](conformance/README.md).

## Module structure

Both receiver backends feed one packet pipeline. The sender tracks each
session in a state machine and reports events to synchronous observers. RAII
guards return reply capacity and other resources. Each packet layout and each
set of session admission rules is defined once. The
[profile limits](conformance/README.md#known-limits) apply to everything
below.

Paths are relative to `src/`. Most modules are public (and hidden from
rustdoc) so that tests, benchmarks and fuzz targets can use them.
The modules `net_policy`, `net_scope` and `sizing` are private. None of
them is covered by the compatibility promise for the CLI, the configuration
or the wire format.

### Entry points and configuration

| Module | Purpose |
| --- | --- |
| `main.rs` | Binary entry: logging, timestamp capability probe, metrics server, then the sender or reflector role. Installs signal handlers and the SIGHUP key reload. |
| `lib.rs` | Module list and `StartupError`, the error type that makes `main` exit nonzero. |
| `configuration.rs` | CLI definition (clap), TOML configuration file merge, JSON schema output and validation. Unit tests are in `configuration/tests.rs`. |
| `shutdown.rs` | The process shutdown token and `cancel_on_signal` for SIGINT and SIGTERM (Ctrl-C on Windows). |

### Wire format and TLVs

| Module | Purpose |
| --- | --- |
| `packets.rs` | Base packet layouts (44-byte open, 112-byte authenticated), each declared once with `wire_packet!`, which generates the big-endian `to_bytes`/`from_bytes` and checks field offsets at compile time. `Extended<B>` is a base packet followed by TLVs. |
| `sizing.rs` | Shared IP and UDP limits, STAMP and HMAC lengths, header trimming, Type 12 alignment and whole BER patterns. |
| `imix.rs` | [IMIX input and sizing](#imix-input-and-sizing) for ordered lists, weights and Ethernet genomes. |
| `tlv/core.rs` | `TlvError`, `TlvFlags`, `TlvType`, `RawTlv`, wire codepoints and size constants. |
| `tlv/framing.rs` | Allocation-free framing inspection shared by the sender, the reflector and `--validate-tlv-framing`. |
| `tlv/list/` | `TlvList`: parsing, ownership, HMAC placement and serialization; `processing.rs` holds the in-place reflector updates and `diagnostics.rs` the `peer_c_preserved` count. |
| `tlv/diagnostics.rs` | `TlvConformanceReason`: the fixed reasons for C flags the reflector sets on Type 12, header, CoS and nested control TLVs. |
| `tlv/residual_ber.rs` | Value codec for the Residual BER TLV and its pattern sub-TLV (draft-ietf-bpm-stamp-ber-02 §4). |
| `tlv/traits.rs` | `TypedTlv` trait for conversion between `RawTlv` and typed values. |
| `tlv/typed/` | One file per TLV type with its value layout. |
| `crypto.rs` | HMAC-SHA-256 keys, key files and directories, base and TLV HMAC computation and verification. |
| `error_estimate.rs` | The 16-bit Error Estimate field (RFC 8762 §4.2.1). |
| `clock_format.rs` | `ClockFormat` (NTP or PTP). |
| `time.rs` | Timestamp generation and conversion of NTP/PTP wire timestamps to Unix time. |
| `tos.rs` | The IPv4 TOS / IPv6 Traffic Class octet: DSCP and ECN. |

### Sender

| Module | Purpose |
| --- | --- |
| `sender.rs` | Public entry points (`run_sender`, `run_sender_with_output`, `run_senders`), reply processing, and `fuzz_reply` for the fuzz target. |
| `sender/run.rs` | One sender run: probe schedule, reply handling, final reply drain and Access Report retries. |
| `sender/run/setup.rs` | Opening a run: key loading, socket options and connect, kernel timestamps, static TLVs and the startup route-MTU fit. |
| `sender/schedule.rs` | Probe spacing: periodic or Poisson. |
| `sender/pending.rs` | `PendingTable`: probes awaiting a reply, retired by age under `--max-pending-probes` or expired after `--timeout`, with indexes kept in step on every removal. |
| `sender/packet.rs` | Test packet and request TLV construction. |
| `sender/socket.rs` | Sender socket options: egress TOS, attached IPv6 extension headers, route MTU and reply TOS reception; `socket/windows.rs` reads the connected route MTU from Winsock. |
| `sender/timer.rs` | Windows only: holds 1 ms timer resolution while a run is active. |
| `sender/validate.rs` | Validation of reflected TLVs before any value is used. |
| `sender/telemetry.rs` | Typed results of validation (HMAC status, Access Report, CE, Micro-session ID). |
| `sender/measurements.rs` | Reply-copy accounting and the optional counter and Follow-Up measurements. |
| `sender/ecn.rs` | ECN report for `--cos`: forward and reverse transitions, bleaching, remarking and CE counts from distinct reply copies. |
| `sender/access_report.rs` | Access Report retransmission state (RFC 8972 §4.6). |
| `sender/burst.rs` | Per-target Type 12 requests, feedback validation and copy-count limits. |
| `sender/run/destination.rs` | Destination packet budgets and shared Type 12 completion deadlines. |
| `sender/congestion.rs`, `rate_control.rs` | Response to CE-marked replies (AIMD, draft-ietf-bpm-stamp-cos-ecn-00 §3.4). |
| `sender/session_state.rs` | Session state notifications (draft-ietf-ippm-stamp-ext-hdr-26 §9.2). |
| `sender/observer.rs` | `SenderObserver`: live sender events for metrics, SNMP and library callers. |

### Reflector

| Module | Purpose |
| --- | --- |
| `receiver/mod.rs` | Backend selection, shared admission, authentication and processing (`process_stamp_packet`). |
| `receiver/ingest.rs` | Startup settings and the per-packet ingest path shared by both backends. |
| `receiver/base_validation.rs` | Checks the Error Estimate multiplier, PTP nanoseconds and optional T1 to T2 skew limit before session state changes. |
| `receiver/nix.rs` | UDP socket backend (`recvmsg` with ancillary data). |
| `receiver/pnet.rs` | Raw capture backend (pnet datalink) with a separate send worker. |
| `receiver/assemble.rs` | Reply packet assembly with TLV handling. |
| `receiver/cos.rs` | `CosReplyPolicy`: the destination DSCP policy kept across routing and marking retries. |
| `receiver/transmit.rs` | `Transmission`: the per-copy send loop with its routing, CoS and MTU fallbacks. |
| `receiver/transmit/shape.rs` | Fitting a reply to its payload budget, send-time telemetry refresh and TLV signing. |
| `receiver/transmit/queue.rs` | Reply budget, burst scheduling queue and shutdown drain. |
| `receiver/transmit/datagram.rs` | `DatagramSender`: the one socket owner that applies per-reply options and sends. |
| `receiver/transmit/errors.rs` | Marker errors (`ReplyTooLarge`, `LocalSendError`, `CosApplyError`) and EMSGSIZE detection that steer the send loop. |
| `receiver/transmit/windows.rs`, `send_buffer.rs` | Per-OS send details: the Windows fragmentation policy, and the macOS send buffer, which must hold the whole datagram. |
| `receiver/mtu.rs`, `mtu/` | Route MTU lookup. Linux keeps a cache that route notifications invalidate; `mtu/windows.rs` queries IP Helper on every attempt; `mtu/macos.rs` estimates native IPv6 MTU without sending probes. |
| `receiver/cleanup.rs` | The idle-session cleanup worker, one per reflector. |
| `receiver/shared.rs` | `ReceiverSharedState` (counters, sessions, keys, caps, shutdown token) and `reload_keys`. |
| `capacity.rs` | Offline [deployment checks](usage.md#check-deployment-capacity). Accumulates both directions per receiver and tokens per reflector and source, using the runtime limiter's burst default and source table size. |
| `receiver/limits.rs` | Reflector counters, the per-source rate limiter and runtime Type 12 caps. |
| `receiver/keys.rs` | Per-packet HMAC key selection. |
| `receiver/replay.rs` | Sequence replay classification (RFC 10052 §5). |
| `receiver/reflected_control.rs` | Type 12 request parsing and Address Group matching. |
| `receiver/local_addrs.rs` | Local addresses and MACs for Destination Node Address and Address Group matching. |
| `receiver/reply_bytes.rs` | In-place edits to an assembled reply when the send path falls back. |
| `cos_policy.rs` | Which DSCP and ECN values a reply may use. |
| `reply_source.rs` | Reply source address pinning (RFC 9503 §3). |
| `srv6.rs` | SRv6 return-path forwarding (RFC 9503 §4, RFC 8754). |

### Sessions, networking and measurement

| Module | Purpose |
| --- | --- |
| `session.rs` | Session table, counters, replay windows, Follow-Up state and lifetime. |
| `session/inventory.rs` | Optional ordered index and size-limited session pages for the control plane. |
| `session_identity.rs` | Session identity and static reflector admission (RFC 8972 §3). |
| `net_policy.rs` | Outgoing TTL/Hop Limit 255, interface binding (`--interface`) and sender port selection (draft-ietf-ippm-stamp-ext-hdr-26 §3.1); `macos_mtu.rs` and `windows_mtu.rs` hold the platform MTU code that both roles share. |
| `net_policy/qwave.rs` | Windows DSCP flow setup, verification and teardown for both roles. |
| `net_policy/winsock_ecn.rs` | Windows per-datagram ECN for connected probes and addressed replies, plus reply ECN reception. |
| `net_scope.rs` | Interface zones for IPv6 link-local endpoints. |
| `hwtstamp.rs` | Kernel and NIC timestamping with per-packet provenance. |
| `stats.rs`, `stats/` | Statistics collection and text/JSON/CSV output; `stats/quantiles.rs` holds the fixed-memory quantiles and `stats/clock_quality.rs` the declared clock quality. |
| `ber.rs`, `ber/reflector.rs`, `ber/diagnostics.rs` | Residual bit error measurements at both endpoints and the ten fixed reasons for BER C flags the reflector sets. |
| `log_throttle.rs` | Throttled logging for events a remote peer can trigger on every packet. |

### Monitoring and control (optional features)

| Module | Feature | Purpose |
| --- | --- | --- |
| `metrics/` | `metrics` | Prometheus `/metrics` endpoint; `reflector_metrics.rs` and `sender_metrics.rs` define the series. |
| `snmp/` | `snmp` (Unix) | AgentX sub-agent for STAMP-SUITE-MIB: `agentx.rs` (protocol), `handler.rs` (MIB reads), `oids.rs`, `state.rs`. |
| `control/` | `control` | Reflector REST API for sessions, keys, limits, status and shutdown. See [control plane](control-plane.md). |

## Packet size accounting

The sender and reflector start from an IP MTU in bytes. Link framing is
outside that limit. For Linux route encapsulation, subtract the extra
overhead from the underlying interface MTU before taking the smaller of
that result and the known path MTU. A tunnel interface already reports its
inner MTU.

`UdpLayout` subtracts the IP header, any options or extension headers and
the UDP header. It also enforces the ordinary IPv4 or IPv6 length limit.
The resulting UDP payload budget covers the STAMP base, TLVs and any
new TLV HMAC. The authenticated base already includes its own HMAC.
Type 12 requests use UDP payload bytes and round up to a multiple of four
before applying limits.

The sender caches fixed header lengths and refits the original TLVs when
tracking the route MTU. The reflector computes the budget for each send
attempt, including the selected SRH. To shrink a reply, it reserves mandatory
fields, keeps the longest fitting prefix of optional headers and compacts
the bytes in place before signing.

## Receiver backends

Both backends hand each datagram to the same ingest, processing and
transmission code (see [Reflector packet path](#reflector-packet-path)).

| | nix | pnet |
| --- | --- | --- |
| Default platform | Linux, macOS | Windows |
| Input | UDP socket and `recvmsg` ancillary data | Datalink frames parsed as Ethernet/IP/UDP |
| Filtering and checksums | Kernel UDP stack | The capture parser validates framing and checksums |
| IP fragments | Reassembled by the kernel | Not reassembled. A first UDP fragment to the reflector counts as a `fragmented` drop; later fragments are ignored |
| Metadata | TTL/Hop Limit, DSCP/ECN, destination address and interface | Raw IP headers, source MAC and the same metadata |
| Header reflection | Linux supports Type 13 from IPv6 ancillary data and sets C on Type 14. macOS and FreeBSD set C on both. | Types 13 and 14 |
| Requirements | Ordinary UDP socket permissions | Linux `CAP_NET_RAW`; Windows Npcap |
| Scheduling | One async loop receives and sends | Blocking capture thread plus a send worker thread |

`receiver::run_receiver` selects one compiled backend at startup. Linux and
macOS default to nix, Windows to pnet. With both features enabled, the default
is nix and `--reflector-backend pnet` selects raw capture. A setup failure
stops startup. One backend owns the entire request, so capture and UDP
delivery cannot trigger duplicate replies. `run_receiver_with_socket` requires
nix because the caller supplies the UDP receive socket.
See [Networking](usage.md#networking) for configuration and privileges.

The nix backend only sees traffic that the kernel delivers to its bound UDP
socket, so the host firewall applies as usual. Raw capture sees traffic on the
interface before UDP delivery, so UDP filtering in the INPUT chain does not
stop it. Pnet captures without promiscuous mode and answers only datagrams
addressed to this host, as a UDP socket would: the bound address in its own
family, or any local address otherwise. That keeps it from answering probes
routed through the host to someone else. The address list is read at startup
and again, at most once a second, when an unknown destination arrives. Pnet
sends replies from UDP sockets bound to the STAMP port, so senders using
connected sockets accept the replies' source port.

Pnet captures on one interface. It needs a concrete local address, or a
wildcard address together with `--interface`. A capture API can list an
unspecified address for an adapter, but that address does not identify the
interface, so a wildcard without an interface name is a startup error. A
concrete address must belong to the selected interface, and an interface name
or IPv6 scope, if given, must match it.

Pnet binds the configured address family first. With `--local-port 0` the
kernel picks a port, and pnet uses it for readiness, the capture filter,
received endpoint metadata and both reply sockets. The other family binds the
same port if it is free; otherwise only the configured family runs. A bind
failure in the configured family stops startup before capture begins. IPv6
reply sockets are IPv6-only, so IPv4 and IPv6 wildcard sockets can coexist
without handing a port from one to the other.

Nix `recvmsg` calls run inside `UdpSocket::try_io`, which clears the cached
readiness on `WouldBlock`. Called outside that wrapper, `recvmsg` can leave an
idle loop spinning. The sender reads ECN and kernel timestamps the same way.

A nix reflector bound to `::` on Linux also asks for IPv4 TTL metadata, so it
answers IPv4 clients on the dual-stack socket. A datagram that arrives without
TTL metadata is counted as received and dropped (`processing_rejected`).

The nix embedding API `receiver::run_receiver_with_socket` takes ownership of
a UDP socket that is already bound and not connected. Its endpoint must match
the configured bind endpoint, and a configured port of zero accepts whatever
port the kernel assigned. It applies the same socket options and receive loop
as `run_receiver` without releasing the port in between. The shared-state and
provisioned-session fixtures use it so there is no race while the port is
handed over. See [startup fixtures](testing-startup.md).

## Reflector packet path

### Ingest

At startup, `ReflectorSettings::from_config` resolves the configuration once.
Startup stops if authenticated mode has no key, or if a CoS policy, location
disclosure setting or error estimate does not parse. `ReflectorCore` then
holds those settings along with the shared counters, rate limiter, session
manager, keyset, runtime caps and the reply budget
(`--reflector-queue-capacity` slots).

For each datagram, the backend builds a `ReceivedPacket`: the bytes, source,
destination address and local endpoint (including an IPv6 zone), TTL, DSCP,
ECN, ingress interface, source MAC (pnet only), captured IP headers, and the
kernel or NIC receive timestamp with its method. `ReflectorCore::ingest` then:

1. Applies the per-source rate limiter (`--max-pps`, `--reflector-rate-burst`).
   A limited packet is counted and dropped.
2. Counts the packet and reserves one `ReplyBudget` slot. A full budget rejects
   the packet before any session state changes (`reply_queue_rejected`).
3. Borrows one atomic keyset snapshot and builds the `ProcessingContext`. Each
   runtime cap is loaded once. The loads are separate atomic reads, so they
   can see different control updates. Changing several caps at once is not
   transactional.
4. Runs processing inside `catch_unwind`. A panic drops that packet and is
   logged; it does not stop the reflector.
5. Attaches the reply to the reserved slot and returns it for queuing, or
   counts a drop.

The packet keeps its slot through validation, handoff, waiting in the queue
and sending, until every copy has been sent or discarded.

### Processing and transmission

1. Extract the full session identity and check static provisioning.
2. Parse the base packet and verify configured authentication. Apply the
   configured base-field, timestamp skew and TLV framing checks here.
   With [strict TLV admission](usage.md#strict-tlv-admission), verify the
   extension signature, check known fields and measure BER on the parsed
   request using the provisioned pattern. A rejected packet cannot create
   or refresh a session.
3. Acquire the session under the current cap and drain rules. Normally the
   reflector refreshes activity and counts the receipt before classifying
   replay. With [strict replay admission](usage.md#strict-replay-admission),
   it atomically checks and records the sequence under the table lock.
   Only new or unseen in-window sequences refresh activity. Ordinary
   duplicates and packets outside the window are dropped before receive
   accounting. Handled Type 12 requests continue to the ordering-error reply.
4. Reuse the verified TLVs, selected key and BER result when available.
   Otherwise parse and verify the TLVs here. Apply flag rules, resolve
   routing and CoS requests, and assemble the reply. Default admission
   produces I-flagged echoes for a bad TLV HMAC.
5. Commit the sequence after assembly unless strict replay admission
   already recorded it. Queue the reply.
6. At each send attempt, check session lifetime and route MTU, assign the
   stateful sequence, refresh T3 and eligible telemetry, and sign the final
   bytes.
7. A successful send updates the session's transmit and Follow-Up state.

The [key store](../src/crypto/rotation.rs) publishes immutable snapshots.
Writers serialize updates and share the keyed HMAC state across snapshots.
Packet processing holds a snapshot through authentication and assembly
without taking the writer lock. An empty snapshot after revocation keeps
authentication enforced. Each queued reply retains its selected key across
rotation, including every copy of a burst. When a send falls back to another
path, the reply keeps its sequence number, T2 and the echoed sender fields.
The reflector refreshes T3 and the signatures for the new path.

The store can retain one previous key per dedicated SSID or default.
Lookup chooses the scope first and excludes its previous key at the
monotonic deadline. Replacing an unchanged key during an overlap preserves
the original deadline. A second change displaces the older predecessor.

The reflector tries the active key first. On a miss it can try the previous
key in the same scope once. In authenticated mode the base HMAC selects the
key for both the extension check and the reply. In open mode a valid TLV
HMAC selects the reply key. Forced signing of an unsigned open request uses
the active key. Both generations share the session's replay history.

Reflector reloads use the configured file overlap. Each control PUT sets
its own overlap. Both default to immediate replacement. A maintenance task
releases expired key handles independently of session cleanup. Keyed state
is wiped when its last owner releases it, including any queued replies.

### TLV ownership and signing

`TlvList` stores each value once. Non-HMAC entries come first and HMAC
entries last. Optional indices record the order in which the TLVs arrived,
including malformed chains and Extra Padding after HMAC. Changes go to the
stored entry, and serialization follows the indices. Duplicate HMAC entries
are moved to the end with linear swaps.

In open mode a keyed reflector signs a reply only when the request carried an
HMAC TLV; `--tlv-hmac on` signs every reply that has TLVs (RFC 8972 §4.8).
Authenticated replies are always signed, unless Extra Padding is the only TLV.
TWAMP Light padding in an open-mode request is sent back as an Extra Padding
TLV, never as raw zeros after the HMAC.

Verification hashes the sequence number and the covered prefix as received.
Only Extra Padding may follow HMAC, and the HMAC does not cover it. New
signatures use the outgoing order, with BER padding after HMAC. Failure echoes
keep the received order and digest bytes and set the required flags. Normal
TLV regeneration does not re-sign malformed lists. The final signing step at
send time works on the reply buffer. It walks complete frames, even past a
semantic M, to find a generated HMAC that sits before nonzero BER padding. An
ownership flag stops this step from changing digests copied into I-marked
failure echoes. For the same reason, a copied outer HMAC that the reflector did
not generate stops telemetry from being refreshed at send time, so a signed
error keeps the values copied during assembly. Normally processed replies are
refreshed and signed on every send.

### Short packets and `--strict-packets`

By default a short base packet is zero-filled before parsing and HMAC
verification (RFC 8762 §4.6). `--strict-packets` rejects it instead.
Authentication checks work the same either way, and received MBZ fields are
ignored in both modes.

That policy covers requests at the reflector. Reply admission on the sender is
separate. The sender needs the complete echoed sequence number and the
eight-byte wire T1, even when unused fields at the end of the reply are
zero-filled. It checks this identity against pending and retained history
before deduplication, SSID policy and any state changes. Pending probes keep
the wire T1 as sent, apart from the corrected T1 used for OWD. TX error-queue
mappings carry the monotonic send time and wire T1 along with the sequence
number, so a report for an older send cannot correct a newer probe that reused
the sequence. Reply-copy identities include wire T1.

## Sender run loop

The sender decides whether a reply carries extensions from the received
payload length, not from its own TLV configuration. In authenticated mode it
first verifies base integrity. It then derives malformed markers for every
known outer-TLV length before evaluating flags and optional values, including
types it does not use. The list carries these diagnostic markers, while HMAC
verification uses the original wire bytes.

Location validation walks the whole nested structure before any semantic
handling. An incomplete child or an invalid known length sets M on the outer
Location TLV. The whole value is then unusable, and the reflector sets U on the
outer TLVs that follow. When integrity passes and the list can be processed,
an identifiable malformed child header also gets M. Signed echoes that failed
integrity or are structurally malformed keep every original value byte. The
sender also promotes a received child M to its local outer diagnostic and
ignores nested I, as the Location format requires.

Timestamp Information validation checks the four-field prefix and the framing
of every optional child. Child values stay opaque. The typed decoder and the
sender and reflector length checks share this code. Semantic handling clears
reserved Access Report and Follow-Up fields only on valid values that can be
processed. When Follow-Up zeroes a malformed sequence or timestamp field, it
also honors the parser's M instead of treating the bytes that happen to be
present as a valid declared size.

`sender/run.rs` runs one session. `run_senders` (in `sender.rs`) opens one
`SenderRun` per `--remote-addr` before sending any probe, so a startup error in
one target stops them all. It then runs them concurrently and labels each
report with its target when there is more than one. See
[Several reflectors](usage.md#several-reflectors) for the operator view.

`SenderRun::open` calls the steps in `sender/run/setup.rs`. It loads the key
before touching the network, then binds the socket with
`net_policy::bind_sender`. Without `--local-addr` the bind address is `::` for
an IPv6 target and `0.0.0.0` for an IPv4 one, per target. With local port 0 it
picks a random port from 49152 to 65535. `net_policy::check_sender_port`
excludes the peer and [configured local reflector ports](usage.md#ports-and-ttl)
by number, regardless of bind address or family. Configuration validation
and socket setup share this check. Excluded draws count toward the limit
of 128 candidates and skip the bind syscall. Micro-sessions sharing a socket
also share its port selection. The sender then applies `--interface`, socket
options and timestamping, builds the static request TLVs and fits BER padding
and header requests to the route MTU. In open
mode the sender adds a TLV HMAC when a key is given, unless `--tlv-hmac off`.

For a reloadable sender, one Tokio watch channel distributes validated
keys to all targets. Each target checks the channel version before building
a probe and uses one key throughout construction and send accounting.
Only these senders retain an HMAC handle with the pending probe and the
bounded measurement history. The reply path borrows that key for both
HMAC checks. It also checks the echoed wire timestamp before admitting
the reply. TX timestamp corrections leave the key and wire timestamp intact.

`SenderRun::run` then works in three phases:

1. **Probe schedule.** Each probe is due one gap after the previous due time,
   so build and send time does not stretch the gap. The gap comes from
   `schedule.rs` (periodic, or exponentially distributed for Poisson) applied
   to `--send-delay`, or to the AIMD interval when congestion response is
   active. A probe up to 2 ms late is sent at once; later than that, the
   schedule restarts from now instead of bursting. Between probes the loop
   receives replies. Tokio timers fire on whole milliseconds, so gaps under
   1 ms are busy-waited, which keeps one CPU core busy above 1000 probes per
   second. The loop ends at `--count` successful sends (`0` means no limit),
   at the end of `--duration`, on a zero-SSID stop, or on shutdown. After the
   last probe it goes straight to the drain without waiting out another gap.

   If the route MTU becomes unreadable or too small during a run, the probe is
   skipped. Eight consecutive skips or send errors end the run. On Linux the
   sender reconnects to refresh a dropped route.

   On Windows, `sender/timer.rs` requests 1 ms timer resolution through
   [WinMM](https://learn.microsoft.com/en-us/windows/win32/api/timeapi/nf-timeapi-timebeginperiod)
   for each run. A scoped guard releases it when the run returns or is
   dropped, including on cancellation and errors. Without it, coarser Windows
   waits would stretch short probe intervals past the 2 ms catch-up budget.
   The request can increase CPU wakeups and power use while it is active, and
   it does not guarantee real-time scheduling. If it fails, the sender logs a
   warning and keeps the current resolution.

   Each probe is built in two steps. `build_probe` writes the TLVs straight
   into the packet buffer behind a zeroed base packet (`write_probe_tlvs`, no
   copy of the static TLVs). Only then are T1 and the RTT start read, and
   `stamp_probe` writes the base packet with that timestamp (and its HMAC,
   which covers the timestamp) before the send. TLV construction therefore
   does not count as network delay.
2. **Drain.** The run waits up to `--timeout` for outstanding replies and burst
   copies. Shutdown ends the wait at once.
3. **Access Report retries.** An Access Report exchange that started during
   the probe loop continues until acknowledged or out of retries (RFC 8972
   §4.6), with identical report bytes. A failed retransmission waits one
   report timer before the next attempt.

Probes still unanswered at the end count as lost. The run returns a
`StatsSnapshot`.

`StatsOutput` formats and writes reports on a shared thread. The sender
builds a snapshot only after it has reserved queue space. The queue holds
eight reports or detail lines, and interim output beyond that is skipped.
Final output and flushes have a five-second deadline, and a run waits for its
queued reports before it returns. The writer keeps reports in queue order and
prints a single CSV header. Text `-R` lines go through this queue, and JSON/CSV
diagnostics go to stderr. See
[report retention](statistics.md#report-output-and-pending-probes).

### IMIX input and sizing

The [sender](usage.md#sending-imix-probes) and [offline check](usage.md#checking-imix-probe-sizes) use
`imix::Imix` to parse CLI strings through Rust's `FromStr` and TOML strings
through Serde. Both accept three forms.

| Input | Meaning |
|---|---|
| `128,512,128` | Ordered UDP payload lengths in bytes. Repeated entries retain their positions. |
| `128:7,512:3` | UDP payload lengths with positive 32-bit integer weights. Resolution requires a separate 64-bit seed. Zero is a valid seed. |
| `IMIX-bcgz` | Ordered Ethernet frame sizes using [RFC 6985 §4](https://www.rfc-editor.org/rfc/rfc6985.html#section-4). The fixed codes are `a` through `j`. Code `z` requires a known IP MTU. |

`Imix::resolve` computes the layout once per target and produces one step
per input entry, regardless of weight. Each step retains the requested
size, UDP payload length and optional Extra Padding value length. A target
with different mandatory TLVs or IP headers needs its own resolution.
`sender::check_imix` shares a plan across equivalent targets and builds
the same static TLVs as sender startup. The check includes every requested
header reflection TLV, with separate budgets for probes with and without
an Access Report. It infers signing from the configured key source and
TLV HMAC policy.

The sender shares immutable inputs across targets. Each run resolves its
own plans using the connected route and actual signing mode. The successful
send count selects an entry independently of the STAMP sequence number.
Ordered lists and genomes use the remainder of that count divided by the
list length. Weighted plans store cumulative 64-bit weights once, use the
SplitMix64 finalizer to mix the seed, session identity and send ordinal,
then select a bucket by multiply-high reduction with rejection and binary
search. Selection requires no heap allocation or draw from the scheduler.

An unchanged MTU uses the precomputed step. After an MTU change the
sender resolves only the selected entry against the current limit. The
packet writer generates the padding directly in the reserved packet buffer
and includes it in any TLV HMAC. The sender checks the encoded length
against the plan before transmission.

[IMIX accounting](measurements.md#imix-probe-sizes) stores one counter
per distinct requested size and one outcome row per transmitted UDP size.
Each pending probe carries its original payload length. First reply,
expiry and eviction update that row when the pending record leaves the
table. Finalization moves remaining counts to loss by size without a
second sequence index or a scan of all pending probes.

Frame accounting includes a 14-byte Ethernet header, four bytes per VLAN
tag and a four-byte FCS. It excludes the preamble, start delimiter and
interframe gap. Tags describe the link and do not configure it. For `z`,
add this link overhead to the IP MTU. For a fixed frame, subtract the same
overhead from the requested size. In both cases the remaining IP packet
must accommodate the IP header, any options or extension headers, UDP
and STAMP. A 1,500-byte IP MTU yields an untagged 1,518-byte frame and
1,472 bytes of UDP payload over plain IPv4.

An untagged open IPv4 probe needs at least 90 frame bytes, including
44 bytes of STAMP. Genome code `a` requests only 64 bytes and fails with
that minimum. The authenticated base includes its own HMAC. A signed
extension chain adds a separate 20-byte HMAC TLV. Even an empty padding
TLV needs four header bytes, so a request just above the unpadded size
can be impossible. Resolution rejects the entire mix if any entry fails.

### Sender timestamp arithmetic

T1 and T4 use the sender's configured format. T2 and T3 use the format that
the Z bit in the reflector's Error Estimate selects. `timestamp_to_unix_nanos`
converts both to the Unix epoch and unfolds the 32-bit seconds field around a
local reference, which must be within about 68 years. Integer subtraction keeps
small differences exact across a wrap.

`--reflector-utc-offset` removes a known remote offset after decoding.
Software timestamps use UTC in both formats. If a PTP fractional field is
malformed, the one-way delay is left out, while RTT accounting on the
monotonic clock continues. One-way delay is signed, so clock skew stays
visible. See [Timestamps and clocks](usage.md#timestamps-and-clocks).

### Validated sender telemetry

`validate_reflected_tlvs` returns either typed telemetry or a rejection.
Control logic reads the HMAC status, Access Report acknowledgment, CE and
Micro-session IDs from the typed result. Text formatting is only for
diagnostics.

U skips a TLV and M stops processing of the rest. Any I flag, or an HMAC that
is present but unusable, blocks all values. With a key, a required
Micro-session ID, BER, Direct Measurement and Follow-Up need verified TLV
integrity. Optional Access Report and CoS handling also accept replies without
an HMAC. A reply that passes structural validation without a signature is
still not authenticated.

The sender validates the SSID and the pending probe before it commits a
learned Micro-session ID. See
[integrity and BER](measurements.md#integrity-and-ber).

### Sender observers

`SenderObserver` receives events as they happen: probe sent, reply received
with its RTT, probes lost, base HMAC failure, reply rejected by TLV validation,
and U/M/I flag counts. Every method has an empty default. `main.rs` registers
`PrometheusSenderObserver` when `--metrics` is set and `SenderSnmpStats` when
`--snmp` is set. Library callers can pass their own observers to
`run_sender_with_output` or `run_senders`.

## Shutdown

`shutdown.rs` provides one `CancellationToken` per role. `cancel_on_signal`
registers the SIGINT and SIGTERM handlers (Ctrl-C on non-Unix platforms) before
it returns, so a signal during the rest of startup is not lost.

- **Reflector.** The token lives in `ReceiverSharedState`. A signal or
  `POST /v1/shutdown` on the control API cancels it. Both backends then stop
  accepting packets, finish queued replies for at most
  `--reflector-shutdown-grace-ms` (default 0), cancel the rest, print the
  summary and return `Ok`.
- **Sender.** A signal cancels the token. The probe loop and the drain stop at
  once, unanswered probes count as lost, and the statistics so far are printed.

On Unix the CLI handles SIGHUP separately for reflectors and file-backed
senders. It serializes blocking reloads off the async workers. A failed
reload preserves the current keys. The SNMP sub-agent uses a child of the role token, and dropping its
handle cancels the worker, including on early returns. Blocking I/O checks for
cancellation every 200 ms. Close acknowledgments have their own 200 ms
deadline. See
[Capacity, drain and shutdown](usage.md#capacity-drain-and-shutdown).

## Session management

In both sequencing modes, a session is identified by the source UDP endpoint,
the actual destination UDP endpoint, the SSID and, if present, the sender's
Micro-session ID. Permissive admission learns identities from traffic.
Provisioned admission needs an exactly matching rule configured at startup.
`--stateful-reflector` only changes how sequence numbers are generated: the
reflector counts its own sequence instead of echoing the sender's. See
[Session provisioning](usage.md#session-provisioning).

Each session entry holds counters, replay state and Follow-Up state.
Only ingress can refresh the idle timer, under the replay policy above.
The default idle timeout is 300 seconds, and 0 turns cleanup off. When the session cap or a
drain rejects a packet, no temporary session is created and no ID or sequence
number is used up. When a session expires, its static provisioning stays in
place.

Each reflector with a nonzero session timeout runs one cleanup worker. It scans
every half timeout, with a minimum of one second. The nix backend runs its
first scan at once, and pnet waits one interval. Each later scan starts one
interval after the previous one finishes, so scans never overlap and missed
scans do not pile up. A timeout of zero starts no worker. Cleanup does not run
inside the async receive loop or the pnet capture loop, so it makes progress
even when no traffic arrives.

The worker first looks for expired sessions under a shared lock on the table,
so existing sessions can still record activity during scans that remove
nothing. Before it commits to retiring a session, it checks again under the
exclusive lock. A session committed for retirement rejects new acquisitions
and queued sends. If no send holds its lifetime guard, cleanup removes it at
once. Otherwise its identity and capacity stay reserved while cleanup waits for
that send outside the table lock. During the wait, other sessions can be
looked up, admitted or controlled, subject to the current cap and drain state.
New identities still need exclusive access to the table, and the initial scan
can still delay them.

Inventory and capacity counts include reserved entries until they are
removed. Direct lookup and admission return `None` for an identity that is
being retired, and a later request can create fresh state once it is gone.
Activity after the commit cannot undo the retirement. Removal through the
control API reserves and waits in the same way. Removal compares the exact
session reference it holds, so a late finisher cannot remove a replacement,
even if numeric session IDs wrap.

Cleanup keeps a temporary reference to each removed session until it releases
the table lock. Committing to retirement and the final removal happen under
the lock, and waiting for busy sends happens outside it. Cleanup drops its
extra references afterward. Sessions that nothing else references are
therefore destroyed, along with the allocator work that involves, outside the
lock. Queued replies and other owners can keep state alive for longer. The
reference buffer grows with the number of removals, and busy sessions need
extra key and reference storage, so cleanup uses some temporary memory and
bookkeeping. Scanning and removal still take the table lock. This does not
put a limit on packet latency or remove every source of contention.

When the control inventory index is enabled, cleanup removes a small first
batch of index entries directly and then buffers the ordinals of further
removals. Sparse expiry can finish without that buffer. If at least three
quarters of the table has gone and buffered removals remain, cleanup builds a
new index of the surviving sessions and destroys the old tree after it
releases the table lock. The survivors include busy sessions that are reserved
for retirement. They keep their original inventory ordinals, so existing page
cursors keep their creation boundary and order. The ordinal buffer and the
replacement index use temporary memory during cleanup. Managers with the index
disabled allocate neither.

On exit, or when the reflector's future is cancelled, the cleanup worker is
stopped and joined before its owner is released. Joining can wait for a scan
that is already running, including its waits for sends to retire. If the
worker fails to start, that is reported as a startup error. A panic in cleanup
cancels only the affected reflector's child shutdown token and is returned as
a receiver error after draining. It does not cancel a shared parent token, and
it does not leave the reflector running without periodic expiry.

### Session admission and lifetime

The internal admission permit records the provisioning decision for one
manager and identity. It holds no lock during authentication and reserves no
capacity. Acquisition checks the current cap and drain state again under the
table write lock.

Each send holds a read guard on the session's lifetime through the syscall and
the state updates. Retirement starts by setting a flag, which cannot be
cleared, under exclusive table access. New sends check that flag before and
after taking the lifetime guard. Removal waits for existing guards outside the
table lock and then removes only that same session instance. The send path
never takes the table lock while it holds its guard. Re-admission creates
fresh state with a new internal ID. Acquisition APIs return `None` when they
reject a session or it is being retired.

## TLV extensions reference

### Supported TLV types

| Type | Name | Behavior and limits |
| --- | --- | --- |
| 1 | Extra Padding | Opaque padding; the SSID is in the base header |
| 2 | Location | Observed addresses and ports, subject to the disclosure policy |
| 3 | Timestamp Information | Reflector ingress and egress clock metadata |
| 4 | Class of Service | DSCP/ECN request, observed values and results |
| 5 | Direct Measurement | Sender and reflector counters |
| 6 | Access Report | Access identifier, return code and sender retries |
| 7 | Follow-Up Telemetry | Previous stateful reflection timestamp |
| 8 | HMAC | TLV integrity; only Extra Padding may follow |
| 9 | Destination Node Address | Local address matching and Linux source pinning |
| 10 | Return Path | Suppression, Same Link, opt-in alternate address, SRv6 or provisioned SR-MPLS |
| 11 | Micro-session ID | Numeric validation, Linux sender steering and receive member checks |
| 12 | Reflected Test Packet Control | Opt-in asymmetric replies and address group filters |
| 13, 14 | Reflected IPv6 extension and fixed header data | pnet reflects both, nix on Linux reflects Type 13 and sets C on Type 14 |
| 15 | Residual BER count, burst and optional nested pattern (sub-TLV 13) | Temporary IANA assignments |

See [header reflection codepoints](conformance/README.md#header-reflection-codepoints)
for allocation and renumbering policy.

### TLV handling modes

`--tlv-mode echo` (default) processes and reflects TLVs and sets U on unknown
types. A malformed TLV gets M; TLVs before it are still processed, and TLVs
after it are copied with U set (RFC 8972 §4). `ignore` copies everything after
the base packet without processing, as a reflector without TLV support does.

### Backward compatibility

Base-only peers get RFC 8762 handling. A sender that requests a nonzero SSID
rejects replies that carry a different nonzero SSID. Replies with a zero SSID
are handled according to `--on-zero-ssid continue|stop`. With `continue`,
later nonzero SSIDs are still checked.

### TLV wire format (RFC 8972 §4)

A TLV has one flags octet, one type octet, a two-octet big-endian value length,
and the value. U, M, I and C use the masks `0x80`, `0x40`, `0x20` and `0x10`;
the lower bits are reserved. C is defined by the extensions that use it,
including Type 12, BER and header reflection. Type-specific layouts are in
`src/tlv/typed/`.

### Class of Service TLV (RFC 8972 §4.4)

The sender and reflector use an explicit [CoS profile](usage.md#cos-profiles).
The reflector retains it with both destination policies for all reply copies.
RFC 8972 reserves the last two bytes, applies policy to DSCP1 and copies
the received DSCP on refusal. Missing ingress metadata or an inability to
mark DSCP prevents a processed RFC CoS reply.

In the default draft profile, the reflector records ingress DSCP and ECN in
DSCP2 and EC2. Local policy decides whether DSCP1 and EC1 are allowed. Socket
support decides whether they can be applied. If the requested DSCP is refused,
the reply reports RPD=01 and uses the received DSCP if policy permits it.
Otherwise it uses the lowest admitted value and also sets C; an empty policy
uses the default DSCP 0. DSCP2 always reports what arrived. A restricted policy
that cannot be enforced suppresses processed CoS replies.

The Windows sender loads qWAVE from System32 only for a nonzero probe DSCP
with CoS enabled. `src/net_policy/qwave.rs` sets up one non-adaptive flow
per connected socket on a blocking worker. The sender shares the guard only
after [querying the flow priority](https://learn.microsoft.com/en-us/windows/win32/api/qos2/nf-qos2-qosqueryflow).
The last owner [closes the handle](https://learn.microsoft.com/en-us/windows/win32/api/qos2/nf-qos2-qosclosehandle),
which removes its flow. Probe sends need no additional QoS calls.

The Windows reflector's blocking transmit worker owns at most one
[addressed qWAVE flow](https://learn.microsoft.com/en-us/windows/win32/api/qos2/nf-qos2-qosaddsockettoflow)
per reply socket. It rechecks priority before timestamping and signing
each CoS copy, skipping the setter for an unchanged destination and DSCP.
Changing peers, sending an ordinary reply or failing verification requires
closing the old flow. A failed close blocks sends on that socket until
cleanup succeeds. Only unrestricted draft replies may use system DSCP
with RPD=01 if verification fails.

Winsock applies ECN independently on each datagram. A CE request
goes directly to the Not-ECT fallback. The reflector reports RPE=10
for Not-ECT fallback or RPE=01 when even Not-ECT cannot be applied.
Destination rules are checked again for the address the reply actually goes
to, including return-path retries. The sender's AIMD response is described
under [TLV-driven sender features](usage.md#tlv-driven-sender-features).

### Location TLV (RFC 8972 §4.2)

The value starts with the destination and source ports, followed by sub-TLVs.
Generic address requests become IPv4 or IPv6 responses without changing the
length. Withheld fields are zeroed; a withheld IP request keeps its generic
type so the family is not revealed. A source MAC request gets a zeroed EUI-64
response. On a wildcard bind the received destination metadata is used, not
the bind address.

### Direct Measurement TLV (RFC 8972 §4.5)

The sender supplies its transmit count; the reflector supplies the session's
receive and transmit counts. See
[counter windows](measurements.md#direct-measurement-counter-window) for the
sender's directional loss estimates.

### Follow-Up Telemetry TLV (RFC 8972 §4.7)

Stateful replies carry the previous reflection's sequence number, timestamp and
method, including accepted kernel or NIC TX corrections. Stateless replies zero
the sequence number and timestamp. The sender matches the reflector's own
sequence number against its reply history to report
[corrected reverse delay](measurements.md#follow-up-corrected-reverse-delay).

### Timestamp Information TLV (RFC 8972 §4.3)

Senders zero all information fields. Reflectors report the clock sources and
methods actually used for T2 and T3. A hardware T2 uses the PHC source; a
software T2 and the current T3 use the system source. See
[Clock synchronization metadata](usage.md#clock-synchronization-metadata).

### Access Report TLV (RFC 8972 §4.6)

Valid IDs 1 (3GPP) and 2 (Non-3GPP) are echoed; other IDs get U set. The
sender retransmits until a usable echo arrives or the retry budget runs out,
including after its main send loop ends. A U-flagged echo is skipped
(RFC 8972 §4) and does not count as an acknowledgement.

### Destination Node Address TLV (RFC 9503 §3)

A local address match is carried to the send path for Linux source pinning. A
mismatch gets U set. When pinning is unsupported or fails, the kernel selects
the source. This is separate from session admission.

### Return Path TLV (RFC 9503 §4)

- Control Code bit 0 selects suppression or a Same Link reply. Linux IPv6
  can choose a different device despite `IPV6_PKTINFO`. Before signing, the
  reflector compares the route's output interface with the requested index.
  A mismatch triggers normal routing with U. The check reuses the bounded
  MTU cache, with separate entries for Same Link and socket device bindings.
  An ordinary Same Link reply keeps its existing fragmentation policy.
- A Return Address is honored only with `--return-path-allow-alternate`. When
  redirection is unsupported or fails, U is set and the reply goes to the
  original source.
- `--srv6-return-forwarding` enables SRH forwarding on Linux with nix. The
  one component that owns sending sets the sticky `IPV6_RTHDR` option, keeps
  the requested SIDs, reserves the last segment slot for the UDP destination,
  and clears the SRH again before ordinary replies. Paths that cannot do this,
  including pnet, fall back with U set.
- Linux SR-MPLS policy indexes each destination by the exact encoded stack.
  The lookup borrows up to 32 bytes from the request. Burst copies share the
  configured stack. Each attempt bypasses the route cache and checks the
  marked route's MPLS encapsulation and TTL through netlink. Only that
  datagram gets the `SO_MARK` control message. A missing or mismatched
  route triggers U and unmarked fallback. See [SR-MPLS setup](usage.md#sr-mpls-return-paths).
- A failed local socket setting (fragmentation policy, send buffer) or an
  unreadable route-table reply is not a return-path failure. The reply is
  dropped, without U and without retargeting it to the sender.

Only the first Return Path TLV can decide routing. `ReturnPathTlv::inspect`
checks all child boundaries before any child changes. The first Control Code
takes precedence over the first address and segment list.
`ReturnPathRequest::decide` checks redirect policy and the ingress interface
before allocating an owned SID list. CoS admission and `TransportPlan` use
the same destination. The SRH encoder writes the final destination directly
when the last requested SID differs from it.

An ignored child within a processed path gets U. A skipped parent keeps
all child bytes. The sender reads nested M and I only inside a recognized
first path before the processing stop. Failed integrity leaves the original
child headers and digest intact. See the [nested flag rules and conformance
limit](conformance/rfc9503.md#nested-flags).

Source, alternate-address and SRH fallbacks are re-signed with the request's
key. See [SRv6 verification](testing-netns.md#retaining-successful-srv6-evidence).

### Micro-session ID TLV (RFC 9534 §3.1)

The sender requires exactly one usable ID TLV, a matching sender ID, and a
nonzero reflector ID that matches its configured or first accepted value. The
learned ID is committed only for a validated reply to a pending probe. With a
key, valid TLV integrity is also required. A rejected reply leaves the probe and
the learned ID unchanged.

The reflector obtains its local ID from `--reflector-member-link-id` or
the Linux bond inventory. Without either option it sends Reflector ID 0
and logs a warning. The sender rejects this reply.

The Linux [inventory check](usage.md#checking-a-linux-bond-inventory) uses
`lag::Inventory`. Each base session has two indexes, from local ID to
interface index and back. Sessions share the verified state of each link.
A sender micro-session ID in a packet key cannot change which inventory
applies. The endpoint pair and SSID select the base session.

`lag::linux::Links` subscribes to link notifications before resolving names.
It uses a separate route netlink socket for queries. Each lookup drains
pending notifications without blocking. When nothing changed, lookup
reuses the existing buffers and maps. Repeated changes to one device
require only one fresh query after the queue drains. Link loss suspends
lookups until recovery. Deletion, renaming or detachment invalidates the
binding even if the same name and index reappear. A lost event stream
invalidates the entire inventory.

For [Linux sender steering](usage.md#steering-probes-on-a-linux-bond),
`lag::sender::Egress` subscribes to traffic control changes before reading
the bond egress filters and member ingress rules. It enumerates all lower
interfaces through `RTM_GETLINK` to catch duplicate marks even on links
outside the inventory. Each run caches a control message containing the
mark for its member index. The group shares one link monitor. Each writable
attempt drains events, checks the link and stamps the probe before calling
`sendmsg`. This keeps rule discovery and control-buffer allocation off the
send path. A change between the check and the system call is still possible.

Each lower interface assigns a distinct local receive mark with `skbedit`.
The shared UDP reader enables `SO_RCVMARK` and decodes the mark, timestamp
and ECN in one pass over the same datagram. The sender ID selects a queue
and its expected ingress mark. Missing, ambiguous or wrong marks fail
before packet copying, peer learning or pending state changes. A matching
mark also requires a fresh link check. Numeric sessions omit this check.

For [Linux reflector steering](usage.md#reflecting-probes-on-a-linux-bond),
the nix socket owner keeps one `lag::reflector::Reflector`. Startup builds
a map from base session and receive mark to local ID and transmit mark.
The reader collects the mark alongside packet information, timestamps and
IP metadata in one pass. `RequestTlvs::admit` checks integrity and
the IDs before session or replay updates. Reply assembly reuses the parsed
TLVs and matched key.

`Transmission::pin_member` binds the reply plan to the bond and its
per-message mark. Route MTU lookups include the mark in the route query
and cache key. The socket owner rechecks the associated link before every
send, including delayed copies and CoS retries. The receive and transmit
paths share the monitor without a lock. [Virtual bond tests](testing-netns.md#reflector-member-selection)
cover both paths. [Physical NIC qualification](conformance/rfc9534.md)
remains open.

### Reflected Test Packet Control TLV (RFC 10052)

Each sender target reuses one Type 12 template. A configured burst starts
with one unpadded reply. Complete feedback increases the count by one.
A bounded queue indexes successful sends by ordinal and retains the exact
control bytes for each, including the AIMD interval. Only distinct replies
that pass session and integrity checks can advance the count. Requests
sent at the same level can advance it only once. An incomplete exchange
at timeout, eviction, CE or invalid control echo clears the queue and
restores the initial request. Older replies can still contribute to
measurements. The pending record holds the actual requested count so
a later change cannot alter the reply totals for that probe.

For a one-copy Type 12 request, the sender tracks the sequence and a
deadline. An admitted matching base reply can release this wait even
when the Type 12 echo cannot earn growth. An older probe's reply, a
duplicate or an invalid base packet cannot release it. The deadline
is the earlier of the reply timeout and any report timer armed by that
send. A disabled reply timeout uses a three-second pacing limit without
changing loss accounting. The retry scheduler recomputes eligibility
against the original report timer after each reply.

Each successful multi-copy send sets a monotonic deadline from socket
acceptance plus the most recent first-reply RTT and the requested
first-to-last copy span. The sender uses local monotonic times, so it
needs no clock alignment. Each session stores one sample ordered by
probe send order. Only the first distinct, validated echo of a request
can update it. A slower first reply to the latest burst can extend the
deadline to arrival plus the span encoded in that request. A valid
CE-marked echo can supply timing while still resetting the copy count.

The timeline keeps this deadline separate from the drawn gap so backoff scales
only that gap. The later deadline wins, subject to the run duration. The
next draw starts from that deadline to avoid catch-up after a long burst.
A retry can extend the wait and a scheduled probe can postpone a retry.
Neither changes the final drain deadline. Feedback resets and history
eviction leave the deadline intact.

The optional [packet budget](usage.md#destination-packet-budget) sets a
second deadline after a successful send. The sender uses the transmitted
copy count and rounds the total exchange time up to a whole nanosecond.
The later of the two deadlines controls probes and retries. Neither
feedback nor a change in the next request can refund the last charge.
A single sender keeps these deadlines locally.

At startup the sender groups repeated destinations by IP when the
packet budget or Type 12 completion wait applies. It treats IPv4 and
its IPv4-mapped IPv6 address as one destination.
Each such group uses a FIFO Tokio mutex. Only the next sender watches
the previous sender's deadline, so a change wakes at most one waiter.
Each member reuses one watch channel. A successful send publishes the
new deadline before releasing the mutex. A failed send leaves the
previous deadline intact. If a member exits early, its last published
deadline still applies. While queued, members process replies and
cancellation and recheck duration, congestion and retry eligibility.
Different destination IPs can proceed independently.

Type 12 reflection is disabled by default.
With `--reflected-control-max-count 0` the reflector treats the TLV as
unsupported and sends one reply with U set. When enabled, a request that
exceeds the count, interval, byte rate (`--reflected-control-max-rate`), byte
volume (`--reflected-control-max-volume`) or burst duration limit gets one
C-flagged reply rather than a reduced burst. The duration is
(count - 1) × interval, capped by `--reflected-control-max-duration-ms`
(default 1000). A burst holds its reply-queue slot until the last copy, so
without that cap a few long bursts could fill the queue and refuse every
other request (RFC 10052 §5). L2 and L3 Address Groups each require a local match;
either mismatch drops the packet, also when Type 12 is disabled, because the
group checks run before the disabled check. Malformed groups are skipped. An L2
group with two- or eight-byte halves is well formed but never matches an
EUI-48 address.

Enabled bursts use deadline queues. Each request takes one budget slot and
gets a fixed transport plan, so a fallback on one copy cannot change the
policy for later copies. Timestamps, stateful sequence numbers, telemetry and
route MTU are evaluated for each copy. `DatagramSender` serializes socket
option changes and sends, and caches sticky settings that succeeded separately
for each address family. Rate limiting or a send failure can stop the rest of
a burst.

The first successful dispatch anchors the burst to a monotonic clock.
`next_deadline` advances the previous target by one interval. The next
dispatch must also respect the greater of the configured minimum interval
and the payload transmission time at the configured maximum byte rate,
rounded up to a whole nanosecond. A delay of a full interval or more starts
a new timeline at the actual dispatch. Each successful attempt keeps its
own time sample from immediately before calling the datagram sender.
Retries, signing and queue bookkeeping cannot move the anchor to a failed
attempt. Equal deadlines retain enqueue order.

The Linux nix backend lazily opens a nonblocking monotonic timerfd and shares
it across all sessions on the socket. An earlier deadline replaces the
alarm. Unrelated socket readiness leaves it armed. The receive loop checks
the queue between datagrams. If the timer fails, the reflector uses the
Tokio timer, as on other nix platforms. The pnet worker waits for either a
handoff or the earliest deadline. Both backends keep queued work cancellable
until dispatch.

An attempt that needs no trimming reuses the current copy's buffer. Shaping
uses a separate buffer, so a retry over another route can send the full reply
without inheriting a clamp's C flag or padding. Every attempt refreshes T3 and
generated HMACs, and failed sends do not use up sequence or counter state.
Earlier burst copies keep the original template, and the last copy takes over
its buffer.

On Linux, Windows and macOS (native unicast IPv6) the reflector looks up the
route MTU of each size-controlled reply (Type 12, reflected headers or BER,
burst copies included) and subtracts the IP, UDP and SRH
overhead. The lookup follows `--interface`. Windows and macOS query the kernel
on every attempt; macOS has no estimate for interface-pinned sockets and drops
size-controlled replies there. On Linux, netlink notifications, a 250 ms
expiry and a refresh on `EMSGSIZE` keep a cache current. The cache holds at
most 256 entries. When
it is full, a second-chance queue replaces one route instead of clearing the
whole working set. A hit marks an entry for another chance but does not extend
its expiry. Expired entries are rejected on lookup or replaced. A notification,
or a failure to receive notifications, clears both the entries and the queue
state. Padding and optional reflected-header TLVs may shrink to fit, but
mandatory fields may not. An MTU clamp sets C and stops the burst. If the MTU
budget is unknown, the reply is dropped. See
[Reply size and route MTU](usage.md#reply-size-and-route-mtu).

Drain rejects new session identities. Expiry retires a session's queued sends.
Shutdown stops intake, allows the configured grace period, then cancels the
rest. `reply_queue_rejected` counts refused requests, and
`queued_replies_cancelled` counts copies that were never sent. The aggregate
drop count goes up by one for each rejected request, and by one for each
request whose remaining copies were cancelled.

### Residual BER TLV

Outer Type 15 carries the error count and maximum burst in
eight fixed bytes, followed by an optional pattern sub-TLV (Type 13).
Sub-TLV 13 takes priority over the session pattern, the reflector-wide pattern
and finally `ff00ff00`. A provisioned session keeps its pattern across queued
replies and MTU retries. Patterns must be at least four bytes long.
The reflector checks the padding it received,
reports the forward errors, and repairs the padding for the reverse
measurement. Missing, empty, duplicate or misaligned request padding, duplicate
BER TLVs and duplicate patterns get C on the BER TLV. A short outer value
gets M+C. A short pattern gets M on the child and C on the parent. Either
M stops processing of later extensions. Unknown nested values get U.

BER padding goes after the HMAC, outside the bytes it covers, so corruption in
the padding can be measured without touching the signed metadata. Parent and
nested flags and integrity decide whether the sender records an observation.
U on Extra Padding, the BER TLV or a BER sub-TLV makes the sender log one
warning and stop requesting BER. Delay and loss measurement continues.
The sender ignores U on extensions after a malformed TLV or BER sub-TLV
because the reflector leaves those requests unprocessed. If the sender
included a pattern sub-TLV, the reply must echo its bytes for either BER
direction to count. A nonzero count with a zero burst still contributes
to bit and packet error statistics. The burst measurement is unavailable.
Legacy Types 240–243 get U, and `--ber-omit-burst` is a migration error. See
[migration and peer compatibility](ber-migration.md).

The reflector passes the original padding error count and burst to one
bounded collector shared across sessions. It records each request before
queueing a transmission. The control API and shutdown report snapshot the
collector under a mutex and serialize after releasing it. Ordinary probes
on a mixed reflector bypass the lock. See [reflector counters](measurements.md#reading-reflector-ber-counters).

After reply admission, the sender uses the probe history to recover the
original padding size and record the first valid forward BER result. For
Type 12, the reflector sequence history also tracks whether a reverse
sample has already been counted. These flags share the bounded histories
used for delay and Follow-Up correlation. Each direction uses its own
padding bit count. See [BER measurements](measurements.md#integrity-and-ber).

A BER interval lasts `--ber-interval` × `--send-delay`. The length is fixed at
startup and stays the same under ECN backoff. Thresholds are per million. Only
a completed interval that goes above a threshold raises an alarm. Empty
windows are left out, and the current partial window never raises alarms. See
[retention](statistics.md#memory-and-ber-history).

On Linux, Windows and supported macOS IPv6 sockets the sender fits whole
pattern repetitions to the connected route MTU. Fixed padding can shrink
and return to the configured size. [Automatic padding](usage.md#automatic-ber-padding)
keeps one repetition in the original template and fills the available
space after header selection. The startup check uses the same MTU as the
initial fit. Each send reads the route MTU again. When that value and
the presence of an Access Report are unchanged, the sender reuses the
fitted automatic padding. If keeping every header request would leave less than
one full pattern, the sender drops header requests from the end until
one pattern fits. The reflector removes optional reflected headers before
shrinking padding. Standalone BER replies need room for at least one full
pattern, and trimming sets C on BER.

Type 12 replies can omit padding, carry an empty Extra Padding TLV or
carry a whole number of pattern repetitions. Each copy keeps the original
forward counters. If the specified length would cut a pattern short, the
reflector rounds the padding down and sends one reply. Any Type 12 limit,
including a route MTU clamp that only removes headers, sets C on both
Type 12 and BER. The reflector signs the final metadata for each copy.
If mandatory fields cannot fit, it drops the reply.

UDP checksums and link CRC or FEC can discard corrupt packets before
delivery, so this measures residual errors in delivered packets.

C flags set for BER, Type 12, header reflection, CoS and nested control
reasons have fixed counters, and each reason is logged with its own throttle
after the reply has been sent. Header reasons carry fixed provenance metadata
so the reflector can tell whether the offending header survived size
trimming. Failed MTU attempts do not affect later retries.
Administrative trimming counts an existing request HMAC once and reserves room
for a new HMAC only when one is needed. The shorter reply keeps complete TLV
framing and does not fill the space of removed headers with raw zero bytes
after the HMAC.
The [matrix](conformance/draft-stamp-ber.md) records the diagnostics for the
TLV-enabled profile. Every known place where the reflector sets C itself has a
specific reason. `peer_c_preserved` separately counts C copied from the peer
in complete child headers of Location, Timestamp Information, Return Path,
Type 12 and BER containers. This count reads headers only and stops at
incomplete child framing. It never decodes values or unknown container
formats, does not validate opaque values, and does not affect packet
processing. Legacy tails in TLV-ignore mode are not interpreted.
The structural C for a short BER TLV is set before HMAC verification, so it
can still be counted when an I is added later. Failed digests and payload
bytes stay opaque. Zero-checksum validation, platform MTU and physical LAG
remain listed as limitations.

### Reflected IPv6 Extension and Fixed Header Data TLVs (draft-ietf-ippm-stamp-ext-hdr-26)

Type 13 (IPv6 extension header, §4.1 and §4.2) has an 8-octet Requested
field. Type 14 (IP fixed header, §6.1 and §6.2) has a 4-octet Requested
field. The TLV length is the full size of the target header, and a Type 13
length must be a multiple of 8. Each zero octet in Requested is a wildcard. A
Requested field with nonzero octets must identify exactly one unconsumed header
of matching length. If it matches more than one, the reply gets C and nothing
is copied or consumed. An all-zero Requested field selects the first
unconsumed header of that length and is filled with that header's first
octets. A nonzero Requested field is left as it is, and the rest of the header
is copied into Received. Separate allowlists of source IPs control whether
fixed headers and extension headers are disclosed, and both deny by default.
Each captured header is reflected by at most one TLV, so successive TLVs pair
with successive headers. If no headers were captured, or none match, C is set
and the value is left unchanged. A Type 14 after a Type 13 sets C on every
header TLV, and nothing is copied (§7.1).

Revision 26's example with identical prefixes contradicts its own ambiguity
rules. The shared processor follows the rules: repeated ambiguous nonzero
selectors get C without consuming a header, and all-zero requests select each
capture once, in order. See the [conformance interpretation](conformance/draft-stamp-ext-hdr.md#revision-26-interpretation).

Each listener emits a `header_capture` event after socket or channel setup.
It reports [capture capabilities and disclosure policy](usage.md#ipv6-extension-headers)
separately.

- **pnet** walks up to four IP-in-IP encapsulations and borrows each
  contiguous IPv6 extension chain before copying it into the packet capture.
  Type 13 matching follows each layer’s Next Header fields using the same
  record parser as capture. This keeps atomic Fragment headers at eight
  bytes and preserves their reserved fields. Parsing the fixed headers for
  boundaries grants no permission to return them. Raw capture requires
  complete, valid wire checksums.
- **nix on Linux** enables `IPV6_RECVHOPOPTS`, `IPV6_RECVDSTOPTS` and
  `IPV6_RECVRTHDR` on IPv6 sockets and reflects Type 13 from that ancillary
  data, in wire order. It reuses one buffer per listener when all three
  options succeed and either Type 13 or reverse generation is enabled. A malformed record
  invalidates the chain for that packet. Type 14 gets C.
- **nix on macOS and FreeBSD** supplies no headers, so both types get C.

Assembly sets C on each valid IPv6 Extension Header Control child (§5.1).
On Linux the [reverse-header allowlist](usage.md#ipv6-extension-headers)
lets either backend build a fixed-size plan from observed option types.
The queue retains only padding choices and the control offset. The reflector
checks MTU space for each copy and clears C before signing when both the
payload and headers fit. Per-message ancillary data confines the options
to that send. If the kernel rejects them, the reflector restores C and signs
the fallback again. Counters describe the successful send.

On the sender, Linux can attach one Hop-by-Hop and then one Destination Options
header (`--attach-ext-hdr`). Requests given with `--reflected-ipv6-ext-hdr`
replace the automatic ones and must match the attached headers in order. If
they cover an ambiguous subset, they need a selector. Type 14 covers the sender's one fixed
header. A failure to attach a header or set up the route MTU aborts startup.
See [IPv6 extension headers](usage.md#ipv6-extension-headers) and the
[conformance matrix](conformance/draft-stamp-ext-hdr.md).

## Prometheus metrics

The `metrics` feature exposes sender and reflector counters, session counts,
and processing and RTT measurements. `--metrics` starts the endpoint (default
bind `127.0.0.1:9090`). The Prometheus exporter is built without its own HTTP
listener: `metrics/mod.rs` installs the recorder and serves `/metrics` from an
axum server. A bind failure stops startup. A non-loopback bind logs a warning
because the endpoint has no authentication. Series are defined in
`src/metrics/` and are not registered in advance, so each one appears only
after its first event. See [Observability](usage.md#observability).

## SNMP AgentX sub-agent

The `snmp` feature (Unix only) connects to an AgentX master over a Unix socket
(default `/var/agentx/master`) and exposes
[STAMP-SUITE-MIB](../mibs/STAMP-SUITE-MIB.mib) in both roles. Sender counters
are updated during the run through the sender observer.

### Protocol subset

The sub-agent is read-only and implements the sub-agent side of
[RFC 2741](https://www.rfc-editor.org/rfc/rfc2741.html).

| PDU | Handling |
| --- | --- |
| Open, Register | Sent at connect and after each reconnect. |
| Get, GetNext, GetBulk | Answered from the MIB handler. |
| TestSet | Response with `notWritable` (17). |
| CommitSet, UndoSet | Response with `commitFailed` (14) or `undoFailed` (15). |
| CleanupSet | No response (RFC 2741 §7.2.4.4). |
| Close from the master | Acknowledged with a correlated Response before teardown (§7.1.8). |
| Other types | Logged and ignored. |

- GetBulk returns results iteration by iteration (§7.2.3.3). An exhausted range
  keeps its position with `endOfMibView` until every range is exhausted.
- Search ranges honor an inclusive start once and an exclusive end
  (§5.2, §7.2.3.2, §7.2.3.3).
- A request with more than 256 search ranges gets `genErr` with index 257 and
  no varbinds (§7.2.3); the next request on the same connection works.
- Limits: 1 MiB incoming payload, 256 search ranges per PDU, at most 100
  GetBulk repetitions.
- Both byte orders are decoded according to each PDU header. Responses use
  network byte order. Only the default context is supported.

### Framing and failure handling

`PduReader` keeps partial frames across 200 ms read timeouts and checks
lengths before it allocates or indexes. EOF ends the connection. If the first
connection attempt fails, the sub-agent logs a warning and STAMP keeps
running without SNMP; it never retries that first connection. Later failures
trigger reconnection and re-registration with exponential backoff from 1 to
30 s. A supervisor logs panics in the event loop.

The Open and Register handshakes check the eight-byte Response prefix, the
error status, the packet ID and, after Open, the session ID. Net-SNMP may
append the original administrative binding, and only the matching OID and
value are accepted. RFC 2741 defines no value for administrative transaction
IDs, so they are not compared. Each handshake read and frame write has an
absolute 30-second deadline and checks for role cancellation. Tests against a
separately written master cover invalid responses, both byte orders and
cancellation.

### Tests

- `tests/agentx_protocol_test.rs` runs a separately written master over a real
  Unix socket against the production session and event loop. Its encoder and
  decoder do not use production codec helpers. It covers GetBulk ordering and
  end-of-MIB positions, inclusive and exclusive bounds, zero repetitions, header
  and payload fragments that each cross a 1.25 s gap (longer than the read
  timeout), coalesced PDUs, cancellation during a partial frame, the Close
  acknowledgment and the range-limit error.
- Unit tests in `src/snmp/agentx.rs` cover every split offset with
  `WouldBlock`, `TimedOut` and `Interrupted`, truncated frames and oversized
  headers.
- `tests/proptest_tlv.rs` and the `agentx_decode_header` and
  `agentx_decode_oid` fuzz targets feed arbitrary bytes to the decoders.
- `scripts/release_checks.py` runs a real Net-SNMP master and clients against
  the binary. See
  [release procedures](releasing.md#authenticated-control-and-a-reference-snmp-master).

These tests cover the subset above. They are not a full SNMP certification.

## Hardware-assisted timestamping

The `--hwtstamp` modes need the `hwtstamp` build feature for the kernel read
paths:

| Mode | Behavior |
| --- | --- |
| `auto` (default) | Kernel software timestamps where available; no NIC changes and no privileges |
| `on` | Also attempt Linux NIC timestamps (`SIOCSHWTSTAMP`, needs `CAP_NET_ADMIN`); warn and fall back on failure |
| `off` | Userspace timestamps only |

On Linux, RX timestamps come from `SCM_TIMESTAMPING` and TX timestamps from
`MSG_ERRQUEUE`, matched by `SOF_TIMESTAMPING_OPT_ID`. On the sender, a TX
report replaces the stored T1 of its probe. On the reflector, a TX report
corrects the Follow-Up record. T3 in the current reply stays a software
timestamp because it is written before transmission. A hardware report can
replace a software record, but a later software report cannot replace a
hardware one.

macOS supports software RX timestamps through `SO_TIMESTAMP`. Windows has no
kernel or NIC timestamp path. A capability probe does not prove that a
hardware timestamp was used. NIC PHCs must be synchronized with the clocks
used at both endpoints, for example with ptp4l and phc2sys. The
synchronization declarations and the S bit do not synchronize anything. See
the [two-host verification procedure](testing-hardware-timestamps.md).

## Benchmarks

[benchmarks.md](benchmarks.md) covers the Criterion and live UDP benchmarks,
how to record results, and their limits. In-process timing and loopback
throughput do not establish physical NIC capacity.

## See also

- [Usage](usage.md)
- [Protocol overview](protocol.md)
- [Measurement semantics](measurements.md)
- [Security](security.md)
- [Integration tests](../tests/README.md)
