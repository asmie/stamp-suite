# Integration tests

This page lists the integration tests in `tests/`, the platform and features
each one needs, and how to run the ignored ones. General build and lint
commands are in [CONTRIBUTING.md](../CONTRIBUTING.md#tests). The
[profile limits](../doc/conformance/README.md#known-limits) say which results
come from software fixtures or a single backend, and what still needs a
physical testbed.

When you merge or move tests, keep their boundary inputs and their independent
checks.

## Running the default suite

```bash
cargo test --all-features
```

This runs every test that needs no special privileges. Two things exclude a
test:

- **Build gates (`cfg`).** Some files compile only on certain platforms, with
  certain features, or with one receiver backend. "nix" in the table below
  means a build that selects the nix backend: the default on Linux and macOS,
  and any build with `ttl-nix`. `--all-features` defaults to nix and also
  supports `--reflector-backend pnet`. Some tests specifically require a
  pnet-only build with `--no-default-features --features ttl-pnet`.
- **`#[ignore]`.** Tests that need raw sockets, root or namespaces are ignored.
  Each also checks its own environment variable before doing anything. See
  [Tests that need privileges or namespaces](#tests-that-need-privileges-or-namespaces).

The pnet backend's library tests need no capture capability, because its send
worker uses ordinary UDP sockets. They also check that the Ethernet source MAC
is carried through ingest and transmission for IPv4 and IPv6:

```bash
cargo test --locked --no-default-features --features ttl-pnet --lib
```

The library and test targets that CI requires on Windows and macOS are listed
in [release procedures](../doc/releasing.md#procedures).

## Test files

| File | What it tests | Runs when |
| --- | --- | --- |
| `agentx_protocol_test.rs` | Independent AgentX master over a Unix socket: GetBulk order and end-of-MIB positions, search range bounds, fragmented and coalesced frames, cancellation, Close acknowledgment, range-limit error, invalid handshakes and both byte orders. | Unix, `snmp` |
| `ber_measurement_test.rs` | End-to-end BER (draft-ietf-bpm-stamp-ber-02): directional errors, padding repair, HMAC, duplicate exclusion, peers without BER, C-flag cases; IPv4/IPv6, open/authenticated. | always; the real-reflector signing test needs Linux nix |
| `ber_regression_test.rs` | BER counts and bit error bursts through packet processing. | always |
| `burst_transmission_test.rs` | Live interleaved burst replies: IPv4/IPv6, open/authenticated, NTP/PTP, stateless/stateful, CoS, Direct Measurement, Follow-Up, HMAC and kernel TX correlation. | Linux, nix |
| `capacity_test.rs` | Offline capacity CLI, bidirectional example totals, oversubscription, missing inputs, invalid inventory and exit codes. | always |
| `clock_metadata_test.rs` | Clock discipline, timestamp encoding and TX provenance on the wire, for IPv4/IPv6, open/authenticated and stateless/stateful. | Linux, nix |
| `config_file_test.rs` | TOML configuration file: CLI precedence, parse errors that name the path, unknown keys, and the logged warning for a config file writable by group or other. | always; the warning test needs Unix |
| `control_api_test.rs` | Control API end to end over raw HTTP/1.1. | `control` |
| `dual_stack_test.rs` | A reflector bound to `::` answers an IPv4 client through the dual-stack socket and reports its real TTL and DSCP. Returns early when `net.ipv6.bindv6only` is set. | Linux, nix |
| `ext_hdr_nix_test.rs` | Type 13 reflection from ancillary data on the nix backend. | Linux, nix; ignored, see [User-namespace tests](#user-namespace-tests) |
| `ext_hdr_revision13_test.rs` | draft-ietf-ippm-stamp-ext-hdr-26 sender rules: random source ports, local reflector port exclusion across bind addresses (Linux nix), TTL/Hop Limit 255 (including IPv4-mapped), session state notifications and their deadlines. | Linux, macOS |
| `idle_cpu_test.rs` | A real reflector process returns to idle after traffic and still receives the next packet; IPv4, IPv6 and kernel timestamps. Reads child CPU time from `/proc`. | Linux, nix |
| `imix_test.rs` | Offline CLI and TOML sizing, live wire lengths, seed replay, Access Report retries, per-size summaries, zero-copy Type 12 requests and startup rejection. | Offline checks on all platforms, live checks on Linux |
| `key_rotation_test.rs` | Two live senders rotate at different times during reflector overlap. Relays hold replies across SIGHUP and check signatures. A failed sender reload retains the working key. | Unix, nix |
| `key_reload_test.rs` | `receiver::reload_keys` (the SIGHUP path) publishes a whole keyset or preserves the current snapshot on invalid, duplicate, inaccessible or missing symlink targets. | Unix |
| `keyset_fallback_test.rs` | Per-SSID and default keys through source and SRv6 fallback replies, queued burst rotation and revocation; IPv4/IPv6, open/authenticated. | Unix, nix |
| `loopback_ipv6_test.rs` | IPv6 through `process_stamp_packet`: authentication, CoS, Location, Destination Node Address, Micro-session ID, BER and unknown TLVs. | always |
| `loopback_test.rs` | Sender and reflector over loopback: single and multiple packets, authentication, timestamp order, stateful multi-client, IPv6, Location TLV. | always |
| `malformed_input_test.rs` | Malformed base packets and TLV chains through the reflector: base sizes, TLV layouts, HMAC order, Return Path sub-TLVs. | always |
| `man_page.rs` | `dist/man/stamp-suite.1` matches the clap definition. Regenerate with `STAMP_UPDATE_MAN=1 cargo test --all-features --test man_page`. | Linux |
| `metrics_accounting_test.rs` | Real Prometheus scrapes match burst copies, suppression, queue rejection and rate limits. | Linux, nix, `metrics` |
| `mixed_clock_test.rs` | Live sender against an independently encoded NTP/PTP peer in both directions, with a UTC offset and clock quality metadata; IPv4 open, IPv6 authenticated. | always |
| `multi_key_hmac_test.rs` | Per-SSID HMAC verification and signing: single-key fallback, key selection, rejection without a key. | always |
| `multi_target_test.rs` | One sender measuring several reflectors, each in its own session. | Linux, nix |
| `netns_conformance.rs` | Wire behavior across network namespaces (bond member selection, CoS, SRv6, SR-MPLS, header reflection, Address Groups, BER, Type 12, TTL). | Linux; ignored, see [Namespace conformance tier](#namespace-conformance-tier) |
| `output_stream_test.rs` | CLI stdout stays parseable with logs, packet details, periodic reports, BER and measurement CSV, reflector shutdown, schema output, validation errors, blocked stdout and broken pipes. Sender reply diagnostics are JSON log records under `--log-format json`. | Linux, nix |
| `pnet_loopback_test.rs` | Real pnet capture on `lo`: open, authenticated and TLV round trips, and that bad UDP checksums get no reply. | Linux, `ttl-pnet` without `ttl-nix`; ignored, see [Raw capture (pnet)](#raw-capture-pnet) |
| `pnet_endpoint_test.rs` | Assigned and explicit ports across configured families/wildcards, both reply families, Location metadata, signatures, retained bind conflicts, unavailable counterpart, disabled IPv6, large packets through maximum UDP payloads, counted fragmented requests and graceful shutdown. | Linux, `ttl-pnet` without `ttl-nix`; five ignored namespace tests |
| `pnet_nested_headers_test.rs` | Actual mixed IPv4/IPv6 tunnel capture: exact outer-to-inner fixed-header replies, innermost identity/hops, independent signatures, corrupt UDP checksums and excessive depth rejection with valid follow-ups. | Linux, `ttl-pnet` alone or with `ttl-nix`. One ignored namespace test |
| `proptest_tlv.rs` | Property tests: typed TLV and wire round trips, and no panics in TLV, packet and AgentX decoders on arbitrary bytes. | always; AgentX properties need `snmp` |
| `ptp_e2e_test.rs` | PTP/NTP encoding and the reflector's declared clock metadata in Type 3. | always |
| `replay_control_test.rs` | Type 12 replay handling (RFC 10052 §5): one U-flagged reply for duplicate, reordered or old requests; wraparound, SSID isolation, HMACs, both sequencing modes and drop policies; IPv4/IPv6. | Linux, nix |
| `reply_queue_test.rs` | Reply queue overload and recovery without consuming sequence numbers; SIGINT/SIGTERM shutdown with immediate or graceful drain of queued bursts. | Linux, nix |
| `required_micro_session_test.rs` | A sender rejects replies without a usable requested Micro-session ID; IPv4/IPv6, open and authenticated. | always |
| `micro_session_sender_test.rs` | Numeric sender IDs share one UDP port pair with independent loss, duplicate tracking and reflector ID learning on IPv4 and authenticated IPv6. IPv4 tests check shared Type 12 waits and destination packet budgets across members. Linux also checks weighted IMIX replay under a shared rate cap. | always |
| `micro_session_reflector_test.rs` | A micro-session sender against a real reflector: without `--reflector-member-link-id` the reflector replies with ID 0 and the sender rejects every reply, naming the cause; with it, replies are accepted. | Linux, nix |
| `route_mtu_test.rs` | Sender and reply route MTU changes, IMIX resizing and fixed frame refusal, BER padding, header trimming, alternate destinations, C-flagged clamps and final HMACs. | Linux, nix; ignored, see [User-namespace tests](#user-namespace-tests) |
| `same_link_reply_test.rs` | Return Path control code 0x1 (RFC 9503 §4.1.1): the reply leaves on the arrival link, or U is set where that cannot be done. | Unix, nix |
| `scoped_ipv6_test.rs` | Link-local IPv6 over a veth pair: replies, delayed bursts, alternate return address and CLI zones, on both backends. | Linux; ignored, see [User-namespace tests](#user-namespace-tests) |
| `sender_measurement_test.rs` | Independent peer checks sender summaries, DSCP and directional ECN on Linux/macOS/FreeBSD, IPv6 control feedback, Type 12 pacing across Access Report retries, burst collection, duplicates, counter gaps and Follow-Up summaries. | always |
| `sender_default_local_test.rs` | A sender without `--local-addr` gets replies from an IPv6 target and from mixed IPv4/IPv6 targets. | Linux, nix |
| `base_protocol_wire_test.rs` | Raw base-packet layout, sequence progression, NTP/PTP timestamps, zeroed transmitted and ignored received MBZ, authenticated signatures, stateless echo, stateful controls and symmetric trailers. Uses SSID zero for the base profile. | Sender: always; reflector: Unix, nix |
| `return_path_wire_test.rs` | One originated Return Path, unique children, SR-MPLS/SRv6 network bytes and signatures; first-owner routing, child flag derivation, complete framing and selected lengths, Control Code precedence and failed-integrity copies. Copy exceptions keep the inherited flag requirement Partial. | Sender: always; reflector: Unix, nix |
| `header_request_wire_test.rs` | Independent sender bytes for zero-filled Received fields, fixed header family lengths/selectors, opt-in and unique control-only TLVs; actual IPv6 ancillary headers establish request lengths/order, selective subsets and mutable-option masking. | Control: always; fixed: Linux and Windows; attachment case: Linux, ignored namespace test |
| `header_reflection_wire_test.rs` | Actual reflector header disclosure, ordering and reverse-header control; complete-checksum IPv6 injection for pnet, ancillary capture for nix, independent STAMP/HMAC bytes and integrity-failure copies. | Linux, both backends; ignored namespace test |
| `sender_pacing_test.rs` | A sender keeps its schedule when the reflector port is closed (ICMP errors), and interim reports continue during the final wait. | always |
| `sender_schedule_test.rs` | `--count 0` with `--duration`, duration before count, sub-millisecond and Poisson intervals, destination packet budget, `--interface`. | always; interface test on Linux and macOS |
| `session_auth_admission_test.rs` | Rejected base packets do not create or refresh sessions: bad HMACs, unknown SSIDs, key rotation, strict short packets; an invalid TLV HMAC still gets an I-flagged reply. | Unix, nix |
| `session_capacity_test.rs` | Session cap rejection keeps sequence state; with `control`, drain and resume, runtime caps, expiry and drop counters. | Linux, nix |
| `session_identity_test.rs` | Session identity and static admission on real sockets: SSIDs, Micro-session IDs, source ports and wildcard-bind destinations. | Unix, nix |
| `pending_probe_limit_test.rs` | Independent sender peers: bounded retention, silent loss, late/duplicate replies, cancellation, Access Report retries and per-target budgets; IPv4/IPv6 and open/authenticated modes. | always; multi-target case Linux only |
| `reflector_launcher_test.rs` | Continuously held port contention, kernel-selected ports, metadata setup before first send without readiness traffic, clean receiver exit, startup stderr/status bounds, timeout cleanup and child reaping. Linux also checks original socket closure and retained duplicates independently of endpoint occupancy. | Unix, nix; kernel socket-identity checks on Linux only |
| `tlv_extension_wire_test.rs` | RFC 8972 echo order, U/M/I flags and integrity gates through a real reflector, checked against independently built bytes and HMACs. | Linux, nix |
| `type12_policy_test.rs` | Type 12 policy decisions (rate, volume, count, burst duration, Address Groups, protected admission) through real UDP dispatch and independent bytes. A burst over the duration limit gets one C-flagged reply and does not hold the reply queue. | Linux, nix |
| `cos_ecn_wire_test.rs` | Actual ingress/reply IP markings, raw CoS fields, global/scoped admission, ECN refusal, burst/ordinary isolation and independent signatures. | Linux, nix |
| `ecn_path_test.rs` | Real sender/reflector diagnostics under independent forward/reverse kernel ECN rewrites, raw IP/TLV capture, signatures, policy refusals and matching report matrices. | Linux, nix; one ignored namespace test |
| `session_ssid_validation_test.rs` | Sender SSID checks and zero-SSID policies against an independent peer; IPv4/IPv6, open/authenticated. | always |
| `sender_zero_checksum_test.rs` | Actual CLI sender capture, zero/nonzero checksum fields, NTP/PTP, default/five-byte BER patterns, independent base/TLV digests and samples, plus kernel rejection of invalid-checksum signed replies. | Linux, any backend profile; one ignored namespace test |
| `zero_checksum_test.rs` | Captured IPv4 checksum-zero ingress, kernel checksum-drop controls, BER padding repair and signatures, strict/provisioned admission, replay boundaries and authenticated base corruption. | Linux, nix; eight ignored namespace tests |
| `snmp_lifecycle_test.rs` | CLI exits after finite sends, startup failures, signals and silent initial/reconnect handshakes. | Unix, `snmp`; reflector needs nix |
| `startup_failure_test.rs` | Startup failures (bind, key file, missing key, bad BER pattern, missing interface, oversized combined TLVs) return errors; total loss and shutdown do not, and a permanent send failure ends a finite run. Retained silent peers and automatic sender ports avoid released-port races; IPv4/IPv6 total loss verifies the probe and distinct source port. | always; some cases Linux only |
| `tlv_flag_semantics.rs` | U, M, I and C flag rules (RFC 8972, RFC 10052, draft-ietf-ippm-stamp-ext-hdr-26) through `process_stamp_packet`. | always |

Shared helpers and data:

| Path | Purpose |
| --- | --- |
| `common/wire_hmac.rs` | HMAC-SHA-256 computed directly with `hmac` and `sha2`, so wire tests do not use the production HMAC or coverage code. |
| `common/wire_mode.rs` | Open, keyed-open and authenticated request layouts, with offsets taken from RFC 8762 and RFC 8972 rather than from the crate. |
| `common/wire_tos.rs` | Read IPv4 TOS or IPv6 Traffic Class and source address from the same datagram in independent wire tests. |
| `common/case.rs` | Guard that prints the current matrix combination when an assertion inside a loop fails. |
| `common/ipv6_headers.rs` | Linux ancillary-data capture of IPv6 headers for independent UDP peers. |
| `common/reflector.rs` | Child reflector lifecycle: port 0, JSON readiness, bounded stderr draining and kill/wait cleanup. |
| `common/receiver.rs` | In-process fixtures retain a bound socket and shared state on a dedicated current-thread runtime; cancel and join on teardown. |
| `common/child.rs` | A spawned sender or other child with stdout and stderr drained on threads, a bounded `finish` that kills and reports the stderr tail, and kill/wait on drop. |
| `common/inet.rs` | RFC 1071 Internet checksum, the RFC 768 UDP checksum field, and Linux `InCsumErrors` from `/proc/net/snmp`. |
| `common/context.rs` | Default `ProcessingContext` for tests that call `process_stamp_packet`; tests override only the fields they exercise. |
| `common/hops.rs` | Independent reception of IPv4 TTL and IPv6 Hop Limit metadata on Linux and macOS. |
| `netns/mod.rs` | Namespace fixture for `netns_conformance.rs`: namespaces, veth links, tcpdump capture and pcap parsing. |
| `netns/bond.rs` | Linux transport experiment with synthetic STAMP traffic. Checks per-datagram selection and receive marks against four independent lower-interface captures. |
| `netns/bond/ber.rs` | Injects known padding errors and a dropped probe on each member in turn. Checks the captured bytes and each micro-session's BER and loss totals. |
| `netns/bond/evidence.rs` | Paired captures, per-port counter snapshots and test session metadata for the offline LAG checks. |
| `netns/bond/inventory.rs` | Linux bond inventory preflight and session lookups under link loss, recovery, detachment and replacement with the same interface index. |
| `netns/bond/sender.rs` | Linux sender captures, crossed replies before and after peer learning, and rejection of missing, conflicting or changed rules. |
| `netns/bond/reflector.rs` | End-to-end bond captures, reflector admission, return paths, member loss and steering changes during queued replies. |
| `netns/congestion.rs` | Two Classic ECN senders and a TCP flow share a shaped link. Checks directional CE, Type 12 replies and backoff during repeated loss. |
| `netns/mpls.rs` | Two MPLS routers with captures of label imposition, each pop, final delivery and unmarked fallback. |
| `netns/return_path.rs` | Two reflector links and a transit router for RFC 9503 source, interface, alternate destination, SRH, MTU and fallback captures. |
| `ecn_path_test/evidence.rs` | Optional pcap and report output for `ecn_path_test.rs`, written when `STAMP_ECN_CAPTURE_DIR` is set. |
| `privileged/mod.rs` | Shared skip policy: with `STAMP_REQUIRE_PRIVILEGED=1` an unavailable prerequisite fails instead of skipping. |
| `fixtures/interop/` | Request and reply bytes for the Python wire fixtures; see [testing-interop.md](../doc/testing-interop.md). |
| `fixtures/residual-ber/` | BER field values, request vectors and frozen replies for `scripts/interop_ber.py`, and Teaparty captures; see [BER migration](../doc/ber-migration.md#interoperability). |
| `proptest_tlv.proptest-regressions` | Saved proptest failure seeds, replayed on every run. |

## Reflector startup

The live suites share the lifecycle helpers above. Child reflectors bind port
zero and report their assigned address; in-process fixtures pass an owned
socket to the nix backend. Neither releases a reserved UDP port before binding.
Stderr is drained continuously, and a startup failure reports the exit status,
the PID and the last 64 KiB of stderr. A timeout kills and reaps the child.
There are no startup retries or warm-up send loops: a test that needs a first
packet sends it once, after it has the bound endpoint.

Child fixtures run two Tokio workers, so test resource use does not depend on
the host's CPU count. See
[startup diagnosis and reproduction](../doc/testing-startup.md). These tests
run in the Linux default and all-features jobs and in the native macOS jobs.

## Tests that need privileges or namespaces

These tests are ignored by default, so they run only with `--ignored`. Most
also need an environment variable; the last column says what happens when it is
missing.

| Test | Gate | Needs | Without the gate or a prerequisite |
| --- | --- | --- | --- |
| `pnet_loopback_test` | `ttl-pnet` build | `CAP_NET_RAW` | Skips, or fails in required mode |
| `pnet_endpoint_test` | `ttl-pnet` build, `STAMP_PNET_ENDPOINT_TESTS=1`, `STAMP_PARENT_NETNS` | Private network namespace, `CAP_NET_RAW` | Fails |
| `pnet_nested_headers_test` | `ttl-pnet` build, `STAMP_PNET_HEADER_TESTS=1`, `STAMP_PARENT_NETNS` | Private network namespace, `CAP_NET_RAW` | Fails |
| `netns_conformance` | `STAMP_NETNS_TESTS=1` | Root or mapped root, `ip`, `tcpdump`, `ethtool` | Skips, or fails in required mode |
| `ecn_path_test` | `STAMP_ECN_NETNS_TESTS=1`, `STAMP_PARENT_NETNS` | Private network namespace, `ip`, `nft`, CAP_NET_RAW/NET_ADMIN | Fails |
| `zero_checksum_test`, `sender_zero_checksum_test` | `STAMP_ZERO_UDP_TESTS=1`, `STAMP_PARENT_NETNS` | Private network namespace, `CAP_NET_RAW` | Fails |
| `header_request_wire_test`, `header_reflection_wire_test` | `STAMP_HEADER_NETNS_TESTS=1` | Root or mapped root in a network namespace | Fails |
| `route_mtu_test` | `STAMP_MTU_NETNS_TESTS=1` | User namespaces, `ip`, `unshare`, `nsenter` | Fails |
| `scoped_ipv6_test` | `STAMP_SCOPE_NETNS_TESTS=1` | User namespaces, `ip`, `unshare`, `nsenter` | Fails |
| `ext_hdr_nix_test` | `STAMP_EXTHDR_NETNS_TESTS=1` | User namespaces, `ip` | Skips without the variable |

`reflector_launcher_test` also has one ignored test, `launcher_fixture`. It is
not a privileged test: the other launcher tests start it as a child process.

Required mode is `STAMP_REQUIRE_PRIVILEGED=1`. It applies to
`pnet_loopback_test` and `netns_conformance` and turns every skip into a
failure: a missing capability, tool or kernel feature then fails the test. Use
it for any result that counts as evidence. Without it those tests are optional
local probes, and a printed `SKIP` followed by Cargo's `ok` does not mean the
test ran.

### Raw capture (pnet)

`pnet_loopback_test.rs` attaches to `lo` with `pnet::datalink::channel`, so it
needs effective `CAP_NET_RAW`. In required mode a missing capability fails the
test; root without the capability is not enough. Authenticated replies must
arrive and verify, and the test checks that the capture worker stops after
shutdown.

As root:

```bash
sudo -E env STAMP_REQUIRE_PRIVILEGED=1 cargo test --locked --no-default-features --features ttl-pnet \
  --test pnet_loopback_test -- --ignored --test-threads=1
```

Or grant the capability to the test binary and run it without sudo:

```bash
cargo test --locked --no-default-features --features ttl-pnet --test pnet_loopback_test --no-run
BIN=$(ls -t target/debug/deps/pnet_loopback_test-* | grep -v '\.d$' | head -1)
sudo setcap cap_net_raw+eip "$BIN"
STAMP_REQUIRE_PRIVILEGED=1 "$BIN" --ignored --test-threads=1
```

Loopback delivers frames before the checksum is filled in, so the test injects
packets with complete UDP checksums through a raw socket, and first checks that
a corrupted checksum gets no reply.

### Namespace conformance tier

`netns_conformance.rs` needs `STAMP_NETNS_TESTS=1`, effective root (host root
or mapped root in a user namespace), `ip`, `tcpdump` and `ethtool`. Scenario 3d
needs Linux MPLS support. Scenario 4b requires `STAMP_NETNS_PNET_BIN`, which
also runs scenario 3d with pnet. Scenarios 9 through 13 use `tc`, Linux bonding and
support for sending and receiving packet marks. Scenario 14 uses TBF, CoDel and
netem for [bottleneck measurements](../doc/testing-netns.md#classic-ecn-bottleneck).
Scenario 15 adds `u32`, `pedit`, `csum` and `gact` to the bond setup for
[per-member BER checks](../doc/testing-netns.md#ber-isolation-on-bond-members).
[testing-netns.md](../doc/testing-netns.md) lists commands, prerequisites and
the evidence each scenario provides.
CI also checks crossed replies in scenario 12 and the baseline and both
member outages in scenario 13 with [lag_evidence.py](../doc/testing-lag.md).

### User-namespace tests

These run as mapped root in a new user and network namespace, so they need no
host root and change no host network settings. Linux must allow unprivileged
user namespaces.

```bash
STAMP_MTU_NETNS_TESTS=1 unshare -Urn \
  cargo test --locked --test route_mtu_test -- --ignored --nocapture --test-threads=1

STAMP_SCOPE_NETNS_TESTS=1 unshare -Urn \
  cargo test --locked --test scoped_ipv6_test -- --ignored --nocapture
STAMP_SCOPE_NETNS_TESTS=1 unshare -Urn \
  cargo test --locked --no-default-features --features ttl-pnet --test scoped_ipv6_test -- --ignored --nocapture

STAMP_EXTHDR_NETNS_TESTS=1 unshare -Urn \
  cargo test --locked --test ext_hdr_nix_test -- --ignored --nocapture

STAMP_HEADER_NETNS_TESTS=1 unshare -Urn \
  cargo test --locked --test header_request_wire_test -- --ignored --nocapture
STAMP_HEADER_NETNS_TESTS=1 unshare -Urn \
  cargo test --locked --no-default-features --features ttl-pnet --test header_request_wire_test -- --ignored --nocapture
STAMP_HEADER_NETNS_TESTS=1 unshare -Urn \
  cargo test --locked --all-features --test header_reflection_wire_test -- --ignored --nocapture
STAMP_HEADER_NETNS_TESTS=1 unshare -Urn \
  cargo test --locked --no-default-features --features ttl-pnet --test header_reflection_wire_test -- --ignored --nocapture

STAMP_PARENT_NETNS="$(readlink /proc/self/ns/net)" STAMP_PNET_ENDPOINT_TESTS=1 unshare -Urn \
  cargo test --locked --no-default-features --features ttl-pnet --test pnet_endpoint_test -- --ignored --nocapture
STAMP_PARENT_NETNS="$(readlink /proc/self/ns/net)" STAMP_PNET_HEADER_TESTS=1 unshare -Urn \
  cargo test --locked --no-default-features --features ttl-pnet --test pnet_nested_headers_test -- --ignored --nocapture
```

- `route_mtu_test` starts a reflector in a second namespace joined by a veth
  pair and changes interface and route MTUs there. The sender and IMIX tests
  change the isolated loopback MTU between probes. See
  [Reply-route MTU regression](../doc/testing-netns.md#reply-route-mtu-regression).
  The [independent BER peer](../doc/testing-interop.md#automatic-ber-padding-on-a-virtual-link)
  also captures automatic sender probes on a veth pair with distinct
  link and route MTUs. CI runs its 24 cases on both build profiles.
- `scoped_ipv6_test` creates a veth pair and a nested namespace and uses
  independently built base, Type 12 and HMAC bytes; only the Return Address TLV
  uses the production encoder. The nix build checks wildcard and concrete
  binds; the pnet build checks concrete binds.
- `ext_hdr_nix_test` needs the namespace because the sender's sticky
  Destination Options header requires `CAP_NET_RAW`.
- `header_request_wire_test` uses a retained independent UDP peer with IPv6
  ancillary capture. It needs the namespace for attached Hop-by-Hop and
  Destination Options headers. The peer also sends both headers to single
  and shared sender sockets. CI requires two ignored tests per build profile
  and fails on missing privileges. These tests cover sender origination and
  reply capture. Reflector generation is outside their scope.
- `header_reflection_wire_test` checks actual reflector replies under five
  disclosure policies, three key modes and both strictness settings. In the
  all-features build it runs each case twice, with the default nix receiver
  and with explicit pnet selection. The pnet case injects complete IPv6/UDP
  checksums. Both backends use their advertised
  kernel-assigned ports. A second test verifies opt-in reverse generation,
  independent Type 13 permission, signed fallback and absence of header
  leakage across sends. CI requires both tests in each profile. This is
  software loopback evidence. Nested raw capture and physical interfaces
  remain separate.
- `pnet_endpoint_test` rejects execution in the recorded parent network
  namespace. Its five cases serialize to protect private ports, IPv6 sysctls
  and the `lo` MTU, including when Rust's test runner uses multiple threads.
  The IPv6-disabled case restores its namespace setting. The fragment case
  sends a 3000-byte request over a 1500-byte `lo` MTU and checks the
  drop count in the shutdown summary and the warning. Raw probes carry complete
  checksums, and contenders retain their sockets throughout startup attempts.
  Every successful reflector must exit cleanly on SIGTERM within four seconds.
- `pnet_nested_headers_test` injects complete-checksum raw IP envelopes into
  the actual capture path. CI runs it with the pnet-only binary and with
  `--reflector-backend pnet` in the all-feature binary. Two/three-layer same-family and mixed-family chains
  return exact header bytes; the inner source/hop fields own the reply. It adds
  a temporary loopback address only after verifying namespace separation.
  `common/hops.rs` independently reads reply hop metadata for this fixture and
  the endpoint/sender/nix tests. These are software-loopback checks.

The private veth fixtures turn off TX checksum offload with `ethtool` on their
own interfaces, because the pnet backend rejects frames with incomplete
checksums.

### In CI

The zero-checksum fixture injects raw IPv4 requests and independently captures
their IP/UDP headers. It checks the actual zero checksum, a valid nonzero
checksum control, and the kernel's `InCsumErrors` increase for a payload changed
after checksum calculation. Open, keyed-open and authenticated BER requests
with four flipped padding bits must return count/burst 4 and repaired padding;
keyed replies must retain valid independently checked digests. Short base
packets and wrong provisioned SSIDs/source endpoints cannot allocate or refresh
session state. Authenticated sequence, timestamp, Error Estimate and digest
mutations cannot advance an established session. With `--drop-replayed`
alone, duplicates still count as receipts. The opt-in base-field policy also rejects zero
Error Estimate multipliers and invalid PTP nanoseconds in BER requests whose
configured digests remain valid, before allocation or established-session
updates. The timestamp skew test rejects stale and future requests with
zero and valid nonzero checksums, then accepts fresh requests with those
same sequence numbers and a reordered probe.
The strict TLV admission test rejects a short BER pattern and a bad tag with
both checksum settings, then verifies the error count, repaired padding and
reply signatures after reusing the sequence number.
The strict replay test combines timestamp, provisioning and packet checks.
It accepts wrap and reordering through offset 31, then rejects duplicates
and offset 32 with both checksum settings. It checks idle time, session
counters, sequence state, replay diagnostics and BER sample counts.
Portable processing tests cover both families/backends, state modes,
mixed timestamp formats, sequence wrap/reordering and retained TLV M/I replies.
This is receive-side characterization, not a
complete zero-checksum admission claim; see the
[profile boundary](../doc/ber-migration.md#zero-checksum-ingress-boundary).

The separate sender fixture captures actual CLI-generated packets in eight
scenarios: checksum default/zero, NTP/PTP and default/five-byte pattern. Each
sends three probes, checks independent base/extension digests and clean BER
samples, and injects a validly signed reply with an invalid nonzero UDP checksum.
The private namespace kernel must reject that reply before a normal signed
reply is admitted. This proves transmit suppression leaves receive checksum
validation active. Default loopback capture can contain offload partial values;
the test asserts a nonzero field, not a completed software UDP checksum there.
Run it with `scripts/run_privileged_test.py ARTIFACTS sender_zero_checksum_test 1`
and the same namespace prefix as below. CI requires it in default, all-features
and pnet-only builds; sender transport uses UDP sockets in all three.

Run the default fixture locally, recording the parent namespace before entry:

```bash
cargo test --locked --test zero_checksum_test --no-run --message-format=json > /tmp/zero-udp-artifacts.json
python3 scripts/run_privileged_test.py /tmp/zero-udp-artifacts.json zero_checksum_test 8 \
  unshare -Urn env STAMP_PARENT_NETNS="$(readlink /proc/self/ns/net)" STAMP_ZERO_UDP_TESTS=1 TOKIO_WORKER_THREADS=2
```

Repeat the build with `--all-features` to exercise the default nix
profile. The fixture requires its opt-in variable and a different network
namespace before bringing up that namespace's loopback interface; absent raw
socket capability fails the test. It reserves source/destination UDP ports
throughout each case and stops/joins every reflector.

The `privileged` job in `.github/workflows/conformance.yml` builds each profile
without root, then uses `scripts/run_privileged_test.py` to require an exact
number of ignored tests per target:

| Profile | Required targets (ignored tests) |
| --- | --- |
| pnet only (`ttl-pnet`) | `pnet_loopback_test` (3), `pnet_endpoint_test` (5), `pnet_nested_headers_test` (1), `header_request_wire_test` (2), `header_reflection_wire_test` (2), `sender_zero_checksum_test` (1) |
| default | `zero_checksum_test` (8), `sender_zero_checksum_test` (1), `ecn_path_test` (1) |
| all-features (nix default) | `pnet_nested_headers_test` (1), `zero_checksum_test` (8), `sender_zero_checksum_test` (1), `ecn_path_test` (1), `header_request_wire_test` (2), `header_reflection_wire_test` (2), `netns_conformance` (20), `route_mtu_test` (3) |

The script rejects an executable whose ignored-test count is wrong or zero, so
a build with the wrong backend cannot pass with an empty suite.
`scoped_ipv6_test` and `ext_hdr_nix_test` are not run in CI.

## Unit test coverage notes

Sender count/duration and catch-up decisions use the same timing policy in the
live loop and `src/sender/schedule/timeline_tests.rs`. Tests supply synthetic
instants and send costs, so exact deadline, 2 ms catch-up and 1 ms spin boundaries
do not depend on wall-clock scheduling. They also cover count zero, counter
width, final waits and changing intervals. Seeded exponential-gap tests and the
live sender rate and pacing suites cover the rest.

The allocation-free TLV framing checker has directed and property tests in
`src/tlv/framing/tests.rs`: exact offsets and parent ownership, parent bounds,
single-error termination, extreme starting offsets, maximum lengths and
zero-length progress. Hand-encoded frames check arbitrary type/flag/value bytes;
unknown values and child type numbers never trigger recursive inspection.
Framing success is tested separately from semantic M and integrity policy.
The `tlv_list_parse` fuzz target also exercises this checker.

Unit tests inside `src/` cover many protocol details:

- **TLV lists** (`src/tlv/list/`): ownership, mutation and removal, truncated
  tails, interleaved duplicate HMACs, padding on both sides of HMAC, and
  failure-echo flags and digests. Signing properties compare serialized
  coverage with contiguous HMAC input, including BER padding and structural
  edits; `src/crypto.rs` varies streaming chunk sizes. Run with
  `cargo test --locked --lib tlv::list`.
- **Reflector processing** (`src/receiver/tests.rs`): one base HMAC check, one
  provisioning check and one session acquisition per accepted packet, including
  all its burst copies, for IPv4/IPv6 and both sequencing modes. Also
  authentication failures before acquisition and cap, drain and expiry changes
  after a provisioning decision.
  `tracked_processing_validates_before_any_session_mutation` runs in pnet-only
  builds too.
- **Transmission** (`src/receiver/transmit/`): SRH, source, alternate address
  and CoS fallback combinations, final signatures, malformed tails, failed
  sends, Linux source pinning, interleaved IPv4/IPv6 socket options on one
  sender, and rejection of incomplete sends. Queue tests share one budget
  across concurrent producers, handoff, active sends and burst rescheduling.
- **pnet send worker** (`src/receiver/pnet.rs`):
  `transmit_worker_interleaves_requests_and_burst_deadlines` and the grace and
  deadline shutdown tests use ordinary UDP sockets and need no capture
  capability.
- **Sender validation** (`src/sender/tests.rs`): typed Access Report, CE,
  Micro-session and HMAC outcomes.
  `telemetry_flag_and_hmac_gates_match_decision_oracle` combines U/M/I
  boundaries with signed, unsigned, corrupt and unverifiable input for 44- and
  112-byte bases. Other tests cover missing keys or HMAC bytes, invalid Access
  Report lengths, duplicate HMACs, and identical decisions with output on or
  off in text, JSON and CSV.
- **Measurements** (`src/sender/measurements.rs`): late replies, per-probe
  burst targets, serial wrap and reset, counter gaps and reordering, Follow-Up
  repeats and ambiguity, and bounded histories.
- **Sessions** (`src/session/tests.rs`): counters, replay windows, Follow-Up
  isolation, expiry and persistent provisioning.
- **Statistics** (`src/stats/`): exact-to-histogram promotion at 4096 samples,
  bucket boundaries, quantile oracles, variance, fixed storage through one
  million samples, long-run RTT and one-way delay summaries, BER history
  retention and alarms, and clock quality (invalid, absent, unsynchronized).

## Platform notes

- **macOS.** CI runs the default and all-features suites natively through
  `scripts/run_native_tests.py`, which keeps the report and the full Cargo log.
  The route MTU unit tests run on macOS and check its source selection, without
  Linux source pinning. `keyset_fallback_test` checks key rotation and
  revocation on both platforms; on Linux it also checks that queued Type 12
  burst copies keep their accepted key, and on macOS that a size-controlled
  reply is dropped when the route MTU is unknown.
- **Windows.** CI requires `--lib` and thirteen integration targets (see
  [Windows runtime gate](../doc/releasing.md#windows-runtime-gate)).
  Burst scheduling and shutdown tests inject a known route MTU; another test
  covers an unavailable route MTU (injected on Linux, real on Windows). Startup
  error tests use wildcard binds and must report port and key failures before
  the pnet backend looks for a capture interface. The mixed-clock suite runs 20
  times; its subprocess helpers keep stdout, stderr and exit status when a peer
  receives nothing or a sender does not exit. None of this exercises the
  capture driver.
  Sender scheduling tests keep their rate assertions on Windows; each running
  sender requests 1 ms timer resolution and releases it when the run ends.

## Other test suites

- **Python wire fixtures.** `scripts/interop_stamp.py` checks the reflector
  against an independent Python implementation. See
  [testing-interop.md](../doc/testing-interop.md).
- **Release fixtures.** `scripts/release_checks.py` runs authenticated control
  API cases and a real Net-SNMP master. See
  [release procedures](../doc/releasing.md).
- **Script unit tests.** `python3 -m unittest discover -s scripts/tests -v`
  tests the Python fixtures, the native test runner and the standards monitor.
- **Benchmark accounting.** `cargo test --locked --example live_udp_bench`
  checks the live benchmark's reply validation and loss, duplicate and
  reordering accounting. See [benchmarks.md](../doc/benchmarks.md).
- **Fuzzing.** See [fuzz/README.md](../fuzz/README.md).

### Directional ECN rewrite evidence

`ecn_path_test` uses the actual sender and reflector CLI processes and changes
only ECN bits in their private namespace's nftables output hook. Twelve cases
cover preservation, bleaching, CE marking, ECT swaps, already-CE/Not-ECT inputs,
independent changes in each direction and reflector policy refusal, including
refusal followed by IP CE rewriting. Each runs over IPv4/IPv6 and open, keyed
open and authenticated modes: 72 cases and 216 request/reply pairs per profile.

The fixture checks raw IP markings, unchanged DSCP, IPv4 header checksums,
independently decoded CoS bytes, echo identity, base/TLV signatures, nft rule
counters, sender loss and directional summaries. Loopback may expose partial
UDP checksums before offload, so it does not claim final UDP checksum capture
validation. Missing tools, privileges, packet captures or reply evidence fail;
the parent namespace identity must be supplied and must differ from the current
namespace before the fixture changes any networking.

See [running the ECN rewrite test](../doc/testing-netns.md#directional-ecn-rewrites)
for commands and optional pcap/report retention. CI requires the fixture in
both default and all-feature nix profiles. The pnet-only reflector profile is
not covered by this test; the runner rejects an empty/wrong-backend suite.
