# Privileged network-namespace conformance tests

`tests/netns_conformance.rs` starts real reflectors and senders in Linux
network namespaces joined by veth links, and records the traffic with tcpdump.
It covers CoS marking, TTL/Hop Limit, SRv6, SR-MPLS, header reflection, Address Groups,
BER, Type 12 bursts, Classic ECN under load and bond member selection with synthetic packets and
the real sender. Most scenarios use two namespaces. The routed tests
add one or two transit routers. Every scenario is `#[ignore]`d, so
ordinary Cargo runs skip them. Other tests that need namespaces or capabilities
are listed in [tests/README.md](../tests/README.md#tests-that-need-privileges-or-namespaces).

## Running

Set `STAMP_REQUIRE_PRIVILEGED=1` whenever the results count as conformance or
CI evidence. With it set, every condition that would make the harness skip
fails the test instead: a missing tool, no SRv6 support, a capture timeout or a
missing pnet binary. Without it the scenarios are optional local probes, and a
printed `SKIP` followed by Cargo's `ok` does not mean the scenario ran.

Build as a normal user, then run the selected test executable with namespace
privileges. Build the pnet reflector first (see
[Building the pnet reflector for scenario 4b](#building-the-pnet-reflector-for-scenario-4b)).

```sh
cargo test --locked --test netns_conformance --no-run --message-format=json > /tmp/netns-artifacts.json
python3 scripts/run_privileged_test.py /tmp/netns-artifacts.json netns_conformance 20 \
  sudo env STAMP_NETNS_TESTS=1 STAMP_NETNS_PNET_BIN="$PWD/target/pnet/debug/stamp-suite"
```

`scripts/run_privileged_test.py` picks exactly one test executable from the
Cargo JSON and checks that it lists the expected number of ignored tests (20
here). It sets `STAMP_REQUIRE_PRIVILEGED=1` after the prefix command and runs
the tests serially with their output shown. The count check stops a build with
the wrong features from passing with an empty suite. Effective root can be
real host root, or a mapped root that has the capabilities the namespace
operations need.

The `privileged` job in `.github/workflows/conformance.yml` runs this tier
through the same script inside private mount and network namespaces. The same
job runs the other privileged suites from `tests/README.md`, including the two
route MTU tests and the ECN rewrite test described below.

### Running without sudo (user namespaces)

If `sudo` is not available but unprivileged user namespaces work
(`unshare -Urn true` succeeds), run the tier as mapped root. `ip netns` needs a
writable `/run/netns`, so first mount a tmpfs over `/run` inside the namespace:

```bash
unshare -Urnm bash -ec '
  mount --make-rprivate /
  mount -t tmpfs none /run
  mkdir -p /run/netns
  ip link set lo up
  sysctl -w net.ipv6.conf.all.seg6_enabled=1
  export STAMP_REQUIRE_PRIVILEGED=1 STAMP_NETNS_TESTS=1
  cargo test --locked --offline --test netns_conformance -- --ignored --test-threads=1 --nocapture
'
```

Inside this namespace the effective UID is 0, so the root check passes, and
the process has `CAP_NET_ADMIN` and `CAP_NET_RAW` over the namespace's own
resources. Missing kernel features still fail in required mode and skip in
optional mode. Also set `STAMP_NETNS_PNET_BIN` to run scenario 4b.

## Prerequisites

Every scenario needs the following. A missing item fails in required mode and
skips otherwise.

| Requirement | Why |
| --- | --- |
| `STAMP_NETNS_TESTS=1` | Opt-in switch |
| Effective root with namespace and network capabilities | Create namespaces and veth links, bind, capture |
| `ip` (iproute2) | Namespace, veth and address setup |
| `tcpdump` | Wire capture |
| `ethtool` | Turn off TX checksum offload on the private veth devices |
| `ss` (iproute2), recommended | Reflector readiness check; without it the fixture waits a fixed time |

Extra prerequisites per scenario:

| Scenario | Extra prerequisite |
| --- | --- |
| 3 and 3b, SRv6 return path | `net.ipv6.conf.all.seg6_enabled` not 0 (kernel SRv6 support) |
| 3d, SR-MPLS return path | Linux MPLS routing and IP encapsulation. Load `mpls_router` and `mpls_iptunnel` on the host before entering a user namespace. |
| 4b, pnet header capture | `STAMP_NETNS_PNET_BIN` set to a reflector built with `ttl-pnet` |
| 9 through 13, bond members | `tc` (iproute2), Linux bonding, `sch_ingress`, `cls_fw`, `cls_matchall`, `act_mirred`, `act_skbedit`, per-message `SO_MARK` and `SO_RCVMARK` |
| 14, Classic ECN | `tc` with JSON statistics, `sch_tbf`, `sch_codel` with `ce_threshold`, `sch_netem` and `sysctl` |
| 15, BER on bond members | Scenario 9 prerequisites plus `cls_u32`, `act_pedit`, `act_csum` and `act_gact` |

Set `STAMP_NETNS_CAPTURE_DIR` to a directory to keep each completed pcap (see
[Retaining successful SRv6 evidence](#retaining-successful-srv6-evidence)).

## What each scenario evidences

| # | Test | Evidence |
| --- | --- | --- |
| 1 | `scenario_1_roundtrip_unauth_and_auth` | RFC 8762 §4.2 to §4.5 sender and reflector round trip on a real link, unauthenticated and HMAC-authenticated. |
| 2 | `scenario_2_cos_dscp_ecn_onwire` | RFC 8972 §4.4 CoS with erratum 8199 and draft-ietf-bpm-stamp-cos-ecn-00 §3.2: the reply carries DSCP=DSCP1, ECN=EC1 and RPE=0b11 on the wire. |
| 3 | `scenario_3_srv6_return_path` | RFC 9503 §4 and RFC 8754 through a transit router. Real SRH forwarding is required; a fallback fails the test. Covers SID-only and explicit final-SID requests, open and authenticated modes, HMACs computed by the test itself, CoS, Segments Left 1 to 0 and Hop Limit 255 to 254. Ordinary replies interleaved on the same reflector must carry no SRH. |
| 3b | `scenario_3b_routed_return_path` | IPv4 and IPv6 source selection on a wildcard reflector, Same Link, No Reply, ordinary routing and alternate delivery. Check the MTU decrease and recovery with and without an SRH. |
| 3c | `scenario_3c_return_path_fallback` | Require U for a denied address, a withdrawn route, an IPv6 egress mismatch and disabled SRv6. Check the destination and signatures after fallback and successful alternate delivery after route restoration. |
| 3d | `scenario_3d_mpls_return_path` | RFC 9503 §4.1.3.1 through two MPLS routers. Verify the label stack at each link, alternate delivery, MTU and fallback. |
| 4a | `scenario_4a_ext_hdr_nix_ancillary` | draft-ietf-ippm-stamp-ext-hdr-26 §4.2: the nix backend reads the sender's Destination Options header from ancillary data and returns it in the Type 13 value with C clear (checked from offset 8). |
| 4b | `scenario_4b_ext_hdr_pnet_capture` | draft-ietf-ippm-stamp-ext-hdr-26 §4.1 and §4.2: the pnet backend captures an injected 16-byte Destination Options header and returns it in the Type 13 value with C clear (checked from offset 8). |
| 5 | `scenario_5_address_group_filters` | RFC 10052 §3.1.1 and §3.1.2: a matching L2 (own MAC) or L3 (own prefix) Address Group gets a reply; a non-matching one drops the packet. |
| 6 | `scenario_6_type12_multi_reply` | RFC 10052 §§3 and 5. Capture requests for 1, 2, 3 and 4 copies, check the initial unpadded reply and later 200-byte replies, and report all six signed gap errors against 20 ms, late gaps and gaps at least one full interval late. The timestamps come from the veth capture. |
| 6b | `scenario_6b_type12_limits` | RFC 10052 §3. Verify zero replies or a single C reply in IPv4 and IPv6 captures. Check the 1500-byte egress MTU, a 1399-byte payload cap, complete five-byte BER patterns and independent count, byte-rate and volume limits. |
| 7 | `scenario_7_ber_onwire` | draft-ietf-bpm-stamp-ber-02 §5: the bit pattern (0xFF00FF00) fills the Extra Padding TLV on the wire, and the reflector's Bit Error Count is 0 on a clean link. |
| 8 | `scenario_8_ttl_egress_marking` | draft-ietf-ippm-stamp-ext-hdr-26 §3.1: outgoing test packets carry IP TTL 255. |
| 9 | `scenario_9_bond_member_control` | [Bond member experiment](#bond-member-experiment) with independent selection and ingress checks on each end of two virtual links. |
| 10 | `scenario_10_lag_member_inventory` | [Member inventory](#bond-inventory-and-link-changes) on both endpoints. Check session isolation, link recovery and stale identity rejection. |
| 11 | `scenario_11_lag_sender_steering` | [Sender steering](#sender-member-steering) across two virtual members, including startup and live rule removal. |
| 12 | `scenario_12_lag_sender_ingress` | [Sender ingress](#sender-member-ingress) with wrong-link replies and filter changes during the final wait. |
| 13 | `scenario_13_lag_reflector` | [Reflector member selection](#reflector-member-selection) with ID learning, return-path conflicts and carrier loss. |
| 14 | `scenario_14_classic_ecn_bottleneck` | [Classic ECN bottleneck](#classic-ecn-bottleneck) with competing TCP, simultaneous STAMP sessions and a separate loss phase. |
| 15 | `scenario_15_lag_ber_isolation` | [BER isolation on bond members](#ber-isolation-on-bond-members) with errors in both directions and loss on one link at a time. |

### Classic ECN bottleneck

[Scenario 14](../tests/netns/congestion.rs) shapes one IPv4 veth egress
at a time, first toward the reflector and then toward the sender. A 4 Mbit/s
token bucket limits a CoDel queue with ECN and an 18 ms CE threshold. The
bulk TCP flow runs in the shaped direction with TCP ECN disabled in its
transmitting namespace. Each run samples the same TCP connection for two
seconds alone and two seconds with two ECT(0) senders, after 750 ms of
warmup per sample. Each sender starts at 8 ms and can request up to three
1,000-byte Type 12 replies spaced 1 ms apart.

The test checks that the shaper throttles both samples and that each
session sees CE only in the shaped direction, backs off and receives
additional replies. After stopping TCP and allowing 750 ms for recovery,
the fixture replaces the queue with 100% netem loss. Each sender must
increase its interval on at least two timeouts. The test recomputes
each expected interval from the doubling rule and measured delay,
then checks the 64 ms cap and controller counters.

Set `STAMP_NETNS_CAPTURE_DIR` to retain `classic-forward.json` and
`classic-reverse.json` with matching sender-side pcaps. Read each report
as follows.

- `baseline` and `shared` give TCP payload delivered per second, the
  sampling bounds and queue statistics near each window boundary.
  Subtract the initial drop count from the final count for each queue.
  `loss_queue` covers the separate forced outage.
- The per-session `forward` and `reverse` payload sizes, CE counts and
  rates cover the shared sample only. `tcp_retained_fraction` divides
  shared TCP throughput by baseline throughput. `aggregate_stamp_to_tcp`
  divides both sessions' combined payload rate in the shaped direction
  by concurrent TCP throughput.
- Session summaries and decisions cover the entire run. The sender's
  `stamp_suite::congestion=debug` events time each Classic backoff decision
  from socket receipt or the newest expired deadline. The report expresses
  this delay in units of median RTT and, for CE, the individual probe's
  elapsed time including any copy spacing. `recent_probes` and
  `recent_timeouts` give the denominator and numerator of the timeout
  fraction. `srtt_ns` is the smoothed first-reply RTT, or zero before
  a sample is available. Compare `before_ns` and `after_ns` using the
  [Classic ECN rule](usage.md#cos-profiles). An admitted event can
  leave the interval unchanged at the cap.

Decision latency excludes the wait until the next packet goes on the wire.
Throughput ratios describe one short transfer on a virtual link. They have
no pass threshold and cannot establish general TCP fairness. See the
[RFC 8085 review](conformance/draft-asymmetrical-pkts.md#udp-congestion-control).

### Reading the routed captures

`tests/netns/return_path.rs` keeps the direct sender–reflector link and adds
a second path through a router. Host routes prefer the router for replies.
Each group of three pcaps records one reflector run, with the interface
name in the filename. The test log groups the filenames by sender, mode
and reflector options when capture retention is enabled.

| Capture | Expected traffic |
| --- | --- |
| `stvr…` on the reflector | All requests and successful Same Link replies. |
| `to-router` on the reflector | Routed replies with TTL or Hop Limit 255. An SRH starts with Segments Left 1 and the router as the IP destination. |
| `from-router` on the sender | The same payloads with TTL or Hop Limit 254. An SRH now has Segments Left 0 and the alternate address as the IP destination. |

Scenario 3b gives IPv6 sends pinned to the direct interface a separate
routing rule. Ordinary replies use the other interface's source address.
Type 9 selects the ingress address even on routed replies. A No Reply probe
is bracketed by successful requests. The test compares every captured
request and reply to the socket payloads and rejects any extra replies.
For MTUs of 1500, 1280 and 1500 bytes, Type 12 requests 1500 bytes of UDP
payload. The fitted IP packet must fill the MTU, counting the 40-byte SRH
when present. Only Type 12 gets C.

Scenario 3c omits the IPv6 rule. The preferred route then conflicts with
Same Link. This case and the address refusals must reach the original sender
with U. When only SRv6 is disabled, the permitted alternate address still
receives the reply with U and no SRH. Both scenarios run in open and
authenticated modes and check the final signatures independently.

### Reading the MPLS captures

Scenario 3d uses four namespaces. When `STAMP_NETNS_PNET_BIN` is set, the
test repeats the same cases with the pnet reflector. Each log line lists
four captures for one binary, IP family and authentication mode in this order.

1. The direct link carries ten probes and the ordinary replies. Sequence 2
   checks that a successful marked send left no mark on the socket. Sequences
   4, 5, 6 and 10 cover an unknown stack, a partial entry, a reversed kernel
   stack and route withdrawal. All four replies carry U. The partial entry
   also sets M on the parent and child.
2. The reflector's `edge` link carries sequences 1, 3, 7 and 9 with label 100
   above 200 (IPv4) or 201 (IPv6). Sequence 3 targets a second sender address.
3. The link between routers carries the same UDP payload and only the bottom
   label. Its TTL remains 255 after the outer label is popped.
4. The sender's `edge` link carries the delivered IP packet without labels.

Sequence 7 requests 1500 bytes. The IP packet and both labels together must
fill the reduced 1280-byte MTU. Sequence 8 has an opaque TLV that cannot fit.
No link may show a reply for it. Sequence 9 confirms continued forwarding.
The test compares every delivered payload with the captures and independently
checks both HMACs on authenticated extended replies.

### Bond member experiment

`tests/netns/bond.rs` creates a Linux `balance-xor` bond in each of two
private namespaces. Each bond uses the `layer3+4` hash. Only the bonds have
the test addresses. The two veth pairs connect sender `tx0` to reflector
`rx0` and sender `tx1` to reflector `rx1`. The test reads the kernel link
descriptions back and rejects other drivers, modes or membership.

Run just the experiment on a Linux host with the prerequisites above.
Use a fresh output directory for each run.

```sh
evidence=$(mktemp -d)
cargo test --locked --all-features --test netns_conformance --no-run --message-format=json > "$evidence/build.json"
testbin=$(python3 -B -c 'import sys; from scripts.run_privileged_test import select_artifact; print(select_artifact(sys.argv[1], "netns_conformance"))' "$evidence/build.json")
sudo env STAMP_NETNS_TESTS=1 STAMP_REQUIRE_PRIVILEGED=1 STAMP_NETNS_CAPTURE_DIR="$evidence" \
  "$testbin" netns::bond::scenario_9_bond_member_control --exact --ignored --nocapture
```

The two test peers use a single connected UDP socket each per family.
The synthetic Type 11 requests use sender ID 7 and unknown peer ID 0.
The test replies echo 7 and supply reflector ID 9.
Transmit selection uses a per-datagram mark. A `tc` filter on bond egress
[redirects](https://man7.org/linux/man-pages/man8/tc-mirred.8.html) mark
101 to member 0 and 102 to member 1. Each lower interface independently
[sets a receive mark](https://man7.org/linux/man-pages/man8/tc-skbedit.8.html)
of 201 or 202 before the bond receives the frame. The receiving peer reads
the mark from the same `recvmsg` as the payload. Missing or unexpected
metadata fails the test.

| Sequence | Request link | Reply link |
| --- | --- | --- |
| 0 | Ordinary hash | Ordinary hash |
| 1, first copy | 0 | 0 |
| 1, identical copy | 1 | 1 |
| 2 | Original hash | Original hash |
| 3, first copy | 1 | 0 |
| 3, identical copy | 0 | 1 |
| 4 | Original hash | Original hash |

The test records four captures per family in the order `tx0`, `tx1`, `rx0`,
`rx1`. Check the filenames and the unmarked link pair in the log. Each
capture must match the expected packet count, order, UDP endpoints and
payload bytes. Both ends of a link must agree. The crossed cases distinguish
observed ingress from the member chosen for the preceding send.

This establishes a candidate for static Linux bonds. The kernel's
[native queue override](https://github.com/torvalds/linux/blob/master/include/net/bonding.h)
is limited to round-robin and active-backup. Direct redirection bypasses
bond transmit selection, including checks a dynamic aggregator needs.
Keep 802.3ad, other modes and physical drivers outside the tested profile.
These rules live only in disposable namespaces. See the [sender
requirements](usage.md#steering-probes-on-a-linux-bond) for mark allocation
and verification.

### Bond inventory and link changes

Scenario 10 reuses the two namespaces and links from scenario 9. It checks
the [inventory command](usage.md#checking-a-linux-bond-inventory) on each
endpoint and keeps the library mappings open across topology changes. Use
`netns::bond::inventory::scenario_10_lag_member_inventory` as the exact
test name in the [preceding command](#bond-member-experiment).

The same local ID resolves to different devices under two SSIDs on one
UDP tuple. A reflector lookup uses the observed interface even when a
packet key contains the peer's ID. Taking a sender member down makes the
corresponding reflector member lose carrier. The unaffected link remains
usable and both affected mappings recover when the original link returns.

The test then deletes the link and recreates it with the original name
and sender interface index before either inventory is queried. Both old
bindings must fail. Detaching and reattaching a member between lookups also
invalidates its binding. A new inventory verifies the replacement afresh.
This test records the result in the namespace log and generates no STAMP
traffic. Scenario 9 supplies the separate packet captures.

### Sender member steering

Run `netns::bond::sender::scenario_11_lag_sender_steering` using the
[scenario 9 command](#bond-member-experiment). Scenario 11 runs the real
CLI sender with two IDs and a single port pair. Two inventory sessions
reverse the mapping on the same addresses and ports. SSID 7 selects ID 42
on tx0 and ID 7 on tx1. Each link carries sequence numbers 0 and 1.
The four captures per family verify the UDP endpoints, SSID, sender IDs
and unknown reflector ID. The IPv6 case also verifies both HMACs.

After the first probe on each member in another run, the test deletes one
filter. The sender must stop and a new process must refuse startup. The
peer checks that no extra datagrams arrived. This tests forward selection
only. The peer does not reflect probes.

### Sender member ingress

Run `netns::bond::sender::scenario_12_lag_sender_ingress` with the
[scenario 9 command](#bond-member-experiment). A controlled UDP peer
answers both sender IDs on open IPv4 and authenticated IPv6. It first
sends an otherwise valid reply on the opposite link with that link's
reflector ID, then returns the correct ID on the expected link. The next probe
must carry the correct learned ID. The peer sends the second response
only on the wrong link with the correct ID. Each sender must report one
received packet and one loss. With `STAMP_NETNS_CAPTURE_DIR` set, replay
the [crossed replies](testing-lag.md#crossed-replies) evidence in Bash.

```bash
python3 scripts/lag_evidence.py "$evidence/crossed-v4" --profile crossed-replies
python3 scripts/lag_evidence.py "$evidence/crossed-v6" --profile crossed-replies \
  --key-file <(printf '%s' abababababababababababababababab)
```

A separate run deletes a member ingress filter after both final probes
and answers on the other member. The shared reader must stop the run.
Subsequent startups must reject missing filters, duplicate receive marks
and a receive mark that matches a transmit mark. The test repeats the
conflicts with one link omitted from the inventory, accepts that subset
after restoring distinct marks and rejects an additional ingress filter
on the bond itself.

### Reflector member selection

Run `netns::bond::reflector::scenario_13_lag_reflector` with the
[scenario 9 command](#bond-member-experiment). The CLI sender and reflector
share one UDP port pair over two veth links. Captures at both endpoints
check the requests and replies on each lower interface for open IPv4 and
authenticated IPv6. Sender IDs 42 and 7 learn reflector IDs 501 and 502
respectively. The second probe on each link must carry the learned ID.

With `STAMP_NETNS_CAPTURE_DIR` set, the clean runs retain four pcaps,
per-port counters, expected mappings and sender summaries in `lag-v4`
and `lag-v6`. The `outage-0` and `outage-1` subdirectories hold each
[loss and recovery trace](testing-lag.md#member-loss-and-recovery).
Replay both address families in Bash, using the public test key for IPv6.

```bash
python3 scripts/lag_evidence.py "$evidence/lag-v4" --profile recovery
python3 scripts/lag_evidence.py "$evidence/lag-v6" --profile recovery \
  --key-file <(printf '%s' abababababababababababababababab)
```

A controlled peer checks session and member selection, duplicate IDs and
a mismatched reflector ID. After a corrupt authenticated request, a valid
request with the same sequence must still work with replay protection.
Same Link returns on the arrival member. An enabled alternate address and
No Reply both suppress the response.

For each member the peer first sends a request on the wrong link, then
reuses it on the correct link. It receives two copies of a Type 12 burst
and then drops that link between copies of the next burst.
The other member must still work and
must never carry the missing copy. New probes succeed after restoration.
Removing the egress redirect during a final authenticated burst must stop
the reflector before the next copy. These checks cover virtual links only.

### BER isolation on bond members

Run `netns::bond::ber::scenario_15_lag_ber_isolation` with the
[scenario 9 command](#bond-member-experiment). Both CLI endpoints use
the same inventory mappings as [scenario 13](#reflector-member-selection).
The micro-sessions share a UDP port pair, SSID 7 and sequence numbers 0
and 1. Each carries 16 bytes of default BER padding. The test selects each
link in turn for both open IPv4 and authenticated IPv6.

On the selected member, Linux traffic control changes the first four
padding bytes of probe 0 from `ff00ff00` to `fcc0ff00`. The reflector
must report four consecutive errors and repair that word. On the way
back, a separate rule changes the second word to `f8f0ff00`, introducing
seven consecutive errors. Both edits recompute the UDP checksum. A third
rule drops probe 1 on sender egress before the lower-interface capture.

| Member | Answered / sent | Lost | Valid bits per direction | Forward errors | Reverse errors |
|---|---:|---:|---:|---:|---:|
| Selected | 1 / 2 | 1 | 128 | 4 | 7 |
| Other | 2 / 2 | 0 | 256 | 0 | 0 |

The test compares UDP payloads at both ends of each link, verifies the
member IDs, counters, padding and applicable HMACs, then checks each
sender summary and interval totals. The dropped probe contributes no BER
sample or exclusion. With `STAMP_NETNS_CAPTURE_DIR` set, the four runs
retain captures, port counters, mappings and summaries under `ber-tx0-v4`,
`ber-tx1-v4`, `ber-tx0-v6` and `ber-tx1-v6`.

These are controlled edits on virtual links. Endpoint BER measures only
padding delivered for inspection. Frames discarded by hardware integrity
checks can cause loss without exposing their bit errors to STAMP.

## Building the pnet reflector for scenario 4b

Scenario 4a covers the nix backend, which reads IPv6 extension headers from
ancillary data. Scenario 4b covers the pnet backend, which captures the whole
IP packet, so it needs a reflector built with `ttl-pnet`:

```bash
cargo build --locked --no-default-features --features ttl-pnet --target-dir target/pnet
export STAMP_NETNS_PNET_BIN="$PWD/target/pnet/debug/stamp-suite"
```

Keep this binary in its own target directory (or copy it elsewhere) so a later
nix build does not overwrite it. Without `STAMP_NETNS_PNET_BIN`, 4b fails
in required mode and skips otherwise. The scenario injects the Destination
Options header through a sticky `IPV6_DSTOPTS` socket option. If the kernel or
the namespace refuses the option, the scenario fails in required mode and skips
otherwise.

The test turns off TX checksum offload on the private veth devices with
`ethtool`, so raw capture sees complete UDP checksums. Host NIC settings are
not touched.

## Troubleshooting

- `tcpdump: Couldn't change ownership of savefile`: the harness passes
  `-Z root` so that tcpdump does not drop privileges and chown the file, which
  fails under mapped root. Add `-Z root` when you run tcpdump yourself.
- Scenario 3 always skips: the kernel has SRv6 disabled
  (`sysctl net.ipv6.conf.all.seg6_enabled`). This is common on WSL2. Enable it
  with `sysctl -w net.ipv6.conf.all.seg6_enabled=1` on a kernel with `seg6`, or
  run on a host with SRv6.
- A scenario fails instead of skipping: read the assertion and the captured
  traffic. Rule out a failed prerequisite, a timeout or a byte mismatch in the
  setup before suspecting the implementation.
- Namespaces left over after a hard kill (`SIGKILL` skips cleanup): list
  them with `ip netns list` and remove the `stnsr*`, `stnss*` and `stnst*` ones with
  `ip netns del <name>`.
- `no packets captured`: this fails in required mode. The fixture waits for
  tcpdump to say it is ready, checks its exit status and keeps its startup
  output. It starts capturing right away with an IP/IPv6 filter, so a plain UDP
  filter cannot hide traffic with extension headers. Check the interface state
  and whether any traffic flowed.
- SRv6 fallback: a U-flag fallback fails scenario 3, which requires SRH
  traffic captured through the transit router.

## Reply-route MTU regression

`tests/route_mtu_test.rs` contains three ignored tests. They need `ip`,
`unshare` and `nsenter`, but not tcpdump or host root. Run them in a user and
network namespace (Linux with unprivileged user namespaces):

```sh
STAMP_MTU_NETNS_TESTS=1 unshare -Urn \
  cargo test --locked --test route_mtu_test -- --ignored --nocapture --test-threads=1
```

Without `STAMP_MTU_NETNS_TESTS=1` the tests fail instead of skipping.

The reflector test starts a reflector in a second network namespace, connects
it with a temporary veth pair, and sends UDP requests that the test builds
itself. It covers IPv4 and IPv6, open and authenticated replies, wildcard and
bound reflectors, interface MTU decreases and increases, route MTU metrics,
and alternate destinations. It checks payload lengths, that exactly one reply
has the C flag, and the final base and TLV HMACs. Combined Type 12 and BER
requests check that the reflector keeps the largest number of whole patterns
that fits and sets C on both TLVs. Requests without Type 12 also
exercise two kinds of single reply. BER replies get their padding trimmed in
whole patterns and their metadata marked with C. Header replies get the
optional Types 13/14 removed while the mandatory padding stays intact. The
single header requests have no captured headers, so they are answered with C
before MTU fitting. The transmit unit tests cover successful header data and
the paths where the send is refused or returns EMSGSIZE. Cleanup removes the
veth and the child processes even after an assertion fails. These tests use
real UDP and real kernel routes. They are not packet captures or SRv6 transit
tests. Report the result of this separate run; an ignored test in an ordinary
run is not a pass.

The sender test runs the public sender loop against a UDP peer written in the
test. After each successful send and before the next probe, an observer
changes the MTU of the isolated loopback synchronously, so there are no timer
races. It covers IPv4 and IPv6 in the open, keyed open (HMAC origination on and
off) and authenticated modes. It checks exact size budgets, that Types 13/14
are removed and restored in order, that mandatory padding is kept, the dynamic
Direct Measurement and Type 12 fields, and the final base and TLV signatures.
The peer returns a matching base reply between Type 12 probes. The separate
BER reordering case runs with both fixed and automatic padding. It omits
Type 12 to keep four probes outstanding, alternates between MTUs of 1280
and 1500 bytes and checks each reply against its original padding length.
Each probe leaves fewer than five bytes unused with the five-byte pattern.
Both policies also exercise a 600-byte pattern that cannot fit alongside
its metadata at 1280 bytes.
The IPv6 cases attach a real default Hop-by-Hop header and count it in the full
packet budget. Extra IPv4 cases remove every request at startup and check that
requests come back when the MTU increases. Mandatory fields that are one byte
over budget are refused at startup and after a route decrease, and no oversized
datagram arrives.

The IMIX test runs the same eight address family and signing combinations.
With one VLAN tag in the size calculation, `IMIX-zdzz` requests frames of
1522, 512, 1302 and 1522 bytes as the loopback MTU drops from 1500 to 1280
and recovers. The peer checks UDP lengths, TLVs and signatures against the
expected sequence, including the IPv6 Hop-by-Hop overhead. The test compares
the sender's size and loss counters with the received datagrams. A second
run with `IMIX-dge` checks that the sender stops at the oversized fixed
`g` after the MTU drops, without shrinking it or skipping ahead to `e`.

Run the target serially because the sender tests change the same loopback
MTU. CI requires exactly three ignored tests. These checks cover kernel
routes and software loopback. Physical link validation needs separate
measurements.

### Retaining successful SRv6 evidence

Set `STAMP_NETNS_CAPTURE_DIR` to a directory to keep each completed pcap. CI
uploads these pcaps and `netns.log` along with the Cargo executable manifests.
Scenario 3 captures both sides of a real transit router: 12 SRH replies and 12
ordinary replies interleaved with them, across open and authenticated modes.
Keep the test log, the executable manifest, the commit, the build features and
the capture hashes with the pcaps. These tests check virtual Linux routing, not
a physical SRv6 fabric.

## Directional ECN rewrites

`tests/ecn_path_test.rs` checks the sender's per-direction diagnostics against
real kernel ECN rewrites and real reflector processing. It runs in one private
network namespace over loopback. Separate nftables output rules match the
reflector's assigned UDP port, and each rule changes only the two ECN bits.
IPv4 uses `ip ecn set`. For IPv6, nftables 1.1.6 compiles `ip6 ecn set` to a
one-byte write at offset 1. Linux kernels with [network header write
restrictions](https://github.com/torvalds/linux/commit/df07998dfd40796a05fff7ffea2661ad65ed42a7)
can silently skip that write, as observed on Ubuntu `7.0.0-1024-azure`.
The fixture masks the first 16 bits of the IPv6
header with `0xffcf` and inserts ECN in bits 5 and 4 of the second byte.
This preserves the version, DSCP and flow label. The capture checks DSCP
separately. The rules leave both endpoints' payloads unchanged.

Build as a normal user, then enter a fresh user and network namespace. Install
`iproute2`, `nftables` and `util-linux`. The kernel must support nftables ECN
rewriting and packet sockets, and this command needs unprivileged user
namespaces:

```sh
cargo test --locked --test ecn_path_test --no-run --message-format=json > /tmp/ecn-artifacts.json
python3 scripts/run_privileged_test.py /tmp/ecn-artifacts.json ecn_path_test 1 \
  unshare -Urn env STAMP_PARENT_NETNS="$(readlink /proc/self/ns/net)" \
  STAMP_ECN_NETNS_TESTS=1 STAMP_ECN_CAPTURE_DIR="$PWD/ecn-captures" TOKIO_WORKER_THREADS=2
```

You can also use `sudo -n unshare --net --fork env ...` with the same
variables. The parent namespace is recorded before entering the new one, and
the fixture refuses to run in that parent namespace. All rules and sockets
belong to the fresh namespace. Builds with `--all-features` default to nix and use
the same command. Builds with only pnet do not contain this fixture. The runner
requires exactly one ignored test.

The 90-case matrix covers 15 scenarios in both IP families and three key modes
(open, keyed open and authenticated). Each case sends three probes. A separate AF_PACKET socket captures both directions.
The test validates the IP and CoS fields and the base and TLV signatures, and
compares the sender's actual JSON output with the rewrites seen in the capture.
When a reflector refuses with an RPE=2 policy, the result must stay unknown even
if the reply is later marked CE. AIMD feedback stays enabled, and its CE
observations are checked too. The [ECT(1) per-probe counts](measurements.md#ect1-feedback-per-probe)
cover forward CE, bleaching, a change to ECT(0) and unchanged ECT(1)
with CE only on the reverse path. Each probe requests one reply here.

When `STAMP_ECN_CAPTURE_DIR` is set, each case writes a raw-IP `.pcap` and a
`.json` with the sender report and the nftables counters. CI keeps both
profiles' captures in its privileged-test artifacts. Capture timestamps are the
times userspace dequeued the packets, so they say nothing about latency. A
failed case can leave partial pcaps. The fixture saves the JSON before
checking the packet pairs so a mismatch can be compared with the rule hit
counts. A hit shows that a packet matched the rule. Use the capture to
confirm the rewrite. Inspect it with `tcpdump -nn -vv -r FILE.pcap` and match it
against its JSON report. This shows controlled Linux kernel rewriting on
loopback. It does not locate a physical hop, and it does not cover multi-host
routing or native Windows/macOS behavior.
