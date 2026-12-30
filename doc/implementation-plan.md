# STAMP implementation plan

Baseline reviewed on 18 December 2026 at `4ba48de`. Each numbered item is a
separate implementation checkpoint. Run its tests, report results and remaining
limits, then stop for the maintainer to commit. Split a checkpoint further if
it spans independent changes. Keep each intermediate revision buildable.

## What completion means

| Area | Open work in the [current matrices](conformance/README.md) | Checkpoints |
|---|---|---|
| [RFC 9503](conformance/rfc9503.md) | 1 partial. Nested flags on skipped or failed-integrity copies | 13–15 |
| [RFC 9534](conformance/rfc9534.md) | 8 partial. Physical LAG qualification | 16–20 |
| [RFC 10052](conformance/draft-asymmetrical-pkts.md) | 4 partial. Exact MTU sizing, copy spacing, in-service impact and congestion response | 9–12, 24–26 |
| [IP header reflection -26](conformance/draft-stamp-ext-hdr.md) | 5 partial. Capture, reverse headers and selector ambiguity | 1–2, 21–23 |
| [CoS/ECN -00](conformance/draft-stamp-cos-ecn.md) | 3 partial. Reverse feedback, Classic ECN and L4S behavior | 24–26 |
| [Residual BER -02](conformance/draft-stamp-ber.md) | 4 partial. Validation, platform MTU support, Type 12 and per-member operation | 9–12, 16–20, 27–29 |

Target complete behavior first on Linux with explicitly verified backend and
hardware capabilities. Track macOS, Windows, nix and pnet separately. Preserve
existing portable behavior and test each native backend before claiming parity.
Record unsupported combinations and exact fallback behavior. Keep the affected
rows open until demonstrated. Revisit exclusions and newly applicable N-A rows.

Start peer automation and lab preparation early. Key rotation can proceed
independently. The shared size calculation in 9 feeds Type 12, routing, headers,
BER and IMIX. Implement physical LAG support once for both micro-sessions
and BER. Run hardware checks as soon as the relevant code is ready.

## A. Wire compatibility and independent tests

1. **Track IANA assignments.** Extend the [standards checker](../scripts/check_standards.py)
   and its fixtures to check the [STAMP registries](https://www.iana.org/assignments/stamp-tlv-types/stamp-tlv-types.xhtml)
   separately for TLVs and sub-TLVs. Pin header data 13/14, control child 12
   under Type 12, and temporary BER 15 with pattern child 13. Test renumbering,
   changed parent, expired allocation, stale snapshot and unavailable registry.
   Keep offline tests deterministic. Use the existing scheduled live check.
2. **Migrate header reflection.** Replace experimental 246/247/240 in the
   sender, reflector, fixture generators and decoders. Update the changelog,
   minor release metadata and coordinated upgrade instructions. Test signed
   and open packets with both header types, Type 12 and BER in one message.
   Verify old values get safe unknown-type handling. Avoid automatic aliases
   because experimental numbers can have different meanings across peers.
3. **Make interop results actionable.** Extend [interop_apps.py](../scripts/interop_apps.py)
   and [its summarizer](../scripts/summarize_interop_apps.py) with pinned peer
   revisions, supported role/feature pairs and explicit expectations. Distinguish
   base acceptance, validated extension, unsupported, known incompatibility,
   regression and infrastructure failure. Test the evaluator with recorded
   good, malformed, missing and unexpectedly accepted replies.
4. **Gate the stable subset.** Run Teaparty in both roles for shared STAMP
   cases. Retain twampy and cujo for Light compatibility. Add a short PR job
   and a scheduled full matrix. Require the expected cases to run and pass.
   Archive revisions, logs, wire records and per-case JSON using test keys.
   Keep untrusted peer builds isolated from privileged lab runners.
5. **Expand peers one at a time.** Add Arcana on FreeBSD for authenticated
   Direct Measurement and StampLite on Linux for base/authenticated exchanges.
   Cover both directions, address families, sequence modes, clock formats and
   extensions where supported. Track Teaparty BER format differences explicitly.
   Keep the [independent fixtures](testing-interop.md) and require a compatible
   independent application before claiming BER interoperability with one.

## B. Seamless HMAC rotation

6. **Bound accepted keys.** Extend [key storage](../src/crypto.rs) with one
   active key and at most one expiring previous key per SSID or default.
   Default to immediate replacement. Use an atomic snapshot, monotonic expiry
   and secret zeroization. Test invalid reload rollback, expiry boundaries,
   explicit revocation, per-SSID precedence and repeated rotations.
7. **Preserve packet identity.** Select the matching key using bounded
   verification. Require the same key for the base and extension HMACs when
   both are present. Sign queued replies and burst copies with the request's
   key. Keep replay state across rotations. Test mixed signatures, keyed-open
   traffic, invalid packets, delayed replies and key changes during bursts.
8. **Roll out a key without downtime.** Support reflector file reload and
   control API rotation, then sender reload with per-probe reply verification.
   Document the order of operations in [security](security.md). Rotate the
   reflector first, switch senders during overlap, drain old probes, then
   retire the previous key. Exercise two senders under load with zero
   rotation-induced authentication failures. Test stale-key rejection,
   concurrent updates, immediate revocation and secret-free diagnostics.

## C. Packet sizing and asymmetric replies

9. **Centralize size accounting.** Share a checked calculation across sender
   and reflector for route/interface MTU, any known path ceiling, IP options,
   encapsulation, UDP, STAMP, TLVs, HMAC, alignment and whole BER patterns.
   Keep link, IP and UDP lengths distinct. Test overflow, unknown MTU, route
   changes, IPv4/IPv6 and mandatory fields too large to fit.
10. **Start conservatively.** Send a small initial Type 12 request per session
    before allowing a configured burst. Preserve zero-reply semantics. Increase
    within configured limits after valid feedback. Back off on loss, C or CE.
    Test first packet, retry, reset and recovery with a deterministic clock.
11. **Implement the [RFC 10052](https://www.rfc-editor.org/rfc/rfc10052.html#section-3)
    size and limit rules.** Test the single C reply at the egress MTU, zero
    replies, count, byte-rate and volume limits against packet captures.
    Exercise conflicting constraints such as BER pattern alignment and local
    safety caps. Preserve valid wire data, expose the exact shortfall and keep
    impossible cases partial.
12. **Measure pacing on the wire.** Add absolute transmit deadlines to
    [reply dispatch](../src/receiver/transmit.rs). Evaluate Linux scheduled
    transmission where supported. Test cancellation, concurrent sessions,
    queue saturation and late deadlines. Compare requested intervals with
    physical TX timestamps. Report error distributions and misses. A tolerance
    or a scheduler unit test cannot establish exact nanosecond spacing.

## D. Return paths and physical LAGs

13. **Validate return-path decisions.** Separate parsing, policy and egress
    choice. Resolve the [nested flag rules](conformance/rfc9503.md#nested-flags)
    for selected, duplicate, skipped and failed-integrity children. Test
    malformed lengths and protected bytes with independent wire fixtures.
    Preserve integrity failures and document any unresolved normative conflict.
14. **Prove IP and SRv6 transit.** Capture the outgoing interface, source,
    alternate destination and actual segment traversal in a routed namespace
    topology. Verify same-link, no-reply and normal routing controls, rejected
    destinations, missing routes and MTU changes. Check U fallback separately.
15. **Implement SR-MPLS.** Validate stack lengths and label order. Prototype
    a Linux forwarding path for explicitly provisioned stacks, with destination
    policy and depth limits. Verify the imposed labels, transit, removal and
    delivered reply by capture. Exercise unsupported paths, bad stacks,
    insufficient MTU and alternate return addresses. Remove the exclusion only
    after the forwarding test succeeds.
16. **Prove physical member control.** Build a two-member Linux bond topology.
    Evaluate ingress identification and deterministic transmit selection on
    both endpoints. Capture each lower interface independently. Require proof
    that identical UDP tuples can use either chosen member before selecting a
    production mechanism. Detect unsupported drivers and bond modes explicitly.
    [Scenario 9](testing-netns.md#bond-member-experiment) verified per-message
    transmit marks and lower-interface receive marks on Linux `balance-xor`
    bonds with veth members. Carry this candidate into mapping work. Dynamic
    aggregation and physical drivers still need separate qualification.
17. **Map identities.** Provision unique nonzero local member IDs per session
    and map them to verified bond members. Track interface replacement, link
    loss and recovery. Reject stale or ambiguous mappings. Reassess the two
    ID-uniqueness rows previously marked N-A. Checkpoints 18 and 19 verify uniqueness
    at the sender and reflector respectively.
    [Scenario 10](testing-netns.md#bond-inventory-and-link-changes) exercises
    the Linux inventory independently of the measurement roles.
18. **Multiplex and steer senders.** Run several micro-sessions over a shared
    port pair with independent sequence, replay, loss and learned-peer state.
    The [sender library](usage.md#sharing-a-udp-port-pair) now covers simultaneous
    numeric probes and out-of-order replies over one connected socket.
    [Scenario 11](testing-netns.md#sender-member-steering) verifies the CLI
    sender on both veth members and refusal after egress rule removal.
19. **Validate both directions.** Derive reflector identity from actual
    ingress, check supplied IDs and return via the associated member. Validate
    both IDs and receiving member at the sender before changing state. Test
    unknown peer ID zero, learning, wrong-member injection, link failure,
    conflicting return-path requests and recovery without silent rerouting.
    [Scenario 12](testing-netns.md#sender-member-ingress) covers sender
    validation before and after peer learning.
    [Scenario 13](testing-netns.md#reflector-member-selection) verifies both
    endpoints on virtual bonds, including ID learning, return-path conflicts,
    link loss and recovery, and redirect removal during a burst.
20. **Qualify a physical LAG.** Repeat on two physical links with independent
    captures and per-port counters. Run open and signed sessions, member
    removal and restoration. Record evidence for every [RFC 9534](https://www.rfc-editor.org/rfc/rfc9534.html)
    member check. Keep numeric-only operation available for existing users.
    The [two-host checker](testing-lag.md) compares captures and counters
    from both ends of each link. CI verifies the baseline, crossed requests
    and replies, and interrupted bursts with recovery on each virtual member.
    Physical runs and independent hardware evidence remain open.

## E. Header reflection and congestion response

21. **Complete capture coverage.** Expose which fixed, nested, fragment and
    extension headers each receive backend actually provides. Add a capture
    path where ancillary data is insufficient. Verify exact bytes, truncation,
    repeated selectors, ambiguous prefixes and zero selectors against captures.
    Keep the [draft ambiguity](conformance/ext-hdr-26-clarification.md) visible
    until clarified. Retain the numbered rule and test both interpretations.

    **21a implemented.** The [listener report](usage.md#ipv6-extension-headers)
    exposes capture capabilities and disclosure policy. Linux wire tests check
    the report on both backends.

    **21b implemented.** Raw capture and Type 13 matching now agree on
    [nested IPv6 and atomic Fragment boundaries](conformance/draft-stamp-ext-hdr.md#backend-support).
    Linux tests check exact Type 13 and 14 replies for identical, zero and
    mixed selectors and reject truncated inner packets.

    **21c implemented.** With both features enabled, a reflector can
    [select pnet at startup](usage.md#networking) for headers unavailable
    through UDP ancillary data. Linux tests exercise both paths in one
    binary. The nix socket itself still has its documented capture limits.
    The repeated-selector ambiguity remains open pending clarification.

22. **Support bidirectional measurements.** Under explicit policy, locally
    generate matching reverse IPv6 extension headers in received order, as
    described in [revision 26, section 5](https://datatracker.ietf.org/doc/draft-ietf-ippm-stamp-ext-hdr/26/).
    Exclude sender-specific routing information. Inspect the returned headers
    at the sender. Test control absent, permission denied, cannot-add flags,
    MTU pressure and independent SRv6 routing. Preserve default denial.

    **22a implemented.** The sender [reports IPv6 control feedback](measurements.md#ipv6-extension-header-control)
    for each admitted reply copy. Tests distinguish the child C flag from
    packet shaping, malformed responses, failed integrity and duplicates.

    **22b implemented.** The Linux sender [inspects reply headers](measurements.md#observed-ipv6-reply-headers)
    on single and shared IPv6 sockets. Tests verify ordered capture, empty and
    unavailable samples, and separation from control feedback.

    **22c implemented.** Both Linux reflector backends [generate padding-only
    reverse headers](usage.md#ipv6-extension-headers) under an independent
    allowlist. Wire tests cover ordered generation and default denial. Send
    tests cover MTU limits, permission errors, signing and SRv6 isolation.
    Other option types and capture beyond Linux UDP ancillary data remain open.

23. **Validate provisioning.** Check sender ports against a configured local
    reflector inventory, including distinct bind addresses. Calculate aggregate
    packet, byte and burst demand against configured receive capacity. Test
    multiple processes, port conflicts, oversubscription and missing inventory.
    Report when deployment-wide capacity cannot be established.

    **23a implemented.** The sender [excludes local reflector ports](usage.md#ports-and-ttl)
    across all addresses and IP families. The startup event reports whether
    an inventory was supplied. Tests cover separate Linux processes, explicit
    conflicts and automatic selection. Operators maintain the inventory.

    **23b implemented.** The offline [capacity check](usage.md#check-deployment-capacity)
    compares both directions with declared packet, byte, burst and per-source
    limits. It reports incomplete inventories separately from known excesses.
    It relies on operator-supplied traffic bounds and available capacity.

24. **Complete marking feedback.** Verify DSCP policy, ECN capability bits
    and observed reverse marks on each native OS. Add missing platform receive
    metadata and marking support where available. Exercise both IP families,
    forward-only and reverse-only CE, bleaching and unavailable feedback.
    Separate [draft -00](https://datatracker.ietf.org/doc/draft-ietf-bpm-stamp-cos-ecn/00/)
    behavior from original RFC 8972 fallback rules in tests and configuration.

    **24a implemented.** The sender checks its configured traffic class and
    reads reply ECN on Linux, macOS and FreeBSD. The independent loopback
    peer exercises both families and Linux IPv4-mapped destinations. Native
    macOS and FreeBSD results depend on their respective CI jobs.

    **24b implemented.** Windows senders read reverse ECN through Winsock
    on supported sockets. The Windows runtime job checks IPv4 and IPv6
    feedback without a capture driver.

    **24c implemented.** Windows senders use per-datagram ECN for Not-ECT,
    ECT(1) and ECT(0). Winsock prohibits originating CE.

    **24d implemented.** The Windows reflector marks reply ECN independently
    of DSCP. It suppresses CoS replies when it cannot enforce the destination
    DSCP policy.

    **24e implemented.** [CoS profiles](usage.md#cos-profiles) separate
    the default BPM -00 rules from RFC 8972 reserved bits and DSCP fallback.
    Tests cover both IP families, signatures, bursts, routing retries, missing
    metadata and marking failures.

    **24f implemented.** [Windows senders](usage.md#cos-profiles) request
    nonzero probe DSCP through qWAVE once per connected socket. Reports
    separate the requested value from local readback.

    **24g implemented.** The Windows reflector verifies destination-specific
    reply DSCP through qWAVE before signing each copy. ECN retries preserve
    the independent DSCP decision. Native Windows
    [DSCP qualification](releasing.md#windows-runtime-gate) and native
    in-path CE evidence remain open.

    **24h implemented.** The [native reflector wire test](releasing.md#native-reflector-wire-test)
    checks authenticated replies at a Linux peer, including DSCP changes,
    port switches, flow cleanup, both profiles and directional ECN rewrites.
    Linux loopback exercises the peer. Native reflector runs and sender
    feedback under in-path CE still need lab evidence.

    **24i implemented.** The [native sender wire test](releasing.md#native-sender-wire-test)
    pairs a real sender with an independent Linux peer. It checks DSCP,
    directional ECN, the next Type 12 request and the reported backoff.
    Linux namespace tests exercised both address families. Native Windows,
    macOS and FreeBSD qualification still requires paired lab reports.

25. **Verify Classic ECN behavior.** Map congestion requirements to the
    [sender controller](../src/sender/congestion.rs). Test feedback windows,
    loss, delayed or duplicate marks, recovery and Type 12 response bounds.
    Review the RFC 8085 exclusion in the Type 12 matrix and document which
    requirements apply to STAMP. Validate under controlled bottleneck load.

    **25a implemented.** [Classic ECN feedback](conformance/draft-stamp-cos-ecn.md#sender-rate-response)
    groups CE from probes in flight and limits recovery to fresh, timely
    feedback. Tests cover reordering, duplicates, the interval cap and
    signed Type 12 copies.

    **25b implemented.** ECT(0) treats an expired first-reply deadline
    like CE for pacing. Both signals share one backoff per flight.
    Local evictions and intentional silence have no effect on pacing.

    **25c reviewed.** The [RFC 8085 applicability review](conformance/draft-asymmetrical-pkts.md#udp-congestion-control)
    scores burst overlap, in-service impact and rate response as Partial.
    A signed test distinguishes missing copies from an unanswered probe.

    **25d implemented.** The [Classic ECN bottleneck test](testing-netns.md#classic-ecn-bottleneck)
    measures competing TCP throughput with two simultaneous STAMP sessions,
    shapes each direction independently and checks repeated timeout backoff
    in a separate outage. CI retains packet captures and decision timings.

    **25e implemented.** [Type 12 pacing](conformance/draft-asymmetrical-pkts.md#burst-timing)
    enforces each request's nominal burst span across periodic probes,
    Poisson probes and Access Report retries.

    **25f implemented.** Multi-copy requests now include the session's
    measured first-reply RTT in the completion estimate. Delayed first
    replies can extend the wait.

    **25g implemented.** [Single-copy Type 12 pacing](conformance/draft-asymmetrical-pkts.md#burst-timing)
    waits for a matching reply or a bounded deadline, including during
    Access Report delivery. This completes expected per-session pacing
    for asym-5-09.

    **25h implemented.** [Grouped Type 12 requests](conformance/draft-asymmetrical-pkts.md#burst-timing)
    to the same IP share a completion deadline across scheduled probes
    and Access Report retries. This includes numeric and physical LAG
    members.

    **25i implemented.** The opt-in [destination packet budget](usage.md#destination-packet-budget)
    counts probes, requested replies and retries across sessions to one
    IP in a sender group.

    **25j implemented.** [Classic ECN backoff](conformance/draft-stamp-cos-ecn.md#sender-rate-response)
    uses smoothed first-reply RTT and the recent timeout fraction.
    The [bottleneck test](testing-netns.md#classic-ecn-bottleneck) checks
    the selected interval from the recorded inputs. Sustained fairness
    remains unverified. Reflectors still use fixed limits.

26. **Implement and qualify L4S separately.** Specify scalable response,
    feedback accuracy and fallback conditions before enabling ECT(1) operation
    with a scalable controller. Test sustained and sparse marking, overload,
    Classic coexistence and reverse bursts. Verify response traces against
    [RFC 3168](https://www.rfc-editor.org/rfc/rfc3168.html) and
    [RFC 9330](https://www.rfc-editor.org/rfc/rfc9330.html) as applicable.
    Keep unsupported modes explicit if the available feedback is insufficient.

    **26a implemented.** [ECT(1) feedback per probe](measurements.md#ect1-feedback-per-probe)
    separates first-reply EC2 from repeated copies, reverse CE and gaps.
    Scalable pacing remains disabled.

    **26b implemented.** [Offline replay](conformance/draft-stamp-cos-ecn.md#offline-l4s-replay)
    covers sparse and sustained marking, loss, incomplete feedback and
    Classic replacement. Cold-start recovery after a single mark took
    4 or 31 clean windows depending on the starting rate.

    **26c implemented.** The [closed-loop simulation](conformance/draft-stamp-cos-ecn.md#closed-loop-simulation)
    schedules probes from feedback and compares the candidate with the
    Classic STAMP sender. At twice the simulated capacity the candidate
    suppressed Classic traffic at 16 ms RTT. At 64 ms the Classic flow
    dominated. Keep the candidate offline.

    **26d implemented.** The [offline fallback tests](conformance/draft-stamp-cos-ecn.md#shared-queue-detection-and-fallback)
    compare two Classic replacement intervals. Neither shared the queue
    consistently. Correlated return delay can falsely trigger replacement.
    At severe overload even two Classic flows depend on start timing.

    **26e implemented.** The [Classic recovery comparison](conformance/draft-stamp-cos-ecn.md#classic-recovery-comparison)
    measured delivery, peak wait and time at the cap across six start
    offsets and two RTTs. Additive rate recovery prevented starvation
    in the measured periods when both senders used it. Mixed policies
    still starved a sender. Live Classic pacing remains unchanged.

    **26f implemented.** The [reverse burst tests](conformance/draft-stamp-cos-ecn.md#reverse-bursts-and-reordered-replies)
    separate forward CE, return delay and reverse CE across reordered
    copies. Delaying all copies by 4 or 8 ms triggered false switches
    in three of 16 phases at each RTT. Reverse CE alone caused none.
    Keep scalable pacing disabled. Shared-queue detection, coexistence
    and full response qualification remain open.

## F. Residual BER and packet-size distributions

27. **Validate zero-checksum ingress.** For the [BER -02 profile](https://datatracker.ietf.org/doc/draft-ietf-bpm-stamp-ber/02/),
    obtain verified IPv4 checksum metadata or enforce strict checks for every
    packet on the configured listener. Validate provisioned tuple, session,
    timestamp plausibility, framing, replay and integrity before mutating state.
    Test corrupted open and signed packets, legitimate reordering and nonzero
    checksum controls. Preserve the IPv6 prohibition and existing TX restrictions.

    **27a implemented.** The opt-in [timestamp skew limit](usage.md#timestamp-skew-limit)
    checks every request on a reflector listener before session updates.
    Raw IPv4 tests cover stale and future requests with zero and valid
    nonzero checksums, sequence reuse and timely reordering.

    **27b implemented.** [Strict TLV admission](usage.md#strict-tlv-admission)
    checks known TLV values, signatures and BER metadata before session
    updates. Damaged padding remains measurable. Default listeners retain
    ordinary M and I replies.

    **27c implemented.** [Strict replay admission](usage.md#strict-replay-admission)
    checks and records validated sequences atomically before refreshing
    activity or counting a receipt. Raw IPv4 tests cover duplicates,
    reordering, wrap and the window boundary. Shared receiver tests cover
    concurrent copies, Type 12 ordering replies and default accounting.

28. **Fill available space automatically.** Add opt-in symmetric and link-MTU
    BER sizing using checkpoint 9. Include path limits, changing routes, HMAC,
    positive whole patterns and no-fit errors. Check exact bytes, requested
    versus observed size and denominator accounting with the independent
    [BER peer](../scripts/interop_ber.py).

    **28a implemented.** [Automatic BER padding](usage.md#automatic-ber-padding)
    fills the connected route MTU in whole patterns. Linux namespace tests
    exercise route changes, optional headers, HMAC, refusal when a pattern
    cannot fit and reordered replies in both address families.

    **28b implemented.** The [independent BER peer](testing-interop.md#automatic-ber-padding-on-a-virtual-link)
    captures IPv4 and IPv6 probes on a 1,500-byte Linux veth with and
    without a 1,301-byte route MTU. It checks the complete IP and UDP
    lengths, pattern bytes, signatures and directional denominators.

29. **Qualify combined BER operation.** Exercise Type 12 sizing and pacing,
    physical LAG members, pattern changes, burst length and independent
    directional exclusions. Inject known payload errors on one member and
    verify that the other member remains unaffected. Distinguish dropped
    probes from measured bit errors. Disclose the limits of endpoint-visible
    residual BER for frames lost to hardware checks.

    **29a implemented.** The [independent Type 12 sender](testing-interop.md#paced-type-12-ber-replies)
    checks resized and paced BER replies, pattern changes, error runs across
    pattern boundaries and a split-pattern exclusion in one stateful session.
    Linux loopback receive timestamps check for early copies. Physical
    transmit timing still requires separate measurements.

    **29b implemented.** The [independent Type 12 reflector](testing-interop.md#cli-sender)
    tests shorter and longer padding, a later valid forward result,
    duplicate replies and directional exclusions. Withholding all three
    requested copies of one probe checks that loss leaves both BER
    denominators and error totals unchanged.

    **29c implemented on virtual links.** [Scenario 15](testing-netns.md#ber-isolation-on-bond-members)
    injects different error runs in each direction and drops one probe
    on each bond member in turn. Both CLI endpoints share a port pair
    across the micro-sessions. Captures and sender summaries verify that
    the other member stays clean. Physical links remain unverified.

30. **Define IMIX inputs.** Add ordered repeating sequences and weighted,
    seeded distributions to CLI and TOML. Define sizes in UDP payload bytes
    by default. Support explicit frame-size accounting for
    [RFC 6985 IMIX Genome](https://www.rfc-editor.org/rfc/rfc6985.html)
    sequences, documenting link headers, tags, FCS and MTU. Reject impossible
    sizes with the minimum feasible length. Include a 64-byte Ethernet frame
    test, which cannot hold even an open base STAMP packet over IPv4.

    **30a implemented.** The [IMIX input and sizing library](architecture.md#imix-input-and-sizing)
    parses ordered sizes, weighted tables and standard Ethernet genomes.
    It validates seed use, per-target headers, TLV signatures, padding
    and route limits. Tests compare lengths with the packet encoders.

    **30b implemented.** The [offline IMIX check](usage.md#checking-imix-probe-sizes)
    accepts CLI and TOML distributions and prints payload and padding sizes
    for each layout at a supplied IP MTU. It rejects conflicting padding
    modes and infeasible entries before producing output.

31. **Generate and report IMIX.** Select a size per new probe with independent
    reproducible state per target and micro-session. Keep interval scheduling
    independent. Specify retry behavior and interactions with fixed padding,
    BER auto-fill and Type 12 reply sizing. Test captured sequences, weighted
    frequencies, seed replay, route shrinkage, rate caps and signed probes.
    Report requested and actual size histograms, failures and per-size loss.

    **31a implemented.** [Live IMIX generation](usage.md#sending-imix-probes)
    selects sizes by successful send ordinal, keeps weighted streams separate
    by target and sender member and checks each probe against the route MTU.
    Loopback tests cover signed probes, ordered and weighted replay, tagged
    genomes and Access Report retries.

    **31b implemented.** [IMIX reports](measurements.md#imix-probe-sizes)
    separate requested sizes, local failures and actual UDP payload sizes.
    They track pending, answered and lost probes by original size through
    timeout, eviction, sequence reuse and finalization.

    **31c implemented.** [Linux route tests](testing-netns.md#reply-route-mtu-regression)
    check tagged IMIX sizes, signatures and counters through MTU decreases
    and recovery. They verify refusal of oversized fixed frames. The
    [micro-session tests](../tests/micro_session_sender_test.rs) check seeded
    replay and shared destination pacing with and without requested replies.

## G. Physical evidence and publication

32. **Prepare the lab early.** Automate the [NIC procedure](testing-hardware-timestamps.md)
    on two synchronized Linux hosts with hardware RX/TX support. Use two
    ports per host for the LAG work. Record topology, NIC model, firmware,
    driver, kernel, offloads, timestamp configuration, clock offset and
    uncertainty. Restore settings after success or failure. Keep the hardware
    runner isolated and restricted to reviewed revisions.

    **32a implemented.** The [read-only inventory](testing-hardware-timestamps.md#collect-a-read-only-inventory)
    records the build hash, kernel, addresses, route and per-port NIC evidence
    on each host. It checks a single interface or both members of the lab bond.

    **32b implemented.** [Local clock measurements](testing-hardware-timestamps.md#measure-local-clock-offsets)
    record each distinct PHC against the system clock before and after a run.
    Reports retain raw offsets, time scale corrections, read uncertainty and
    optional synchronization log hashes. Cross-host alignment still needs
    independent evidence. Active filter backup and restoration and restricted
    two-host execution remain open.

33. **Validate actual timestamps.** Compare off, kernel software and hardware
    runs over IPv4/IPv6, open/authenticated and NTP/truncated PTP. Independently
    decode Type 3 and correlate Type 7 Follow-Up with the prior sequence.
    Confirm sender TX corrections and RX sources separately. Count hardware,
    software, missing and mixed samples. Reject unsupported hardware claims
    and suppress one-way accuracy claims without clock alignment evidence.
34. **Publish reproducible benchmarks.** Extend the [benchmark procedure](benchmarks.md)
    with a two-host workload alongside Criterion and loopback. Sweep packet
    sizes, IMIX, offered rate, session count, HMAC, BER and Type 12. Propose
    five measured repetitions after warm-up for each published point. Report
    offered and delivered pps, loss, p50/p95/p99 latency, pacing error, CPU,
    memory and run-to-run spread. Record sample counts and generator saturation.
    Publish a versioned Markdown summary with commands, commit, environment,
    sanitized raw JSON/CSV and hashes as release artifacts. Label loopback and
    physical results separately. Reproduce a published point from the recipe.

## Tests and release criteria

- For each checkpoint, run targeted regressions and the checks relevant to its
  files. For Rust changes run formatting, locked tests with default and all
  features, and the relevant Clippy checks. Exercise `ttl-pnet` separately
  when touching packet I/O. All features default to nix on Linux.
- For scripts run `python3 -B -m unittest discover -s scripts/tests`. For
  documentation run `python3 -B scripts/check_doc_links.py`. Update conformance
  evidence, counts and citations with each behavior change. Run the existing
  [conformance workflow](../.github/workflows/conformance.yml) checks applicable
  to the change, including independent fixtures and [namespace tests](testing-netns.md).
- Record pass, fail, unsupported and unavailable separately. Preserve evidence
  by revision, role, address family, backend and platform. A skipped lab test
  leaves its physical claim open. Pause after reporting each checkpoint for
  the maintainer's commit.
- Before release, review the six matrices against current RFCs, draft revisions
  and IANA entries. Exercise the combined paths, including key rotation during
  bursts, IMIX over a changing route and per-member BER. Publish a support
  table with the remaining exceptions. Claim full coverage only for a named
  profile with all applicable requirements demonstrated.
