# Independent protocol-combination fixtures

[`scripts/interop_apps.py`](../scripts/interop_apps.py) runs stamp-suite
against separately built peers (Teaparty, StampLite, Arcana and the TWAMP-Light tools twampy and
cujo) in the roles and modes they share, through a loopback relay that records
payloads and traffic class. The runner records evidence. Use the
[summarizer](../scripts/summarize_interop_apps.py) with `--check` to enforce
the [pinned expectations](../scripts/interop_expectations.json).

## Application interoperability in CI

The [interoperability workflow](../.github/workflows/interop.yml) checks 48
exchanges on pull requests targeting `master` or `1.0-line`. The Linux job
requires the first three suites (32 exchanges). A separate FreeBSD job
requires all 16 Arcana exchanges. Each suite must produce exactly one
complete report and every verdict must match.

| Suite | Coverage |
|---|---|
| `pinned` | 12 Teaparty cases in both directions, including authentication and TLV checks described below |
| `light` | 8 [TWAMP-Light cases](../scripts/interop_light.json) covering twampy and CUJO as sender and reflector on IPv4 and IPv6 |
| `stamplite` | 12 [StampLite cases](../scripts/interop_stamplite.json) covering authenticated IPv4 in both directions and open IPv4 from StampLite to stamp-suite |
| `arcana` | 16 [authenticated Direct Measurement cases](#checked-arcana-exchanges) in both directions on IPv4 and IPv6 |

Light uses two open 44-byte probes per case with SSID zero. twampy adds 30
padding bytes to its 14-byte sender prefix and six to its 38-byte response
prefix. CUJO takes the total payload size. The check matches both captured
requests to their replies and verifies that the sender reported reception of
both sequences. This profile covers base compatibility only.

StampLite sends PTP timestamps and reflects the request's clock format.
stamp-suite exercises NTP and PTP in each role. Each pairing runs with
stateless and stateful reflection, two probes and SSID 42. The evaluator
checks timestamp formats, SSID, sequence numbers and any base HMAC against
the wire capture. For StampLite senders it also matches distinct receive
events in the peer's JSON log to the captured replies. The two consecutive
probes start at zero, so both modes can produce identical sequence values.
These cases do not establish sequence behavior across gaps.

The [pinned StampLite receiver](https://github.com/RemiGardette/StampLite/blob/c9b0bb8ce950687a6f0f5c7c79489cc0c54812f5/src/stamp_receiver.c)
uses the authenticated reply layout in its open handler. In loopback tests,
stamp-suite rejected its 112-byte replies to 44-byte open requests. The
checked suite excludes that direction in open mode. This peer build uses
IPv4 sockets and disables extension TLVs. Its authenticated cases use the
public test key zero-padded to the peer's 64-byte HMAC key buffer.

Tuesday runs at 04:17 UTC and manual runs also exercise the full matrix.
`--require full` checks the pinned revisions, all 2,154 configured attempts
in order, and execution evidence. Setup errors fail the run. The matrix
includes mixed authentication modes, deliberate malformations and unsupported
combinations. Its protocol outcomes remain exploratory. A successful scheduled
run establishes that the stable cases matched and the exploration completed.

The workflow builds public peer code on ephemeral GitHub-hosted runners
with read-only repository access, separate from privileged tests and lab
runners. Arcana runs as an ordinary user in a FreeBSD VM. Before those
exchanges the VM also runs a separate sender loopback test for IPv4 and
IPv6 DSCP and ECN marking, reverse CE and bleaching. Its output is in
`sender-cos.log`. The jobs upload
build logs, revisions, digest metadata, summaries and
per-case JSON with sender and reflector logs and captured payloads for 14 days.
Direct cases bypass the relay. The harness writes each case as it finishes so
an interrupted matrix retains the completed records. Use only public test keys.

To reproduce the Linux gate, use a fresh directory on Linux with IPv4 and IPv6
loopback, Python 3.11 or later, Git, stable Rust, CMake, C and C++20 compilers,
and OpenSSL development headers.
Run these commands from the stamp-suite checkout on an isolated test host.

```sh
set -e
work=$(mktemp -d)
peers="$work/peers"
python3 scripts/fetch_interop_peers.py "$peers"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cargo build --locked
(cd "$peers/tea" && cargo build --locked --bin teaparty)
cmake -S "$peers/cujo" -B "$peers/cujo/build" -DRUN_TESTS=OFF -DCMAKE_POLICY_VERSION_MINIMUM=3.5
cmake --build "$peers/cujo/build" --parallel 2
cmake -S "$peers/stamplite" -B "$peers/stamplite/build"
cmake --build "$peers/stamplite/build" --parallel 2
for suite in pinned light stamplite; do
  python3 scripts/interop_apps.py --suite "$suite" --peer-dir "$peers" \
    --report "$work/stable/$suite.json" --case-dir "$work/cases/$suite"
done
python3 scripts/summarize_interop_apps.py "$work/stable" --require stable
```

For the scheduled coverage check, reuse the same binaries and checkouts.

```sh
python3 scripts/interop_apps.py --suite full --peer-dir "$peers" \
  --report "$work/full/full.json" --case-dir "$work/cases/full"
python3 scripts/summarize_interop_apps.py "$work/full" --require full
```

## Checked Teaparty exchanges

On Linux with Python 3.10 or later, build both applications from the repository
root and keep the reports in a fresh directory. Only use the public test keys
on loopback. Reports contain command lines, provisioning data and logs.

```sh
set -e
work=$(mktemp -d)
peer="$work/teaparty"
revision=$(python3 -c 'import json; print(json.load(open("scripts/interop_expectations.json"))["peers"]["tea"]["revision"])')
git clone --no-checkout https://github.com/cerfcast/teaparty.git "$peer"
git -C "$peer" checkout --detach "$revision"
git -C "$peer" submodule update --init --recursive nix third_party/insta-cmd
(cd "$peer" && cargo build --locked --bin teaparty)
cargo build --locked
python3 scripts/interop_apps.py --suite pinned --tea-source "$peer" --report "$work/reports/pinned.json"
python3 scripts/summarize_interop_apps.py "$work/reports" --check
```

The runner checks the clean peer checkout against the pinned commit and uses
its `target/debug/teaparty`. It records the revision and SHA-256 digests of
the binaries, runner and expectations. Build in a fresh checkout because these
digests alone cannot establish which source produced a pre-existing binary.

The 12 IPv4 loopback cases use stateful reflectors and software timestamps.
They cover these role and feature pairs.

| Sender → reflector | Mode | Probe | Expected verdict |
|---|---|---|---|
| Both directions | Open and authenticated | Base packet | `base` |
| Both directions | Open | Timestamp Information and CoS | `extensions` |
| stamp-suite → Teaparty | Authenticated | Timestamp Information, CoS and automatic TLV HMAC | `extensions` |
| Teaparty → stamp-suite | Authenticated | TLV HMAC | `extensions` |
| stamp-suite → Teaparty | Open | Direct Measurement | `unsupported` with U on Type 5 |
| stamp-suite → Teaparty | Open | Combined BER | `known-incompatibility` with U on Type 15 |
| Teaparty → stamp-suite | Authenticated | Timestamp Information and CoS without TLV HMAC | `known-incompatibility` with I on Types 3 and 4 |
| stamp-suite → Teaparty | Authenticated | Wrong sender key | `rejected` with no replies |

CoS checks cover captured ingress DSCP/ECN and the requested reply marking
(DSCP 46 and ECT(0)). The peers report different reverse-path ECN feedback
(RPE) values. The test makes no claim of matching RPE semantics. The BER case
sends one probe because stamp-suite stops requesting Type 15 after receiving U.

The summarizer reads `.json` and `.json.gz` reports and writes `index.json` and
`results.csv`. It replays the wire bytes and sender output, keeping base
acceptance separate from validated extensions. A changed exception, including
unexpected support, requires review. With `--check`, exit 0 means every
expectation matched, 1 means a regression, and 2 means invalid evidence or
infrastructure failure. Exit 2 takes precedence. Run the
[recorded replay tests](../scripts/tests/test_interop_pinned.py) offline with
`python3 -m unittest discover -s scripts/tests -p test_interop_pinned.py`.

The exploratory suites `smoke`, `core`, `subsets`, `pairs`, `other`, `full` and
custom `--cases` runs remain unscored. Summarize them separately without
`--check` and record their peer revisions alongside their reports.

## Checked Arcana exchanges

The [Arcana profile](../scripts/interop_arcana.json) pins both applications
from the same peer checkout. Each role runs on IPv4 and IPv6 with stateful
and stateless reflectors. Arcana uses NTP timestamps and stamp-suite uses
both NTP and PTP. Every case sends two authenticated probes with SSID 42,
Timestamp Information, Direct Measurement and a final HMAC TLV.

The evaluator verifies both base and TLV HMACs, clock formats, sequences,
and counters against the captured datagrams and each sender's output.
Arcana starts at sequence 188 to distinguish independent numbering from
echoing. With stamp-suite sending, both modes start at zero. The reflector
counters distinguish those cases.

| Reflector | Receive counts | Transmit counts | Sender result |
|---|---|---|---|
| stamp-suite, either mode | 1, 2 | 0, 1 | Zero loss in both directions |
| Arcana, stateful | 1, 2 | 1, 2 | Zero loss in both directions |
| Arcana, stateless | 0, 0 | 0, 0 | Two unavailable observations, no loss estimate |

The pinned revision built and ran unmodified on FreeBSD 15.1-RELEASE amd64,
the guest used in CI. The [peer README](https://github.com/arcana-org/stamp/blob/052c098738611a2999e313569d2a5fd8797e364b/README.md)
lists FreeBSD 16.0 and later. The 15.1 result applies to this revision and
these loopback cases.

To reproduce, use a fresh checkout as an ordinary user in an isolated
FreeBSD VM with Git, Python 3.11 or later, Rust and IPv4 and IPv6 loopback.
Arcana's reflector binds wildcard addresses and the test key is public.

```sh
sh scripts/run_arcana.sh
python3 scripts/summarize_interop_apps.py evidence/reports --require arcana
```

## Manual Arcana check on FreeBSD

This loopback check ran on FreeBSD 16-CURRENT amd64 with
[Arcana at 052c098](https://github.com/arcana-org/stamp/tree/052c098738611a2999e313569d2a5fd8797e364b).
It adds a wildcard bind, TTL, CoS and Location checks to the authenticated
stateful exchange. These probes bypass the CI relay.

Build stamp-suite with `cargo build --locked --features ttl-nix` and run
`make -j2 WITHOUT_TESTS=yes` in the pinned Arcana checkout. Put
`target/debug/stamp-suite`, Arcana's `obj/usr.bin/stamp/stamp` and
`obj/usr.sbin/stampd/stampd` together in an empty directory in an isolated
VM. Run as an ordinary user. The reflectors listen on wildcard addresses
and the key below is public.

```sh
set -eu
umask 077
key=696e7465726f702d746573742d6b65792d32303236
echo "42 $key" > keys
for ip in 127.0.0.1 ::1; do
    case "$ip" in
        127.0.0.1) bind=0.0.0.0 ;;
        ::1) bind=:: ;;
    esac
    ./stamp-suite -i --local-addr "$bind" --local-port 38620 \
        --stateful-reflector --auth-mode A --hmac-key "$key" --hwtstamp off &
    pid=$!
    trap 'kill -INT "$pid" 2>/dev/null || true' EXIT
    sleep 1
    ./stamp -p 38620 -s 42 -q 188 -m stateful -c 2 -i 0.1 -t 47 \
        -K keys -M -T -D 18 -L "$ip"
    kill -INT "$pid"
    wait "$pid" || true
    trap - EXIT

    ./stampd -d -m stateful -p 38621 -K keys -A &
    pid=$!
    trap 'kill -TERM "$pid" 2>/dev/null || true' EXIT
    sleep 1
    ./stamp-suite --remote-addr "$ip" --remote-port 38621 --local-addr "$ip" \
        --count 2 --timeout 2 --send-delay 100 --ssid 42 --auth-mode A \
        --hmac-key "$key" --hwtstamp off --output-format json \
        --direct-measurement --timestamp-info
    kill -TERM "$pid"
    wait "$pid" || true
    trap - EXIT
done
```

For each family, check that Arcana reports two replies, `ttl=47`,
`cos=18/18/0/0` and the loopback destination on port 38620. The wildcard
bind exercises destination address reception. FreeBSD's IPv4
`IP_RECVDSTADDR` supplies the address alone, so the interface index stays
zero. Check stamp-suite's JSON for two verified HMACs and two Direct
Measurement observations.

Both senders reported zero forward and reverse loss. The reflector
transmit count went from 0 to 1 with stamp-suite reflecting and from 1 to 2
with Arcana reflecting. Compare the change between probes when checking loss.

## Independent reflector fixtures

The fixtures below are written separately from the Rust code. They test a
reflector and provide STAMP payloads that other tools can reuse. Read the
[profile limits](conformance/README.md#known-limits) before you treat an
exchange as evidence about another backend, platform or physical link.

[`scripts/interop_stamp.py`](../scripts/interop_stamp.py) drives a real
reflector. It has its own implementation of the wire layout, HMAC coverage,
reply checks and UDP metadata collection, written with only the Python standard
library. It does not import the Rust crate or call its sender. It needs Linux
and Python 3.10 or later. The profile uses the nix backend, IPv4 and IPv6
loopback, and software timestamps. A missing socket capability or a failed
check counts as a failure. The script never skips a check internally.

```sh
cargo build --locked
python3 scripts/interop_stamp.py --binary target/debug/stamp-suite --report /tmp/interop-default.json
cargo build --locked --all-features
python3 scripts/interop_stamp.py --binary target/debug/stamp-suite --report /tmp/interop-all-features.json
python3 -m unittest discover -s scripts/tests -v
```

Run the builds and the live suites one after another. Cargo can replace the
executable while another suite is still using it. `conformance.yml` runs both
build variants as gates and uploads the JSON wire records. The script starts
and reaps its own reflectors, uses ephemeral ports, and creates temporary key
directories with mode-0600 key files. It sends only to loopback and never
changes interface addresses or kernel policy.

## Fixture contract and scope

The `loopback-burst-fallback-v1` profile runs 16 configurations, one for each
combination of IPv4/IPv6, open/authenticated base packets, NTP/PTP reflector
timestamp format, and stateful/stateless sequencing. In every configuration the
sender uses a different timestamp format from the reflector. Each configuration
then exercises SSIDs 42 and 43, each with its own key from the key directory,
and SSID 99 with the default key. A complete successful run makes
48 exchanges and 192 validated replies. Both base modes include a keyed HMAC
TLV. The authenticated configurations also send 24 bases signed with the wrong
directory entry's key and expect no reply to them. They then
check that the next valid request still starts its session's sequence number
and counters at their initial values.

Each exchange sends a request for a burst of three copies. The request carries
Type 12, CoS, Direct Measurement, Follow-Up, Destination Node Address, SRv6
Return Path and HMAC TLVs. After the first copy arrives, the script sends an
ordinary request in between. Every reply is checked for its sequence number and
echoed fields, its source endpoint, the actual IP traffic class, TLV order,
flags and values, and HMAC coverage. Later copies must carry the same T2 and a
later T3, keep the requested CoS and source, and report the ordinary send in
between in their DM and Follow-Up fields. Any extra reply during the final
150 ms guard period fails the run.

SRv6 forwarding is disabled, so Type 10 must come back with U=1 and a valid
final HMAC. Its understood Type 4 child has U, M, I and the reserved header
bits cleared, but keeps the child type, length and segment bytes. The outer
fallback U flag does not allow the reflector to copy the sender's child flags
(RFC 9503 §4.1, RFC 8972 flags). Source matching runs over loopback, so
this fixture cannot show that source override works on a multihomed host. The
120 ms gap between burst copies leaves room for the interleaved request. It is
not a timing benchmark. Physical LAG, NIC timestamps and successful SRH
transit need their own tests.

## Reusable bytes and oracle checks

[`requests.json`](../tests/fixtures/interop/requests.json) holds 24 named
parameter sets, each with `burst_hex` and `ordinary_hex`. That gives
48 fixed UDP payloads, with no IP or UDP header and no host-dependent
field. Timestamps are fixed, valid wire values, so repeated requests are
identical byte for byte. The keys are public test values: `ab` repeated 16
times for SSID 42, `cd` for 43 and `ef` for the default key. Another
implementation's test harness can use these payloads as well, as long as its
session, key, CoS and burst policies match this profile. The launcher itself
expects stamp-suite's CLI.

The generator refuses to run if the checked-in bytes differ from what it
encodes. To change a fixture, regenerate it and review the diff:

```sh
python3 scripts/interop_stamp.py --write-vectors
git diff -- tests/fixtures/interop/requests.json
python3 -m unittest discover -s scripts/tests -v
```

[`replies-normalized.json`](../tests/fixtures/interop/replies-normalized.json)
holds four observed exchanges with the Return Path child flags normalized. It
also stores the binary, runner and request hashes and the platform the
exchanges came from. These are frozen regression inputs for the checker. They
are not normative timestamp values and not independent certification. The unit
tests replay them, then corrupt sequences, timestamps, clocks, counters, outer
and child flags, child framing and segments, CoS, endpoints and digests.
Mutations that change behavior are re-signed, so the checker has to reject them
for what they mean and not only for a broken digest. The SHA-256 primitive is
also checked against the truncated
[RFC 4231 §4.2 test vector](https://www.rfc-editor.org/rfc/rfc4231.html#section-4.2).
The historical [`replies.json`](../tests/fixtures/interop/replies.json) is kept
as it was. Its child U flags were copied from the request, so it must now fail
the oracle. Signed child mutations check that a valid HMAC cannot hide wrong
nested fields.

The live report records the SHA-256 of the binary, the runner and the request
fixture, the platform, the Python version and the UTC start time. It also
records every transmitted and received UDP byte it measured with the receive
metadata, the expected silences, the command arguments and the reflector's
stderr. Startup readiness exchanges go through a separate socket that stays
open, and they are left out of the measurement records. `expected_cases`,
`completed`, `passed` and `failed` tell a partial report apart from a complete
run. The exit status is nonzero if any case fails. A missing binary, a fixture
mismatch or an unsupported platform fails the preflight before any case report
is written. The report is rewritten after every case. Temporary key paths and
UDP ports are recorded to help with diagnosis. A replay does not reuse them.

## Independent successor BER profile

[`scripts/interop_ber.py`](../scripts/interop_ber.py) is a separate sender and
reflector written with only the Python standard library. It uses the temporary
IANA allocations from `draft-ietf-bpm-stamp-ber-02` (outer Type 15 and pattern
sub-TLV Type 13). It imports no Rust code or other peer implementation.
Run it separately from the other live suites after each build.

```sh
python3 scripts/interop_ber.py --binary target/debug/stamp-suite --report /tmp/ber-interop.json
```

The `successor-ber-v2` profile requires 60 cases: both address families ×
three integrity profiles (open, keyed open, authenticated) × ten
configurations. Each group of ten has the stateful and stateless reflector
tests and eight sender tests (default or explicit five-byte pattern × baseline,
invalid observations, parent U and child U). A missing capability fails the
case instead of skipping it. `conformance.yml` runs this profile on both the
default and the all-features build, and uploads the reports even when a case
fails. The all-features build still selects nix.

The [18 request/expected-field vectors](../tests/fixtures/residual-ber/requests.json)
cover the default pattern clean and with errors, explicit four- and five-byte patterns,
unknown children, missing, empty and duplicate padding, duplicate BER and pattern
TLVs, misalignment, short outer and nested values, truncated nested headers,
acknowledged prefixes, opaque remainders and the retired legacy outer types.
The reference bit counter builds an XOR bit string, and the four-bit error runs
are placed so they cross byte and pattern boundaries. Keyed cases verify the
HMAC over the actual reflected sequence number and metadata prefix. The padding
stays outside the HMAC coverage. An invalid extension HMAC must be copied back
with I set and the failed digest unchanged (RFC 8972 §4.8). An invalid
authenticated base packet must get no reply.

The sender cases decode the emitted requests with their own code and send back
crafted replies. The baseline case sends duplicates with the same sequence
number. The gates case returns signed replies with M, C or I set, duplicate
fields, wrong patterns and resized padding, plus a failed digest in the
keyed modes. These replies contribute no BER samples. Another reply reports
an impossible forward count but carries usable reverse padding with one
bit flipped. That gives the live case two valid forward samples and three
valid reverse samples. A nonzero error count with a burst of zero contributes
to the error total and leaves the burst statistics unchanged. The
summary checks cover per-direction counts, denominators, error totals, burst
maximum and average, rates and interval sums. After a parent or child U flag,
later requests leave out BER, and delay and loss measurement carries on.

[`replies.json`](../tests/fixtures/residual-ber/replies.json) freezes all 12
reflector observations and 48 sender request/summary records from the default
build at capture time, including hashes of the binary, runner and vectors.
The historical gates case counted only two reverse samples. Only the frozen
fixture tests use that expectation. The [`oracle tests`](../scripts/tests/test_interop_ber.py)
replay them, alter the signed meaning, digests, echoes, padding and summaries,
and check how failures are recorded in the report. The HMAC primitive has an
RFC 4231 known-answer test. Requests are regenerated only when you pass
`--write-vectors`, and the live preflight rejects unexpected changes.

Reports contain the commands, process outcomes, stdout and stderr, UDP bytes
and endpoints, expected silences, platform and tool versions, UTC time and
hashes. The warmup socket stays open for the run but is kept separate from the
measurements. Reflectors bind a port chosen by the kernel and announce
readiness in their startup log. Every case is attempted, the report is
rewritten after each one, and any failure gives a nonzero exit. A report with
`completed=false` is incomplete evidence. The only keys are public fixture
values.

These tests run over software loopback with valid UDP checksums. They do not
prove that bit errors on a physical link are captured, or that PMTU discovery
works. Black-box captures against Teaparty showed BER layouts incompatible
with the successor profile, and no successor-profile exchange with another
maintained application has been shown yet.

### Paced Type 12 BER replies

The `successor-ber-type12-v2` profile tests both CLI roles on Linux loopback.
CI runs all six combinations of IPv4 or IPv6 with open, keyed-open or
authenticated packets. Each combination includes one reflector case and
two sender cases, for 18 cases per build. Each
`independent-wire-*` artifact includes `ber-type12.json`. To reproduce locally,
run

```sh
cargo build --locked
python3 scripts/interop_ber.py --type12 --binary target/debug/stamp-suite --report /tmp/ber-type12.json
```

#### CLI reflector

Four probes share one socket and SSID. The independent sender flips bits across a
pattern boundary and adds a separate error on each of the first three probes.
The last probe restores the default pattern and carries clean padding.
Sizes below count only the Extra Padding value.

| Pattern | Sent bytes | Requested bytes | Returned bytes per copy | Copies requested → received | Interval | Errors / longest run in bits |
|---|---:|---:|---:|---:|---:|---:|
| Default | 60 | 20 | 20 | 2 → 2 | 20 ms | 5 / 4 |
| `aa55cc330f` | 75 | 155 | 155 | 3 → 3 | 30 ms | 8 / 7 |
| `0123456789` | 65 | 11 | 10 | 3 → 1 | 20 ms | 3 / 2 |
| Default | 80 | 40 | 40 | 2 → 2 | 10 ms | 0 / 0 |

The third budget would split a pattern. Its single reply must carry C on
Type 12 and BER. The reflector excludes that request and the separate
readiness probe from the rates. The other three requests contribute 1,720
padding bits and 13 errors in total. The peer checks the forward counters,
repaired bytes, sequence numbers and applicable HMACs on all eight replies.

The report records Linux `SO_TIMESTAMPNS_NEW` receive times and gaps in
nanoseconds. Each copy must arrive in increasing time order and no earlier
than its [scheduled offset](conformance/draft-asymmetrical-pkts.md#burst-timing)
from the first copy, allowing 1 ms for loopback delivery variation. A late
copy can shorten the next gap. The test allows lateness up to the socket
timeout. Exact physical spacing requires [TX measurements](testing-hardware-timestamps.md#measuring-type-12-pacing).

#### CLI sender

The independent reflector checks four requests with 60 bytes of padding
each. It verifies the Type 12 length, count and interval as the sender ramps
up from one to three copies. After the first probe it returns 20 bytes of
padding for the default pattern or 115 bytes for the five-byte pattern.
The peer signs the crafted metadata in keyed modes and injects reverse
errors into the padding. These cases test accounting, with timing checked
separately in the CLI reflector cases.

| Probe | Requested copies | Independent reflector behavior | Expected sender result |
|---|---:|---|---|
| 1 | 1 | Return a clean forward result without padding | One forward sample and one reverse exclusion |
| 2 | 2 | Report 481 errors on 480 sent bits, repeat that reply verbatim, then report 180 errors | One forward exclusion followed by a valid sample, two reverse samples, one duplicate |
| 3 | 3 | Report six forward errors and set BER C on the middle copy | One forward sample, two reverse samples and one reverse exclusion |
| 4 | 3 | Withhold every reply | One unanswered probe and three unobserved copies, with no BER samples or exclusions |

The peer checks the final summary and interval sums. Six unique replies
yield three valid forward samples with 186 errors across 1,440 bits.
Four valid reverse samples contain 12 errors across 640 or 3,680 bits,
depending on the returned size. The longest error runs are 12 bits forward
and seven bits reverse. The final probe accounts for 25% probe loss.
Withholding replies simulates an unanswered probe. The sender cannot
locate the loss or measure errors in frames discarded before delivery.

### Automatic BER padding on a virtual link

The `successor-ber-mtu-v1` profile runs the CLI sender with
[`--ber-fill-mtu`](usage.md#automatic-ber-padding). It uses a fresh Linux
network namespace for the Python peer and a second one for the sender.
The two ends of the veth pair have an MTU of 1,500 bytes. For each address
family, one destination uses that link MTU. A more specific route to the
other destination has a configured MTU of 1,301 bytes. This tests a known
route limit without relying on path discovery or changing any host routes.

Build the binary first. On Linux with user namespaces enabled, `iproute2`
and `util-linux`, run

```sh
cargo build --locked
unshare -Urn --fork env STAMP_PARENT_NETNS="$(readlink /proc/self/ns/net)" \
  python3 -I scripts/interop_ber.py --mtu-netns \
  --binary target/debug/stamp-suite --report /tmp/ber-mtu.json
```

The 24 cases cover IPv4 and IPv6, both routes, open, keyed-open and
authenticated packets, and default four-byte and advertised five-byte
patterns. Each case sends three probes. The peer calculates the largest
whole number of repetitions from the IP budget, the STAMP layout and the
actual extension set. It compares each captured IP packet with the UDP
delivery, checks both lengths and endpoints, and verifies the pattern,
metadata and applicable HMACs. Each reply reports four forward errors
and carries one reverse error. Duplicate replies must leave the sample
counts, bit denominators and error totals unchanged.

The report includes the sender's kernel link and route records, the
expected budget for each case and each received probe's IP bytes and
observed lengths. The privileged conformance job archives
`ber-mtu-default.json` and `ber-mtu-all-features.json` in
`privileged-test-artifacts`. The two routes are stable during each run.
The [route MTU tests](testing-netns.md#reply-route-mtu-regression) cover
changes between probes. Neither test measures physical link errors.

## Protocol sources and complementary coverage

The encoder and checker are built from the frozen sources below, not from
layouts generated from the Rust code. Draft rows refer to the pinned revision.

| Source | Fields used by the independent profile |
| --- | --- |
| [RFC 8762 §§4.2–4.4](https://www.rfc-editor.org/rfc/rfc8762.html#section-4.2) | 44/112-byte bases, sequence/echo, timestamp Z bit, truncated base HMAC over the first 96 authenticated bytes |
| [RFC 8972 §§4.4–4.8](https://www.rfc-editor.org/rfc/rfc8972.html#section-4.4) | CoS, DM, Follow-Up and HMAC TLV; digest covers the reflected sequence followed by preceding TLVs |
| [RFC 9503 §§3–4](https://www.rfc-editor.org/rfc/rfc9503.html#section-3) | Destination Node Address (Type 9), Return Path (Type 10), SRv6 segment-list sub-TLV (Type 4), fallback flag |
| [RFC 10052 §§3, 4.3](https://www.rfc-editor.org/rfc/rfc10052.html#section-3) | Type 12 count, interval, minimum size and composition |

The wire suites below build their bytes by hand and use
[`common/wire_hmac.rs`](../tests/common/wire_hmac.rs), which calls `hmac` and
`sha2` directly. A test can still run the production receiver as the system
under test. [`common/wire_mode.rs`](../tests/common/wire_mode.rs) holds the
open, keyed and authenticated layouts, with offsets written out from the RFCs
rather than taken from the crate. Matrix loops create a
[`common/case.rs`](../tests/common/case.rs) guard, so a failed assertion
prints the combination it failed in.

| Combination | Reproducible coverage and limits |
| --- | --- |
| Key directory + fallback + queued rotation/revocation | `cargo test --locked --test keyset_fallback_test`; IPv4/IPv6, open/auth, per-SSID and default keys; wire signing and verification done outside the crate |
| Bursts + CoS + software/kernel Follow-Up | `cargo test --locked --all-features --test burst_transmission_test`; HMACs checked outside the crate, actual IP traffic class and interleaved ordinary packets |
| Sessions + cap + authentication/replay/rotation | `cargo test --locked --test session_auth_admission_test --test session_capacity_test`; the first uses the independent HMAC helper; checks that rejection happens before admission or refresh, and checks overload behavior |
| Required micro-session + absent/U/I TLV | `cargo test --locked --test required_micro_session_test`; real sender against a raw peer that signs on its own; [RFC 9534 §3.2](https://www.rfc-editor.org/rfc/rfc9534.html#section-3.2), logical identifiers only |
| Mixed clocks and advertised clock quality | `cargo test --locked --test mixed_clock_test`; a peer that encodes and signs on its own, with a set time offset and synchronization metadata |
| Source/SRH fallback failures | `cargo test --locked --lib receiver::transmit`; shared finalizer tests inject combined transport failures and verify the final signatures; the syscall source tests are Linux-specific |
| Scoped IPv6, real routing/MTU and SRH | `scoped_ipv6_test`, `route_mtu_test`, `netns_conformance`; separate ignored tiers, see [tests that need privileges](../tests/README.md#tests-that-need-privileges-or-namespaces) and the [namespace guide](testing-netns.md). Compare the SRH capture with the reported fallback. Neither a skip nor a fallback counts as successful SRH evidence. These suites still use some production packet and TLV helpers. |

Malformed-input properties, fuzzing, telemetry and session-identity tests cover
combinations that these fixtures do not.
