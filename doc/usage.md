# Usage

How to configure and run the sender and the reflector, and what they report.
For a quick start, see the [README](../README.md) or `stamp-suite -h`. For
every option and its default in your build, run `stamp-suite --help` or read
the [man page](../dist/man/stamp-suite.1).

## Configuration file

Use `--config <PATH>` to load settings from a TOML file. Settings you omit
from both the file and the command line use their built-in defaults.
Put deployment settings in the file: provisioned sessions, destination
policies, resource limits, and the metrics, SNMP and control settings. Use CLI
flags for per-run changes and diagnostics. `-h` lists the common flags and
`--help` lists all of them.

```bash
stamp-suite --config /etc/stamp/reflector.toml
```

### Precedence

A command-line value overrides the environment, the environment overrides the
file, and the file overrides the built-in default. The only option read from
the environment is `STAMP_HMAC_KEY`, which supplies the inline HMAC key when
`--hmac-key` is absent. You can configure only one key source, so a key in the
environment together with a key file or key directory in the TOML file fails
startup.
See [key sourcing and rotation](security.md#key-sourcing-and-rotation).

### Sender and reflector examples

The [example sender](../examples/sender.toml) and
[example reflector](../examples/reflector.toml) use loopback port 8620 and need
no privileged port. Start them in separate terminals:

```sh
stamp-suite --config examples/reflector.toml
stamp-suite --config examples/sender.toml
```

Change the sender's destination for another host, or override a file value:

```sh
stamp-suite --config examples/sender.toml --remote-addr 192.0.2.10 --count 100
```

Use `/usr/share/doc/stamp-suite/examples/` for DEB/RPM installations, or the
`examples/` directory in a binary archive. Copy a template before editing it.

### Reflector deployment settings

A reflector file for a deployment can use settings like these:

```toml
is_reflector = true
local_addr = "192.0.2.10"
local_port = 862

auth_mode = "O"              # "A" for authenticated, "O" for open
clock_source = "NTP"         # timestamp encoding: "NTP" or "PTP"
clock_sync_source = "local"  # declared system-clock discipline
hardware_clock_sync_source = "local" # declared NIC PHC discipline
tlv_mode = "echo"            # "echo" or "ignore"
stateful_reflector = true
session_timeout = 300

metrics = true
metrics_addr = "127.0.0.1:9090"

# The file names a key file; it cannot hold the key itself.
hmac_key_file = "/etc/stamp/hmac.key"
```

### Supported keys

A file key is the long option name in snake_case: `--remote-addr` becomes
`remote_addr`. Three keys differ from that rule: repeated `--reflector-session`
entries go in the `reflector_sessions` array, `-R` is `print_stats`, and
`--remote-addr` accepts a string or an array of strings. The parser rejects
unknown or misspelled keys. Common value types:

| Field | TOML type | Example |
|-------|-----------|---------|
| `remote_addr` | string or string array (IPv4 or IPv6) | `"192.0.2.10"`, `["192.0.2.10", "2001:db8::1"]` |
| `local_addr`, `dest_node_addr`, `return_address` | string (IPv4 or IPv6) | `"192.0.2.10"`, `"2001:db8::1"` |
| `send_delay` | integer (ms) or string with unit | `1000`, `"250us"`, `"1.5ms"` |
| `destination_pps` | integer, 0 to 4294967295 | `100` |
| [`imix`](#checking-imix-probe-sizes) | string | `"128,512,128"`, `"128:7,512:3"` or `"IMIX-bcgz"` |
| `imix_seed` | nonnegative TOML integer | `42` for weighted sizes |
| `imix_vlan_tags` | integer from 0 to 255 | `1` for one tag per Ethernet frame |
| `metrics_addr` | string (`addr:port`) | `"127.0.0.1:9090"` |
| `auth_mode` | enum | `"A"` or `"O"` |
| `clock_source` | enum | `"NTP"` or `"PTP"` (encoding only) |
| `clock_sync_source`, `hardware_clock_sync_source` | enum | `"local"`, `"ntp"`, `"ptp"`, `"ssu-bits"`, `"gps"`, `"glonass"`, `"loran-c"`, `"bds"`, `"galileo"` |
| `reflector_utc_offset` | signed integer | `37`. Default `0`. See [Remote clock offset](#remote-clock-offset). |
| `tlv_mode` | enum | `"echo"` or `"ignore"` |
| `output_format` | enum | `"text"`, `"json"`, or `"csv"` |
| `return_sr_mpls_labels` | integer array | `[100, 200, 300]` |
| `sr_mpls_route` | string array (Linux reflector) | `["192.0.2.10=77:100/200"]` |
| `return_srv6_sids` | string array (IPv6) | `["2001:db8::1", "2001:db8::2"]` |
| `hmac_key_file` | string (path) | `"/etc/stamp/hmac.key"` |

The file does not accept `hmac_key`, which keeps plaintext keys out of
configuration files, or `config`, which would be recursive. `verbose`,
`print_config_schema`, `check_capacity`, `check_imix` and `check_lag_members` are
command-line only as well.
`stamp-suite --print-config-schema` prints a JSON Schema of the file format for
editors and validators.

### Validation

Unknown keys, invalid TOML and wrong types fail startup with an error that
gives the line and column. Values from the file go through the same range and
combination checks as CLI values. On Unix, a config file that group or others
can write triggers a warning; see [file permissions](security.md#file-permissions).

## Sender

The sender is the default role. It sends test packets to one or more
reflectors, matches the replies and reports delay and loss statistics.

### Basic run

```bash
stamp-suite --remote-addr 192.0.2.10 --count 100 --send-delay 100ms --timeout 2
```

This sends 100 probes to UDP port 862 on 192.0.2.10, one every 100 ms, waits
up to 2 seconds for the last replies and prints a summary. The options that
control a run:

| Option | Unit | Default | Meaning |
|--------|------|---------|---------|
| `-d`, `--send-delay` | interval; a plain number is milliseconds, or use `us`, `ms`, `s` | `1000` (1 s) | Gap between probes. Resolution 1 µs, maximum one hour. |
| `--destination-pps` | packets/s per destination IP | `0` (disabled) | [Combined budget](#destination-packet-budget) for probes, retries and requested replies. |
| `-c`, `--count` | probes | `1000` | Scheduled probes to send; timer-driven Access Report retries are additional. `0` sends until `--duration` ends or the sender is interrupted. |
| `--duration` | seconds | none | Stop scheduled probes after this time, even if `--count` probes have not all been sent. Must be at least 1. |
| `-L`, `--timeout` | seconds (0 to 255) | `5` | How long to wait for a reply before the probe counts as lost. |
| `--max-pending-probes` | probes per target | `0` (unlimited) | Caps the unanswered probes kept per target. When a new successful send needs room, the oldest is counted as lost and added to `pending_evictions`. |

With the defaults a run sends 1000 probes at one per second, so it takes about
17 minutes. After the last probe the sender waits up to `--timeout` seconds for
outstanding replies, then prints the final report and exits 0.

The text report looks like this (some lines omitted):

```text
--- STAMP Statistics ---
Packets sent: 100
Packets received: 100
Packets lost: 0 (0.0%)
Quantiles: exact through 4096 samples per series; otherwise <0.78125% magnitude error
Replies: 100 unique, 0 additional, 0 late, 0 duplicates, 0 reordered, 0 unknown, 0 mismatched echoes
...
Min RTT: 0.252 ms
Max RTT: 0.375 ms
Avg RTT: 0.317 ms
Median RTT: 0.323 ms
P95 RTT: 0.375 ms
P99 RTT: 0.375 ms
Jitter: 0.050 ms
Std Dev: 0.043 ms
OWD clock declarations: 0 both synchronized, 100 unsynchronized, 0 invalid, 0 unknown; max advertised combined error 0.000 ms (not verified accuracy)
One-way delay (assumes synchronized clocks, n=100):
  Forward (sender→reflector): min 0.141 / avg 0.200 / med 0.213 / max 0.233 ms
  Reverse (reflector→sender): min 0.071 / avg 0.090 / med 0.087 / max 0.112 ms
```

RTT, loss and one-way delay (OWD) count the first accepted reply to each probe.
One-way delays are only meaningful when both clocks are synchronized; see
[Timestamps and clocks](#timestamps-and-clocks). The `Replies` line and the
other reply-copy lines are explained in
[measurement semantics](measurements.md).

Ctrl-C or SIGTERM stops sending at once. The sender then prints the statistics
collected so far and exits 0; probes still awaiting a reply count as lost.

### Sending IMIX probes

Use `--imix` to vary the UDP payload length per probe. For example, the
first command repeats three sizes four times. The second draws sizes with
relative weights of seven and three.

```bash
stamp-suite -r 192.0.2.1 --imix 128,512,256 --count 12
stamp-suite -r 192.0.2.1 --imix 128:7,512:3 --imix-seed 42 --count 100
```

Each target and micro-session starts its own sequence. To replay weighted
sizes, keep the same mix, seed, destination IP, scope and port, SSID and
sender member ID. Changing the source port or switching between periodic
and Poisson scheduling leaves the sequence of sizes unchanged. Padding
contents and send times can vary.

A successful send advances the mix once. This includes each Access Report
retransmission, which keeps the report bytes and uses the next probe size.
A refused or failed send leaves the same entry next. The existing destination
packet budget and Type 12 pacing still apply. Reflected copies consume no
additional entries.

Live IMIX requires a connected socket with a readable route MTU. The
sender supports this lookup on Linux and Windows, and for native IPv6
unicast on macOS without an interface binding. The kernel estimate may
differ from the end-to-end path MTU.

The sender checks all configured sizes before its first send, including all
requested header TLVs. It checks the current MTU before each probe. Code
`z` follows that MTU, including after a change. The sender rejects a size
that exceeds the protocol limit, including `z` on an IPv4 loopback route
with a 65,536-byte MTU. A fixed entry that no longer fits or a missing
MTU triggers the normal send retry policy. Eight consecutive failures
stop the run.

Read [IMIX probe sizes](measurements.md#imix-probe-sizes) for the requested
and transmitted size histograms, local failures and loss by UDP payload size.

### Checking IMIX probe sizes

Use `--check-imix <IP_MTU>` to check a sender configuration offline. Supply
the IP MTU in bytes, excluding link framing. The check uses that MTU for
every target. It reads no key files or bond inventories, opens no sockets
and sends no probes. Omit `--check-imix` to [send the mix](#sending-imix-probes).

```bash
stamp-suite --check-imix 1500 --imix 128,512,128
stamp-suite --check-imix 1500 --imix 128:7,512:3 --imix-seed 42
stamp-suite --check-imix 1500 --imix IMIX-bcgz --imix-vlan-tags 1 -r 192.0.2.1,2001:db8::1
```

Numeric sizes count the entire UDP payload, including STAMP and TLVs.
Lists retain order and duplicates. Weighted sizes require positive integer
weights and an explicit unsigned 64-bit seed. Zero is a valid seed.
An [Ethernet genome](architecture.md#imix-input-and-sizing) counts the header,
VLAN tags and FCS. Code `z` uses the supplied IP MTU. The tag count only
affects size calculations.

To check a saved distribution, run `stamp-suite --check-imix 1500 --config mix.toml`
with a file such as

```toml
remote_addr = ["192.0.2.1", "2001:db8::1"]
imix = "128:7,512:3"
imix_seed = 42
```

Override the file's seed or tag count individually, or supply `--imix` to
replace the entire distribution including its seed and tag count. IMIX
controls Extra Padding and conflicts with `--extra-padding`, `--ber` and
`--malformed`. Type 12 adds its control TLV to the probe. Its requested
reply length does not set the probe size.

The JSON `layouts` array groups targets with the same packet layout.
An Access Report adds a second layout for probes carrying the report.
Each step lists the requested size, UDP payload bytes, weight and padding
value bytes. A `null` padding size omits the TLV. Zero includes its four-byte
header. If any entry fails, the command exits nonzero and reports the
target and reason on stderr without printing a partial plan.

### Pending-probe retention

`--max-pending-probes N` caps how many unanswered probes the sender keeps for
each target. When a probe is sent successfully and the table is full, the
oldest unanswered probe is removed and counted as lost. The cap does not slow
sending: no scheduled probe is skipped, and the count, interval and Access
Report retry budget stay as configured.

A sequence number that is reused while its old probe is still pending also
removes the old probe, even with no cap. The old probe is counted as lost
instead of being overwritten.

The default, 0, means no cap. `--timeout 0` turns off timed expiry and
loss-driven session failure, so without a cap the pending table keeps growing
for as long as replies are lost. For example:

```sh
stamp-suite --remote-addr 192.0.2.10 --count 0 --duration 600 \
  --timeout 0 --max-pending-probes 4096 --report-interval 60 --output-format json
```

The `measurements` object in JSON and in the CSV `measurements` cell contains
`pending_limit`, `pending_probes` (probes still pending),
`pending_high_watermark` and the running total `pending_evictions`. Text
reports show these when a cap is set or a probe was removed because its
sequence number was reused. The first removal logs a warning that names the
target. With several targets each one has its own cap, so N allows up to
N × number-of-targets pending probes.

A removed probe means the sender stopped waiting for it, not that the network
lost it. It counts once toward packet loss and the observer counters. If its
reply arrives later while the probe is still in measurement history,
`late_replies` goes up, but the reply adds no RTT, OWD or BER sample and does
not undo the loss. Timed expiry works the same way. Evictions from measurement
history (`probes_evicted`) are counted separately. At shutdown only the probes
still pending are added to the loss, so earlier removals are not counted twice.
The final `pending_probes` value shows those unresolved probes even though the
run has finished. See [measurement semantics](measurements.md).

The cap limits the pending map and its ordered index, not the memory of the
whole process. With a nonzero timeout the failure monitor keeps its own
time-based window, which session-state notifications depend on. The collector,
history, reports and platform buffers have their own limits. See
[memory limits](statistics.md#report-output-and-pending-probes).

### Send schedule

`--send-schedule poisson` draws exponentially distributed gaps with
`--send-delay` as their mean (RFC 2330 §11.1.1). The default `periodic` uses
a fixed gap (RFC 3432).

Send times follow a fixed timeline, so the time spent building and sending a
probe does not stretch the gap. Tokio timers have 1 ms resolution, so the
sender busy-waits gaps shorter than 1 ms, and rates above 1000 probes per
second keep one CPU core busy. A gap of exactly 1 ms uses the timer. If the
sender falls more than 2 ms behind its timeline, it restarts the timeline
instead of sending a burst to catch up. At exactly 2 ms behind it stays on the
original timeline. [Type 12 pacing](#burst-replies-type-12) can extend
short gaps in either schedule, increasing the observed mean.

On Windows, active senders request 1 ms timer resolution and ask Windows to
honor it even when the process is hidden. When the last sender exits, also by
cancellation, the previous process timer policy is restored.

The first probe to an idle destination can go out immediately.
`--count` and `--duration` decide whether
another probe may start. A send that has already started can finish after the
duration ends. The duration also cuts short the wait after each probe. Once
no further probe may start, the sender goes straight to the reply drain,
which waits up to `--timeout` and ends as soon as every probe has its reply.

Access Report retries can go out between scheduled probes. A retry can
delay the next probe through Type 12 pacing or the destination budget.
It consumes no scheduled `--count` slot and draws no new Poisson gap.
If a scheduled probe is already due, it can carry the report itself.
The final reply drain and an unfinished Access Report exchange continue after
the count or duration limit, and packet statistics include every successful
send.

After a receive error other than ICMP during pacing, the sender stops reading
the socket until its next wait. Cancellation, reporting and Access Report
timers keep running, and the next scheduled probe keeps its deadline.

```bash
# 4000 probes per second for ten minutes, with a report every 10 s.
stamp-suite --remote-addr 192.0.2.10 --send-delay 250us --count 0 --duration 600 \
  --report-interval 10
```

`--report-interval SECONDS` prints an interim report at that interval
(default 0, disabled). Interim reports are cumulative; reporting never resets
the statistics.

### Destination packet budget

Set `--destination-pps N` to pace the combined number of probes and
requested replies per second to each reflector IP. The default is zero
(disabled). Micro-sessions and Linux bond members in one sender group
share the budget. IPv4 and its IPv4-mapped IPv6 address share one budget.
Separate processes and library calls pace independently.

Each successful probe, including an Access Report retry, reserves
`(1 + requested replies) / N` seconds before the next send to that IP.
At 100 packets/s, an ordinary exchange reserves 20 ms. A Type 12 request
for four copies reserves 50 ms. A zero-copy request or Return Path
control code 0 reserves 10 ms. Failed sends cost nothing. An early reply
or a missing copy leaves the reservation unchanged. The longest wait
among this reservation, the normal schedule and any Type 12 completion
estimate applies. A short Poisson draw can therefore take longer.

The first exchange needs no accumulated credit. One burst can exceed
the budget in a short measurement window. The sender controls when it
requests the next exchange. It cannot enforce the reflector's actual
packet rate, limit bytes or account for unexpected replies. Include
fallback replies and burst capacity in the
[deployment capacity check](#check-deployment-capacity).

### Several reflectors

Repeat `--remote-addr`, or separate addresses with commas, to measure several
reflectors from one process. Each address gets its own session, socket and
statistics. All sessions share the other options, including `--remote-port`.
Several addresses need local port 0 (the sender default) so that each session
gets its own port, and the same address cannot be listed twice. Targets can
mix IPv4 and IPv6; without `--local-addr` each session binds its target's
family (see [Local address](#local-address)). Every session is set up before
any probe is sent, and a startup error in one session stops the run.

Reports name their target: a `Target:` line in text, a `target` field in
JSON, and a leading `target` column in CSV. These labels appear only when the
sender has more than one target. Prometheus and SNMP counters add up all
sessions, and the SNMP configuration objects describe the first target.

```bash
stamp-suite --remote-addr 192.0.2.10,192.0.2.11 --remote-addr 2001:db8::20 \
  --count 0 --report-interval 60 --output-format json
```

### Output streams

`--output-format text|json|csv` selects the measurement output on stdout.

- JSON is newline-delimited. Interim reports have `"type":"interim"` and the
  final report has `"type":"summary"`.
- CSV prints one header, then one row per report. The last row is the final
  summary. Every column is always present and empty when it does not apply.
  The `ber`, `measurements` and `owd_clock_quality` cells hold CSV-quoted JSON.
  With several targets a leading `target` column shifts every position by one,
  so read columns by name and use a CSV parser.

Diagnostic logs go to stderr. `--log-format text|json` selects their format,
and `RUST_LOG` or `-v`/`-vv` sets their verbosity (a non-empty `RUST_LOG`
wins). Per-packet details from `-R` go to stdout with text output and to
stderr with JSON or CSV output. These details are plain text and stay visible
with `RUST_LOG=off`. Startup and validation errors can also be plain text,
even with `--log-format json`. Every other diagnostic is a log record: send and
receive errors, rejected replies, zero-SSID notices and the burst-pacing
advisory. Per-packet records are throttled to the 1st, 10th, 100th, ...
occurrence.

```bash
stamp-suite --remote-addr 192.0.2.10 --output-format json > measurements.jsonl 2> diagnostics.log
stamp-suite --remote-addr 192.0.2.10 --output-format csv --report-interval 10 > measurements.csv 2> diagnostics.log
```

Reports also carry [reply and directional measurements](measurements.md) under
`measurements`: individual burst copies, duplicates and reordering, Direct
Measurement counter windows, Follow-Up reverse delays and the session state.
JSON also exposes TLV HMAC outcomes and per-type U/M/I/C flag counts under
`measurements.tlv_validation`; see [extension validation diagnostics](measurements.md#extension-validation-diagnostics).
The `RTT`, `OWD` and probe-loss fields always describe the first reply to each
probe. The count of requested reply copies that never arrived includes copies
the reflector declined by policy, so do not read it as network loss.

RTT and OWD quantiles are exact up to 4096 samples per series and come from a
fixed-size histogram after that. See [statistics precision and retention](statistics.md).

For the reflector shutdown summary, see
[Capacity, drain and shutdown](#capacity-drain-and-shutdown). To print reports
from library code, see the [architecture](architecture.md).

### Session state

The sender logs session state changes (idle, active, failed) with the log
target `stamp_suite::session_state` and reports the current state in
`measurements.session_state`. The session is reported failed after
`--session-loss-threshold` consecutive probes (default 3, range 1 to 65535)
time out under `--timeout`. With `--timeout 0` the session is never reported
failed. See [session-state notifications](measurements.md#session-state-notifications).

### Micro-session ID validation

`--micro-session-id ID` adds a Micro-session ID TLV (RFC 9534) to every probe
and turns on ID validation. Every accepted measurement then needs exactly one
usable Micro-session ID TLV in the reply; a reply without TLVs cannot satisfy
it. A reply whose ID is missing, flagged U, M or I, malformed, duplicated,
wrong or unverifiable leaves the probe pending and produces no RTT or OWD
sample. With an HMAC key configured, the ID also needs a valid TLV HMAC. A
valid later reply can still satisfy the probe before its timeout.

IDs must be nonzero. On a sender, `--reflector-member-link-id` sets the
expected reflector ID and requires `--micro-session-id`. Without it, the
sender learns the reflector ID from the first accepted reply to a pending probe
and sends that ID on subsequent probes. It rejects later changes and ignores
unsolicited replies for learning.
Sessions without micro-session options accept replies that carry no
Micro-session ID TLV.

Configure the reflector with `--reflector-member-link-id` for a single ID
or a [Linux bond inventory](#reflecting-probes-on-a-linux-bond) for several
members. Without either option, the reflector answers every Micro-session ID TLV with Reflector ID 0 and logs a
warning. Zero identifies no member link
([RFC 9534 §3.2](https://www.rfc-editor.org/rfc/rfc9534.html#section-3.2)),
so the sender rejects those replies and logs
`reflector returned Reflector Micro-session ID 0`; every probe is then lost.
For example:

```bash
stamp-suite -i --reflector-member-link-id 9
stamp-suite -r 192.0.2.1 --micro-session-id 5
```

A reply whose Micro-session ID TLV has the U flag comes from a reflector that
does not support RFC 9534; the sender logs that cause too.

These numeric options leave member selection to the network. For explicit
sender egress and return member validation use [Linux bond steering](#steering-probes-on-a-linux-bond).
Physical NIC qualification remains open. See the [RFC 9534 scope and gaps](conformance/rfc9534.md).

### Sharing a UDP port pair

Rust callers can use `stamp_suite::sender::run_micro_sessions` to probe one
reflector with several numeric IDs on a single connected UDP socket. Set one
remote address and leave `micro_session_id` and `reflector_member_link_id`
unset on the common configuration. Supply a slice of
`stamp_suite::tlv::MicroSessionIdTlv` values. For example,
`[MicroSessionIdTlv::new(7, 0), MicroSessionIdTlv::new(8, 18)]` lets sender 7
learn its peer and requires sender 8 to receive reflector ID 18.

Each sender ID must be unique and nonzero. Each member has its own schedule,
count, pending limit, loss and duplicate tracking. Members share the
[Type 12 completion wait](#burst-replies-type-12) and any configured
[destination budget](#destination-packet-budget). Snapshots follow
the supplied order and use labels such as `192.0.2.1#7`. One reader timestamps
replies before dispatch. A member with 64 queued replies drops further
arrivals until it has capacity, so other members can keep receiving.
Kernel receive timestamps remain available with `hwtstamp`. Shared sessions
use userspace transmit timestamps because kernel transmit IDs are socket-wide.

This API measures numeric sessions. For inventory-based steering, use
`stamp_suite::sender::run_senders` with `lag_members` or the CLI below.

### Checking a Linux bond inventory

Run `stamp-suite --check-lag-members members.toml` on each endpoint in
the network namespace that owns its bond. The command checks the local
mapping, prints one line per member and exits. It opens no measurement
sockets. An error in any session gives a nonzero exit with no success rows.

This is a separate inventory file. The example uses two sessions that share
an IPv4 address and port pair.

```toml
bond = "bond0"

[[session]]
key = "7,192.0.2.1:49152,192.0.2.2:862"
members = [
  { id = 11, interface = "enp1s0" },
  { id = 42, interface = "enp2s0" },
]

[[session]]
key = "8,192.0.2.1:49152,192.0.2.2:862"
members = [{ id = 11, interface = "enp2s0" }]
```

- Write the key as `SSID,SENDER_IP:PORT,REFLECTOR_IP:PORT` on both hosts.
  Use concrete addresses of the same family, nonzero ports and brackets for
  IPv6. Omit the sender micro-session ID from the key.
- Assign IDs from 1 through 65535. Each ID and interface must occur once
  at most in a session. Different sessions can reuse them. The other host
  supplies its own bond name, member interfaces and local IDs.
- The check requires an operational Linux `balance-xor` bond with the
  `layer3+4` transmit hash and active members with carrier. It reads kernel
  state without changing the links or installing traffic control rules.

A successful check describes the current interfaces. It does not validate
address ownership, routing, physical cabling or steering rules. Interface
indexes can be reused. See [bond inventory and link changes](testing-netns.md#bond-inventory-and-link-changes).

### Steering probes on a Linux bond

Use `--lag-members members.toml` (TOML setting `lag_members`) on a Linux
sender in a controlled network namespace. The sender matches the local and
remote endpoints and SSID against the [inventory](#checking-a-linux-bond-inventory).
Specify one remote, concrete addresses and nonzero ports. Leave both numeric
ID options unset. If supplied, `--interface` must match the inventory bond.

Prepare the bond with the administrator of the measurement network. Reserve
two distinct nonzero marks per member, one for transmit and one for receive.
Keep all marks unique across the bond and separate from firewall, policy
routing and SR-MPLS marks. The example assumes dedicated test links with
no existing clsact rules. Run the `tc` commands with network administration
privileges. These rules redirect outgoing packets carrying marks 101 or
102 and **overwrite the mark on every incoming frame** on the two links.

```sh
tc qdisc add dev bond0 clsact
tc filter add dev bond0 egress protocol all pref 1 handle 101 fw action mirred egress redirect dev enp1s0
tc filter add dev bond0 egress protocol all pref 1 handle 102 fw action mirred egress redirect dev enp2s0
tc qdisc add dev enp1s0 clsact
tc qdisc add dev enp2s0 clsact
tc filter add dev enp1s0 ingress protocol all pref 1 matchall skip_hw action skbedit mark 201
tc filter add dev enp2s0 ingress protocol all pref 1 matchall skip_hw action skbedit mark 202
stamp-suite --lag-members members.toml --ssid 7 \
  --local-addr 192.0.2.1 --local-port 49152 \
  --remote-addr 192.0.2.2 --remote-port 862 --count 10 --output-format json
```

The example sends ten probes per member on one socket and reports IDs 11
and 42 in ascending order. Each starts with reflector ID zero and learns
independently. The sender binds to the bond and needs permission to set
per-message `SO_MARK`. It reads the marks from the kernel by interface index.
Use chain 0, priority 1 and protocol `all` for both directions. The bond
needs exact `fw` matches with one egress redirect per selected member.
Leave the bond ingress chain empty. Every member needs one software
`matchall skip_hw` ingress rule setting a full-width `skbedit` mark. This
includes links omitted from the inventory because those links can still
deliver replies to the socket. Missing, ambiguous or conflicting marks fail
startup. The sender never installs rules or retries a failed send without
its mark.

The kernel must support `SO_RCVMARK`. A reply needs exactly one local
receive mark matching the member assigned to its sender ID. Missing or
wrong marks leave the probe pending and the learned reflector ID unchanged.
For example, ID 11 requires receive mark 201 even if a reply on enp2s0
carries both expected IDs and a valid HMAC.

Keep rules stable during measurement. Detected bond membership changes,
filter changes on monitored interfaces or a lost netlink event stream stop
the group. Link outages use
the bounded send retry budget. Restart after changing rules or replacing
a member. A change can race the last check before transmission. Policy
routing and mark rewrites outside the checked chains remain the operator’s
responsibility. Ensure no other path can assign these receive marks.

[Scenario 11](testing-netns.md#sender-member-steering) checks egress on
two veth links. [Scenario 12](testing-netns.md#sender-member-ingress)
checks wrong-link replies. Physical NICs and dynamic aggregation remain
unqualified.

### Reflecting probes on a Linux bond

Use a dedicated Linux reflector with the nix backend (the default).
The pnet-only backend cannot supply the receive mark for each datagram.
On the reflector host, prepare the same [bond and traffic control rules](#steering-probes-on-a-linux-bond)
using its local interface names. Reserve the marks on that host and grant
the reflector permission to bind to the bond and set per-message `SO_MARK`.

For the sender example above, save this inventory as `reflector.toml`.
The session key has the same endpoint order on both hosts. The reflector
assigns its own IDs to its local interfaces.

```toml
bond = "bond0"

[[session]]
key = "7,192.0.2.1:49152,192.0.2.2:862"
members = [
  { id = 501, interface = "enp1s0" },
  { id = 502, interface = "enp2s0" },
]
```

```sh
stamp-suite -i --local-addr 192.0.2.2 --local-port 862 --lag-members reflector.toml
```

Use a concrete local address, a nonzero port and `--tlv-mode echo` (default).
Leave both numeric ID options unset. The reflector binds to the inventory
bond. If supplied, `--interface` must name that bond.

The socket accepts only micro-session probes. The UDP endpoints, SSID and
local receive mark identify the member. Each request must have exactly one
usable Micro-session ID TLV with a nonzero sender ID. The reflector ID must
be zero for learning or match the arrival member. The reflector drops
unknown sessions, ambiguous IDs and failed integrity checks before allocating
session state or updating replay history. Open mode permits unsigned probes.
For authenticated measurements configure `-A A` and matching HMAC keys on
both hosts.

Normal replies, Same Link replies and the U-flag fallback for unsupported
segment routing use the arrival member. The reflector suppresses replies
that would use an alternate address, SR-MPLS route or SRv6 path. No Reply
still suppresses transmission.

Every retry and delayed Type 12 copy rechecks the member. Loss of carrier
stops the affected burst. New probes can use that member after recovery.
A detected change to the steering rules or loss of monitor synchronization
stops the reflector on its next member check. Keep rules stable because a
change can race the final check before transmission. [Scenario 13](testing-netns.md#reflector-member-selection)
covers both endpoints on virtual bonds. Physical qualification remains open.

### TLV-driven sender features

**Probe identity.** The sender first matches the echoed sequence number and
the eight-byte sender timestamp of a reply against its pending and retained
probes. A reply whose echo is unknown, missing or mismatched cannot complete a
probe, trigger the SSID stop policy, acknowledge an Access Report or apply
congestion feedback. Reports count these replies separately in
`measurements.unknown_replies` and `measurements.mismatched_replies`. Kernel TX
timestamp corrections never change the original timestamp used for matching.
A reply may omit trailing fields, but it must contain the complete echo.
See [reply accounting and limits](measurements.md#probes-reply-copies-and-duplicates).

**SSID checks.** With a nonzero `--ssid`, the sender rejects a reply that
carries a different nonzero SSID. The reply is rejected before it can record
RTT or OWD, complete a pending probe, set the learned reflector micro-session
ID, acknowledge an Access Report or apply congestion feedback.
[RFC 8972 §3](https://www.rfc-editor.org/rfc/rfc8972.html#section-3) permits a
reply with a zero SSID, and `--on-zero-ssid continue|stop` (default
`continue`) decides what the sender does with one. With `continue`, later
nonzero replies are still checked. Without `--ssid`, or with `--ssid 0`, the
sender does not check SSIDs.

With `stop`, the sender stops waiting for pending probes at once, including
waits that ECN backoff has extended. It skips the reply drain and the Access
Report retries, and the unanswered probes are reported as lost. A reply with
an unknown sequence number or a mismatched echoed timestamp cannot trigger this
stop.

**TLV integrity.** Access Report acknowledgement and ECN congestion control
work the same with or without `-R`, and with any logging or output format. If
a TLV HMAC is present but unusable (no key, invalid flags or failed
verification), the sender ignores every reflected TLV control value. An Access
Report with an invalid length cannot stop its retry timer. A U flag makes the
sender skip that TLV, an M flag stops processing of the remaining TLVs, and an
I flag blocks all values. When the HMAC TLV is absent, the sender still accepts
the optional TLVs, so peers that do not send one keep working. Required
Micro-session IDs, BER, Direct Measurement and Follow-Up have stricter rules.

The sender finds returned TLVs from the received packet length, even when its
probe carried no extensions. It checks the length of every known outer TLV,
whether or not it requested that value. A malformed value it did not ask for
still stops processing of the TLVs after it, and the diagnostics count the M
errors the sender detected itself. Signature verification still covers the
original bytes received from the peer.

For a Location TLV the sender checks the port prefix and every nested header,
including declared sizes and the lengths of known types. A malformed child
makes the whole Location unusable and stops processing of later outer values.
The sender honors an M flag on a child even when the peer did not set M on the
outer TLV. An I flag on a nested value is ignored. The reflector validates the
whole Location before it answers any field, and it keeps the TLV's original
size. Signed echoes that failed integrity checks or are structurally malformed
keep their original nested value bytes.

Timestamp Information also needs complete optional child headers and values.
Unknown children that are complete are passed through without being
interpreted. Bad framing sets M on the outer TLV and stops processing of later
values. A valid Access Report that was processed is echoed with its ID and
Return Code and with the reserved fields zeroed. Valid Follow-Up replies have
their reserved bytes zeroed in both stateful and stateless mode. Invalid
Access IDs, and values that were skipped or failed integrity checks, follow
the usual copy rules. When processing is allowed, a malformed Follow-Up has
whatever sequence and timestamp fields it contains zeroed. A signed error reply
that was copied keeps its original values all the way to transmission.

With `-R`, the per-packet line shows TLV results in a fixed order: HMAC, Access
Report, CE, Micro-session ID, then U/M/I counts. Each result appears once even
when several TLVs support it. `HMAC:unverified` marks a present HMAC that could
not be verified, `HMAC:fail` a failed verification, and `no-hmac` an absent
HMAC.

**Access Report retries.** `--access-report-timeout` (default 3 seconds) and
`--access-report-retries` (default 4) control how the sender delivers an
Access Report. Retries continue after the main send loop ends, until the
reflector acknowledges the report or the retries run out. A silent peer can
therefore make a short run last longer, by the retry budget plus the reply
window after the final retry. The Access Report timer runs both while probes
are being paced and during the final reply wait. A retry can precede a
scheduled probe delayed by congestion backoff. It observes the same
[Type 12 pacing](#burst-replies-type-12) and
[destination budget](#destination-packet-budget) as a scheduled probe.
A single reply can release the Type 12 wait. The retry still has to wait
for any remaining packet budget delay.
An acknowledgement during the wait cancels the retry. The final
acknowledgement timeout stays unchanged when no retries remain.

Retries do not restart the initial reply-drain deadline; an unfinished
exchange continues after it. Once the report is acknowledged or the
retries run out, the sender keeps collecting replies until `--timeout` after
the last successful retry. This catches later burst copies without restarting
the window at the moment of acknowledgement or exhaustion. Collection ends
early when every requested reply has arrived. Shutdown and
`--on-zero-ssid stop` still end it at once.

The acknowledgement timer starts only after a successful UDP send. A failed or
short write does not use up a report retry or extend reply collection. It goes
through the sender's normal I/O retry and error handling, which has its own
limit. If the first report was never sent, no delivery exchange runs after the
loop.

An acknowledgement must contain exactly one usable Access Report with the
original Access ID and Return Code. Wrong values or duplicate reports leave the
retry timer running. Reserved bits and bytes are ignored. An echo with the U
flag set is not an acknowledgement either: it means the reflector did not
process the report. RFC 8972 §4.6 disarms the timer on a reply that "includes
the Access Report TLV", but §4 says to skip TLVs with U set, and the sender
follows §4. Against a reflector without Access Report support, the sender
therefore retransmits until the retry budget runs out. Such replies can
still give valid RTT and loss measurements from the base packet.

### CoS profiles

Set `--cos-profile` on both endpoints. The wire format has no version tag.
The sender needs `--cos` to include Type 4. The reflector handles it according
to its TLV mode. TOML accepts `cos_profile = "draft"` or `cos_profile = "rfc8972"`.

| Profile | Sender | Reflector |
|---|---|---|
| `draft` (default) | Requests DSCP1 and EC1. Uses RPE for reverse ECN comparisons. | Applies the [BPM -00](conformance/draft-stamp-cos-ecn.md#bpm-00-successor-changes) admission rules to requested and fallback markings. |
| `rfc8972` | Requests DSCP1. The probe IP header still uses `--ecn`. | Reports ingress DSCP and ECN, sets reply ECN to Not-ECT and ignores `--allowed-ecn`. Both peers zero all 16 reserved bits and ignore them on receipt. |

**Check your DSCP policy before selecting `rfc8972`.** Under
[RFC 8972 §4.4](https://www.rfc-editor.org/rfc/rfc8972.html#section-4.4),
`--allowed-dscp` and `--allowed-dscp-for` govern DSCP1 only. A refusal sets
RP=1 and copies the received DSCP, **even outside the configured set**.
For example, with `--allowed-dscp none` an incoming DSCP of 46 produces a
reply with DSCP 46. Keep `draft` if your network restricts fallback DSCP.

The RFC reflector suppresses processed CoS replies if the ingress traffic
class is missing or it cannot apply either the requested or fallback DSCP.
On Windows, the reflector requires qWAVE to confirm the selected DSCP.
Unrelated requests and opaque echoes keep their usual handling.

**ECN response.** `--cos` with `--ecn 1` or `--ecn 2` turns on AIMD pacing.
Backoff starts by multiplying the send interval by `--ecn-backoff-factor`, up to
`--ecn-max-delay` milliseconds. If the multiplication would round back to the
same interval, the sender adds 1 ns instead (the resolution of the duration
type), still without going past the cap. This keeps factors very close to 1
from stalling. It does not mean the wire timing is accurate to a nanosecond.

With **ECT(0)** (`--ecn 2`), either a CE mark or a reply timeout triggers
backoff. The first signal covers all probes already sent when the sender
processes it. Later timeouts and CE marks from those probes still count
in the statistics. Only a probe sent after that response can trigger
another backoff. For example, at a 100 ms base interval, a mark followed
by two timeouts from the same group raises the interval to 200 ms with
the default factor when there were no earlier timeouts.

With a nonzero timeout, ECT(0) also considers the fraction of recent
probes that timed out and the smoothed first-reply RTT. At each backoff
it takes the larger of the multiplied interval and
`smoothed RTT × sqrt(timeout fraction)`, then applies `--ecn-max-delay`.
For example, if one in four probes times out and smoothed RTT is 80 ms,
the measured interval is 40 ms. A 10 ms interval with the default factor
therefore grows to 40 ms. A 30 ms interval grows to 60 ms.

The sender uses up to 64 recent outcomes per session. A timely first
reply counts once, even when marked CE. Each expired first-reply deadline
counts once, including expirations grouped into a previous backoff.
Without a timely RTT sample or a recent timeout, only the configured
multiplier applies. The estimate affects backoff decisions. It does
not change the timeout or prevent later recovery.

Choose `--timeout` above the expected round-trip delay. An expected first
reply must arrive strictly before the deadline. A timeout can reflect delay,
filtering or a silent peer as well as network loss. Missing additional
Type 12 copies reset burst growth separately. Pending table evictions,
sequence reuse and stopping early do not trigger backoff. Timeout backoff
is disabled with `--timeout 0`, `--return-path-cc 0` or
`--reflected-control-count 0`.

Recovery subtracts `--ecn-recovery-step` milliseconds, down to
`--send-delay`. With ECT(0), only the first accepted reply to a pending
probe sent after the previous backoff or recovery can shorten the interval.
The reply must arrive before any configured timeout. A new signal at the
interval cap still blocks recovery from older probes.

With **ECT(1)** (`--ecn 1`), each distinct marked reply triggers backoff
and each usable clean reply allows recovery. This provides no L4S guarantee.
Use [ECT(1) feedback per probe](measurements.md#ect1-feedback-per-probe)
to check how many probes returned usable forward feedback. A burst can
repeat the same EC2 observation on several replies.

Both modes require exactly one usable non-CE CoS report and no observed
reverse CE for recovery. With a key configured, recovery requires a verified
TLV HMAC. Missing or ambiguous reports can still give valid RTT samples.

Backoff also pushes back the deadline of the next pending probe. With a
Poisson schedule it scales the gap that was already drawn. Each backoff is
computed from the original draw and the original interval, so a series of small
increases is not lost to rounding. Clean feedback does not shorten a wait that
is already running; recovery takes effect when the next gap is drawn.
`--duration` still caps the wait.

Forward feedback comes from the EC2 field of the CoS TLV. The sender also
reads the reply's IP ECN bits on Linux, macOS, FreeBSD and Windows. Linux
uses IPv4 marking and receive options for IPv4-mapped IPv6 destinations.

On Windows, `--cos` uses [Winsock ECN](https://learn.microsoft.com/en-us/windows/win32/winsock/winsock-ecn)
to mark each probe with Not-ECT, ECT(1) or ECT(0). Winsock prohibits sending
CE, so `--ecn 3` leaves probe ECN to the system. The draft profile still
requests CE in the reply.

If the provider explicitly rejects the marking option before any successful
send, the sender logs a warning and retries with system ECN policy for the
rest of that run. After the first marked send, a marking failure follows
normal send-error handling to keep the forward comparison consistent.
Reverse ECN setup is independent. A receive setup failure leaves forward
feedback available.

**Windows probe DSCP.** In both profiles, `--cos --dscp 46` requests DSCP 46
on the connected sender socket as well as in DSCP1. For a nonzero DSCP,
the sender creates a [non-adaptive qWAVE flow](https://learn.microsoft.com/en-us/windows/win32/api/qos2/nf-qos2-qosaddsockettoflow).
[Setting a specific DSCP](https://learn.microsoft.com/en-us/windows/win32/api/qos2/nf-qos2-qossetflow)
requires membership in Administrators or Network Configuration Operators.
Micro-sessions sharing the socket also share that flow.

If qWAVE is missing, denies the request or returns a different marking, the
sender logs a warning, releases the flow and continues under system policy.
The default DSCP 0 leaves system policy in place without opening a flow.
DSCP1 and per-probe ECN remain independent. Check
[`configured_egress_dscp`](measurements.md#ecn-observations) and capture
traffic at the peer to verify the marking on the wire.

**Windows reply DSCP.** The reflector needs the same qWAVE permissions.
It checks each reply destination and verifies the selected DSCP, including
DSCP 0, before signing. If that fails, it tries the ingress DSCP when the
profile and policy allow it. Only unrestricted draft replies can proceed
with system DSCP and RPD=01. Other unverified CoS replies count as
`cos_policy` drops. If Windows cannot remove a previous flow, the reflector
drops the affected datagram as `send_failed`, even for ordinary traffic.
See the [Windows lab checks](releasing.md#windows-runtime-gate).

**Burst pacing.** CE resets an active [Type 12 burst](#burst-replies-type-12)
to one unpadded reply. When complete feedback permits multiple copies again,
the sender scales the requested gap by the current backoff factor, including
on Access Report retries. While backed off, a zero burst interval is raised to 1 ms and
then scaled by the same factor. Control-only requests keep their required zero
interval. With `--send-delay 0`, the 1 ms burst floor stays in force at a 1 ms
ECN cap and during partial recovery below 1 ms. It goes away only when the
probe interval is back to zero.

Reports show CE observations, backoffs, and the current and peak intervals.

### ECN deployment and interpretation

With `--cos`, text, JSON and CSV reports include
[ECN observation counters](measurements.md#ecn-observations). They keep the
CoS TLV values apart from the reply's IP header values, and they say when a
reverse comparison is unknown.
[Directional diagnostics](measurements.md#directional-ecn-diagnostics) tell
bleaching, ECT-to-CE marking and other remarking apart, and explain unknown
comparisons without blaming a particular hop.

For reverse ECN comparisons, select `draft` and check that both peers
implement the extended CoS TLV. Capture a short exchange for each address
family and codepoint. Check DSCP, ECN and the RPE bits on the wire.

- RPE=11: EC1 was applied.
- RPE=10: the Not-ECT fallback was used.
- RPE=01: neither EC1 nor Not-ECT could be applied.
- RPE=00: possibly a legacy peer.

In draft mode Windows reflectors apply ECN independently of DSCP.
A CE request or a value refused by `--allowed-ecn` gets Not-ECT and
RPE=10. If Winsock cannot apply even Not-ECT, the reflector uses the
system ECN default and RPE=01. It still verifies the DSCP separately.

The C flag is separate from this capability report. On macOS the marking
read back from the socket option still has to be checked on the wire.
Draw conclusions only about observed capabilities. RPE=00 can indicate a
legacy peer, but it does not prove one. A bleaching count does not say
where the marking was lost.

Write down your `--allowed-dscp`, destination override and `--allowed-ecn`
policies, and agree on them with the other network domains involved. Capture
EC2, RPE and the reply's IP ECN together, next to the CE counters. To look for
forward bleaching, compare the ECN you sent with EC2. For the reverse path,
compare EC1, RPE and C with the reply's ECN. Rule out policy rejection and
platform limits before you blame network remarking. Make sure the markings
survive before you compare delay or loss between codepoints. Traceroute-style
diagnostics and on-path telemetry need separate tools and cooperating nodes.
A CoS TLV alone cannot find the device that changed a marking.

Congestion response stays on for CoS ECT0 and ECT1, and also scales later Type
12 intervals. The interval controller backs off, but it has not been shown to
meet every requirement of RFC 3168 and RFC 9330, in particular L4S scalable
control for ECT(1); see
[response limits](conformance/draft-stamp-cos-ecn.md#response-limits). The
draft (§3.4) allows a fixed traffic pattern despite CE only in a controlled
environment agreed with the operators of every network under test.
stamp-suite has no option to turn its response off. Limit runs with
`--duration` or `--count`, choose a conservative `--send-delay`, and cap
reflected traffic on the reflector with `--reflected-control-max-count`,
`--reflected-control-max-rate`, `--reflected-control-max-volume` and
`--reflected-control-max-duration-ms`. Keep tests away from traffic outside
the agreed scope, and include Access Report retries in your time budget.

See [ECN security](security.md#ecn-measurement-integrity) for TLV protection
and destination-port choices.

## Reflector

Run a reflector with `-i` (`--is-reflector`). It listens on UDP port 862 by
default and answers every admitted test packet.

```bash
stamp-suite -i --local-addr 192.0.2.10
```

By default the reflector is stateless: it echoes the sender's sequence number.
`--stateful-reflector` keeps a separate sequence counter for each session, so
the sender can detect loss on the reverse path. `--tlv-mode echo` (default)
processes the TLVs it supports and flags the rest; `--tlv-mode ignore` copies
everything after the base packet unprocessed. By default a short packet is
zero-filled for TWAMP-Light interoperability; `--strict-packets` drops it
instead (RFC 8762 §4.6).

### Base-field validation

`--validate-base-fields` (TOML `validate_base_fields = true`) makes a
reflector check the base packet more strictly. It drops a packet unless the
base is complete (44 bytes in open mode, 112 in authenticated mode), even
without `--strict-packets`. It also drops a packet whose Error Estimate
multiplier is zero or whose PTP nanoseconds value is outside 0–999,999,999.
The Z bit of the incoming Error Estimate decides which timestamp format is
checked, so a PTP sender can use an NTP reflector and the other way round. The
checks run after base authentication, if it is configured, and before the
reflector allocates a session, refreshes its activity, counts the packet as
received or classifies it for replay. Rejected datagrams still count in the
aggregate receive and drop counters.

```bash
stamp-suite --is-reflector --local-addr 192.0.2.10 --validate-base-fields
```

Every NTP value passes, including zero and values after the era wrap. The
option does not check how fresh a timestamp is or whether the clocks are
synchronized. Received MBZ fields are ignored. Sequence gaps, reordering and
serial wrap go through the normal replay policy; `--drop-replayed` is a
separate option. A packet with a valid base still gets the normal TLV M and I
responses when its extensions fail validation. The option works with both
address families and both backends, whatever the UDP checksum handling. It
does not turn on zero-checksum sending, and on its own it does not provide the
complete [zero-checksum BER admission profile](ber-migration.md#zero-checksum-ingress-boundary).
Base-field validation is off by default.

### Timestamp skew limit

`--max-timestamp-skew-ms 500` (TOML `max_timestamp_skew_ms = 500`) makes
the reflector drop requests whose transmit timestamp (T1) is more than
500 ms before or after its receive timestamp (T2). Equality passes. The
limit is optional and accepts 1 through 4,294,967,295 milliseconds. It
enables [base-field validation](#base-field-validation) and applies to
every request on the listener, including packets with a UDP checksum.

```bash
stamp-suite --is-reflector --local-addr 192.0.2.10 \
  --max-timestamp-skew-ms 500 --validate-tlv-framing --drop-replayed
```

Choose a limit that covers one-way delay and clock error. Both endpoints
must use a common UTC timescale. The reflector reads the sender's format
from Z, uses its own format for T2 and compares the nearest timestamps
across the 32-bit seconds wrap. It uses the same T2 as the reply, including
the kernel timestamp when available. It does not infer a clock offset or
require a synchronization flag.

The check runs before session updates. Each probe is compared with its
own arrival time, so reordering alone cannot cause a rejection. A replay
within the permitted window can still pass this check. Configure replay
and session admission separately.

### TLV framing admission

`--validate-tlv-framing` (TOML `validate_tlv_framing = true`) makes a
reflector drop packets with incomplete TLV headers or values before it
allocates or updates a session. That covers trailing fragments of one to three
bytes, and incomplete children inside Location, Timestamp Information, Return
Path, Reflected Control and Residual BER TLVs. Unknown layouts and child values
are not interpreted. The scan does a limited amount of work and allocates no
memory.

The option is off by default. It applies to both address families and both
backends, also with `--tlv-mode ignore`, and whatever the UDP checksum or the
received TLV flags. A rejected packet counts in the aggregate receive and drop
counters, but it does not touch session activity, session counters, replay
history or queued replies. Without the option, a malformed TLV is echoed back
with flags set. With it, an incomplete frame is dropped instead. TLVs that are
fully framed but semantically wrong, and failed TLV HMACs, still get the
normal M or I replies, and a complete Type 12 request still gets its
ordering-error response.

The option does not check base fields, timestamp freshness, what a TLV means
or whether it is intact. Combine it with `--validate-base-fields`, provisioning
and authentication as needed. On its own it does not provide the complete
[zero-checksum BER admission profile](ber-migration.md#zero-checksum-ingress-boundary).

### Strict TLV admission

Use `--strict-tlv-admission` (TOML `strict_tlv_admission = true`) on a
reflector that should silently drop invalid requests before allocating
or updating a session. The default is off. This setting applies to every
request on the listener, regardless of the UDP checksum. It includes
[TLV framing admission](#tlv-framing-admission).

The reflector rejects unparsed tails, malformed known TLVs, invalid
micro-session identifiers, invalid Type 12 address filters and filters
that fail to match local addresses. It verifies supplied TLV HMACs
against the original bytes. An unverifiable, misplaced or duplicate tag
causes a drop. Authenticated requests with extensions need a tag signed
by the key that verified the base, except for padding alone. Open mode
still accepts unsigned requests. Unknown TLV values remain opaque.

A Residual BER request needs one BER TLV and one nonempty Extra Padding
TLV containing a whole number of patterns. Duplicate or short pattern
sub-TLVs cause a drop. Bit errors in the padding remain measurable.
In echo mode the reflector repairs the padding and reports the original
errors once. In ignore mode admitted extension bytes pass through unchanged.

Rejected requests count in aggregate receive and drop counters. They
produce no M or I reply and cannot affect session activity, replay
history or BER samples. Valid Type 12 requests still follow the normal
ordering rules. Configure base validation, timestamp skew, provisioning
and replay policy separately. See the [BER ingress limits](ber-migration.md#zero-checksum-ingress-boundary).

### Session provisioning

[RFC 8972 §3](https://www.rfc-editor.org/rfc/rfc8972.html#section-3) requires
provisioned session identification and dropping unmatched packets. Turn this
on with `--session-admission provisioned`. The default, `permissive`, learns
sessions from incoming traffic and does not enforce those requirements. The
admission policy works with or without `--stateful-reflector`, which only
controls sequence numbering.

```toml
is_reflector = true
local_addr = "192.0.2.20"
local_port = 862
session_admission = "provisioned"
reflector_sessions = [
  "42,192.0.2.10:4862,192.0.2.20:862",
  "43,192.0.2.10:4862,192.0.2.20:862,7",
]
```

Each entry is `SSID,SOURCE_IP:PORT,DESTINATION_IP:PORT[,SENDER_MICRO_ID]`.
On the command line, repeat `--reflector-session`. IPv6 endpoints use brackets,
for example `42,[2001:db8::10]:4862,[2001:db8::20]:862,7`. All fields must
match exactly. Addresses must be concrete and ports nonzero. A reflector bound
to a wildcard address can accept provisioned concrete destinations of the same
address family and port. SSID 0 provisions a session without an SSID. An entry
without a micro ID matches only packets that carry no Micro-session ID TLV; it
is not a wildcard. The reflector obtains its own ID from
`--reflector-member-link-id` or the [bond inventory](#reflecting-probes-on-a-linux-bond).

For a session with its own [BER pattern](#residual-bit-error-rate), append
`,ber=HEX` after the destination or the optional micro ID. For example,
`43,192.0.2.10:4862,192.0.2.20:862,7,ber=0123456789` uses a five-byte
pattern for micro ID 7. Two entries with the same identity and different
patterns are duplicates and fail validation.

An empty provisioned list denies all traffic. Startup fails on invalid or
duplicate entries, entries that do not fit the bind address, and entries given
in permissive mode. Per-SSID HMAC keys play no part in admission: installing a
key does not provision an endpoint. Session timeout and control-plane expiry
remove runtime counters and replay state, not admission rules. Changing the
provisioned sessions requires a configuration change and a restart.

In both admission modes, a session is identified by source endpoint,
destination endpoint, SSID and sender micro-session ID. Each session has its
own sequence numbers, counters, replay window and Follow-Up state. A packet
with duplicate Micro-session ID TLVs is dropped as ambiguous. A malformed TLV
contributes no micro-session ID, and the packet still gets the normal M-flag
echo if the rest of its identity is admitted. The shutdown summary and the
control API list these sessions separately. SNMP lists them by its internal
session index and source address.

A packet rejected at the base-packet level does not create a session, extend
its idle timeout, increment its receive count, consume a stateful sequence
number, or change replay and Follow-Up state. This covers bad base HMACs,
unknown or revoked per-SSID keys, and short packets rejected by
`--strict-packets`, plus failures of `--validate-base-fields`,
`--max-timestamp-skew-ms`, `--validate-tlv-framing` or
`--strict-tlv-admission` when enabled. Such packets still count in the
aggregate receive and drop counters. With default TLV admission a valid
base packet with a failed TLV HMAC gets the RFC 8972 I-flag reply.

### Capacity, drain and shutdown

**Session cap.** `--max-sessions` limits the number of runtime sessions
(default 65536; `0` means unlimited). At the cap, packets for a new session get
no reply in either sequencing mode. The rejected packet creates no session,
consumes no session ID or sequence number, and counts as dropped. Existing
sessions continue normally. Lowering the cap at runtime never evicts them.

Provisioning controls which sessions may be admitted; it does not reserve
capacity or bypass the cap, so size the cap for the expected number of
concurrent sessions. Idle cleanup, manual expiry or a higher cap frees room.
`--session-timeout SECONDS` (default 300) sets the idle cleanup time, and
`--session-timeout 0` turns idle cleanup off.

When a session expires, by manual expiry or idle cleanup, a send already in
progress finishes and the session's other queued replies are discarded. The
next admitted packet for the same identity starts a new session with sequence
zero and fresh measurement and replay state; its provisioning entry still
applies. Outgoing burst copies do not refresh the idle timeout. Restarting the
sender alone does not reset a reflector session that is still active.

**Reply queue.** `--reflector-queue-capacity` (default 1024, must be positive)
limits the number of requests in progress, from packet processing to the last
burst copy. Each request holds one slot until every copy is sent or the
request is discarded; `--reflected-control-max-duration-ms` bounds how long a
burst can take. When the queue is full, new requests are dropped before
authentication or any session change; accepted work keeps its slots. The limit
counts requests, not bytes.

**Drain.** The control API's drain switch (`POST /v1/drain`) rejects new
sessions, even with an unlimited cap. Existing sessions and their queued
replies continue, subject to the queue limit. Turning drain off restores
admission subject to provisioning and capacity. Once the API acknowledges a
drain or cap change, every new session uses the new policy.

**Shutdown.** Ctrl-C, SIGTERM (on Unix) and `POST /v1/shutdown` stop the
reflector. It stops reading packets at once.
`--reflector-shutdown-grace-ms` (0 to 60000, default 0) lets queued replies
finish for up to that long; 0 cancels them immediately. The reflector exits as
soon as the queue is empty, and repeated shutdown requests do not extend the
deadline. Scheduling and an in-progress send can add a little latency. To
finish accepted work and exit, use shutdown with a grace period; drain alone
does not stop the process.

```toml
reflector_queue_capacity = 1024
reflector_shutdown_grace_ms = 500
```

The shutdown summary goes to stdout in the `--output-format` format: text, one
JSON object, or one CSV header and row. It includes `reply_queue_rejected`
(requests refused because the queue was full) and `queued_replies_cancelled`
(requests whose remaining copies were discarded at shutdown or on a failed
handoff). In CSV these are the last two columns, after `uptime_seconds`. Each
queue rejection, and each cancelled request regardless of how many copies it
still had, adds one to the total dropped packets. Startup notices go to
stderr.

**Key reload.** On Unix, SIGHUP rereads `--hmac-key-file` for either role
or `--hmac-key-dir` for the reflector. A successful reflector reload replaces
the entire keyset, including control API changes. Set the reflector's
`--hmac-key-overlap-secs` (`hmac_key_overlap_secs` in TOML) to accept the
previous key for that many seconds after a change. Zero, the default,
replaces immediately. Senders change keys between probes and retain the
original key for replies in flight. Failed reloads leave current keys in
use. Provisioned sessions still need a restart. See [Rotation](security.md#rotation).

```bash
sudo systemctl kill --signal=SIGHUP stamp-suite.service
```

### Rate limits

`--max-pps N` limits reflected packets per second for each source IP address
(default 0, unlimited). Each Type-12 burst copy counts as one packet.
`--reflector-rate-burst` sets the token-bucket size in packets; 0 uses the
`--max-pps` value.

Size these limits for all concurrent sessions. Check the planned traffic
before deployment. When a sender reports loss, compare it with the
reflector's rate-limiting counters.

### Check deployment capacity

Run the offline check with a separate [deployment inventory](../examples/capacity.toml).

```bash
stamp-suite --check-capacity examples/capacity.toml
```

This command reads TOML, prints one JSON report and exits without opening
a measurement socket. Use it separately from `--config`. It does not discover
other processes, measure a link or change a running limiter.

In the example, two processes share source IP `192.0.2.10`. The first
runs two sessions at 100 probes/s with up to three replies per probe.
The second sends 50 probes/s with one reply each. The reflector needs
250 arriving packets/s and 33,600 bytes/s. Its per-source limiter needs
650 tokens/s. If each session bursts two probes, six probes can arrive
together and consume 14 tokens. The example fits exactly. Lower
`reflector_rate_burst` to 13 to see the failing source and its required
bucket size.

#### Inventory fields

- Set `complete = true` at the top only after accounting for every
  concurrent flow and all receiving budgets. Leave it false while inputs
  are provisional.
- For each receive budget, add a `[receivers.NAME]` table with
  `packets_per_second`, `bytes_per_second`, `burst_packets` and
  `burst_bytes`. These are available capacities after reserving room for
  other traffic. Zero means no capacity. Use a single name for all flows
  sharing a budget. A name can receive both probes and replies.
- On a reflector table also supply the deployed `max_pps` explicitly.
  Zero disables only the per-source check. An omitted or zero
  `reflector_rate_burst` uses `max_pps` when limiting is enabled. Each
  reflector name represents one limiter. Split shared hardware capacity
  between independent limiters before checking.
- Add a `[[flow]]` for each group of identical sessions. Give the
  `sender` and `reflector` receiver names, the `source_ip` seen by the
  reflector, and the number of concurrent `sessions`. Use the actual reply
  receiver's name for `sender` if replies go to an alternate address.
  IPv4 and its IPv4-mapped representation share one source budget.
- Give positive integer bounds per session in `probes_per_second` and
  `burst_probes`. For any window of `t` seconds, a session should send at
  most `burst_probes + probes_per_second × t` probes. Allow for timer
  catch-up, retries, overlapping replies and arrival jitter. Round fractional
  rates up. An average Poisson interval or a zero send
  delay alone gives no safe peak bound. If a bound is unknown, leave the
  inventory incomplete and omit the unbounded flow from the calculation.
- Supply `request_bytes` and `reply_bytes` per packet, including IP, UDP,
  STAMP, extensions, padding and any encapsulation the budget counts.
  Use the largest applicable sizes. Set `replies_per_probe` to the maximum
  possible copies, including fallback replies. Use zero only for guaranteed
  suppression and then omit `reply_bytes` or set it to zero.

The checker sums all rows and assumes their bursts can coincide. A probe
costs one admission token even with no reply. Each reply after the first
costs one more. Reverse rates and bursts include every copy. The report
shows each receiver's demand, capacity and source token totals.

| Exit | Result | Meaning |
|---|---|---|
| 0 | `fits` | All declared bounds fit and the inventory is marked complete. |
| 1 | `exceeded` | At least one limit fails. Check `exceeded` and any remaining `incomplete` entries. |
| 2 | Input error | The file is unreadable, malformed or contains an invalid flow or overflowing total. See stderr. |
| 3 | `incomplete` | No known excess, but flows, confirmation or limits are missing, or sources may share the limiter's overflow bucket. |

A successful report applies only to the supplied bounds. Recheck after
changes to traffic, routes, live rate limits or available capacity.

### Burst replies (Type 12)

A Reflected Test Packet Control TLV (Type 12,
[RFC 10052 §3](https://www.rfc-editor.org/rfc/rfc10052.html#section-3)) asks
the reflector for several reply copies. Type-12 reflection is off by default:
`--reflected-control-max-count 0` treats the TLV as unsupported and answers
with one U-flagged reply. The Address Group filters below are still checked
first, so a request whose filter does not match is dropped without a reply,
even with Type 12 disabled. Set a positive cap (for example 16) to turn it on,
and pair it with `--max-pps` to limit amplification. Requests above
`--reflected-control-max-count`, `--reflected-control-max-rate`,
`--reflected-control-max-volume` or `--reflected-control-max-duration-ms`, or
below `--reflected-control-min-interval-ns`, get one reply with the C flag set.

`--reflected-control-max-duration-ms` (default 1000) caps (count - 1) ×
interval, the time from the first copy to the last. A burst holds one reply
queue slot for that long, so without the cap a few hundred requests with long
intervals could fill the queue for minutes. A burst of exactly the limit is
admitted.

The reflector checks rate and volume against the calculated payload before
applying size limits. A multi-copy request with zero spacing exceeds every
finite byte rate, even with the interval floor disabled. A 500-byte reply
every 99,999,999 ns also exceeds a 5,000 B/s ceiling. A rate or volume exactly
equal to its ceiling is admitted.
Each well-formed Address Group filter must match a local address; any mismatch
suppresses the reply even if a later filter matches. Local MAC addresses are
six bytes, so an L2 group with a two- or eight-byte mask (Sub-TLV Length 4 or
16) never matches and always drops the request.

To protect Type 12 with authentication, configure a key source,
`--auth-mode A` and `--verify-tlv-hmac` on the reflector before you enable it.
A packet whose base fails the integrity check is dropped. If extension
integrity is missing or fails, the burst is not sent. In open mode the HMAC
stays optional even with `--verify-tlv-hmac`, so a key plus that switch does
not force senders to sign their requests.

On the sender, `--reflected-control-count` sets the maximum copies per
probe. The default 1 omits Type 12 unless IPv6 extension header control
is enabled. An explicit 0 asks for no replies and creates no pending
measurements. The reflector must enable Type 12 to honor that request.

For a maximum above 1, each target starts with one reply, length 0 and
interval 0. Each complete set of distinct, valid replies echoing the
control request allows one more copy, up to the configured maximum.
The requested length and interval apply from two copies onward. ECN
backoff can lengthen the interval. For example, with `--count 4` and
`--reflected-control-count 3`, timely clean feedback yields requests for
1, 2, 3 and 3 replies. A one-probe run requests only one reply.

Missing copies at the reply timeout, C on Type 12, CE in either direction
or unusable control feedback return the sender to one unpadded reply.
A fresh valid exchange allows growth again. Access Report retries use
the same rules.

After sending a Type 12 request for one copy, the sender waits for a
matching reply before the next probe or Access Report retry. This applies
to warm-up, recovery and `--request-reply-ext-hdr`. A silent peer holds
the sender for at most `--timeout` seconds. With `--timeout 0`, a
three-second pacing limit applies without expiring the probe. If the
request carried an Access Report, its own timer can end the wait sooner.
Ordinary probes without Type 12 and zero-copy requests have no such wait.

After a successful multi-copy request, the minimum wait before the next
probe or Access Report retry is the first-reply RTT plus
`(requested copies - 1) × requested interval`. The sender uses the
latest validated first reply and includes any ECN scaling in the interval.
Zero spacing still leaves the RTT.

For example, three copies spaced 10 ms apart with a 15 ms first-reply
RTT give a minimum wait of 35 ms. If the first copy arrives after 25 ms,
the wait grows to 45 ms. Earlier replies cannot shorten the wait. A longer
scheduled gap still applies to the next measurement. The final probe goes
straight to reply collection.

Within one sender group, all sessions targeting the same IP wait for
the preceding Type 12 request to finish as estimated above. This includes
Access Report retries, numeric micro-sessions and Linux bond members.
For example, if one member expects another 35 ms of replies, a second
member already due to send must wait at least 35 ms. The queue serves
ready senders in order. A short `--duration` can expire before every
member sends. Separate CLI invocations and separate library calls do
not coordinate their sends.

Every copy gets its own T3 and, in stateful mode, a sequence number assigned in
transmission order. T2 and the echoed sender fields identify the original
request. Direct Measurement and Follow-Up fields describe the session at the
time each copy is sent, and the counters advance after each successful send.
Requests that arrive during a burst do not change its CoS, source address or
return path. All copies are signed with the key selected when the request was
accepted. Rate limiting or a send failure can end a burst early.

The reflector schedules copies against absolute deadlines starting at the
first successful dispatch. A small delay can shorten the next gap within
the configured interval and byte-rate limits. After a whole interval of
lateness the reflector restarts the schedule from that dispatch. Copy
timing remains best effort. See [measuring Type 12 pacing](testing-hardware-timestamps.md#measuring-type-12-pacing)
for TX gap distributions and missing timestamp reports.

#### Planning Type 12 traffic

Use the [destination packet budget](#destination-packet-budget) to pace
requests. Also check capacity in each direction across all sessions to
each host.
For example, one probe every 100 ms requesting up to four 1,000-byte
STAMP payloads at 10 ms intervals can produce 40,000 payload bytes/s
on average once the burst reaches four copies. The nominal rate between
copies is 100,000 payload bytes/s. The first and last copies are 30 ms
apart. Include headers and retries in the
[deployment capacity check](#check-deployment-capacity).

Use periodic spacing with room for the round trip, the longest burst
after backoff and timing variation. Set `--timeout` long enough to see
the last reply. The startup warning compares configured values, while
the runtime minimum uses each request and the session's observed RTT.
This estimate includes reverse transit. If the first copy is lost,
the next observed copy can make the estimate longer. Sudden delay changes,
late dispatch and separate sender groups can still cause overlapping replies.

On shared paths, agree on limits for delay, loss and CE with the operator
before starting. Monitor other traffic and stop the test if those limits
are crossed. Keep fixed high-rate tests on isolated, provisioned paths
with an independent stop mechanism. The [UDP congestion review](conformance/draft-asymmetrical-pkts.md#udp-congestion-control)
explains which signals affect pacing and why reflector limits alone
cannot establish safe sharing.

### Reply size and route MTU

For an admitted Type 12 request the reflector removes incoming Extra Padding,
includes the echoed TLVs and response HMAC in the base size, then takes the
larger of that size and the requested length rounded up to four bytes.
`--reflected-control-max-size` (default 1500) caps this STAMP payload. When
needed, the reflector removes whole optional headers and fills the remaining
space with Extra Padding. BER padding contains only whole patterns.

On Linux, both reflector
backends also look up the reply's route in the kernel before each send, and
this works with wildcard binds and alternate return addresses. With
`--interface`, the lookup is limited to that interface or VRF, as the reply
itself is. The payload
budget is the smaller of the route MTU and the egress interface MTU, minus the
IP and UDP headers and any Segment Routing Header. A plain 1500-byte link
allows 1472 STAMP bytes over IPv4 or 1452 over IPv6. Tunnel MTUs account for
their outer headers, and the reflector also subtracts supported SRv6 route
encapsulation or four bytes per imposed MPLS label. If a route uses an encapsulation the reflector does not know,
it rejects the route rather than assume the encapsulation adds nothing.

Replies are sent with fragmentation disabled. To fit the budget, the reflector
can shrink padding and remove optional reflected-header TLVs, and the HMACs
cover the final packet. A Type-12 reply clamped by the MTU has the C flag set
and ends the burst. If fewer than four padding bytes would remain, the reply
stays slightly shorter because a TLV header cannot fit. Mandatory fields are
never truncated: if they cannot fit, or the route MTU is unknown, the reply is
dropped. Windows reflectors query the selected route, cached path MTU and
interface MTU through IP Helper on every attempt, including burst copies.
They use the smaller of the path and interface values and subtract the IP and
UDP headers. If there is no path entry, the reply is dropped; there is no
fixed-size fallback. Interface pinning and SRv6 are not supported on Windows.

macOS reflectors look up native unicast IPv6 destinations on every attempt,
including burst copies and standalone BER replies. To read the kernel
estimate, the reflector binds a temporary socket to the reply source (or the
wildcard address). It sends no UDP probes and does not connect the live
reflector socket. The temporary socket has an ephemeral local port, so the
result is an estimate for the destination route, not a lookup of any
port-specific policy. This lookup does not support IPv4, IPv4-mapped peers,
interface pinning (including `--interface`) or SRv6, so those
size-controlled replies are dropped. The IPv6 fragmentation setting is turned
on for size-controlled replies and off for ordinary replies, regardless of the
CoS settings. Other platforms have no route MTU lookup, so they cannot send
size-controlled or reflected-header replies.

Raising the administrative limit allows larger replies on routes that can
carry them. `PATCH /v1/caps` changes that limit at runtime; the route limits
still apply at send time, and requests already queued use the limit in force
when they were accepted. The lookup reads kernel route and interface data; it
does not probe the path. NIC offloads, policy rewriting and encapsulation that
the route does not show need separate validation. The route cache is described
in the [architecture](architecture.md).

### Replay detection

After base validation and authentication, the reflector classifies each
sender sequence number against its session's highest sequence and a 31-entry
replay window ([RFC 10052 §5](https://www.rfc-editor.org/rfc/rfc10052.html#section-5)):
new, reordered, duplicated, or older than the window. Serial arithmetic
handles wraparound from `u32::MAX` to zero. A packet with a bad base HMAC
cannot move the window.

A usable Type-12 request with any verdict other than new gets one reply with
the U flag set on its Type-12 TLV, without the requested burst, padding or
interval. This applies in both sequencing modes and takes precedence over
both replay policies, the Type-12 limits and a zero requested count. The usual
identity, integrity and address checks still apply. With default TLV
admission, invalid TLVs get their normal M or I flags. A later new
request can again receive its burst.

`--drop-replayed` drops duplicated packets that carry no handled Type-12
request. With `--tlv-mode ignore`, Type 12 is not handled. Reordered and
out-of-window packets get their normal reply. This policy counts duplicates
as receipts and refreshes the session before dropping them.

The `packets_replayed` and `packets_reordered` counters appear in
`/v1/status`. A sender restarted on the same session identity can produce
either verdict until its numbering moves past the window or the session expires.
Individual events are logged at debug level.

### Strict replay admission

Enable `--strict-replay-admission` (TOML `strict_replay_admission = true`)
on a reflector to reject ordinary duplicates and packets at least 32
positions behind the highest sequence. The default is off. This option
takes precedence over `--drop-replayed` and includes [base-field validation](#base-field-validation)
and [strict TLV admission](#strict-tlv-admission). Configure [timestamp skew](#timestamp-skew-limit)
and [session provisioning](#session-provisioning) separately.

The first valid request establishes the window. An unseen sequence up to
31 positions behind the highest is accepted once, including across wrap.
Only one concurrent copy can claim a sequence. A replay rejection leaves
the idle timer, session receive count, Follow-Up state and BER samples
unchanged. Aggregate receive, drop and replay diagnostics still count it.
The reflector counts packets outside the window in `packets_reordered`.

A handled Type 12 request still gets the single U-flagged ordering reply
described above. The reflector counts that request as received but keeps
the idle timer unchanged for duplicates and packets outside the window.
In ignore mode the ordinary rejection rules apply.

A sender restart can look like a replay. Use a fresh provisioned session
identity or allow the old session to expire before reusing its numbers.

### CoS and Location policy

`--allowed-dscp`, `--allowed-ecn` and `--allowed-dscp-for PREFIX/LEN=SPEC`
control which requested DSCP and ECN values the reflector may apply to its
replies. By default all values are allowed. The longest matching destination
prefix replaces the global DSCP policy. The socket must still support the
value.

The following fallback rules apply to the default `draft` profile. See
[CoS profiles](#cos-profiles) for RFC 8972.

If the requested DSCP1 is refused, the reflector falls back to the received
DSCP2, but only when that value is permitted, and reports RPD=0b01. If both
are forbidden, it uses the lowest allowed DSCP, reports RPD=0b01 and sets C.
DSCP2 still records the ingress value. With `none` nothing is admitted, so the
reply uses the default DSCP 0 (the marking of ordinary replies), reports
RPD=0b01 and sets C. The CoS request is still answered, as RFC 8972 §4.4
requires, so `none` does not block CoS senders. The marking policy does not
apply to ordinary traffic without CoS or to opaque echoes of packets that
failed integrity checks. When a reply is retried on a return path, the policy
is checked again for the actual reply destination.

A refused ECN value is replaced by Not-ECT, with RPE=0b10. If the backend
fails to set the marking, it retries with Not-ECT and an admitted DSCP. If that
also fails, RPE=0b01 reports unavailable ECN marking on any reply sent.
Check the actual IP marking at the peer. `--allowed-ecn none` refuses every EC1,
so CoS replies normally carry Not-ECT and RPE=0b10. A restricted DSCP policy,
including `none`, requires a known reply DSCP. Windows can still verify that
DSCP through qWAVE if Winsock ECN marking fails. Replies dropped because
the DSCP policy cannot be enforced, including on a return-path retry, are
counted with the `cos_policy` drop reason.

`--location-disclose` controls which Location TLV fields the reflector reports:
`all` (default), `none`, or a comma-separated list of `src-port`, `dst-port`,
`ports`, `src-ip`, `dst-ip`, `ips` and `src-mac`. Withheld fields are zeroed.
A withheld IP address is answered with the generic sub-TLV type, so the reply
does not reveal the address family.

## Authentication

`-A A` selects authenticated mode: the base packet carries an HMAC-SHA-256
truncated to 16 bytes ([RFC 8762 §4.4](https://www.rfc-editor.org/rfc/rfc8762.html#section-4.4)).
`-A O` (default) is open mode. Authenticated mode needs a key from one of
`--hmac-key` (or `STAMP_HMAC_KEY`), `--hmac-key-file`, or, on a reflector,
`--hmac-key-dir`; without one, startup fails. Both endpoints must use the same
mode and key.

```bash
stamp-suite -i -A A --hmac-key-file /etc/stamp/hmac.key
stamp-suite --remote-addr 192.0.2.10 -A A --hmac-key-file /etc/stamp/hmac.key
```

A reflector with `--hmac-key-dir` uses the key for the request's SSID, or the
directory's `default.key` when there is no SSID-specific key. An authenticated
request with neither is rejected. The key selected when a request is accepted
also signs all of its replies, including burst copies and fallback replies.

Key files, key directories, permissions, SIGHUP reload and safe key rotation
are described in [key sourcing and rotation](security.md#key-sourcing-and-rotation).

### TLV HMAC

The HMAC TLV protects the sequence number and the TLVs
([RFC 8972 §4.8](https://www.rfc-editor.org/rfc/rfc8972.html#section-4.8)).
In authenticated mode a packet that carries TLVs always includes one; the
reflector leaves it off a reply whose only TLV is Extra Padding, which §4.8
exempts. In open mode the TLV is optional, and `--tlv-hmac` decides when it is
added:

| `--tlv-hmac` | Sender | Reflector |
|--------------|--------|-----------|
| `auto` (default) | Adds it when a key is configured and the probe carries TLVs. | Signs an open-mode reply only when the request carried an HMAC TLV. |
| `on` | Always adds it. Needs a key. | Signs every open-mode reply that has TLVs. Needs a key. |
| `off` | Never adds it, even with a key. Rejected with `-A A`. | Rejected at startup. |

With `auto`, replies to unsigned and TWAMP Light probes keep the request's
size. With `on`, a reply to an unsigned request that carries TLVs is 20 bytes
larger than the request; a sender without the key cannot verify it and
ignores the values in the reply's TLVs. When processing TLVs, the reflector
automatically checks incoming HMAC TLVs if a key is available.
`--verify-tlv-hmac` requires a configured key source. In open mode the TLV
HMAC does not authenticate the base packet or grant authenticated-mode
admission.

## Timestamps and clocks

### Timestamp formats

`--clock-source NTP|PTP` selects wire encoding (default NTP), not clock
synchronization. The sender decodes T1/T4 using its setting and T2/T3 using
the reflector's Error Estimate Z bit (0=NTP, 1=truncated PTP). The two ends
may use different formats, also in authenticated mode. The sender converts
both to Unix time before computing T2−T1 and T4−T3.

The 32-bit seconds field is unfolded to the era closest to the local wall
clock, so the true time must be within about 68 years of the local clock. This
handles the NTP wrap in 2036 and the truncated PTP wrap in 2106.

Unknown clock offset between the endpoints shifts the forward and reverse OWD
in opposite directions; negative values are reported as measured. A PTP
nanoseconds field of one second or more is invalid: that reply gives no OWD
sample, but its RTT and receive accounting are kept. Leap seconds, leap smears
and unsynchronized NIC hardware clocks need deployment-specific handling.

### Remote clock offset

`--reflector-utc-offset SECONDS` subtracts a known clock offset from decoded
T2/T3. Local timestamps and RTT are not affected. The default, 0, matches this
suite's own software timestamps, which come from the UTC CLOCK_REALTIME clock
in both formats. For a peer that runs on TAI, use its configured TAI−UTC
offset and update it when a leap second occurs. The Z bit does not carry the
offset. For a peer configured at 37 seconds:

```bash
stamp-suite --remote-addr 192.0.2.1 --clock-source NTP --reflector-utc-offset 37
```

The TOML key is `reflector_utc_offset = 37`. A command-line value, including
zero or a negative value, overrides the file. This setting does not configure a
synchronization service, adjust a PHC, or switch the suite's own PTP timestamps
to TAI. The standard truncated PTP format uses the TAI epoch, so deployments
must account for the peer's actual time source
([RFC 8877 §4.3](https://datatracker.ietf.org/doc/html/rfc8877#section-4.3)).

### Clock synchronization metadata

`--clock-synchronized` sets the S bit of the Error Estimate, and
`--error-scale` and `--error-multiplier` set its error fields. The reflector's
Timestamp Information TLV (Type 3, RFC 8972 §4.3) reports the synchronization
source from `--clock-sync-source` for system-clock timestamps, and from
`--hardware-clock-sync-source` when T2 comes from a NIC hardware clock (PHC).
Both default to `local`, which asserts no external discipline. These are
operator declarations; the program does not detect which clock service runs.
None of these settings changes the others.

| Source setting | RFC 8972 Table 7 wire value |
| --- | --- |
| `ntp` | 1 |
| `ptp` | 2 |
| `ssu-bits` | 3 |
| `gps`, `glonass`, `loran-c`, `bds`, `galileo` | 4 (one shared external-source class) |
| `local` | 5 (local free-running) |

For example, a host disciplined by NTP can still encode timestamps as PTP:

```bash
stamp-suite --is-reflector --clock-source PTP --clock-sync-source ntp
```

The sender requests Type 3 with `--timestamp-info`. Type 3 describes the
reflector's T2 and T3. The ingress method is hardware only when T2 actually
comes from the NIC. T3 is taken in software before sending, so its method is
software, also when `--hwtstamp on` requests a NIC transmit timestamp. When T2
falls back to software, the reported source is the system-clock source, not the
PHC source.

In stateful mode, the Follow-Up Telemetry TLV reports the previous reply's
stored timestamp together with the method used to take it. A kernel software
timestamp is reported as software; a later matching hardware timestamp can
replace both. Stateless replies carry zero Follow-Up sequence and timestamp
fields.

These declarations do not align a PHC with the system clock, check lock
quality or correct for different timescales. Align the clocks used in one
measurement: even RTT can be biased when T2 is a hardware timestamp and T3 a
software one. The sender reports these declarations next to each OWD summary;
see [clock quality](measurements.md#clock-quality-accompanying-delay).

`--hwtstamp auto|on|off` (default `auto`) selects kernel software or NIC
hardware timestamps where the build and platform support them. See the
[architecture](architecture.md) and
[hardware timestamp testing](testing-hardware-timestamps.md).

## Networking

### Local address

Without `--local-addr` (or `local_addr` in TOML) the sender binds `0.0.0.0`
for an IPv4 target and `::` for an IPv6 target, so `--remote-addr ::1` needs
no other option. With several targets each session picks its own. A local
address you set is used as given for every target. An IPv4 address cannot
reach an IPv6 target, while `::` also reaches IPv4 targets unless
`net.ipv6.bindv6only` is set. The reflector binds `0.0.0.0` by default.

### Ports and TTL

With local port 0 the sender picks a random port from 49152–65535. If the
port is busy, or Windows returns WSAEACCES (10013), it tries another one, up to
128 candidates. Any other error, or a failure to bind a port you set yourself,
stops startup. The reflector defaults to port 862, and the sender's local and
remote ports must differ. When you reuse a reflector config for a sender, set
`local_port = 0`.

If a host runs both roles, list every local reflector UDP port in each
sender's configuration. The OS may allow the same port number on different
addresses. The sender excludes listed ports across all bind addresses and
both IP families, even when the reflector process is stopped.

```bash
stamp-suite --remote-addr 192.0.2.20 --remote-port 862 \
  --local-reflector-port 862 --local-reflector-port 55000
```

The TOML equivalent is `local_reflector_port = [862, 55000]`. CLI entries
replace the entire TOML list. Ports must be in 1–65535. If a reflector
binds port 0, use its actual listening port and update the sender if it
changes. A conflicting explicit `--local-port` fails before sending.
Automatic selection skips excluded candidates within the 128-draw limit.

The sender logs a `sender_port_policy` event at info level for each bound
socket. It reports the remote endpoint, entry count and
`local_reflector_inventory` as `configured` or `unspecified`. An empty or
omitted list leaves the peer-port check and normal OS bind checks in place.
The sender cannot discover missing entries or verify that the list is current.

With `--local-port 0` the reflector uses a port assigned by the kernel and
prints it in the startup message. The pnet backend uses that port for its
capture and reply sockets in every address family available. The configured
family must bind. If the other family is unavailable, the reflector still runs
on the configured one. An IPv6 wildcard bind uses a separate IPv6-only socket
next to the IPv4 one.

With the nix backend, a reflector bound to `::` also answers IPv4 clients,
which reach it as IPv4-mapped addresses, unless `net.ipv6.bindv6only` is set.
Their TTL and DSCP/ECN are read as for an IPv4 bind. A datagram that arrives
without TTL metadata is counted as dropped (`processing_rejected`) rather than
skipped silently.

The pnet backend does not reassemble IP fragments, so a request larger than
the path MTU, which the sending kernel fragments, gets no reply. It is counted
as dropped (`fragmented`) once, on its first fragment, which is the only one
that carries the UDP port, and a throttled warning names the sender. Like a
rate-limited packet it is not counted as received. Keep probes within the path MTU, or use the nix backend, which gets
reassembled datagrams from the kernel.

Outgoing packets use TTL/Hop Limit 255, as draft-ietf-ippm-stamp-ext-hdr-26
requires. `--ttl` accepts only 255. Received packets with a lower hop count are
accepted.

### Interface binding

`--interface NAME` binds the sender or reflector socket to a network interface
or VRF device (Linux `SO_BINDTODEVICE`, macOS `IP_BOUND_IF` and
`IPV6_BOUND_IF`). It is available on Linux and macOS only. Probes and replies
then use that device's routes, and on Linux the reflector accepts only packets
that arrive on it. The pnet backend captures on the named interface and then
also accepts a wildcard `--local-addr`.

The reflector defaults to nix (UDP sockets) on Linux and macOS, and to
pnet (raw capture) on Windows or in a `ttl-pnet` only build. A binary built
with `--features ttl-nix,ttl-pnet` or `--all-features` on Linux or macOS
supports both. It defaults to nix. Choose one backend at startup with
`--reflector-backend nix` or `--reflector-backend pnet`. The CLI overrides
`reflector_backend = "nix"` or `reflector_backend = "pnet"` in TOML.
Requesting an unavailable backend or failing to open it stops startup.

For example, to reflect fixed headers to a trusted sender on Linux, use
a binary with pnet enabled and a dedicated capture interface.

```sh
stamp-suite -i --reflector-backend pnet --interface eth0 \
  --local-addr 192.0.2.20 --reflect-fixed-header-from 192.0.2.10
```

Raw capture requires `CAP_NET_RAW` on Linux and sees packets before UDP
firewall filtering. Restrict traffic at the capture interface. Specify
`--interface` when binding a wildcard address. Pnet uses application
timestamps. Explicit pnet selection conflicts with `--hwtstamp on`,
`--lag-members` and `--srv6-return-forwarding`. See the
[backend comparison](architecture.md#receiver-backends) and
[header disclosure policy](#ipv6-extension-headers).

### Link-local IPv6 interface zones

Use numeric interface indices for a link-local local or remote address:

```bash
ip -j link show eth0  # read this host's or namespace's ifindex
# Example only: replace 2 with the actual local interface index.
stamp-suite --local-addr fe80::1 --local-scope-id 2 --local-port 0 \
  --remote-addr fe80::2 --remote-scope-id 2 --count 10
stamp-suite -i --local-addr fe80::2 --local-scope-id 2
```

Pass numeric zones separately from addresses; `%eth0` is not accepted in
`--local-addr` or `--remote-addr`. TOML `local_scope_id` and `remote_scope_id`
are u32, default 0. A nonzero zone is rejected for IPv4, and a link-local bind
or sender destination needs one. A missing interface fails at bind or connect
time. Indices are local to each host or namespace, so they need not match
between the endpoints.
See [RFC 4007 §11](https://www.rfc-editor.org/rfc/rfc4007.html#section-11).

The nix backend records the link-local source zone and the arrival interface
of each packet. A reflector bound to `::` can therefore reply to link-local
senders and keys each session by its scoped endpoints. Global and loopback
endpoints use zone 0, so the arrival interface does not create a separate
session for a global address. Flow labels do not identify sessions.

Provisioned session endpoints use the numeric socket-address syntax, for
example `42,[fe80::1%2]:5000,[fe80::2%2]:862`. Both zones are interface indices
on the reflector host, not the sender. The pnet backend takes the zone from
its capture interface and uses `local_scope_id` to choose between interfaces
that share an address. It needs a concrete local address and captures on one
interface per process.

Delayed replies and fallback replies use the original zone. A link-local
Return Address TLV cannot carry a zone on the wire, so it uses the zone of the
original link-local sender, and the source address and route MTU lookup use
that interface too. Returning a reply on a different interface than the request
arrived on, and multicast sessions, are not supported. The
[namespace tests](testing-netns.md) cover these cases.

### IPv6 extension headers

The sender can attach IPv6 Hop-by-Hop and Destination Options headers and ask
the reflector to return them (draft-ietf-ippm-stamp-ext-hdr-26). Type 13
returns IPv6 extension headers and Type 14 the fixed IP header.
[Upgrade both peers together](conformance/README.md#header-reflection-codepoints)
when moving from the experimental numbers in 1.1.x.
Header reflection is denied by default. On the reflector, configure
`--reflect-ipv6-ext-header-from IP` for extension headers and
`--reflect-fixed-header-from IP` for fixed headers; repeat a flag for each
permitted sender. The TOML equivalents are `reflect_ipv6_ext_header_from` and
`reflect_fixed_header_from` arrays. An unlisted sender receives C without
header data. Configure both endpoints and the reflector's rate and burst
limits before sending.

```bash
# On the reflector, permit extension-header data for this sender.
stamp-suite --is-reflector --local-addr 2001:db8::20 --reflect-ipv6-ext-header-from 2001:db8::10

# On the sender (needs CAP_NET_RAW), attach an eight-byte Hop-by-Hop header
# and ask for it back.
stamp-suite --remote-addr 2001:db8::20 --local-addr 2001:db8::10 --attach-ext-hdr hbh
```

- `--attach-ext-hdr hbh|dest[:HEX]` attaches a header and requests its
  reflection. It requires Linux, IPv6 destinations and `CAP_NET_RAW`: the
  kernel refuses `IPV6_HOPOPTS` and `IPV6_DSTOPTS` without it. Other platforms,
  IPv4 destinations and attachment failures stop startup. Without the
  capability the error is
  `Cannot attach requested IPv6 header: Operation not permitted`.
- `--reflected-ipv6-ext-hdr LEN[:SELECTORHEX]` replaces the automatic requests.
  Requests must match attached headers in wire order.
- Add `--request-reply-ext-hdr` to ask the reflector to generate matching IPv6
  headers on the reverse path. This is an alias for the original
  `--reflected-control-no-ext-hdr` flag. In TOML, set
  `reflected_control_no_ext_hdr = true`. The sender reports the
  [control flags](measurements.md#ipv6-extension-header-control) separately
  from Type 13. On Linux, check
  [observed IPv6 reply headers](measurements.md#observed-ipv6-reply-headers)
  for the actual order and option types delivered to the sender.
  With Type 12 disabled, the sender reports the unrecognized parent.
- On a Linux reflector, enable Type 12 and use `--reply-ext-hdr-to IPV6`
  for each permitted sender (TOML array `reply_ext_hdr_to`). This permission
  is separate from permission to return captured data in Type 13. Both
  default to denied. Use native unicast IPv6 addresses and grant the
  reflector `CAP_NET_RAW` for header attachment.
- `--reflected-fixed-hdr [SELECTORHEX]` requests the received fixed IP header.
- Header requests need a known egress route MTU. The sender reads it before
  startup and before each send on Linux, on Windows, and on macOS for
  supported IPv6 sockets. If the budget is unknown, or the mandatory part of
  the packet is too large, startup fails before anything is sent. Later in the
  run the same conditions skip the probe instead, since the route can change.
  Skipped probes count toward the limit of eight consecutive send failures,
  after which the run ends with an error.
  Header TLVs that do not fit are removed from that probe and a warning is
  logged. Each probe starts again from the configured requests, so the removed
  TLVs come back when the MTU grows. These platforms send header probes with
  fragmentation disabled. Windows also honors an MTU cap set on the socket.
  On macOS the lookup works for connected native unicast IPv6 and honors the
  socket's minimum-MTU setting. It gives no estimate for pinned interfaces,
  IPv4 or IPv4-mapped peers. All of these are kernel estimates, not
  end-to-end path-MTU measurements. Windows and macOS support fixed-header
  requests, but attaching IPv6 extension headers still needs Linux.

To measure both directions with one Hop-by-Hop header, run these commands
on the respective Linux hosts with `CAP_NET_RAW`.

```bash
# Reflector
stamp-suite --is-reflector --local-addr 2001:db8::20 --reflected-control-max-count 1 \
  --reflect-ipv6-ext-header-from 2001:db8::10 --reply-ext-hdr-to 2001:db8::10

# Sender
stamp-suite --remote-addr 2001:db8::20 --local-addr 2001:db8::10 \
  --attach-ext-hdr hbh --request-reply-ext-hdr
```

The reflector generates one Hop-by-Hop header, one Destination Options
header, or both in that order. Each must contain a single PadN or six Pad1
options. Each generated header uses eight bytes of the route MTU. The
reflector omits forward routing information and generates its own padding.
Other options, absent permission, alternate destinations, MPLS or SRv6
return paths, insufficient room and kernel refusal leave C set on the
control child. A requested SRv6 return path still follows its own policy.

Type 13 has an eight-byte Requested field; Type 14 has a four-byte one. A
nonzero Requested value matches only its nonzero octets: zero octets are
wildcards. It must select exactly one unmatched header and is returned
unchanged; zero or multiple matches return C without copying data. An all-zero
Requested field selects the first unmatched header of the requested length and
is filled with its first bytes in the reply. Selectors must zero every octet
containing mutable fields: IPv4 byte 1, IPv6 bytes 0–1, or mutable IPv6 option
data. The CLI rejects ambiguous extension-header selectors and mutable matches.

If several headers have the same length and cannot be told apart, requests
must not select only some of them. This sender sends one fixed header and at
most one hbh header followed by one dest header. CLI and TOML validation
enforce that and reject ambiguous subsets. For a captured group of headers
with identical prefixes, use one all-zero request per header in wire order. A
repeated nonzero selector returns C under the ambiguity rule of revision 26.
The draft's example that conflicts with this rule is discussed in the
[conformance interpretation](conformance/draft-stamp-ext-hdr.md#revision-26-interpretation).

At startup, each reflector logs one `header_capture` event at info level
with its bound `local` address and `backend`. With `--log-format json`, check
the following fields before sending a header request.

- `fixed_ipv4` and `fixed_ipv6` indicate fixed-header capture. A
  `max_tunnel_depth` of four means the outer header plus up to four inner
  IP headers.
- `hop_by_hop`, `destination_options`, `routing` and `atomic_fragment`
  indicate IPv6 extension capture. `fragments` reports `kernel_reassembly`
  or `drop` for packets that need reassembly.
- `fixed_policy` and `extension_policy` indicate echo mode with a nonempty
  allowlist for that type. Each sender must still match its own allowlist.
- `reply_extension_policy` reports a nonempty reverse-header allowlist.
  Successful attachment also depends on Type 12, capture and kernel permissions.

Linux nix can supply Type 13 on IPv6 sockets. If any of the three receive
options fails, the reflector logs the failed option and sets C on Type 13
requests. Type 14 always gets C on nix. Select [raw capture](#networking) for
fixed, nested or atomic Fragment headers. See
[backend support](conformance/draft-stamp-ext-hdr.md#backend-support) for
fragment handling and capture limits.

Reflected-header replies need the Linux, Windows or macOS route MTU lookup
described in [Reply size and route MTU](#reply-size-and-route-mtu). The pnet
capture path drops packets with a zero, corrupt or incomplete UDP checksum, so
capture where the packets carry complete checksums, not before checksum
offload fills them in. Zero-checksum mode is not supported. See the
[ext-hdr conformance matrix](conformance/draft-stamp-ext-hdr.md) for the
clause-by-clause status.

### SR-MPLS return paths

On Linux, use `--sr-mpls-route IP=MARK:LABEL[/LABEL...]` once for each
allowed destination and stack. The destination is the sender's IP unless
the request includes a Return Address. That address needs its own rule
and `--return-path-allow-alternate`. The latter also enables ordinary
Return Address requests. Use this only with trusted senders and restrict
access to the reflector. Enable HMAC authentication and TLV verification.

The mark is a nonzero decimal 32-bit value. Use one to eight labels in
forwarding order, each from 16 through 1048575. The sender sets TC to zero,
the bottom bit on the last entry only and TTL to 255, following the
[stack entry layout](https://www.rfc-editor.org/rfc/rfc3032.html#section-2).
These are the only values the reflector accepts for those fields.

Provision the [Linux route](https://man7.org/linux/man-pages/man8/ip-route.8.html)
and forwarding rules separately. In this example the sender is `192.0.2.10`,
the first router is reachable on `edge` and table 101 is reserved for mark 77.
The routers must already handle labels 100 and 200 in that order.

```sh
ip route replace 192.0.2.10/32 encap mpls 100/200 ttl 255 via 172.16.1.1 dev edge table 101
ip rule add fwmark 77 table 101
ip route get 192.0.2.10 mark 77
```

Add `--sr-mpls-route 192.0.2.10=77:100/200` to the reflector and
`--return-sr-mpls-labels 100,200` to the sender. For IPv6, use an IPv6
destination and next hop and install the rule with `ip -6 rule`. The kernel
needs MPLS routing and IP encapsulation. The reflector needs permission to
[mark individual datagrams](https://github.com/torvalds/linux/blob/master/net/core/sock.c)
with `CAP_NET_RAW` or `CAP_NET_ADMIN`. The shipped systemd unit limits
capabilities to `CAP_NET_BIND_SERVICE`, so its default settings cannot
mark packets.

The reflector never installs routes. An unauthorized stack sets U on the
Return Path and the reply goes to the sender. If the marked route disappears
or disagrees with the configured stack or TTL, the reflector sets U and
tries ordinary routing to the approved destination. A route can change
between lookup and send. Keep the marked tables stable and avoid rules that
rewrite the mark. [Scenario 3d](testing-netns.md#reading-the-mpls-captures)
shows how to verify the stack and final delivery.

### SRv6 return-path verification

`--srv6-return-forwarding` makes a reflector on Linux add a Segment Routing
Header to its IPv6 reply when a Return Path TLV carries an SRv6 segment list
(RFC 9503 §4). It requires the nix backend. The segment list may name transit
SIDs only or also include the final UDP destination; the reflector reserves the
final destination slot either way. The 127-entry SRH limit includes that slot.
When a path is not supported, including on the pnet backend, the reply goes
out normally with the U flag set on the Return Path TLV. The
[namespace tests](testing-netns.md) verify transit routing and check that a
fallback cannot hide a failure.

## Observability

- `--metrics` serves Prometheus metrics at `/metrics` on `--metrics-addr`
  (default `127.0.0.1:9090`). Requires the `metrics` build feature. The
  startup log names the bound address, so with port 0 it shows the port the
  kernel assigned.
- `--snmp` runs an SNMP AgentX sub-agent on `--snmp-socket` (default
  `/var/agentx/master`). Requires the `snmp` feature and a Unix platform.
- `--control` serves the reflector's runtime control API on `--control-addr`
  (default `127.0.0.1:9091`). Reflector only; requires the `control` feature.
  `--control-token-file` turns on bearer-token authentication; an empty or
  whitespace-only token file stops startup. See the
  [control API endpoints](control-plane.md#endpoints).

Every build accepts these flags and TOML keys. Requesting an unbuilt service
fails startup and names the option. For metrics and MIB contents, see
[architecture](architecture.md).

A Prometheus series appears only after its first event, and each labeled
series (one drop reason, one conformance reason) after its own first event. A
scrape before any traffic can return an empty page. This includes the BER and
TLV conformance counters, which `/v1/status` always lists with zeros. Treat a
missing series as zero, not as an error, in alerts and dashboards.

### Failure semantics

A requested metrics or control endpoint that cannot bind stops startup, and the
error names the service, the address and the OS error. A failed initial AgentX
connection logs a warning and STAMP keeps running without SNMP: the sub-agent
does not retry, and the MIB subtree stays unregistered until stamp-suite
restarts. Only an established AgentX connection that drops is reconnected,
with backoff from 1 to 30 s. Start `snmpd` with AgentX enabled before
stamp-suite, or restart stamp-suite once it is up. Systemd ordering can start
`snmpd` first, but it does not check that AgentX is ready.

SNMP stops on role shutdown and when its owner exits, including a finite
sender run or failed startup. A silent initial or reconnect handshake is
cancellable; each administrative read and write has a 30-second deadline.

`--count` counts successful sends. The sender validates the complete UDP
payload before probing and again after dynamic TLV changes. Invalid options
or permission errors stop the run; other send failures stop it after eight
consecutive failures. Any successful send resets that retry budget.

Prometheus counts each successful reply copy at transmission. Drop reasons
are `rate_limited`, `queue_full`, `processing_rejected`, `session_expired`,
`suppressed`, `cos_policy`, `mtu_exceeded`, `send_failed`, `cancelled` and
`fragmented`. `fragmented` is a request the pnet backend received as IP
fragments, which it does not reassemble. `cos_policy` counts replies whose
DSCP requirements cannot be enforced at send time, including in RFC 8972
mode. `mtu_exceeded` means mandatory fields do not fit the route MTU and
`send_failed` indicates a socket error. `processing_rejected` covers parsing,
authentication, admission and replay policy, missing TTL metadata and
processed RFC 8972 CoS requests without ingress traffic class metadata.
HMAC failures also have their own counter. These totals use the same events as the
shutdown summary.

`stamp_reflector_ber_conformance_total{reason="..."}` counts datagrams that
were sent successfully with a BER C condition the reflector raised itself.
The ten fixed reasons also appear in control status. Each reason is logged
on its 1st, 10th and 100th occurrence and on every later power of ten, counted
separately per reason. The occurrences in between produce no per-packet debug
message. Log entries contain reason labels and counts, but no packet contents
or session identifiers. See
[BER conformance diagnostics](ber-migration.md#conformance-diagnostics).

`stamp_reflector_tlv_conformance_total{reason="..."}` uses the same counting
and logging rules for 21 fixed reasons. They cover Type 12, header reflection,
CoS, nested control and preserved peer C flags, appear in
[control status](control-plane.md#status), and include successful MTU shaping
at send time. A header reason counts only when the offending header stays in
the sent reply. The log target is `stamp_suite::tlv::conformance`; BER uses
`stamp_suite::ber::conformance`. The Type 12 and BER counters are separate.
Metrics disabled at runtime emit no series.

`stamp_reflector_type12_size_reduction_bytes_total` counts the difference
between calculated and sent payload lengths. The subset
`stamp_reflector_type12_shortfall_bytes_total` measures how far replies fall
short after accounting for the route MTU. A reply that fills the route budget
adds zero shortfall. See [control status](control-plane.md#status) for an
example with BER rounding.

- `cos_marking_unavailable` counts RPE=01 after a marking failure.
- `cos_dscp_fallback` counts replies where the reflector picked a third DSCP
  value and set C.
- The nested control counts follow C flags the reflector set on child TLVs.
- `peer_c_preserved` counts C flags copied from the peer in complete child
  headers of known container layouts, including opaque echoes of packets that
  failed integrity checks. It does not claim that the packet was verified or
  that a network fault occurred.

With `--tlv-mode ignore` the reflector copies the TLV area without reading
it, so those bytes add nothing to these counters.

Report output goes through a size-limited queue and must finish within five
seconds. A slow reader can cause interim reports or text packet details to be
skipped. If the final output fails, the run stops with an error. See
[report output](statistics.md#report-output-and-pending-probes).

## Residual bit error rate

`--ber` uses the temporary IANA assignments from `draft-ietf-bpm-stamp-ber-02`
for Residual BER in Padding (Type 15) and its optional pattern sub-TLV
(Type 13). The retired outer Types 240–243 get U. If a peer
returns U for Extra Padding, the BER TLV or a BER sub-TLV, the sender
logs one warning, turns BER off and keeps measuring delay and loss.
A reflector with `--tlv-mode ignore` returns the sender's U flags unchanged,
so it also turns BER off.

By default both endpoints use `ff00ff00` and omit sub-TLV 13. To advertise a
custom pattern, use `--ber-pattern aa55aa55 --ber-padding-size 64` on the
sender. The reflector gives sub-TLV 13 priority over local settings. The sender
requires an exact echo of any advertised pattern, even `ff00ff00`, for
either direction to contribute a BER sample.

To omit sub-TLV 13 with a custom pattern, configure identical bytes at both
endpoints using `--ber-provisioned-pattern` (TOML `ber_provisioned_pattern`).
For example, add `--ber --ber-provisioned-pattern 0123456789 --ber-padding-size 60`
to the sender and `--ber-provisioned-pattern 0123456789` to the reflector.
The reflector uses a session's `,ber=HEX` override first, then its global
pattern, then `ff00ff00`. The peers cannot negotiate or verify these settings.
A mismatch can appear as bit errors or cause the reflector to reject
misaligned padding.

Choose only one pattern option. Patterns must be at least four bytes long,
and the sender's padding must hold a whole number of repetitions.
To keep an old two-byte pattern, write it out repeated. Remove
`--ber-omit-burst` and `ber_omit_burst = true` from your setup: the burst field
in the successor draft is fixed and cannot be omitted, so the old option now
fails validation.

Use `ber.replies_received` for replies to BER probes. Each direction
reports `valid_samples`, `excluded_samples` and `packet_error_ratio` in
totals and intervals. The legacy directional `packets_received` fields
still count valid samples. See [sender BER counters](measurements.md#reading-sender-ber-counters).
Nonzero errors with a zero burst field mean the burst length is unavailable. The error count
is still usable, but burst statistics leave that sample out. Invalid parent or
nested flags, failed integrity or wrong patterns exclude the sample.

With `--reflected-control-count` above 1, the sender counts forward BER once
per probe and reverse BER once per distinct reflector sequence number. Use
a stateful reflector for distinct sequence numbers. The initial unpadded
reply provides only a forward sample and counts as a reverse exclusion.
A valid Type 12 reply
can resize padding in whole repetitions or omit padding for a forward-only
result. If the requested size would split a pattern, the reflector sends
one shorter reply with C on both Type 12 and BER. This excludes the reply
from BER totals.
See [measurement semantics](measurements.md#integrity-and-ber)
and [migration details](ber-migration.md). Upgrade both endpoints when
moving from 1.0.x or 1.1.x.

### Automatic BER padding

To fill a probe with as many complete patterns as the connected route
allows, add `--ber-fill-mtu` to a BER sender. For example, to advertise
a five-byte pattern and send ten probes, run

```sh
stamp-suite --remote-addr 192.0.2.20 --count 10 --ber --ber-fill-mtu --ber-pattern 0123456789
```

In TOML, set `ber = true` and `ber_fill_mtu = true`. Choose either
automatic padding or an explicit `--ber-padding-size` (`ber_padding_size`)
in each configuration source. A CLI choice overrides the file's choice.
Without either setting, the sender requests 64 bytes of padding.

The sender reads the kernel route MTU before each send. It accounts for
IP and UDP headers, attached IPv6 extension headers, the STAMP base, all
transmitted TLVs and any HMAC. It reserves one full pattern before
choosing optional header requests. Any remaining space smaller than a
pattern stays unused. The UDP payload limit also applies.

For example, with a 1,500-byte IPv4 MTU, an open probe using the default
pattern and no other options has 1,412 bytes of padding. IP and UDP use
28 bytes, the base uses 44, the BER TLV uses 12 and the padding header
uses four. The reported `ber.padding_bytes` is the latest successfully
sent BER padding length, or the startup length before the first send.
Each sample uses the [original probe's padding length](measurements.md#reading-sender-ber-counters).

Automatic sizing requires a known route MTU and space for at least one
pattern at startup. A missing or insufficient budget during a run skips
that probe. Eight consecutive skips or send errors stop the run. The
kernel estimate can differ from the actual path MTU or the return route.
This option controls the sender's request size. Type 12 reply sizing
remains independent.

### Reflector BER reporting

The reflector automatically reports forward results for Type 15 requests.
For a dedicated BER endpoint that expects a probe every 100 ms and reports
one-second intervals, run

```sh
stamp-suite --is-reflector --ber --send-delay 100 --ber-interval 10 --output-format json
```

With `--ber`, a request missing Type 15 counts as an exclusion. Omit
`--ber` on a mixed reflector so ordinary STAMP requests stay outside
the measurement. Mixed reflectors with a zero timing setting use the
default ten-second interval. The `--tlv-mode ignore` setting disables
BER processing in both cases.

Read [reflector BER counters](measurements.md#reading-reflector-ber-counters)
in the control API or the shutdown report. When available, the report adds
a `ber` object to JSON and a final `ber` column containing quoted JSON to
CSV. Without BER data, the original seven-column CSV format is unchanged.

### Zero-checksum BER transmission

On Linux, an IPv4 sender can use `--zero-udp-checksum` (TOML
`zero_udp_checksum = true`) together with `--ber --auth-mode A` and a
configured key. The base and TLV HMACs protect the measurement fields. Extra
Padding is left out of the TLV HMAC, so a checksum-zero request can still reach
a reflector that accepts it when the padding has bit errors. Startup fails in
open mode (with or without a key), with `--tlv-hmac off`, in reflector mode,
with IPv6 (including mapped addresses or a mix of targets) and on other
platforms. By default the sender sends normal checksums.

```bash
stamp-suite --remote-addr 192.0.2.20 --ber --auth-mode A \
  --hmac-key-file /etc/stamp/hmac.key --zero-udp-checksum
```

The option applies to every probe on each sender socket, including probes sent
after a peer has turned BER off with U. Authentication stays on. Only requests
are sent with a zero checksum: received packets are still checksum-checked,
and the reflector sends its replies as usual. The peer must accept IPv4
traffic with a zero checksum. The stamp-suite pnet reflector drops it; the
Linux nix reflector accepts it. Sending needs no raw-socket privilege. The
[open-mode admission limitation](ber-migration.md#zero-checksum-ingress-boundary)
is still Partial, and the software-loopback tests say nothing about capturing
errors on a physical link or about FEC behavior.

## See also

- [Architecture](architecture.md)
- [Measurement semantics](measurements.md) and [statistics precision](statistics.md)
- [Security](security.md) and [runtime control API](control-plane.md)
- [Standards conformance](conformance/README.md)
