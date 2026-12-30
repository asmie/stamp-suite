# Hardware timestamp verification on a two-host testbed

This procedure checks that a NIC delivers hardware timestamps to stamp-suite.
It needs two Linux hosts with timestamp-capable NICs and synchronized clocks.
Judge the timestamps that arrive, not what the NIC reports it can do. Loopback
and virtual NICs cannot show delivery from a physical NIC. See the
Linux [timestamping interfaces](https://docs.kernel.org/networking/timestamping.html)
for the kernel side and
[Hardware-assisted timestamping](architecture.md#hardware-assisted-timestamping)
for how stamp-suite uses them.

## Collect a read-only inventory

Run [nic_inventory.py](../scripts/nic_inventory.py) locally on each Linux
host before changing timestamp filters. It needs Python 3.10 or later,
`ip`, `ethtool`, sysfs and read access to the build. It sends no probes,
starts no STAMP processes and changes no NIC or clock settings. Use a fresh
private directory for each run. The reports include addresses, device IDs
and routes. Review them before sharing.

Use the reviewed build's full commit ID on both hosts. These examples assume
the release binary was built from the current clean checkout. Substitute the
actual port names and addresses.

```sh
# Sender
python3 -B scripts/nic_inventory.py --role sender --revision "$(git rev-parse HEAD)" \
  --binary target/release/stamp-suite --interface enp1s0 \
  --local 192.0.2.1 --peer 192.0.2.2 > sender-ipv4.json

# Reflector
python3 -B scripts/nic_inventory.py --role reflector --revision "$(git rev-parse HEAD)" \
  --binary target/release/stamp-suite --interface enp1s0 \
  --local 192.0.2.2 --peer 192.0.2.1 > reflector-ipv4.json
```

Repeat with IPv6 addresses and separate output files. For the
[two-member LAG](testing-lag.md), replace `--interface enp1s0` with
`--interface bond0 --members enp1s0 enp2s0` on each host. The address and
route checks apply to the bond. The tool checks the bond mode, hash policy,
exact membership and carrier, then inspects each lower port separately.

| Exit | Status | Meaning |
|---|---|---|
| 0 | `candidate` | All selected ports advertise a PHC, raw hardware RX and TX, TX on and RX all. |
| 1 | `fail` | The observed topology, address or route conflicts with the requested setup. |
| 2 | `unavailable` | An input or command failed, timed out or returned unreadable evidence. Invalid CLI arguments exit 2 before producing JSON. |
| 3 | `unsupported` | The platform, link type or advertised timestamp modes do not meet this profile. |

Keep both JSON reports. Compare the binary SHA-256 values with the build
records. The revision is operator supplied. The reports retain the kernel,
IP address and MTU data, route lookup, device modalias and raw `ethtool`
driver, offload and timestamp capability output. Record the board model and
any firmware details the driver omits separately. A candidate still needs
physical wiring verification, clock measurements, a saved copy of the active
filter settings and evidence of timestamp delivery. A virtual device can
advertise capabilities too.

## Measure local clock offsets

On each host, run [clock_evidence.py](../scripts/clock_evidence.py) just
before and just after the trial. Use that host's candidate inventory and
the same settings for both phases. The collector checks the interface,
local address, bond membership and live port-to-PHC mapping. It opens each
distinct [Linux PHC](https://docs.kernel.org/driver-api/ptp.html) read-only
and samples it once per series even when two ports share it. The user needs
read access to the relevant `/dev/ptpN` devices.

This example assumes a TAI PHC, a UTC system clock and a lab that has
independently established a TAI−UTC difference of 37 seconds. Use the actual
clock sources, time scale and offset for the run. For a UTC PHC use
`--phc-scale utc` and omit `--tai-utc-seconds`. All selected PHCs on a host
must share the declared scale and source.

```sh
python3 -B scripts/clock_evidence.py sender-ipv4.json --phase before \
  --system-source phc2sys --phc-source ptp4l --phc-scale tai \
  --tai-utc-seconds 37 --samples 9 > sender-ipv4-before.json
```

Repeat with `--phase after` and a fresh output file. Use the reflector's
inventory and filenames at the other end. Save the synchronization service
logs for each host. Optionally pass `--sync-log FILE` to record the SHA-256
of a saved log alongside the inventory hash. The source and time scale are
operator declarations. The collector does not interpret logs or change clocks.

Each `samples_ns` row contains the system time before the read, the PHC time
and the system time after the read, in integer nanoseconds. The system reads
use `CLOCK_REALTIME`. For the narrowest interval, `phc_minus_system_ns` is
the PHC reading minus the system midpoint, with the midpoint rounded down.
`read_uncertainty_ns` is half the interval width rounded up. This bounds
read timing uncertainty assuming the device sampled within that interval
and neither clock stepped. It excludes device error, clock resolution,
drift between observations and error against an external reference.

`residual_ns` subtracts the declared TAI−UTC difference from the raw offset
for TAI clocks. This correction affects the report only. Check the raw offset
before combining hardware T2 and software T3. The sender's
[remote offset](usage.md#remote-clock-offset) applies to both timestamps.

Use `--max-residual-ns N` to require every observed interval on every PHC to
fit within ±N after correction. The check includes both endpoints of each
interval, so a slow read alone can prevent establishing the bound. There is
no default tolerance.

| Exit | Status | Meaning |
|---|---|---|
| 0 | `measured` | All local clocks were sampled and any requested bound held. |
| 1 | `fail` | Inventory mismatch, backward clock movement or a bound that the samples could not establish. |
| 2 | `unavailable` | Missing or unreadable evidence, including a device read failure. Invalid CLI arguments exit 2 without JSON. |
| 3 | `unsupported` | Unsupported host or inventory. |

Keep the raw reports even on failure. Two hosts can each have a small
local residual while their clocks disagree. Before claiming one-way accuracy,
establish alignment to a common reference throughout the trial and account
for the reference and synchronization errors at both ends.

## Run the two-host test

1. On both hosts, record the commit, `rustc -Vv`, the build features, the
   kernel, the NIC model and firmware, the driver, the interface addresses and
   MTU, and the route. Save the output of `ethtool -i <interface>` and
   `ethtool -T <interface>`. For every direction you want to claim as
   hardware-timestamped, the NIC must report hardware transmit or receive
   support and a PHC. Before you start, save the current hardware timestamp
   filter settings with the NIC or driver tooling. `--hwtstamp on` may change
   filters that are shared with other users of the NIC.
2. On both hosts, record how the PHC and the system clock are synchronized,
   the time scale, the UTC offset and the measured error. Use the clock
   discipline the testbed already has. This procedure does not configure or
   step clocks. Raw NIC T2 can be in a different clock domain from software T3.
   Declaring synchronized clocks on the command line does not show that the
   clocks are aligned.
3. Build with `cargo build --locked --release --features hwtstamp` and record
   the SHA-256 of the executable on both hosts. Pick concrete local addresses,
   a temporary test key file shared by both hosts (mode 0600), SSID 42 and
   unused test ports. Start a separate packet capture on the physical link.
   Keep both endpoint logs and the pcap. A capture taken on the host before
   checksum offload can show UDP checksums that are not filled in yet, so check
   checksums at a capture point after the offload.
4. On the reflector, with the testbed's real address and key path in place of
   the examples:

   ```sh
   sudo ./target/release/stamp-suite --is-reflector \
     --local-addr 192.0.2.2 --local-port 20862 --stateful-reflector \
     --auth-mode A --hmac-key-file /tmp/stamp-test.key \
     --clock-source NTP --hwtstamp on \
     > reflector.stdout 2> reflector.stderr
   ```

   On the sender, once the reflector is ready:

   ```sh
   sudo ./target/release/stamp-suite \
     --local-addr 192.0.2.1 --local-port 20863 \
     --remote-addr 192.0.2.2 --remote-port 20862 --ssid 42 \
     --auth-mode A --hmac-key-file /tmp/stamp-test.key \
     --clock-source NTP --hwtstamp on --timestamp-info --follow-up-telemetry \
     --count 100 --send-delay 20 --timeout 3 --output-format json -R \
     > sender.jsonl 2> sender.stderr
   ```

   The commands keep the defaults, which do not claim synchronized clocks. Add
   `--clock-synchronized` only if you have established synchronization by
   other means.
   Repeat with `--clock-source PTP`, and repeat in open mode if you want to
   claim it too. Use IPv6 addresses to collect separate IPv6 evidence.
5. Verify the base and TLV HMAC of every accepted reply with your own tool, not
   with stamp-suite. Decode the Type 3 Timestamp Information and Type 7
   Follow-Up values from the wire bytes. A hardware-RX claim needs actual RX
   `HwAssist` reports (method 1). The reflector's T3 is currently generated in
   software. A hardware-TX claim needs later Follow-Up reports with method 1
   that match the earlier reflector sequence numbers correctly. Methods 2 and
   3, or a socket that merely has timestamping enabled, do not prove NIC
   delivery. At startup the reflector can fall back to software timestamps.
   Report every direction that fell back or was unavailable. If delivery is
   mixed, give a count per method instead of a single pass label.
6. Run a software control with `--hwtstamp off`, then a kernel software control
   with `--hwtstamp auto`. Compare counts, wire flags, timing domains and packet
   sequences. Exact timestamp values do not have to match between runs. A
   hardware claim needs hardware-marked observations that the software controls
   do not produce. Plausible delay numbers are not enough. Correlate
   reverse-delay calculations only where you have shown that the clock domains
   are aligned and how good that alignment is.
7. Stop only the test processes and the capture, then restore the saved NIC
   timestamp settings with the testbed's driver tooling. Save the exit statuses
   and a result record. It should list the requested and observed RX/TX
   methods, sample counts, failures and fallbacks, the synchronization
   evidence, and the raw artifacts with their hashes.

## Measuring Type 12 pacing

Use the testbed, capture and cleanup procedure above. Use one Linux nix
reflector socket per log, one fixed egress NIC and one continuous PHC clock.
Build with `hwtstamp`. For step 4, run the reflector with the dedicated
pacing log enabled and allow a bounded authenticated burst.

```sh
sudo env RUST_LOG=info,stamp_suite::pacing=debug ./target/release/stamp-suite \
  --is-reflector --local-addr 192.0.2.2 --local-port 20862 \
  --auth-mode A --hmac-key-file /tmp/stamp-test.key --verify-tlv-hmac \
  --reflected-control-max-count 8 --hwtstamp on --log-format json \
  > reflector.stdout 2> pacing.jsonl
```

On the sender use the same addresses, ports, SSID and authentication as in
step 4. Add `--reflected-control-count 8 --reflected-control-length 256`
and `--reflected-control-interval-ns 2000000`. Use a probe delay long
enough for the round trip and all copies. The sender grows from one copy
after clean feedback. Only admitted multi-copy bursts produce pacing
records. Allow the last TX reports to arrive before stopping the reflector.

```sh
python3 scripts/type12_pacing.py pacing.jsonl --source hardware
python3 scripts/type12_pacing.py software-control.jsonl --source software
```

For the second command repeat the run with `--hwtstamp auto` and save
stderr to `software-control.jsonl`. Logging can perturb timing. Record
the load and compare the external capture with tracing on and off.

Each send records the socket OPT_ID, first copy's OPT_ID, zero-based
ordinal, count and interval. A timestamp record carries the actual
software or raw hardware source, seconds and nanoseconds. Keep each log
shorter than one OPT_ID wrap. The analyzer rejects reused IDs, duplicate
reports for the selected clock and regressing adjacent timestamps.
Missing timestamps never borrow the other clock or bridge a gap. A report
with missing gaps exits with status 1. Invalid or empty input exits with 2.
Check the capture separately for entire requests with no send record.

Gap error is the time between adjacent copies minus the requested interval.
Phase error is elapsed time from copy zero minus ordinal times interval,
including any restart after a stall. The report gives signed nearest-rank
percentiles in nanoseconds. A whole-interval miss means a gap at least
twice the requested interval. The summary counts bursts by requested
interval and pools the signed errors. Use a separate log for each target
interval when comparing percentiles across test conditions.

### Linux transmit scheduling evaluation

Linux [ETF](https://man7.org/linux/man-pages/man8/tc-etf.8.html) can queue
datagrams with `SO_TXTIME` and `SCM_TXTIME`. An isolated loopback trial
with `CLOCK_TAI`, a 200 µs delta and ten 20 ms targets delivered all ten
packets. Software receive gap errors ranged from −29,439 to +39,235 ns.
The trial used no NIC offload and measured a standalone UDP socket.

The reflector keeps deadlines in userspace. Submitting future copies to ETF
would move the final route, session and cancellation checks ahead of their
deadlines. ETF can also discard expired submissions after the send call
succeeds. Accounting for these drops and validating NIC launch-time offload
remain prerequisites for using ETF in the reflector.
