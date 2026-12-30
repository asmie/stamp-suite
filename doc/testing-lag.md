# Checking a two-member Linux bond

Use [lag_evidence.py](../scripts/lag_evidence.py) to compare [RFC 9534](conformance/rfc9534.md)
captures and per-port counters from two hosts. It needs Python 3.10 or
later and no capture privileges. CI exercises all three profiles on virtual
links. Physical NIC qualification remains open.

| Profile | Evidence checked |
|---|---|
| `baseline` (default) | Four classic Ethernet pcaps, port counters and sender summaries from an uninterrupted run |
| [`crossed-replies`](#crossed-replies) | A controlled peer replies on the wrong link before and after the sender learns its peer ID |
| [`recovery`](#member-loss-and-recovery) | Baseline plus a crossed request, a burst interrupted by carrier loss and restoration on each member in turn |

## Record the intended wiring

Use dedicated, directly connected test ports. Set up a two-member
`balance-xor` bond with `layer3+4` hashing on each host. Follow the
[sender](usage.md#steering-probes-on-a-linux-bond) and
[reflector](usage.md#reflecting-probes-on-a-linux-bond) instructions for
the inventory, traffic control rules and permissions. Verify both inventories
with `--check-lag-members`. Keep the two inventory files, bond status,
`tc -s filter show` output for each relevant direction and interface,
kernel and build versions, binary hashes and `ethtool -i` output for each
physical port. Record the cable map independently of STAMP.
For hardware timestamp trials, collect a [read-only inventory](testing-hardware-timestamps.md#collect-a-read-only-inventory)
on each host with the bond and both expected member names.

Create a fresh directory per run. In `run.json` record the expected wiring
before capture. This example follows the CLI guide and uses identical local
interface names on the two machines. Each row describes a cable.

```json
{
  "sender": "192.0.2.1:49152",
  "reflector": "192.0.2.2:862",
  "ssid": 7,
  "count": 10,
  "mode": "open",
  "links": [
    {"sender": "enp1s0", "sender_id": 11, "reflector": "enp1s0", "reflector_id": 501},
    {"sender": "enp2s0", "sender_id": 42, "reflector": "enp2s0", "reflector_id": 502}
  ]
}
```

## Collect one baseline

1. Start a fresh nix reflector. Use a single UDP port pair and one SSID.
   Leave optional TLVs, padding and bursts disabled. The checker expects
   the Micro-session ID and, in authenticated mode, both HMACs.

   ```sh
   stamp-suite -i --local-addr 192.0.2.2 --local-port 862 --lag-members reflector.toml
   ```

2. On each host start one capture per lower interface in separate terminals.
   Set `role` to `sender` or `reflector` and `dev` to the local port name.
   Use untagged Ethernet with plain IPv4 or IPv6. Wait for all four listeners.

   ```sh
   role=sender
   dev=enp1s0
   sudo tcpdump -p -n -i "$dev" -s 0 -U -w - udp > "$role-$dev.pcap"
   ```

3. On each host set `role` again and record the counters immediately before
   sending. Retain the output from both hosts.

   ```sh
   ip -j -s link show master bond0 > "$role-before.json"
   ```

4. Start the sender. Choose a delay longer than a round trip so the first
   response arrives before the next request on that link. Send at least two
   probes per member. Keep standard error separate from the JSON output.

   ```sh
   stamp-suite --lag-members members.toml --ssid 7 \
     --local-addr 192.0.2.1 --local-port 49152 \
     --remote-addr 192.0.2.2 --remote-port 862 \
     --count 10 --send-delay 500ms --timeout 2 --output-format json > sender.json
   ```

5. After the sender exits and port counters have updated, collect the second
   snapshot on both hosts. Stop each capture with SIGINT, check for capture
   drops and stop the reflector. Keep process logs and exit statuses.

   ```sh
   ip -j -s link show master bond0 > "$role-after.json"
   ```

6. Gather the ten files in the run directory and check them together.

   ```sh
   python3 scripts/lag_evidence.py /path/to/open-run > open-report.json
   ```

Repeat in a new directory with `"mode": "authenticated"` and a temporary
[hex key file](security.md#key-sourcing-and-rotation). Add
`-A A --hmac-key-file /path/to/lab.key` on both hosts and pass the same
hex key to the checker. Keep the key outside the evidence directory.
For IPv6, use bracketed addresses in the manifest and inventory.

```sh
python3 scripts/lag_evidence.py /path/to/signed-run --key-file /path/to/lab.key > signed-report.json
```

## Interpret the baseline report

A successful run reports the number of verified exchanges, per-port RX and
TX packet deltas and SHA-256 hashes of all four captures. Each member must
show alternating requests and replies starting at sender sequence zero.
The two captures of each exchange must agree on endpoints and UDP payload.
The checker verifies the SSID, sender sequence and echoed timestamp and
error estimate, TLV flags, member IDs, learning from zero, signed base and
TLV tags, and the sender's accepted counts. It rejects identical copies of
one capture used for both ends, incomplete records and extra UDP traffic.
It compares packet contents across hosts without comparing their clocks.

Counter deltas must cover the observed traffic. They can include other
frames such as neighbor discovery. Linux link counters alone cannot prove
physical transmission. For a hardware result, retain independent tap or
switch captures and hardware counters from each port alongside the host
captures. Check the driver, firmware, link identity and offload settings.
The checker cannot establish the provenance of submitted files.

## Crossed replies

Use a separate run directory with the same ten filenames. The sender runs
with `--count 2` and a controlled UDP peer replaces the reflector. Record
`"count": 2` in `run.json`. [Scenario 12](testing-netns.md#sender-member-ingress)
provides the [peer implementation](../tests/netns/bond/sender.rs). For each
sender ID, perform the following steps.

1. Answer probe 0 on the opposite link with that link's reflector ID.
   Then answer on the correct link with the correct ID.
2. Check that probe 1 carries the ID from the correct link. Return it only
   on the opposite link, this time with the correct learned ID.
3. Confirm that each sender summary shows two probes, one accepted reply
   and one loss. Each port carries two requests and three replies.

```sh
python3 scripts/lag_evidence.py /path/to/crossed-run --profile crossed-replies
```

Two datagrams traveling in opposite directions can pass each other on a
link. The crossed-replies checker pairs the two probes and the three replies
separately, in capture order within each direction. Both endpoints must agree
on the UDP addresses, ports and payload of every pair. The checker uses each
packet’s original timestamps to verify the sequence above for each sender ID
on both hosts. Baseline and recovery still require matching capture order
across both directions.

Both failure profiles check event order across interfaces separately on
each host. Capture both interfaces with the same local clock and use
sufficient timestamp resolution to distinguish successive events. Use
`--key-file` for authenticated runs as in the baseline.

## Member loss and recovery

Start a fresh baseline with the reflector configured for
`--stateful-reflector --drop-replayed --reflected-control-max-count 3`.
Keep that reflector running. A controlled sender then takes over the same
source address and UDP port. The [scenario 13 fixture](../tests/netns/bond/reflector.rs)
generates the failure traffic in private namespaces. The offline checker
only reads the supplied evidence. It does not change host links.

Use `outage-0/` and `outage-1/` under the baseline directory, in the order
of the links in `run.json`. Keep the four named captures running throughout
each outage. On each host save `ip -j -s link show master bond0` as
`ROLE-before.json`, `ROLE-down.json`, `ROLE-held.json` and `ROLE-after.json`
in that outage directory. Substitute `sender` or `reflector` for `ROLE`.
Keep the same interfaces and counters across all phases.

The controlled sender uses the configured IDs at both ends. Set N to 10
for the first outage and 20 for the second. Use a two-probe baseline as in
the fixture, so the sequence numbers below are fresh. Each burst requests
two replies 400 ms apart with a Type 12 value of 12 bytes, no filters,
and a requested length equal to the UDP payload length of the request.

| Sender sequence | Action and expected evidence |
|---|---|
| N | After the before snapshot, send over the wrong member. Expect silence. Resend the identical request over the intended member and receive one reply. |
| N + 1 | On the intended member receive both copies of a healthy burst with distinct reflector sequences. |
| N + 2 | Request the same burst. After the first reply interrupt carrier and take both down snapshots. No second copy may arrive on either member. |
| N + 3 | Complete one exchange on the surviving member before the missing copy is due. |
| N + 4 | Start another exchange on the survivor after the deadline. Take both held snapshots before restoring carrier. |
| N + 5 | Restore the link. Verify a fresh exchange on that member and collect both after snapshots. |

```sh
python3 scripts/lag_evidence.py /path/to/run --profile recovery
```

The report includes the baseline and both outage records. The survivor
offsets measure time from the first interrupted reply to the N + 3 reply
and N + 4 request on the reflector host. The checker requires both snapshots
during the interruption to show the intended member down, its packet counters
unchanged between them, and traffic on the surviving member. Missing records,
counter resets, changed interface identity, extra UDP copies or incomplete
restoration fail the check. A NIC with delayed statistics may need a separate
measurement method if its snapshots cannot resolve these phases.

For physical qualification, repeat the clean run after restoration with
fresh processes. Retain the independent hardware evidence described above.
These profiles do not establish that physical ports were used or qualify
dynamic aggregation.
