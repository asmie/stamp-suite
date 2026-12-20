# Checking a two-member Linux bond

Use [lag_evidence.py](../scripts/lag_evidence.py) to compare a clean
[RFC 9534](conformance/rfc9534.md) run across two hosts. It reads four
classic Ethernet pcaps, two sets of port counters and the sender's JSON
summaries. It needs Python 3.10 or later and no capture privileges.
[Scenario 13](testing-netns.md#reflector-member-selection) exercises this
procedure on virtual links in CI. Physical NIC qualification remains open.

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

## Interpret the report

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

Keep negative cases separate. Record crossed probes and replies, removal
of each link in turn, continued operation of the other link and recovery.
Confirm that no copy migrates to the surviving link. Repeat the clean run
after restoration with fresh processes. The baseline report covers only
the uninterrupted run. Keep the physical rows in the conformance matrix
open pending review of the hardware and failure evidence.
