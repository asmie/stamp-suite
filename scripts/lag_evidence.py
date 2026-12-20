#!/usr/bin/env python3
"""Check two-member STAMP captures, counters and failure cases. See doc/testing-lag.md for the profile."""

import argparse
from collections import deque
import hashlib
import hmac
from ipaddress import ip_address
import json
from pathlib import Path
import re
import struct
from typing import NamedTuple

if __package__:
    from .interop_stamp import digest, parse_tlvs, require
else:
    from interop_stamp import digest, parse_tlvs, require


ROLES = ("sender", "reflector")
PROFILES = ("baseline", "crossed-replies", "recovery")
BURST_NS = 400_000_000
PCAP_FORMATS = {
    bytes.fromhex("d4c3b2a1"): ("<", 1000), bytes.fromhex("4d3cb2a1"): ("<", 1),
    bytes.fromhex("a1b2c3d4"): (">", 1000), bytes.fromhex("a1b23c4d"): (">", 1),
}


def integer(value, label, low=0, high=65535):
    require(type(value) is int and low <= value <= high, f"invalid {label}")
    return value


def endpoint(value):
    host, _, port = value.rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    addr = ip_address(host)
    require(not addr.is_unspecified and not addr.is_multicast and "%" not in host,
            "expected concrete unicast endpoints without zones")
    return addr, integer(int(port), "port", 1)


def manifest(run, key):
    require(set(run) == {"sender", "reflector", "ssid", "count", "mode", "links"},
            "unexpected run fields")
    peers = tuple(endpoint(run[role]) for role in ROLES)
    require(peers[0][0].version == peers[1][0].version and peers[0][0] != peers[1][0],
            "expected distinct peers of one IP family")
    integer(run["count"], "probes per link", 2, 2**32 - 1)
    integer(run["ssid"], "SSID")
    if key is not None:
        require(len(key) >= 16, "expected at least 16 key bytes")
    require(run["mode"] == ("authenticated" if key is not None else "open"),
            "provide a hex key file only for authenticated runs")
    links = run["links"]
    require(isinstance(links, list) and len(links) == 2, "expected exactly two links")
    for link in links:
        require(set(link) == {"sender", "sender_id", "reflector", "reflector_id"},
                "unexpected link fields")
    for role in ROLES:
        for link in links:
            integer(link[role + "_id"], role + " ID", 1)
            require(re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", link[role]), "invalid interface")
        for field in (role, role + "_id"):
            require(links[0][field] != links[1][field], f"duplicate {field}")
    return peers


def snapshot(rows, names, down=None):
    """ip -j -s link show master BOND. Require the exact expected carrier state."""
    ports = {row["ifname"]: row for row in rows}
    require(len(rows) == 2 and ports.keys() == names, "unexpected bond membership")
    require(len({row["ifindex"] for row in rows}) == 2, "duplicate interface index")
    require(len({row["master"] for row in rows}) == 1, "different bond masters")
    for name, row in ports.items():
        integer(row["ifindex"], "interface index", 1, 2**31 - 1)
        flags = set(row["flags"])
        require(row["master"] and "SLAVE" in flags, f"{name}: expected a bond member")
        if name == down:
            require("LOWER_UP" not in flags and ("NO-CARRIER" in flags or "UP" not in flags),
                    f"{name}: missing carrier loss")
        else:
            require({"UP", "LOWER_UP"} <= flags and "NO-CARRIER" not in flags,
                    f"{name}: expected a live bond member")
    return ports


def port_deltas(first, last, minimum):
    """Lower bounds are per port and direction. Counters include background traffic."""
    deltas = {}
    for name in sorted(first):
        for field in ("ifindex", "master", "address"):
            require(first[name][field] == last[name][field], f"{name}: changed {field}")
        deltas[name] = {}
        for direction in ("rx", "tx"):
            start, end = (integer(table[name]["stats64"][direction]["packets"],
                                  "packet counter", 0, 2**64 - 1) for table in (first, last))
            require(end - start >= minimum[name][direction],
                    f"{name}: insufficient {direction} packet delta")
            deltas[name][direction] = end - start
    return deltas


def counters(root, role, links, phase, down=None):
    rows = json.loads((root / f"{role}-{phase}.json").read_bytes())
    return snapshot(rows, {link[role] for link in links}, down)


def traffic(role, requests, replies):
    rx, tx = (replies, requests) if role == "sender" else (requests, replies)
    return {"rx": rx, "tx": tx}


def datagram(frame):
    """Untagged Ethernet, IPv4 without options or IPv6 without extensions."""
    require(len(frame) >= 14, "short Ethernet frame")
    ether = frame[12:14]
    ip = frame[14:]
    if ether == b"\x08\x00":
        require(len(ip) >= 20 and ip[0] == 0x45, "expected plain IPv4")
        require(int.from_bytes(ip[6:8], "big") & 0x3fff == 0, "fragmented IPv4")
        size = int.from_bytes(ip[2:4], "big")
        src, dst, udp = ip[12:16], ip[16:20], ip[20:]
        require(ip[9] == 17 and size == len(ip), "expected IPv4 UDP")
    else:
        require(ether == b"\x86\xdd" and len(ip) >= 40 and ip[0] >> 4 == 6,
                "expected Ethernet IP capture")
        if ip[6] == 58 or (ip[6] == 0 and ip[24] == 0xff and ip[40:41] == b"\x3a"):
            # The namespace fixture also captures neighbor and multicast control.
            return None
        src, dst, udp = ip[8:24], ip[24:40], ip[40:]
        require(ip[6] == 17 and int.from_bytes(ip[4:6], "big") == len(udp),
                "expected IPv6 UDP")
    require(len(udp) >= 8, "short UDP datagram")
    sport, dport, size = struct.unpack_from("!HHH", udp)
    require(size == len(udp), "incorrect UDP length")
    return (ip_address(src), sport), (ip_address(dst), dport), udp[8:]


def packets(stream, checksum):
    """Read one full classic pcap record at a time, including nanosecond files."""
    def read(n):
        data = stream.read(n)
        checksum.update(data)
        return data

    header = read(24)
    require(len(header) == 24 and header[:4] in PCAP_FORMATS, "bad classic pcap header")
    order, scale = PCAP_FORMATS[header[:4]]
    major, minor, snap, link = struct.unpack_from(order + "HH8xII", header, 4)
    require((major, minor, link) == (2, 4, 1), "expected Ethernet pcap 2.4")
    while record := read(16):
        require(len(record) == 16, "incomplete pcap record header")
        seconds, fraction, size, wire = struct.unpack(order + "IIII", record)
        require(fraction * scale < 10**9, "invalid pcap timestamp")
        require(0 < size == wire <= min(snap, 65535 + 54), "invalid pcap record size")
        frame = read(size)
        require(len(frame) == size, "truncated capture")
        packet = datagram(frame)
        if packet is not None:
            yield packet, seconds * 10**9 + fraction * scale


def verify_wire(data, run, link, key, seq, reply, *, peer_id=None, burst=False):
    base, ssid, echo = (112, 26, 48) if key else (44, 14, 24)
    require(len(data) >= base, "short STAMP packet")
    require(int.from_bytes(data[ssid:ssid + 2], "big") == run["ssid"], "wrong SSID")
    offset = echo if reply else 0
    require(int.from_bytes(data[offset:offset + 4], "big") == seq, "wrong sender sequence")
    fields = parse_tlvs(data, base)
    expected = [11, 12] if burst else [11]
    if key:
        expected.append(8)
    require(list(fields) == expected, "unexpected TLV layout")
    if burst:
        control = struct.pack("!HHII", len(data), 2, BURST_NS, 0)
        require(fields[12][1] == control, "wrong burst parameters")
    require(all(flags == (0 if reply else 0x80) for flags, _, _ in fields.values()),
            "unexpected TLV flags")
    if peer_id is None:
        peer_id = link["reflector_id"] if reply or seq else 0
    require(fields[11][1] == struct.pack("!HH", link["sender_id"], peer_id),
            "wrong member IDs or missing peer learning")
    if key:
        require(hmac.compare_digest(data[96:112], digest(key, data[:96])), "bad base HMAC")
        _, tag, pos = fields[8]
        require(hmac.compare_digest(tag, digest(key, data[:4] + data[base:pos])), "bad TLV HMAC")
    timestamp = (64 if key else 28) if reply else ssid - 10
    require(any(data[timestamp:timestamp + 8]), "zero sender timestamp")
    return data[timestamp:timestamp + 10]


class Observation(NamedTuple):
    reply: bool
    data: bytes
    times: tuple[int, int]  # Sender and reflector host clocks, never subtracted from each other.


def crossed_pairs(sender, reflector, peers):
    """Align the two directions separately, retaining the original timestamps."""
    # Exactly two probes and three replies per cable. Bound the queues even
    # for malformed input, and never search past a mismatch in one direction.
    queues = {peers: deque(), peers[::-1]: deque()}
    for packet, timestamp in reflector:
        direction = packet[:2]
        require(direction in queues, "wrong UDP endpoints")
        queue = queues[direction]
        require(len(queue) < (2 if direction == peers else 3), "extra crossed packet")
        queue.append((packet, timestamp))
    require(len(queues[peers]) == 2 and len(queues[peers[::-1]]) == 3,
            "incomplete crossed trace")
    for packet, timestamp in sender:
        queue = queues.get(packet[:2])
        require(queue, "unexpected crossed packet or wrong UDP endpoints")
        yield (packet, timestamp), queue.popleft()
    require(not any(queues.values()), "incomplete crossed trace")


def observations(root, link, peers, hashes, *, crossed=False):
    names = [f"{role}-{link[role]}.pcap" for role in ROLES]
    checksums = [hashlib.sha256(), hashlib.sha256()]
    with (root / names[0]).open("rb") as a, (root / names[1]).open("rb") as b:
        sender, reflector = packets(a, checksums[0]), packets(b, checksums[1])
        pairs = (crossed_pairs(sender, reflector, peers) if crossed
                 else zip(sender, reflector, strict=True))
        for (packet, left), (other, right) in pairs:
            require(packet == other, "endpoint captures disagree")
            src, dst, data = packet
            require((src, dst) in (peers, peers[::-1]), "wrong UDP endpoints")
            yield Observation(src == peers[1], data, (left, right))
    require(checksums[0].digest() != checksums[1].digest(), "identical capture files")
    hashes.update(zip(names, (h.hexdigest() for h in checksums)))


def check_link(root, run, link, peers, key, hashes):
    trace = observations(root, link, peers, hashes)
    for seq in range(run["count"]):
        for reply in (False, True):
            packet = next(trace, None)
            require(packet is not None and packet.reply == reply, "missing request or reply")
            stamp = verify_wire(packet.data, run, link, key, seq, reply)
            if reply:
                require(stamp == sent, "wrong echoed timestamp or error estimate")
            else:
                sent = stamp
    require(next(trace, None) is None, "extra packets")


def capture(root, link, peers, hashes, expected):
    # Failure traces have fixed, small sizes. Bound even a malformed capture.
    records = []
    for packet in observations(root, link, peers, hashes):
        require(len(records) < expected, "extra packets or rerouted copy")
        records.append(packet)
    require(len(records) == expected, "incomplete failure trace")
    return records


def ordered(*packets):
    for first, last in zip(packets, packets[1:]):
        require(all(a < b for a, b in zip(first.times, last.times)),
                "wrong or ambiguous event order")


def check_crossed(root, run, peers, key, hashes):
    """The first reply crosses before learning, the second crosses after learning."""
    links = run["links"]
    require(run["count"] == 2, "crossed replies require exactly two probes per member")
    traces = [list(observations(root, link, peers, hashes, crossed=True)) for link in links]
    for i, link in enumerate(links):
        # The two members run concurrently. Only order events for the same sender ID.
        def for_member(index):
            offset = (112 if key else 44) + 4
            return [p for p in traces[index]
                    if p.data[offset:offset + 2] == struct.pack("!H", link["sender_id"])]

        local, crossed = for_member(i), for_member(1 - i)
        require([p.reply for p in local] == [False, True, False] and
                [p.reply for p in crossed] == [True, True], "unexpected crossed reply path")
        first, valid, second = local
        ordered(first, crossed[0], valid, second, crossed[1])
        for seq, request in enumerate((first, second)):
            sent = verify_wire(request.data, run, link, key, seq, False)
            peer = links[1 - i] if seq == 0 else link
            stamp = verify_wire(crossed[seq].data, run, link, key, seq, True,
                                peer_id=peer["reflector_id"])
            require(stamp == sent, "wrong crossed echo")
            if seq == 0:
                require(verify_wire(valid.data, run, link, key, 0, True) == sent,
                        "wrong accepted echo")


def outage_counters(root, role, links, failed):
    member = links[failed][role]
    survivor = links[1 - failed][role]
    before = counters(root, role, links, "before")
    down = counters(root, role, links, "down", member)
    held = counters(root, role, links, "held", member)
    after = counters(root, role, links, "after")
    idle = traffic(role, 0, 0)
    previous = root.parent if failed == 0 else root.parent / "outage-0"
    port_deltas(counters(previous, role, links, "after"), before,
                {member: idle, survivor: idle})
    during = port_deltas(down, held, {member: idle, survivor: traffic(role, 2, 2)})
    require(during[member] == idle, f"{member}: packet activity during carrier loss")
    return {
        "before_loss": port_deltas(before, down, {
            member: traffic(role, 3, 4), survivor: traffic(role, 1, 0)}),
        "during_loss": during,
        "restored": port_deltas(held, after, {member: traffic(role, 1, 1), survivor: idle}),
    }


def check_outage(root, run, peers, key, failed):
    links = run["links"]
    member, survivor = links[failed], links[1 - failed]
    ports = {role: outage_counters(root, role, links, failed) for role in ROLES}
    hashes = {}
    main = capture(root, member, peers, hashes, 9)
    live = capture(root, survivor, peers, hashes, 5)
    ordered(live[0], *main[:7], *live[1:], *main[7:])
    require(not live[0].reply and live[0].data == main[0].data, "missing crossed request")
    base = 10 * (failed + 1)

    def exchange(link, offset, request, *replies):
        require(not request.reply and all(r.reply for r in replies), "wrong packet direction")
        burst = offset in (1, 2)
        stamp = verify_wire(request.data, run, link, key, base + offset, False, burst=burst)
        for reply in replies:
            echo = verify_wire(reply.data, run, link, key, base + offset, True, burst=burst)
            require(echo == stamp, "wrong outage echo")

    exchange(member, 0, *main[:2])
    exchange(member, 1, *main[2:5])
    require(main[3].data[:4] != main[4].data[:4], "duplicated control response")
    exchange(member, 2, *main[5:7])
    exchange(survivor, 3, *live[1:3])
    exchange(survivor, 4, *live[3:])
    exchange(member, 5, *main[7:])
    # Both survivor exchanges must bracket the missing copy on the reflector clock.
    gaps = [p.times[1] - main[6].times[1] for p in (live[2], live[3])]
    require(gaps[0] < BURST_NS < gaps[1],
            "survivor traffic does not bracket the missing copy")
    return {"failed_member": member, "packet_deltas": ports, "pcap_sha256": hashes,
            "burst_interval_ns": BURST_NS, "survivor_offsets_ns": gaps}


def analyze(root, key=None, profile="baseline"):
    require(profile in PROFILES, "unknown LAG profile")
    run = json.loads((root / "run.json").read_bytes())
    peers = manifest(run, key)
    count = run["count"]
    crossed = profile == "crossed-replies"
    received = 1 if crossed else count
    ports = {}
    for role in ROLES:
        before = counters(root, role, run["links"], "before")
        after = counters(root, role, run["links"], "after")
        minimum = traffic(role, count, 3 if crossed else count)
        ports[role] = port_deltas(before, after, {name: minimum for name in before})
    targets = {f'{peers[1][0]}#{link["sender_id"]}' for link in run["links"]}
    with (root / "sender.json").open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            require(row["type"] == "summary" and row["target"] in targets,
                    "unexpected or duplicate sender summary")
            targets.remove(row["target"])
            for field, expected in (("packets_sent", count), ("packets_received", received),
                                    ("packets_lost", count - received)):
                integer(row[field], field, expected, expected)
    require(not targets, "missing sender summary")
    hashes = {}
    report = {"profile": f"two-member-{profile}-v1", "run": run, "packet_deltas": ports,
              "exchanges_verified": 2 * received, "pcap_sha256": hashes}
    if crossed:
        check_crossed(root, run, peers, key, hashes)
        report["crossed_replies_verified"] = 4
        return report
    for link in run["links"]:
        try:
            check_link(root, run, link, peers, key, hashes)
        except ValueError as exc:
            raise ValueError(f'{link["sender"]} / {link["reflector"]}: {exc}') from exc
    if profile == "recovery":
        report["outages"] = [check_outage(root / f"outage-{i}", run, peers, key, i)
                             for i in range(2)]
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--profile", choices=PROFILES, default="baseline")
    parser.add_argument("--key-file", type=Path, help="authenticated mode, hex text only")
    args = parser.parse_args()
    try:
        key = None
        if args.key_file:
            key = bytes.fromhex(args.key_file.read_text(encoding="ascii").strip())
        report = analyze(args.directory, key, args.profile)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
