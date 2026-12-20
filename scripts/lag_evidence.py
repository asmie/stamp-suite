#!/usr/bin/env python3
"""Check one two-member STAMP baseline. See doc/testing-lag.md for the profile."""

import argparse
import hashlib
import hmac
from ipaddress import ip_address
import json
from pathlib import Path
import re
import struct

if __package__:
    from .interop_stamp import digest, parse_tlvs, require
else:
    from interop_stamp import digest, parse_tlvs, require


ROLES = ("sender", "reflector")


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


def port_deltas(before, after, names, count):
    """ip -j -s link show master BOND. Counters include background traffic."""
    def snapshot(rows):
        ports = {row["ifname"]: row for row in rows}
        require(len(rows) == 2 and ports.keys() == names, "unexpected bond membership")
        require(len({row["ifindex"] for row in rows}) == 2, "duplicate interface index")
        require(len({row["master"] for row in rows}) == 1, "different bond masters")
        for row in rows:
            integer(row["ifindex"], "interface index", 1, 2**31 - 1)
            require(row["master"] and {"UP", "LOWER_UP", "SLAVE"} <= set(row["flags"]),
                    f'{row["ifname"]}: expected a live bond member')
        return ports

    first, last = snapshot(before), snapshot(after)
    deltas = {}
    for name in sorted(names):
        for field in ("ifindex", "master", "address"):
            require(first[name][field] == last[name][field], f"{name}: changed {field}")
        deltas[name] = {}
        for direction in ("rx", "tx"):
            start, end = (integer(table[name]["stats64"][direction]["packets"],
                                  "packet counter", 0, 2**64 - 1) for table in (first, last))
            require(end - start >= count, f"{name}: insufficient {direction} packet delta")
            deltas[name][direction] = end - start
    return deltas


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
    orders = {bytes.fromhex(magic): order for magic, order in (
        ("d4c3b2a1", "<"), ("4d3cb2a1", "<"), ("a1b2c3d4", ">"), ("a1b23c4d", ">"))}
    order = orders.get(header[:4])
    require(len(header) == 24 and order, "bad classic pcap header")
    major, minor, snap, link = struct.unpack_from(order + "HH8xII", header, 4)
    require((major, minor, link) == (2, 4, 1), "expected Ethernet pcap 2.4")
    while record := read(16):
        require(len(record) == 16, "incomplete pcap record header")
        size, wire = struct.unpack_from(order + "II", record, 8)
        require(0 < size == wire <= min(snap, 65535 + 54), "invalid pcap record size")
        frame = read(size)
        require(len(frame) == size, "truncated capture")
        packet = datagram(frame)
        if packet is not None:
            yield packet


def verify_wire(data, run, link, key, seq, reply):
    base, ssid, echo = (112, 26, 48) if key else (44, 14, 24)
    require(len(data) >= base, "short STAMP packet")
    require(int.from_bytes(data[ssid:ssid + 2], "big") == run["ssid"], "wrong SSID")
    offset = echo if reply else 0
    require(int.from_bytes(data[offset:offset + 4], "big") == seq, "wrong sender sequence")
    fields = parse_tlvs(data, base)
    require(list(fields) == ([11, 8] if key else [11]), "unexpected TLV layout")
    require(all(flags == (0 if reply else 0x80) for flags, _, _ in fields.values()),
            "unexpected TLV flags")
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


def check_link(root, run, link, peers, key):
    names = [f"{role}-{link[role]}.pcap" for role in ROLES]
    hashes = [hashlib.sha256(), hashlib.sha256()]
    with (root / names[0]).open("rb") as a, (root / names[1]).open("rb") as b:
        pairs = zip(packets(a, hashes[0]), packets(b, hashes[1]), strict=True)
        for seq in range(run["count"]):
            for reply in (False, True):
                pair = next(pairs, None)
                require(pair is not None, "missing request or reply")
                require(pair[0] == pair[1], "endpoint captures disagree")
                src, dst, data = pair[0]
                require((src, dst) == (peers[::-1] if reply else peers), "wrong UDP endpoints")
                stamp = verify_wire(data, run, link, key, seq, reply)
                if reply:
                    require(stamp == sent, "wrong echoed timestamp or error estimate")
                else:
                    sent = stamp
        require(next(pairs, None) is None, "extra packets")
    require(hashes[0].digest() != hashes[1].digest(), "identical capture files")
    return dict(zip(names, (h.hexdigest() for h in hashes)))


def analyze(root, key=None):
    def load(name):
        return json.loads((root / name).read_bytes())

    run = load("run.json")
    peers = manifest(run, key)
    count = run["count"]
    ports = {}
    for role in ROLES:
        ports[role] = port_deltas(load(f"{role}-before.json"), load(f"{role}-after.json"),
                                  {link[role] for link in run["links"]}, count)
    targets = {f'{peers[1][0]}#{link["sender_id"]}' for link in run["links"]}
    with (root / "sender.json").open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            require(row["type"] == "summary" and row["target"] in targets,
                    "unexpected or duplicate sender summary")
            targets.remove(row["target"])
            for field, expected in (("packets_sent", count), ("packets_received", count),
                                    ("packets_lost", 0)):
                integer(row[field], field, expected, expected)
    require(not targets, "missing sender summary")
    hashes = {}
    for link in run["links"]:
        try:
            hashes.update(check_link(root, run, link, peers, key))
        except ValueError as exc:
            raise ValueError(f'{link["sender"]} / {link["reflector"]}: {exc}') from exc
    return {"profile": "two-member-baseline-v1", "run": run, "packet_deltas": ports,
            "exchanges_verified": 2 * count, "pcap_sha256": hashes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--key-file", type=Path, help="authenticated mode, hex text only")
    args = parser.parse_args()
    try:
        key = None
        if args.key_file:
            key = bytes.fromhex(args.key_file.read_text(encoding="ascii").strip())
        report = analyze(args.directory, key)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
