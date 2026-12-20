"""Small two-host traces for the offline RFC 9534 evidence checker."""
import hmac
import json
from pathlib import Path
import struct
import tempfile
import unittest

from scripts import lag_evidence as lag


KEY = bytes(range(32))
LINKS = [
    dict(sender="s0", sender_id=31, reflector="r0", reflector_id=444),
    dict(sender="s1", sender_id=12, reflector="r1", reflector_id=555),
]


def packet(link, seq, reply, signed):
    payload = bytearray(112 if signed else 44)
    struct.pack_into("!I", payload, 0, seq + 50 if reply else seq)
    struct.pack_into("!H", payload, 26 if signed else 14, 7)
    if reply:
        struct.pack_into("!I", payload, 48 if signed else 24, seq)
        offset = 64 if signed else 28
    else:
        offset = 16 if signed else 4
    struct.pack_into("!QH", payload, offset, seq + 12345, 1)
    flags = 0 if reply else 128
    ids = struct.pack("!BBHHH", flags, 11, 4, link["sender_id"],
                      link["reflector_id"] if reply or seq else 0)
    if signed:
        payload[96:] = hmac.digest(KEY, payload[:96], "sha256")[:16]
        tag = hmac.digest(KEY, payload[:4] + ids, "sha256")[:16]
        ids += struct.pack("!BBH", flags, 8, 16) + tag
    return bytes(payload) + ids


def pcap(link, side, signed, change=None):
    # Use different byte orders and capture times on the two hosts.
    order = ">" if side == "sender" else "<"
    trace = struct.pack(order + "IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for pos in range(4):
        reply = pos % 2 == 1
        data = packet(link, pos // 2, reply, signed)
        if change and pos == change[0]:
            data = change[1](data)
        ports = (862, 49152) if reply else (49152, 862)
        udp = struct.pack("!HHHH", *ports, len(data) + 8, 0) + data
        ip = bytearray(20)
        ip[0], ip[9] = 0x45, 17
        struct.pack_into("!H", ip, 2, len(ip) + len(udp))
        ip[12:] = bytes([192, 0, 2, 1 + reply, 192, 0, 2, 2 - reply])
        frame = bytes(12) + b"\x08\x00" + ip + udp
        trace += struct.pack(order + "IIII", pos + 1, 0, len(frame), len(frame)) + frame
    return trace


class Evidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.run = dict(sender="192.0.2.1:49152", reflector="192.0.2.2:862",
                        count=2, ssid=7, mode="open", links=LINKS)
        self.write("run.json", self.run)
        for role in lag.ROLES:
            for phase, count in (("before", 3), ("after", 5)):
                rows = [dict(ifname=link[role], master="bond0", ifindex=i + 1, address="bond-mac",
                             flags=["UP", "LOWER_UP", "SLAVE"],
                             stats64={"rx": {"packets": count}, "tx": {"packets": count + i}})
                        for i, link in enumerate(LINKS)]
                self.write(f"{role}-{phase}.json", rows)
            self.captures(role)
        self.rows = [dict(type="summary", target=f'192.0.2.2#{link["sender_id"]}',
                          packets_sent=2, packets_received=2, packets_lost=0)
                     for link in LINKS]
        self.summaries(self.rows)

    def summaries(self, rows):
        (self.root / "sender.json").write_text("".join(json.dumps(r) + "\n" for r in rows))

    def write(self, name, obj):
        (self.root / name).write_text(json.dumps(obj))

    def captures(self, role, change=None):
        for link in LINKS:
            path = self.root / f"{role}-{link[role]}.pcap"
            path.write_bytes(pcap(link, role, self.run["mode"] == "authenticated", change))

    def test_open_baseline(self):
        report = lag.analyze(self.root)
        self.assertEqual(report["exchanges_verified"], 4)
        self.assertEqual(len(report["pcap_sha256"]), 4)
        self.assertEqual(report["packet_deltas"]["reflector"]["r0"], {"rx": 2, "tx": 2})

    def test_signed_requires_matching_key_and_both_tags_in_both_directions(self):
        self.run["mode"] = "authenticated"
        self.write("run.json", self.run)
        for role in lag.ROLES:
            self.captures(role)
        self.assertEqual(lag.analyze(self.root, KEY)["exchanges_verified"], 4)
        for key in (None, b"", bytes(32)):
            with self.assertRaises(ValueError):
                lag.analyze(self.root, key)
        for pos in (0, 1):
            for index, reason in ((96, "base HMAC"), (124, "TLV HMAC")):
                def corrupt(data):
                    return data[:index] + bytes([data[index] ^ 1]) + data[index + 1:]
                for role in lag.ROLES:
                    self.captures(role, (pos, corrupt))
                with self.assertRaisesRegex(ValueError, reason):
                    lag.analyze(self.root, KEY)

    def test_matching_captures_still_require_valid_exchanges(self):
        for pos, index, reason in ((0, 14, "SSID"), (0, 51, "member IDs"), (1, 24, "sequence"),
                                   (1, 28, "echoed"), (1, 44, "flags"), (2, 51, "member IDs")):
            def corrupt(data):
                return data[:index] + bytes([data[index] ^ 1]) + data[index + 1:]
            for role in lag.ROLES:
                self.captures(role, (pos, corrupt))
            with self.subTest(pos=pos, index=index), self.assertRaisesRegex(ValueError, reason):
                lag.analyze(self.root)

    def test_crossed_reused_or_truncated_capture(self):
        path = self.root / "reflector-r0.pcap"
        original = path.read_bytes()
        for bad in ((self.root / "reflector-r1.pcap").read_bytes(),
                    (self.root / "sender-s0.pcap").read_bytes(),
                    original[:-1], original[:24], original + b"x", original + original[24:]):
            path.write_bytes(bad)
            with self.assertRaises(ValueError):
                lag.analyze(self.root)

    def test_members_and_port_counters(self):
        path = self.root / "sender-after.json"
        original = path.read_bytes()
        for change in ({"ifindex": 99}, {"master": "other"}, {"ifname": "s1"},
                       {"flags": ["UP", "SLAVE"]},
                       {"stats64": {"rx": {"packets": 4}, "tx": {"packets": 5}}},
                       {"stats64": {"rx": {"packets": 5}, "tx": {"packets": 0}}}):
            rows = json.loads(original)
            rows[0].update(change)
            self.write(path.name, rows)
            with self.subTest(change=change), self.assertRaises(ValueError):
                lag.analyze(self.root)

    def test_ambiguous_or_incomplete_run(self):
        for change in ({"count": 1}, {"count": 3}, {"ssid": True},
                       {"sender": "192.0.2.1:49153"}, {"links": LINKS[:1]},
                       {"links": [LINKS[0], dict(LINKS[1], sender_id=31)]},
                       {"links": [LINKS[0], dict(LINKS[1], reflector="r0")]}):
            self.write("run.json", dict(self.run, **change))
            with self.subTest(change=change), self.assertRaises(ValueError):
                lag.analyze(self.root)

    def test_sender_must_accept_all_replies_on_both_links(self):
        for rows in (self.rows[:1], self.rows + self.rows,
                     [self.rows[0], dict(self.rows[1], packets_received=1)]):
            self.summaries(rows)
            with self.assertRaises(ValueError):
                lag.analyze(self.root)
