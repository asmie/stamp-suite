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
    events = []
    for pos in range(4):
        reply = pos % 2 == 1
        data = packet(link, pos // 2, reply, signed)
        if change and pos == change[0]:
            data = change[1](data)
        events.append((pos * 1000, reply, data))
    return trace_bytes(side, events)


def trace_bytes(side, events):
    # Different byte orders, clock origins and timestamp units per host.
    order, epoch, magic, scale = ((">", 100, 0xa1b2c3d4, 1000) if side == "sender"
                                  else ("<", 1, 0xa1b23c4d, 1_000_000))
    trace = struct.pack(order + "IHHIIII", magic, 2, 4, 0, 0, 65535, 1)
    for ms, reply, data in events:
        ports = (862, 49152) if reply else (49152, 862)
        udp = struct.pack("!HHHH", *ports, len(data) + 8, 0) + data
        ip = bytearray(20)
        ip[0], ip[9] = 0x45, 17
        struct.pack_into("!H", ip, 2, len(ip) + len(udp))
        ip[12:] = bytes([192, 0, 2, 1 + reply, 192, 0, 2, 2 - reply])
        frame = bytes(12) + b"\x08\x00" + ip + udp
        seconds, fraction = divmod(ms, 1000)
        trace += struct.pack(order + "IIII", epoch + seconds, fraction * scale,
                             len(frame), len(frame)) + frame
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


    def trace(self, directory, link, events):
        for role in lag.ROLES:
            path = directory / f"{role}-{link[role]}.pcap"
            path.write_bytes(trace_bytes(role, events))

    def crossed(self):
        for role in lag.ROLES:
            name = f"{role}-after.json"
            rows = json.loads((self.root / name).read_bytes())
            for row in rows:
                row["stats64"]["rx" if role == "sender" else "tx"]["packets"] += 1
            self.write(name, rows)
        for i, link in enumerate(LINKS):
            other = LINKS[1 - i]
            spoof = dict(other, reflector_id=link["reflector_id"])
            events = [(10, False, packet(link, 0, False, False)),
                      (20, True, packet(spoof, 0, True, False)),
                      (30, True, packet(link, 0, True, False)),
                      (40, False, packet(link, 1, False, False)),
                      (60, True, packet(other, 1, True, False))]
            self.trace(self.root, link, events)
        self.summaries([dict(row, packets_received=1, packets_lost=1) for row in self.rows])
        return events

    def test_crossed_replies_must_precede_learning_and_stay_lost_afterward(self):
        events = self.crossed()
        report = lag.analyze(self.root, profile="crossed-replies")
        self.assertEqual(report["crossed_replies_verified"], 4)
        events[1] = (30, *events[1][1:])
        self.trace(self.root, LINKS[1], events)
        with self.assertRaisesRegex(ValueError, "event order"):
            lag.analyze(self.root, profile="crossed-replies")
        self.summaries(self.rows)
        with self.assertRaisesRegex(ValueError, "packets_received"):
            lag.analyze(self.root, profile="crossed-replies")

    def test_crossed_in_flight_datagrams_keep_both_host_timestamps(self):
        events = self.crossed()
        # The last reply for member 0 crosses the second request for member 1.
        # The reflector sees member 0's request at 40 and replies on link 1 at 45.
        # Member 1's request arrives at 50 and its reply leaves on link 0 at 60.
        path = self.root / "reflector-r1.pcap"
        reversed_tail = events[:3] + [(45, *events[4][1:]), (50, *events[3][1:])]
        path.write_bytes(trace_bytes("reflector", reversed_tail))
        report = lag.analyze(self.root, profile="crossed-replies")
        self.assertEqual(report["crossed_replies_verified"], 4)
        self.assertEqual(len(report["pcap_sha256"]), 4)

        # A crossed reply preceding its own request on just one host is invalid.
        reversed_tail[3] = (35, *events[4][1:])
        path.write_bytes(trace_bytes("reflector", reversed_tail))
        with self.assertRaisesRegex(ValueError, "event order"):
            lag.analyze(self.root, profile="crossed-replies")

    def test_crossed_requires_each_direction_in_order_and_byte_exact(self):
        events = self.crossed()
        changed = events[4][2][:-1] + bytes([events[4][2][-1] ^ 1])
        for bad in (events[:-1], events + [events[-1]], events[:-1] + [events[1]],
                    events[:-1] + [(60, False, events[4][2])],
                    events[:-1] + [(60, True, changed)],
                    [events[0], events[2], events[1], *events[3:]]):
            for role, name in (("sender", "s1"), ("reflector", "r1")):
                path = self.root / f"{role}-{name}.pcap"
                path.write_bytes(trace_bytes(role, bad))
                with self.subTest(role=role, bad=bad), self.assertRaises(ValueError):
                    lag.analyze(self.root, profile="crossed-replies")
                path.write_bytes(trace_bytes(role, events))

    def outages(self):
        for failed in range(2):
            directory = self.root / f"outage-{failed}"
            directory.mkdir()
            member, survivor = LINKS[failed], LINKS[1 - failed]
            for role in lag.ROLES:
                for phase, delta in (("before", 0), ("down", 5), ("held", 7), ("after", 10)):
                    rows = json.loads((self.root / f"{role}-after.json").read_bytes())
                    for i, row in enumerate(rows):
                        step = delta
                        if phase in ("down", "held") and i == failed:
                            row["flags"] = ["UP", "NO-CARRIER", "SLAVE"]
                            step = 5
                        for direction in ("rx", "tx"):
                            row["stats64"][direction]["packets"] += 10 * failed + step
                    self.write(directory / f"{role}-{phase}.json", rows)
            base = 10 * (failed + 1)

            def event(ms, offset, reply=False):
                link = survivor if offset in (3, 4) else member
                data = packet(link, base + offset, reply, False)
                if offset in (1, 2):
                    data += struct.pack("!BBHHHII", 0 if reply else 128, 12, 12,
                                        68, 2, 400_000_000, 0)
                    if reply:
                        data = struct.pack("!I", ms) + data[4:]
                return ms, reply, data

            main = [event(10, 0), event(11, 0, True), event(20, 1), event(21, 1, True),
                    event(421, 1, True), event(500, 2), event(501, 2, True),
                    event(1200, 5), event(1201, 5, True)]
            live = [event(1, 0), event(510, 3), event(511, 3, True),
                    event(1100, 4), event(1101, 4, True)]
            self.trace(directory, member, main)
            self.trace(directory, survivor, live)
        return directory, main, live

    def test_recovery_requires_both_outages_and_a_clean_survivor(self):
        directory, main, live = self.outages()
        report = lag.analyze(self.root, profile="recovery")
        self.assertEqual([o["failed_member"] for o in report["outages"]], LINKS)
        self.assertEqual(report["outages"][0]["survivor_offsets_ns"], [10_000_000, 599_000_000])
        for bad, reason in ((live[1:], "incomplete"), (live + [main[6]], "rerouted"),
                            ([(15, *live[0][1:])] + live[1:], "event order"),
                            (live[:3] + [(600, *live[3][1:])] + live[4:], "bracket")):
            self.trace(directory, LINKS[0], bad)
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                lag.analyze(self.root, profile="recovery")
        self.trace(directory, LINKS[0], live)
        for bad in (main[:-2], main[:4] + [(421, *main[3][1:])] + main[5:]):
            self.trace(directory, LINKS[1], bad)
            with self.assertRaises(ValueError):
                lag.analyze(self.root, profile="recovery")

    def test_recovery_requires_carrier_and_counter_evidence_at_both_ends(self):
        directory, _, _ = self.outages()
        for role in lag.ROLES:
            path = directory / f"{role}-held.json"
            original = path.read_bytes()
            for field in ("carrier", "survivor", "inactive", "replacement"):
                rows = json.loads(original)
                if field == "carrier":
                    rows[1]["flags"] = ["UP", "LOWER_UP", "SLAVE"]
                elif field == "survivor":
                    rows[0]["stats64"]["tx"]["packets"] -= 1
                elif field == "inactive":
                    rows[1]["stats64"]["rx"]["packets"] += 1
                else:
                    rows[1]["ifindex"] = 99
                self.write(path, rows)
                with self.subTest(role=role, field=field), self.assertRaises(ValueError):
                    lag.analyze(self.root, profile="recovery")
            path.write_bytes(original)
