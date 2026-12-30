"""Exercise the Linux inventory CLI without opening sockets or touching host NICs."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import nic_inventory as nic


TIMESTAMPS = """Time stamping parameters for {name}:
Capabilities:
    hardware-transmit (SOF_TIMESTAMPING_TX_HARDWARE)
    software-transmit
    hardware-receive
    hardware-raw-clock
PTP Hardware Clock: 0
Hardware Transmit Timestamp Modes:
    off
    on
Hardware Receive Filter Modes:
    none
    all
    ptpv2-event
"""


class Inventory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        binary = root / "stamp-suite"
        binary.write_bytes(b"abc")
        for name in ("p0", "p1"):
            directory = root / name / "device"
            directory.mkdir(parents=True)
            (directory / "modalias").write_text("pci:v00008086d00001572\n")
        self.binary = str(binary)
        self.role, self.local, self.peer = "sender", "192.0.2.1", "192.0.2.2"
        self.interfaces = ["--interface", "p0"]
        self.link = dict(ifname="p0", flags=["UP", "LOWER_UP"], link_type="ether", mtu=1500,
                         addr_info=[{"local": "192.0.2.1"}, {"local": "2001:db8::1"}])
        self.route = dict(dev="p0")
        self.members = [dict(ifname=f"p{i}", ifindex=i + 1, master="bond0",
                             flags=["UP", "LOWER_UP", "SLAVE"]) for i in range(2)]
        self.ts = {name: TIMESTAMPS.format(name=name) for name in ("p0", "p1")}
        self.driver = "driver: test\nfirmware-version: 1.0\n"
        self.offloads = "Features for p0:\nrx-checksumming: on [fixed]\n"
        for context in (patch.object(nic, "NET", root),
                        patch.object(nic.platform, "system", return_value="Linux")):
            context.start()
            self.addCleanup(context.stop)

    def arguments(self):
        return ["--role", self.role, "--revision", "a" * 40, "--binary", self.binary,
                "--local", self.local, "--peer", self.peer, *self.interfaces]

    def command(self, args, **kwargs):
        self.assertEqual(kwargs["env"]["LC_ALL"], "C")
        self.assertLessEqual(kwargs["timeout"], 10)
        self.assertFalse(kwargs.get("shell"))
        if args == ("ip", "-j", "-d", "address", "show", "dev", self.link["ifname"]):
            output = json.dumps([self.link])
        elif args == ("ip", "-j", "route", "get", self.peer, "from", self.local):
            output = json.dumps([self.route])
        elif args == ("ip", "-j", "link", "show", "master", "bond0"):
            output = json.dumps(self.members)
        elif args[:1] == ("ethtool",):
            _, flag, name = args
            output = {"-T": self.ts[name], "-i": self.driver, "-k": self.offloads}[flag]
        else:
            self.fail(f"unexpected command {args}")
        return subprocess.CompletedProcess(args, 0, output, "")

    def inventory(self, expected, command=None):
        output = StringIO()
        with patch.object(nic.subprocess, "run", side_effect=self.command if command is None else command), \
                redirect_stdout(output):
            code = nic.main(self.arguments())
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], expected, report["reasons"])
        self.assertEqual(code, nic.EXIT[expected])
        return report

    def bond(self):
        self.interfaces = ["--interface", "bond0", "--members", "p0", "p1"]
        self.link.update(ifname="bond0", linkinfo=dict(info_kind="bond", info_data=dict(
            mode="balance-xor", xmit_hash_policy="layer3+4")))
        self.route["dev"] = "bond0"

    def test_single_nic_records_raw_evidence_and_hash(self):
        report = self.inventory("candidate")
        self.assertEqual(report["binary_sha256"],
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(report["declared_revision"], "a" * 40)
        self.assertEqual(report["link"], self.link)
        self.assertEqual(report["route"], self.route)
        port = report["ports"]["p0"]
        self.assertEqual(port["timestamping"]["phc"], 0)
        self.assertEqual(port["ethtool_T"], self.ts["p0"])
        self.assertEqual(port["ethtool_i"], self.driver)
        self.assertEqual(port["ethtool_k"], self.offloads)
        self.assertEqual(port["modalias"], "pci:v00008086d00001572")

    def test_ipv6_bond_checks_both_ports_even_if_first_lacks_support(self):
        self.role, self.local, self.peer = "reflector", "2001:db8::1", "2001:db8::2"
        self.bond()
        report = self.inventory("candidate")
        self.assertEqual(report["members"], self.members)
        self.assertEqual(report["role"], "reflector")
        self.ts["p0"] = self.ts["p0"].replace("Clock: 0", "Clock: none")
        self.ts["p1"] = self.ts["p1"].replace("    all\n", "")
        self.assertEqual(self.inventory("unsupported")["reasons"],
                         ["p0: missing PHC", "p1: missing RX all"])

    def test_partial_modes_cannot_qualify(self):
        for item in ["hardware-transmit", "hardware-receive", "hardware-raw-clock", "on", "all"]:
            with self.subTest(item=item):
                mode = "    " + item
                self.ts["p0"] = TIMESTAMPS.format(name="p0").replace(mode, mode + "-other")
                self.inventory("unsupported")

    def test_bad_first_port_retains_second_port_evidence(self):
        self.bond()
        self.ts["p0"] = "PTP Hardware Clock: unknown\n"
        self.ts["p1"] = self.ts["p1"].replace("Clock: 0", "Clock: none")
        report = self.inventory("unavailable")
        self.assertEqual(report["reasons"], ["p0: invalid PHC index", "p1: missing PHC"])
        self.assertEqual(report["ports"]["p1"]["ethtool_i"], self.driver)

    def test_missing_or_empty_binary_stops_before_querying_interfaces(self):
        binary = Path(self.binary)
        binary.write_bytes(b"")
        self.inventory("unavailable", [])
        self.binary = str(binary.with_name("missing"))
        self.inventory("unavailable", [])

    def test_wrong_interface_address_and_local_route(self):
        for route in [dict(dev="other"), dict(dev="p0", type="local")]:
            self.route = route
            self.assertNotIn("ports", self.inventory("fail"))
        self.route = dict(dev="p0")
        self.link["addr_info"][0]["tentative"] = True
        self.assertNotIn("route", self.inventory("fail"))

    def test_wrong_bond_hash_members_carrier_and_master(self):
        self.bond()
        for change in (dict(ifindex=2), dict(ifname="p2"), dict(master="other"),
                       dict(flags=["UP", "SLAVE"])):
            with self.subTest(change=change), patch.dict(self.members[0], change):
                self.assertNotIn("ports", self.inventory("fail"))
        self.link["linkinfo"]["info_data"]["xmit_hash_policy"] = "layer2"
        self.inventory("fail")

    def test_incomplete_or_unreadable_evidence(self):
        with patch.dict(self.ts, p0="PTP Hardware Clock: 1\n"):
            self.inventory("unavailable")
        with patch.object(self, "driver", "bad output"):
            self.inventory("unavailable")
        with patch.object(self, "offloads", "Features for p0:\n"):
            self.inventory("unavailable")
        for failure in (FileNotFoundError("ip"), subprocess.TimeoutExpired("ip", 10),
                        subprocess.CompletedProcess(["ip"], 1, "", "no route"),
                        subprocess.CompletedProcess(["ip"], 0, "invalid JSON", "")):
            with self.subTest(failure=failure):
                self.inventory("unavailable", [failure])

    def test_bad_arguments_rejected_before_collection(self):
        for flags in (["--members", "p1", "p1"], ["--members", "p0", "p1"],
                      ["--interface=-T"], ["--interface=../lo"], ["--revision", "HEAD"],
                      ["--peer", "192.0.2.1"], ["--peer", "2001:db8::2"], ["--local", "127.0.0.1"]):
            with self.subTest(flags=flags), redirect_stderr(StringIO()), \
                    patch.object(nic, "collect") as collect, self.assertRaises(SystemExit):
                nic.main(self.arguments() + flags)
            collect.assert_not_called()
