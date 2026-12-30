"""Local clock measurements with deterministic PHC and inventory fixtures."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import call, patch

from scripts import clock_evidence as clocks
from scripts.tests.test_nic_inventory import TIMESTAMPS


class Sampling(unittest.TestCase):
    def test_signed_offset_odd_width_and_large_timestamps(self):
        t = 1_800_000_000_000_000_000
        samples = [(t, t - 10, t + 10), (t + 20, t + 17, t + 25)]
        result = clocks.analyze(samples, 0)
        self.assertEqual(result["best_sample"], 1)
        self.assertEqual(result["phc_minus_system_ns"], -5)
        self.assertEqual(result["read_uncertainty_ns"], 3)
        self.assertEqual(result["all_residuals_min_ns"], -20)
        self.assertEqual(result["all_residuals_max_ns"], -3)
        self.assertEqual(result["max_abs_residual_ns"], 20)

    def test_backwards_clocks(self):
        for last in [(120, 110, 119), (109, 110, 112), (120, 98, 121)]:
            with self.subTest(last=last), self.assertRaisesRegex(ValueError, "regressed"):
                clocks.analyze([(100, 99, 110), last], 0)

    @unittest.skipUnless(hasattr(time, "CLOCK_REALTIME") and hasattr(os, "O_NOFOLLOW"),
                         "needs POSIX clock and device APIs")
    def test_fd_to_clockid_read_order_and_cleanup(self):
        with patch.object(os, "open", return_value=7) as opened, \
                patch.object(os, "close") as closed, \
                patch.object(time, "clock_gettime_ns", side_effect=[1, 2, 3, 4, OSError()]) as read:
            self.assertEqual(clocks.read_phc(0, 1), [(1, 2, 3)])
            opened.assert_called_once_with("/dev/ptp0", os.O_RDONLY | os.O_NOFOLLOW)
            self.assertEqual(read.call_args_list, [call(time.CLOCK_REALTIME), call(-61),
                                                   call(time.CLOCK_REALTIME)])
            with self.assertRaises(OSError):
                clocks.read_phc(0, 1)
            self.assertEqual(closed.call_args_list, [call(7), call(7)])

    @unittest.skipUnless(hasattr(time, "CLOCK_REALTIME"), "needs POSIX clocks")
    def test_real_clock_as_local_control(self):
        samples = clocks.sample(time.CLOCK_REALTIME, 9)
        self.assertEqual(len(samples), 9)
        for before, clock, after in samples:
            self.assertLessEqual(before, clock)
            self.assertLessEqual(clock, after)
        result = clocks.analyze(samples, 0)
        self.assertLessEqual(abs(result["residual_ns"]), result["read_uncertainty_ns"])


class ClockEvidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "inventory.json"
        self.link = dict(ifname="p0", ifindex=4, address="02:00:00:00:00:01",
                         addr_info=[{"local": "192.0.2.1"}])
        self.inventory = dict(schema=1, role="sender", status="candidate", reasons=[],
                              binary_sha256="b" * 64, declared_revision="a" * 40,
                              local="192.0.2.1", peer="192.0.2.2", interface="p0",
                              link=self.link, expected_members=None,
                              ports={"p0": {"timestamping": {"phc": 0}}})
        self.args = [str(self.path), "--phase", "before", "--system-source", "phc2sys",
                     "--phc-source", "ptp4l", "--phc-scale", "utc", "--samples", "2"]
        self.live = {"p0": 0}
        self.readings = [(100, 105, 110), (120, 122, 124)]

    def bond(self, second):
        self.link["ifname"] = "bond0"
        members = [dict(ifname=f"p{i}", ifindex=i + 1, master="bond0",
                        flags=["UP", "LOWER_UP", "SLAVE"]) for i in range(2)]
        self.inventory.update(interface="bond0", expected_members=["p0", "p1"], members=members)
        self.inventory["ports"]["p1"] = {"timestamping": {"phc": second}}
        self.live["p1"] = second
        self.rows = [row.copy() for row in members]

    def query(self, *args):
        if args == ("ip", "-j", "address", "show", "dev", self.link["ifname"]):
            return json.dumps([self.link])
        if args == ("ip", "-j", "link", "show", "master", "bond0"):
            return json.dumps(self.rows)
        self.assertEqual(args[:2], ("ethtool", "-T"))
        port = args[2]
        return TIMESTAMPS.format(name=port).replace("Clock: 0", f"Clock: {self.live[port]}")

    def run_cli(self, status, *options, readings=None):
        self.path.write_text(json.dumps(self.inventory))
        output = StringIO()
        with patch.object(clocks.platform, "system", return_value="Linux"), \
                patch.object(clocks.nic, "query", side_effect=self.query), \
                patch.object(clocks, "read_phc", return_value=self.readings,
                             side_effect=readings) as self.read, redirect_stdout(output):
            code = clocks.main([*self.args, *options])
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], status, report["reasons"])
        self.assertEqual(code, clocks.EXIT[status])
        return report

    def test_tai_and_evidence_identity(self):
        log = self.path.with_name("discipline.log")
        log.write_bytes(b"fixture")
        self.readings = [(a, b + 37_000_000_001, c) for a, b, c in self.readings]
        report = self.run_cli("measured", "--phase", "after", "--phc-scale", "tai",
                              "--tai-utc-seconds", "37", "--sync-log", str(log))
        self.assertEqual(report["inventory_sha256"], hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.assertEqual(report["sync_log_sha256"], hashlib.sha256(b"fixture").hexdigest())
        self.assertEqual(report["phase"], "after")
        self.assertEqual(report["declared_system_source"], "phc2sys")
        clock = report["clocks"]["ptp0"]
        self.assertEqual(clock["phc_minus_system_ns"], 37_000_000_001)
        self.assertEqual(clock["residual_ns"], 1)
        self.assertEqual(clock["max_abs_residual_ns"], 6)
        self.assertEqual(clock["samples_ns"], [list(row) for row in self.readings])

    def test_limit_covers_widest_bracket_even_with_perfect_midpoints(self):
        self.run_cli("measured", "--max-residual-ns", "5")
        report = self.run_cli("fail", "--max-residual-ns", "4")
        self.assertEqual(report["clocks"]["ptp0"]["residual_ns"], 0)

    def test_shared_clock_sampled_once(self):
        self.bond(0)
        report = self.run_cli("measured")
        self.read.assert_called_once_with(0, 2)
        self.assertEqual(report["clocks"]["ptp0"]["ports"], ["p0", "p1"])

    def test_missing_device_preserves_other_clock_and_never_falls_back(self):
        self.bond(7)
        report = self.run_cli("unavailable", readings=[PermissionError("denied"), self.readings])
        self.assertEqual(self.read.call_args_list, [call(0, 2), call(7, 2)])
        self.assertNotIn("samples_ns", report["clocks"]["ptp0"])
        self.assertEqual(report["clocks"]["ptp7"]["ports"], ["p1"])

    def test_regression_preserves_raw_samples(self):
        self.readings[1] = (120, 90, 130)
        report = self.run_cli("fail")
        self.assertIn("samples_ns", report["clocks"]["ptp0"])
        self.assertNotIn("residual_ns", report["clocks"]["ptp0"])

    def test_stale_identity_membership_or_mapping_blocks_all_reads(self):
        self.bond(1)
        self.live["p1"] = 2
        self.run_cli("fail")
        self.read.assert_not_called()
        self.live["p1"] = 1
        self.rows[0]["ifindex"] = 17
        self.run_cli("fail")
        self.read.assert_not_called()
        self.inventory["link"] = dict(self.link, ifindex=99)
        self.run_cli("fail")
        self.read.assert_not_called()

    def test_invalid_or_ineligible_inventory(self):
        for index in (-1, None, True, "../ptp1"):
            self.inventory["ports"]["p0"]["timestamping"]["phc"] = index
            self.run_cli("unavailable")
            self.read.assert_not_called()
        self.inventory["status"] = "unsupported"
        self.run_cli("unsupported")
        self.read.assert_not_called()

    def test_invalid_options(self):
        for args in (["--samples", "0"], ["--samples", "1001"], ["--max-residual-ns", "-1"],
                     ["--phc-source", " "], ["--phc-scale", "tai"], ["--tai-utc-seconds", "37"]):
            with self.subTest(args=args), redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                clocks.main(self.args + args)
