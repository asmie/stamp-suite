"""Synthetic OPT_ID traces with independent hardware and software clocks."""
import json
import unittest

from scripts.type12_pacing import analyze


def event(message, opt_id, **fields):
    return json.dumps({'target': 'stamp_suite::pacing', 'fields': {
        'message': message, 'id': opt_id, **fields,
    }})


def sent(opt_id, burst, copy, count=3):
    return event('type12_send', opt_id, burst=burst, copy=copy, count=count, interval_ns=100)


def stamp(opt_id, nanos, hardware=True):
    return event('type12_stamp', opt_id, hardware=hardware,
                 secs=1 + nanos // 1_000_000_000, nanos=nanos % 1_000_000_000)


class Type12Pacing(unittest.TestCase):
    def test_interleaving_out_of_order_reports_and_second_boundary(self):
        lines = [sent(0, 0, 0), sent(1, 1, 0), sent(2, 0, 1), sent(3, 1, 1),
                 sent(4, 1, 2), sent(5, 0, 2)]
        base = 999_999_950
        lines += [stamp(i, base + ns) for i, ns in
                  [(2, 90), (1, 20), (0, 0), (5, 390), (3, 120), (4, 220)]]
        report = analyze(lines, 'hardware')
        self.assertEqual(report['bursts_by_interval_ns'], {100: 2})
        self.assertEqual(report['gap_error_ns'],
                         {'min': -10, 'p50': 0, 'p95': 200, 'p99': 200, 'max': 200})
        self.assertEqual(report['phase_error_ns']['max'], 190)
        self.assertEqual(report['whole_interval_misses'], 1)
        self.assertEqual(report['exact'], 2)
        self.assertEqual(report['late'], 1)
        self.assertEqual(report['early'], 1)
        self.assertEqual(report['missing_gaps'], 0)

    def test_never_bridge_missing_copies_or_mix_clocks(self):
        lines = [sent(i, 0, i, 4) for i in range(3)]
        lines += [stamp(0, 100), stamp(2, 300)]
        lines += [stamp(i, 5000 + 101 * i, False) for i in range(3)]
        hardware = analyze(lines, 'hardware')
        self.assertEqual(hardware['missing_sends'], 1)
        self.assertEqual(hardware['missing_timestamps'], 1)
        self.assertEqual(hardware['missing_gaps'], 3)
        self.assertIsNone(hardware['gap_error_ns'])
        software = analyze(lines, 'software')
        self.assertEqual(software['measured_gaps'], 2)
        self.assertEqual(software['gap_error_ns']['p50'], 1)

    def test_reject_ambiguous_reports(self):
        start = sent(0, 0, 0)
        for lines in ([], [start, start], [start, stamp(1, 1)],
                      [start, stamp(0, 1), stamp(0, 2)],
                      [start, sent(1, 0, 1, 4)],
                      [start, sent(1, 0, 1), stamp(0, 10), stamp(1, 9)]):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                analyze(lines, 'hardware')
