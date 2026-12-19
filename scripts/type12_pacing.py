#!/usr/bin/env python3
"""Measure adjacent Type 12 TX gaps in one Linux reflector's JSON log."""
import argparse
from collections import Counter
import json
from pathlib import Path


def distribution(errors):
    """Signed actual minus requested nanoseconds, nearest-rank percentiles."""
    if not errors:
        return None
    ordered = sorted(errors)
    result = {'min': ordered[0], 'max': ordered[-1]}
    for p in (50, 95, 99):
        result[f'p{p}'] = ordered[(p * len(ordered) - 1) // 100]
    return result


def integer(fields, name, maximum):
    value = fields[name]
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f'invalid {name}')
    return value


def analyze(lines, source):
    """Correlate by OPT_ID first, then compare adjacent ordinals per burst."""
    sends = set()
    stamps = {}
    bursts = {}
    for number, line in enumerate(lines, 1):
        try:
            event = json.loads(line)
            if event.get('target') != 'stamp_suite::pacing':
                continue
            fields = event['fields']
            opt_id = integer(fields, 'id', 2**32 - 1)
            if fields['message'] == 'type12_stamp':
                if type(fields['hardware']) is not bool:
                    raise ValueError('missing timestamp provenance')
                if fields['hardware'] != (source == 'hardware'):
                    continue
                if opt_id in stamps:
                    raise ValueError('duplicate timestamp')
                secs = integer(fields, 'secs', 2**63 - 1)
                ns = integer(fields, 'nanos', 999_999_999)
                stamps[opt_id] = secs * 1_000_000_000 + ns
            elif fields['message'] == 'type12_send':
                burst = integer(fields, 'burst', 2**32 - 1)
                count = integer(fields, 'count', 65535)
                interval = integer(fields, 'interval_ns', 2**32 - 1)
                copy = integer(fields, 'copy', count - 1)
                if count < 2 or not interval or (copy == 0) != (burst == opt_id):
                    raise ValueError('invalid burst metadata')
                size, gap, ids = bursts.setdefault(burst, (count, interval, {}))
                if (size, gap) != (count, interval):
                    raise ValueError('inconsistent burst metadata')
                if opt_id in sends or copy in ids:
                    raise ValueError('reused OPT_ID or copy ordinal')
                sends.add(opt_id)
                ids[copy] = opt_id
            else:
                raise ValueError('unknown pacing event')
        except (AttributeError, KeyError, ValueError, TypeError) as error:
            raise ValueError(f'line {number}: {error}') from error

    if not sends or stamps.keys() - sends:
        raise ValueError('expected a single complete reflector trace')
    errors = []
    phase = []
    expected = 0
    misses = 0
    for count, interval, ids in bursts.values():
        expected += count
        first = stamps.get(ids.get(0))
        for copy, opt_id in ids.items():
            current = stamps.get(opt_id)
            if not copy or current is None:
                continue
            if first is not None:
                phase.append(current - first - copy * interval)
            previous = stamps.get(ids.get(copy - 1))
            if previous is None:
                continue  # Never bridge a missing report or an unsent copy.
            if current < previous:
                raise ValueError('TX clock regressed or packets reordered')
            error = current - previous - interval
            errors.append(error)
            misses += error >= interval

    return {
        'source': source, 'bursts': len(bursts), 'sent': len(sends),
        'bursts_by_interval_ns': Counter(gap for _, gap, _ in bursts.values()),
        'missing_sends': expected - len(sends),
        'missing_timestamps': len(sends) - len(stamps),
        'measured_gaps': len(errors),
        'missing_gaps': expected - len(bursts) - len(errors),
        'early': sum(e < 0 for e in errors), 'exact': errors.count(0),
        'late': sum(e > 0 for e in errors), 'whole_interval_misses': misses,
        'gap_error_ns': distribution(errors), 'phase_error_ns': distribution(phase),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trace', type=Path)
    parser.add_argument('--source', choices=['hardware', 'software'], default='hardware')
    args = parser.parse_args()
    try:
        with args.trace.open(encoding='utf-8') as stream:
            report = analyze(stream, args.source)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))
    return int(report['missing_gaps'] != 0)


if __name__ == '__main__':
    raise SystemExit(main())
