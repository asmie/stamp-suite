#!/usr/bin/env python3
"""Index live app evidence; keep base acceptance separate from extension success."""
import argparse
import collections
import csv
import gzip
import hashlib
import hmac
import json
from pathlib import Path
import re
import struct
import sys
import zlib

if __package__:
    from . import interop_apps as apps
else:
    import interop_apps as apps


def timestamp(data, offset, ptp):
    seconds, fraction = struct.unpack_from('!II', data, offset)
    return seconds - (0 if ptp else 2208988800) + fraction / (1e9 if ptp else 2**32)


def audit(case, decoded=None):
    notes = []
    requests, replies = decoded if decoded is not None else apps.decode_wire(case)
    auth = case.get('sender_auth', False)
    prior = None
    for data, reply in replies:
        seq = 48 if auth else 24
        match = requests.get(data[seq:seq+4])
        if match is None or len(data) < (112 if auth else 44):
            continue
        request, source = match
        t1, t2, t3, error = (16, 32, 16, 24) if auth else (4, 16, 4, 12)
        echo_time = 64 if auth else 28
        if data[echo_time:echo_time + 10] != request[t1:t1 + 10]:
            continue  # Wrong packet layout; do not interpret its clock fields.
        sender_error = 24 if auth else 12
        a = timestamp(request, t1, bool(request[sender_error] & 0x40))
        b = timestamp(data, t2, bool(data[error] & 0x40))
        if abs(a - b) > 10:
            notes.append('same-host timestamp epoch/format discrepancy exceeds 10 seconds')
        integrity = any(f['flags'] & 0x20 for f in reply.get('tlvs', []))
        for field in reply.get('tlvs', []):
            if integrity or field['flags'] & 0xe0 or field['truncated']:
                continue
            value = bytes.fromhex(field['value'])
            if field['type'] == 4 and len(value) == 4:
                received_tos = (((value[0] & 3) << 4) | (value[1] >> 4)) * 4 + ((value[1] >> 2) & 3)
                if received_tos != source['tos']:
                    notes.append('CoS received DSCP/ECN report differs from request IP metadata')
                if 'cos_dscp' in case and case.get('group') == 'cos-values':
                    requested = case['cos_dscp'] * 4 + case['cos_ecn']
                    if reply['tos'] != requested:
                        notes.append('reply IP DSCP/ECN differs from requested value')
            if field['type'] == 7 and len(value) == 16 and prior is not None and any(value[:12]):
                if value[:12] != prior[:4] + prior[t3:t3+8]:
                    notes.append('Follow-Up sequence/timestamp does not describe previous captured reply')
        prior = data
    return sorted(set(notes))


def report_specs(report, require_full=False):
    """Match the whole run to the local profile before scoring any case."""
    cases = report['cases']
    if not cases or len(cases) != report['expected'] or any(c['id'] != i for i, c in enumerate(cases)):
        raise ValueError('incomplete or misnumbered case set')
    suite = report.get('suite')
    if require_full and suite != 'full':
        raise ValueError('expected a full matrix report')
    if not require_full and suite not in apps.CHECKED_SUITES:
        return [None] * len(cases)
    if report.get('peer_revisions') != {k: v['revision'] for k, v in apps.peer_pins(suite).items()}:
        raise ValueError('unexpected peer revision')
    binaries = report['binary_sha256']
    if suite == 'arcana' and not report.get('platform', '').startswith('FreeBSD-'):
        raise ValueError('expected a FreeBSD Arcana run')
    expected_binaries = {'pinned': 2, 'light': 4, 'stamplite': 3, 'arcana': 3, 'full': 5}[suite]
    if not report.get('completed_utc') or len(binaries) != expected_binaries or not all(
            re.fullmatch('[a-f0-9]{64}', value) for value in binaries.values()):
        raise ValueError('incomplete run or missing binary digests')
    if require_full:
        # Some exploratory modes intentionally cannot exchange packets. Require
        # every configured attempt without assigning it a compatibility verdict.
        for case, config in zip(cases, apps.matrix('full'), strict=True):
            if any(case[k] != v for k, v in config.items()):
                raise ValueError(f'case {case["id"]} differs from full matrix')
            if not case.get('harness_error') and not (
                    case.get('sender_command') and case.get('reflector_command') and
                    type(case.get('sender_exit')) is int and type(case.get('reflector_exit')) is int and
                    isinstance(case.get('wire'), list) and all(isinstance(case.get(k), str)
                    for k in ('sender_stdout', 'sender_stderr', 'reflector_log'))):
                raise ValueError(f'case {case["id"]} missing execution evidence')
        return [None] * len(cases)
    profile, configs, digest = apps.pinned_profile(suite)
    if report.get('expectations_sha256') != digest or len(cases) != len(configs):
        raise ValueError('pinned expectations or case count changed')
    for case, config in zip(cases, configs):
        if (any(case[k] != v for k, v in config.items()) or case.get('direct') or
                case.get('tamper') or case.get('stateful', True) != config.get('stateful', True) or
                case.get('ssid', 42) != config.get('ssid', 42) or
                case.get('ip', '127.0.0.1') != config.get('ip', '127.0.0.1')):
            raise ValueError(f'case {case["id"]} differs from pinned configuration')
    return profile['cases']


def setup_error(case):
    if case.get('harness_error') or case.get('provision_gap'):
        return case.get('harness_error') or case['provision_gap']
    if case.get('reflector_exited_early') is not False or 'reflector_exit' not in case:
        return 'reflector did not stay alive through the exchange'
    if case.get('sender_timeout') or case.get('sender_exit') != 0:
        return 'sender timed out or failed'
    if not case.get('sender_stdout') and not case.get('sender_stderr'):
        return 'missing sender output'
    if case['sender'] == 'stamplite' and not case.get('sender_artifacts', {}).get('json'):
        return 'missing StampLite sender JSON'
    if case['sender'] == 'stamp':
        stats = case.get('sender_stats', {})
        if (stats.get('type') != 'summary' or stats.get('packets_sent') != case['count'] or
                type(stats.get('packets_received')) is not int):
            return 'incomplete sender summary'
        if case['reflector'] == 'tea' and case['sender_auth']:
            session = json.loads(case.get('provision_response', 'null'))
            if not session or session.get('key') != apps.KEY or session.get('ssid') != 42:
                return 'missing authenticated reflector session'
    if case['requests'] != case['count']:
        return 'incomplete request capture'


# Wire shapes for the pinned probes. BER includes Extra Padding and stamp-suite
# automatically signs non-empty authenticated extension lists.
FIELDS = {'time': {3: 4}, 'cos': {4: 4}, 'hmac': {8: 16}, 'dm': {5: 12}, 'ber': {1: 64, 15: 16}}


def field_shape(spec):
    shape = {t: n for name in spec['extensions'] for t, n in FIELDS[name].items()}
    if spec['auth'] and shape and spec['sender'] in ('stamp', 'arcana'):
        shape[8] = 16
    for kind, flags in spec.get('reply_flags', {}).items():
        if int(kind) not in shape or flags not in (128, 32):
            raise ValueError(f'unknown exception for TLV {kind}')
    return shape


def check_fields(data, record, shape, spec, request=None):
    auth = spec['auth']
    base = 112 if auth else 44
    if request is None:
        record['tlvs'] = apps.tlvs(data, auth)
    fields = record['tlvs']
    if (len(data) != base + sum(4 + n for n in shape.values()) or len(fields) != len(shape)
            or {f['type']: f['length'] for f in fields} != shape or any(f['truncated'] for f in fields)):
        return 'missing, malformed or unexpected TLVs'
    if 8 in shape and fields[-1]['type'] != 8:
        return 'TLV HMAC must be last'
    for field in fields:
        kind, offset = field['type'], field['offset']
        value = data[offset+4:offset+4+field['length']]
        flags = 128 if request is None else spec.get('reply_flags', {}).get(str(kind), 0)
        if field['flags'] != flags:
            return f'TLV {kind} flags {field["flags"]:#04x}, expected {flags:#04x}'
        if request is not None and (flags or kind == 1):
            if data[offset+1:offset+4+len(value)] != request[offset+1:offset+4+len(value)]:
                return f'TLV {kind} was not echoed intact'
        elif kind == 8 and request is None:  # examine() already checked reflected HMACs.
            if value != hmac.digest(apps.KEY.encode(), data[:4] + data[base:offset], 'sha256')[:16]:
                return 'invalid TLV HMAC'
        elif request is None:
            if kind == 3 and any(value):
                return 'nonzero timestamp information request'
            if kind == 4 and (field['value'] != 'b8008000' or
                              record['tos'] != (186 if spec['sender'] == 'stamp' else 0)):
                return 'wrong CoS request'
            if kind == 5 and (not any(value[:4]) or any(value[4:])):
                return 'invalid Direct Measurement counters'
            if kind == 1 and field['value'] != 'aa55' * 32:
                return 'wrong BER padding'
            if kind == 15 and field['value'] != '0000000000000000800d0004aa55aa55':
                return 'wrong BER pattern request'
        elif kind == 3:
            if any(x not in range(1, 6) for x in value[::2]) or any(x not in range(1, 4) for x in value[1::2]):
                return 'invalid timestamp information'
        elif kind == 4:
            # The peers encode RPE differently. Check marking and ingress
            # metadata independently, without claiming matching RPE semantics.
            if (record['tos'] != 186 or value[0] >> 2 != 46 or value[2] >> 6 != 2
                    or value[1] & 3 or value[2] & 15 or value[3]):
                return 'invalid CoS reply for requested DSCP 46 / ECT(0)'


def check_sequences_and_clocks(case, spec, requests, replies):
    """Verify both clock encodings and the configured sequence mode."""
    t1, t2, error, echo = (16, 32, 24, 48) if spec['auth'] else (4, 16, 12, 24)
    start = 188 if case['sender'] == 'arcana' else 0
    if [int.from_bytes(seq, 'big') for seq in requests] != list(range(start, start + case['count'])):
        return 'unexpected sender sequence'
    for ordinal, (reply, _) in enumerate(replies):
        request, _ = requests[reply[echo:echo+4]]
        sequence = ordinal if spec['stateful'] else int.from_bytes(request[:4], 'big')
        if int.from_bytes(reply[:4], 'big') != sequence:
            return 'unexpected reflector sequence'
        for data, clock, offsets in ((request, spec['sender_clock'], (t1,)),
                                     (reply, spec['reflector_clock'], (t2, t1))):
            ptp = clock == 'PTP'
            if bool(data[error] & 0x40) != ptp:
                return f'expected {clock} clock encoding'
            if ptp and any(int.from_bytes(data[i+4:i+8], 'big') >= 10**9 for i in offsets):
                return 'invalid PTP nanoseconds'
    return None


def check_arcana(case, requests, replies):
    """Check both DM snapshots and the sender's interpretation of the interval."""
    arcana_sender = case['sender'] == 'arcana'
    counted = arcana_sender or case['stateful']
    samples = []
    for n, (reply, record) in enumerate(replies, 1):
        request, source = requests[reply[48:52]]
        sent = next(f for f in source['tlvs'] if f['type'] == 5)
        received = next(f for f in record['tlvs'] if f['type'] == 5)
        # stamp-suite counts prior sends, Arcana includes this reply. A
        # stateless Arcana reflector has no session counters at all.
        rx, tx = (n, n - int(arcana_sender)) if counted else (0, 0)
        if (struct.unpack_from('!III', request, sent['offset'] + 4) != (n, 0, 0)
                or struct.unpack_from('!III', reply, received['offset'] + 4) != (n, rx, tx)):
            return 'unexpected Direct Measurement counters'
        samples.append((int.from_bytes(reply[:4], 'big'), int.from_bytes(request[:4], 'big'),
                        f'{n}/{rx}/{tx}/{n}'))
    if arcana_sender:
        lines = case['sender_rows']
        if len(lines) != len(samples) + 1:
            return 'missing or duplicate Arcana sender results'
        for row, (seq, sseq, dm) in zip(lines, samples):
            if (row.get('seq') != str(seq) or row.get('sseq') != str(sseq) or row.get('dm') != dm
                    or row.get('ssid') != str(case['ssid']) or row.get('from') != case['ip']
                    or any(row.get(k) != 'ok' for k in ('echo', 'order', 'clock', 'serr', 'mbz', 'pad'))):
                return 'Arcana sample differs from capture'
        mode = 'stateful' if case['stateful'] else 'stateless'
        expected = dict(sent='2', received='2', lost='0', reflector=mode, dm_forward='0', dm_backward='0')
        if not expected.items() <= lines[-1].items() or any(
                lines[-1].get(k, '0') != '0' for k in ('auth_failed', 'tlv_failed')):
            return 'unexpected Arcana loss or authentication result'
    else:
        measurements = case['sender_stats']['measurements']
        validation = measurements['tlv_validation']
        hmac_counts = dict(verified=2, failed=0, missing=0, unverified=0, not_requested=0)
        if validation['hmac'] != hmac_counts or validation['rejected_replies'] != 0:
            return 'sender did not verify both TLV HMACs'
        dm = measurements['direct_measurement']
        expected = dict(observations=2, unavailable=0 if counted else 2,
                        forward_missing=0 if counted else None, reverse_missing=0 if counted else None,
                        discontinuities=0, reordered=0)
        for key, n in (('anchor', 1), ('latest_transmit', 2)):
            expected[key] = dict(sender_tx=n, reflector_rx=n, reflector_tx=n) if counted else None
        if any(dm[k] != v for k, v in expected.items()):
            return 'sender Direct Measurement summary differs from capture'


def evaluate(case, spec, decoded, notes):
    """Score only the pinned behavior, including the precise negative signatures."""
    problem = setup_error(case)
    if problem:
        return 'infrastructure-error', problem
    requests, replies = decoded
    shape = field_shape(spec)
    auth = case['sender_auth']
    ssid = 26 if auth else 14
    if len(requests) != case['requests']:
        return 'regression', 'duplicate request sequence'
    for data, record in requests.values():
        if len(data) < (112 if auth else 44) or int.from_bytes(data[ssid:ssid+2], 'big') != case.get('ssid', 42):
            return 'regression', 'invalid request base or SSID'
        if auth:
            key = apps.WRONG_KEY if case['key_relation'] == 'wrong' else apps.KEY
            if data[96:112] != hmac.digest(key.encode(), data[:96], 'sha256')[:16]:
                return 'regression', 'invalid request base HMAC'
        error = check_fields(data, record, shape, spec)
        if error:
            return 'regression', 'request: ' + error
    if spec['expect'] == 'rejected':
        if replies or case['accepted']:
            return 'regression', 'wrong-key request received a reply or was accepted'
        return 'rejected', 'wrong-key requests dropped'
    if case['wire_issues'] or notes:
        return 'regression', ', '.join(case['wire_issues'] + notes)
    seq = 48 if auth else 24
    if len(replies) != len(requests) or {d[seq:seq+4] for d, _ in replies} != requests.keys():
        return 'regression', 'missing or duplicate reply'
    if case['accepted'] != len(requests):
        return 'regression', 'sender did not accept all replies'
    if case['group'] in ('stamplite', 'arcana'):
        problem = check_sequences_and_clocks(case, spec, requests, replies)
        if problem:
            return 'regression', problem
    for data, record in replies:
        request, _ = requests[data[seq:seq+4]]
        error = check_fields(data, record, shape, spec, request)
        if error:
            return 'regression', 'reply: ' + error
    if case['group'] == 'arcana':
        problem = check_arcana(case, requests, replies)
        if problem:
            return 'regression', problem
    return spec['expect'], spec.get('reason', '')


def summarize(directory, check, require=None):
    rows = []
    index = {'reports': [], 'totals': {}, 'semantic_audit': {}}
    paths = sorted(list(directory.glob('*.json')) + list(directory.glob('*.json.gz')))
    for path in paths:
        if path.name == 'index.json':
            continue
        raw = path.read_bytes()
        payload = gzip.decompress(raw) if path.suffix == '.gz' else raw
        report = json.loads(payload)
        if not isinstance(report, dict) or 'cases' not in report or 'expected' not in report:
            if check:
                raise ValueError(f'{path}: expected an application report')
            continue  # Existing independent fixture runner has a different schema.
        specs = report_specs(report, require_full=require == 'full')
        if check and require != 'full' and specs[0] is None:
            raise ValueError(f'{path}: exploratory reports cannot be checked')
        entry = {'file': path.name, 'suite': report.get('suite'),
                 'uncompressed_sha256': hashlib.sha256(payload).hexdigest(),
                 'file_sha256': hashlib.sha256(raw).hexdigest(),
                 'expected': report['expected'], 'completed': len(report['cases']),
                 'runner_sha256': report['runner_sha256'],
                 'started_utc': report['started_utc'], 'completed_utc': report.get('completed_utc')}
        index['reports'].append(entry)
        entry['peer_revisions'] = report.get('peer_revisions', {})
        entry['cases'] = []
        for case, spec in zip(report['cases'], specs):
            if spec:
                decoded = apps.examine(case, case)
                notes = audit(case, decoded)
                verdict, reason = evaluate(case, spec, decoded, notes)
            else:
                notes = audit(case)
                verdict, reason = 'unscored', ''
                if require == 'full' and case.get('harness_error'):
                    verdict, reason = 'infrastructure-error', case['harness_error']
            result = {'id': case['id'], 'expected_result': spec['expect'] if spec else '',
                      'verdict': verdict, 'reason': reason,
                      'base_accepted': bool(case.get('accepted')),
                      'validated_extensions': '+'.join(spec['extensions']) if verdict == 'extensions' else ''}
            entry['cases'].append(result)
            if check and verdict in ('regression', 'infrastructure-error'):
                print(f'{path.name} case {case["id"]} ({case["sender"]} -> {case["reflector"]}) '
                      f'{verdict}: {reason!r}', file=sys.stderr)
            flags = {letter: sorted({f['type'] for r in case['wire'] if r['direction'] == 'reply'
                                     for f in r.get('tlvs', []) if f['flags'] & mask})
                     for letter, mask in [('U', 128), ('M', 64), ('I', 32), ('C', 16)]}
            if notes:
                stem = path.name.removesuffix('.gz').removesuffix('.json')
                index['semantic_audit'][f'{stem}:{case["id"]}'] = notes
            rows.append({'report': path.name, **result, 'group': case['group'],
                         'sender': case['sender'], 'reflector': case['reflector'],
                         'ip': case.get('ip', '127.0.0.1'),
                         'sender_auth': case.get('sender_auth', False),
                         'reflector_auth': case.get('reflector_auth', 'peer-specific'),
                         'stateful': case.get('stateful', True),
                         'sender_clock': case.get('sender_clock', ''),
                         'reflector_clock': case.get('reflector_clock', ''),
                         'direct': case.get('direct', False),
                         'extensions': '+'.join(case.get('extensions', [])),
                         'outcome': case['outcome'], 'requests_captured': case['requests'],
                         'replies_captured': case['replies'], 'accepted_by_sender': case.get('accepted'),
                         'U_types': ','.join(map(str, flags['U'])),
                         'M_types': ','.join(map(str, flags['M'])),
                         'I_types': ','.join(map(str, flags['I'])),
                         'C_types': ','.join(map(str, flags['C'])),
                         'wire_issues': '; '.join(case['wire_issues']),
                         'semantic_issues': '; '.join(notes),
                         'setup_error': case.get('harness_error', ''),
                         'provision_gap': case.get('provision_gap', ''),
                         'tamper': case.get('tamper', ''),
                         'cos_dscp': case.get('cos_dscp', ''), 'cos_ecn': case.get('cos_ecn', '')})
        entry['outcomes'] = dict(collections.Counter(c['outcome'] for c in report['cases']))
    if not rows:
        raise ValueError('no application reports to evaluate')
    if require:
        expected = sorted(apps.STABLE_SUITES) if require == 'stable' else [require]
        if sorted(r['suite'] for r in index['reports']) != expected:
            raise ValueError(f'require exactly one report for each of {expected}')
    verdicts = collections.Counter(r['verdict'] for r in rows)
    index['totals'] = {'verdicts': dict(verdicts),
                       'attempted_cases': len(rows),
                       'direct_cases': sum(r['direct'] for r in rows),
                       'requests_captured': sum(r['requests_captured'] for r in rows),
                       'replies_captured': sum(r['replies_captured'] for r in rows),
                       'setup_errors': sum(bool(r['setup_error']) for r in rows),
                       'outcomes': dict(collections.Counter(r['outcome'] for r in rows)),
                       'cases_with_integrity_flags': sum(bool(r['I_types']) for r in rows),
                       'cases_with_semantic_audit_findings': len(index['semantic_audit'])}
    with (directory / 'results.csv').open('w', newline='') as out:
        writer = csv.DictWriter(out, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (directory / 'index.json').write_text(json.dumps(index, indent=2) + '\n')
    print(json.dumps(index['totals'], indent=2))

    if check and verdicts['infrastructure-error']:
        return 2
    return int(check and verdicts['regression'] > 0)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--check', action='store_true', help='Require complete pinned runs and matching verdicts')
    parser.add_argument('--require', choices=('stable', 'arcana', 'full'),
                        help='Require Linux stable suites, FreeBSD Arcana or the full exploratory matrix')
    args = parser.parse_args(argv)
    try:
        return summarize(args.directory, args.check or bool(args.require), args.require)
    except (OSError, EOFError, ValueError, TypeError, KeyError, AttributeError, zlib.error, csv.Error) as error:
        print(f'Invalid interop evidence: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
