#!/usr/bin/env python3
"""Run live application pairs and record outcomes without importing protocol code.

A loopback relay records payloads and traffic class; direct cases bypass it.
Exit status reports completion, not interoperability success.
"""
import argparse
from collections import Counter
import csv
import contextlib
import hashlib
import hmac
import io
import itertools
import json
import os
from pathlib import Path
import platform
import re
import select
import signal
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
EXPECTATIONS = ROOT / 'scripts/interop_expectations.json'
STABLE_SUITES = ('pinned', 'light', 'stamplite')
CHECKED_SUITES = (*STABLE_SUITES, 'arcana')
KEY = 'interop-test-key-2026'
WRONG_KEY = 'incorrect-key-2026'
ENV = {**os.environ, 'TOKIO_WORKER_THREADS': '2', 'ROCKET_WORKERS': '2'}
ENV.pop('STAMP_HMAC_KEY', None)


def peer_env(args, app):
    if app == 'twampy':
        return {**ENV, 'PYTHONPATH': str(args.twampy_source / 'src'), 'PYTHONDONTWRITEBYTECODE': '1'}
    return ENV


def udp(ip):
    s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    s.setblocking(False)
    if ':' in ip:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVTCLASS, 1)
    else:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
    return s


def port(ip):
    with udp(ip) as s:
        return s.getsockname()[1]


def reflector_ready(ip, port, pid):
    if platform.system() == 'FreeBSD':
        # A bind probe can steal the port from a starting reflector.
        table = subprocess.check_output(
            ['sockstat', '-6' if ':' in ip else '-4', '-l', '-P', 'udp', '-p', str(port)],
            text=True, timeout=2)
        return any(row.split()[2] == str(pid) for row in table.splitlines()[1:] if row.strip())
    table = Path('/proc/net/udp6' if ':' in ip else '/proc/net/udp').read_text()
    return any(int(row.split()[1].split(':')[1], 16) == port for row in table.splitlines()[1:])


def endpoint(ip, p):
    return f'[{ip}]:{p}' if ':' in ip else f'{ip}:{p}'


def tlvs(data, auth):
    pos = 112 if auth else 44
    fields = []
    while pos + 4 <= len(data):
        # Light peers can send a zero-filled tail. Avoid copying and scanning
        # the remaining packet for every ordinary TLV.
        flags, kind, length = struct.unpack_from('!BBH', data, pos)
        if not (flags or kind or length) and not any(memoryview(data)[pos+4:]):
            break
        fields.append({'type': kind, 'flags': flags, 'length': length,
                       'value': data[pos + 4:pos + 4 + length].hex(), 'offset': pos,
                       'truncated': pos + 4 + length > len(data)})
        if pos + 4 + length > len(data):
            break
        pos += 4 + length
    return fields


def extensions(app, names, ip, p):
    stamp = {
        'padding': ['--extra-padding', '64'], 'time': ['--timestamp-info'],
        'cos': ['--cos', '--dscp', '46', '--ecn', '2'], 'location': ['--location'],
        'access': ['--access-report', '1'], 'followup': ['--follow-up-telemetry'],
        'destination': ['--dest-node-addr', ip], 'return': ['--return-address', ip],
        'dm': ['--direct-measurement'], 'micro': ['--micro-session-id', '7'],
        'control': ['--reflected-control-count', '3', '--reflected-control-interval-ns', '20000000'],
        'ber': ['--ber', '--ber-pattern', 'aa55aa55', '--ber-padding-size', '64'],
        'fixed': ['--reflected-fixed-hdr'], 'hmac': ['--tlv-hmac', 'on'],
        'badflags': ['--malformed', 'bad-flags'], 'badlength': ['--malformed', 'bad-length'],
        'alternate': ['--return-address', '127.0.0.2'],
        'srv6': ['--return-srv6-sids', '::1'], 'mpls': ['--return-sr-mpls-labels', '16,32'],
        'returncc': ['--return-path-cc', '1'],
        'attached': ['--attach-ext-hdr', 'dest'],
        'attachedboth': ['--attach-ext-hdr', 'hbh', '--attach-ext-hdr', 'dest'],
    }
    tea = {
        'padding': ['padding', '-s', '64'], 'time': ['time'],
        'cos': ['class-of-service', '--dscp', 'ef', '--ecn', 'ect0'],
        'cosv2': ['class-of-service-v2', '--dscp', 'ef', '--ecn', 'ect0'],
        'location': ['location'], 'access': ['access-report', 'non-three-gpp'],
        'followup': ['followup'], 'destination': ['destination-address', '--address', ip],
        'return': ['return-path', '--address', ip], 'history': ['history'],
        'unknown': ['unrecognized'], 'destport': ['destination-port', '--port', str(p)],
        'control': ['reflected-control', '--reflected-length', '0', '--count', '3', '--interval', '1'],
        'ber': ['bit-error-rate', '--pattern', 'aa55', '-s', '64'],
        'fixed': ['reflected-fixed-header-data', '-t', 'ipv6' if ':' in ip else 'ipv4'],
        'ext': ['reflected-v6-extension-header-data'], 'hmac': ['hmac'],
        'alternate': ['return-path', '--address', '127.0.0.2'],
    }
    if app == 'stamp':
        return sum((stamp[n] for n in names), [])
    args = []
    for n in names:
        if n in ('badflags', 'badlength'):
            continue
        if args:
            args += ['--']
        args += tea[n]
    return ['tlvs'] + args if args else []


def sender_cmd(args, case, ip, target, source):
    app = case['sender']
    names = case.get('extensions', [])
    auth = case.get('sender_auth', False)
    key = KEY if case.get('key_relation', 'same') != 'wrong' else WRONG_KEY
    if case.get('key_relation') == 'zero':
        key = '\x00' * 16  # stamp only; HMAC equivalent to Teaparty's fallback 00
    if app == 'stamp':
        cmd = [str(args.stamp), '--remote-addr', ip, '--remote-port', str(target),
               '--local-addr', ip, '--local-port', str(source), '--count', str(case.get('count', 2)),
               '--send-delay', '20', '--timeout', '1', '--hwtstamp', 'off',
               '--output-format', 'json', '--auth-mode', 'A' if auth else 'O',
               '--clock-source', case.get('sender_clock', 'NTP'), '--ssid', str(case.get('ssid', 42))]
        if not auth and 'hmac' not in names:
            cmd += ['--tlv-hmac', 'off']
        if auth or case.get('sender_key', False) or 'hmac' in names:
            cmd += ['--hmac-key', key.encode().hex()]
        cmd += tune_cos(extensions(app, names, ip, target), app, case)
        return cmd + case.get('sender_options', [])
    if app == 'tea':
        cmd = [str(args.tea), '-dd', 'sender', ip, str(target), '--src-port', str(source)]
        if case.get('ssid', 42):
            cmd += ['--ssid', str(case.get('ssid', 42))]
        if auth:
            cmd += ['--authenticated', key]
        for n in names:
            if n in ('badflags', 'badlength'):
                cmd += ['--malformed', 'bad-flags' if n == 'badflags' else 'bad-length']
        return cmd + case.get('sender_options', []) + tune_cos(extensions(app, names, ip, target), app, case)
    if app == 'twampy':
        return ['python3', '-m', 'twampy', 'sender', endpoint(ip, target), endpoint(ip, source),
                '--count', '2', '--interval', '100', '--padding', str(case.get('padding', 128)), '-d']
    if app == 'stamplite':
        return [str(args.stamplite / 'stamp_sender'), ip, str(target), str(case.get('count', 2)),
                str(int(auth)), '0', '500000', '0', '20000', str(case.get('ssid', 42)),
                '0', case['key_file']]
    if app == 'arcana':
        return [str(args.arcana_sender), '-p', str(target), '-S', str(source), '-s', str(case['ssid']),
                '-q', '188', '-m', 'stateful' if case['stateful'] else 'stateless',
                '-c', str(case['count']), '-i', '0.1', '-K', case['key_file'], '-M', '-T', ip]
    if app == 'xilong':
        return ['/tmp/stamp-interop-xilong/build/stamp-client', '-c', '2', '-P', str(target)] + (
            ['-p'] if auth else []) + [ip]
    # This CUJO revision splits on the last colon and expects unbracketed IPv6.
    return [str(args.cujo / 'twamp-light-client'), f'{ip}:{target}', '-a', ip,
            '-P', str(source), '-n', '2', '-l', str(case.get('padding', 128)), '-t', '1',
            '--ip', '6' if ':' in ip else '4', '-i', '20', '--constant-inter-packet-delay',
            '--print-lost-packets', '--print-digest']


def tune_cos(cmd, app, case):
    if 'cos_dscp' in case and '--dscp' in cmd:
        value = case['cos_dscp']
        cmd[cmd.index('--dscp') + 1] = str(value) if app == 'stamp' else {0: 'cs0', 8: 'cs1', 46: 'ef', 56: 'cs7'}[value]
    if 'cos_ecn' in case and '--ecn' in cmd:
        value = case['cos_ecn']
        cmd[cmd.index('--ecn') + 1] = str(value) if app == 'stamp' else ['not-ect', 'ect1', 'ect0', 'ce'][value]
    return cmd


@contextlib.contextmanager
def reflector(args, case, ip, p, directory, result):
    app = case['reflector']
    stateful = case.get('stateful', True)
    if app == 'stamp':
        cmd = [str(args.stamp), '-i', '--local-addr', ip, '--local-port', str(p),
               '--hwtstamp', 'off', '--auth-mode', 'A' if case.get('reflector_auth') else 'O',
               '--clock-source', case.get('reflector_clock', 'NTP')]
        if case.get('reflector_key', True):
            cmd += ['--hmac-key', KEY.encode().hex()]
        if stateful:
            cmd += ['--stateful-reflector']
        cmd += case.get('reflector_options', [])
    elif app == 'tea':
        meta = port('127.0.0.1')
        config = directory / 'teaparty.yaml'
        config.write_text(f'-\n  - general:\n      stateless: {str(not stateful).lower()}\n'
                          f'      listen:\n        ip: "{ip}"\n        port: {p}\n'
                          f'      meta_addr:\n        ip: 127.0.0.1\n        port: {meta}\n')
        cmd = [str(args.tea), '-dd', 'reflector', '--config', str(config)]
        result['reflector_config'] = config.read_text()
        result['meta_port'] = meta
    elif app == 'twampy':
        cmd = ['python3', '-m', 'twampy', 'responder', endpoint(ip, p), '-d']
        if case.get('group') == 'light':
            cmd += ['--padding', '6']  # 38-byte response prefix + 6 zeroes.
    elif app == 'stamplite':
        cmd = [str(args.stamplite / 'stamp_receiver'), '-b', ip, '-p', str(p),
               '-s', str(int(stateful)), '-a', str(int(case.get('reflector_auth', False))),
               '-k', case['key_file'], '-r', '0']
    elif app == 'arcana':
        cmd = [str(args.arcana_reflector), '-d', '-m', 'stateful' if stateful else 'stateless',
               '-p', str(p), '-K', case['key_file'], '-A']
    elif app == 'xilong':
        cmd = ['/tmp/stamp-interop-xilong/build/stamp-server', str(p)]
    else:
        cmd = [str(args.cujo / 'twamp-light-server'), '-a', ip, '-P', str(p),
               '--ip', '6' if ':' in ip else '4']
    result['reflector_command'] = cmd
    with (directory / 'reflector.log').open('w+') as log:
        proc = subprocess.Popen(cmd, stdout=log, stderr=log, env=peer_env(args, app),
                                stdin=subprocess.PIPE if app == 'xilong' else subprocess.DEVNULL)
        if app == 'xilong':
            proc.stdin.write((KEY + '\n').encode()); proc.stdin.flush()
        try:
            deadline = time.monotonic() + 4
            # Check socket readiness without sending measured-session probes.
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f'reflector startup exited: {proc.returncode}')
                if reflector_ready(ip, p, proc.pid):
                    break
                time.sleep(.01)
            else:
                raise RuntimeError('reflector startup timeout')
            yield
        finally:
            result['reflector_exited_early'] = proc.poll() is not None
            proc.send_signal(signal.SIGTERM if app == 'arcana' else signal.SIGINT)
            try:
                # The pinned Teaparty receiver checks cancellation between
                # blocking reads. Bound idle teardown after the capture ends.
                pinned_tea = app == 'tea' and (args.peer_dir or args.tea_source)
                proc.wait(timeout=.05 if pinned_tea else .5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            result['reflector_exit'] = proc.returncode
            log.seek(0)
            result['reflector_log'] = log.read()


def provision(case, result, source, dest, ip):
    if case['reflector'] != 'tea' or not case.get('provision', case.get('sender_auth', False)):
        return
    if ':' in ip:
        result['provision_gap'] = 'Teaparty SessionRequest src_ip/dst_ip require IPv4'
        return
    body = {'src_ip': ip, 'dst_ip': ip, 'src_port': source, 'dst_port': dest,
            'ssid': case.get('ssid', 42), 'key': KEY}
    result['provision_request'] = body
    deadline = time.monotonic() + 4
    while True:
        try:
            request = urllib.request.Request(f'http://127.0.0.1:{result["meta_port"]}/session',
                                             json.dumps(body).encode(), headers={'Content-Type': 'application/json'})
            with urllib.request.urlopen(request, timeout=.5) as response:
                result['provision_response'] = response.read().decode()
            return
        except Exception as exc:
            if not case.get('stateful', True) and getattr(exc, 'code', None) == 500:
                result['provision_gap'] = 'Teaparty stateless reflector has no session/key store (HTTP 500)'
                return
            if time.monotonic() > deadline:
                raise RuntimeError(f'provision failed: {exc}') from exc
            time.sleep(.02)


def decode_wire(case):
    """Decode each datagram once and index requests by their wire sequence."""
    requests, replies = {}, []
    for record in case['wire']:
        data = bytes.fromhex(record['hex'])
        if record['direction'] == 'request':
            requests.setdefault(data[:4], (data, record))
        elif record['direction'] == 'reply':
            replies.append((data, record))
        else:
            raise ValueError('unknown packet direction')
    return requests, replies


def stamplite_received(result, case, replies):
    """Match the sender's JSON lines to distinct captured reply identities."""
    auth = case.get('sender_auth', False)
    kind = 'received_auth' if auth else 'received_unauth'
    echo, ssid = (48, 26) if auth else (24, 14)
    captured = {(int.from_bytes(data[echo:echo+4], 'big'), int.from_bytes(data[:4], 'big'),
                 int.from_bytes(data[ssid:ssid+2], 'big')) for data, _ in replies}
    received = set()
    for line in result.get('sender_artifacts', {}).get('json', '').splitlines():
        event = json.loads(line)
        if event.get('event') == kind:
            identity = (event.get('sender_seq'), event.get('reflector_seq'), event.get('ssid'))
            if case.get('direct') or identity in captured:
                received.add(identity)
    return len(received)


def examine(result, case):
    tx, rx = decode_wire(result)
    result['requests'] = len(result['wire']) - len(rx)
    result['replies'] = len(rx)
    auth = case.get('sender_auth', False)
    issues = []
    for data, rec in rx:
        rec['tlvs'] = tlvs(data, auth)
        if len(data) < (112 if auth else 44):
            issues.append('truncated reflected base')
            continue
        echo_seq = 48 if auth else 24
        source = tx.get(data[echo_seq:echo_seq + 4])
        if source is None:
            issues.append('echoed sequence does not match any request')
            continue
        sent, _ = source
        ts, echo_ts, ssid = (16, 64, 26) if auth else (4, 28, 14)
        if data[echo_ts:echo_ts + 10] != sent[ts:ts + 10]:
            issues.append('sender timestamp/error echo mismatch')
        if data[ssid:ssid + 2] != sent[ssid:ssid + 2]:
            issues.append('SSID not echoed')
        if auth:
            key = (b'\0' * 16 if case.get('key_relation') == 'zero' else KEY.encode())
            if data[96:112] != hmac.digest(key, data[:96], 'sha256')[:16]:
                issues.append('invalid reflected base HMAC')
        for f in rec['tlvs']:
            if f['type'] == 8 and not f['truncated']:
                key = KEY.encode() if case.get('key_relation') != 'zero' else b'\0' * 16
                expected = hmac.digest(key, data[:4] + data[(112 if auth else 44):f['offset']], 'sha256')[:16]
                if bytes.fromhex(f['value']) != expected:
                    issues.append('invalid reflected TLV HMAC')
    output = result.get('sender_stdout', '') + result.get('sender_stderr', '')
    if case['sender'] == 'stamp':
        result.pop('sender_stats', None)
        try:
            stats = json.loads(result.get('sender_stdout', ''))
            if not isinstance(stats, dict):
                raise ValueError('missing sender summary')
            result['sender_stats'] = stats
            result['accepted'] = stats.get('packets_received', 0)
        except (ValueError, TypeError):
            result['accepted'] = 0
    elif case['sender'] == 'tea':
        result['accepted'] = int('Deserialized response:' in output and
                                 not any(x in output for x in ('InvalidSignature', 'Reflected contents are wrong', 'Could not deserialize')))
    elif case['sender'] in ('twampy', 'cujo'):
        # A successful process exit does not imply reception. Match distinct
        # sequence numbers in the peer's own results against captured requests.
        if case['sender'] == 'twampy':
            received = set(re.findall(r'Reply from .*?\[rseq=\d+ sseq=(\d+) ', output))
        else:
            rows = csv.DictReader(io.StringIO(result.get('sender_stdout', '')))
            received = {row.get('Snd#') for row in rows if row.get('LOST') == '0'}
        result['accepted'] = sum(str(int.from_bytes(seq, 'big')) in received for seq in tx)
    elif case['sender'] == 'arcana':
        lines = result.get('sender_stdout', '').splitlines()
        result['sender_rows'] = [dict(token.split('=', 1) for token in line.split() if '=' in token)
                                 for line in lines if line.startswith(('len=', 'sent='))]
        received = {row.get('sseq') for row in result['sender_rows'] if 'len' in row}
        result['accepted'] = sum(str(int.from_bytes(seq, 'big')) in received for seq in tx)
    elif case['sender'] == 'stamplite':
        try:
            result['accepted'] = stamplite_received(result, case, rx)
        except (ValueError, AttributeError, TypeError):
            result['accepted'] = 0
            result['harness_error'] = 'malformed StampLite sender JSON'
    else:
        result['accepted'] = None
    result['wire_issues'] = sorted(set(issues))
    result['tlv_outcomes'] = sorted({(f['type'], f['flags'], f['length']) for _, r in rx for f in r['tlvs']})
    if case.get('direct'):
        result['outcome'] = 'accepted' if result['accepted'] else 'not-accepted'
    elif not tx:
        result['outcome'] = 'no-request'
    elif not rx:
        result['outcome'] = 'no-reply'
    elif issues:
        result['outcome'] = 'wire-misalignment'
    elif result['accepted'] == 0:
        result['outcome'] = 'sender-rejected'
    else:
        result['outcome'] = 'exchange'
    return tx, rx


def run_case(args, case, index):
    ip = case.get('ip', '127.0.0.1')
    result = {'id': index, **case, 'wire': []}
    with tempfile.TemporaryDirectory(prefix='stamp-app-interop-') as tmp, udp(ip) as relay:
        if args.suite == 'stamplite':
            # StampLite consumes the full SHA-256 HMAC block, including any
            # unused bytes in its key buffer. Supply the entire padded key.
            key_file = Path(tmp) / 'test.key'
            if case['sender_auth']:
                key_file.write_text(KEY.encode().ljust(64, b'\0').hex() + '\n')
            case = {**case, 'key_file': str(key_file)}
        elif args.suite == 'arcana':
            key_file = Path(tmp) / 'test.key'
            key_file.touch(mode=0o600)
            key_file.write_text(f"{case['ssid']} {KEY.encode().hex()}\n")
            case = {**case, 'key_file': str(key_file)}
        target = port(ip)
        src = port(ip)
        relay_port = relay.getsockname()[1]
        result['ports'] = {'reflector': target, 'relay': relay_port, 'sender': src}
        try:
            with reflector(args, case, ip, target, Path(tmp), result):
                provision(case, result, src if case.get('direct') else relay_port, target, ip)
                cmd = sender_cmd(args, case, ip, target if case.get('direct') else relay_port, src)
                result['sender_command'] = cmd
                if case.get('preamble_wrong_key'):
                    if not case.get('direct'):
                        raise ValueError('wrong-key preamble requires direct mode')
                    bad = sender_cmd(args, {**case, 'key_relation': 'wrong'}, ip, target, src)
                    result['preamble_command'] = bad
                    try:
                        preamble = subprocess.run(bad, capture_output=True, text=True, env=ENV, timeout=2)
                        result['preamble_stdout'] = preamble.stdout
                        result['preamble_stderr'] = preamble.stderr
                    except subprocess.TimeoutExpired:
                        result['preamble_timeout'] = True
                with (Path(tmp) / 'sender.out').open('w+') as out, (Path(tmp) / 'sender.err').open('w+') as err:
                    work = Path(tmp) / 'work'
                    work.mkdir()
                    if case['sender'] == 'stamplite':
                        for folder in ('logs', 'json'):
                            (Path(tmp) / 'data' / folder).mkdir(parents=True)
                    proc = subprocess.Popen(cmd, stdout=out, stderr=err, env=peer_env(args, case['sender']), cwd=work,
                                            stdin=subprocess.PIPE if case['sender'] == 'xilong' else subprocess.DEVNULL)
                    if case['sender'] == 'xilong' and case.get('sender_auth'):
                        proc.stdin.write((KEY + '\n').encode()); proc.stdin.flush()
                    deadline = time.monotonic() + (4 if case['sender'] in ('twampy', 'cujo', 'arcana') else 1.7)
                    sender_peer = None
                    exited = None
                    while time.monotonic() < deadline:
                        if proc.poll() is not None:
                            if exited is None:
                                exited = time.monotonic()
                            if time.monotonic() - exited > .09:
                                break
                        readable, _, _ = select.select([relay], [], [], .01)
                        if not readable:
                            continue
                        data, ancillary, _, peer = relay.recvmsg(65535, 256)
                        reply = peer[1] == target
                        tos = 0
                        for level, kind, value in ancillary:
                            if level == socket.IPPROTO_IP and kind == socket.IP_TOS:
                                tos = value[0]
                            elif level == socket.IPPROTO_IPV6 and kind == socket.IPV6_TCLASS:
                                tos = struct.unpack('=i', value)[0]
                        result['wire'].append({'direction': 'reply' if reply else 'request',
                                               'hex': data.hex(), 'peer': list(peer), 'tos': tos,
                                               'time_ns': time.monotonic_ns()})
                        if not reply:
                            sender_peer = peer
                        destination = sender_peer if reply else (ip, target)
                        if destination:
                            forwarded = data
                            direction = 'reply' if reply else 'request'
                            if case.get('tamper') == direction + '-tlv-hmac':
                                forwarded = data[:-1] + bytes([data[-1] ^ 1])
                                result['wire'][-1]['forwarded_hex'] = forwarded.hex()
                            relay.setsockopt(socket.IPPROTO_IPV6 if ':' in ip else socket.IPPROTO_IP,
                                             socket.IPV6_TCLASS if ':' in ip else socket.IP_TOS, tos)
                            relay.sendto(forwarded, destination)
                    if proc.poll() is None:
                        result['sender_timeout'] = True
                        proc.kill()
                    proc.wait()
                    result['sender_exit'] = proc.returncode
                    out.seek(0); err.seek(0)
                    result['sender_stdout'] = out.read()
                    result['sender_stderr'] = err.read()
                    if case['sender'] == 'stamplite':
                        result['sender_artifacts'] = {
                            'log': '\n'.join(p.read_text() for p in (Path(tmp) / 'data/logs').glob('*')),
                            'json': '\n'.join(p.read_text() for p in (Path(tmp) / 'data/json').glob('*'))}
        except Exception as exc:
            result['harness_error'] = repr(exc)
    examine(result, case)
    return result


COMMON = ['padding', 'time', 'cos', 'location', 'access', 'followup', 'destination', 'return']
STAMP_EXTRA = ['dm', 'micro', 'control', 'ber', 'fixed', 'hmac', 'badflags', 'badlength', 'srv6', 'mpls', 'returncc']
TEA_EXTRA = ['cosv2', 'history', 'unknown', 'destport', 'control', 'ber', 'fixed', 'ext', 'hmac', 'badflags', 'badlength']


def matrix(suite):
    roles = [('stamp', 'tea'), ('tea', 'stamp')]
    if suite == 'smoke':
        for sender, ref in roles:
            for auth in (False, True):
                for names in ([], ['time', 'cos'], ['hmac']):
                    yield dict(sender=sender, reflector=ref, sender_auth=auth, reflector_auth=auth, extensions=names, group='smoke')
        return
    if suite in ('full', 'core'):
        for sender, ref in roles:
            for ip, auth, stateful, names in itertools.product(('127.0.0.1', '::1'), (False, True), (False, True), [[]] + [[n] for n in COMMON + (STAMP_EXTRA if sender == 'stamp' else TEA_EXTRA)]):
                yield dict(sender=sender, reflector=ref, ip=ip, sender_auth=auth, reflector_auth=auth, stateful=stateful, extensions=names, group='singles')
        for sender, ref in roles:
            for auth, stateful, clock in itertools.product((False, True), (False, True), ('NTP', 'PTP')):
                for direct in (False, True):
                    yield dict(sender=sender, reflector=ref, sender_auth=auth, reflector_auth=auth,
                               stateful=stateful, extensions=[], direct=direct,
                               **({'sender_clock': clock} if sender == 'stamp' else {'reflector_clock': clock}), group='clocks-direct')
        for sender, ref in roles:
            for auth, relation in itertools.product((False, True), ('wrong', 'same')):
                yield dict(sender=sender, reflector=ref, sender_auth=auth, reflector_auth=not auth,
                           key_relation=relation, extensions=[], group='mixed-modes')
        for sender, ref in roles:
            for names in ([n] for n in COMMON + ['hmac']):
                for auth, policy in itertools.product((False, True), ('default', 'ignore', 'deny', 'reflector-only')):
                    if ref == 'tea' and policy != 'default':
                        continue
                    opts = {'default': [], 'ignore': ['--tlv-mode', 'ignore'],
                            'deny': ['--allowed-dscp', 'none', '--allowed-ecn', 'none', '--location-disclose', 'none'],
                            'reflector-only': ['--timestamp-info', '--cos', '--location', '--direct-measurement', '--extra-padding', '64']}[policy]
                    yield dict(sender=sender, reflector=ref, sender_auth=auth, reflector_auth=auth,
                               extensions=[] if policy == 'reflector-only' else names,
                               reflector_options=opts, policy=policy, group='policies')
        for sender, ref in roles:
            for auth in (False, True):
                yield dict(sender=sender, reflector=ref, sender_auth=auth, reflector_auth=auth,
                           extensions=[], direct=True, group='direct-auth')
        for sender, ref in roles:
            for auth in (False, True):
                for names in (['attached'], ['attachedboth']) if sender == 'stamp' else [['ext']]:
                    yield dict(sender=sender, reflector=ref, ip='::1', sender_auth=auth, reflector_auth=auth,
                               direct=True, extensions=names, sender_options=[] if sender == 'stamp' else ['--destination-ext', '1,4'], group='ipv6-attached')
    if suite in ('full', 'subsets'):
        for sender, ref in roles:
            for auth in (False, True):
                for bits in range(1 << len(COMMON)):
                    yield dict(sender=sender, reflector=ref, sender_auth=auth, reflector_auth=auth,
                               extensions=[n for i, n in enumerate(COMMON) if bits & (1 << i)], group='exhaustive-common-subsets')
    if suite in ('full', 'pairs'):
        for sender, ref in roles:
            menu = COMMON + (STAMP_EXTRA if sender == 'stamp' else TEA_EXTRA)
            for names in itertools.combinations(menu, 2):
                yield dict(sender=sender, reflector=ref, sender_auth=False, reflector_auth=False,
                           extensions=list(names), group='all-pairs')
            for n in menu:
                if n != 'hmac':
                    for auth in (False, True):
                        yield dict(sender=sender, reflector=ref, sender_auth=auth, reflector_auth=auth,
                                   extensions=[n, 'hmac'], group='hmac-composition')
    if suite in ('full', 'other'):
        for peer in ('twampy', 'cujo'):
            for ip in ('127.0.0.1', '::1'):
                for auth, clock, names in itertools.product((False, True), ('NTP', 'PTP'), [[]] + [[n] for n in COMMON + ['dm', 'micro', 'hmac', 'control', 'ber']]):
                    yield dict(sender='stamp', reflector=peer, ip=ip, sender_auth=auth,
                               sender_clock=clock, extensions=names, group='other-reflector')
                for stateful, strict, clock in itertools.product((False, True), (False, True), ('NTP', 'PTP')):
                    yield dict(sender=peer, reflector='stamp', ip=ip, stateful=stateful,
                               reflector_clock=clock, reflector_options=['--strict-packets'] if strict else [], group='other-sender')


def light_cases(profile):
    """Keep the TWAMP-Light intersection at 44 bytes with zero SSID."""
    expected = {(sender, reflector, ip)
                for peer in ('twampy', 'cujo') for ip in ('127.0.0.1', '::1')
                for sender, reflector in (('stamp', peer), (peer, 'stamp'))}
    cases = []
    for spec in profile['cases']:
        sender, reflector, ip = spec['sender'], spec['reflector'], spec['ip']
        if (sender, reflector, ip) not in expected or spec['expect'] != 'base':
            raise ValueError(f'invalid Light expectation: {spec}')
        expected.remove((sender, reflector, ip))
        case = dict(group='light', sender=sender, reflector=reflector, ip=ip, count=2,
                    sender_auth=False, reflector_auth=False, extensions=[], ssid=0, key_relation='same')
        if sender != 'stamp':
            # twampy takes padding after its 14-byte prefix. CUJO takes total size.
            case['padding'] = 30 if sender == 'twampy' else 44
        cases.append(case)
    if expected:
        raise ValueError(f'missing Light cases: {expected}')
    return cases


def stamplite_cases(profile):
    """StampLite sends PTP and reflects the request's clock format over IPv4."""
    # The pinned peer's open reflector uses the wrong reply layout.
    expected = {('stamp', 'stamplite', clock, clock, True) for clock in ('NTP', 'PTP')}
    expected.update(('stamplite', 'stamp', 'PTP', clock, auth)
                    for clock, auth in itertools.product(('NTP', 'PTP'), (False, True)))
    cases, specs = [], []
    for spec in profile['cases']:
        auth = spec['auth']
        pairing = (spec['sender'], spec['reflector'], spec['sender_clock'], spec['reflector_clock'], auth)
        if type(auth) is not bool or pairing not in expected or spec['expect'] != 'base':
            raise ValueError(f'invalid StampLite expectation: {spec}')
        expected.remove(pairing)
        for stateful in (False, True):
            specs.append(dict(spec, stateful=stateful, extensions=[]))
            cases.append(dict(group='stamplite', sender=spec['sender'], reflector=spec['reflector'],
                              ip='127.0.0.1', sender_auth=auth, reflector_auth=auth, stateful=stateful,
                              sender_clock=spec['sender_clock'], reflector_clock=spec['reflector_clock'],
                              ssid=42, count=2, extensions=[], key_relation='same'))
    if expected:
        raise ValueError(f'missing StampLite cases: {expected}')
    profile['cases'] = specs
    return cases


def arcana_cases(profile):
    """Arcana uses NTP on the wire. Vary stamp-suite's format in both roles."""
    expected = {(sender, clock) for sender in ('arcana', 'stamp') for clock in ('NTP', 'PTP')}
    cases, specs = [], []
    for pair in profile['cases']:
        sender, reflector = pair['sender'], pair['reflector']
        clocks = {sender: pair['sender_clock'], reflector: pair['reflector_clock']}
        pairing = (sender, clocks.get('stamp'))
        if (clocks.keys() != {'stamp', 'arcana'} or clocks['arcana'] != 'NTP'
                or pairing not in expected):
            raise ValueError(f'invalid Arcana pairing: {pair}')
        expected.remove(pairing)
        for ip, stateful in itertools.product(('127.0.0.1', '::1'), (False, True)):
            config = dict(pair, ip=ip, stateful=stateful, extensions=['dm', 'time'])
            specs.append(dict(config, auth=True, expect='extensions'))
            cases.append(dict(config, group='arcana', sender_auth=True, reflector_auth=True,
                              ssid=42, count=2, key_relation='same'))
    if expected:
        raise ValueError(f'missing Arcana pairings: {expected}')
    profile['cases'] = specs
    return cases


def pinned_profile(suite='pinned'):
    if suite not in CHECKED_SUITES:
        raise ValueError(f'unknown checked suite: {suite}')
    path = EXPECTATIONS if suite == 'pinned' else EXPECTATIONS.with_name(f'interop_{suite}.json')
    raw = path.read_bytes()
    profile = json.loads(raw)
    if profile['schema_version'] != 1 or not profile['cases']:
        raise ValueError('invalid interop expectations')
    if suite == 'arcana':
        cases = arcana_cases(profile)
        return profile, cases, hashlib.sha256(raw).hexdigest()
    if suite == 'stamplite':
        cases = stamplite_cases(profile)
        return profile, cases, hashlib.sha256(raw).hexdigest()
    if suite == 'light':
        cases = light_cases(profile)
        profile['cases'] = [dict(spec, auth=False, extensions=[]) for spec in profile['cases']]
        return profile, cases, hashlib.sha256(raw).hexdigest()
    cases = []
    for spec in profile['cases']:
        sender, reflector = spec['sender'], spec['reflector']
        if {sender, reflector} != {'stamp', 'tea'} or type(spec['auth']) is not bool:
            raise ValueError(f'invalid pinned role or mode: {spec}')
        case = dict(group='pinned', sender=sender, reflector=reflector,
                    sender_auth=spec['auth'], reflector_auth=spec['auth'],
                    extensions=spec['extensions'], key_relation=spec.get('key_relation', 'same'),
                    count=spec.get('count', 2 if sender == 'stamp' else 1))
        if type(case['count']) is not int or case['count'] < 1 or (sender == 'tea' and case['count'] != 1):
            raise ValueError(f'invalid probe count: {case}')
        exception = spec['expect'] in ('unsupported', 'known-incompatibility')
        if exception != bool(spec.get('reply_flags')) or (exception and not spec.get('reason')):
            raise ValueError(f'incomplete exception: {spec}')
        if case['key_relation'] == 'wrong':
            if not spec['auth'] or spec['expect'] != 'rejected':
                raise ValueError('wrong-key probes must require authenticated rejection')
        elif case['key_relation'] != 'same' or (not exception and
                spec['expect'] != ('extensions' if case['extensions'] else 'base')):
            raise ValueError(f'inconsistent expectation: {spec}')
        if case in cases:
            raise ValueError(f'duplicate pinned case: {case}')
        cases.append(case)
    return profile, cases, hashlib.sha256(raw).hexdigest()


def verify_checkout(source, expected):
    """Check the build source once per run, without fetching or changing it."""
    def git(*args):
        return subprocess.check_output(['git', '-C', str(source), *args], text=True).strip()

    revision = git('rev-parse', 'HEAD')
    if revision != expected or not re.fullmatch('[0-9a-f]{40}', revision):
        raise ValueError(f'{source}: expected {expected}, found {revision}')
    if git('status', '--porcelain', '--untracked-files=normal', '--ignore-submodules=none'):
        raise ValueError(f'{source}: peer checkout has local changes')
    return revision


def file_digest(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def peer_pins(suite):
    profiles = {'full': ('pinned', 'light'), 'stable': STABLE_SUITES}.get(suite, (suite,))
    return {key: pin for name in profiles for key, pin in pinned_profile(name)[0]['peers'].items()}


def configure_peers(args, metadata):
    """Resolve all checked executables from the verified source directories."""
    sources = {}
    binaries = [args.stamp]
    if args.suite in ('pinned', 'full'):
        source = args.peer_dir / 'tea' if args.peer_dir else args.tea_source
        sources['tea'] = source.resolve()
        args.tea = sources['tea'] / 'target/debug/teaparty'
        binaries.append(args.tea)
    if args.suite in ('light', 'full'):
        sources.update(twampy=args.peer_dir / 'twampy', cujo=args.peer_dir / 'cujo')
        args.twampy_source = sources['twampy']
        args.cujo = sources['cujo'] / 'build'
        binaries.extend([args.cujo / 'twamp-light-client', args.cujo / 'twamp-light-server'])
    if args.suite == 'stamplite':
        sources['stamplite'] = args.peer_dir / 'stamplite'
        args.stamplite = sources['stamplite'] / 'build'
        binaries.extend([args.stamplite / 'stamp_sender', args.stamplite / 'stamp_receiver'])
    if args.suite == 'arcana':
        sources['arcana'] = args.peer_dir / 'arcana'
        obj = sources['arcana'] / 'obj'
        args.arcana_sender = obj / 'usr.bin/stamp/stamp'
        args.arcana_reflector = obj / 'usr.sbin/stampd/stampd'
        binaries.extend([args.arcana_sender, args.arcana_reflector])
    pins = peer_pins(args.suite)
    metadata['peer_revisions'] = {name: verify_checkout(source, pins[name]['revision'])
                                  for name, source in sources.items()}
    for path in binaries:
        if not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError(f'missing executable: {path}')
    if 'twampy' in sources:
        entry = args.twampy_source / 'src/twampy/__main__.py'
        if not entry.is_file():
            raise ValueError(f'missing twampy entry point: {entry}')
        binaries.append(entry)
    return binaries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stamp', type=Path, default=ROOT / 'target/debug/stamp-suite')
    parser.add_argument('--tea', type=Path, help='Teaparty executable for exploratory runs')
    parser.add_argument('--tea-source', type=Path, help='Clean Teaparty checkout for the pinned suite')
    parser.add_argument('--cujo', type=Path, default=Path('/tmp/stamp-interop-cujo/build'))
    parser.add_argument('--peer-dir', type=Path, help='Root of verified peer checkouts')
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--case-dir', type=Path, help='Stream individual case records to a new directory')
    suites = parser.add_mutually_exclusive_group()
    suites.add_argument('--cases', type=Path, help='Run explicit JSON case configurations')
    suites.add_argument('--suite', choices=[*CHECKED_SUITES, 'smoke', 'core', 'subsets', 'pairs', 'other', 'full'], default='full')
    args = parser.parse_args()
    args.stamp = args.stamp.resolve()
    args.twampy_source = Path('/tmp/stamp-interop-twampy')
    args.stamplite = Path('/tmp/stamp-interop-stamplite/build')
    args.cujo = args.cujo.resolve()
    metadata = {'suite': 'custom' if args.cases else args.suite}
    if args.peer_dir:
        args.peer_dir = args.peer_dir.resolve()
        if args.cases or args.suite not in (*CHECKED_SUITES, 'full') or args.tea_source:
            parser.error('--peer-dir requires a checked suite or full and replaces --tea-source')
    if args.suite in CHECKED_SUITES or args.peer_dir:
        if args.tea or not (args.peer_dir or (args.suite == 'pinned' and args.tea_source)):
            parser.error('use --peer-dir for verified runs or --tea-source for --suite pinned')
        try:
            binaries = configure_peers(args, metadata)
            if args.suite == 'full':
                cases = list(matrix('full'))
            else:
                _, cases, metadata['expectations_sha256'] = pinned_profile(args.suite)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            parser.error(str(error))
    else:
        args.tea = (args.tea or Path('/tmp/stamp-interop-teaparty-target/debug/teaparty')).resolve()
        cases = json.loads(args.cases.read_text()) if args.cases else list(matrix(args.suite))
        binaries = [p for p in (args.stamp, args.tea) if p.is_file()]
    report = {'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
              'platform': platform.platform(), 'expected': len(cases), 'cases': [],
              'runner_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'binary_sha256': {str(p): file_digest(p) for p in binaries},
              **metadata}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    if args.case_dir:
        args.case_dir.mkdir(parents=True)
        args.report.write_text(json.dumps(report, indent=2) + '\n')
    counts = Counter()
    for index, case in enumerate(cases):
        result = run_case(args, case, index)
        report['cases'].append(result)
        counts[result['outcome']] += 1
        if args.case_dir:
            (args.case_dir / f'{index:04}.json').write_text(json.dumps(result, indent=2) + '\n')
        if (index + 1) % 20 == 0 or index == len(cases) - 1:
            if not args.case_dir:
                args.report.write_text(json.dumps(report, indent=2) + '\n')
            print(f'{index + 1}/{len(cases)} {dict(counts)}', flush=True)
    report['completed_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    args.report.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
