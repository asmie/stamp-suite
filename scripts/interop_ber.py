#!/usr/bin/env python3
"""Independent successor BER wire peer (Linux loopback or isolated veth)."""
import argparse
import contextlib
from datetime import datetime, timezone
import hashlib
import hmac
import itertools
import json
import os
from pathlib import Path
import platform
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from typing import NamedTuple, Optional

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / 'tests/fixtures/residual-ber/requests.json'
KEY = bytes.fromhex('ab' * 16)  # public fixture key
DEFAULT = bytes.fromhex('ff00ff00')
BER, PATTERN = 15, 13  # draft-ietf-bpm-stamp-ber-02 §§4, 4.1
MODES = ('open', 'keyed', 'auth')
# Linux time64 socket ABI, including Python builds without SO_TIMESTAMPNS.
SO_TIMESTAMPNS_NEW = 64
TIMESPEC = struct.Struct('=qq')


class WireError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise WireError(message)


def digest(data, key=KEY):
    return hmac.digest(key, data, 'sha256')[:16]


def tlv(kind, value, flags=0x80):
    return struct.pack('!BBH', flags, kind, len(value)) + value


def fields(data, offset=0):
    """Complete framing, preserving duplicates and offsets for integrity checks."""
    result = []
    while offset < len(data):
        require(offset + 4 <= len(data), 'truncated header')
        flags, kind, size = struct.unpack_from('!BBH', data, offset)
        end = offset + 4 + size
        require(end <= len(data), 'truncated value')
        result.append((flags, kind, data[offset + 4:end], offset))
        offset = end
    return result


def bits(padding, pattern):
    mismatches = ''.join(f'{byte ^ pattern[i % len(pattern)]:08b}'
                         for i, byte in enumerate(padding))
    return mismatches.count('1'), max(map(len, mismatches.split('0')), default=0)


def metadata(count=0, burst=0, pattern=None, flags=0):
    value = struct.pack('!II', count, burst)
    return value + (tlv(PATTERN, pattern, flags) if pattern is not None else b'')


def make_vectors():
    """Expected byte values are independent of the Rust implementation."""
    result = []

    def add(name, request, expected):
        encode = lambda items: [dict(flags=f, type=t, value_hex=v.hex()) for f, t, v in items]
        result.append(dict(id=name, request=encode(request), expected=encode(expected)))

    pad = DEFAULT * 16
    damaged = bytearray(pad)
    damaged[0] ^= 3
    damaged[1] ^= 0xc0
    add('clean-default', [(128, BER, metadata()), (128, 1, pad)],
        [(0, BER, metadata()), (0, 1, pad)])
    add('default-errors', [(128, BER, metadata()), (128, 1, bytes(damaged))],
        [(0, BER, metadata(4, 4)), (0, 1, pad)])
    for pattern in (bytes.fromhex('aa55aa55'), bytes.fromhex('aa55cc330f')):
        clean = pattern * (60 // len(pattern))
        damaged = bytearray(clean)
        damaged[len(pattern) - 1] ^= 3
        damaged[len(pattern)] ^= 0xc0
        add(f'explicit-{len(pattern)}', [(128, BER, metadata(pattern=pattern, flags=128)),
                                       (128, 1, bytes(damaged))],
            [(0, BER, metadata(4, 4, pattern)), (0, 1, clean)])
    unknown = tlv(245, b'\x01\x02\x03', 0xb7)
    add('unknown-child', [(128, BER, metadata() + unknown), (128, 1, pad)],
        [(0, BER, metadata() + tlv(245, b'\x01\x02\x03', 128)), (0, 1, pad)])
    add('missing-padding', [(128, BER, metadata())], [(16, BER, metadata())])
    add('empty-padding', [(128, BER, metadata()), (128, 1, b'')],
        [(16, BER, metadata()), (0, 1, b'')])
    add('duplicate-padding', [(128, BER, metadata()), (128, 1, b'\x07' * 4), (128, 1, pad)],
        [(16, BER, metadata()), (0, 1, b'\x07' * 4), (0, 1, pad)])
    add('duplicate-ber', [(128, BER, metadata()), (128, BER, metadata()), (128, 1, pad)],
        [(16, BER, metadata()), (16, BER, metadata()), (0, 1, pad)])
    duplicate = metadata(pattern=DEFAULT, flags=128) + tlv(PATTERN, DEFAULT)
    duplicate_reply = metadata(pattern=DEFAULT) + tlv(PATTERN, DEFAULT, 0)
    add('duplicate-pattern', [(128, BER, duplicate), (128, 1, pad)],
        [(16, BER, duplicate_reply), (0, 1, pad)])
    add('unaligned-default', [(128, BER, metadata()), (128, 1, b'\x07' * 3)],
        [(16, BER, metadata()), (0, 1, b'\x07' * 3)])
    add('short-outer', [(128, BER, bytes(7)), (128, 1, pad)],
        [(0x50, BER, bytes(7)), (128, 1, pad)])
    short = tlv(PATTERN, b'\x01\x02\x03')
    add('short-pattern', [(128, BER, metadata() + short), (128, 1, b'\x07' * 4)],
        [(16, BER, metadata() + tlv(PATTERN, b'\x01\x02\x03', 64)), (128, 1, b'\x07' * 4)])
    fragment = bytes([128, PATTERN, 0, 4, 1, 2])
    add('nested-truncation', [(128, BER, metadata() + fragment), (128, 1, pad)],
        [(64, BER, metadata() + bytes([64]) + fragment[1:]), (128, 1, pad)])
    add('short-nested-header', [(128, BER, metadata() + bytes([128, PATTERN])), (128, 1, pad)],
        [(64, BER, metadata() + bytes([128, PATTERN])), (128, 1, pad)])
    fragment = bytes([128, 245, 0, 5, 1])
    add('processed-prefix', [(128, BER, metadata(pattern=DEFAULT, flags=128) + fragment), (128, 1, pad)],
        [(64, BER, metadata(pattern=DEFAULT) + bytes([192]) + fragment[1:]), (128, 1, pad)])
    opaque = bytes([0xb7, 245, 0, 5, 1])
    add('opaque-after-m', [(128, BER, metadata() + short + opaque), (128, 1, pad)],
        [(16, BER, metadata() + tlv(PATTERN, b'\x01\x02\x03', 64) + opaque), (128, 1, pad)])
    legacy = [(128, 240, DEFAULT[:2]), (128, 241, bytes(4)), (128, 242, bytes(4))]
    legacy.append((128, 243, bytes(8) + tlv(241, DEFAULT)))
    add('retired-legacy', legacy + [(128, 1, b'\x07' * 4)], legacy + [(0, 1, b'\x07' * 4)])
    return dict(schema_version=1, profile='successor-ber-v2', source='draft-ietf-bpm-stamp-ber-02 §§4, 5.3.2',
                outer_type=BER, pattern_subtlv_type=PATTERN, vectors=result)


def unpack_items(items):
    return [(i['flags'], i['type'], bytes.fromhex(i['value_hex'])) for i in items]


def encode_packet(mode, items, sequence=None, request=None):
    auth, keyed = mode == 'auth', mode != 'open'
    base = bytearray(112 if auth else 44)
    timestamp, error, receive, echo, echo_timestamp, ttl = ((16, 24, 32, 48, 64, 80)
                                                          if auth else (4, 12, 16, 24, 28, 40))
    if sequence is None:
        sequence = int.from_bytes(request[:4], 'big') if request is not None else 7
    struct.pack_into('!I', base, 0, sequence)
    struct.pack_into('!IIHH', base, timestamp, 0x12345678, 123456789, 1, 42)
    if request is not None:
        base[echo:echo + 4] = request[:4]
        base[echo_timestamp:echo_timestamp + 10] = request[timestamp:timestamp + 10]
        base[error + 2:error + 4] = request[error + 2:error + 4]
        struct.pack_into('!II', base, receive, 0x12345678, 1)
        base[ttl] = 64
    if auth:
        base[96:112] = digest(base[:96])
    covered = b''.join(tlv(t, v, f) for f, t, v in items if t != 1)
    padding = b''.join(tlv(t, v, f) for f, t, v in items if t == 1)
    mac = tlv(8, digest(base[:4] + covered), 0 if request is not None else 128) if keyed else b''
    return bytes(base) + covered + mac + padding


def verify_integrity(packet, mode):
    auth = mode == 'auth'
    base = 112 if auth else 44
    require(len(packet) >= base, 'short packet base')
    if auth:
        require(hmac.compare_digest(packet[96:112], digest(packet[:96])), 'invalid base HMAC')
    parsed = fields(packet, base)
    macs = [f for f in parsed if f[1] == 8]
    if mode == 'open':
        require(not macs, 'unexpected HMAC in unkeyed profile')
    else:
        require(len(macs) == 1, 'missing/duplicate HMAC TLV')
        flags, _, value, offset = macs[0]
        require(len(value) == 16 and hmac.compare_digest(value, digest(packet[:4] + packet[base:offset])),
                'invalid TLV HMAC')
        require(all(t == 1 for _, t, _, at in parsed if at > offset), 'metadata after HMAC')
    return parsed


def verify_reflector_reply(reply, sent, mode, expected, reflector_sequence=None, failure_echo=False,
                           *, expected_size=None):
    if expected_size is None:
        require(len(reply) == len(sent), 'asymmetric reply size')
    else:
        require(len(reply) == expected_size, 'wrong Type 12 reply size')
    if failure_echo:
        # RFC 8972 §4.8 requires copying the failed HMAC, not generating a
        # fresh valid TLV HMAC over an I-marked failure echo.
        base = 112 if mode == 'auth' else 44
        require(len(reply) >= base, 'short failure echo')
        if mode == 'auth':
            require(hmac.compare_digest(reply[96:112], digest(reply[:96])), 'invalid base HMAC')
        parsed, original = fields(reply, base), fields(sent, base)
        require([(t, v) for _, t, v, _ in parsed] == [(t, v) for _, t, v, _ in original],
                'failure echo changed copied values')
        require(all(f == 32 for f, _, _, _ in parsed), 'failure echo missing I flags')
    else:
        parsed = verify_integrity(reply, mode)
    auth = mode == 'auth'
    echo, echo_timestamp, timestamp, error, receive = ((48, 64, 16, 24, 32) if auth else (24, 28, 4, 12, 16))
    expected_sequence = sent[:4] if reflector_sequence is None else struct.pack('!I', reflector_sequence)
    require(reply[:4] == expected_sequence and reply[echo:echo + 4] == sent[:4], 'wrong sequence/echo')
    require(reply[echo_timestamp:echo_timestamp + 10] == sent[timestamp:timestamp + 10], 'wrong echoed timestamp')
    require(reply[error + 2:error + 4] == sent[error + 2:error + 4], 'wrong SSID')
    require(any(reply[timestamp:timestamp + 8]) and any(reply[receive:receive + 8]), 'missing timestamps')
    actual = [(f, t, v) for f, t, v, _ in parsed if t != 8]
    require(actual == expected, 'wrong BER/padding fields or flags')


def socket_for(ip, timeout=2):
    sock = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((ip, 0))
    sock.settimeout(timeout)
    return sock


def send(sock, packet, target, result):
    require(sock.sendto(packet, target) == len(packet), 'short datagram send')
    result['wire'].append(dict(direction='tx', hex=packet.hex(), peer=list(target)))


def receive(sock, result, *, timestamp=False):
    data, ancillary, flags, peer = sock.recvmsg(65535, 128)
    require(flags == 0, 'truncated datagram or ancillary data')
    result['wire'].append(dict(direction='rx', hex=data.hex(), peer=list(peer)))
    if timestamp:
        stamps = [v for level, kind, v in ancillary
                  if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS_NEW]
        require(len(stamps) == 1 and len(stamps[0]) == TIMESPEC.size, 'missing or invalid RX timestamp')
        sec, ns = TIMESPEC.unpack(stamps[0])
        require(0 <= ns < 1_000_000_000, 'invalid RX nanoseconds')
        result['wire'][-1]['rx_ns'] = sec * 1_000_000_000 + ns
    return data, peer


def environment():
    result = {**os.environ, 'TOKIO_WORKER_THREADS': '2', 'RUST_LOG': 'info'}
    result.pop('STAMP_HMAC_KEY', None)
    return result


def key_args(directory, mode):
    if mode == 'open':
        return []
    path = directory / 'key.hex'
    path.write_text(KEY.hex())
    path.chmod(0o600)
    return ['--hmac-key-file', str(path)]


@contextlib.contextmanager
def launched(command, directory, result):
    result['command'] = command
    with (directory / 'stdout').open('w+') as out, (directory / 'stderr').open('w+') as err:
        process = subprocess.Popen(command, stdout=out, stderr=err, env=environment())
        try:
            yield process, out, err
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
            result['returncode'] = process.returncode
            out.seek(0)
            err.seek(0)
            result['stdout'], result['stderr'] = out.read(), err.read()


def verify_reflector_summary(ber, mode, dedicated):
    # 17 Type 15 requests. Dedicated runs also include the warmup and the
    # retired format. Only TLV HMAC failures make it past base admission.
    received = 17 + int(mode != 'open') + 2 * int(dedicated)
    verify_forward_samples(ber, dedicated, received, [(64, 0, 0), (64, 4, 4), (60, 4, 4), (60, 4, 4)])


def verify_forward_samples(ber, dedicated, received, samples):
    require(ber['measurement_point'] == 'session_reflector', 'wrong reflector measurement point')
    require(ber['expect_ber'] == dedicated, 'wrong BER monitoring mode')
    require(ber['requests_received'] == received, 'wrong BER request count')
    require(sum(w['requests_received'] for w in ber['intervals']) == received,
            'wrong interval request count')
    verify_direction(ber, 'forward', samples, received - len(samples))


def verify_direction(ber, direction, samples, excluded):
    # One (padding bytes, errors, longest run) per valid observation.
    sizes, errors, bursts = zip(*samples)
    total_bits = sum(sizes) * 8
    damaged = sum(e > 0 for e in errors)
    expected = dict(valid_samples=len(samples), excluded_samples=excluded,
                    padding_bits=total_bits, bit_errors=sum(errors), packets_with_errors=damaged,
                    burst_samples=len(bursts))
    for metric, value in expected.items():
        require(ber[direction][metric] == value, f'wrong {direction} {metric}')
        require(sum(w[direction][metric] for w in ber['intervals']) == value,
                f'wrong {direction} interval {metric}')
    for metric, value in dict(bit_error_ratio=sum(errors) / total_bits, packet_error_ratio=damaged / len(samples),
                             max_burst_bits=max(bursts), average_max_burst_bits=sum(bursts) / len(bursts)).items():
        require(ber[direction][metric] == value, f'wrong {direction} {metric}')


@contextlib.contextmanager
def running_reflector(binary, ip, mode, stateful, result, extra=()):
    with tempfile.TemporaryDirectory(prefix='stamp-ber-wire-') as temporary:
        directory = Path(temporary)
        command = [str(binary), '--is-reflector', '--local-addr', ip, '--local-port', '0',
                   '--hwtstamp', 'off', '--log-format', 'json', '--output-format', 'json',
                   '--auth-mode', 'A' if mode == 'auth' else 'O']
        command += key_args(directory, mode)
        command.extend(extra)
        if stateful:
            command += ['--stateful-reflector', '--ber']
        if mode != 'open':
            command += ['--verify-tlv-hmac']
        with launched(command, directory, result) as (process, _, err):
            deadline = time.monotonic() + 5
            while True:
                require(process.poll() is None, 'reflector exited during startup')
                err.seek(0)
                match = re.search(r'STAMP Reflector listening on ([^ ]+)', err.read())
                if match:
                    target = (ip, int(match[1].rsplit(':', 1)[1]))
                    break
                require(time.monotonic() < deadline, 'reflector startup timeout')
                time.sleep(.01)
            # Kernel-selected reflector port; no reserve/drop race. Readiness
            # uses a retained endpoint distinct from the measured session.
            with socket_for(ip) as warmup:
                packet = encode_packet(mode, [], 1)
                warmup.sendto(packet, target)
                warmup.recvfrom(65535)
                with socket_for(ip) as sock:
                    yield sock, target
        require(result['returncode'] == 0, 'reflector failed at shutdown')
        result['summary'] = json.loads(result['stdout'])


def reflector_case(binary, ip, mode, stateful, vectors, result):
    with running_reflector(binary, ip, mode, stateful, result) as (sock, target):
        for ordinal, vector in enumerate(vectors):
            sequence = ordinal + 10
            packet = encode_packet(mode, unpack_items(vector['request']), sequence)
            send(sock, packet, target, result)
            reply, peer = receive(sock, result)
            require(peer[:2] == target[:2], 'wrong reply source endpoint')
            verify_reflector_reply(reply, packet, mode, unpack_items(vector['expected']), ordinal if stateful else None)
        if mode != 'open':
            # Invalid TLV HMAC: nested flags and padding stay opaque.
            value = metadata(pattern=DEFAULT, flags=0xf0)
            items = [(128, BER, value), (128, 1, b'\x07' * 4)]
            packet = bytearray(encode_packet(mode, items, 100))
            mac = next(f for f in fields(packet, 112 if mode == 'auth' else 44) if f[1] == 8)
            packet[mac[3] + 4] ^= 1
            send(sock, bytes(packet), target, result)
            reply, _ = receive(sock, result)
            verify_reflector_reply(reply, packet, mode, [(32, BER, value), (32, 1, b'\x07' * 4)],
                                   len(vectors) if stateful else None, failure_echo=True)
        if mode == 'auth':
            packet = bytearray(encode_packet(mode, [(128, BER, metadata()), (128, 1, DEFAULT)], 101))
            packet[96] ^= 1
            send(sock, packet, target, result)
            sock.settimeout(.15)
            try:
                receive(sock, result)
            except TimeoutError:
                result['wire'].append(dict(direction='timeout', expected='invalid base HMAC'))
            else:
                raise WireError('invalid base HMAC was accepted')
    verify_reflector_summary(result['summary']['ber'], mode, stateful)


# STAMP base, Type 12, default BER, optional TLV HMAC and padding header.
TYPE12_FIXED = {'open': 76, 'keyed': 96, 'auth': 164}


def type12_size(mode, advertised, padding):
    return TYPE12_FIXED[mode] + (4 + len(advertised) if advertised else 0) + padding


class Type12Probe(NamedTuple):
    packet: bytes
    expected: list
    reply_bytes: int
    copies: int
    interval_ns: int
    sample: Optional[tuple]


def type12_probes(mode):
    # Keep one endpoint and SSID while changing padding, burst and pattern.
    # The five-byte pattern adds a nine-byte sub-TLV. 9 + 155 is word aligned.
    for sequence, explicit, sent, budget, count, interval, masks in (
            (10, None, 60, 20, 2, 20_000_000, (3, 0xc0)),
            (11, bytes.fromhex('aa55cc330f'), 75, 155, 3, 30_000_000, (7, 0xf0)),
            (12, bytes.fromhex('0123456789'), 65, 11, 3, 20_000_000, (1, 0x80)),
            (13, None, 80, 40, 2, 10_000_000, None)):
        pattern = explicit or DEFAULT
        size = type12_size(mode, explicit, budget)
        control = struct.pack('!HHI4x', size, count, interval)
        padding = bytearray(pattern * (sent // len(pattern)))
        if masks:
            # One error run crosses a pattern boundary, another bit is isolated.
            padding[len(pattern) - 1] ^= masks[0]
            padding[len(pattern)] ^= masks[1]
            padding[-1] ^= 1
        errors, longest = bits(padding, pattern)
        request = [(128, 12, control), (128, BER, metadata(pattern=explicit, flags=128)),
                   (128, 1, bytes(padding))]
        # A partial pattern forces a single shorter reply with C on both TLVs.
        repeats, remainder = divmod(budget, len(pattern))
        flags = 0x10 if remainder else 0
        expected = [(flags, 12, control), (flags, BER, metadata(errors, longest, explicit)),
                    (0, 1, pattern * repeats)]
        sample = None if remainder else (sent, errors, longest)
        yield Type12Probe(encode_packet(mode, request, sequence), expected, size - remainder,
                          1 if remainder else count, interval, sample)


def verify_pacing(stamps, interval):
    # Absolute deadlines allow a short gap after a late copy. Give loopback
    # delivery 1 ms of slack and leave scheduler lateness visible in the report.
    for index, stamp in enumerate(stamps[1:], 1):
        require(stamp > stamps[index - 1], 'non-increasing RX timestamps')
        require(stamp - stamps[0] >= index * interval - 1_000_000,
                f'Type 12 copy {index + 1} arrived before its deadline')


def type12_case(binary, ip, mode, result):
    samples = []
    sequence = 0
    result['bursts'] = []
    with running_reflector(binary, ip, mode, True, result,
                           ['--reflected-control-max-count', '3']) as (sock, target):
        sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS_NEW, 1)
        for probe in type12_probes(mode):
            samples.append(probe.sample)
            send(sock, probe.packet, target, result)
            stamps = []
            for _ in range(probe.copies):
                reply, peer = receive(sock, result, timestamp=True)
                require(peer[:2] == target, 'wrong reply source endpoint')
                verify_reflector_reply(reply, probe.packet, mode, probe.expected, sequence,
                                       expected_size=probe.reply_bytes)
                sequence += 1
                stamps.append(result['wire'][-1]['rx_ns'])
            result['bursts'].append(dict(request_bytes=len(probe.packet), reply_bytes=probe.reply_bytes,
                                         copies=probe.copies, interval_ns=probe.interval_ns,
                                         gaps_ns=[b - a for a, b in zip(stamps, stamps[1:])]))
            verify_pacing(stamps, probe.interval_ns)
        # A surplus copy between probes fails the next echo check.
        sock.settimeout(.1)
        try:
            receive(sock, result)
        except TimeoutError:
            pass
        else:
            raise WireError('unexpected extra Type 12 copy')
    # The separate readiness probe had no BER TLV. The C reply carries
    # counters but the reflector excludes that request from its BER rates.
    verify_forward_samples(result['summary']['ber'], True, len(samples) + 1,
                           [sample for sample in samples if sample is not None])


def verify_sender_request(packet, mode, pattern, padding_size, expect_ber=True, explicit=False,
                          *, control=None):
    parsed = verify_integrity(packet, mode)
    require(all(f == 128 for f, _, _, _ in parsed), 'wrong sender TLV flags')
    pads = [v for _, t, v, _ in parsed if t == 1]
    metadata_fields = [v for _, t, v, _ in parsed if t == BER]
    require(len(pads) == 1 and len(pads[0]) == padding_size, 'wrong sender padding size/count')
    require(pads[0] == pattern * (padding_size // len(pattern)), 'wrong sender padding pattern')
    require(len(metadata_fields) == int(expect_ber), 'wrong sender BER count/disable behavior')
    if expect_ber:
        expected = metadata(pattern=pattern, flags=128) if explicit else metadata()
        require(metadata_fields[0] == expected, 'wrong sender counters or pattern sub-TLV')
    controls = [v for _, t, v, _ in parsed if t == 12]
    require(controls == ([] if control is None else [control]), 'wrong Type 12 request')
    require(all(t in (1, 8, 12, BER) for _, t, _, _ in parsed), 'unexpected sender TLV')
    return pads[0]


def peer_reply(request, mode, pattern, fault='valid', expect_ber=True, explicit=False, padding_size=60):
    value = metadata(4, 4, pattern if explicit else None)
    padding = bytearray(pattern * (padding_size // len(pattern)))
    # Controlled reverse-path payload transform, outside TLV HMAC coverage.
    padding[0] ^= 1
    items = [(0, BER, value)] if expect_ber else []
    if fault == 'parent-c':
        items[0] = (16, BER, value)
    elif fault == 'parent-m':
        items[0] = (64, BER, value)
    elif fault in ('child-m', 'child-i', 'child-u'):
        flag = {'child-m': 64, 'child-i': 32, 'child-u': 128}[fault]
        items[0] = (0, BER, metadata(4, 4, pattern, flag))
    elif fault == 'parent-u':
        items[0] = (128, BER, value)
    elif fault == 'duplicate':
        items.append(items[0])
    elif fault == 'wrong-pattern':
        items[0] = (0, BER, metadata(4, 4, b'\x07' * 4))
    elif fault == 'large-count':
        items[0] = (0, BER, metadata(len(padding) * 8 + 1, 1, pattern if explicit else None))
    elif fault == 'resized':
        padding = padding[:-len(pattern)]
    elif fault == 'unknown-clear':
        items[0] = (0, BER, value + tlv(245, b'', 0))
    elif fault == 'duplicate-pattern':
        items[0] = (0, BER, metadata(4, 4, pattern) + tlv(PATTERN, pattern, 0))
    elif fault == 'unavailable':
        items[0] = (0, BER, metadata(2, 0, pattern if explicit else None))
        padding = bytearray(pattern * (padding_size // len(pattern)))
    items.append((0, 1, bytes(padding)))
    result = bytearray(encode_packet(mode, items, request=request))
    if fault == 'bad-mac':
        mac = next(f for f in fields(result, 112 if mode == 'auth' else 44) if f[1] == 8)
        result[mac[3] + 4] ^= 1
    return bytes(result)


def expected_samples(behavior, *, frozen=False):
    # The frozen capture predates independent reverse admission. In the
    # live gates case, large-count still returns usable, damaged padding.
    if behavior == 'gates':
        return {'forward': 2, 'reverse': 2 if frozen else 3}
    samples = 3 if behavior == 'baseline' else 0
    return {'forward': samples, 'reverse': samples}


def verify_summary(summary, behavior, padding_size, *, frozen=False):
    ber = summary['ber']
    count = 12 if behavior == 'gates' else 3
    require(summary['packets_received'] == count, 'delay/loss measurements did not continue')
    disabled = behavior in ('parent-u', 'child-u')
    require(ber['disabled_by_peer'] == disabled, 'wrong BER support state')
    expected = expected_samples(behavior, frozen=frozen)
    errors = 0 if disabled else 6 if behavior == 'gates' else 12
    # Every admitted reply except 'unavailable' has one reverse bit flipped.
    reverse_errors = expected['reverse'] - int(behavior == 'gates')
    for direction, samples in expected.items():
        stats = ber[direction]
        require(stats['packets_received'] == samples, f'wrong {direction} sample admission')
        require(stats['padding_bits'] == samples * padding_size * 8, f'wrong {direction} denominator')
        require(sum(window[direction]['packets_received'] for window in ber['intervals']) == samples,
                f'wrong {direction} interval totals')
        for metric in ('padding_bits', 'bit_errors', 'packets_with_errors', 'burst_samples'):
            require(sum(window[direction][metric] for window in ber['intervals']) == stats[metric],
                    f'wrong {direction} interval {metric}')
    require(ber['forward']['bit_errors'] == errors, 'wrong forward error total')
    require(ber['reverse']['bit_errors'] == reverse_errors, 'wrong reverse error total')
    if not disabled:
        require(ber['forward']['packets_with_errors'] == expected['forward'], 'wrong errored packet total')
        require(ber['forward']['burst_samples'] == (1 if behavior == 'gates' else 3), 'unavailable burst counted')
        require(ber['forward']['max_burst_bits'] == 4, 'wrong forward burst maximum')
        require(ber['forward']['average_max_burst_bits'] == 4, 'wrong forward burst average')
        require(ber['reverse']['max_burst_bits'] == 1, 'wrong reverse burst maximum')
        require(ber['reverse']['packets_with_errors'] == reverse_errors, 'wrong reverse errored packet total')
        require(ber['reverse']['burst_samples'] == expected['reverse'], 'wrong reverse burst samples')
        require(ber['reverse']['average_max_burst_bits'] == reverse_errors / expected['reverse'],
                'wrong reverse burst average')
        for direction, samples in expected.items():
            stats = ber[direction]
            ratio = stats['bit_errors'] / (samples * padding_size * 8)
            require(stats['bit_error_ratio'] == ratio, f'wrong {direction} BER ratio')
            require(stats['bit_errors_per_million'] == ratio * 1_000_000,
                    f'wrong {direction} bit error rate')
            require(stats['packets_with_errors_per_million'] == stats['packets_with_errors'] / samples * 1_000_000,
                    f'wrong {direction} errored packet rate')


def verify_sample_accounting(ber, behavior):
    """Check draft-02 counters on live runs. Frozen draft-01 captures predate them."""
    received = {'baseline': 3, 'gates': 12, 'parent-u': 1, 'child-u': 1}[behavior]
    require(ber['measurement_point'] == 'session_sender', 'wrong BER measurement point')
    require(ber['replies_received'] == received, 'wrong BER reply count')
    require(sum(w['replies_received'] for w in ber['intervals']) == received,
            'wrong BER interval receipt total')
    for direction, valid in expected_samples(behavior).items():
        stats = ber[direction]
        require(stats['valid_samples'] == valid, f'wrong valid {direction} count')
        require(stats['excluded_samples'] == received - valid, f'wrong excluded {direction} count')
        for window in [ber, *ber['intervals']]:
            values = window[direction]
            samples = values['valid_samples']
            # These scenarios use symmetric probes, one candidate per direction.
            require(samples + values['excluded_samples'] == window['replies_received'],
                    f'unaccounted {direction} replies')
            require(samples == values['packets_received'], f'wrong legacy {direction} sample count')
            expected = values['packets_with_errors'] / samples if samples else None
            require(values['packet_error_ratio'] == expected, f'wrong {direction} packet error ratio')
            if not samples:
                for metric in ('bit_error_ratio', 'bit_errors_per_million', 'packets_with_errors_per_million'):
                    require(values[metric] is None, f'unavailable {direction} {metric} reported')


# The sender has one connected route and one more specific, MTU-limited
# route per family. Both leave over the same veth with the same link MTU.
LINK_MTU, PATH_MTU = 1500, 1301
NETWORKS = (('192.0.2.1', '192.0.2.2', '192.0.2.3', 24),
            ('2001:db8::1', '2001:db8::2', '2001:db8::3', 64))


def mtu_configurations():
    for source, direct, limited, _ in NETWORKS:
        for ip, mode, explicit in itertools.product((direct, limited), MODES, (False, True)):
            yield dict(role='sender', ip=ip, source=source, mode=mode, explicit=explicit,
                       behavior='baseline', link_mtu=LINK_MTU,
                       route_mtu=PATH_MTU if ip == limited else None)


@contextlib.contextmanager
def mtu_network():
    """Create the peer and sender in separate private network namespaces."""
    parent = os.getenv('STAMP_PARENT_NETNS')
    current = os.readlink('/proc/self/ns/net')
    require(parent and parent != current and socket.if_nameindex() == [(1, 'lo')],
            '--mtu-netns requires a fresh network namespace and STAMP_PARENT_NETNS')
    with subprocess.Popen(['unshare', '--net', 'cat'], stdin=subprocess.PIPE) as holder:
        try:
            ns = f'/proc/{holder.pid}/ns/net'
            deadline = time.monotonic() + 3
            while os.readlink(ns) == current:
                require(holder.poll() is None and time.monotonic() < deadline,
                        'sender namespace did not start')
                time.sleep(.01)
            prefix = ['nsenter', f'--net={ns}']

            def ip(*args, sender=False):
                command = [*(prefix if sender else []), 'ip', *args]
                return subprocess.check_output(command, timeout=5)

            # The pair disappears with the sender namespace, including on failure.
            ip('link', 'add', 'ber-rx', 'type', 'veth', 'peer', 'name', 'ber-tx',
               'netns', str(holder.pid))
            ip('link', 'set', 'ber-rx', 'mtu', str(LINK_MTU), 'up')
            ip('link', 'set', 'ber-tx', 'mtu', str(LINK_MTU), 'up', sender=True)
            link, = json.loads(ip('-j', 'link', 'show', 'dev', 'ber-tx', sender=True))
            require(link['mtu'] == LINK_MTU, 'wrong sender link MTU')
            routes = {}
            for source, direct, limited, mask in NETWORKS:
                flags = ['nodad'] if ':' in source else []
                ip('addr', 'add', f'{source}/{mask}', 'dev', 'ber-tx', *flags, sender=True)
                for address in (direct, limited):
                    ip('addr', 'add', f'{address}/{mask}', 'dev', 'ber-rx', *flags)
                ip('route', 'add', limited, 'dev', 'ber-tx', 'mtu', str(PATH_MTU), sender=True)
                for address in (direct, limited):
                    route, = json.loads(ip('-j', 'route', 'get', address, sender=True))
                    require(route['dev'] == 'ber-tx', 'unexpected sender interface')
                    routes[address] = route
            yield prefix, dict(link=link, routes=routes)
        finally:
            holder.terminate()


def mtu_budget(case, pattern):
    """Derive the maximum legal padding independently of the sender."""
    ip_header = 40 if ':' in case['ip'] else 20
    base = 112 if case['mode'] == 'auth' else 44
    mac = 0 if case['mode'] == 'open' else 20
    metadata_size = 12 + (4 + len(pattern) if case['explicit'] else 0)
    fixed = base + mac + metadata_size + 4  # Extra Padding header
    limit = case['link_mtu']
    if case['route_mtu'] is not None:
        limit = min(limit, case['route_mtu'])
    available = limit - ip_header - 8 - fixed
    require(pattern and available >= len(pattern), 'budget cannot hold one BER pattern')
    padding = available // len(pattern) * len(pattern)
    return dict(ip_limit=limit, udp_payload_bytes=fixed + padding,
                padding_bytes=padding, unused_bytes=available - padding)


def verify_mtu_datagram(datagram, payload, source, destination, budget):
    """Match the captured IP packet to the UDP delivery, including length fields."""
    ipv6 = ':' in destination[0]
    family, header, address = (socket.AF_INET6, 40, 8) if ipv6 else (socket.AF_INET, 20, 12)
    require(len(datagram) >= header + 8, 'short captured IP/UDP header')
    if ipv6:
        require(datagram[0] >> 4 == 6 and datagram[6] == 17, 'expected direct IPv6 UDP')
        ip_bytes = header + int.from_bytes(datagram[4:6], 'big')
    else:
        require(datagram[0] == 0x45 and datagram[9] == 17, 'expected direct IPv4 UDP')
        require(int.from_bytes(datagram[6:8], 'big') & 0x3fff == 0, 'fragmented IPv4 probe')
        ip_bytes = int.from_bytes(datagram[2:4], 'big')
    require(datagram[address:header] == socket.inet_pton(family, source[0]) +
            socket.inet_pton(family, destination[0]), 'wrong IP endpoints')
    sport, dport, udp_bytes = struct.unpack_from('!HHH', datagram, header)
    require((sport, dport) == (source[1], destination[1]), 'wrong UDP ports')
    require(ip_bytes == len(datagram) == budget['ip_limit'] - budget['unused_bytes'],
            'wrong IP length for route budget')
    require(udp_bytes == len(payload) + 8 == budget['udp_payload_bytes'] + 8,
            'wrong UDP length for route budget')
    require(datagram[header + 8:] == payload, 'capture differs from delivered payload')
    return dict(ip_bytes=ip_bytes, udp_bytes=udp_bytes, udp_payload_bytes=len(payload))


def capture_probe(capture, payload, source, destination, budget, record):
    # SOCK_DGRAM strips Ethernet framing. Ignore IPv6 neighbor discovery.
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        capture.settimeout(max(.001, deadline - time.monotonic()))
        data = capture.recv(65535)
        if ':' in destination[0] and data[6:7] == b'\x3a':
            continue
        record['ip_hex'] = data.hex()
        record['observed'] = verify_mtu_datagram(data, payload, source, destination, budget)
        return
    raise WireError('missing probe capture')


def type12_configurations():
    for ip, mode in itertools.product(('127.0.0.1', '::1'), MODES):
        yield dict(role='reflector', ip=ip, mode=mode, stateful=True, behavior='type12')
        for explicit in (False, True):
            yield dict(role='sender', ip=ip, mode=mode, explicit=explicit, behavior='type12')


def type12_sender_replies(packet, mode, advertised, ordinal, returned):
    # Check the sender's ramp independently of what it asks us to echo.
    pattern = advertised or DEFAULT
    copies = (1, 2, 3, 3)[ordinal]
    length = type12_size(mode, advertised, returned) if copies > 1 else 0
    interval = 1_000_000 if copies > 1 else 0
    control = struct.pack('!HHI4x', length, copies, interval)
    verify_sender_request(packet, mode, pattern, 60, explicit=advertised is not None, control=control)
    if ordinal == 3:
        return

    # Reflector sequence, reported forward count and run, reverse XOR masks.
    # The first padded copy reports more errors than the 480 bits sent.
    # Its reverse padding remains usable. A later copy repairs the forward result.
    replies = (
        [(100, 0, 0, None)],
        [(101, 481, 7, (3, 0xc0)), (102, 180, 12, (0, 0))],
        [(103, 6, 6, (7, 0xf0)), (104, 6, 6, (0xff, 0xff)), (105, 6, 6, (1, 0))],
    )
    for seq, count, longest, masks in replies[ordinal]:
        value = metadata(count, longest, advertised)
        # C on BER invalidates a copy after the forward result was recorded.
        items = [(0, 12, control), (16 if seq == 104 else 0, BER, value)]
        if masks is not None:
            padding = bytearray(pattern * (returned // len(pattern)))
            padding[len(pattern) - 1] ^= masks[0]
            padding[len(pattern)] ^= masks[1]
            items.append((0, 1, bytes(padding)))
        reply = encode_packet(mode, items, sequence=seq, request=packet)
        if copies > 1:
            require(len(reply) == length, 'wrong peer Type 12 reply length')
        yield reply
        if seq == 101:
            yield reply  # exact duplicate, including the damaged padding


def verify_type12_sender(summary, returned):
    for metric, value in dict(packets_sent=4, packets_received=3, packets_lost=1, loss_percent=25).items():
        require(summary[metric] == value, f'wrong probe {metric}')
    for metric, value in dict(requested_replies=9, unique_replies=6, duplicate_replies=1,
                             answered_probes=3, unobserved_requested_replies=3).items():
        require(summary['measurements'][metric] == value, f'wrong Type 12 {metric}')
    ber = summary['ber']
    require(ber['measurement_point'] == 'session_sender' and not ber['disabled_by_peer'],
            'wrong sender BER state')
    require(ber['padding_bytes'] == 60, 'wrong original padding size')
    require(ber['replies_received'] == sum(w['replies_received'] for w in ber['intervals']) == 6,
            'wrong Type 12 BER receipts')
    verify_direction(ber, 'forward', [(60, 0, 0), (60, 180, 12), (60, 6, 6)], excluded=1)
    verify_direction(ber, 'reverse', [(returned, n, n) for n in (4, 0, 7, 1)], excluded=2)
    for window in [ber, *ber['intervals']]:
        for direction in ('forward', 'reverse'):
            stats = window[direction]
            require(stats['packets_received'] == stats['valid_samples'], f'wrong {direction} sample count')
            candidates = stats['valid_samples'] + stats['excluded_samples']
            if direction == 'reverse':
                require(candidates == window['replies_received'], 'unaccounted reverse copies')
            else:
                require(candidates <= window['replies_received'], 'too many forward observations')


def sender_case(binary, case, result, prefix):
    ip, mode = case['ip'], case['mode']
    explicit, behavior = case['explicit'], case['behavior']
    pattern = bytes.fromhex('aa55cc330f') if explicit else DEFAULT
    with contextlib.ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='stamp-ber-peer-')))
        peer = stack.enter_context(socket_for(ip))
        count = {'gates': 12, 'type12': 4}.get(behavior, 3)
        padding_size = 60
        sizing = ['--ber-padding-size', str(padding_size)]
        capture = None
        if 'link_mtu' in case:
            result['budget'] = mtu_budget(case, pattern)
            padding_size = result['budget']['padding_bytes']
            sizing = ['--ber-fill-mtu']
            capture = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM))
            capture.bind(('ber-rx', 0x86dd if ':' in ip else 0x0800))
        command = [*prefix, str(binary), '--local-addr', case.get('source', ip), '--local-port', '0',
                   '--remote-addr', ip, '--remote-port', str(peer.getsockname()[1]), '--count', str(count),
                   '--send-delay', '100', '--timeout', '1', '--hwtstamp', 'off', '--ssid', '42',
                   '--ber', *sizing, '--ber-interval', '1', '--output-format', 'json',
                   '--auth-mode', 'A' if mode == 'auth' else 'O']
        command += key_args(directory, mode)
        if explicit:
            command += ['--ber-pattern', pattern.hex()]
        if behavior == 'type12':
            returned = 115 if explicit else 20
            advertised = pattern if explicit else None
            target = type12_size(mode, advertised, returned)
            command += ['--reflected-control-count', '3', '--reflected-control-length', str(target),
                        '--reflected-control-interval-ns', '1000000']
        with launched(command, directory, result) as (process, out, _):
            faults = ['valid'] * count
            if behavior == 'gates':
                faults = ['valid', 'parent-c', 'child-m', 'child-i',
                          'bad-mac' if mode != 'open' else 'unknown-clear', 'duplicate',
                          'wrong-pattern', 'large-count', 'resized', 'unavailable', 'parent-m', 'duplicate-pattern']
            elif behavior in ('parent-u', 'child-u'):
                faults[0] = behavior
            endpoint = None
            for ordinal, fault in enumerate(faults):
                packet, source = receive(peer, result)
                if behavior == 'type12':
                    if endpoint is None:
                        endpoint = source
                    require(source == endpoint, 'sender changed endpoint')
                    if ordinal == 3:
                        result['wire'][-1]['action'] = 'withhold-all-replies'
                    for reply in type12_sender_replies(packet, mode, advertised, ordinal, returned):
                        send(peer, reply, source, result)
                    continue
                present = not (behavior in ('parent-u', 'child-u') and ordinal > 0)
                if capture is not None:
                    require(source[0] == case['source'], 'wrong sender address')
                    capture_probe(capture, packet, source, peer.getsockname(),
                                  result['budget'], result['wire'][-1])
                verify_sender_request(packet, mode, pattern, padding_size, present, explicit)
                reply = peer_reply(packet, mode, pattern, fault, present, explicit, padding_size)
                send(peer, reply, source, result)
                if behavior == 'baseline':
                    send(peer, reply, source, result)  # same-sequence duplicates add no BER sample
            require(process.wait(timeout=4) == 0, 'sender failed')
            out.seek(0)
            summaries = [value for line in out.read().splitlines()
                         if (value := json.loads(line)).get('type') == 'summary']
            require(len(summaries) == 1, 'missing/duplicate sender summary')
            result['summary'] = summaries[0]
            if behavior == 'type12':
                verify_type12_sender(summaries[0], returned)
                return
            if capture is not None:
                require(summaries[0]['ber']['padding_bytes'] == padding_size,
                        'reported padding differs from captured size')
            verify_summary(summaries[0], behavior, padding_size)
            verify_sample_accounting(summaries[0]['ber'], behavior)


def configurations():
    for ip, mode in itertools.product(('127.0.0.1', '::1'), MODES):
        for stateful in (False, True):
            yield dict(role='reflector', ip=ip, mode=mode, stateful=stateful)
        for explicit, behavior in itertools.product((False, True), ('baseline', 'gates', 'parent-u', 'child-u')):
            yield dict(role='sender', ip=ip, mode=mode, explicit=explicit, behavior=behavior)


def exercise(binary, vectors, case, result, prefix):
    if case['role'] == 'reflector' and case.get('behavior') == 'type12':
        type12_case(binary, case['ip'], case['mode'], result)
    elif case['role'] == 'reflector':
        reflector_case(binary, case['ip'], case['mode'], case['stateful'], vectors, result)
    else:
        sender_case(binary, case, result, prefix)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--report', type=Path)
    profile_args = parser.add_mutually_exclusive_group()
    profile_args.add_argument('--write-vectors', action='store_true')
    profile_args.add_argument('--type12', action='store_true',
                              help='test asymmetric BER in both roles on Linux loopback')
    profile_args.add_argument('--mtu-netns', action='store_true',
                              help='test automatic BER sizing in a fresh Linux network namespace')
    args = parser.parse_args()
    if args.write_vectors:
        require(args.binary is None and args.report is None, 'vector generation is separate')
        VECTORS.write_text(json.dumps(make_vectors(), indent=2) + '\n')
        return 0
    if args.binary is None or args.report is None:
        parser.error('--binary and --report are required')
    require(sys.platform == 'linux', 'Linux required')
    binary = args.binary.resolve(strict=True)
    fixture_bytes = VECTORS.read_bytes()
    fixture = json.loads(fixture_bytes)
    require(fixture == make_vectors(), 'frozen BER vectors differ; review before regenerating')
    if args.type12:
        cases = list(type12_configurations())
        profile, required = 'successor-ber-type12-v2', 18
    elif args.mtu_netns:
        cases = list(mtu_configurations())
        profile, required = 'successor-ber-mtu-v1', 24
    else:
        cases = list(configurations())
        profile, required = fixture['profile'], 60
    require(len(cases) == len({json.dumps(c, sort_keys=True) for c in cases}) == required,
            'incomplete or duplicated BER case matrix')
    report = dict(schema_version=1, profile=profile, started_utc=datetime.now(timezone.utc).isoformat(),
                  platform=platform.platform(), python=platform.python_version(), binary=str(binary),
                  binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                  runner_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  fixtures_sha256=hashlib.sha256(fixture_bytes).hexdigest(), expected_cases=len(cases),
                  completed=False, passed=0, failed=0, cases=[])
    if args.mtu_netns:
        with mtu_network() as (prefix, network):
            report['network'] = network
            return run_cases(args, binary, fixture, cases, report, prefix)
    return run_cases(args, binary, fixture, cases, report, [])


def run_cases(args, binary, fixture, cases, report, prefix):
    for case in cases:
        result = {**case, 'wire': [], 'passed': False}
        report['cases'].append(result)
        try:
            exercise(binary, fixture['vectors'], case, result, prefix)
            result['passed'] = True
        except (WireError, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
            result['error'] = str(error)
        report['completed'] = len(report['cases']) == len(cases)
        report['passed'] = sum(c['passed'] for c in report['cases'])
        report['failed'] = len(report['cases']) - report['passed']
        args.report.write_text(json.dumps(report, indent=2) + '\n')
        print(('PASS' if result['passed'] else 'FAIL'), case, result.get('error', ''), flush=True)
    return int(report['failed'] != 0)


if __name__ == '__main__':
    sys.exit(main())
