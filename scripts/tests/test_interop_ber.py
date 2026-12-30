"""Exercise the BER oracle using frozen observations and signed divergences."""
import contextlib
import copy
import importlib.util
import io
import json
import socket
import struct
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location(
    'interop_ber', Path(__file__).resolve().parents[1] / 'interop_ber.py')
wire = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wire)


class BerOracleChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(wire.VECTORS.read_text())['vectors']
        cls.observed = json.loads((wire.VECTORS.parent / 'replies.json').read_text())

    def test_frozen_vectors_and_distinct_case_matrix(self):
        self.assertEqual(json.loads(wire.VECTORS.read_text()), wire.make_vectors())
        self.assertIn('empty-padding', {v['id'] for v in self.vectors})
        self.assertEqual(len({v['id'] for v in self.vectors}), 18)
        cases = list(wire.configurations())
        self.assertEqual(len(cases), 60)
        self.assertEqual(len({json.dumps(c, sort_keys=True) for c in cases}), 60)

    def test_type12_pattern_changes_and_split_pattern_exclusion(self):
        for mode, base, sizes in [('open', 44, [96, 240, 95, 116]),
                                  ('keyed', 44, [116, 260, 115, 136]),
                                  ('auth', 112, [184, 328, 183, 204])]:
            probes = list(wire.type12_probes(mode))
            self.assertEqual([p.reply_bytes for p in probes], sizes)
            self.assertEqual([p.copies for p in probes], [2, 3, 1, 2])
            self.assertEqual([p.sample for p in probes], [(60, 5, 4), (75, 8, 7), None, (80, 0, 0)])
            for index, probe in enumerate(probes):
                wire.verify_integrity(probe.packet, mode)
                control, ber, pad = probe.expected
                self.assertEqual(struct.unpack_from('!HH', probe.packet, base + 4),
                                 (sizes[index] + int(index == 2), [2, 3, 3, 2][index]))
                self.assertEqual((control[0], ber[0]), (16, 16) if index == 2 else (0, 0))
                self.assertEqual(struct.unpack_from('!II', ber[2]), [(5, 4), (8, 7), (3, 2), (0, 0)][index])
                self.assertEqual(len(pad[2]), [20, 155, 10, 40][index])

    def test_type12_matrix_covers_both_roles_and_reply_sizes(self):
        cases = list(wire.type12_configurations())
        self.assertEqual(len(cases), 18)
        for ip in ('127.0.0.1', '::1'):
            for mode in ('open', 'keyed', 'auth'):
                profiles = [(c['role'], c.get('explicit')) for c in cases if c['ip'] == ip and c['mode'] == mode]
                self.assertCountEqual(profiles, [('reflector', None), ('sender', False), ('sender', True)])

    def test_type12_peer_checks_ramp_signs_copies_and_withholds_final_burst(self):
        pattern = bytes.fromhex('aa55cc330f')
        items = [(128, wire.BER, wire.metadata(pattern=pattern, flags=128)), (128, 1, pattern * 12)]

        def replies(ordinal, copies, size=288):
            control = struct.pack('!HHI4x', size, copies, 1_000_000)
            packet = wire.encode_packet('auth', [(128, 12, control)] + items, ordinal)
            return list(wire.type12_sender_replies(packet, 'auth', pattern, ordinal, 115))

        first, duplicate, recovered = replies(1, 2)
        self.assertEqual(first, duplicate)
        for reply, seq, errors, reverse in [(first, 101, 481, (4, 4)), (recovered, 102, 180, (0, 0))]:
            control, ber, mac, pad = wire.verify_integrity(reply, 'auth')
            self.assertEqual(len(reply), 288)
            self.assertEqual(struct.unpack_from('!I', reply)[0], seq)
            self.assertEqual(struct.unpack_from('!I', reply, 48)[0], 1)
            self.assertEqual([control[1], ber[1], mac[1], pad[1]], [12, 15, 8, 1])
            self.assertEqual(struct.unpack_from('!I', ber[2])[0], errors)
            self.assertEqual(wire.bits(pad[2], pattern), reverse)
        burst = [wire.verify_integrity(reply, 'auth') for reply in replies(2, 3)]
        self.assertEqual([fields[1][0] for fields in burst], [0, 16, 0])
        self.assertEqual([wire.bits(fields[-1][2], pattern) for fields in burst], [(7, 7), (16, 16), (1, 1)])
        self.assertEqual(replies(3, 3), [])
        for args in [(1, 3), (2, 3, 284), (3, 1)]:
            with self.subTest(args=args), self.assertRaisesRegex(wire.WireError, 'Type 12 request'):
                replies(*args)

    def test_type12_summary_separates_loss_exclusions_and_repeated_copies(self):
        measurements = dict(requested_replies=9, unique_replies=6, duplicate_replies=1,
                            answered_probes=3, unobserved_requested_replies=3)
        forward = dict(packets_received=3, valid_samples=3, excluded_samples=1, padding_bits=1440,
                       bit_errors=186, packets_with_errors=2, burst_samples=3, max_burst_bits=12,
                       average_max_burst_bits=6, bit_error_ratio=186 / 1440, packet_error_ratio=2 / 3)
        reverse = dict(packets_received=4, valid_samples=4, excluded_samples=2, padding_bits=640,
                       bit_errors=12, packets_with_errors=3, burst_samples=4, max_burst_bits=7,
                       average_max_burst_bits=3, bit_error_ratio=12 / 640, packet_error_ratio=.75)
        window = dict(replies_received=6, forward=forward, reverse=reverse)
        ber = dict(window, measurement_point='session_sender', disabled_by_peer=False,
                   padding_bytes=60, intervals=[copy.deepcopy(window)])
        summary = dict(packets_sent=4, packets_received=3, packets_lost=1, loss_percent=25,
                       measurements=measurements, ber=ber)
        wire.verify_type12_sender(summary, 20)
        for path, wrong in [(('packets_lost',), 3), (('measurements', 'unique_replies'), 7),
                            (('ber', 'forward', 'excluded_samples'), 3), (('ber', 'forward', 'padding_bits'), 480),
                            (('ber', 'reverse', 'bit_errors'), 28), (('ber', 'reverse', 'padding_bits'), 1920),
                            (('ber', 'intervals', 0, 'forward', 'bit_errors'), 0),
                            (('ber', 'intervals', 0, 'reverse', 'excluded_samples'), 3)]:
            changed = copy.deepcopy(summary)
            target = changed
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = wrong
            with self.subTest(path=path), self.assertRaises(wire.WireError):
                wire.verify_type12_sender(changed, 20)

    def test_type12_rejects_resigned_changes_and_incorrect_length(self):
        probe = list(wire.type12_probes('auth'))[1]
        reply = wire.encode_packet('auth', probe.expected, request=probe.packet)
        args = dict(sent=probe.packet, mode='auth', expected=probe.expected, reflector_sequence=11,
                    expected_size=328)
        wire.verify_reflector_reply(reply, **args)
        with self.assertRaisesRegex(wire.WireError, 'Type 12 reply size'):
            wire.verify_reflector_reply(reply, **dict(args, expected_size=329))
        control, ber, _, pad = wire.fields(reply, 112)
        for offset in (3, control[3] + 7, ber[3] + 11, ber[3] + 16, pad[3] + 4):
            changed = bytearray(reply)
            changed[offset] ^= 1
            self.resign(changed)
            with self.subTest(offset=offset), self.assertRaisesRegex(wire.WireError, 'sequence|fields'):
                wire.verify_reflector_reply(changed, **args)

    def test_type12_pacing_uses_absolute_deadlines(self):
        ms = 1_000_000
        # A late second copy can shorten the next gap.
        wire.verify_pacing([ms, 36 * ms, 61 * ms], 30 * ms)
        for offsets in ([1, 2, 61], [1, 31, 32], [1, 65, 65]):
            with self.subTest(offsets=offsets), self.assertRaises(wire.WireError):
                wire.verify_pacing([n * ms for n in offsets], 30 * ms)

    def test_type12_requires_one_complete_kernel_rx_timestamp(self):
        sock = mock.Mock()
        stamp = (socket.SOL_SOCKET, wire.SO_TIMESTAMPNS_NEW, wire.TIMESPEC.pack(2, 123))
        result = dict(wire=[])
        for ancillary in ([], [stamp, stamp], [(*stamp[:2], b'')], [(*stamp[:2], wire.TIMESPEC.pack(1, -1))]):
            sock.recvmsg.return_value = (b'x', ancillary, 0, ('::1', 1234))
            with self.assertRaises(wire.WireError):
                wire.receive(sock, result, timestamp=True)
        sock.recvmsg.return_value = (b'x', [stamp], 0, ('::1', 1234))
        wire.receive(sock, result, timestamp=True)
        self.assertEqual(result['wire'][-1]['rx_ns'], 2_000_000_123)

    def test_mtu_profiles_account_for_headers_signatures_and_complete_patterns(self):
        cases = list(wire.mtu_configurations())
        self.assertEqual(len(cases), 24)
        self.assertEqual(len({json.dumps(c, sort_keys=True) for c in cases}), 24)
        # Expected padding bytes for default and explicit five-byte patterns.
        expected = {
            '192.0.2.2': [(1412, 1400), (1392, 1380), (1324, 1315)],
            '192.0.2.3': [(1212, 1200), (1192, 1180), (1124, 1115)],
            '2001:db8::2': [(1392, 1380), (1372, 1360), (1304, 1295)],
            '2001:db8::3': [(1192, 1180), (1172, 1160), (1104, 1095)],
        }
        for case in cases:
            with self.subTest(case=case):
                pattern = b'12345' if case['explicit'] else wire.DEFAULT
                budget = wire.mtu_budget(case, pattern)
                mode = ('open', 'keyed', 'auth').index(case['mode'])
                self.assertEqual(budget['padding_bytes'], expected[case['ip']][mode][case['explicit']])
                self.assertLess(budget['unused_bytes'], len(pattern))
        with self.assertRaises(wire.WireError):
            wire.mtu_budget(dict(cases[0], route_mtu=91), wire.DEFAULT)

    def test_mtu_capture_rejects_wrong_headers_fragments_and_payload(self):
        for ipv6 in (False, True):
            family = socket.AF_INET6 if ipv6 else socket.AF_INET
            src = ('2001:db8::1' if ipv6 else '192.0.2.1', 12345)
            dst = ('2001:db8::3' if ipv6 else '192.0.2.3', 862)
            addresses = socket.inet_pton(family, src[0]) + socket.inet_pton(family, dst[0])
            header = 40 if ipv6 else 20
            payload = bytes(1300 - header - 8)
            udp = struct.pack('!HHHH', src[1], dst[1], 1300 - header, 0) + payload
            ip = (struct.pack('!IHBB', 6 << 28, len(udp), 17, 64) if ipv6 else
                  struct.pack('!BBHHHBBH', 0x45, 0, 1300, 0, 0, 64, 17, 0))
            datagram = ip + addresses + udp
            budget = dict(ip_limit=1301, unused_bytes=1, udp_payload_bytes=len(payload))
            observed = wire.verify_mtu_datagram(datagram, payload, src, dst, budget)
            self.assertEqual(observed['ip_bytes'], 1300)
            for offset in [0, 5 if ipv6 else 3, 6 if ipv6 else 7, header - 1,
                           header, header + 2, header + 5, -1]:
                damaged = bytearray(datagram)
                damaged[offset] ^= 0x10
                with self.subTest(ipv6=ipv6, offset=offset), self.assertRaises(wire.WireError):
                    wire.verify_mtu_datagram(damaged, payload, src, dst, budget)
            with self.assertRaises(wire.WireError):
                wire.verify_mtu_datagram(datagram, payload, src, dst, dict(budget, ip_limit=1500))

    def test_mtu_profile_refuses_parent_namespace_before_starting_processes(self):
        with mock.patch.dict(wire.os.environ, STAMP_PARENT_NETNS='net:[123]'), \
                mock.patch.object(wire.os, 'readlink', return_value='net:[123]'), \
                mock.patch.object(wire.subprocess, 'Popen') as launch:
            with self.assertRaisesRegex(wire.WireError, 'fresh network namespace'), wire.mtu_network():
                self.fail('accepted parent network namespace')
            launch.assert_not_called()

    def test_hmac_rfc4231_and_bit_reference(self):
        self.assertEqual(wire.digest(b'Hi There', bytes([11]) * 20).hex(),
                         'b0344c61d8db38535ca8afceaf0bf12b')
        self.assertEqual(wire.bits(bytes.fromhex('03c0'), bytes(4)), (4, 4))
        self.assertEqual(wire.bits(wire.DEFAULT * 4, wire.DEFAULT), (0, 0))
        self.assertEqual(wire.bits(bytes.fromhex('8181'), bytes(4)), (4, 2))

    def test_framing_rejects_truncation_but_preserves_duplicates(self):
        for data in (b'\x80', b'\x80\x0f\x00\x08\x00', wire.tlv(1, b'') + b'\x00'):
            with self.subTest(data=data.hex()), self.assertRaises(wire.WireError):
                wire.fields(data)
        self.assertEqual(len(wire.fields(wire.tlv(1, b'') * 2)), 2)

    def arguments(self, case, index):
        vector = self.vectors[index]
        return dict(reply=bytes.fromhex(case['replies'][index]),
                    sent=wire.encode_packet(case['mode'], wire.unpack_items(vector['request']), index + 10),
                    mode=case['mode'], expected=wire.unpack_items(vector['expected']),
                    reflector_sequence=index if case['stateful'] else None)

    def test_all_recorded_reflector_vectors_and_failure_echoes(self):
        self.assertEqual(len(self.observed['reflectors']), 12)
        for case in self.observed['reflectors']:
            self.assertEqual(len(case['replies']), len(self.vectors))
            for index in range(len(self.vectors)):
                with self.subTest(case=case['mode'], ip=case['ip'], stateful=case['stateful'], index=index):
                    wire.verify_reflector_reply(**self.arguments(case, index))
            if case['mode'] != 'open':
                echo = case['failure_echo']
                sent = bytes.fromhex(echo['request'])
                expected = [(32, t, v) for _, t, v, _ in wire.fields(sent, 112 if case['mode'] == 'auth' else 44)
                            if t != 8]
                wire.verify_reflector_reply(bytes.fromhex(echo['reply']), sent, case['mode'], expected,
                                            len(self.vectors) if case['stateful'] else None, failure_echo=True)

    def authenticated(self):
        case = next(c for c in self.observed['reflectors'] if c['mode'] == 'auth' and c['stateful'])
        return case, self.arguments(case, 3)  # five-byte explicit pattern

    def resign(self, data):
        mac = next(f for f in wire.fields(data, 112) if f[1] == 8)
        data[mac[3] + 4:mac[3] + 20] = wire.digest(data[:4] + data[112:mac[3]])
        data[96:112] = wire.digest(data[:96])

    def test_signed_semantic_mutations_are_rejected(self):
        _, original = self.authenticated()
        parsed = wire.fields(original['reply'], 112)
        parent, pad = next(f for f in parsed if f[1] == wire.BER), next(f for f in parsed if f[1] == 1)
        offsets = [3, 48, 64, 26, parent[3], parent[3] + 7, parent[3] + 11,
                   parent[3] + 12, parent[3] + 16, pad[3] + 4]
        for offset in offsets:
            args = dict(original)
            data = bytearray(args['reply'])
            data[offset] ^= 1
            self.resign(data)
            args['reply'] = bytes(data)
            with self.subTest(offset=offset), self.assertRaises(wire.WireError):
                wire.verify_reflector_reply(**args)

    def test_corrupt_digests_and_asymmetric_packets_are_rejected(self):
        _, original = self.authenticated()
        mac = next(f for f in wire.fields(original['reply'], 112) if f[1] == 8)
        for offset in (96, mac[3] + 4):
            args = dict(original)
            data = bytearray(args['reply'])
            data[offset] ^= 1
            args['reply'] = bytes(data)
            with self.subTest(offset=offset), self.assertRaises(wire.WireError):
                wire.verify_reflector_reply(**args)
        with self.assertRaisesRegex(wire.WireError, 'asymmetric'):
            wire.verify_reflector_reply(**{**original, 'reply': original['reply'] + b'\x00'})

    def test_failure_echo_must_preserve_failed_digest_and_values(self):
        case, _ = self.authenticated()
        echo = case['failure_echo']
        sent, reply = bytes.fromhex(echo['request']), bytes.fromhex(echo['reply'])
        expected = [(32, t, v) for _, t, v, _ in wire.fields(sent, 112) if t != 8]
        for offset in (112, 116, next(f for f in wire.fields(reply, 112) if f[1] == 8)[3] + 4, len(reply) - 1):
            changed = bytearray(reply)
            changed[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(wire.WireError):
                wire.verify_reflector_reply(bytes(changed), sent, 'auth', expected, len(self.vectors), failure_echo=True)

    def test_sender_request_contract_rejects_wrong_counters_pattern_and_legacy(self):
        for explicit in (False, True):
            pattern = bytes.fromhex('aa55cc330f') if explicit else wire.DEFAULT
            items = [(128, wire.BER, wire.metadata(pattern=pattern, flags=128) if explicit else wire.metadata()),
                     (128, 1, pattern * (60 // len(pattern)))]
            good = wire.encode_packet('auth', items)
            wire.verify_sender_request(good, 'auth', pattern, 60, explicit=explicit)
            for invalid in ([(128, wire.BER, wire.metadata(1))] + items[1:],
                            [(128, 243, items[0][2])] + items[1:],
                            [(128, 241, bytes(4))] + items[1:], items + items[:1],
                            items[:1] + [(128, 1, bytes(60))]):
                packet = wire.encode_packet('auth', invalid)
                with self.subTest(explicit=explicit, invalid=invalid), self.assertRaises(wire.WireError):
                    wire.verify_sender_request(packet, 'auth', pattern, 60, explicit=explicit)

    def test_all_sender_summaries_and_requests(self):
        self.assertEqual(len(self.observed['senders']), 48)
        for case in self.observed['senders']:
            wire.verify_summary(case['summary'], case['behavior'], 60, frozen=True)
            pattern = bytes.fromhex('aa55cc330f') if case['explicit'] else wire.DEFAULT
            for ordinal, request in enumerate(case['requests']):
                present = not (ordinal > 0 and case['behavior'] in ('parent-u', 'child-u'))
                wire.verify_sender_request(bytes.fromhex(request), case['mode'], pattern, 60, present, case['explicit'])

    def test_summary_mutations_are_rejected(self):
        for case in self.observed['senders']:
            if case['mode'] != 'auth' or case['ip'] != '::1' or not case['explicit']:
                continue
            for path in (('packets_received',), ('ber', 'disabled_by_peer'),
                         ('ber', 'forward', 'packets_received'), ('ber', 'forward', 'padding_bits'),
                         ('ber', 'reverse', 'padding_bits'),
                         ('ber', 'forward', 'bit_errors'), ('ber', 'reverse', 'bit_errors'),
                         ('ber', 'forward', 'burst_samples'), ('ber', 'reverse', 'packets_with_errors')):
                value = copy.deepcopy(case['summary'])
                target = value
                for key in path[:-1]:
                    target = target[key]
                old = target[path[-1]]
                target[path[-1]] = not old if isinstance(old, bool) else old + 1
                with self.subTest(behavior=case['behavior'], path=path), self.assertRaises(wire.WireError):
                    wire.verify_summary(value, case['behavior'], 60, frozen=True)

    def test_live_gates_reject_loss_of_valid_reverse_padding(self):
        case = next(c for c in self.observed['senders'] if c['behavior'] == 'gates')
        with self.assertRaisesRegex(wire.WireError, 'wrong reverse sample admission'):
            wire.verify_summary(case['summary'], 'gates', 60)

    def test_reflector_summary_rejects_copy_counts_and_invalid_denominators(self):
        counts = dict(valid_samples=4, excluded_samples=16, padding_bits=1984,
                      bit_errors=12, packets_with_errors=3, burst_samples=4)
        forward = dict(counts, bit_error_ratio=12 / 1984, packet_error_ratio=.75,
                       max_burst_bits=4, average_max_burst_bits=3)
        window = dict(requests_received=20, forward=counts)
        ber = dict(measurement_point='session_reflector', expect_ber=True, requests_received=20,
                   forward=forward, intervals=[window])
        wire.verify_reflector_summary(ber, 'auth', True)
        for path, value in [(('requests_received',), 21), (('forward', 'packet_error_ratio'), 3 / 20),
                            (('intervals', 0, 'forward', 'excluded_samples'), 15)]:
            changed = copy.deepcopy(ber)
            target = changed
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(wire.WireError):
                wire.verify_reflector_summary(changed, 'auth', True)

    def test_exclusion_only_window_has_no_error_rates(self):
        direction = dict(valid_samples=0, excluded_samples=1, packets_received=0,
                         packets_with_errors=0, packet_error_ratio=None, bit_error_ratio=None,
                         bit_errors_per_million=None, packets_with_errors_per_million=None)
        window = dict(replies_received=1, forward=direction, reverse=direction.copy())
        ber = dict(window, measurement_point='session_sender', intervals=[copy.deepcopy(window)])
        wire.verify_sample_accounting(ber, 'parent-u')
        for metric, value in [('excluded_samples', 0), ('packet_error_ratio', 0), ('bit_error_ratio', 0)]:
            changed = copy.deepcopy(ber)
            changed['intervals'][0]['reverse'][metric] = value
            with self.subTest(metric=metric), self.assertRaises(wire.WireError):
                wire.verify_sample_accounting(changed, 'parent-u')

    def test_complete_failure_report_and_preflight(self):
        with tempfile.TemporaryDirectory() as temporary:
            binary, report = Path(temporary) / 'binary', Path(temporary) / 'report.json'
            binary.write_bytes(b'fixture binary')
            argv = ['interop_ber', '--binary', str(binary), '--report', str(report)]
            with mock.patch.object(wire, 'exercise', side_effect=[wire.WireError('injected')] + [None] * 59) as exercise, \
                    mock.patch.object(sys, 'platform', 'linux'), mock.patch.object(sys, 'argv', argv), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(wire.main(), 1)
            self.assertEqual(exercise.call_count, 60)
            value = json.loads(report.read_text())
            self.assertTrue(value['completed'])
            self.assertEqual((value['passed'], value['failed']), (59, 1))
            self.assertEqual(value['cases'][0]['error'], 'injected')
            bad_fixture = Path(temporary) / 'requests.json'
            bad_fixture.write_text('{}')
            with mock.patch.object(wire, 'VECTORS', bad_fixture), mock.patch.object(sys, 'argv', argv), \
                    mock.patch.object(wire, 'exercise') as exercise, self.assertRaises(wire.WireError):
                wire.main()
            exercise.assert_not_called()


if __name__ == '__main__':
    unittest.main()
